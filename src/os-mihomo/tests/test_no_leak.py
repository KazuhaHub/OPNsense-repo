"""Captured devices never go out directly while Mihomo is updated or restarted."""
import contextlib
import json
from pathlib import Path
import subprocess
import threading
import time
import unittest
from unittest import mock

import yaml

from test_core_recovery import SOURCE, RecoveryCase
from test_mihomo import SUBSCRIPTION, m
import test_routing
from test_routing import state
import tun_policy_routing as shared

r = test_routing.m


def flow(identifier, headline, interface, extra=''):
    return ('%s\n   age 00:00:01, expires in 00:01:00, rule 1\n   id: %016x creatorid: 11223344%s\n'
            '   origif: %s\n' % (headline, identifier, extra, interface))


class HoldCase(unittest.TestCase):
    """The routing fixture alone, without repeating its tests."""

    write_inputs = test_routing.RoutingTests.write_inputs

    def setUp(self):
        test_routing.RoutingTests.setUp(self)
        self.now = 1000.0
        self.guards = 0
        self.routing.clock = lambda: self.now
        self.routing.ensure_guard = self.guard
        self.settings['dns_scope'] = 'all'
        self.config['dns']['listen'] = '127.0.0.1:1053'
        self.write_inputs()

    def guard(self):
        self.guards += 1

    def record(self):
        return json.loads(self.routing.marker.read_text())

    def lose_tun(self, fib):
        """The kernel drops the routes of a destroyed interface."""
        table = self.kernel.tables[fib]
        for key in [key for key, value in table.items() if value['interface'] == r.TUN]:
            del table[key]

    def blocks(self):
        return [line for line in self.kernel.anchor.splitlines() if line.startswith('block ')]


class HoldTests(HoldCase):
    def default(self, fib, key='4:0.0.0.0/0%'):
        return self.kernel.tables[fib].get(key)

    def assert_nowhere(self, fib):
        for key in ('4:0.0.0.0/0%', '6:::/0%'):
            self.assertEqual(('lo0', True), (self.default(fib, key)['interface'], 'B' in self.default(fib, key)['flags']))

    def test_a_hold_leads_the_captured_flows_nowhere(self):
        main = json.dumps(self.kernel.tables[0], sort_keys=True)
        fib = self.routing.execute('enable')['fib']
        captured = [line for line in self.kernel.anchor.splitlines() if line.startswith('match ')]
        self.kernel.states = state(1, fib)
        self.assertTrue(self.routing.execute('hold')['held'])
        # The rules stay as they were, so an administrator's rule with a
        # gateway still wins over them, as it does over the capture.
        self.assertEqual(captured, [line for line in self.kernel.anchor.splitlines() if line.startswith('match ')])
        self.assertFalse([line for line in self.blocks() if ' port 53 ' not in line])
        self.assertNotIn('rdr ', self.kernel.anchor)
        self.assert_nowhere(fib)
        self.assertEqual(main, json.dumps(self.kernel.tables[0], sort_keys=True))
        # Without a look at each of possibly thousands of states.
        self.assertEqual([], self.kernel.killed)
        self.assertFalse(self.record()['active'])
        self.assertEqual(1, self.guards)

    def test_a_core_that_takes_its_tun_along_leaves_captured_flows_no_route(self):
        fib = self.routing.execute('enable')['fib']
        self.routing.execute('hold')
        self.lose_tun(fib)
        self.assertTrue(self.routing.execute('hold')['held'])
        self.assert_nowhere(fib)
        self.assertTrue(self.routing.execute('enable')['active'])
        self.assertEqual(r.TUN, self.default(fib)['interface'])
        # Without a new core everything returns to the ordinary route, and
        # what was captured is dropped first.
        self.routing.execute('hold')
        self.lose_tun(fib)
        self.kernel.states = state(1, fib)
        self.routing.execute('release')
        self.assertEqual(['0000000000000001/11223344'], self.kernel.killed)
        self.assertEqual('192.0.2.1', self.default(fib)['gateway'])
        self.assertEqual('', self.kernel.anchor)

    def test_a_hold_counts_unless_an_ordinary_default_is_left(self):
        for leaves_default, raises in ((False, False), (True, True)):
            with self.subTest(leaves_default=leaves_default):
                self.kernel.fail_add = False
                fib = self.routing.execute('enable')['fib']
                self.kernel.fail_add = True
                if leaves_default:
                    self.kernel.tables[fib]['4:0.0.0.0/0%'] = test_routing.route('0.0.0.0/0', '192.0.2.1', 'vtnet0', 'UGS')
                if raises:
                    with self.assertRaises(r.RoutingError):
                        self.routing.execute('hold')
                else:
                    self.assertTrue(self.routing.execute('hold')['held'])
                    self.assertIsNone(self.default(fib))

    def test_a_device_taken_out_of_capture_by_the_restart_loses_its_captured_flows(self):
        fib = self.routing.execute('enable')['fib']
        self.routing.execute('hold')
        self.settings.update(device_mode='blacklist', device_list=['10.0.0.3'])
        self.write_inputs()
        text = 'all tcp 203.0.113.9:443 <- 10.0.0.%d:40000       ESTABLISHED:ESTABLISHED'
        self.kernel.states = (flow(1, text % 2, 'vtnet1', ' rtable: %d' % fib)
                              + flow(2, text % 3, 'vtnet1', ' rtable: %d' % fib)
                              + flow(3, 'all udp 127.0.0.1:1053 (10.0.0.1:53) <- 10.0.0.3:5353       SINGLE:MULTIPLE', 'vtnet1'))
        # What the router itself forwards to its loopback is not the core's.
        self.kernel.states += (
            flow(4, 'all tcp 127.0.0.1:1194 (192.0.2.2:1194) <- 203.0.113.50:50000       ESTABLISHED:ESTABLISHED', 'vtnet0')
            + flow(5, 'all tcp 127.0.0.1:3128 (203.0.113.9:80) <- 10.77.0.9:40000       ESTABLISHED:ESTABLISHED', 'vtnet2'))
        self.routing.marker.write_text(json.dumps(dict(self.record(), dns_redirect_port=1053)))
        self.routing.execute('enable')
        self.assertEqual({'%016x/11223344' % value for value in (2, 3)}, set(self.kernel.killed))

    def test_nothing_is_blocked_when_nothing_was_captured(self):
        self.assertFalse(self.routing.execute('hold')['held'])
        self.assertEqual('', self.kernel.anchor)
        self.routing.execute('enable')
        self.routing.execute('disable')
        self.assertFalse(self.routing.execute('hold')['held'])
        self.assertEqual('', self.kernel.anchor)
        self.assertEqual(0, self.guards)

    def test_router_dns_is_blocked_too_until_the_restart_is_released(self):
        self.routing.execute('enable')
        self.kernel.states = flow(7, 'all udp 10.0.0.1:53 <- 10.0.0.2:5353       SINGLE:MULTIPLE', 'vtnet1')
        self.kernel.states += flow(8, 'all udp 2001:db8:1::1[53] <- 2001:db8:1::2[5353]       SINGLE:MULTIPLE', 'vtnet1')
        self.routing.execute('hold')
        dns = [line for line in self.blocks() if ' port 53 ' in line]
        self.assertEqual({('inet', 'tcp'), ('inet', 'udp'), ('inet6', 'tcp'), ('inet6', 'udp')},
                         {(line.split()[6], line.split()[8]) for line in dns})
        self.assertEqual(['0000000000000007/11223344', '0000000000000008/11223344'], self.kernel.killed)
        self.kernel.states = ''
        # Unbound still answers on its own while capture is back.
        self.assertTrue(self.routing.execute('enable')['active'])
        self.assertIn('match in on vtnet1', self.kernel.anchor)
        self.assertEqual(dns, self.blocks())
        self.assertTrue(self.routing.execute('release')['active'])
        self.assertEqual([], self.blocks())
        self.assertNotIn('hold', self.record())

    def test_router_dns_stays_open_when_mihomo_never_answered_it(self):
        self.settings['dns_scope'] = 'off'
        self.write_inputs()
        self.routing.execute('enable')
        self.routing.execute('hold')
        self.assertFalse([line for line in self.blocks() if ' port 53 ' in line])
        self.routing.execute('enable')
        self.assertNotIn('hold', self.record())

    def test_a_hold_nobody_ends_expires(self):
        self.routing.execute('enable')
        self.routing.execute('hold')
        self.assertFalse(self.routing.guard_step())
        self.now += r.HOLD_SECONDS - 1
        self.assertFalse(self.routing.guard_step())
        self.assertTrue(self.record()['hold'])
        self.now += 2
        self.assertTrue(self.routing.guard_step())
        self.assertEqual('', self.kernel.anchor)
        self.assertNotIn('hold', self.record())

    def test_a_renewed_hold_lasts_and_reloads_nothing(self):
        self.routing.execute('enable')
        self.routing.execute('hold')
        self.now += r.HOLD_SECONDS - 1
        self.kernel.calls.clear()
        self.assertTrue(self.routing.execute('hold')['held'])
        self.assertFalse([call for call in self.kernel.calls if call[0] == '/sbin/pfctl' and '-f' in call])
        self.now += 5
        self.assertFalse(self.routing.guard_step())
        self.assertTrue(self.blocks())

    def test_a_record_from_before_a_reboot_does_not_outlive_its_clock(self):
        self.routing.execute('enable')
        self.routing.execute('hold')
        self.now = 5.0
        self.assertTrue(self.routing.guard_step())
        self.assertNotIn('hold', self.record())

    def test_a_refresh_ends_an_expired_dns_block(self):
        self.routing.execute('enable')
        self.routing.execute('hold')
        self.routing.execute('enable')
        self.now += r.HOLD_SECONDS + 1
        self.routing.execute('refresh')
        self.assertEqual([], self.blocks())
        self.assertTrue(self.record()['active'])

    def test_a_refresh_arms_a_core_whose_updater_died_inside_the_hold(self):
        for late in (0, r.HOLD_SECONDS + 1):
            with self.subTest(late=late):
                self.routing.execute('enable')
                self.routing.execute('hold')
                self.now += late
                self.assertTrue(self.routing.execute('refresh')['active'])
                self.assertIn('match in on vtnet1', self.kernel.anchor)
                self.routing.execute('release')

    def test_a_core_that_comes_after_its_hold_ended_is_still_armed(self):
        for end in ('guard', 'release'):
            with self.subTest(end=end):
                self.kernel.alive = True
                self.routing.execute('enable')
                self.routing.execute('hold')
                self.now += r.HOLD_SECONDS + 1
                if end == 'guard':
                    self.assertTrue(self.routing.guard_step())
                else:
                    self.routing.execute('release')
                self.assertFalse(self.record()['active'])
                # Nobody asked for capture to end: the watchdog brings it back.
                self.assertTrue(self.routing.execute('refresh')['active'])
        # A stop did ask, and transparent routing switched off wants none.
        self.routing.execute('hold')
        self.routing.execute('disable')
        self.assertFalse(self.routing.execute('refresh')['active'])
        self.routing.execute('enable')
        self.routing.execute('hold')
        self.settings['transparent'] = False
        self.write_inputs()
        self.routing.execute('release')
        self.assertFalse(self.routing.execute('refresh')['active'])

    def test_capture_survives_any_run_of_refused_commands(self):
        """However many loads fail in a row, a running core is armed in the end."""
        for step in ('refresh', 'release', 'guard'):
            for armed in (False, True):
                for refused in range(1, 6):
                    with self.subTest(step=step, armed=armed, refused=refused):
                        self.routing.execute('enable')
                        self.routing.execute('hold')
                        if armed:
                            self.routing.execute('enable')
                        real = self.routing.runner
                        self.refuse_loads(refused)
                        if step == 'guard':
                            self.now += r.HOLD_SECONDS + 1
                        if step == 'release':
                            with contextlib.suppress(r.RoutingError):
                                self.routing.execute('release')
                        for tick in range(60):
                            # The guard looks more often than the watchdog.
                            with contextlib.suppress(r.RoutingError):
                                self.routing.guard_step()
                            if tick % 3 == 2 or step == 'refresh':
                                with contextlib.suppress(r.RoutingError):
                                    self.routing.execute('refresh')
                            self.now += 2
                        self.assertTrue(self.record()['active'])
                        self.assertNotIn('hold', self.record())
                        self.assertEqual([], self.blocks())
                        self.routing.runner = real
                        self.routing.execute('disable')

    def test_a_release_with_the_armed_core_gone_goes_direct_unless_asked(self):
        for asked in (False, True):
            with self.subTest(asked=asked):
                self.kernel.alive = True
                self.settings['exit_block'] = asked
                self.write_inputs()
                self.routing.execute('enable')
                self.routing.execute('hold')
                self.routing.execute('enable')
                self.kernel.alive = False
                self.routing.execute('release')
                self.assertEqual(asked, 'hold' in self.record())
                self.assertEqual(asked, bool(self.kernel.anchor))

    def test_disable_always_clears_a_hold(self):
        self.routing.execute('enable')
        self.routing.execute('hold')
        self.routing.execute('disable')
        self.assertEqual('', self.kernel.anchor)
        self.assertNotIn('hold', self.record())

    def test_without_its_guard_nothing_is_blocked(self):
        self.routing.execute('enable')
        self.routing.ensure_guard = mock.Mock(side_effect=r.RoutingError('no guard'))
        with self.assertRaises(r.RoutingError):
            self.routing.execute('hold')
        self.assertEqual('', self.kernel.anchor)
        self.assertNotIn('hold', self.record())
        self.assertFalse(self.record()['active'])

    def test_a_failed_arm_inside_a_hold_stays_blocked(self):
        fib = self.routing.execute('enable')['fib']
        self.routing.execute('hold')
        self.lose_tun(fib)
        self.kernel.fail_add = True
        with self.assertRaises(r.RoutingError):
            self.routing.execute('enable')
        self.assertTrue(self.blocks())
        self.assertIsNone(self.default(fib))
        self.assertIn('hold', self.routing.load())
        self.kernel.fail_add = False
        self.assertTrue(self.routing.execute('enable')['active'])

    def test_a_core_found_dead_by_a_refresh_is_blocked_only_when_asked(self):
        for asked in (False, True):
            with self.subTest(asked=asked):
                self.settings['exit_block'] = asked
                self.write_inputs()
                self.kernel.alive = True
                self.routing.execute('enable')
                self.kernel.alive = False
                self.routing.execute('refresh')
                self.assertEqual(asked, 'hold' in self.record())
                self.assertEqual(asked, 'match ' in self.kernel.anchor)

    def test_connections_opened_directly_end_when_capture_returns(self):
        udp = 'all udp 203.0.113.9:443 <- 10.0.0.2:40000       MULTIPLE:MULTIPLE'
        self.kernel.states = (
            flow(1, udp, 'vtnet1')
            + flow(2, 'all udp 192.0.2.2:61000 (10.0.0.2:40000) -> 203.0.113.9:443       MULTIPLE:MULTIPLE', 'vtnet0')
            + flow(3, 'all tcp 2001:db8:99::9[443] <- 2001:db8:1::2[40001]       ESTABLISHED:ESTABLISHED', 'vtnet1')
            + flow(4, 'all tcp 2001:db8:1::2[40001] -> 2001:db8:99::9[443]       ESTABLISHED:ESTABLISHED', 'vtnet0')
            # The router itself, a local network, a policy route, a device that
            # is not captured, a port forward and another router connection.
            + flow(5, 'all tcp 10.0.0.1:443 <- 10.0.0.2:40002       ESTABLISHED:ESTABLISHED', 'vtnet1')
            + flow(6, 'all tcp 10.2.0.9:443 <- 10.0.0.2:40003       ESTABLISHED:ESTABLISHED', 'vtnet1')
            + flow(7, 'all tcp 203.0.113.9:443 <- 10.0.0.2:40004       ESTABLISHED:ESTABLISHED', 'vtnet1',
                   ' route-to: 192.0.2.1@vtnet0')
            + flow(8, 'all tcp 203.0.113.9:443 <- 10.9.0.2:40005       ESTABLISHED:ESTABLISHED', 'vtnet1')
            + flow(9, 'all tcp 10.0.0.2:80 (192.0.2.2:80) <- 203.0.113.9:50000       ESTABLISHED:ESTABLISHED', 'vtnet0')
            + flow(10, 'all udp 192.0.2.2:123 -> 203.0.113.9:123       MULTIPLE:MULTIPLE', 'vtnet0'))
        self.routing.execute('enable')
        # The WAN side of each first, so no reply re-creates its LAN side.
        self.assertEqual(['%016x/11223344' % value for value in (2, 1, 4, 3)],
                         list(dict.fromkeys(self.kernel.killed)))
        self.kernel.killed.clear()
        self.context['interfaces'][1]['networks'].append('10.5.0.0/24')
        self.write_inputs()
        self.routing.execute('refresh')
        self.assertEqual([], self.kernel.killed, 'a reload of a live capture resets nothing')

    def refuse_loads(self, times):
        """The next loads of the anchor fail, as pfctl does while the ruleset is busy."""
        run = self.routing.runner
        left = [times]

        def refuse(args, **options):
            if args[0] == '/sbin/pfctl' and '-f' in args and left[0]:
                left[0] -= 1
                return subprocess.CompletedProcess(args, 1, b'', b'busy')
            return run(args, **options)
        self.routing.runner = refuse

    def test_a_release_the_firewall_refuses_once_is_repeated(self):
        self.routing.execute('enable')
        self.routing.execute('hold')
        self.routing.execute('enable')
        self.refuse_loads(1)
        with self.assertRaises(r.RoutingError):
            self.routing.execute('release')
        # Held, not direct, until the watchdog's refresh arms the core again.
        self.assertIn('hold', self.record())
        self.assertTrue(self.routing.execute('refresh')['active'])
        self.now += r.HOLD_SECONDS + 1
        self.routing.execute('refresh')
        self.assertEqual([], self.blocks())
        self.assertNotIn('hold', self.record())
        self.assertTrue(self.record()['active'])

    def test_a_hold_that_could_not_be_cleared_stays_journaled_and_is_retried(self):
        for end in ('guard', 'disable'):
            with self.subTest(end=end):
                self.routing.execute('enable')
                self.routing.execute('hold')
                self.now += r.HOLD_SECONDS + 1
                self.refuse_loads(1)
                with self.assertRaises(r.RoutingError):
                    self.routing.guard_step() if end == 'guard' else self.routing.execute('disable')
                self.assertIn('hold', self.record())
                self.assertEqual('192.0.2.1', self.default(self.record()['fib'])['gateway'])
                self.assertIn('mihomo_sources_0', self.kernel.flushed_tables)
                self.assertTrue(self.routing.guard_step())
                self.assertEqual('', self.kernel.anchor)
                self.assertNotIn('hold', self.record())

    def test_a_guard_whose_helpers_are_gone_still_ends_the_hold(self):
        fib = self.routing.execute('enable')['fib']
        self.routing.execute('hold')
        self.now += r.HOLD_SECONDS + 1
        self.kernel.fail_add = True
        with self.assertRaises(r.RoutingError):
            self.routing.guard_step()
        self.assertEqual('', self.kernel.anchor)
        self.assertIsNone(self.default(fib))
        self.assertTrue(self.routing.guard_step(), 'nothing is left to end')

    def test_a_failed_stop_is_never_turned_into_a_hold_again(self):
        self.routing.execute('enable')
        self.routing.execute('hold')
        self.refuse_loads(1)
        with self.assertRaises(r.RoutingError):
            self.routing.execute('disable')
        self.routing.execute('refresh')
        self.assertEqual('', self.kernel.anchor)
        self.assertNotIn('hold', self.record())

    def test_many_direct_connections_do_not_keep_the_policy_waiting(self):
        count = 3000
        self.kernel.states = ''.join(
            flow(value, 'all tcp 203.0.113.9:443 <- 10.0.0.2:%d       ESTABLISHED:ESTABLISHED' % (10000 + value), 'vtnet1')
            for value in range(1, count + 1))
        run = self.routing.runner

        def slow(args, **options):
            if args[:3] == ['/sbin/pfctl', '-k', 'id']:
                self.now += 0.014
            return run(args, **options)
        self.routing.runner = slow
        started = self.now
        self.assertTrue(self.routing.execute('enable')['active'])
        self.assertLess(self.now - started, 15)
        self.assertLess(len(self.kernel.killed), count)
        # Later refreshes finish it, a few seconds each.
        for _ in range(30):
            blocks = self.kernel.states.split('all tcp ')[1:]
            gone = set(self.kernel.killed)
            self.kernel.states = ''.join('all tcp ' + block for block in blocks
                                         if block.split('id: ')[1][:16] + '/11223344' not in gone)
            before = self.now
            self.assertTrue(self.routing.execute('refresh')['active'])
            self.assertLess(self.now - before, 5)
            if 'settling' not in self.record():
                break
        self.assertEqual(count, len(set(self.kernel.killed)))
        self.assertNotIn('settling', self.record())

    def test_a_connection_that_cannot_be_dropped_never_costs_the_capture(self):
        self.kernel.states = flow(1, 'all udp 203.0.113.9:443 <- 10.0.0.2:40000       MULTIPLE:MULTIPLE', 'vtnet1')
        self.kernel.fail_kill = True
        self.assertTrue(self.routing.execute('enable')['active'])
        self.assertIn('settling', self.record())
        self.now += shared.SETTLE_SECONDS + 1
        self.routing.execute('refresh')
        self.assertNotIn('settling', self.record())

    def test_a_renewal_extends_a_hold_and_begins_none(self):
        self.routing.execute('enable')
        self.routing.execute('renew')
        self.assertNotIn('hold', self.record())
        self.routing.execute('hold')
        self.now += 50
        self.routing.execute('renew')
        self.now += 50
        self.assertFalse(self.routing.guard_step())
        self.now += r.HOLD_SECONDS
        self.routing.execute('renew')
        self.assertTrue(self.routing.guard_step())

    def test_an_exited_core_blocks_again_after_the_block_expired(self):
        self.settings['exit_block'] = True
        self.write_inputs()
        self.routing.execute('enable')
        self.routing.execute('hold')
        self.now += r.HOLD_SECONDS + 1
        self.assertTrue(self.routing.guard_step())
        fib = self.record()['fib']
        self.kernel.states = flow(1, 'all udp 203.0.113.9:443 <- 10.0.0.2:40000       MULTIPLE:MULTIPLE', 'vtnet1')
        self.assertTrue(self.routing.execute('hold')['held'])
        self.assert_nowhere(fib)
        # What it had opened directly meanwhile ends.
        self.assertEqual(['0000000000000001/11223344'], self.kernel.killed)

    def test_only_the_generated_block_rules_are_owned(self):
        self.routing.execute('enable')
        self.routing.execute('hold')
        for line in self.blocks():
            self.assertTrue(self.routing.owned_anchor_line(line), line)
            printed = line.replace(' port 53 ', ' port = domain ')
            self.assertTrue(self.routing.owned_anchor_line(printed), printed)
            self.assertFalse(self.routing.owned_anchor_line(line.replace('quick ', '')))
            self.assertFalse(self.routing.owned_anchor_line(line.replace('mihomo-routing-hold', 'other')))


class PlannedRestartTests(RecoveryCase):
    """The manager holds through every restart it makes itself."""

    CHANGED = SUBSCRIPTION.replace(b'port: 1080}', b'port: 1081}')

    def update(self, content=None, **options):
        self.system.events.clear()
        with mock.patch.object(m, 'fetch_subscription', return_value=content or self.CHANGED):
            return self.manager.update(**options)

    def refuse_reload(self):
        real = self.manager._proxy_api
        calls = []

        def api(method, path, *args, **options):
            if path.startswith('/configs'):
                calls.append(path)
                raise OSError('refused')
            return real(method, path, *args, **options)
        self.manager._proxy_api = api
        return calls

    def assert_never_direct(self):
        self.assertEqual([], self.system.direct, self.system.events)

    def test_an_update_reloads_the_running_core(self):
        for automatic in (False, True):
            with self.subTest(automatic=automatic):
                core = self.system.identity
                content = self.CHANGED + (b'# scheduled\n' if automatic else b'')
                with mock.patch.object(self.manager, '_proxy_api', return_value={}) as api:
                    self.assertTrue(self.update(content, automatic=automatic)['applied'])
                put = [call for call in api.call_args_list if call.args[0] == 'PUT' and '/configs' in call.args[1]]
                self.assertEqual(1, len(put))
                payload = yaml.safe_load(put[0].args[2]['payload'])
                self.assertEqual(1081, payload['proxies'][0]['port'])
                self.assertEqual(put[0].args[2]['payload'].encode(), self.manager.config_file.read_bytes())
                self.assertEqual(content, self.manager.source_file.read_bytes())
                self.assertEqual(core, self.system.identity)
                for event in ('stop', 'hold', 'dns-off', 'routing-disable', 'start-transparent'):
                    self.assertNotIn(event, self.system.events)
                status = self.status()
                self.assertTrue(status['running'] and status['routing_active'] and status['dns_active'], status)

    def test_a_refused_reload_restarts_the_core_behind_the_block(self):
        calls = self.refuse_reload()
        core = self.system.identity
        self.assertTrue(self.update()['applied'])
        self.assertEqual(['/configs?force=true'], calls)
        self.assertNotEqual(core, self.system.identity)
        events = self.system.events
        self.assertLess(events.index('hold'), events.index('dns-off'))
        self.assertLess(events.index('dns-off'), events.index('stop'))
        # Released only after Unbound forwards again.
        self.assertLess(events.index('dns-on'), events.index('release'))
        self.assert_never_direct()
        self.assertFalse(self.system.blocked)
        self.assertTrue(self.system.routing_active)

    def test_a_reload_that_loses_capture_restarts_the_core(self):
        real = self.system.routing

        def routing(action):
            real(action)
            if action == 'refresh':
                raise m.Error('The TUN is gone.')
        self.system.routing = routing
        core = self.system.identity
        self.assertTrue(self.update()['applied'])
        self.assertNotEqual(core, self.system.identity)
        self.assert_never_direct()

    def test_a_change_the_core_cannot_take_live_restarts_it(self):
        core = self.system.identity
        value = Path(self.temp.name) / 'post.json'
        value.write_text(json.dumps({'tun_mtu': 1400}))
        self.manager.dispatch('set-settings', str(value))
        self.assertNotEqual(core, self.system.identity)
        self.assertIn('hold', self.system.events)
        self.assert_never_direct()

    def test_a_dns_change_only_a_start_takes_up_gets_one(self):
        stored = self.status()
        stored['dns_active'] = False
        self.manager.status_file.write_text(json.dumps(stored))
        core = self.system.identity
        self.assertTrue(self.update()['applied'])
        self.assertNotEqual(core, self.system.identity)
        self.assertTrue(self.status()['dns_active'])

    def test_a_failed_update_rolls_back_behind_the_block(self):
        self.refuse_reload()
        self.system.fail_start = 1
        with self.assertRaises(m.Error):
            self.update()
        self.assertTrue(self.system.alive and self.system.routing_active)
        self.assertFalse(self.system.blocked)
        self.assert_never_direct()

    def test_a_restart_that_leaves_no_core_ends_the_block(self):
        self.refuse_reload()
        self.system.fail_start = 2
        with self.assertRaises(m.Error):
            self.update()
        self.assertFalse(self.system.alive)
        self.assertFalse(self.system.blocked)
        self.assertFalse(self.system.holding)

    def test_the_restart_button_and_a_wan_change_hold(self):
        for action in ('restart', 'wan-restart'):
            with self.subTest(action=action):
                self.system.events.clear()
                self.manager.dispatch(action)
                self.assertIn('hold', self.system.events)
                self.assertFalse(self.system.blocked)
                self.assertTrue(self.system.routing_active)
                self.assert_never_direct()

    def test_a_restart_that_first_restores_a_backup_holds(self):
        self.manager.backup_marker.write_bytes(b'something else\n')
        with mock.patch.object(self.manager, '_stored_backup', return_value=(True, 'other')), \
                mock.patch.object(self.manager, '_restore_for_start') as restore:
            restore.side_effect = lambda: self.system.events.append('restore')
            self.manager.dispatch('restart')
        events = self.system.events
        self.assertLess(events.index('hold'), events.index('stop'))
        self.assertLess(events.index('stop'), events.index('restore'))
        self.assertLess(events.index('restore'), events.index('release'))
        self.assertTrue(self.system.alive and self.system.routing_active)
        self.assert_never_direct()

    def test_a_long_restart_renews_its_hold_up_to_a_limit(self):
        others = set(threading.enumerate())
        with mock.patch.object(m, 'HOLD_RENEW_SECONDS', 0.001), mock.patch.object(m, 'HOLD_RENEWALS', 4):
            with self.manager.planned_restart(self.manager.settings()):
                deadline = time.monotonic() + 5
                while self.system.events.count('renew') < 4 and time.monotonic() < deadline:
                    time.sleep(0.005)
                time.sleep(0.05)
        self.assertEqual(4, self.system.events.count('renew'))
        self.assertLess(self.system.events.index('renew'), self.system.events.index('release'))
        self.assertEqual(set(), set(threading.enumerate()) - others)

    def test_an_updater_killed_after_the_reload_leaves_the_old_files(self):
        before = self.manager.config_file.read_bytes(), self.manager.source_file.read_bytes()

        class Killed(BaseException):
            pass

        def api(method, path, *args, **options):
            if path.startswith('/configs'):
                raise Killed
            return {}
        self.manager._proxy_api = api
        with self.assertRaises(Killed):
            self.update()
        self.assertEqual(before, (self.manager.config_file.read_bytes(), self.manager.source_file.read_bytes()))

    def test_an_explicit_stop_goes_direct(self):
        for action in ('stop', 'suspend', 'remove'):
            with self.subTest(action=action):
                self.manager.dispatch('start')
                self.system.events.clear()
                self.manager.dispatch(action)
                self.assertNotIn('hold', self.system.events)
                self.assertFalse(self.system.blocked or self.system.routing_active)

    def test_a_firewall_that_cannot_block_does_not_stop_the_restart(self):
        self.system.fail_hold = True
        self.manager.dispatch('restart')
        self.assertTrue(self.system.alive and self.system.routing_active)
        self.assertFalse(self.system.holding)


class ExitTests(RecoveryCase):
    def allow(self, value):
        path = Path(self.temp.name) / 'post.json'
        path.write_text(json.dumps({'exit_block': value}))
        core = self.system.identity
        self.manager.dispatch('set-settings', str(path))
        self.assertEqual(core, self.system.identity, 'the switch alone restarts nothing')

    def test_an_exit_goes_direct_by_default(self):
        self.crash()
        self.tick()
        self.assertFalse(self.system.blocked)
        self.assertFalse(self.status()['capture_blocked'])

    def test_an_exit_stays_blocked_when_asked_and_until_the_core_is_back(self):
        self.allow(True)
        self.crash()
        self.tick()
        self.assertTrue(self.system.blocked)
        status = self.status()
        self.assertTrue(status['capture_blocked'])
        self.assertIn(m.BLOCKED_NOTE, status['error'])
        self.assertNotIn('routing were restored', status['error'])
        self.tick(5)
        self.assertTrue(self.system.blocked)
        self.tick(10)
        self.assertTrue(self.system.alive and self.system.routing_active)
        self.assertFalse(self.system.blocked)
        self.assertFalse(self.status()['capture_blocked'])
        self.assert_direct_never()

    def assert_direct_never(self):
        self.assertEqual([], self.system.direct)

    def test_a_restart_that_fails_stays_blocked_when_asked(self):
        self.allow(True)
        self.crash()
        self.tick()
        self.system.fail_start = 1
        self.tick(10)
        self.assertFalse(self.system.alive)
        self.assertTrue(self.system.blocked)
        self.assert_direct_never()

    def test_an_exit_stays_blocked_while_the_backup_needs_repair(self):
        self.allow(True)
        self.crash()
        with mock.patch.object(self.manager, '_guard_backup', side_effect=m.Error('checksum')):
            self.tick()
            self.tick()
        self.assertTrue(self.system.blocked)
        self.assert_direct_never()

    def test_a_block_another_process_ended_is_not_taken_for_ones_own(self):
        self.allow(True)
        self.crash()
        self.tick()
        self.assertTrue(self.system.holding)
        # Another process started the core and released the block.
        self.system.start(self.manager.config_file, True)
        self.system.routing('enable')
        self.tick()
        self.assertFalse(self.system.holding)

    def test_a_deadline_that_passed_blocks_nothing(self):
        for until in (0, time.monotonic() - 1, time.monotonic() + 1e6):
            m.atomic_write(self.manager.state / 'routing-state.json',
                           json.dumps({'active': False, 'hold': {'until': until, 'dns': True}}).encode())
            self.assertFalse(self.manager.capture_blocked())

    def test_switching_off_or_stopping_ends_the_block(self):
        for end in ('switch', 'stop'):
            with self.subTest(end=end):
                self.manager.dispatch('start')
                self.allow(True)
                self.crash()
                self.tick()
                self.assertTrue(self.system.blocked)
                if end == 'switch':
                    self.allow(False)
                    self.tick(1)
                else:
                    self.manager.dispatch('stop')
                self.assertFalse(self.system.blocked)

    def test_the_page_offers_the_switch_and_the_controller_reads_it_strictly(self):
        mvc = SOURCE / 'usr/local/opnsense/mvc/app'
        page = (mvc / 'views/OPNsense/Mihomo/index.volt').read_text()
        controller = (mvc / 'controllers/OPNsense/Mihomo/Api/SettingsController.php').read_text()
        self.assertIn('<input type="checkbox" id="exit_block">', page)
        self.assertIn("exit_block: $('#exit_block').is(':checked') ? 1 : 0", page)
        self.assertIn("$('#exit_block').prop('checked', s.exit_block === true)", page)
        # Absent from a post, the stored choice stays.
        self.assertIn("if (isset($given['exit_block']))", controller)

    def test_the_switch_must_be_boolean(self):
        with self.assertRaises(m.Error):
            self.manager.check_settings(dict(self.manager.settings(), exit_block='yes'))


if __name__ == '__main__':
    unittest.main()
