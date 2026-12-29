"""Refresh the subscription on a period the administrator chooses, and only when asked to."""
import copy
import json
from pathlib import Path
import re
import shutil
import subprocess
import tempfile
import unittest
from unittest import mock
from xml.etree import ElementTree

from test_mihomo import FakeSystem, SUBSCRIPTION, m
from test_backup import Store
from test_core_recovery import RecoveryCase

ROOT = Path(__file__).resolve().parents[1]
SOURCE = ROOT / 'src/usr/local/opnsense'
VIEW = SOURCE / 'mvc/app/views/OPNsense/Mihomo/index.volt'
SETTINGS = SOURCE / 'mvc/app/controllers/OPNsense/Mihomo/Api/SettingsController.php'
BACKUP_MODEL = SOURCE / 'mvc/app/models/OPNsense/Mihomo/Backup.xml'
ACTIONS = SOURCE / 'service/conf/actions.d/actions_mihomo.conf'
HOUR = 3600
WORKER = ['/usr/local/bin/python3', m.SCRIPT, 'sub-update']
# The schedule's own, which keeps a core running whose subscription has not changed.
SCHEDULED = WORKER + ['auto']


class Worker:
    """The detached sub-update process, as the watchdog sees it."""

    def __init__(self, pid):
        self.pid = pid
        self.finished = False

    def poll(self):
        return 0 if self.finished else None


class ScheduleCase(RecoveryCase):
    def setUp(self):
        super().setUp()
        self.now = 1_800_000_000.0
        self.manager.wall = lambda: self.now
        self.spawned = []
        self.queued = False
        self.system.process_running = lambda path, executable, arguments: self.queued
        patcher = mock.patch.object(m.subprocess, 'Popen', side_effect=self.spawn)
        patcher.start()
        self.addCleanup(patcher.stop)
        self.manager.write_settings(dict(self.manager.settings(), subscription_url='https://provider.invalid/sub'))
        # The core has been up for longer than the schedule waits after a start.
        self.tick()
        self.clock.now += m.AUTO_UPDATE_SETTLE

    def spawn(self, arguments, **options):
        worker = Worker(7000 + len(self.spawned))
        self.spawned.append((arguments, worker))
        return worker

    def schedule(self, enabled=True, hours=6):
        self.manager.write_settings(dict(self.manager.settings(), sub_auto_update=enabled, sub_update_hours=hours))

    def wait(self, seconds):
        """Let wall time pass, then run one watchdog tick."""
        self.now += seconds
        return self.tick(seconds)

    def finish(self):
        for _, worker in self.spawned:
            worker.finished = True

    def sub_log(self):
        path = self.manager.path('/var/log/mihomo_sub.log')
        return path.read_text() if path.exists() else ''


class DefaultTests(ScheduleCase):
    def test_a_new_installation_never_refreshes_on_its_own(self):
        settings = self.manager.settings()
        self.assertIsNot(True, settings.get('sub_auto_update'))
        for _ in range(4):
            self.wait(400 * HOUR)
        self.assertEqual([], self.spawned)

    def test_an_upgrade_from_a_release_without_the_setting_stays_off(self):
        settings = self.manager.settings()
        settings.pop('sub_auto_update', None)
        settings.pop('sub_update_hours', None)
        self.manager.write_settings(settings)
        self.manager.initialize(True)
        self.assertNotIn('sub_auto_update', self.manager.settings())
        for _ in range(4):
            self.wait(400 * HOUR)
        self.assertEqual([], self.spawned)

    def test_a_period_stored_without_the_switch_does_nothing(self):
        self.schedule(False, 1)
        for _ in range(4):
            self.wait(5 * HOUR)
        self.assertEqual([], self.spawned)


class PeriodValidationTests(ScheduleCase):
    def test_the_period_is_whole_hours_between_one_and_thirty_days(self):
        self.assertEqual((1, 720), m.SUB_UPDATE_HOURS)
        self.assertEqual(24, m.SUB_UPDATE_HOURS_DEFAULT)
        for hours in (1, 24, 720):
            with self.subTest(hours=hours):
                self.schedule(True, hours)
                self.assertEqual(hours, self.manager.settings()['sub_update_hours'])
        before = self.manager.settings_file.read_bytes()
        for hours in (0, -1, 721, 1.5, '6', True, None, [6]):
            with self.subTest(hours=hours):
                with self.assertRaisesRegex(m.Error, 'between 1 and 720 hours'):
                    self.schedule(True, hours)
        self.assertEqual(before, self.manager.settings_file.read_bytes())

    def test_the_switch_is_a_boolean(self):
        for value in (1, 'on', None):
            with self.subTest(value=value):
                with self.assertRaises(m.Error):
                    self.manager.write_settings(dict(self.manager.settings(), sub_auto_update=value))

    def test_the_switch_without_a_stored_period_uses_the_default(self):
        self.manager.write_settings(dict(self.manager.settings(), sub_auto_update=True))
        self.wait(5)
        self.assertEqual(1, len(self.spawned))
        self.finish()
        self.wait(m.SUB_UPDATE_HOURS_DEFAULT * HOUR - 60)
        self.assertEqual(1, len(self.spawned))
        self.wait(60)
        self.assertEqual(2, len(self.spawned))


class ScheduleTests(ScheduleCase):
    def test_it_queues_its_worker_once_per_period(self):
        self.schedule(True, 6)
        self.wait(5)
        # Nothing was ever fetched under the schedule, so the first is due.
        self.assertEqual([SCHEDULED], [arguments for arguments, _ in self.spawned])
        self.assertEqual(str(self.spawned[0][1].pid), self.manager.path('/var/run/mihomo-update.pid').read_text())
        self.assertIn('every 6 hours', self.sub_log())
        self.finish()
        for _ in range(10):
            self.wait(0.5 * HOUR)
        self.assertEqual(1, len(self.spawned), 'refreshed again inside the period')
        self.wait(HOUR)
        self.assertEqual(2, len(self.spawned))
        self.finish()
        self.wait(6 * HOUR - 30)
        self.assertEqual(2, len(self.spawned))
        self.wait(30)
        self.assertEqual(3, len(self.spawned))

    def test_the_manual_path_queues_the_same_worker(self):
        actions = ACTIONS.read_text()
        self.assertIn('[sub-update]\ncommand:/usr/local/bin/python3 /usr/local/opnsense/scripts/mihomo/mihomo.py '
                      '--json queue-update\n', actions)
        self.assertEqual({'queued': True}, self.manager.dispatch('queue-update'))
        self.assertEqual([WORKER], [arguments for arguments, _ in self.spawned])

    def test_turning_it_off_stops_the_schedule(self):
        self.schedule(True, 1)
        self.wait(5)
        self.finish()
        self.schedule(False, 1)
        for _ in range(4):
            self.wait(3 * HOUR)
        self.assertEqual(1, len(self.spawned))

    def test_an_update_from_any_other_source_restarts_the_period(self):
        # The button, the CLI and a cron job the administrator made all end in
        # update(); the schedule never adds a second fetch beside theirs.
        self.schedule(True, 6)
        self.wait(5)
        self.finish()
        self.wait(5 * HOUR)
        with mock.patch.object(m, 'fetch_subscription', return_value=SUBSCRIPTION):
            self.manager.update()
        self.wait(5 * HOUR)
        self.assertEqual(1, len(self.spawned), 'fetched beside an update made an hour ago')
        self.wait(HOUR)
        self.assertEqual(2, len(self.spawned))

    def test_a_cron_job_faster_than_the_period_leaves_the_schedule_nothing_to_do(self):
        self.schedule(True, 6)
        self.wait(5)
        self.finish()
        for _ in range(12):
            self.now += 2 * HOUR
            with mock.patch.object(m, 'fetch_subscription', return_value=SUBSCRIPTION):
                self.manager.update()
            self.tick()
        self.assertEqual(1, len(self.spawned))

    def test_a_failed_download_keeps_the_last_good_configuration_and_waits_a_period(self):
        self.schedule(True, 6)
        self.wait(5)
        self.finish()
        before = {path: path.read_bytes() for path in (self.manager.config_file, self.manager.source_file)}
        self.now += 7 * HOUR
        for failure in (m.Error('HTTP 403'), None):
            with self.subTest(failure=failure):
                fetched = mock.patch.object(m, 'fetch_subscription', side_effect=failure,
                                            return_value=b'rules: [not, a, subscription')
                with fetched, self.assertRaises(m.Error):
                    self.manager.update()
                self.assertEqual(before, {path: path.read_bytes() for path in before})
                self.assertTrue(self.system.alive)
        self.assertEqual('failed', json.loads(self.manager.path('/var/run/mihomo-update.json').read_text())['status'])
        # The failure is not retried every tick: the next attempt is a period away.
        for _ in range(5):
            self.wait(HOUR)
        self.assertEqual(1, len(self.spawned))
        self.wait(HOUR)
        self.assertEqual(2, len(self.spawned))

    def test_a_worker_that_is_still_fetching_is_not_joined_by_a_second(self):
        self.schedule(True, 1)
        self.wait(5)
        for _ in range(4):
            self.wait(2 * HOUR)
        self.assertEqual(1, len(self.spawned))
        self.finish()
        self.wait(5)
        self.assertEqual(2, len(self.spawned))

    def test_an_update_queued_elsewhere_is_left_alone_without_failing_the_tick(self):
        self.schedule(True, 1)
        self.queued = True
        status = self.wait(5)
        self.assertEqual([], self.spawned)
        self.assertTrue(status['running'])
        self.queued = False
        # That update counts as this period's.
        self.wait(0.5 * HOUR)
        self.assertEqual([], self.spawned)
        self.wait(0.5 * HOUR)
        self.assertEqual(1, len(self.spawned))

    def test_a_worker_that_cannot_be_started_does_not_fail_the_tick_or_spin(self):
        self.schedule(True, 1)
        with mock.patch.object(m.subprocess, 'Popen', side_effect=OSError('fork failed')):
            status = self.wait(5)
            self.assertTrue(status['running'])
            self.wait(5)
        self.wait(5)
        self.assertEqual([], self.spawned)
        self.wait(HOUR)
        self.assertEqual(1, len(self.spawned))

    def test_nothing_is_fetched_while_the_core_is_down(self):
        self.schedule(True, 1)
        self.manager.dispatch('stop')
        for _ in range(3):
            self.wait(2 * HOUR)
        self.assertEqual([], self.spawned)

    def test_a_clock_correction_after_an_update_does_not_fetch_again(self):
        self.schedule(True, 6)
        self.wait(5)
        self.finish()
        for step in (-2, -HOUR, 2 * HOUR):
            self.now += step
            self.tick()
        self.assertEqual(1, len(self.spawned))

    def test_nothing_is_fetched_right_after_the_core_starts(self):
        self.schedule(True, 1)
        # The watchdog sees the core down, as it does after a crash; after a
        # Stop and Start it is a new process, which has seen nothing yet.
        self.manager.dispatch('stop')
        self.wait(5)
        self.manager.dispatch('start')
        self.wait(5)
        self.wait(m.AUTO_UPDATE_SETTLE - 10)
        self.assertEqual([], self.spawned)
        self.wait(10)
        self.assertEqual(1, len(self.spawned))

    def test_nothing_is_fetched_without_a_subscription_url(self):
        self.manager.write_settings(dict(self.manager.settings(), subscription_url=''))
        self.schedule(True, 1)
        for _ in range(3):
            self.wait(2 * HOUR)
        self.assertEqual([], self.spawned)

    def test_an_attempt_that_cannot_be_recorded_fetches_nothing_and_says_so_once(self):
        self.schedule(True, 1)
        self.manager.update_attempt_file.mkdir()
        for _ in range(3):
            status = self.wait(5)
        self.assertTrue(status['running'])
        self.assertEqual([], self.spawned)
        self.assertEqual(1, self.sub_log().count(m.AUTO_UPDATE_STAMP_LOG))

    def test_a_clock_set_back_does_not_hold_the_schedule_forever(self):
        self.schedule(True, 6)
        self.wait(5)
        self.finish()
        self.now -= 90 * 24 * HOUR
        self.tick()
        self.assertEqual(2, len(self.spawned))
        self.finish()
        self.wait(HOUR)
        self.assertEqual(2, len(self.spawned))

    def test_the_period_survives_a_reboot(self):
        self.schedule(True, 6)
        self.wait(5)
        self.finish()
        shutil.rmtree(self.manager.path('/var/run'))
        self.manager.path('/var/run').mkdir()
        restarted = m.Manager(Path(self.temp.name), self.system)
        restarted.clock, restarted.wall = self.clock, lambda: self.now
        self.now += HOUR
        with restarted.lock(blocking=False):
            restarted.watchdog_tick()
        self.assertEqual(1, len(self.spawned), 'a reboot fetched again inside the period')


class UnchangedSubscriptionTests(ScheduleCase):
    """A scheduled refresh that downloads what is already in use leaves the core and its connections alone."""

    def update(self, content=SUBSCRIPTION, **options):
        self.system.events.clear()
        with mock.patch.object(m, 'fetch_subscription', return_value=content):
            return self.manager.update(**options)

    def test_a_scheduled_refresh_of_an_unchanged_subscription_does_not_restart_the_core(self):
        before = {path: (path.read_bytes(), path.stat().st_mtime_ns)
                  for path in (self.manager.config_file, self.manager.source_file)}
        core = self.system.identity
        result = self.update(automatic=True)
        self.assertEqual({'applied': False, 'unchanged': True}, result)
        self.assertEqual([], [event for event in self.system.events
                              if event in ('stop', 'validate', 'start-transparent', 'start-proxy', 'dns-off')])
        self.assertTrue(self.system.alive)
        self.assertEqual(core, self.system.identity)
        self.assertEqual(before, {path: (path.read_bytes(), path.stat().st_mtime_ns) for path in before})
        self.assertEqual('completed', json.loads(self.manager.path('/var/run/mihomo-update.json').read_text())['status'])
        self.assertIn(m.AUTO_UPDATE_UNCHANGED_LOG, self.sub_log())
        # It still counts as this period's attempt.
        self.assertEqual(int(self.now), self.manager.last_update_attempt())

    def test_a_scheduled_refresh_of_a_changed_subscription_is_applied(self):
        changed = SUBSCRIPTION + b'# one more line\n'
        result = self.update(changed, automatic=True)
        self.assertTrue(result['applied'])
        self.assertIn('stop', self.system.events)
        self.assertIn('start-transparent', self.system.events)
        self.assertEqual(changed, self.manager.source_file.read_bytes())
        self.assertNotIn(m.AUTO_UPDATE_UNCHANGED_LOG, self.sub_log())

    def test_a_manual_update_of_an_unchanged_subscription_is_applied_as_before(self):
        result = self.update()
        self.assertTrue(result['applied'])
        self.assertIn('stop', self.system.events)
        self.assertIn('start-transparent', self.system.events)

    def test_an_unchanged_subscription_is_applied_while_no_core_runs(self):
        # Nothing is restarted then, so there is nothing to spare.
        self.manager.dispatch('stop')
        self.assertTrue(self.update(automatic=True)['applied'])

    def test_a_scheduled_download_that_is_invalid_is_refused_as_a_manual_one_is(self):
        with self.assertRaises(m.Error):
            self.update(b'rules: [not, a, subscription', automatic=True)
        self.assertEqual(SUBSCRIPTION, self.manager.source_file.read_bytes())

    def test_the_button_refuses_while_the_scheduled_worker_runs_and_the_other_way_round(self):
        for running in (WORKER, SCHEDULED):
            with self.subTest(running=running):
                self.system.process_running = lambda path, executable, arguments: arguments == running
                with self.assertRaisesRegex(m.Error, 'already queued or running'):
                    self.manager.queue_update()
                with self.assertRaisesRegex(m.Error, 'already queued or running'):
                    self.manager.queue_update(automatic=True)
        self.assertEqual([], self.spawned)

    def test_the_worker_tells_the_manager_that_the_schedule_started_it(self):
        for argv, expected in ((['sub-update', 'auto'], True), (['sub-update'], False)):
            with self.subTest(argv=argv):
                manager = mock.Mock()
                manager.update.return_value = {}
                with mock.patch.object(m, 'Manager', return_value=manager), \
                        mock.patch.object(m.os, 'geteuid', return_value=0), \
                        mock.patch.object(m.sys, 'argv', ['mihomo.py'] + argv), \
                        mock.patch('builtins.print'):
                    self.assertEqual(0, m.main())
                manager.update.assert_called_once_with(automatic=expected)


class NoScheduledJobTests(ScheduleCase):
    """The schedule lives in the plugin's own watchdog, so there is no job to leave behind."""

    def cron(self):
        return self.manager.path('/conf/config.xml').read_bytes() if self.manager.path('/conf/config.xml').exists() else None

    def save(self, **given):
        with tempfile.NamedTemporaryFile('w', suffix='.json', delete=False) as staged:
            json.dump(given, staged)
        self.addCleanup(Path(staged.name).unlink)
        return self.manager.dispatch('set-settings', staged.name)

    def test_saving_the_schedule_alone_does_not_restart_the_core_or_write_cron(self):
        before = self.cron()
        runs = []
        self.system.run = lambda *arguments, **options: runs.append(arguments)
        self.system.events.clear()
        result = self.save(sub_auto_update=True, sub_update_hours=12)
        self.assertEqual(12, self.manager.settings()['sub_update_hours'])
        self.assertIs(True, self.manager.settings()['sub_auto_update'])
        self.assertEqual({'applied': False, 'scheduled': True}, {key: result[key] for key in ('applied', 'scheduled')})
        for event in ('stop', 'validate', 'start-transparent', 'start-proxy', 'dns-off'):
            self.assertNotIn(event, self.system.events)
        self.assertTrue(self.system.alive)
        self.assertEqual([], runs)
        self.assertEqual(before, self.cron())
        result = self.save(sub_auto_update=False, sub_update_hours=12)
        self.assertIs(False, result['scheduled'])
        self.assertNotIn('stop', self.system.events)

    def test_a_save_that_changes_anything_else_is_applied_as_before(self):
        self.system.events.clear()
        self.save(sub_auto_update=True, sub_update_hours=12, mixed_port=7999)
        self.assertIn('validate', self.system.events)
        self.assertIn('stop', self.system.events)
        self.assertEqual(7999, self.manager.settings()['mixed_port'])
        self.assertIs(True, self.manager.settings()['sub_auto_update'])

    def test_a_save_that_changes_nothing_is_applied_as_before(self):
        self.save(sub_auto_update=True, sub_update_hours=12)
        self.system.events.clear()
        self.save(sub_auto_update=True, sub_update_hours=12)
        self.assertIn('validate', self.system.events)

    def test_the_first_save_after_an_upgrade_that_changes_nothing_is_applied_as_before(self):
        # Nothing stored, and the page posts "off" with the default period.
        self.assertNotIn('sub_auto_update', self.manager.settings())
        self.system.events.clear()
        result = self.save(sub_auto_update=False, sub_update_hours=24)
        self.assertIn('validate', self.system.events)
        self.assertTrue(result['applied'])

    def test_a_save_from_a_page_without_the_fields_keeps_the_stored_schedule(self):
        self.save(sub_auto_update=True, sub_update_hours=12)
        self.save(device='router-b')
        settings = self.manager.settings()
        self.assertEqual((True, 12), (settings['sub_auto_update'], settings['sub_update_hours']))

    def test_an_invalid_period_is_refused_by_name_and_nothing_is_stored(self):
        before = self.manager.settings_file.read_bytes()
        for hours in (0, 721, '12', 'soon'):
            with self.subTest(hours=hours):
                with self.assertRaisesRegex(m.Error, 'between 1 and 720 hours'):
                    self.save(sub_auto_update=True, sub_update_hours=hours)
        self.assertEqual(before, self.manager.settings_file.read_bytes())

    def test_stop_and_remove_end_the_watchdog_that_carries_the_schedule(self):
        self.schedule(True, 1)
        for action in ('stop', 'remove'):
            with self.subTest(action=action):
                stopped = []
                self.system.stop_watch = lambda: stopped.append(True)
                self.manager.dispatch(action)
                self.assertEqual([True], stopped)
                self.manager.dispatch('start')

    def test_removal_still_takes_only_the_cron_items_it_always_took(self):
        helper = (SOURCE / 'scripts/mihomo/setup_unbound.php').read_text()
        self.assertIn("in_array($command, ['mihomo sub-update', 'mihomolocal update', 'mihomolocal repair',\n"
                      "        '/usr/bin/mihomo_sub', '/usr/local/etc/mihomo/sub/sub.sh'], true)", helper)
        manager = (SOURCE / 'scripts/mihomo/mihomo.py').read_text()
        # The schedule adds no caller of the cron helper or of cron itself.
        self.assertEqual(2, manager.count('"cron", "restart"') + manager.count("'cron', 'restart'"))


class BackupTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory(prefix='mihomo-schedule-')
        self.addCleanup(self.temp.cleanup)
        self.system, self.store = FakeSystem(), Store()
        self.manager = m.Manager(Path(self.temp.name), self.system, self.store, lambda *arguments: {'proxies': {}})
        self.system.state = self.manager.state
        m.atomic_write(self.manager.path('/conf/config.xml'),
                       b'<opnsense><system><uuid>system-A</uuid><hostname>router</hostname>'
                       b'<domain>test.invalid</domain></system></opnsense>')
        self.manager.initialize()
        self.manager.apply(SUBSCRIPTION)

    def restore(self, **fields):
        stored = dict(copy.deepcopy(self.older), **fields)
        stored['checksum'] = self.manager._backup_checksum(stored)
        self.store.value = stored
        return self.manager.restore_backup(force=True)

    def test_the_schedule_roundtrips_and_an_older_backup_keeps_the_current_one(self):
        self.assertTrue(self.manager.mirror_backup()['ok'])
        # Never stored, so never mirrored.
        self.assertNotIn('sub_auto_update', self.store.value)
        self.assertNotIn('sub_update_hours', self.store.value)
        self.older = copy.deepcopy(self.store.value)
        self.manager.write_settings(dict(self.manager.settings(), sub_auto_update=True, sub_update_hours=12))
        self.assertTrue(self.manager.mirror_backup()['ok'])
        self.assertEqual(('true', '12'), (self.store.value['sub_auto_update'], self.store.value['sub_update_hours']))
        shutil.rmtree(self.manager.state)
        self.assertTrue(self.manager.restore_backup()['restored'])
        settings = self.manager.settings()
        self.assertEqual((True, 12), (settings['sub_auto_update'], settings['sub_update_hours']))
        # A backup taken before the setting existed keeps what the box has.
        self.store.value = copy.deepcopy(self.older)
        self.assertTrue(self.manager.restore_backup(force=True)['restored'])
        settings = self.manager.settings()
        self.assertEqual((True, 12), (settings['sub_auto_update'], settings['sub_update_hours']))
        # On an empty box it restores to off.
        shutil.rmtree(self.manager.state)
        self.store.value = copy.deepcopy(self.older)
        self.assertTrue(self.manager.restore_backup()['restored'])
        self.assertNotIn('sub_auto_update', self.manager.settings())
        # The XML boolean form is read too.
        self.assertTrue(self.restore(sub_auto_update='1', sub_update_hours='48')['restored'])
        settings = self.manager.settings()
        self.assertEqual((True, 48), (settings['sub_auto_update'], settings['sub_update_hours']))

    def test_a_backup_with_an_invalid_schedule_is_refused_as_a_whole(self):
        self.assertTrue(self.manager.mirror_backup()['ok'])
        self.older = copy.deepcopy(self.store.value)
        before = self.manager.settings_file.read_bytes()
        for fields in ({'sub_auto_update': json.dumps('yes')}, {'sub_update_hours': '0'},
                       {'sub_update_hours': '721'}, {'sub_update_hours': json.dumps('12')},
                       {'sub_update_hours': 'true'}):
            with self.subTest(fields=fields):
                with self.assertRaises(m.Error):
                    self.restore(**fields)
                self.assertEqual(before, self.manager.settings_file.read_bytes())

    def test_the_backup_model_carries_both_fields(self):
        model = ElementTree.parse(BACKUP_MODEL)
        for field in ('sub_auto_update', 'sub_update_hours'):
            self.assertIn(field, m.BACKUP_KEYS)
            self.assertEqual('TextField', model.find('./items/' + field).get('type'))


class PageTests(unittest.TestCase):
    def setUp(self):
        self.view = VIEW.read_text()
        self.settings = SETTINGS.read_text()

    def block(self):
        return re.search(r"\n( +if \(isset\(\$given\['sub_auto_update'\]\)\) \{\n.*?\n +\}\n"
                         r" +if \(isset\(\$given\['sub_update_hours'\]\)\) \{\n.*?\n +\}\n)", self.settings, re.S).group(1)

    def test_the_controller_forwards_the_schedule_only_when_the_post_carries_it(self):
        # A flag is always posted, as false when missing, which would switch
        # the schedule off on any partial API submission.
        self.assertNotIn('sub_auto_update', re.search(r'FLAGS = \[(.*?)\];', self.settings, re.S).group(1))
        self.assertNotIn('sub_update_hours', re.search(r'NUMBERS = \[(.*?)\];', self.settings, re.S).group(1))
        self.assertIsNotNone(self.block())
        manager = (SOURCE / 'scripts/mihomo/mihomo.py').read_text()
        keys = manager.split('if action == "set-settings":', 1)[1].split('if key in value', 1)[0]
        self.assertIn("'sub_auto_update'", keys)
        self.assertIn("'sub_update_hours'", keys)

    def test_the_controller_reads_the_switch_strictly_and_the_period_as_a_number(self):
        php = shutil.which('php')
        if not php:
            self.skipTest('PHP is verified separately on FreeBSD.')
        script = '$payload = []; $given = json_decode($argv[1], true);\n' + self.block() + 'echo json_encode($payload);'
        for given, expected in (({'sub_auto_update': 1, 'sub_update_hours': '12'},
                                 {'sub_auto_update': True, 'sub_update_hours': 12}),
                                ({'sub_auto_update': 'true', 'sub_update_hours': 6},
                                 {'sub_auto_update': True, 'sub_update_hours': 6}),
                                ({'sub_auto_update': 0, 'sub_update_hours': ' 720 '},
                                 {'sub_auto_update': False, 'sub_update_hours': 720}),
                                ({'sub_auto_update': 'false'}, {'sub_auto_update': False}),
                                # An empty box is the default period, not zero.
                                ({'sub_update_hours': ''}, {'sub_update_hours': m.SUB_UPDATE_HOURS_DEFAULT}),
                                # Neither a boolean nor a number: the backend refuses what arrives unchanged.
                                ({'sub_auto_update': 'maybe'}, {'sub_auto_update': 'maybe'}),
                                ({'sub_update_hours': '1.5'}, {'sub_update_hours': '1.5'}),
                                ({'sub_update_hours': '-3'}, {'sub_update_hours': '-3'}),
                                ({'sub_update_hours': 'soon'}, {'sub_update_hours': 'soon'}),
                                ({'sub_update_hours': True}, {'sub_update_hours': True}),
                                # Absent, or null, keeps whatever is stored.
                                ({}, []), ({'sub_auto_update': None, 'sub_update_hours': None}, [])):
            with self.subTest(given=given):
                result = subprocess.run([php, '-r', script, json.dumps(given)], capture_output=True, check=True)
                self.assertEqual(expected, json.loads(result.stdout))

    def test_the_form_shows_loads_and_saves_both_beside_the_subscription(self):
        rows = [self.view.index(marker) for marker in
                ('id="subscription_url"', 'id="sub_auto_update"', 'id="sub_update_hours"', 'id="mihomo-save"')]
        self.assertEqual(sorted(rows), rows)
        self.assertIn('<input type="checkbox" id="sub_auto_update">', self.view)
        self.assertIn('<input type="number" class="form-control" id="sub_update_hours" min="1" max="720" step="1" '
                      'placeholder="24">', self.view)
        self.assertIn("{{ lang._('Automatic subscription update') }}", self.view)
        self.assertIn("{{ lang._('Update interval (hours)') }}", self.view)
        self.assertIn("$('#sub_auto_update').prop('checked', s.sub_auto_update === true);", self.view)
        self.assertIn("$('#sub_update_hours').val(s.sub_update_hours === undefined || s.sub_update_hours === null "
                      "? '' : s.sub_update_hours);", self.view)
        self.assertIn("sub_auto_update: $('#sub_auto_update').is(':checked') ? 1 : 0,", self.view)
        self.assertIn("sub_update_hours: $('#sub_update_hours')[0].validity.badInput ? 'invalid' "
                      ": $('#sub_update_hours').val(),", self.view)

    def test_the_help_no_longer_sends_the_administrator_to_the_cron_page(self):
        self.assertNotIn('Schedule recurring updates in System', self.view)
        self.assertIn('data-for="help_for_sub_auto_update"', self.view)
        self.assertIn('data-for="help_for_sub_update_hours"', self.view)


if __name__ == '__main__':
    unittest.main()
