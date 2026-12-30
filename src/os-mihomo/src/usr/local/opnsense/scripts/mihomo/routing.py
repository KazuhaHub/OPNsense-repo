#!/usr/local/bin/python3
"""Apply Mihomo configuration to the shared TUN routing state machine."""

import argparse
import fcntl
import json
import os
from pathlib import Path
import re
import subprocess
import sys
import time

import yaml
from tun_policy_routing import (
    DETAIL, DEVICE_LIMIT, HOLD_SECONDS, IFNAME, LIMIT, MAX_CONFIG, MAX_STATES,
    RESERVE_ATTEMPTS, RESERVE_BACKOFF, ROUTE_LIMIT, RouteControlError,
    RoutingError, TunPolicyRouting, capture_states as shared_capture_states,
    failure, network, normalize_context as shared_normalize_context,
    parse_routes, route_identity, route_key, route_semantic, source_networks,
    state_tuple,
)
from dns_probe import HEALTH_FILE, core_identity, redirect_allowed
from dns_scope import DNS_LISTEN, DNS_PORT, effective_dns_scope
from process_owner import OwnershipError, REDIRECT_LISTENER, REDIRECT_PORT, core_group


STATE = '/var/db/os-mihomo'
TUN = 'tun_mihomo'
ANCHOR = 'mihomo'
LABEL = 'mihomo-routing'
# OPNsense interface identifiers such as lan, wan and optN.
INTERFACE_ID = re.compile(r'[A-Za-z][A-Za-z0-9_]{0,31}')


def capture_scope(settings, context):
    """Keep only the interfaces the operator chose to capture from.

    An empty selection keeps today's behaviour: every interface that is not
    WAN-like. A selection narrows the candidates before the shared policy sees
    them, so WAN-like interfaces, the TUN and loopback stay excluded whatever
    is listed, and a listed interface that is missing or disabled simply
    contributes nothing. Router addresses and native routes, which keep traffic
    to every local network off the TUN, are not part of what is narrowed, and
    neither is the TUN's own entry: the policy never captures it, and needs its
    networks to keep the TUN's address out of the router's own.
    """
    selected = settings.get('capture_interfaces') or []
    if (not isinstance(selected, list) or len(selected) > DEVICE_LIMIT
            or not all(isinstance(name, str) and INTERFACE_ID.fullmatch(name) for name in selected)):
        raise RoutingError('The capture interface selection is invalid.')
    if not selected or not isinstance(context, dict) or not isinstance(context.get('interfaces'), list):
        return context
    return dict(context, interfaces=[item for item in context['interfaces']
                                     if isinstance(item, dict)
                                     and (item.get('name') in selected or item.get('device') == TUN)])


def normalize_context(context):
    return shared_normalize_context(context, TUN)


def capture_states(text, fib):
    return shared_capture_states(text, fib, TUN)


class Routing(TunPolicyRouting):
    STATE = STATE
    TUN = TUN
    ANCHOR = ANCHOR
    LABEL = LABEL
    PF_PREFIX = 'mihomo'
    NATIVE_PYTHON = '/usr/local/bin/python3'
    NATIVE_HELPER = '/usr/local/opnsense/scripts/mihomo/native_route.py'
    ROUTING_LOCK = '/var/run/mihomo-routing.lock'
    TCP_REDIRECT = True
    DNS_REDIRECT = True
    HOLD = True
    GUARD_LOCK = '/var/run/mihomo-hold.lock'
    # The manager stamps the DNS verdict with the system-wide monotonic clock.
    clock = staticmethod(time.monotonic)

    def core_alive(self):
        try:
            return core_group(root=self.root,
                              process_reader=getattr(self, 'process_reader', None),
                              sleeper=self.delay).running()
        except OwnershipError:
            return False

    def routing_inputs(self):
        try:
            settings = json.loads(self.read(self.state / 'settings.json', b'{}'))
            config = yaml.safe_load(
                self.read(self.state / 'config.yaml', b'{}', limit=MAX_CONFIG)) or {}
            context = json.loads(
                self.read(self.state / 'routing-context.json', b'{}'))
        except (ValueError, yaml.YAMLError):
            raise RoutingError('The routing configuration is invalid.') from None
        if (not isinstance(settings, dict) or not isinstance(config, dict)
                or not isinstance(config.get('tun'), dict)):
            raise RoutingError('The routing configuration is invalid.')
        if (not all(settings.get(key) is True for key in (
                'service_enabled', 'transparent', 'transparent_consent'))
                or config['tun'].get('enable') is not True):
            return None
        if config['tun'].get('auto-route') is not False:
            raise RoutingError(
                'Disable core automatic routing before selecting LAN flows.')
        dns = config.get('dns', {})
        if not isinstance(dns, dict):
            raise RoutingError('The routing DNS configuration is invalid.')
        if dns.get('enable') and dns.get('enhanced-mode') == 'fake-ip':
            raise RoutingError('Device routing requires real-address DNS responses.')
        self.config = config
        return settings, capture_scope(settings, context), config.get('ipv6') is True

    def block_dns(self, settings):
        return effective_dns_scope(settings, self.config, self.ipv6_reaching())[0] != 'off'

    def blocks_on_exit(self):
        try:
            return json.loads(self.read(self.state / 'settings.json', b'{}')).get('exit_block') is True
        except (RoutingError, ValueError, AttributeError):
            return False

    def guard_lock(self):
        """The guard's lock when this process could take it, None while a guard lives."""
        path = self.path(self.GUARD_LOCK)
        path.parent.mkdir(parents=True, exist_ok=True)
        stream = os.fdopen(os.open(path, os.O_RDWR | os.O_CREAT | os.O_NOFOLLOW, 0o600), 'a')
        try:
            fcntl.flock(stream, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            stream.close()
            return None
        return stream

    def ensure_guard(self):
        """Start the process that ends an abandoned hold, unless one lives already.

        The updater, the watchdog or both can die inside a hold, so its end
        never depends on them alone. Callers hold the routing lock, and a
        guard gives its own lock up only under it, so none can leave between
        this look and the hold being recorded.
        """
        for attempt in range(60):
            stream = self.guard_lock()
            if stream is None:
                return
            stream.close()
            if attempt == 0:
                subprocess.Popen([sys.executable, str(Path(__file__).resolve()), 'guard'],
                                 stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL,
                                 stderr=subprocess.DEVNULL, start_new_session=True, cwd='/')
            self.delay(0.05)
        raise RoutingError('The process that ends the temporary block could not be started.')

    def guard(self):
        """End the hold at its deadline, however long the manager renews it."""
        for _ in range(40):
            stream = self.guard_lock()
            if stream is not None:
                break
            self.delay(0.05)
        else:
            return
        pause = 1
        while True:
            try:
                if self.guard_step(stream.close):
                    return
                pause = 1
            except (RoutingError, OSError, UnicodeError) as error:
                # Whatever failed is tried again: nobody else may be left.
                print(str(error), file=sys.stderr)
                pause = min(pause * 2, 30)
            self.delay(pause)

    def redirect_port(self, settings):
        """Offer the TCP redirect only to the core's own, actually bound listener."""
        if settings.get('tcp_redirect') is not True:
            return None
        listeners = (getattr(self, 'config', None) or {}).get('listeners')
        owned = [item for item in listeners if isinstance(item, dict)
                 and item.get('name') == REDIRECT_LISTENER] if isinstance(listeners, list) else []
        if owned != [{'name': REDIRECT_LISTENER, 'type': 'redir',
                      'port': REDIRECT_PORT, 'listen': '127.0.0.1'}]:
            return None
        return REDIRECT_PORT if self.core_listener(REDIRECT_PORT, ('tcp',)) is not None else None

    def dns_redirect_port(self, settings):
        """Offer the DNS redirect only for a captured scope the core answers on both transports.

        The scope is decided exactly as the manager decides it, from the same
        settings and applied configuration, with whether IPv6 reached captured
        devices when the last start decided it. A resolver that answers UDP
        alone would leave a client retrying a truncated answer over TCP with
        nothing behind it, so both listeners must belong to the running core,
        and the manager's latest probe of that same core must have found it
        answering. Every refusal here leaves captured sources on the router DNS.
        """
        config = getattr(self, 'config', None) or {}
        dns = config.get('dns') if isinstance(config.get('dns'), dict) else {}
        if (effective_dns_scope(settings, config, self.ipv6_reaching())[0] != 'captured'
                or dns.get('enable') is not True or dns.get('listen') != DNS_LISTEN
                or dns.get('enhanced-mode') == 'fake-ip'):
            return None
        child = self.core_listener(DNS_PORT, ('udp', 'tcp'))
        return DNS_PORT if child is not None and self.dns_healthy(child) else None

    def dns_healthy(self, child):
        """Whether the manager's fresh verdict about this very core lets the redirect arm."""
        try:
            raw = self.read(self.path(HEALTH_FILE), None, private=True)
            record = json.loads(raw) if raw is not None else None
        except (RoutingError, ValueError):
            return False
        return redirect_allowed(record, core_identity(child), self.clock())

    def ipv6_reaching(self):
        """Whether the last start found IPv6 reaching captured devices; unknown counts as reaching."""
        try:
            observed = json.loads(self.read(self.state / 'dns-scope.json', b'{}', private=True))
        except (RoutingError, ValueError):
            return True
        return not (isinstance(observed, dict) and observed.get('ipv6_reaching') is False)

    def core_listener(self, port, protocols):
        """The running core's recorded identity when every listener on the loopback port is it.

        The rendered config alone is not proof: an upgrade rewrites it without a
        restart, and another process could hold the port. Redirected traffic
        would then fail, so every listener on the port, for each transport,
        must be the running core. None otherwise.
        """
        try:
            group = core_group(root=self.root,
                               process_reader=getattr(self, 'process_reader', None),
                               sleeper=self.delay)
            record = group.discover(adopt=False)
            if record is None or not group.same(record['child']):
                return None
        except OwnershipError:
            return None
        expected = (str(record['child']['pid']), '127.0.0.1:%d' % port)
        for protocol in protocols:
            value = self.command(['/usr/bin/sockstat', '-4', '-l', '-q', '-P', protocol,
                                  '-p', str(port)], check=False)
            rows = [line.split() for line in value.stdout.decode(errors='replace').splitlines()
                    if line.strip()]
            if value.returncode or not rows or any(
                    len(row) < 6 or (row[2], row[5]) != expected for row in rows):
                return None
        return record['child']


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('action', choices=('enable', 'disable', 'refresh', 'status', 'hold', 'renew', 'release', 'guard'))
    args = parser.parse_args()
    if not sys.platform.startswith('freebsd') or os.geteuid() != 0:
        raise RoutingError('Native routing requires FreeBSD root.')
    if args.action == 'guard':
        Routing(Path('/')).guard()
        return
    print(json.dumps(Routing(Path('/')).execute(args.action), sort_keys=True))


if __name__ == '__main__':
    try:
        main()
    except (RoutingError, OSError, UnicodeError) as error:
        print('Mihomo routing could not be applied safely; owned recovery will be retried. '
              + str(error), file=sys.stderr)
        raise SystemExit(1)
