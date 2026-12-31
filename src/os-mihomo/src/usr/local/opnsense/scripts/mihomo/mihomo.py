#!/usr/local/bin/python3
"""Manage Mihomo configuration, service state, and transparent DNS as one unit."""
import argparse
import base64
import contextlib
import copy
import fcntl
import gzip
import hashlib
import http.client
import io
import ipaddress
import json
import os
import pwd
from pathlib import Path
import re
import secrets
import shlex
import socket
import stat
import struct
import subprocess
import sys
import tempfile
import threading
from xml.etree import ElementTree
import time
import zlib
from urllib import parse as urlparse, request as urlrequest

import yaml
import dns_probe
import process_identity
from dns_scope import (DNS_LISTEN, DNS_PORT, DNS_SCOPE_DEFAULT, DNS_SCOPE_FRESH, DNS_SCOPES, IPV6_CONFIRM,
                       IPV6_DNSSEC_NOTE, IPV6_NOTE, IPV6_POLL, IPV6_RESTRICTED_ALL_NOTE, IPV6_RESTRICTED_NOTE,
                       IPV6_ROUTER_DNS_NOTE, PRESET_NOTE, ROUTER_DNS_NOTE, SCOPE_CHANGE_INTERVAL, carries_ipv6,
                       effective_dns_scope, global_ipv6, interface_ipv6, ipv6_matters, ipv6_restricted,
                       SCENE_INACTIVE_NOTE, SCENE_IPV6_NOTE, reach_verdict, retry_delay, scene_active,
                       scene_chosen)
from tun_policy_routing import HOLD_SECONDS
from process_owner import (OwnershipError, REDIRECT_LISTENER, REDIRECT_PORT, core_group,
                           valid_identity, watch_group)

MAX_CONFIG = 16 * 1024 * 1024
MAX_BACKUP = 24 * 1024 * 1024
BACKUP_KEYS = ('subscription_url', 'secret', 'device', 'service_enabled', 'transparent',
               'transparent_consent', 'mixed_port', 'socks_port', 'bind_address', 'allow_lan',
               'tun_stack', 'tun_mtu', 'dns_mode', 'dns_hijack', 'dns_fallback', 'router_dns',
               'dns_scope', 'dns_override', 'ipv6', 'geo_source', 'dns_default', 'dns_nameserver',
               'dns_proxy_nameserver',
               'device_mode', 'device_list', 'capture_interfaces', 'controller', 'tcp_redirect',
               'ipv6_clients_restricted', 'dns_scene', 'dns_scene_group',
               'dns_scene_cn', 'dns_scene_global', 'dns_scene_bootstrap',
               'sub_auto_update', 'sub_update_hours', 'exit_block')
BACKUP_WARNING = 'The operation completed, but the Mihomo configuration backup could not be updated.'
BACKUP_INTEGRITY_WARNING = ('The saved Mihomo backup checksum does not match. The current local configuration is retained. '
                            'Stop the service and use Repair saved backup to validate and import the edited backup.')
DNSSEC_NOTE = ('Unbound validates DNSSEC, so its upstreams are left unchanged; '
               'Mihomo answers only DNS captured in the tunnel.')
DNS_RESTART_NOTE = 'Unbound is not forwarding to Mihomo; restart the service to apply the DNS integration.'
CAPTURED_DNSSEC_NOTE = ('Unbound validates DNSSEC for the other devices; captured devices asking the router '
                        'DNS are answered by Mihomo without validation.')
SCENE_ROUTER_DNS_NOTE = ('The router DNS did not answer at 127.0.0.1:53. The chosen DNS scene asks it for '
                         'names, by default every name that is not Chinese outside China, so captured devices '
                         'cannot resolve them, nor '
                         'their local names. Make sure Unbound, or another resolver that does not forward to '
                         'Mihomo, answers there, or choose another scene.')
CAPTURED_WAIT_NOTE = ('Captured devices use the router DNS until the Mihomo DNS listener and the '
                      'firewall redirect hook are ready.')
# Why the watchdog withdrew the captured-device redirect, by the reason its
# DNS probes recorded.
PAUSED_NOTES = {
    'liveness': 'Paused: Mihomo DNS stopped answering, so captured devices use the router DNS until it '
                'answers again.',
    'upstream': 'Paused: Mihomo could not resolve public names while the router DNS could, so captured '
                'devices use the router DNS until Mihomo resolves again.',
}
RULE_HINT_NOTE = ('Captured devices are active, but none of their DNS to this router has reached Mihomo for '
                  'five minutes. If they use this router for DNS, a firewall rule, a rule with a gateway or a '
                  'port forward on a captured interface may be taking it: the rules must pass DNS to 127.0.0.1 '
                  'port 1053 without a gateway.')
DNS_ARMED_LOG = 'DNS redirect armed: captured devices asking this router for DNS are answered by Mihomo.'
DNS_WITHDRAWN_LOG = 'DNS redirect withdrawn (%s): captured devices use the router DNS.'
DNS_WITHDRAW_REASONS = {'liveness': 'Mihomo DNS stopped answering',
                        'upstream': 'Mihomo could not resolve public names while the router DNS could'}
DNS_NOT_READY = 'the Mihomo DNS listener or the firewall redirect hook is not ready'
LOCAL_NAMES_NOTE = ('The router DNS on 127.0.0.1 port 53 did not answer, so captured devices cannot resolve '
                    'the local names Mihomo sends there until it does.')
# A captured scope follows IPv6 reaching its devices by restarting the service:
# only a start renders the local names a captured scope has and every device
# must not have. Each change, and each one that fails, is logged.
IPV6_MOVE_LOGS = {
    True: ('DNS scope: this router is now giving captured devices IPv6 addresses while Mihomo IPv6 is off; '
           'restarting the service to answer every device through Mihomo.'),
    False: ('DNS scope: captured devices no longer get IPv6 addresses; restarting the service to answer '
            'only captured devices through Mihomo.'),
}
IPV6_MOVED_LOG = 'DNS scope: Mihomo now answers %s.'
IPV6_FINISH_LOG = ('DNS scope: a scope change the previous watchdog did not finish is settled by restarting '
                   'the service.')
IPV6_MOVE_FAILED_LOG = 'DNS scope change failed (%s); %s'
IPV6_RETRY_LOG = '%s; the change will be retried in %d seconds.'
IPV6_SCOPE_NAMES = {'all': 'every device', 'captured': 'captured devices', 'off': 'no device'}
# Shown instead of IPV6_NOTE while the change back waits out its interval.
IPV6_WAIT_NOTE = ('"Only devices captured by transparent routing" is still running as "All devices": captured '
                  'devices no longer get IPv6 addresses, and it switches back on its own about ten minutes '
                  'after the last scope change.')
IPV6_FAILED_NOTE = ('Switching the DNS scope after an IPv6 change failed (%s); the current scope stays and the '
                    'switch will be retried.')
# Why a scope change left the service stopped, which the status keeps saying
# until a start or a stop replaces it.
IPV6_STOPPED_ERROR = ('Switching the DNS scope after an IPv6 change failed, and the service could not restart: '
                      '%s')
# A core that exits without a stop is restarted by the watchdog, through the
# same start as the Start button, once the crash rescue is done. The record
# lives in /var/run, which a reboot clears: the boot start runs the core anyway.
RESTART_FILE = '/var/run/mihomo-restart.json'
# Seconds from the exit to the attempt, by how many automatic restarts the
# last RESTART_WINDOW seconds already hold; a failed start is an attempt too.
RESTART_DELAYS = (10, 60, 300)
RESTART_WINDOW = 3600
RESTART_BUDGET = 3
EXIT_UNEXPECTED = 'exited unexpectedly'
EXIT_KILLED = 'killed by the kernel: %s'
# vm_pageout's line when the kernel kills a process for memory, by its pid.
KERNEL_KILL = re.compile(r'(?:^|\s)pid ([0-9]+) \(mihomo\), jid [0-9]+, uid [0-9]+, was killed: ([^\n]+)',
                         re.MULTILINE)
RESTART_SCHEDULED_LOG = 'Mihomo stopped (%s); restarting it automatically in %d seconds.'
RESTART_DECLINED_LOG = 'Mihomo stopped (%s); it is not restarted automatically, because %s.'
RESTART_ATTEMPT_LOG = 'Restarting Mihomo automatically (%d of %d within an hour).'
RESTART_DONE_LOG = 'Mihomo restarted automatically.'
RESTART_FAILED_LOG = 'The automatic restart failed (%s); %s'
RESTART_RETRY_LOG = 'the next attempt follows in %d seconds.'
RESTART_PAUSE_TAIL = 'automatic restart is paused after %d restarts within an hour. Start resumes it.' % RESTART_BUDGET
# The status error while the budget is spent, by what the pause began with:
# an exit or a failed start, or a core the memory guard found above its limit
# again, which still runs.
RESTART_PAUSED = 'Mihomo exited repeatedly; ' + RESTART_PAUSE_TAIL
MEMORY_PAUSED = 'Mihomo went above its memory restart limit again; ' + RESTART_PAUSE_TAIL
RESTART_PENDING = 'Mihomo stopped (%s) and is restarted automatically at about %s.'
# While the backup guard fails, or the rescue of a stopped core does not
# finish, the watchdog makes no restart, so the status promises no time.
RESTART_HELD = 'Mihomo stopped (%s); its automatic restart waits until the problem reported here is resolved.'
RESTART_FAILED = 'The automatic restart failed: %s'
RESTART_NOTE = 'Restarted automatically at %s (%s).'
RESTART_BLOCKERS = {'disabled': 'the service is administratively stopped',
                    'scope': 'a DNS scope change left it stopped',
                    'sing-box': 'Sing-box owns transparent routing'}
# A stop and start nobody asked for -- a WAN change, the watchdog's own
# re-apply, a subscription update -- whose start failed: the core is down
# without anyone meaning it to be, so it is restarted as after an exit.
RESTART_CYCLE_WAN = 'the restart after a WAN change failed: %s'
RESTART_CYCLE_APPLY = 'the restart for new router DNS upstreams failed: %s'
RESTART_CYCLE_UPDATE = 'the restart after a subscription update failed: %s'
# Go's soft memory limit for the core, as a share of physical memory and never
# below the floor, and the resident size at which the watchdog restarts it
# rather than wait for the kernel to kill a process when memory runs out.
GOMEMLIMIT_PERCENT = 30
GOMEMLIMIT_FLOOR = 256 * 1024 * 1024
MEMORY_RESTART_PERCENT = 50
MEMORY_RESTART_REASON = 'memory use %s above the restart limit of %s'
MEMORY_RESTART_LOG = 'Mihomo uses %s of memory, above the restart limit of %s; restarting it.'
MEMORY_PAUSED_LOG = ('Mihomo uses %s of memory, above the restart limit of %s, but automatic restart is '
                     'paused.')
MEMORY_WAIT_LOG = ('Mihomo uses %s of memory, above the restart limit of %s; an automatic restart was made '
                   '%d seconds ago, so it is restarted in about %d seconds if it is still above the limit then.')
# The core's relay can hold fast TCP path connections long after their client
# has gone. It copies each direction until EOF, half-closes the side that
# copy wrote to and then waits for the opposite copy without a deadline, so a
# pair whose second direction never ends keeps both of its sockets open for
# good. Which direction ended first decides what ends the wait:
# - The client finished: its socket on the redirect listener is in CLOSE_WAIT,
#   or CLOSED once the client reset it, and the relay reads the server side.
#   Closing the connection through the controller closes that side and ends
#   the relay.
# - The core finished toward the client: its FIN was acknowledged, so the
#   client socket is in FIN_WAIT_2, and the relay reads the client socket. The
#   controller's close does not reach that read; it closes the server side and
#   stops listing the connection, whose client socket then stays held unseen.
#   Dropping the client socket in the kernel with tcpdrop(8) ends the read and
#   the relay.
# The watchdog matches the core's connections to the kernel's sockets on the
# listener at most once every STALE_INTERVAL seconds of the system-wide
# monotonic clock. A client socket in CLOSED has its connections closed at
# once and one in CLOSE_WAIT once STALE_IDLE seconds pass without a byte
# moving; a FIN_WAIT_2 socket is dropped once it has stayed so for STALE_IDLE
# seconds, without a byte moving on any connection listed for it. The count
# of the running core is kept in /var/run for every status.
STALE_FILE = '/var/run/mihomo-stale-connections.json'
STALE_INTERVAL = 60
STALE_IDLE = 300
# Client sockets whose client finished first; the controller closes their
# connections.
STALE_CLIENT_DONE_STATES = frozenset(('CLOSED', 'CLOSE_WAIT'))
# A client socket the core finished toward, which tcpdrop drops. Only a
# CLOSED socket may share its endpoint: the kernel has already taken that one
# out of the table tcpdrop looks a four-tuple up in, so the drop can only
# reach the FIN_WAIT_2 socket. Any other state beside it, and every other
# state on its own, ESTABLISHED above all, is never acted on.
STALE_HELD_STATE = 'FIN_WAIT_2'
STALE_HELD_STATES = frozenset((STALE_HELD_STATE, 'CLOSED'))
# Seconds one scan may spend dropping and closing; what is left waits for the
# next scan, so the watchdog's own checks are not held up behind a long
# backlog.
STALE_CLOSE_BUDGET = 5
# FreeBSD's tool for dropping one TCP socket named by its four-tuple, and how
# long one call may take.
TCPDROP = '/usr/sbin/tcpdrop'
STALE_DROP_TIMEOUT = 5
# The controller's list is read up to this size, with this long a wait for
# each read: Mihomo encodes even 50000 connections well within it, and a
# controller that does not answer holds the tick up no longer than that.
STALE_LIST_LIMIT = 64 * 1024 * 1024
STALE_LIST_TIMEOUT = 5
# Only these keys of the list's objects are kept while it is parsed: the
# response itself, every connection and its metadata.
CONNECTION_FIELDS = frozenset(('connections', 'id', 'metadata', 'upload', 'download',
                               'network', 'type', 'sourceIP', 'sourcePort', 'inboundPort'))
NETSTAT_LIMIT = 64 * 1024 * 1024
STALE_LOG = ('Closed %d stale connections of the fast TCP path (%d whose client had closed, %d half-closed '
             'and idle for 5 minutes, %d held open by a client that never closed).')
STALE_DEFERRED_LOG = ' %d more are closed at the next scan.'
STALE_FAILED_LOG = 'Closing stale connections of the fast TCP path failed (%s); the next scan follows in a minute.'
# A firewall state table this large is not read for a status hint.
STATE_TABLE_LIMIT = 64 * 1024 * 1024
UNBOUND_GENERATED = '/var/unbound/etc/zz-mihomo.conf'
UNBOUND_CONFIG_ROOT = '/var/unbound'
UNBOUND_TEMPLATE_ROOT = '/usr/local/opnsense/service/templates/OPNsense/Unbound'
# OPNsense's Unbound start script runs in the background under this lock,
# including the load of the cache its stop dumped; see drop_resolver_cache().
UNBOUND_START_LOCK = '/tmp/unbound_start.lock'
UNBOUND_START_WAIT = 60
RESOLVER_CACHE_KEPT_LOG = ("Unbound's cache could not be emptied after the DNS change; answers it cached before "
                           "the change are served until they expire.")
UNBOUND_CONTROL = ['/usr/local/sbin/unbound-control', '-c', '/var/unbound/unbound.conf']
FORWARDER = '127.0.0.1@1053'
ROOT_ANCHOR = '/var/unbound/root.key'
# The subscription refreshes itself only when sub_auto_update is stored as
# true, every sub_update_hours whole hours. The watchdog carries the schedule
# (Manager.auto_update_tick()): it already runs for exactly as long as the
# service does, so there is no cron item to create, to tell apart from one the
# administrator made, or to leave behind on removal. The period is counted
# from the last attempt whoever made it -- the button, the CLI, a cron job or
# the schedule -- and whether or not it succeeded, so nothing fetches twice in
# a period and a provider that refuses is asked again a period later, not five
# seconds later. One hour is the shortest: providers ban clients that poll.
# A core that has only just started is given AUTO_UPDATE_SETTLE seconds first:
# at boot the WAN may not be up, and a fetch that fails then would use up the
# whole period; after a crash the restart is left to finish.
# Applying a subscription restarts the core, which resets every proxied
# connection. The button is asked for that; the schedule is not, so its worker
# ('sub-update auto') leaves a running core alone when the download is byte
# for byte the subscription already in use. Every change to the settings or
# the merge YAML applies itself, and the watchdog applies new router DNS
# upstreams, so the one thing left waiting is what only a restart ever picked
# up: the router's local names, which reach the core with the next restart or
# manual update, no longer with the next scheduled one.
AUTO_UPDATE_SETTLE = 120
AUTO_UPDATE_UNCHANGED_LOG = ('Automatic update: the subscription has not changed; the running configuration '
                             'is kept and the core is not restarted.')
SUB_UPDATE_HOURS = (1, 720)
SUB_UPDATE_HOURS_DEFAULT = 24
SUB_UPDATE_KEYS = ('sub_auto_update', 'sub_update_hours')
# Settings only the manager and its watchdog read: nothing is rendered from
# them, so changing them alone leaves the core running.
MANAGER_KEYS = (*SUB_UPDATE_KEYS, 'exit_block')
# While the manager replaces the core, routing.py blocks what capture was
# taking instead of letting it out directly (System.hold()).
HOLD_LOG = 'Mihomo is restarted: captured devices are blocked, not sent out directly, until it is back.'
HOLD_FAILED_LOG = 'Captured devices could not be blocked for this restart and go out directly until Mihomo is back.'
EXIT_BLOCK_LOG = 'Mihomo exited: captured devices stay blocked until it is back, as set.'
BLOCKED_NOTE = 'Captured devices are blocked until Mihomo is back.'
RELOAD_LOG = 'New configuration loaded into the running core; connections and capture were kept.'
RELOAD_FAILED_LOG = 'The running core did not take the new configuration; it is restarted instead.'
RELOAD_TIMEOUT = 30
# A restart and the rollback after it can take longer than a hold lasts, so it
# is renewed while the manager works on it, up to a limit no restart needs.
HOLD_RENEW_SECONDS = 20
HOLD_RENEWALS = 15
# What the running core may be given without a restart. Everything else --
# listeners, the TUN, the controller, how DNS answers -- decides capture or is
# checked only when the core starts.
RELOAD_KEYS = frozenset(('proxies', 'proxy-groups', 'proxy-providers', 'rules', 'rule-providers', 'sub-rules', 'hosts'))
RELOAD_DNS_KEYS = frozenset(('default-nameserver', 'nameserver', 'proxy-server-nameserver', 'direct-nameserver',
                             'nameserver-policy', 'proxy-server-nameserver-policy', 'fallback', 'fallback-filter'))
AUTO_UPDATE_LOG = 'Automatic update: the subscription is refreshed every %d hours and one is due.'
AUTO_UPDATE_FAILED_LOG = 'Automatic update: the refresh could not be queued (%s); the next follows in %d hours.'
AUTO_UPDATE_STAMP_LOG = ('Automatic update: the time of the attempt could not be recorded, so nothing is fetched '
                         'automatically until it can be.')
STATE_SCHEMA = 1
SCRIPT = "/usr/local/opnsense/scripts/mihomo/mihomo.py"
HELPER = "/usr/local/opnsense/scripts/mihomo/setup_unbound.php"
ROUTING_HELPER = "/usr/local/opnsense/scripts/mihomo/routing.py"
MIRROR_HELPER = "/usr/local/opnsense/scripts/mihomo/config_mirror.php"
STATE = "/var/db/os-mihomo"
HOME = STATE + "/home"
SHARE = "/usr/local/share/mihomo"
PID = "/var/run/mihomo-child.pid"
DAEMON_PID = "/var/run/mihomo.pid"
WATCH_PID = "/var/run/mihomo-watch.pid"
WATCH_CHILD_PID = "/var/run/mihomo-watch-child.pid"
DEFAULT_UI_URL = "https://github.com/Zephyruso/zashboard/releases/latest/download/dist.zip"
ROUTING_DIAGNOSTIC_LIMIT = 512
INTEGRATION_PREFIX = b'Mihomo integration state: '
INTEGRATION_FIELDS = frozenset(('effective_forwarding', 'dns_changed',
                                'integration_changed', 'filter_changed', 'cron_changed'))


class Error(Exception):
    pass


class BackupIntegrityError(Error):
    pass


# tcpdrop found no socket for the four-tuple (ESRCH): the socket netstat
# listed ended before the drop reached it, as when its client finally sends
# its FIN or a reset. The scan skips it instead of failing; see
# Manager.reap_stale_connections().
class NoSuchSocketError(Error):
    pass


# What a scan for stale fast TCP path connections may meet from the
# controller, netstat or an answer neither gave as expected; none of it may
# end the watchdog's tick.
STALE_FAILURES = (Error, OSError, ValueError, TypeError, KeyError, AttributeError, IndexError, RuntimeError,
                  http.client.HTTPException)


def bounded_routing_diagnostic(value):
    """Keep a native routing diagnosis single-line and safe for public status."""
    text = ' '.join(''.join(character if character.isprintable() else ' '
                            for character in str(value)).split())
    return text.encode('utf-8', errors='replace')[:ROUTING_DIAGNOSTIC_LIMIT].decode('utf-8', errors='ignore')


def routing_status_error(message, error):
    detail = bounded_routing_diagnostic(error)
    return message + (' ' + detail if detail else '')


def integration_state(output):
    """Accept exactly one complete, boolean decision from the bundled helper."""
    lines = [line for line in output.splitlines() if line.startswith(INTEGRATION_PREFIX)]
    if len(lines) != 1 or len(lines[0]) > 4096:
        raise Error('The Mihomo integration helper returned no unique reload decision.')

    def unique_object(pairs):
        value = {}
        for key, item in pairs:
            if key in value:
                raise ValueError('duplicate key')
            value[key] = item
        return value

    try:
        value = json.loads(lines[0][len(INTEGRATION_PREFIX):].decode('utf-8', errors='strict'),
                           object_pairs_hook=unique_object)
    except (UnicodeError, ValueError, TypeError):
        raise Error('The Mihomo integration helper returned an invalid reload decision.') from None
    if (not isinstance(value, dict) or set(value) != INTEGRATION_FIELDS
            or any(type(value[field]) is not bool for field in INTEGRATION_FIELDS)):
        raise Error('The Mihomo integration helper returned an invalid reload decision.')
    return value


def reload_receipt(path, actions):
    """Read a private reload receipt without following a replaced path."""
    try:
        descriptor = os.open(path, os.O_RDONLY | os.O_NOFOLLOW)
    except FileNotFoundError:
        return None
    with os.fdopen(descriptor, 'rb') as stream:
        before = os.fstat(stream.fileno())
        if (not stat.S_ISREG(before.st_mode) or before.st_uid != os.geteuid()
                or stat.S_IMODE(before.st_mode) != 0o600 or before.st_size > 4096):
            raise Error('A Mihomo integration reload receipt is invalid.')
        content = stream.read(4097)
        after = os.fstat(stream.fileno())
    if len(content) > 4096 or any(getattr(before, field) != getattr(after, field) for field in
            ('st_dev', 'st_ino', 'st_size', 'st_mtime_ns', 'st_ctime_ns')):
        raise Error('A Mihomo integration reload receipt changed while it was read.')
    try:
        value = json.loads(content)
    except (UnicodeError, ValueError, TypeError):
        raise Error('A Mihomo integration reload receipt is invalid.') from None
    if (not isinstance(value, dict) or set(value) != {'action', 'version'}
            or value.get('version') != 1 or value.get('action') not in actions):
        raise Error('A Mihomo integration reload receipt is invalid.')
    return value['action']


class LocalAPIHandler(urlrequest.HTTPRedirectHandler):
    def redirect_request(self, request, fp, code, message, headers, url):
        # The controller secret belongs only to the local core.
        return None


class Loader(yaml.SafeLoader):
    """Use YAML 1.2 booleans and reject ambiguous duplicate explicit keys."""
    yaml_implicit_resolvers = {
        key: [(tag, pattern) for tag, pattern in values
              if tag not in {"tag:yaml.org,2002:bool", "tag:yaml.org,2002:timestamp"}]
        for key, values in yaml.SafeLoader.yaml_implicit_resolvers.items()
    }

    def construct_mapping(self, node, deep=False):
        seen = set()
        for key, _ in node.value:
            if key.tag == "tag:yaml.org,2002:merge":
                continue
            value = self.construct_object(key, deep=deep)
            try:
                if value in seen:
                    raise Error("The YAML contains duplicate mapping keys.")
                seen.add(value)
            except TypeError:
                raise Error("YAML mapping keys must be scalars.") from None
        self.flatten_mapping(node)
        return super().construct_mapping(node, deep=deep)


Loader.add_implicit_resolver("tag:yaml.org,2002:bool", re.compile(r"^(?:true|false|True|False|TRUE|FALSE)$"), list("tTfF"))


def parse_yaml(content):
    if len(content) > MAX_CONFIG:
        raise Error("The subscription exceeds the configuration size limit.")
    try:
        data = yaml.load(content, Loader=Loader)
    except (yaml.YAMLError, UnicodeError, RecursionError, ValueError):
        raise Error("The subscription is not valid YAML.") from None
    if not isinstance(data, dict):
        raise Error("A complete YAML configuration mapping is required.")

    def inspect(value, parents=(), depth=0):
        if depth > 80 or id(value) in parents:
            raise Error("Recursive or excessively nested YAML is not supported.")
        if isinstance(value, dict):
            if any(not isinstance(key, str) for key in value):
                raise Error("Configuration mapping keys must be strings.")
            for child in value.values():
                inspect(child, parents + (id(value),), depth + 1)
        elif isinstance(value, list):
            for child in value:
                inspect(child, parents + (id(value),), depth + 1)
    inspect(data)
    return data


def check_subscription(data):
    proxies = data.get("proxies")
    providers = data.get("proxy-providers")
    if not ((isinstance(proxies, list) and proxies) or (isinstance(providers, dict) and providers)):
        raise Error("The subscription must contain top-level proxies or proxy-providers.")
    if not isinstance(data.get("proxy-groups"), list) or not isinstance(data.get("rules"), list) or not data["rules"]:
        raise Error("The subscription must include proxy-groups and a nonempty rules list.")


def merge_yaml(base, overlay):
    """Deep-merge mappings and apply the six explicit list extensions."""
    result = copy.deepcopy(base)
    for key, value in overlay.items():
        if key.startswith(('prepend-', 'append-')):
            target = key.split('-', 1)[1]
            if target not in {'rules', 'proxy-groups', 'proxies'} or not isinstance(value, list):
                raise Error("Unsupported list extension in merge YAML.")
            continue
        if isinstance(value, dict) and value and isinstance(result.get(key), dict):
            result[key] = merge_yaml(result[key], value)
        else:
            result[key] = copy.deepcopy(value)
    for target in ('rules', 'proxy-groups', 'proxies'):
        if any(prefix + target in overlay for prefix in ('prepend-', 'append-')):
            current = result.get(target, [])
            if not isinstance(current, list):
                raise Error("List extensions require a list value.")
            result[target] = copy.deepcopy(overlay.get('prepend-' + target, [])) + current + copy.deepcopy(overlay.get('append-' + target, []))
    return result


def dns_transport_rules(content):
    """Read literal upstream IPs without resolving their verification names."""
    addresses = set()
    for value in re.findall(r'^\s*forward-addr:\s*([^\s#]+)', content, re.MULTILINE):
        address = value.strip('"').split('@', 1)[0].strip('[]')
        try:
            addresses.add(ipaddress.ip_address(address))
        except ValueError:
            raise Error("The router DNS upstream must use literal IP addresses.") from None
    if not addresses:
        raise Error("No router DNS upstream addresses were found. Configure explicit forwarding upstreams first.")
    return [('IP-CIDR' if ip.version == 4 else 'IP-CIDR6') + ',' + str(ip) + ('/32' if ip.version == 4 else '/128') + ',DIRECT,no-resolve'
            for ip in sorted(addresses, key=lambda ip: (ip.version, int(ip)))] + ['DST-PORT,853,DIRECT']


def advertises_ipv6(content):
    """Detect enabled router-advertisement or DHCPv6 server configuration."""
    import xml.etree.ElementTree as ET
    try:
        root = ET.fromstring(content)
    except (ET.ParseError, ValueError, LookupError):
        # An unknown or multi-byte encoding declaration raises LookupError or
        # ValueError rather than ParseError, and the watchdog loop survives
        # only Error and OSError.
        raise Error("Unable to inspect the router IPv6 configuration.") from None

    def switched_on(node, tag):
        # MVC BooleanField: absent or empty means off, unlike the legacy
        # presence tags below where an empty element means on.
        child = node.find(tag) if node is not None else None
        return child is not None and (child.text or '').strip().lower() not in {'', '0', 'false', 'no'}

    for group in ('radvd', 'dhcpdv6'):
        for entry in root.findall('./' + group + '/*'):
            enabled = entry.find('enable')
            if enabled is not None and (enabled.text or '').strip().lower() not in {'0', 'false', 'no'}:
                return True
            if group == 'radvd' and entry.findtext('mode', '').lower() not in {'', 'disabled'}:
                return True
    for service in ('Dhcprelay/dhcp6', 'RouterAdvertisements'):
        for entry in root.findall('./OPNsense/' + service + '//enabled'):
            if (entry.text or '').strip() == '1':
                return True
    # Kea keeps an unrelated dhcp6/ha/enabled, so only the server switch counts.
    if switched_on(root.find('./OPNsense/Kea/dhcp6/general'), 'enabled'):
        return True
    interfaces = root.find('./interfaces')
    enabled_ifs = {node.tag for node in (interfaces if interfaces is not None else [])
                   if node.find('enable') is not None}
    # radvd_enabled() walks only real interfaces; groups are marked virtual.
    real_ifs = {node.tag for node in (interfaces if interfaces is not None else [])
                if not (node.findtext('virtual') or '').strip()}
    # OPNsense 26.7 radvd, mirroring radvd_enabled() in plugins.inc.d/radvd.inc:
    # an enabled manual entry advertises, a disabled one silences its interface,
    # and every other enabled track6 interface advertises automatically.
    explicit_off = set()
    for entry in root.findall('./OPNsense/radvd/entries'):
        name = entry.findtext('interface', '')
        if switched_on(entry, 'enabled'):
            if name in enabled_ifs:
                return True
        else:
            explicit_off.add(name)
    for node in (interfaces if interfaces is not None else []):
        if (node.tag in enabled_ifs and node.tag in real_ifs and node.tag not in explicit_off
                and node.findtext('ipaddrv6', '') == 'track6' and node.find('dhcpd6track6allowoverride') is None):
            return True
    # A DHCPv6 relay on an enabled interface hands clients IPv6 configuration
    # from another server.
    servers = {node.get('uuid'): node.findtext('server', '') for node in root.findall('./OPNsense/DHCRelay/destinations')}
    for relay in root.findall('./OPNsense/DHCRelay/relays'):
        if (switched_on(relay, 'enabled') and relay.findtext('interface', '') in enabled_ifs
                and ':' in servers.get(relay.findtext('destination', ''), '')):
            return True
    # Dnsmasq renders a range as IPv6 unless it starts with an IPv4 address,
    # and only an IPv6 range makes it answer DHCPv6 or send RAs: the global
    # enable-ra switch alone advertises nothing.
    dnsmasq = root.find('./dnsmasq')
    if switched_on(dnsmasq, 'enable'):
        for entry in dnsmasq.findall('./dhcp_ranges'):
            start = entry.findtext('start_addr', '').strip()
            if not start or ':' in start:
                return True
    return False


# Where a captured scope without router DNS sends the router's local names:
# the router's own resolver, in the form the router DNS overlay uses.
LOCAL_RESOLVER = '127.0.0.1'
# Reverse zones of the ranges that never leave a site -- RFC 1918, IPv4 and
# IPv6 link-local, unique local IPv6 -- and the special-use home.arpa. The rest
# of in-addr.arpa and ip6.arpa is public and stays with Mihomo.
PRIVATE_REVERSE_ZONES = (('10.in-addr.arpa',) + tuple('%d.172.in-addr.arpa' % octet for octet in range(16, 32))
                         + ('168.192.in-addr.arpa', '254.169.in-addr.arpa', 'c.f.ip6.arpa', 'd.f.ip6.arpa',
                            '8.e.f.ip6.arpa', '9.e.f.ip6.arpa', 'a.e.f.ip6.arpa', 'b.e.f.ip6.arpa',
                            'home.arpa'))
DOMAIN_LABEL = re.compile(r'[a-z0-9_](?:[a-z0-9_-]{0,61}[a-z0-9_])?')


def local_domains(content):
    """The names the router's own DNS answers itself, as suffixes, read from OPNsense 26.7.

    They are the system domain; the exact names of Unbound host overrides and
    their aliases, because Unbound answers those alone from local data and
    resolves the rest of their domains like any other name; the domains
    Unbound and Dnsmasq forward to other servers; the domains the Dnsmasq, Kea
    and ISC DHCP servers hand out or register; and the private reverse zones.
    A switched-off service or entry adds nothing, a value that is not a plain
    domain name is skipped, and a suffix another one covers is dropped. A
    configuration that cannot be read leaves the reverse zones alone.
    """
    import xml.etree.ElementTree as ET
    try:
        root = ET.fromstring(content)
    except (ET.ParseError, ValueError, LookupError):
        root = ET.Element('opnsense')

    def text(node, path):
        return (node.findtext(path) or '').strip() if node is not None else ''

    def enabled(node, tag, default):
        # MVC BooleanFields: absent means the model default, set means '1'.
        value = node.find(tag) if node is not None else None
        return default if value is None else (value.text or '').strip() == '1'

    found = [text(root, './system/domain')]
    unbound = root.find('./OPNsense/unboundplus')
    if unbound is not None and enabled(unbound.find('general'), 'enabled', True):
        hosts = unbound.findall('./hosts/host')
        # An alias names its host by UUID and may inherit its domain.
        owners = {host.get('uuid'): host for host in hosts if host.get('uuid')}
        for entry, parent in ([(host, host) for host in hosts]
                              + [(alias, owners.get(text(alias, 'host'))) for alias in unbound.findall('./aliases/alias')]):
            if not enabled(entry, 'enabled', True) or not enabled(parent, 'enabled', True):
                continue
            name, domain = text(entry, 'hostname'), text(entry, 'domain') or text(parent, 'domain')
            if domain:
                # A wildcard or empty host name stands for the domain itself.
                found.append(domain if name in ('', '*') else name + '.' + domain)
        found += [text(dot, 'domain') for dot in unbound.findall('./dots/dot') if enabled(dot, 'enabled', True)]
        if enabled(unbound.find('general'), 'regdhcp', False):
            found.append(text(unbound, './general/regdhcpdomain'))
    dnsmasq = root.find('./dnsmasq')
    if enabled(dnsmasq, 'enable', False):
        found += [text(dnsmasq, 'regdhcpdomain'), text(dnsmasq, './dhcp/domain')]
        found += [text(entry, 'domain') for entry in dnsmasq.findall('./dhcp_ranges')]
        found += [text(entry, 'domain') for entry in dnsmasq.findall('./domainoverrides')]
        for host in dnsmasq.findall('./hosts'):
            name, domain = text(host, 'host'), text(host, 'domain')
            if domain:
                found.append(domain if name in ('', '*') else name + '.' + domain)
    kea = root.find('./OPNsense/Kea/dhcp4')
    if kea is not None and enabled(kea.find('general'), 'enabled', False):
        for subnet in kea.findall('./subnets/subnet4'):
            found += [text(subnet, './option_data/domain_name'), text(subnet, 'ddns_forward_zone')]
        found += [text(entry, './option_data/domain_name') for entry in kea.findall('./reservations/reservation')]
    # The legacy DHCP server marks an enabled interface with a presence tag.
    for interface in root.findall('./dhcpd/*'):
        if interface.find('enable') is not None and text(interface, 'enable') != '0':
            found.append(text(interface, 'domain'))
    names = set(PRIVATE_REVERSE_ZONES)
    for value in found:
        name = value.lower().rstrip('.')
        if name and len(name) <= 253 and all(DOMAIN_LABEL.fullmatch(label) for label in name.split('.')):
            names.add(name)

    def covered(name):
        labels = name.split('.')
        return any('.'.join(labels[index:]) in names for index in range(1, len(labels)))
    return sorted(name for name in names if not covered(name))


def local_name_policy(dns, overlay, names):
    """Send the router's local names to its own DNS, ahead of every other policy entry.

    Mihomo evaluates nameserver-policy in order, a run of domain keys as one
    tree and every rule-set or geosite key on its own, so these lead as one
    block: anywhere later, geosite:private or a provider rule-set could claim
    a local name first. A key the merge YAML states itself keeps its value.
    """
    policy = dns.get('nameserver-policy')
    policy = {} if policy is None else policy
    if not isinstance(policy, dict):
        return
    stated = overlay.get('dns') if isinstance(overlay, dict) and isinstance(overlay.get('dns'), dict) else {}
    stated = stated.get('nameserver-policy') if isinstance(stated.get('nameserver-policy'), dict) else {}
    ordered = {}
    for name in names:
        key = '+.' + name
        ordered[key] = copy.deepcopy(policy.get(key, stated[key])) if key in stated else [LOCAL_RESOLVER]
    ordered.update((key, value) for key, value in policy.items() if key not in ordered)
    dns['nameserver-policy'] = ordered


DNS_MODES = ('fake-ip', 'redir-host', 'normal')
DNS_MODE_DEFAULT = 'redir-host'
HIJACK_TARGETS = ['any:53', 'tcp://any:53']
# Rule databases, as verified reachable sets. A category that one source does not
# publish makes every rule naming it fail, so the sets are never mixed.
GEO_SOURCES = {
    'metacubex': {
        'geoip': 'https://github.com/MetaCubeX/meta-rules-dat/releases/download/latest/geoip.dat',
        'geosite': 'https://github.com/MetaCubeX/meta-rules-dat/releases/download/latest/geosite.dat',
        'mmdb': 'https://github.com/MetaCubeX/meta-rules-dat/releases/download/latest/country.mmdb',
        'asn': 'https://github.com/MetaCubeX/meta-rules-dat/releases/download/latest/GeoLite2-ASN.mmdb',
    },
    'loyalsoldier-cdn': {
        'geoip': 'https://cdn.jsdelivr.net/gh/Loyalsoldier/v2ray-rules-dat@release/geoip.dat',
        'geosite': 'https://cdn.jsdelivr.net/gh/Loyalsoldier/v2ray-rules-dat@release/geosite.dat',
        'mmdb': 'https://cdn.jsdelivr.net/gh/Loyalsoldier/geoip@release/Country.mmdb',
    },
    'loyalsoldier': {
        'geoip': 'https://github.com/Loyalsoldier/v2ray-rules-dat/releases/latest/download/geoip.dat',
        'geosite': 'https://github.com/Loyalsoldier/v2ray-rules-dat/releases/latest/download/geosite.dat',
        'mmdb': 'https://github.com/Loyalsoldier/geoip/releases/latest/download/Country.mmdb',
    },
}
# jsDelivr refuses MetaCubeX/meta-rules-dat: the repository is past its 50 MB
# package limit, and it never serves release assets. Loyalsoldier is the mirrored set.
GEO_SOURCE_DEFAULT = 'metacubex'
GEO_UPDATE_HOURS = 24


DEVICE_MODES = ('off', 'whitelist', 'blacklist')
DEVICE_LIMIT = 64
# OPNsense interface identifiers such as lan, wan and optN.
INTERFACE_ID = re.compile(r'[A-Za-z][A-Za-z0-9_]{0,31}')
CAPTURE_LIMIT = 32


def device_networks(entries):
    """Normalise each entry to a network, rejecting anything ambiguous."""
    networks = []
    for entry in entries or []:
        if not isinstance(entry, str) or entry.strip() != entry or not entry:
            raise Error('A device entry must be a single address or network.')
        try:
            networks.append(ipaddress.ip_network(entry, strict=False))
        except ValueError:
            raise Error('Not an address or network: ' + entry) from None
    if len(networks) > DEVICE_LIMIT:
        raise Error('At most %d device entries may be listed.' % DEVICE_LIMIT)
    return networks


def capture_interfaces(entries):
    """Validate the interfaces transparent routing may capture from; empty means all."""
    if entries is None:
        return []
    if not isinstance(entries, list):
        raise Error('The capture interfaces must be a list of interface identifiers.')
    names = []
    for entry in entries:
        if not isinstance(entry, str) or not INTERFACE_ID.fullmatch(entry):
            raise Error('Not an interface identifier: ' + str(entry))
        if entry not in names:
            names.append(entry)
    if len(names) > CAPTURE_LIMIT:
        raise Error('At most %d capture interfaces may be listed.' % CAPTURE_LIMIT)
    return names


def capture_candidates(path):
    """Interfaces transparent routing can capture from, read from the routing context.

    The firewall rewrites that context on every reload with the same WAN flags
    the routing layer applies, so this list cannot offer an interface the
    routing would refuse: WAN-like interfaces of a multi-WAN router, the TUN,
    loopback and virtual interface groups never appear.
    """
    try:
        context = json.loads(Path(path).read_bytes())
    except (OSError, ValueError):
        return []
    found = []
    for item in context.get('interfaces', []) if isinstance(context, dict) else []:
        if (not isinstance(item, dict) or item.get('wan') is not False or item.get('virtual') is True
                or not isinstance(item.get('name'), str) or not INTERFACE_ID.fullmatch(item['name'])
                or item.get('device') in ('tun_mihomo', 'lo0', None)):
            continue
        networks = [value for value in item.get('networks', [])
                    if isinstance(value, str) and not value.lower().startswith('fe80:')]
        found.append({'name': item['name'], 'device': str(item['device']),
                      'descr': str(item.get('descr') or item['name'].upper()), 'networks': networks})
    order = lambda item: (item['name'] != 'lan', int(item['name'][3:]) if re.fullmatch(r'opt[0-9]+', item['name']) else 0,
                          item['name'])
    return sorted(found, key=order)


# Where each DHCP backend OPNsense can run keeps its reservations. A device
# with one holds its address across leases, which is what makes an address
# worth writing into a rule at all.
RESERVATIONS = (('./dnsmasq/hosts', 'hwaddr', 'ip'),
                ('./dhcpd/*/staticmap', 'mac', 'ipaddr'),
                ('./OPNsense/Kea/dhcp4/reservations/reservation', 'hw_address', 'ip_address'))
DHCP_LEASES = ('/var/db/dnsmasq.leases',)


def randomised_mac(mac):
    """Whether the address is locally administered rather than a real one.

    Phones and laptops present a different address per network by default, and
    rotate it. Such an address identifies nothing for long, so a reservation
    made against it stops matching without warning.
    """
    try:
        return bool(int(mac.split(':')[0], 16) & 0x02)
    except (ValueError, AttributeError, IndexError):
        return False


def read_leases(root=Path('/')):
    """Hostnames the DHCP server has handed out, keyed by address."""
    found = {}
    for name in DHCP_LEASES:
        path = root / name.lstrip('/')
        try:
            text = path.read_text(errors='replace')
        except OSError:
            continue
        for line in text.splitlines():
            fields = line.split()
            # <expiry> <mac> <address> <hostname> <client-id>; the file also
            # carries a DUID line that parses as none of that.
            if len(fields) < 4 or fields[1].count(':') != 5:
                continue
            try:
                ipaddress.ip_address(fields[2])
            except ValueError:
                continue
            found[fields[2]] = {'mac': fields[1].lower(),
                                'hostname': '' if fields[3] == '*' else fields[3]}
    return found


def read_reservations(root=Path('/')):
    """Addresses pinned to a device, whichever DHCP server is in use."""
    pinned = set()
    try:
        tree = ElementTree.parse(str(root / 'conf/config.xml'))
    except (OSError, ElementTree.ParseError):
        return pinned
    for path, _, address in RESERVATIONS:
        for node in tree.getroot().findall(path):
            value = (node.findtext(address) or '').strip()
            if value:
                pinned.add(value)
    return pinned


def uplink_interface(run):
    """The interface the default route leaves by, whose neighbours are not ours."""
    result = run(['/sbin/route', '-n', 'get', 'default'], check=False)
    if result.returncode != 0:
        return ''
    found = re.search(r'interface:\s*(\S+)', result.stdout.decode(errors='replace'))
    return found.group(1) if found else ''


def local_addresses(run):
    """The router's own addresses, which are never a device to steer."""
    result = run(['/sbin/ifconfig', '-a'], check=False)
    if result.returncode != 0:
        return set()
    text = result.stdout.decode(errors='replace')
    return set(re.findall(r'\binet6?\s+([0-9a-fA-F.:]+)', text))


def read_neighbours(run):
    """Devices the router has spoken to on a link of its own.

    Neighbours on the uplink are the ISP's, not the household's, and a
    link-local address names an interface rather than a device: neither can
    stand in a rule, and offering them would only invite a policy that matches
    nothing or the wrong thing.
    """
    skip = uplink_interface(run)
    found = {}
    for args, pattern in ((['/usr/sbin/arp', '-an'],
                           r'\((\S+?)\) at ([0-9a-fA-F:]{17}) on (\S+)'),
                          (['/usr/sbin/ndp', '-an'],
                           r'^(\S+?)\s+([0-9a-fA-F:]{17})\s+(\S+)')):
        result = run(args, check=False)
        if result.returncode != 0:
            continue
        for address, mac, interface in re.findall(pattern, result.stdout.decode(errors='replace'), re.M):
            if interface == skip or '%' in address:
                continue
            try:
                parsed = ipaddress.ip_address(address)
            except ValueError:
                continue
            if parsed.is_link_local or parsed.is_loopback or parsed.is_multicast:
                continue
            found.setdefault(address, mac.lower())
    return found


def known_devices(run, root=Path('/')):
    """What the router knows about the devices on it, for the policy picker.

    Only the address ever reaches a rule: Mihomo matches source addresses, and
    by the time a packet reaches it the link-layer address is long gone. The
    hardware address is carried here so a device can be recognised, and so the
    two ways an address stops identifying it can be pointed out.
    """
    leases = read_leases(root)
    reserved = read_reservations(root)
    neighbours = read_neighbours(run)
    ours = local_addresses(run)
    devices = []
    for address in (set(leases) | set(neighbours)) - ours:
        lease = leases.get(address, {})
        mac = lease.get('mac') or neighbours.get(address, '')
        devices.append({'address': address, 'mac': mac,
                        'hostname': lease.get('hostname', ''),
                        'reserved': address in reserved,
                        'randomised_mac': randomised_mac(mac)})
    devices.sort(key=lambda d: (ipaddress.ip_address(d['address']).version,
                                ipaddress.ip_address(d['address'])))
    return devices


def reloadable(current, wanted):
    """Whether two rendered configurations differ only in what a running core takes live."""
    def rest(config, allowed):
        return {key: value for key, value in config.items() if key not in allowed}
    dns = [config.get('dns') if isinstance(config.get('dns'), dict) else {} for config in (current, wanted)]
    return (rest(current, RELOAD_KEYS | {'dns'}) == rest(wanted, RELOAD_KEYS | {'dns'})
            and rest(dns[0], RELOAD_DNS_KEYS) == rest(dns[1], RELOAD_DNS_KEYS))


def routing_settings(settings):
    """Bypassed clients need DNS answers usable on their ordinary route."""
    result = dict(settings)
    if result.get('transparent') and result.get('dns_mode') == 'fake-ip':
        result['dns_mode'] = 'redir-host'
    for field in ('dns_default', 'dns_nameserver', 'dns_proxy_nameserver'):
        values = result.get(field)
        if isinstance(values, list):
            result[field] = [normalize_dns_server(field, value)
                             if isinstance(value, str) else value for value in values]
    return result


def device_routing_policy(settings, candidates=None):
    """Describe source selection without exposing firewall implementation."""
    if not settings.get('transparent'):
        return []
    selected = capture_interfaces(settings.get('capture_interfaces'))
    scope = []
    if selected:
        known = {item['name']: item for item in candidates or []}
        labels = [('%s (%s)' % (known[name]['descr'], name)) if name in known else name for name in selected]
        scope.append('Capture only from: ' + ', '.join(labels) + '.')
        if candidates is not None:
            missing = [name for name in selected if name not in known]
            if missing:
                scope.append('Not captured because they are missing, disabled or WAN-like: ' + ', '.join(missing) + '.')
            elif not any(':' not in net or settings.get('ipv6') for name in selected for net in known[name]['networks']):
                scope.append('None of the selected interfaces has an address to capture from.')
    mode = settings.get('device_mode', 'off')
    networks = device_networks(settings.get('device_list'))
    if mode == 'off' or not networks:
        return scope + ['Internal devices may enter TUN.',
                        'Router traffic and WAN connections bypass TUN.', dns_scope_summary(settings)]
    action = 'Enter TUN' if mode == 'whitelist' else 'Bypass TUN'
    other = 'Other devices bypass TUN.' if mode == 'whitelist' else 'Other internal devices may enter TUN.'
    return scope + [action + ': ' + str(net) for net in networks] + [other,
            'Router traffic and WAN connections bypass TUN.', dns_scope_summary(settings)]


def dns_scope_summary(settings):
    """Who the chosen DNS scope answers through Mihomo, in the policy summary's words."""
    chosen = settings.get('dns_scope', DNS_SCOPE_DEFAULT)
    if chosen == 'captured':
        return 'DNS: Mihomo answers the router DNS for devices captured above; other devices and this router use the router DNS.'
    if chosen == 'all' and not settings.get('router_dns'):
        return 'DNS: with the full preset, Mihomo answers every device that uses the router DNS, bypassed devices included.'
    return 'DNS: every device that uses the router DNS is answered by it.'


# What a subscription that ships no DNS policy gets instead of nothing. It sits
# UNDER the subscription, so a provider that states its own dns block keeps it in
# full: the two are never blended, because half of one policy and half of another
# resolves neither correctly.
BASELINE_DNS = {
    'enable': True,
    'prefer-h3': False,
    'use-hosts': True,
    'use-system-hosts': True,
    # respect-rules needs the proxy path up before the first lookup resolves,
    # which is a bootstrap loop on a router that has just started.
    'respect-rules': False,
    # Bootstrap servers must be IP-hosted, or there is nothing to resolve them with.
    'default-nameserver': ['223.5.5.5', '119.29.29.29'],
    'proxy-server-nameserver': ['https://dns.alidns.com/dns-query', 'https://doh.pub/dns-query'],
    'nameserver': ['https://dns.alidns.com/dns-query', 'https://doh.pub/dns-query'],
    'nameserver-policy': {
        # Private names must go to the system resolver. A public DoH cannot answer
        # .lan, .local or a NAS hostname, so sending them there breaks the LAN.
        'geosite:private': ['system'],
        'geosite:cn': ['https://dns.alidns.com/dns-query', 'https://doh.pub/dns-query'],
        # Cloudflare by literal IP: its certificate carries IP SANs, so this
        # validates without skip-cert-verify. Google by IP would not.
        'geosite:geolocation-!cn': ['https://1.1.1.1/dns-query', 'https://1.0.0.1/dns-query'],
    },
    'fake-ip-range': '198.18.0.0/15',
    'fake-ip-filter-mode': 'blacklist',
    'fake-ip-filter': ['geosite:private', '*.lan', '*.local', '*.arpa', 'localhost',
                       'localhost.*', '+.msftconnecttest.com', '+.msftncsi.com',
                       '+.pool.ntp.org', 'time.*.com', 'time.*.gov', 'time.*.apple.com',
                       '+.push.apple.com', '+.market.xiaomi.com'],
}


# DNS scenes: where the router is deployed, stated once instead of in the
# subscription. A scene replaces only the upstream servers and their policy in
# the generated configuration; proxies, groups and rules are never touched, and
# the stored subscription is never rewritten. It sits ABOVE the subscription
# and UNDER the merge YAML, so a hand-written dns key still wins. The built-in
# servers are addressed by literal IP, so nothing needs resolving before DNS
# works. Every group of servers can be replaced (dns_scene_cn, dns_scene_global,
# dns_scene_bootstrap); an empty list means the built-in default. A replacement
# for the Chinese or the global servers may name a host, which the bootstrap
# servers then resolve, so the bootstrap servers themselves must be literal IPs.
# Abroad, the near side is the router DNS itself. The far side's servers are reached through one proxy group the operator
# names (dns_scene_group), pinned with #group, and the near side's with
# #DIRECT, so no answer depends on how the subscription rules route a DNS
# server's address: providers often pin 1.1.1.1 or 223.5.5.5 DIRECT.
DNS_SCENE_DEFAULT = 'subscription'
CLOUDFLARE_DOH = ('https://1.1.1.1/dns-query', 'https://1.0.0.1/dns-query')
CHINA_DOH = ('https://223.5.5.5/dns-query', 'https://120.53.53.53/dns-query')
DNS_SCENES = ('subscription', 'abroad', 'mainland')
SCENE_GROUP_LIMIT = 128


def pinned(servers, route):
    return [server + '#' + route for server in servers]


# The settings that replace a scene's servers, and the built-in default of each
# per scene. A missing or empty list means the default, so settings and backups
# from before these existed render exactly as they did.
SCENE_SERVER_FIELDS = ('dns_scene_cn', 'dns_scene_global', 'dns_scene_bootstrap')
SCENE_SERVER_LIMIT = 8
SCENE_SERVER_LENGTH = 256
SCENE_SERVER_SCHEMES = ('https', 'tls', 'quic', 'udp', 'tcp')
SCENE_SERVER_LABELS = {'dns_scene_cn': 'Chinese-name', 'dns_scene_global': 'global',
                       'dns_scene_bootstrap': 'bootstrap'}
SCENE_BOOTSTRAP_DEFAULT = {'abroad': (LOCAL_RESOLVER,), 'mainland': ('223.5.5.5', '119.29.29.29')}
SCENE_GLOBAL_DEFAULT = {'abroad': (LOCAL_RESOLVER,), 'mainland': CLOUDFLARE_DOH}


def scene_servers(scene, settings=None):
    """The effective (chinese, global, bootstrap) server lists of a scene, defaults filled in."""
    settings = settings or {}

    def chosen(field, default):
        stated = settings.get(field)
        return list(stated) if isinstance(stated, list) and stated else list(default)

    return (chosen('dns_scene_cn', CHINA_DOH),
            chosen('dns_scene_global', SCENE_GLOBAL_DEFAULT.get(scene, ())),
            chosen('dns_scene_bootstrap', SCENE_BOOTSTRAP_DEFAULT.get(scene, ())))


def scene_uses_router_dns(settings):
    """Whether the chosen scene asks the router DNS for names, so its silence costs more than local names."""
    scene = settings.get('dns_scene', DNS_SCENE_DEFAULT)
    if scene not in ('abroad', 'mainland'):
        return False
    return any(server_is_loopback(server) for server in sum(scene_servers(scene, settings), []))


def server_is_loopback(server):
    """Whether a scene server entry addresses this router itself."""
    try:
        host = server if '://' not in server else urlparse.urlsplit(server).hostname
        return host == 'localhost' or ipaddress.ip_address(host).is_loopback
    except (TypeError, ValueError):
        return False


def scene_dns(scene, group, settings=None):
    """The upstream keys of a scene, its far side reached through group; None for the subscription.

    settings may carry replacement server lists (SCENE_SERVER_FIELDS); an
    absent or empty one keeps the scene's built-in servers.
    """
    if scene not in ('abroad', 'mainland'):
        return None
    chinese, world, bootstrap = scene_servers(scene, settings)
    if scene == 'abroad':
        # Outside mainland China, reaching Chinese services: Chinese names
        # are asked of Chinese resolvers through the group, normally a China
        # node, so the answers are the ones a client inside China would get.
        # Nothing poisons DNS out here, so everything else is asked of the
        # router DNS, with its cache, blocklists and local names, exactly as
        # the devices that are not captured get it. A scene keeps Unbound off
        # Mihomo (captured scope only), and the router's own queries never
        # enter the tunnel, so this cannot loop.
        return {'default-nameserver': bootstrap,
                'proxy-server-nameserver': list(world),
                'direct-nameserver': list(world),
                'direct-nameserver-follow-policy': False,
                # Pinned, so a merge YAML that turns respect-rules back on
                # cannot send the router's loopback to a proxy.
                'nameserver': pinned(world, 'DIRECT'),
                'nameserver-policy': {'geosite:private': ['system'], 'geosite:cn': pinned(chinese, group)},
                'respect-rules': False}
    # Inside mainland China, reaching the rest of the world: Chinese names
    # resolve directly at Chinese resolvers, and every other name is asked
    # of the global servers (Cloudflare by default) through the group,
    # normally the proxy, so the answer is neither poisoned nor seen on the way.
    return {'default-nameserver': bootstrap,
            'proxy-server-nameserver': list(chinese),
            'direct-nameserver': list(chinese),
            'direct-nameserver-follow-policy': False,
            'nameserver': pinned(world, group),
            'nameserver-policy': {'geosite:private': ['system'], 'geosite:cn': pinned(chinese, 'DIRECT')},
            'respect-rules': False}


def check_scene_servers(field, values):
    """Refuse a replacement server list a scene could not use, naming the field."""
    label = 'The DNS scene %s servers' % SCENE_SERVER_LABELS[field]
    if values is None:
        return
    if not isinstance(values, list) or len(values) > SCENE_SERVER_LIMIT:
        raise Error('%s must be a list of at most %d entries.' % (label, SCENE_SERVER_LIMIT))
    seen = set()
    for value in values:
        if not isinstance(value, str) or not value or len(value) > SCENE_SERVER_LENGTH:
            raise Error('%s must be text of 1 to %d characters per entry.' % (label, SCENE_SERVER_LENGTH))
        if any(char.isspace() or ord(char) < 32 for char in value):
            raise Error('%s must not contain spaces or line breaks: %r.' % (label, value))
        if '#' in value:
            raise Error('%s must not contain #, which the scene adds itself for the route: %s' % (label, value))
        if value in seen:
            raise Error('%s repeat %s.' % (label, value))
        seen.add(value)
        try:
            bare = ipaddress.ip_address(value)
        except ValueError:
            bare = None
        if bare is not None:
            # A bare IPv6 address followed by #route is no longer recognised as
            # one by the core; the bootstrap list is never pinned.
            if bare.version == 6 and field != 'dns_scene_bootstrap':
                raise Error('%s must write an IPv6 address as a URL, such as udp://[%s] or '
                            'https://[%s]/dns-query: %s' % (label, value, value, value))
            continue
        if '://' not in value:
            raise Error('%s must be an IP address or a URL such as https://host/dns-query: %s' % (label, value))
        try:
            parsed = urlparse.urlsplit(value)
            host = parsed.hostname
            parsed.port
        except ValueError:
            raise Error('%s has an invalid address: %s' % (label, value)) from None
        if parsed.scheme not in SCENE_SERVER_SCHEMES:
            raise Error('%s must use one of %s: %s' % (label, ', '.join(SCENE_SERVER_SCHEMES), value))
        if not host or parsed.username is not None or parsed.password is not None:
            raise Error('%s need a host and no credentials: %s' % (label, value))
        if parsed.scheme == 'https' and len(parsed.path) < 2:
            raise Error('%s over https need a path, usually /dns-query: %s' % (label, value))
        if field == 'dns_scene_bootstrap':
            try:
                ipaddress.ip_address(host)
            except ValueError:
                raise Error('The DNS scene bootstrap servers must be addressed by literal IP, because '
                            'they are what resolves every other server: ' + value) from None


# Upstream keys a scene owns. A subscription value for one the scene does not
# state is dropped as well, because half of one policy and half of another
# resolves neither correctly.
SCENE_DNS_KEYS = ('default-nameserver', 'proxy-server-nameserver', 'direct-nameserver',
                  'direct-nameserver-follow-policy', 'nameserver', 'nameserver-policy',
                  'fallback', 'fallback-filter', 'respect-rules')


def check_scene_group(value):
    """A proxy group name as it may follow # in a DNS server address."""
    if (not isinstance(value, str) or len(value) > SCENE_GROUP_LIMIT or value != value.strip()
            or any(char in value for char in '#&=%\r\n\t\x00')):
        raise Error('The DNS scene route must be a proxy group name without #, &, =, % or line breaks.')


SCENE_COMPANIONS = ('dns_scene', 'dns_scene_group', 'dns_scope', 'router_dns', 'dns_override')


def check_scene_save(settings):
    """Refuse saving a scene beside a switch that would touch Unbound or replace its servers.

    Only a save states this intent; settings read back are never refused for
    it (see scene_active()).
    """
    if not scene_chosen(settings):
        return
    if not settings.get('dns_scene_group'):
        raise Error('A DNS scene needs the proxy group its far side is reached through. '
                    'If the list is empty, apply the subscription first.')
    if settings.get('dns_scope', DNS_SCOPE_DEFAULT) != 'captured':
        raise Error('A DNS scene requires the DNS scope "Only devices captured by transparent routing".')
    if settings.get('router_dns'):
        raise Error('A DNS scene replaces the upstream servers, so router DNS must be off.')
    if settings.get('dns_override'):
        raise Error('A DNS scene replaces the upstream servers, so Override subscription DNS must be off.')


def proxy_names(data):
    """Every name a DNS server may be pinned to: the subscription's groups and proxies, and DIRECT."""
    names = ['DIRECT']
    for key in ('proxy-groups', 'proxies'):
        for entry in data.get(key) or []:
            if isinstance(entry, dict) and isinstance(entry.get('name'), str) and entry['name'] not in names:
                names.append(entry['name'])
    return names


def proxy_groups(data):
    """The subscription's proxy group names, in order, for the page to offer."""
    return [entry['name'] for entry in data.get('proxy-groups') or []
            if isinstance(entry, dict) and isinstance(entry.get('name'), str)]


def apply_scene(result, settings):
    """Replace the upstream servers of a merged subscription with the chosen scene's.

    Only the scene's DNS keys change. nameserver-policy is replaced as a
    whole rather than deep-merged, so no provider entry survives beside it.
    A scene that is not in force (scene_active()) changes nothing.
    """
    if not scene_active(settings):
        return result
    scene, group = settings['dns_scene'], settings['dns_scene_group']
    result = dict(result)
    dns = dict(result['dns']) if isinstance(result.get('dns'), dict) else {}
    for key in SCENE_DNS_KEYS:
        dns.pop(key, None)
    dns.setdefault('enable', True)
    dns.update(scene_dns(scene, group, settings))
    result['dns'] = dns
    return result


def baseline(data):
    """Fill in what the subscription leaves out, and nothing it states itself."""
    result = {}
    if not (isinstance(data.get('dns'), dict) and data['dns']):
        result['dns'] = copy.deepcopy(BASELINE_DNS)
    if not isinstance(data.get('profile'), dict) or 'store-selected' not in data['profile']:
        # Without this the core forgets which proxy each group is set to every
        # time it restarts, and a group falls back to whatever its provider
        # listed first. Restarting happens on a subscription update, a reboot
        # and every transparent routing change, and the first entry is usually
        # DIRECT -- so the node the operator picked in the panel silently stops
        # being used and everything goes out unproxied.
        result.setdefault('profile', {})['store-selected'] = True
    return result


# DNS upstreams the user may state instead of the ones the subscription ships.
# An empty list means "whatever the subscription provides", never "none".
DNS_SERVER_FIELDS = {'dns_default': 'default-nameserver', 'dns_nameserver': 'nameserver',
                     'dns_proxy_nameserver': 'proxy-server-nameserver'}
DNS_SERVER_LIMIT = 8
# Accepted beside an address: mihomo resolves these through the host itself.
DNS_SERVER_ALIASES = ('system', 'dhcp')


def dot_tls_name_compat(value):
    """Translate an Unbound-style IP plus TLS name into Mihomo's hostname form."""
    try:
        parsed = urlparse.urlsplit(value)
        host, port = parsed.hostname, parsed.port
        literal = str(ipaddress.ip_address(host))
    except (AttributeError, TypeError, ValueError):
        return None
    if (parsed.scheme != 'tls' or parsed.username is not None or parsed.password is not None
            or parsed.path or parsed.query or not parsed.fragment):
        return None
    server_name, separator, parameters = parsed.fragment.partition('&')
    labels = server_name.split('.')
    if (len(server_name) <= 15 or len(server_name) > 253 or len(labels) < 2
            or any(not re.fullmatch(r'[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?', label)
                   for label in labels)):
        return None
    normalized = 'tls://' + server_name + (':' + str(port) if port is not None else '')
    return literal, normalized + ('#' + parameters if separator else '')


def normalize_dns_server(field, value):
    """Keep interface selectors while repairing a copied Unbound DoT endpoint."""
    compatible = dot_tls_name_compat(value)
    if compatible is None:
        return value
    # Bootstrap must stay addressable before DNS works. The copied TLS name is
    # used by the encrypted upstream fields; its literal endpoint bootstraps it.
    return compatible[0] if field == 'dns_default' else compatible[1]


def dns_server_host(value):
    """The host a DNS upstream points at, whatever syntax states it."""
    text = value.split('#', 1)[0]
    if '://' in text:
        text = text.split('://', 1)[1].split('/', 1)[0]
    if text.startswith('['):
        return text[1:].split(']', 1)[0]
    # A single colon is a port; several mean the address itself is IPv6.
    return text.rsplit(':', 1)[0] if text.count(':') == 1 else text


def check_dns_servers(field, values):
    if not isinstance(values, list) or len(values) > DNS_SERVER_LIMIT:
        raise Error("At most %d DNS servers may be listed per field." % DNS_SERVER_LIMIT)
    for value in values:
        if (not isinstance(value, str) or not value.strip() or value != value.strip()
                or any(char in value for char in " \t\r\n\x00")):
            raise Error("A DNS server must be a single address without spaces.")
        normalize_dns_server(field, value)
        if value in DNS_SERVER_ALIASES and field != 'dns_default':
            continue
        if field != 'dns_default':
            continue
        # Bootstrap servers resolve the other servers, so nothing can resolve them,
        # and mihomo itself rejects anything here that is not a bare address.
        try:
            ipaddress.ip_address(dns_server_host(value))
        except ValueError:
            raise Error("Default nameservers must be addressed by literal IP, because "
                        "they are what resolves every other server: " + value) from None


# Simple switches for the settings a user changes most often. They are applied
# UNDER the merge YAML, so a hand-written override always wins. When an overlay
# states one of these keys in its canonical form, absorb_switches() lifts it into
# the switch instead, so the UI never shows a value the config contradicts.
# dns_scope is not a YAML switch, but it shares the fill-in: an installation
# from before it existed reads as the scope it always had.
SWITCH_DEFAULTS = {'router_dns': False, 'dns_override': False, 'ipv6': False, 'dns_hijack': True,
                   'dns_mode': DNS_MODE_DEFAULT, 'geo_source': GEO_SOURCE_DEFAULT,
                   'mixed_port': 7890, 'socks_port': 7891, 'allow_lan': False,
                   'bind_address': '127.0.0.1', 'tun_stack': 'gvisor', 'tun_mtu': 1420,
                   'dns_scope': DNS_SCOPE_DEFAULT, 'dns_scene': DNS_SCENE_DEFAULT, 'dns_scene_group': ''}
# Bumped only to re-seed the switches from an installation that predates them.
# A new key that SWITCH_DEFAULTS fills in needs no bump: re-seeding would also
# turn dns_override back on for every router with a manual DNS field.
SWITCH_SCHEMA = 4
# gVisor needs no kernel support and is what the presets ship; system is faster
# where the host can carry it; mixed uses system for TCP and gVisor for UDP.
TUN_STACKS = ('gvisor', 'system', 'mixed')
PORT_LIMIT = 65535
DNS_LISTEN_PORT = 1053
MTU_RANGE = (576, 9000)
CONTROLLER_PORT = 9090
LOOPBACK_CONTROLLER = '127.0.0.1:%d' % CONTROLLER_PORT
ANY_CONTROLLER = '0.0.0.0:%d' % CONTROLLER_PORT


def switch_overlay(settings):
    """Base overlay produced by the simple switches."""
    ipv6 = bool(settings.get('ipv6', False))
    overlay = {
        'ipv6': ipv6,
        'mixed-port': int(settings.get('mixed_port', SWITCH_DEFAULTS['mixed_port'])),
        'socks-port': int(settings.get('socks_port', SWITCH_DEFAULTS['socks_port'])),
        'allow-lan': bool(settings.get('allow_lan', False)),
        'bind-address': str(settings.get('bind_address') or SWITCH_DEFAULTS['bind_address']),
        'dns': {'ipv6': ipv6,
                'enhanced-mode': settings.get('dns_mode', DNS_MODE_DEFAULT)},
        'tun': {'dns-hijack': list(HIJACK_TARGETS) if settings.get('dns_hijack', True) else [],
                'stack': settings.get('tun_stack') or SWITCH_DEFAULTS['tun_stack'],
                'mtu': int(settings.get('tun_mtu', SWITCH_DEFAULTS['tun_mtu']))},
        'geox-url': dict(GEO_SOURCES[settings.get('geo_source') or GEO_SOURCE_DEFAULT]),
        'geodata-mode': True, 'geo-auto-update': True, 'geo-update-interval': GEO_UPDATE_HOURS,
    }
    # Router DNS owns every upstream, so a stated server would contradict it.
    if not settings.get('router_dns') and settings.get('dns_override'):
        for field, key in DNS_SERVER_FIELDS.items():
            stated = settings.get(field)
            if stated:
                overlay['dns'][key] = [normalize_dns_server(field, value) for value in stated]
    return overlay


def switch_conflicts(rendered, settings):
    """Switches whose effective value the merge YAML overrode."""
    dns = rendered.get('dns') or {}
    tun = rendered.get('tun') or {}
    wanted = switch_overlay(settings)
    out = []
    if dns.get('ipv6') is not wanted['dns']['ipv6']:
        out.append('ipv6')
    if dns.get('enhanced-mode') != wanted['dns']['enhanced-mode']:
        out.append('dns_mode')
    if bool(tun.get('dns-hijack')) is not bool(wanted['tun']['dns-hijack']):
        out.append('dns_hijack')
    for field, key in (('mixed_port', 'mixed-port'), ('socks_port', 'socks-port'),
                       ('allow_lan', 'allow-lan'), ('bind_address', 'bind-address')):
        if key in rendered and rendered[key] != wanted[key]:
            out.append(field)
    # A stopped TUN carries the inert values render() forces, not a conflict.
    if tun.get('enable'):
        for field, key in (('tun_stack', 'stack'), ('tun_mtu', 'mtu')):
            if key in tun and tun[key] != wanted['tun'][key]:
                out.append(field)
    return out


def absorb_switches(overlay, settings):
    """Lift canonical switch values out of an overlay into the settings.

    A value the switches cannot express (a custom dns-hijack target list, an
    unknown DNS mode) is deliberately left in the overlay, where it keeps
    winning; switch_conflicts() then reports it to the user.
    """
    if not isinstance(overlay, dict):
        return settings
    settings = dict(settings)
    dns = overlay.get('dns') if isinstance(overlay.get('dns'), dict) else {}
    tun = overlay.get('tun') if isinstance(overlay.get('tun'), dict) else {}

    top6, dns6 = overlay.get('ipv6'), dns.get('ipv6')
    stated = [v for v in (top6, dns6) if v is not None]
    if stated and all(isinstance(v, bool) for v in stated) and len(set(stated)) == 1:
        settings['ipv6'] = stated[0]
        overlay.pop('ipv6', None)
        dns.pop('ipv6', None)

    if dns.get('enhanced-mode') in DNS_MODES:
        settings['dns_mode'] = dns.pop('enhanced-mode')

    for field, key in (('mixed_port', 'mixed-port'), ('socks_port', 'socks-port')):
        port = overlay.get(key)
        # bool is an int, and "allow-lan: true" next door makes that a live risk.
        if isinstance(port, int) and not isinstance(port, bool) and 1 <= port <= PORT_LIMIT:
            settings[field] = port
            overlay.pop(key)
    if isinstance(overlay.get('allow-lan'), bool):
        settings['allow_lan'] = overlay.pop('allow-lan')
    if isinstance(overlay.get('bind-address'), str) and overlay['bind-address']:
        settings['bind_address'] = overlay.pop('bind-address')
    if tun.get('stack') in TUN_STACKS:
        settings['tun_stack'] = tun.pop('stack')
    mtu = tun.get('mtu')
    if isinstance(mtu, int) and not isinstance(mtu, bool) and MTU_RANGE[0] <= mtu <= MTU_RANGE[1]:
        settings['tun_mtu'] = tun.pop('mtu')

    # The controller is settings policy now, so leaving it here would display a
    # value the rendered configuration ignores.
    controller = overlay.get('external-controller')
    if isinstance(controller, str) and ':' in controller:
        host, _, port = controller.rpartition(':')
        if host in ('127.0.0.1', '0.0.0.0') and port.isdigit():
            settings['controller'] = controller
            overlay.pop('external-controller')

    lifted_dns = False
    for field, key in DNS_SERVER_FIELDS.items():
        stated = dns.get(key)
        if isinstance(stated, list) and all(isinstance(v, str) for v in stated):
            settings[field] = list(stated)
            dns.pop(key)
            lifted_dns = True
    if lifted_dns:
        settings['dns_override'] = True

    urls = overlay.get('geox-url')
    if isinstance(urls, dict):
        for name, known in GEO_SOURCES.items():
            if urls == known:
                settings['geo_source'] = name
                overlay.pop('geox-url')
                break

    hijack = tun.get('dns-hijack')
    if isinstance(hijack, list) and (not hijack or hijack == HIJACK_TARGETS):
        settings['dns_hijack'] = bool(hijack)
        tun.pop('dns-hijack')

    for key, section in (('dns', dns), ('tun', tun)):
        if overlay.get(key) is section and not section:
            overlay.pop(key)
    return settings


def adopt_switches(rendered, settings):
    """Seed the switches from a configuration rendered before they existed.

    Upgrades must not change behaviour, so the effective values win over the
    defaults. The stored overlay is absorbed afterwards and overrides this,
    because it states intent while a rendered file only states the outcome.
    """
    settings = dict(settings)
    dns = rendered.get('dns') if isinstance(rendered.get('dns'), dict) else {}
    tun = rendered.get('tun') if isinstance(rendered.get('tun'), dict) else {}
    for value in (rendered.get('ipv6'), dns.get('ipv6')):
        if isinstance(value, bool):
            settings['ipv6'] = value
            break
    # A disabled section carries the inert state render() forces, not an intent.
    if dns.get('enable') is True and dns.get('enhanced-mode') in DNS_MODES:
        settings['dns_mode'] = dns['enhanced-mode']
    if tun.get('enable') is True and isinstance(tun.get('dns-hijack'), list):
        settings['dns_hijack'] = bool(tun['dns-hijack'])
    for field, key in (('mixed_port', 'mixed-port'), ('socks_port', 'socks-port')):
        if isinstance(rendered.get(key), int) and not isinstance(rendered.get(key), bool):
            settings[field] = rendered[key]
    if isinstance(rendered.get('allow-lan'), bool):
        settings['allow_lan'] = rendered['allow-lan']
    if isinstance(rendered.get('bind-address'), str) and rendered['bind-address']:
        settings['bind_address'] = rendered['bind-address']
    # An inert section carries what render() forces, not what was intended.
    if tun.get('enable') is True:
        if tun.get('stack') in TUN_STACKS:
            settings['tun_stack'] = tun['stack']
        if isinstance(tun.get('mtu'), int) and not isinstance(tun.get('mtu'), bool):
            settings['tun_mtu'] = tun['mtu']
    for name, known in GEO_SOURCES.items():
        if rendered.get('geox-url') == known:
            settings['geo_source'] = name
            break
    return settings


def orphan_policy_keys(base, overlay):
    """Merge YAML policy keys that match nothing the subscription states.

    nameserver-policy is a mapping, so an overlay entry replaces a provider one
    only when the key matches character for character. A provider that renames
    its key, or a typo in ours, turns the override into a new entry beside the
    one it was meant to replace: both stay in force, and nothing reports it.
    """
    def policy(mapping):
        dns = mapping.get('dns') if isinstance(mapping.get('dns'), dict) else {}
        value = dns.get('nameserver-policy') if isinstance(dns, dict) else None
        return value if isinstance(value, dict) else {}
    existing = policy(base)
    return [key for key in policy(overlay) if key not in existing]


def switch_overrides(overlay):
    """Switch keys a hand-written overlay still dictates after absorption."""
    probe = copy.deepcopy(overlay) if isinstance(overlay, dict) else {}
    absorb_switches(probe, {})
    dns = probe.get('dns') if isinstance(probe.get('dns'), dict) else {}
    tun = probe.get('tun') if isinstance(probe.get('tun'), dict) else {}
    out = []
    if 'ipv6' in probe or 'ipv6' in dns:
        out.append('ipv6')
    if 'enhanced-mode' in dns:
        out.append('dns_mode')
    if 'dns-hijack' in tun:
        out.append('dns_hijack')
    if 'geox-url' in probe:
        out.append('geo_source')
    for field, key in (('mixed_port', 'mixed-port'), ('socks_port', 'socks-port'),
                       ('allow_lan', 'allow-lan'), ('bind_address', 'bind-address')):
        if key in probe:
            out.append(field)
    for field, key in (('tun_stack', 'stack'), ('tun_mtu', 'mtu')):
        if key in tun:
            out.append(field)
    out.extend(field for field, key in DNS_SERVER_FIELDS.items() if key in dns)
    return out


def redirect_conflict(result):
    """Name the first configured listener that already takes the redirect port."""
    for key in ('port', 'socks-port', 'mixed-port', 'redir-port', 'tproxy-port'):
        if type(result.get(key)) is int and result[key] == REDIRECT_PORT:
            return key
    for key, value in (('dns.listen', (result.get('dns') or {}).get('listen', '')),
                       ('external-controller', result.get('external-controller', '')),
                       ('external-controller-tls', result.get('external-controller-tls', ''))):
        if isinstance(value, str) and value.rsplit(':', 1)[-1] == str(REDIRECT_PORT):
            return key
    for listener in result.get('listeners') or []:
        if isinstance(listener, dict) and type(listener.get('port')) is int and listener['port'] == REDIRECT_PORT:
            return 'listeners'
    return None


def render(data, settings, transparent=None, overlay=None, upstreams='', ipv6_advertised=False, local_names=()):
    # ipv6_advertised is the IPv6 offer under router DNS, and otherwise the
    # answer a captured scope is decided with (Manager.start_context()).
    result = apply_scene(merge_yaml(baseline(data), data), settings)
    router_dns = settings.get('router_dns', False)
    if router_dns:
        result = merge_yaml(result, {'dns': {
            'nameserver': ['127.0.0.1'], 'proxy-server-nameserver': ['127.0.0.1'],
            'default-nameserver': ['127.0.0.1'], 'nameserver-policy': {}}})
        # An empty policy replaces the provider policy rather than deep-merging it.
        result['dns']['nameserver-policy'] = {}
    result = merge_yaml(result, switch_overlay(settings))
    if overlay is None:
        overlay = parse_yaml((Path(__file__).resolve().parents[3] / 'share/mihomo/presets/full.yaml').read_bytes())
        if settings.get('controller'):
            overlay['external-controller'] = settings['controller']
    result = merge_yaml(result, overlay)
    # The core accepts a server pinned to a group it does not have and fails
    # every query sent there, so a route the final configuration lacks --
    # after the merge YAML, which may replace the groups -- is refused by name.
    if scene_active(settings) and settings['dns_scene_group'] not in proxy_names(result):
        raise Error('The DNS scene routes through "%s", which the configuration does not have. '
                    'Choose another group on the DNS tab.' % settings['dns_scene_group'])
    enabled = settings["transparent"] if transparent is None else transparent
    dns = result.get("dns", {})
    if not isinstance(dns, dict):
        raise Error("The dns section must be a mapping.")
    tun = result.get('tun', {})
    if not isinstance(tun, dict):
        raise Error("The tun section must be a mapping.")
    for section in (tun, dns):
        if 'enable' in section and not isinstance(section['enable'], bool):
            raise Error("TUN and DNS enablement must be boolean values.")
    if not enabled:
        tun.update(enable=False, **{'auto-route': False, 'strict-route': False, 'dns-hijack': []})
        dns.update(enable=False, listen='')
    tun['device'] = 'tun_mihomo'
    # Transparent routing belongs to the plugin's source policy, never FIB0.
    # Enforce this after merging so subscription/merge YAML cannot re-enable
    # the global routes that also capture unrelated DNAT replies.
    tun.update(**{'auto-route': False, 'strict-route': False, 'auto-redirect': False})
    if tun.get('enable') and dns.get('enable') and dns.get('enhanced-mode') == 'fake-ip':
        dns['enhanced-mode'] = 'redir-host'
    result["dns"] = dns
    result['tun'] = tun
    result.update({
        "external-ui": result.get('external-ui', HOME + "/ui"),
        "external-ui-url": result.get('external-ui-url', DEFAULT_UI_URL), "secret": settings["secret"],
        "external-controller": settings.get('controller') or LOOPBACK_CONTROLLER,
    })
    for key in ('port', 'socks-port', 'mixed-port', 'redir-port', 'tproxy-port'):
        value = result.get(key, 0)
        if isinstance(value, bool) or not isinstance(value, int) or not 0 <= value <= 65535 or value == 53:
            raise Error("Proxy listener ports must be valid and cannot use port 53.")
    for value in (dns.get('listen', ''), result.get('external-controller', ''), result.get('external-controller-tls', '')):
        if value:
            if not isinstance(value, str) or ':' not in value:
                raise Error('Listeners require a numeric port other than 53.')
            port = value.rsplit(':', 1)[-1]
            if not re.fullmatch('[0-9]{1,5}', port) or not 0 <= int(port) <= 65535 or int(port) == 53:
                raise Error('Listeners require a numeric port other than 53.')
    listeners = result.get('listeners')
    if listeners is None:
        listeners = []
    if not isinstance(listeners, list):
        raise Error('Additional listeners must be a list.')
    for listener in listeners:
        if not isinstance(listener, dict):
            raise Error('Additional listeners must be mappings.')
        port = listener.get('port', 0)
        if isinstance(port, bool) or not isinstance(port, int) or not 0 <= port <= 65535 or port == 53:
            raise Error("Additional listeners cannot bind port 53.")
        if listener.get('name') == REDIRECT_LISTENER:
            raise Error('The listener name %s is reserved.' % REDIRECT_LISTENER)
    # Transparent TCP reaches the core through a PF redirect to this loopback
    # listener. It is added after every merge so YAML cannot move or drop it,
    # and left out when the port is taken; routing then keeps TCP on the TUN.
    if tun.get('enable') is True and settings.get('tcp_redirect') is True and redirect_conflict(result) is None:
        listeners.append({'name': REDIRECT_LISTENER, 'type': 'redir',
                          'port': REDIRECT_PORT, 'listen': '127.0.0.1'})
    if listeners or 'listeners' in result:
        result['listeners'] = listeners
    # Captured devices ask Mihomo for everything, the router's local names
    # included, which only the router DNS can answer. Never with any other
    # effective scope: under 'all' the router DNS forwards to Mihomo, and
    # sending names back to it would loop. Router DNS already sends it all.
    if (local_names and not router_dns
            and effective_dns_scope(settings, result, ipv6_advertised)[0] == 'captured'):
        local_name_policy(dns, overlay, local_names)
    # Device selection belongs to native source routing before the TUN. It must
    # never rewrite provider rules or restrict clients using an explicit proxy.
    result['rules'] = result.get('rules', [])
    if router_dns:
        # An administrator who declared that captured devices get no IPv6 is
        # taken at their word: the status notes the offer instead.
        if (ipv6_advertised and not ipv6_restricted(settings)
                and not (result.get('ipv6') is True and dns.get('ipv6') is True)):
            raise Error("Clients are being offered IPv6 while Mihomo IPv6 is disabled. Validate IPv6 before enabling router DNS.")
        if dns.get('fallback'):
            raise Error("Remove DNS fallback upstreams from merge YAML before enabling router DNS.")
        result['rules'] = dns_transport_rules(upstreams) + result.get('rules', [])
    return yaml.safe_dump(result, allow_unicode=True, sort_keys=False).encode()


def dns_requested(settings, generated, ipv6_reaching=False):
    """Whether a generated configuration asks Unbound to forward to Mihomo.

    Only an effective 'all' scope asks: the full preset's shape, and router DNS
    off, because with it Unbound forwarding back to Mihomo would loop. Nothing
    here reads the device policy or the capture interfaces, so the request
    covers every client of the router resolver; a captured scope reaches its
    clients by redirect instead and never asks. Whether Unbound accepts it is
    the helper's answer, which a validating resolver declines.
    """
    return effective_dns_scope(settings, generated, ipv6_reaching)[0] == 'all'


def restores_direct_dns(settings):
    """Whether Unbound resolves on its own when Mihomo exits unexpectedly.

    Restore direct DNS on exit decides it for all devices. A captured scope
    always fails open, also while it answers every device because captured
    devices are given IPv6: the page hides the switch for that choice.
    """
    return bool(settings['dns_fallback']) or settings.get('dns_scope') == 'captured'


def kernel_kill_reasons(messages, pid):
    """Every reason the kernel message buffer gives for killing a Mihomo process with this pid, oldest first.

    The buffer keeps lines for days on a quiet router while pids wrap within
    hours, so a line may belong to an earlier process with the same pid; the
    caller tells them apart by how many there were when its core was armed.
    """
    return [bounded_routing_diagnostic(match.group(2)) or 'no reason given'
            for match in KERNEL_KILL.finditer(messages) if int(match.group(1)) == pid]


def kernel_kill_reason(reasons, known):
    """The kernel's reason for killing the armed core, from kernel_kill_reasons(), or None.

    known is how many lines that pid already had when the core was armed:
    only a line written after it can be this core's. Unknown counts as none.
    """
    if not reasons or len(reasons) <= (known or 0):
        return None
    return reasons[-1]


def exit_reason(killed):
    """Why the core is gone, as the log and the status say it."""
    return EXIT_KILLED % killed if killed else EXIT_UNEXPECTED


def go_memory_limit(physical):
    """GOMEMLIMIT for the core in bytes, or None while physical memory is unknown.

    Go's soft limit makes the collector work harder as the heap nears it, so
    garbage that a slow-growing core would otherwise keep is returned first.
    Unknown memory sets no limit rather than guess one.
    """
    if type(physical) is not int or physical <= 0:
        return None
    return max(physical * GOMEMLIMIT_PERCENT // 100, GOMEMLIMIT_FLOOR)


def memory_restart_limit(physical):
    """The resident size above which the watchdog restarts the core, or None while memory is unknown."""
    if type(physical) is not int or physical <= 0:
        return None
    return physical * MEMORY_RESTART_PERCENT // 100


def memory_text(value):
    """A byte count as the log and the status note show it."""
    if value >= 1024 ** 3:
        return '%.1f GB' % (value / 1024 ** 3)
    return '%d MB' % (value // 1024 ** 2)


# FreeBSD amd64 struct kinfo_proc, as process_identity.metadata() reads it:
# ki_pid at 72 and ki_start at 336 put segsz_t ki_rssize, the resident set in
# pages, at 264, right after vm_size_t ki_size.
KINFO_SIZE = 1088
KINFO_PID = 72
KINFO_RSSIZE = 264


def resident_bytes(raw, pid):
    """The resident size one kern.proc.pid record gives for pid, in bytes; None for any other layout."""
    if (not isinstance(raw, bytes) or len(raw) != KINFO_SIZE
            or struct.unpack_from('=i', raw)[0] != KINFO_SIZE
            or struct.unpack_from('=i', raw, KINFO_PID)[0] != pid):
        return None
    pages = struct.unpack_from('=q', raw, KINFO_RSSIZE)[0]
    return pages * os.sysconf('SC_PAGE_SIZE') if pages >= 0 else None


def ipv4_endpoint(address, port):
    """An IPv4 address and a TCP port as one client endpoint, (dotted address, port), or None.

    An IPv4-mapped IPv6 address counts as its IPv4 address; any other
    IPv6 address, a port outside 1-65535 or anything unparseable is None.
    """
    if isinstance(port, str) and re.fullmatch(r'[0-9]{1,5}', port):
        port = int(port)
    if type(port) is not int or not 0 < port < 65536 or not isinstance(address, str):
        return None
    try:
        parsed = ipaddress.ip_address(address)
    except ValueError:
        return None
    if parsed.version == 6:
        parsed = parsed.ipv4_mapped
    return (str(parsed), port) if parsed is not None else None


def listener_sockets(output, port):
    """The kernel's TCP sockets on 127.0.0.1:port in `netstat -an -p tcp` output, by client endpoint.

    FreeBSD prints an IPv4 endpoint as a.b.c.d.port. A line counts only when
    it has the protocol, both queue sizes, the local endpoint exactly
    127.0.0.1.port and an IPv4 client endpoint; the listener's own LISTEN
    line, headers, other sockets and IPv6 are skipped. The value is the set
    of states the endpoint's sockets are in: an old socket the core still
    holds can share its endpoint with a new one. A state that is missing or
    unknown is kept as it reads, so it holds the endpoint back like any
    state the caller does not act on.
    """
    local = '127.0.0.1.%d' % port
    sockets = {}
    for line in output.splitlines():
        fields = line.split()
        if (len(fields) < 5 or not fields[0].startswith('tcp') or fields[3] != local
                or not re.fullmatch(r'[0-9]+', fields[1]) or not re.fullmatch(r'[0-9]+', fields[2])):
            continue
        address, separator, client_port = fields[4].rpartition('.')
        endpoint = ipv4_endpoint(address, client_port) if separator and ':' not in address else None
        if endpoint is not None:
            sockets.setdefault(endpoint, set()).add(fields[5] if len(fields) > 5 else '')
    return sockets


def listener_listed(output, port):
    """Whether `netstat -an -p tcp` output has the LISTEN line of 127.0.0.1:port itself.

    The line is the protocol, both queue sizes, the local endpoint exactly
    127.0.0.1.port, the foreign endpoint *.* and the state LISTEN; one on
    every address (*.port) or on another port does not count.
    """
    pattern = r'^tcp\S*[ \t]+[0-9]+[ \t]+[0-9]+[ \t]+127\.0\.0\.1\.%d[ \t]+\*\.\*[ \t]+LISTEN[ \t]*$' % port
    return re.search(pattern, output, re.MULTILINE) is not None


def fast_path_connections(listed, port):
    """The fast TCP path's connections in the controller's GET /connections answer: (id, endpoint, bytes).

    Only TCP from a Redir inbound counts, and, where the core names the
    inbound's port, only one on the redirect port: an administrator's own
    redir listener is not the plugin's. Entries without a usable id, client
    endpoint or byte counters are left out. Raises ValueError when the
    answer is not a connection list; Mihomo answers null for none.
    """
    if not isinstance(listed, dict) or 'connections' not in listed:
        raise ValueError('the answer holds no connection list')
    entries = listed['connections']
    if entries is None:
        return []
    if not isinstance(entries, list):
        raise ValueError('the answer holds no connection list')
    connections = []
    for entry in entries:
        metadata = entry.get('metadata') if isinstance(entry, dict) else None
        if (not isinstance(metadata, dict) or metadata.get('type') != 'Redir'
                or metadata.get('network') != 'tcp'):
            continue
        inbound = metadata.get('inboundPort')
        if isinstance(inbound, str) and re.fullmatch(r'[0-9]{1,5}', inbound):
            inbound = int(inbound)
        if type(inbound) is int and inbound not in (0, port):
            continue
        ident, upload, download = entry.get('id'), entry.get('upload'), entry.get('download')
        endpoint = ipv4_endpoint(metadata.get('sourceIP'), metadata.get('sourcePort'))
        if (not isinstance(ident, str) or not re.fullmatch(r'[0-9A-Za-z-]{1,64}', ident) or endpoint is None
                or type(upload) is not int or type(download) is not int or upload < 0 or download < 0):
            continue
        connections.append((ident, endpoint, upload + download))
    return connections


def stale_connections(connections, sockets, seen, now):
    """Which fast TCP path connections to close through the controller, and the half-closed ones still being watched.

    connections are fast_path_connections() of a list read before sockets,
    the listener_sockets() netstat gave after it: every connection in the
    list then has its client socket among them, under its endpoint, unless
    the core has let go of it since. These are the connections whose client
    finished first, so the relay waits on the server side, which the
    controller's close ends. An endpoint whose sockets are all CLOSED is
    over, and its connections are closed at once ('closed'). One whose
    sockets are all in CLOSE_WAIT or CLOSED is watched by connection id: seen
    maps an id to when it was first found so and its upload plus download
    then, and a connection is closed ('idle') once STALE_IDLE seconds have
    passed with those bytes unchanged; a change starts the wait again. Any
    other state on the endpoint holds every connection on it back:
    ESTABLISHED may still be alive, and a FIN_WAIT_2 socket is
    held_sockets()'s to drop, since closing its connection here would only
    hide it. Returns the [(id, reason)] to close, those whose client closed
    first, and the new seen, which forgets every id no longer half-closed or
    listed.
    """
    closed, idle, watched = [], [], {}
    for ident, endpoint, total in connections:
        states = sockets.get(endpoint)
        if not states or not states <= STALE_CLIENT_DONE_STATES:
            continue
        if states == {'CLOSED'}:
            closed.append((ident, 'closed'))
            continue
        since, before = seen.get(ident, (now, total))
        if before != total:
            since = now
        watched[ident] = (since, total)
        if now - since >= STALE_IDLE:
            idle.append((ident, 'idle'))
    return closed + idle, watched


def held_sockets(connections, sockets, held, now):
    """Which client sockets in FIN_WAIT_2 to drop with tcpdrop, and those still being watched.

    connections and sockets are as for stale_connections(). A FIN_WAIT_2
    client socket means the core finished toward the client and its relay
    reads the client socket, which only a drop in the kernel ends. Such a
    socket is watched by its client endpoint, whether the controller still
    lists a connection for it or not: a connection closed through the
    controller, or forgotten by the core, leaves its socket held and
    unlisted. held maps an endpoint to when it was first found so and the
    upload plus download of the connections listed for it then, None while
    none is. The endpoint is due once STALE_IDLE seconds have passed with
    those bytes unchanged: a listed total that differs starts the wait
    again, and a list that no longer names it keeps the wait, because the
    core has then let go of its connection and nothing moves on it any more.
    Only an endpoint whose sockets are FIN_WAIT_2, or FIN_WAIT_2 beside
    CLOSED ones tcpdrop cannot reach, is watched (STALE_HELD_STATES), so an
    endpoint is never both closed through the controller and dropped.
    Returns the [endpoint] to drop and the new held, which forgets every
    endpoint no longer in FIN_WAIT_2 or no longer listed by netstat.
    """
    totals = {}
    for _, endpoint, total in connections:
        totals[endpoint] = totals.get(endpoint, 0) + total
    due, watched = [], {}
    for endpoint, states in sockets.items():
        if STALE_HELD_STATE not in states or not states <= STALE_HELD_STATES:
            continue
        total = totals.get(endpoint)
        since, before = held.get(endpoint, (now, total))
        if total is not None and total != before:
            since, before = now, total
        watched[endpoint] = (since, before)
        if now - since >= STALE_IDLE:
            due.append(endpoint)
    return due, watched


def atomic_write(path, content, mode=0o600, durable=True):
    """Replace path in one step; durable also forces the new content to disk first."""
    path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
    fd, temporary = tempfile.mkstemp(prefix="." + path.name + ".", dir=path.parent)
    try:
        with os.fdopen(fd, "wb") as stream:
            os.fchmod(stream.fileno(), mode)
            stream.write(content)
            stream.flush()
            if durable:
                os.fsync(stream.fileno())
        os.replace(temporary, path)
        if durable:
            directory = os.open(path.parent, os.O_RDONLY)
            try:
                os.fsync(directory)
            finally:
                os.close(directory)
    finally:
        with contextlib.suppress(FileNotFoundError):
            os.unlink(temporary)


class System:
    def __init__(self, process_reader=None, report=None):
        self.process_reader = process_reader
        # Told about a failure that must not fail the operation it happened in;
        # the Manager points it at the core's log.
        self.report = report
        # hw.physmem, once it has been read.
        self._physical = None

    def _core_group(self, config=None):
        return core_group(process_reader=self.process_reader, signaler=os.kill,
                          sleeper=time.sleep, config=str(config or Path(STATE) / 'config.yaml'))

    def _watch_group(self):
        return watch_group(process_reader=self.process_reader, signaler=os.kill,
                           sleeper=time.sleep)

    @staticmethod
    def _ownership(operation):
        try:
            return operation()
        except OwnershipError as error:
            raise Error('Exact Mihomo process ownership could not be established; no process was signalled.') from error

    # Whether captured devices are blocked for a restart this process makes:
    # stopping the core then leaves the block in place.
    holding = False

    def hold(self):
        """Block captured devices until release_hold(); whether they are."""
        self.holding = False
        value = json.loads(self.routing('hold').stdout)
        self.holding = isinstance(value, dict) and value.get('held') is True
        return self.holding

    def renew_hold(self):
        self.routing('renew')

    def release_hold(self):
        self.holding = False
        self.routing('release')

    def routing(self, action):
        result = self.run(['/usr/local/bin/python3', ROUTING_HELPER, action], timeout=90, check=False)
        if result.returncode:
            detail = bounded_routing_diagnostic(result.stderr.decode(errors='replace'))
            raise Error(detail or 'Transparent routing failed without a native diagnostic.')
        return result

    def run(self, args, timeout=45, check=True, cwd=None, input=None, env=None):
        try:
            options = {'input': input} if input is not None else {}
            if env is not None:
                options['env'] = env
            result = subprocess.run(args, capture_output=True, timeout=timeout, cwd=cwd, **options)
        except (subprocess.TimeoutExpired, OSError):
            raise Error("A system operation failed or timed out.") from None
        output = result.stdout + result.stderr
        # configctl reports failure as a bare ERR, which carries no other marker.
        failed_action = args[0] == "/usr/local/sbin/configctl" and (
            b"Execute error" in output or b"Error (" in output or output.strip() == b"ERR")
        if check and (result.returncode or failed_action):
            raise Error("A system operation failed; the previous configuration was retained.")
        return result

    def running(self):
        return self._ownership(self._core_group().running)

    def process_running(self, path, executable, arguments):
        """Check a non-signalled worker by exact kernel argv and executable."""
        try:
            text = Path(path).read_text().strip()
            if not re.fullmatch(r'[1-9][0-9]{0,9}', text):
                return False
            identity = self._core_group().identity(int(text))
            return bool(identity and identity['uid'] == os.geteuid()
                        and identity['executable'] == executable
                        and identity['argv'] == arguments)
        except (OSError, OwnershipError):
            return False

    def validate(self, candidate):
        data = parse_yaml(Path(candidate).read_bytes())
        tun = data.get('tun', {})
        if tun.get('enable') and tun.get('stack', 'gvisor') != 'gvisor':
            raise Error('This FreeBSD core supports only the gVisor TUN stack. Select gVisor before enabling transparent routing.')
        result = self.run(["/usr/local/bin/mihomo", "-t", "-d", HOME, "-f", str(candidate)], timeout=90, check=False)
        if result.returncode:
            raise Error("Mihomo rejected the configuration. No configuration was applied.")

    def recover_reloads(self):
        """Finish reloads whose configuration write was already made durable."""
        cron_pending = Path(STATE) / 'cron-reload-pending.json'
        if reload_receipt(cron_pending, {'remove', 'restore-cron'}) is not None:
            self.restore_cron()
        filter_pending = Path(STATE) / 'filter-reload-pending.json'
        if reload_receipt(filter_pending, {'enable-tun', 'remove'}) is not None:
            self.run(['/usr/local/sbin/configctl', 'filter', 'reload'], timeout=90)
            filter_pending.unlink(missing_ok=True)

    @staticmethod
    @contextlib.contextmanager
    def _tun_lock():
        state = Path(STATE)
        if state.is_symlink():
            raise Error('The Mihomo TUN ownership directory is unsafe.')
        state.mkdir(mode=0o700, parents=True, exist_ok=True)
        directory = state.stat()
        if (not stat.S_ISDIR(directory.st_mode) or directory.st_uid != os.geteuid()
                or stat.S_IMODE(directory.st_mode) != 0o700):
            raise Error('The Mihomo TUN ownership directory is not private.')
        path = state / 'tun-runtime-identity.lock'
        descriptor = os.open(path, os.O_CREAT | os.O_RDWR | os.O_NOFOLLOW, 0o600)
        with os.fdopen(descriptor, 'a') as lock:
            info = os.fstat(lock.fileno())
            if (not stat.S_ISREG(info.st_mode) or info.st_uid != os.geteuid()
                    or stat.S_IMODE(info.st_mode) != 0o600):
                raise Error('The Mihomo TUN ownership lock is invalid.')
            deadline = time.monotonic() + 2
            while True:
                try:
                    fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
                    break
                except BlockingIOError as error:
                    if time.monotonic() >= deadline:
                        raise Error('Mihomo TUN ownership is busy and will be retried.') from error
                    time.sleep(0.02)
            yield

    def tun_snapshot(self):
        result = self.run(['/sbin/ifconfig', '-v', 'tun_mihomo'], check=False)
        if result.returncode:
            return None
        try:
            text = result.stdout.decode('utf-8', errors='strict')
            header = re.match(r'tun_mihomo: flags=([0-9a-fA-F]+)\b.*\bmetric ([0-9]+) mtu ([0-9]+)', text)
            driver = re.search(r'^\s*drivername: (tun[0-9]+)\s*$', text, re.M)
            description = re.search(r'^\s*description: (.*)$', text, re.M)
            opener = re.search(r'^\s*Opened by PID ([0-9]+)\s*$', text, re.M)
            if header is None or driver is None:
                raise ValueError
            flags, metric, mtu = int(header.group(1), 16), int(header.group(2)), int(header.group(3))
            opened_by = int(opener.group(1)) if opener else None
            addresses = []
            for family, raw in re.findall(r'^\s*(inet6?)\s+(\S+)', text, re.M):
                address = ipaddress.ip_address(raw.split('%', 1)[0])
                if (family == 'inet') != (address.version == 4):
                    raise ValueError
                addresses.append(family + ':' + str(address))
            addresses = sorted(set(addresses))
            if (not 0 <= flags <= 0xffffffffffffffff
                    or not 0 <= metric < 2147483648 or not 0 < mtu <= 1048576
                    or len(addresses) > 16
                    or opened_by is not None and not 1 < opened_by < 2147483648):
                raise ValueError
            index = socket.if_nametoindex('tun_mihomo')
            value = {'name': 'tun_mihomo', 'index': index, 'driver': driver.group(1),
                     'metric': metric, 'mtu': mtu,
                     'description': description.group(1) if description else '',
                     'opened_by': opened_by, 'flags': flags, 'addresses': addresses}
            value['closed'] = not (flags & 0x41) and opened_by is None \
                and not addresses
            return value
        except (OSError, UnicodeError, ValueError):
            raise Error('The exact Mihomo TUN interface identity could not be read.') from None

    def _tun_receipt(self):
        path = Path(STATE) / 'tun-runtime-identity.json'
        try:
            descriptor = os.open(path, os.O_RDONLY | os.O_NOFOLLOW)
        except FileNotFoundError:
            return None
        with os.fdopen(descriptor, 'rb') as stream:
            before = os.fstat(stream.fileno())
            if (not stat.S_ISREG(before.st_mode) or before.st_uid != os.geteuid()
                    or stat.S_IMODE(before.st_mode) != 0o600 or before.st_size > 65536):
                raise Error('The Mihomo TUN ownership receipt is invalid; the interface was preserved.')
            raw = stream.read(65537)
            after = os.fstat(stream.fileno())
        if len(raw) > 65536 or any(getattr(before, field) != getattr(after, field) for field in
                ('st_dev', 'st_ino', 'st_size', 'st_mtime_ns', 'st_ctime_ns')):
            raise Error('The Mihomo TUN ownership receipt changed while it was read.')
        try:
            receipt = json.loads(raw)
        except (UnicodeError, ValueError, TypeError):
            raise Error('The Mihomo TUN ownership receipt is invalid; the interface was preserved.') from None
        stable = ('name', 'index', 'driver', 'metric', 'mtu')
        common = {'version', 'phase', *stable, 'description', 'core', 'opened'}
        phase = receipt.get('phase') if isinstance(receipt, dict) else None
        expected = common | ({'preclaim'} if phase == 'claiming' else set())
        core = receipt.get('core') if isinstance(receipt, dict) else None
        opened = receipt.get('opened') if isinstance(receipt, dict) else None
        if (not isinstance(receipt, dict) or set(receipt) != expected or receipt.get('version') != 1
                or phase not in ('claiming', 'owned') or receipt.get('name') != 'tun_mihomo'
                or type(receipt.get('index')) is not int or receipt['index'] <= 0
                or not re.fullmatch(r'tun[0-9]+', str(receipt.get('driver', '')))
                or type(receipt.get('metric')) is not int or not 0 <= receipt['metric'] < 2147483648
                or type(receipt.get('mtu')) is not int or not 0 < receipt['mtu'] <= 1048576
                or not re.fullmatch(r'Mihomo owner [0-9a-f]{32}', str(receipt.get('description', '')))
                or not valid_identity(core) or not self._core_group().child_matches(core)
                or not isinstance(opened, dict) or set(opened) != {'flags', 'addresses', 'opened_by'}
                or type(opened.get('flags')) is not int or not 0 <= opened['flags'] <= 0xffffffffffffffff
                or opened['flags'] & 0x41 != 0x41 or opened.get('opened_by') != core['pid']
                or not isinstance(opened.get('addresses'), list)
                or not 1 <= len(opened['addresses']) <= 16
                or any(not isinstance(value, str) for value in opened['addresses'])):
            raise Error('The Mihomo TUN ownership receipt is invalid; the interface was preserved.')
        try:
            canonical = []
            for value in opened['addresses']:
                family, separator, raw = value.partition(':')
                address = ipaddress.ip_address(raw)
                if not separator or family not in ('inet', 'inet6') \
                        or (family == 'inet') != (address.version == 4):
                    raise ValueError
                canonical.append(family + ':' + str(address))
            if opened['addresses'] != sorted(set(canonical)):
                raise ValueError
        except ValueError:
            raise Error('The Mihomo TUN ownership receipt is invalid; the interface was preserved.') from None
        if phase == 'claiming':
            preclaim = receipt['preclaim']
            if (not isinstance(preclaim, dict)
                    or set(preclaim) != {*stable, 'description', 'opened_by'}
                    or any(preclaim.get(key) != receipt[key] for key in stable)
                    or not isinstance(preclaim.get('description'), str)
                    or len(preclaim['description'].encode('utf-8')) > 255
                    or preclaim.get('opened_by') != core['pid']):
                raise Error('The pending Mihomo TUN ownership receipt is invalid; the interface was preserved.')
        return receipt

    @staticmethod
    def _write_tun_receipt(receipt):
        atomic_write(Path(STATE) / 'tun-runtime-identity.json',
                     (json.dumps(receipt, sort_keys=True) + '\n').encode())

    @staticmethod
    def _clear_tun_receipt():
        path = Path(STATE) / 'tun-runtime-identity.json'
        path.unlink(missing_ok=True)
        try:
            descriptor = os.open(path.parent, os.O_RDONLY | os.O_NOFOLLOW)
        except FileNotFoundError:
            return
        try:
            os.fsync(descriptor)
        finally:
            os.close(descriptor)

    def claim_tun(self, process_record):
        with self._tun_lock():
            core = process_record.get('child') if isinstance(process_record, dict) else None
            owner = self._core_group()
            if (not valid_identity(core) or not owner.child_matches(core) or not owner.same(core)):
                raise Error('The Mihomo TUN was not opened by the verified core.')
            current = self.tun_snapshot()
            if current is None or current['opened_by'] != core['pid']:
                raise Error('The Mihomo TUN was not opened by the verified core.')
            stable = ('name', 'index', 'driver', 'metric', 'mtu')
            receipt = self._tun_receipt()
            if receipt is None:
                receipt = {key: current[key] for key in stable}
                receipt.update(version=1, phase='claiming',
                               description='Mihomo owner ' + secrets.token_hex(16), core=core,
                               opened={key: current[key] for key in ('flags', 'addresses', 'opened_by')},
                               preclaim={key: current[key] for key in (*stable, 'description', 'opened_by')})
                self._write_tun_receipt(receipt)
            elif receipt['core'] != core:
                raise Error('The Mihomo TUN ownership belongs to another core identity.')
            exact = all(current.get(key) == receipt[key] for key in stable)
            opened = all(current.get(key) == receipt['opened'][key]
                         for key in ('flags', 'addresses', 'opened_by'))
            if receipt['phase'] == 'owned':
                if not exact or not opened or current['description'] != receipt['description']:
                    raise Error('The Mihomo TUN ownership marker changed externally.')
                return
            preclaim = receipt['preclaim']
            if (not exact or not opened
                    or current['description'] not in (preclaim['description'], receipt['description'])
                    or not owner.same(core)):
                raise Error('The Mihomo TUN changed during ownership claim.')
            if current['description'] == preclaim['description']:
                if self.tun_snapshot() != current or not owner.same(core):
                    raise Error('The Mihomo TUN changed before ownership could be marked.')
                self.run(['/sbin/ifconfig', 'tun_mihomo', 'description', receipt['description']])
            verified = self.tun_snapshot()
            if (verified is None or any(verified.get(key) != receipt[key] for key in (*stable, 'description'))
                    or verified['opened_by'] != core['pid'] or not owner.same(core)):
                raise Error('The Mihomo TUN ownership marker could not be verified.')
            receipt['phase'] = 'owned'
            receipt.pop('preclaim')
            self._write_tun_receipt(receipt)

    def destroy_owned_tun(self, prepare=None):
        with self._tun_lock():
            receipt = self._tun_receipt()
            current = self.tun_snapshot()
            if current is None:
                if receipt is not None:
                    self._clear_tun_receipt()
                return False, None
            if receipt is None:
                raise Error('An unowned interface named tun_mihomo was preserved.')
            stable = ('name', 'index', 'driver', 'metric', 'mtu')
            exact = all(current.get(key) == receipt[key] for key in stable)
            preclaim = receipt.get('preclaim', {})
            marked = current.get('description') == receipt['description']
            unmarked = receipt['phase'] == 'claiming' and current.get('description') == preclaim.get('description')
            if not exact or not (marked or unmarked) or not current['closed']:
                raise Error('The Mihomo TUN is open or its ownership changed; the interface was preserved.')
            if self.tun_snapshot() != current:
                raise Error('The Mihomo TUN changed during cleanup; the interface was preserved.')
            prepared, preparation_error = None, None
            if prepare is not None:
                try:
                    prepared = prepare()
                except (Error, OSError) as error:
                    # DNS proof and TUN ownership are independent. Once the
                    # exact closed interface is known, a damaged DNS receipt
                    # must not retain routes or a stale plugin TUN.
                    preparation_error = error
            if self.tun_snapshot() != current:
                raise Error('The Mihomo TUN changed while cleanup was prepared; the interface was preserved.')
            result = self.run(['/sbin/ifconfig', 'tun_mihomo', 'destroy'], check=False)
            if result.returncode and self.tun_snapshot() is not None:
                raise Error('Owned Mihomo TUN destruction failed and will be retried.')
            self._clear_tun_receipt()
            if preparation_error is not None:
                raise preparation_error
            return True, prepared

    def start(self, config, transparent):
        data = parse_yaml(Path(config).read_bytes())
        needs_dns = data.get('dns', {}).get('enable') and data.get('dns', {}).get('listen') == '127.0.0.1:1053'
        if transparent and self.singbox_owns_routing():
            raise Error("Sing-box already owns transparent routing.")
        if self.running():
            raise Error("Mihomo is already running; an existing process must be stopped before starting another.")
        self.recover_reloads()
        self.destroy_tun()
        # -H makes the supervisor reopen the log when newsyslog(8) has rotated
        # it (reopen_logs()); without it every later line went to the rotated
        # file. daemon(8) hands its environment, and so GOMEMLIMIT, to the core.
        self.run(["/usr/sbin/daemon", "-H", "-P", DAEMON_PID, "-p", PID, "-f", "-o", "/var/log/mihomo.log",
                  "-t", "mihomo", "/usr/local/bin/mihomo", "-d", HOME, "-f", str(config)],
                 env=self.core_environment())
        owner = self._core_group(config)
        try:
            process_record = self._ownership(owner.record_started)
        except Error:
            with contextlib.suppress(Error):
                self._ownership(owner.stop)
            raise
        # Without the marker the rotation leaves this supervisor alone, which
        # costs the log lines until the next start, never the core.
        with contextlib.suppress(OwnershipError, OSError):
            owner.mark_reopenable(process_record)
        tun_claimed = False
        for _ in range(30):
            if self.running():
                port = data.get('mixed-port') or data.get('socks-port') or data.get('port')
                if port:
                    bind = data.get('bind-address', '127.0.0.1')
                    bind = '127.0.0.1' if bind in {'*', '0.0.0.0', '::'} else bind.strip('[]')
                    try:
                        with socket.create_connection((bind, port), timeout=0.5):
                            pass
                    except OSError:
                        time.sleep(0.5)
                        continue
                if transparent:
                    interface = self.run(['/sbin/ifconfig', 'tun_mihomo'], check=False)
                    present = interface.returncode == 0
                    if not present:
                        time.sleep(0.5)
                        continue
                    # FreeBSD clears TUN addresses as soon as the last core
                    # descriptor closes. Capture local ownership while the
                    # ready core still exposes its configured addresses.
                    try:
                        if not tun_claimed:
                            self.claim_tun(process_record)
                            tun_claimed = True
                        self._host_dns_prepare(interface.stdout)
                    except (Error, OSError):
                        self.stop()
                        raise
                if not needs_dns:
                    return
                try:
                    with socket.create_connection(("127.0.0.1", 1053), timeout=0.5):
                        return
                except OSError:
                    pass
            time.sleep(0.5)
        self.stop()
        raise Error("Mihomo did not become ready.")

    def stop(self):
        routing_error = None
        try:
            if not self.holding:
                self.routing('disable')
        except (Error, OSError) as error:
            routing_error = error
        self._ownership(self._core_group().stop)
        self.destroy_tun()
        if routing_error is not None:
            raise routing_error

    def destroy_tun(self):
        routing_error = None
        try:
            if not self.holding:
                self.routing('disable')
        except (Error, OSError) as error:
            routing_error = error
        interface = self.run(["/sbin/ifconfig", "tun_mihomo"], check=False)
        recovery = None
        stopped = not self.running()
        if interface.returncode == 0:
            # Ownership is checked before DNS proof is written and again before
            # destruction. An operator's same-name TUN is left untouched.
            _, recovery = self.destroy_owned_tun(
                lambda: self._host_dns_prepare(interface.stdout)) if stopped \
                else self.destroy_owned_tun()
        else:
            self.destroy_owned_tun()
            if stopped:
                recovery = self._host_dns_prepare(b'')
        if recovery is not None:
            self._host_dns_recover(recovery)
        if routing_error is not None:
            raise routing_error

    @staticmethod
    def _host_dns_paths():
        return (Path('/etc/resolv.conf'), Path('/conf/config.xml'),
                Path('/etc/resolv.conf.local'), Path(STATE) / 'host-dns-reload-pending')

    @staticmethod
    def _host_dns_read(path, private=False, limit=65536):
        try:
            descriptor = os.open(path, os.O_RDONLY | os.O_NOFOLLOW)
        except FileNotFoundError:
            return None
        with os.fdopen(descriptor, 'rb') as stream:
            before = os.fstat(stream.fileno())
            if (not stat.S_ISREG(before.st_mode) or before.st_size > limit or
                    (private and (before.st_uid != 0 or stat.S_IMODE(before.st_mode) != 0o600))):
                raise Error('The pending host DNS recovery file is invalid.')
            content = stream.read(limit + 1)
            after = os.fstat(stream.fileno())
        if len(content) > limit or any(getattr(before, field) != getattr(after, field) for field in
                ('st_dev', 'st_ino', 'st_size', 'st_mtime_ns', 'st_ctime_ns')):
            raise Error('The host DNS configuration changed while it was read.')
        return content

    @staticmethod
    def _host_dns_servers(content):
        # This exact format is written by the bundled sing-tun FreeBSD core.
        try:
            lines = content.decode('ascii').splitlines()
            if not 2 <= len(lines) <= 3 or lines[0] != 'search localdomain':
                return None
            servers = [str(ipaddress.ip_address(line.removeprefix('nameserver '))) for line in lines[1:]]
            canonical = ('search localdomain\n' + ''.join('nameserver ' + server + '\n' for server in servers)).encode()
            if content != canonical or len({ipaddress.ip_address(server).version for server in servers}) != len(servers):
                return None
            return servers
        except (UnicodeError, ValueError, AttributeError):
            return None

    def _host_dns_core_stopped(self):
        return not self.running()

    def _host_dns_operator_owned(self, servers):
        _, config, local, _ = self._host_dns_paths()
        try:
            root = ElementTree.fromstring(self._host_dns_read(config, limit=MAX_CONFIG) or b'')
            explicit = [node.text or '' for node in root.findall('./system/dnsserver')]
            for line in (self._host_dns_read(local) or b'').decode().splitlines():
                tokens = line.partition('#')[0].split()
                if len(tokens) >= 2 and tokens[0] == 'nameserver':
                    explicit.append(tokens[1])
            for value in explicit:
                with contextlib.suppress(ValueError):
                    if str(ipaddress.ip_address(value.strip())) in servers:
                        return True
            return False
        except (OSError, Error, ElementTree.ParseError, UnicodeError):
            # Without the native configuration, ownership cannot be established.
            return True

    def _host_dns_forget(self, record):
        pending = self._host_dns_paths()[3]
        if self._host_dns_read(pending, private=True, limit=4096) == record:
            pending.unlink(missing_ok=True)

    def _host_dns_prepare(self, interface):
        resolver, _, _, pending = self._host_dns_paths()
        content = self._host_dns_read(resolver)
        servers = self._host_dns_servers(content)
        record = self._host_dns_read(pending, private=True, limit=4096)
        if record is not None:
            try:
                saved = json.loads(record)
                if (not isinstance(saved, dict) or set(saved) != {'servers', 'checksum'} or
                        not isinstance(saved['servers'], list) or
                        not isinstance(saved['checksum'], str) or not re.fullmatch('[a-f0-9]{64}', saved['checksum'])):
                    raise ValueError()
                expected = ('search localdomain\n' + ''.join('nameserver ' + value + '\n' for value in saved['servers'])).encode()
                if self._host_dns_servers(expected) != saved['servers']:
                    raise ValueError()
            except (ValueError, TypeError, KeyError):
                raise Error('The pending host DNS recovery file is invalid.') from None
            if (servers != saved['servers'] or content is None or
                    hashlib.sha256(content).hexdigest() != saved['checksum'] or self._host_dns_operator_owned(servers)):
                self._host_dns_forget(record)
                # A later core can have used a different TUN address. A live
                # interface supplies fresh ownership; an absent one does not.
            else:
                return record
        expected = set()
        for value in re.findall(rb'^\s+inet6?\s+([0-9a-fA-F:.]+)(?:%\S+)?\s', interface, re.MULTILINE):
            with contextlib.suppress(ValueError):
                expected.add(str(ipaddress.ip_address(value.decode()) + 1))
        if not servers or not set(servers).issubset(expected) or self._host_dns_operator_owned(servers):
            return None
        record = json.dumps({'servers': servers, 'checksum': hashlib.sha256(content).hexdigest()}, sort_keys=True).encode() + b'\n'
        # This local retry marker is never part of the XML configuration archive.
        atomic_write(pending, record)
        return record

    def _host_dns_recover(self, record):
        if not self._host_dns_core_stopped():
            return
        # Destroying the interface or a concurrent operator edit can change DNS.
        # Recheck both native ownership and the fingerprint before regenerating.
        if self._host_dns_prepare(b'') != record:
            return
        self.run(['/usr/local/sbin/configctl', 'dns', 'reload'], timeout=90)
        if hashlib.sha256(self._host_dns_read(self._host_dns_paths()[0]) or b'').hexdigest() == json.loads(record)['checksum']:
            raise Error('Host DNS recovery did not regenerate the resolver configuration and will be retried.')
        self._host_dns_forget(record)

    def resolver_running(self):
        return self.run(["/usr/bin/pgrep", "-q", "-x", "unbound"], check=False).returncode == 0

    @staticmethod
    def anchor_snapshot():
        """The DNSSEC root anchor as it stands, if it is one we could put back.

        Only the managed format is worth keeping: a file Unbound wrote itself,
        carrying the key states it maintains. Anything else is already the
        damaged shape described in restore_anchor(), and restoring it would
        only reinstate the damage.
        """
        try:
            content = Path(ROOT_ANCHOR).read_bytes()
        except OSError:
            return None
        return content if content.startswith(b"; autotrust") else None

    @staticmethod
    def restore_anchor(anchor):
        """Put the operator's DNSSEC root anchor back after a failed restart.

        OPNsense's Unbound start script treats a configuration it cannot check
        as a damaged anchor: it deletes root.key and has unbound-anchor fetch a
        new one. That fetch needs a working resolver, which during a DNS change
        is the one thing missing, so unbound-anchor falls back to writing the
        two root DS records in its plain format. auto-trust-anchor-file cannot
        read that -- it reports the anchor for '.' presented twice, the
        validator fails to initialise, and the resolver never starts again, so
        a restart that merely failed becomes a router with no DNS at all.
        Writing the original file back makes the failure a transient one.
        """
        atomic_write(Path(ROOT_ANCHOR), anchor, mode=0o644)
        with contextlib.suppress(OSError, KeyError):
            entry = pwd.getpwnam("unbound")
            os.chown(ROOT_ANCHOR, entry.pw_uid, entry.pw_gid)

    def repair_resolver(self, anchor):
        """Bring the resolver back if it refused to start, and say why it did."""
        if self.resolver_running():
            return
        if anchor is not None:
            self.restore_anchor(anchor)
        self.run(["/usr/local/sbin/configctl", "unbound", "restart"], timeout=90)
        if not self.resolver_running():
            raise Error("The resolver did not come back. No DNS change was left in place.")
        # This start found no resolver for its stop to dump, so it loaded any
        # dump that was left: the one the failed restart's stop wrote, if
        # deleting it failed. Emptying the cache afterwards does not depend on
        # that delete.
        self.drop_resolver_cache()

    @staticmethod
    def wait_for_resolver_start():
        """Wait, for a bounded time, until OPNsense's Unbound start script is done.

        'configctl unbound restart' returns as soon as the new process has
        written its pid, while start.sh goes on in the background under
        UNBOUND_START_LOCK and only then loads the cache the stop dumped.
        OPNsense's own stop waits on the lock the same way. It is let go at
        once: a start that finds it held skips itself and would leave the
        resolver stopped.
        """
        try:
            # Non-blocking, so a FIFO left at the path in /tmp cannot hold the
            # open, and with it the change, beyond the bounded wait below.
            descriptor = os.open(UNBOUND_START_LOCK,
                                 os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC | os.O_NONBLOCK)
        except OSError:
            # The start script creates it, so no start has run that could
            # still be loading anything.
            return
        try:
            # The start script only ever locks the regular file it creates.
            if not stat.S_ISREG(os.fstat(descriptor).st_mode):
                return
            deadline = time.monotonic() + UNBOUND_START_WAIT
            while True:
                try:
                    fcntl.flock(descriptor, fcntl.LOCK_EX | fcntl.LOCK_NB)
                except BlockingIOError:
                    if time.monotonic() >= deadline:
                        return
                    time.sleep(0.1)
                    continue
                fcntl.flock(descriptor, fcntl.LOCK_UN)
                return
        finally:
            os.close(descriptor)

    def drop_resolver_cache(self):
        """Keep what Unbound cached before a change of its forwarding from answering.

        OPNsense carries the cache across a restart unless "Flush DNS cache
        during reload" is set: the stop dumps it and the start loads it into
        the new process. The 'unbound cache flush' action only deletes that
        dump. Run straight after the restart, it lands while the start is
        still loading, and it never reaches the running cache, so the AAAA
        records Mihomo withholds, or Mihomo's own answers after it is
        removed, were served until their TTL ran out, by default at most a
        day. The operator's setting stays as it is; the plugin empties the
        cache only after its own restarts, each of which follows a change of
        the configuration Unbound resolves with.

        Neither step fails the change already in place: stale answers are
        the lesser harm, and a failure here would skip repair_resolver() for
        a restart that left no resolver. A live flush that fails on a running
        resolver is reported instead, because nothing retries it.
        """
        self.wait_for_resolver_start()
        # A start that finds no running resolver to dump, such as the repair
        # of one that did not come back, would otherwise load them again.
        with contextlib.suppress(Error):
            self.run(["/usr/local/sbin/configctl", "unbound", "cache", "flush"], timeout=90)
        # Expires every cached record, message and key, and marks the messages
        # unfit for serve-expired too -- except with serve-expired on and
        # serve-expired-ttl at 0, which OPNsense accepts and which lets Unbound
        # serve an expired answer however old it is. A resolver that is not
        # running holds no cache.
        try:
            emptied = self.run(UNBOUND_CONTROL + ["flush_zone", "."], timeout=30, check=False).returncode == 0
        except Error:
            emptied = False
        if not emptied and self.report is not None:
            with contextlib.suppress(Error):
                if self.resolver_running():
                    self.report(RESOLVER_CACHE_KEPT_LOG)

    def forwarded(self):
        """Whether the file Unbound actually reads sends queries to Mihomo."""
        try:
            return FORWARDER in Path(UNBOUND_GENERATED).read_text()
        except OSError:
            return False

    def unbound_template_targets(self):
        """Every file a reload of the Unbound templates is able to write.

        Only two of them land in the chroot. The rest are written outside it and
        reach the resolver when the restart copies them in, so the chroot on its
        own cannot say whether the reload changed the policy Unbound is about to
        serve -- an operator who replaces the DNS over TLS upstreams and saves
        without applying changes dot.conf and nothing else. The engine keeps the
        mapping in +TARGETS beside the templates; read it rather than repeating
        a list here, because a firmware update extends it without asking us.
        """
        containers = sorted(Path(UNBOUND_TEMPLATE_ROOT).glob('*/+TARGETS'))
        if not containers:
            return None
        targets = []
        for container in containers:
            for line in container.read_text().splitlines():
                entry = line.strip()
                if not entry or entry.startswith('#'):
                    continue
                target = entry.partition(':')[2].strip()
                # A '[...]' placeholder expands once per model node, so the set
                # of files behind such a mapping is not knowable from it alone.
                if (not target or not Path(target).is_absolute()
                        or any(char in target for char in '[]*?')):
                    return None
                targets.append(Path(target))
        return targets

    def unbound_render_snapshot(self):
        """Compare everything a template reload can write before avoiding a restart."""
        root = Path(UNBOUND_CONFIG_ROOT)
        try:
            main = root / 'unbound.conf'
            if not main.is_file():
                return None
            targets = self.unbound_template_targets()
            if targets is None:
                return None
            files = sorted(root.rglob('*.conf'))
            if len(files) + len(targets) > 4096:
                return None
            # The chroot is walked by the path Unbound reads and every remaining
            # target by the path the engine writes to, so the two never collide.
            inside = {os.path.realpath(filename) for filename in files}
            entries = [(filename.relative_to(root).as_posix(), filename, True) for filename in files]
            entries += [(target.as_posix(), target, False) for target in targets
                        if os.path.realpath(target) not in inside]
            digest = hashlib.sha256()
            total = 0
            for name, filename, chrooted in entries:
                try:
                    with filename.open('rb') as handle:
                        data = handle.read(MAX_CONFIG - total + 1)
                except FileNotFoundError:
                    # A target the configuration does not need yet is simply
                    # absent; its appearance is itself a change worth a restart.
                    if chrooted:
                        return None
                    data = None
                if data is not None:
                    total += len(data)
                    if total > MAX_CONFIG:
                        return None
                if chrooted:
                    for line in data.decode('utf-8').splitlines():
                        if re.match(r'^\s*include(?:-toplevel)?\s*:', line):
                            parts = shlex.split(line, comments=True)
                            if len(parts) != 2 or parts[0] not in ('include:', 'include-toplevel:'):
                                return None
                            include = Path(parts[1])
                            if (not include.is_absolute() or include.suffix != '.conf'
                                    or not include.parent.resolve().is_relative_to(root.resolve())
                                    or (include.name != '*.conf' and not include.is_file())):
                                return None
                name = name.encode()
                digest.update(len(name).to_bytes(4, 'big'))
                digest.update(name)
                digest.update(b'\x00' if data is None else b'\x01')
                if data is not None:
                    digest.update(len(data).to_bytes(8, 'big'))
                    digest.update(data)
            return digest.digest()
        except (OSError, ValueError, UnicodeError):
            return None

    def dns(self, enabled, settings, recovery_only=False):
        """Apply the integration and say whether Unbound now forwards to Mihomo.

        The answer is the helper's, not the request: a validating resolver is
        left on its own upstreams even when forwarding was asked for.
        """
        pending = Path(STATE) / "dns-reload-pending"
        was_pending = pending.exists()
        atomic_write(pending, b"pending\n")
        mode = 'rescue' if recovery_only else 'enable' if enabled else 'disable'
        result = self.run(["/usr/local/bin/php", HELPER, mode,
                  "1" if restores_direct_dns(settings) else "0"], timeout=90)
        integration = integration_state(result.stdout)
        expected_forwarding = integration['effective_forwarding']
        # "unchanged" reports that the configuration already said this. It says
        # nothing about the file Unbound reads, which is generated from that
        # configuration separately and can still describe the previous state --
        # a stale one pointing at a stopped core leaves the network without DNS.
        # DNSSEC can leave the effective forwarder disabled even when transparent
        # DNS was requested. Older helpers keep the conservative intent check.
        if (not integration['integration_changed'] and not was_pending
                and self.forwarded() == expected_forwarding):
            pending.unlink(missing_ok=True)
            return expected_forwarding
        integration_only = bool(not integration['dns_changed']
            and integration['integration_changed'] and not was_pending
            and self.forwarded() == expected_forwarding)
        previous_render = self.unbound_render_snapshot() if integration_only else None
        # The Unbound templates live in sub-containers, so the bare name matches
        # nothing: it generates no file and answers ERR. Without the wildcard the
        # configuration Unbound is about to be checked against is never rewritten.
        self.run(["/usr/local/sbin/configctl", "template", "reload", "OPNsense/Unbound/*"], timeout=90)
        if (integration_only and previous_render is not None
                and previous_render == self.unbound_render_snapshot() and self.resolver_running()):
            if integration['filter_changed']:
                self.run(["/usr/local/sbin/configctl", "filter", "reload"], timeout=90)
            pending.unlink(missing_ok=True)
            return expected_forwarding
        # Taken before the restart, because the restart is what can destroy it:
        # OPNsense's start script re-fetches the root anchor whenever
        # unbound-checkconf is unhappy, and a fetch made while DNS is being
        # changed has nothing to ask. See restore_anchor().
        anchor = self.anchor_snapshot()
        self.run(["/usr/local/sbin/configctl", "unbound", "restart"], timeout=90)
        self.drop_resolver_cache()
        # Interface/rule XML is independent of resolver XML. Avoid disrupting
        # all firewall states when this operation changed only DNS; a retry
        # remains conservative because the older pending marker predates the
        # helper's exact decision.
        if integration['filter_changed'] or was_pending:
            self.run(["/usr/local/sbin/configctl", "filter", "reload"], timeout=90)
        self.repair_resolver(anchor)
        pending.unlink(missing_ok=True)
        return expected_forwarding

    def remove(self):
        filter_pending = Path(STATE) / 'filter-reload-pending.json'
        cron_pending = Path(STATE) / 'cron-reload-pending.json'
        retry_filter = reload_receipt(filter_pending, {'enable-tun', 'remove'}) is not None
        retry_cron = reload_receipt(cron_pending, {'remove', 'restore-cron'}) is not None
        atomic_write(filter_pending, b'{"action":"remove","version":1}\n')
        atomic_write(cron_pending, b'{"action":"remove","version":1}\n')
        result = self.run(["/usr/local/bin/php", HELPER, "remove"], timeout=90)
        integration = integration_state(result.stdout)
        if retry_filter or integration['filter_changed']:
            self.run(["/usr/local/sbin/configctl", "filter", "reload"], timeout=90)
        filter_pending.unlink(missing_ok=True)
        if retry_cron or integration['cron_changed']:
            self.run(["/usr/local/sbin/configctl", "cron", "restart"], timeout=90)
        cron_pending.unlink(missing_ok=True)

    def restore_cron(self):
        pending = Path(STATE) / 'cron-reload-pending.json'
        retry = reload_receipt(pending, {'remove', 'restore-cron'}) is not None
        atomic_write(pending, b'{"action":"restore-cron","version":1}\n')
        result = self.run(['/usr/local/bin/php', HELPER, 'restore-cron'], timeout=90)
        integration = integration_state(result.stdout)
        if retry or integration['cron_changed']:
            self.run(['/usr/local/sbin/configctl', 'cron', 'restart'], timeout=90)
        pending.unlink(missing_ok=True)

    def tun(self):
        pending = Path(STATE) / 'filter-reload-pending.json'
        retry = reload_receipt(pending, {'enable-tun', 'remove'}) is not None
        atomic_write(pending, b'{"action":"enable-tun","version":1}\n')
        result = self.run(['/usr/local/bin/php', HELPER, 'enable-tun'], timeout=90)
        integration = integration_state(result.stdout)
        context = Path(STATE) / 'routing-context.json'
        missing_context = context.is_symlink() or not context.is_file()
        if retry or integration['filter_changed'] or missing_context or self.redirect_hook_missing():
            self.run(['/usr/local/sbin/configctl', 'filter', 'reload'], timeout=90)
        pending.unlink(missing_ok=True)
        self.routing('enable')

    def ensure_routing_context(self):
        """Have the filter write the routing context when there is none yet.

        Every filter reload writes it, but a new installation has none until
        the first one, and tun() reloads only after the start has decided
        whether IPv6 reaches the interfaces transparent routing captures.
        """
        context = Path(STATE) / 'routing-context.json'
        if context.is_symlink() or not context.is_file():
            self.run(['/usr/local/sbin/configctl', 'filter', 'reload'], timeout=90)

    def redirect_hook_missing(self):
        """Whether a loopback redirect is configured but PF never evaluates its rules.

        A package upgrade does not reload the filter, so the rdr-anchor hook the
        plugin registers appears only with the next reload. Both the TCP
        listener and a captured DNS scope need it.
        """
        try:
            config = parse_yaml((Path(STATE) / 'config.yaml').read_bytes())
        except (Error, OSError):
            return False
        listeners = config.get('listeners')
        tcp = isinstance(listeners, list) and any(
            isinstance(item, dict) and item.get('name') == REDIRECT_LISTENER for item in listeners)
        captured = False
        with contextlib.suppress(OSError, ValueError, AttributeError):
            dns = config.get('dns') if isinstance(config.get('dns'), dict) else {}
            captured = (json.loads((Path(STATE) / 'settings.json').read_bytes()).get('dns_scope') == 'captured'
                        and dns.get('enable') is True and dns.get('listen') == DNS_LISTEN)
        if not tcp and not captured:
            return False
        result = self.run(['/sbin/pfctl', '-sn'], check=False)
        return result.returncode == 0 and 'rdr-anchor "mihomo" all' not in [
            line.strip() for line in result.stdout.decode(errors='replace').splitlines()]

    def restore_integration(self, settings, payload):
        # Early boot restores only configuration; normal boot starts services.
        atomic_write(Path(STATE) / 'dns-reload-pending', b'pending\n')
        self.run(['/usr/local/bin/php', HELPER, 'restore-backup',
                  '1' if settings['dns_fallback'] else '0'],
                 input=json.dumps(payload, ensure_ascii=True).encode(), timeout=90)

    def rescue(self, settings):
        # Pending XML cannot be paired with the older local ownership journals.
        self.dns(False, settings, recovery_only=True)

    def check_router_dns(self):
        try:
            rcode = dns_probe.query(*dns_probe.ROUTER, 'localhost', 'tcp', 3.0)
        except dns_probe.ProbeError:
            rcode = None
        if rcode != dns_probe.NOERROR:
            raise Error('The router DNS resolver did not answer successfully. No provider DNS fallback is used.')

    def dns_query(self, server, name, timeout):
        """One UDP question to a local DNS listener: its response code, or ProbeError."""
        return dns_probe.query(server[0], server[1], name, 'udp', timeout)

    def ipv6_addresses(self):
        """Each interface's IPv6 addresses as the kernel holds them now, or None when unreadable."""
        try:
            result = self.run(['/sbin/ifconfig', '-a'], timeout=15, check=False)
        except Error:
            return None
        if result.returncode:
            return None
        return interface_ipv6(result.stdout.decode(errors='replace'))

    def core_identity(self):
        """The running core's recorded identity, which a DNS verdict belongs to; None if unproven."""
        try:
            group = self._core_group()
            record = group.discover(adopt=False)
            if record is None or not group.same(record['child']):
                return None
        except OwnershipError:
            return None
        return dns_probe.core_identity(record['child'])

    def dns_redirect_activity(self):
        """Whether DNS reaches the redirect, and whether captured sources are otherwise active.

        Read from the anchor's own source tables and the firewall states; None
        when either cannot be read.
        """
        try:
            names = self.run(['/sbin/pfctl', '-a', 'mihomo', '-sT'], timeout=15).stdout.decode()
            sources = []
            for name in names.split():
                if re.fullmatch(r'mihomo_sources_[0-9]+', name):
                    shown = self.run(['/sbin/pfctl', '-a', 'mihomo', '-t', name, '-T', 'show'], timeout=15)
                    sources += [ipaddress.ip_network(value, strict=False)
                                for value in shown.stdout.decode().split()]
            states = self.run(['/sbin/pfctl', '-ss'], timeout=15).stdout
        except (Error, ValueError, UnicodeError):
            return None
        if len(states) > STATE_TABLE_LIMIT:
            return None
        return dns_probe.redirect_activity(states.decode(errors='replace'), sources, DNS_PORT)

    def watch(self):
        owner = self._watch_group()
        if not self._ownership(owner.running):
            self.run(["/usr/sbin/daemon", "-H", "-P", WATCH_PID, "-p", WATCH_CHILD_PID, "-f", "-o",
                      "/var/log/mihomo.log", "-t", "mihomo-watch", "/usr/local/bin/python3", SCRIPT, "watch"])
            try:
                record = self._ownership(owner.record_started)
            except Error:
                with contextlib.suppress(Error):
                    self._ownership(owner.stop)
                raise
            with contextlib.suppress(OwnershipError, OSError):
                owner.mark_reopenable(record)

    def stop_watch(self):
        self._ownership(self._watch_group().stop)

    def watching(self):
        return self._ownership(self._watch_group().running)

    def reopen_logs(self):
        """Have every supervisor proven to run with -H reopen /var/log/mihomo.log; how many were asked.

        newsyslog(8) runs this after it rotates the log, hourly from cron, so
        it takes no manager lock: the ownership journals and markers are read
        as they stand, and each identity is proven again right before the
        signal. A supervisor that is not proven is not signalled.
        """
        asked, failure = 0, None
        for group in (self._core_group(), self._watch_group()):
            try:
                asked += bool(group.reopen_output())
            except (OwnershipError, OSError) as error:
                failure = error
        if failure is not None:
            raise Error('A Mihomo log supervisor could not be proven; it was not signalled.') from failure
        return asked

    def singbox_owns_routing(self):
        return self.run(["/usr/sbin/service", "sing-box", "onestatus"], check=False).returncode == 0

    def physical_memory(self):
        """hw.physmem in bytes, or None while it cannot be read; a successful reading is kept."""
        if self._physical is None:
            with contextlib.suppress(Error):
                result = self.run(['/sbin/sysctl', '-n', 'hw.physmem'], timeout=10, check=False)
                text = result.stdout.decode('ascii', errors='replace').strip()
                if result.returncode == 0 and re.fullmatch(r'[1-9][0-9]{0,19}', text):
                    self._physical = int(text)
        return self._physical

    def core_environment(self):
        """The environment the core starts with: this one, with Go's soft memory limit when it is known."""
        environment = dict(os.environ)
        limit = go_memory_limit(self.physical_memory())
        if limit is not None:
            environment['GOMEMLIMIT'] = '%dMiB' % (limit // (1024 * 1024))
        return environment

    def core_usage(self):
        """The running core's recorded identity and its resident bytes, or None when either is not proven.

        Read from the same kern.proc.pid record the ownership checks read,
        between two of them, so the size belongs to the recorded process.
        """
        try:
            group = self._core_group()
            record = group.discover(adopt=False)
            if record is None or not group.same(record['child']):
                return None
            child = record['child']
            raw = process_identity.kernel_value('kern.proc.pid', child['pid'])
            if not group.same(child):
                return None
        except (OwnershipError, OSError, RuntimeError, ValueError, AttributeError):
            return None
        return {'core': dns_probe.core_identity(child), 'resident': resident_bytes(raw, child['pid'])}

    def kill_reasons(self, pid):
        """Every reason the kernel message buffer gives for killing a Mihomo process with this pid, or None.

        None when dmesg cannot be read, which tells nothing either way.
        """
        if type(pid) is not int:
            return None
        try:
            result = self.run(['/sbin/dmesg'], timeout=15, check=False)
        except Error:
            return None
        if result.returncode:
            return None
        return kernel_kill_reasons(result.stdout.decode(errors='replace'), pid)

    def redirect_sockets(self, port):
        """The kernel's TCP sockets on the loopback redirect listener, by client endpoint (listener_sockets()).

        One netstat process; raises Error when it fails, prints more than
        NETSTAT_LIMIT bytes or lists no LISTEN line of the listener itself
        (listener_listed()), so a list it could not read never reads as
        empty. Its exit status alone does not tell: when the kernel's socket
        list or the memory for it cannot be had, netstat -p tcp only warns on
        stderr and exits 0 having printed nothing, and that happens under
        the memory pressure a leaking core brings. The listener's line is
        always there in a complete list: the routing helper loads the
        redirect only once it has found the running core bound to it.
        """
        result = self.run(['/usr/bin/netstat', '-an', '-p', 'tcp'], timeout=30, check=False)
        if result.returncode:
            raise Error('netstat exited with status %d' % result.returncode)
        if len(result.stdout) > NETSTAT_LIMIT:
            raise Error('netstat printed more than %d MB' % (NETSTAT_LIMIT // (1024 * 1024)))
        output = result.stdout.decode(errors='replace')
        if not listener_listed(output, port):
            warning = result.stderr.decode(errors='replace').strip()
            raise Error('netstat listed no listener on 127.0.0.1.%d%s' % (port, ': ' + warning if warning else ''))
        return listener_sockets(output, port)

    def drop_redirect_socket(self, port, endpoint):
        """Drop the kernel's TCP socket between 127.0.0.1:port and a client endpoint with tcpdrop(8).

        One tcpdrop process per socket. The kernel interface beneath it,
        net.inet.tcp.drop, takes two sockaddr_storage structures in an order
        only its C headers define; a mistake there could not be noticed off
        FreeBSD, while tcpdrop is the base system's own tool for this and is
        what released the held sockets on a router by hand. Its cost, one
        process a socket, is bounded by the scan's budget, and a longer
        backlog goes on at the next scan. Raises Error unless tcpdrop exits
        0 and reports this very socket dropped, and NoSuchSocketError when
        it exits 1 warning of ESRCH for this very socket: the kernel's lookup
        by four-tuple found nothing, so the socket had already ended. tcpdrop
        names the socket in its warning; the error keeps only the reason, so
        a failure reads the same for every socket and is logged once.
        """
        address, client = endpoint
        if ipv4_endpoint(address, client) != (address, client) or type(port) is not int or not 0 < port < 65536:
            raise Error('tcpdrop takes only an IPv4 client endpoint on the redirect listener')
        name = '127.0.0.1 %d %s %d' % (port, address, client)
        result = self.run([TCPDROP, '127.0.0.1', str(port), address, str(client)], timeout=STALE_DROP_TIMEOUT,
                          check=False)
        if not result.returncode and name + ': dropped' in result.stdout.decode(errors='replace').splitlines():
            return
        stderr = result.stderr.decode(errors='replace')
        warning = stderr.replace(name + ': ', '').replace('tcpdrop: ', '').strip()
        if result.returncode:
            message = 'tcpdrop exited with status %d%s' % (result.returncode, ': ' + warning if warning else '')
            # warn(3) of the failed sysctl, which names exactly this socket.
            if result.returncode == 1 and stderr.strip() == 'tcpdrop: %s: No such process' % name:
                raise NoSuchSocketError(message)
            raise Error(message)
        raise Error('tcpdrop did not report the socket dropped')


def fetch_subscription(url, user_agent, proxy="127.0.0.1:7891", run=subprocess.run, sleep=time.sleep):
    try:
        from urllib.parse import urlsplit
        parsed = urlsplit(url)
        if parsed.scheme not in {"http", "https"} or not parsed.hostname or parsed.username or parsed.password:
            raise ValueError
    except ValueError:
        raise Error("A valid HTTP or HTTPS subscription URL is required.") from None
    if any(char in url + user_agent for char in "\r\n\x00"):
        raise Error("The URL and User-Agent must not contain control characters.")
    with tempfile.TemporaryDirectory(prefix="mihomo-fetch-") as directory:
        output = Path(directory) / "subscription.yaml"
        curl_config = Path(directory) / "curl.conf"
        escaped = url.replace("\\", "\\\\").replace('"', '\\"')
        atomic_write(curl_config, ('url = "' + escaped + '"\n').encode())
        routes = [None] + ([proxy] if proxy else [])
        for route in routes:
            for attempt in range(2):
                args = ["/usr/local/bin/curl", "--disable", "--config", str(curl_config), "--silent",
                        "--location", "--max-redirs", "3", "--proto", "=http,https", "--proto-redir", "=https",
                        "--connect-timeout", "10", "--max-time", "30", "--max-filesize", str(MAX_CONFIG),
                        "--user-agent", user_agent, "--output", str(output), "--write-out", "%{http_code}"]
                if route:
                    args += ["--socks5-hostname", route]
                else:
                    args += ["--noproxy", "*"]
                try:
                    response = run(args, capture_output=True, timeout=35)
                except subprocess.TimeoutExpired:
                    response = subprocess.CompletedProcess(args, 28, b"000", b"")
                except OSError:
                    raise Error("Curl is unavailable.") from None
                status = response.stdout.decode(errors="replace").strip()
                if status.isdigit() and 400 <= int(status) < 500:
                    raise Error("The subscription returned HTTP " + status + ". No retry or proxy fallback was attempted.")
                if response.returncode == 0 and status == "200":
                    content = output.read_bytes()
                    if not content:
                        raise Error("The subscription response is empty.")
                    return content
                retryable = response.returncode == 28 or (status.isdigit() and 500 <= int(status) <= 599)
                if not retryable:
                    raise Error("The subscription request failed. Check its URL, TLS certificate, and network.")
                if attempt == 0:
                    sleep(1)
    raise Error("The subscription could not be fetched after bounded timeout/server-error retries.")


class Manager:
    def __init__(self, root=Path("/"), system=None, backup_transport=None, proxy_api=None):
        self.root = Path(root)
        self.system = system or System(report=self.core_log)
        # Inside planned_restart(): a stop is then one half of a restart.
        self._restarting = False
        self.state = self.path(STATE)
        self.settings_file = self.state / "settings.json"
        self.source_file = self.state / "subscription.yaml"
        self.config_file = self.state / "config.yaml"
        self.merge_file = self.state / 'merge.yaml'
        self.warnings_file = self.state / 'warnings.json'
        self.status_file = self.path("/var/run/mihomo-status.json")
        self.backup_marker = self.state / 'backup-applied.sha256'
        self.backup_warning_file = self.state / 'backup-warning'
        self.selections_file = self.state / 'proxy-selections.json'
        self.replay_file = self.state / 'proxy-replay-pending'
        self.proxy_warning_file = self.state / 'proxy-backup-warning'
        self.tun_reassign_file = self.state / 'tun-reassign-pending'
        # What the last start saw that the DNS scope depends on beyond the
        # settings and the applied configuration, for the routing adapter and
        # every later status to decide the scope exactly as that start did.
        self.dns_scope_file = self.state / 'dns-scope.json'
        self.scene_ipv6_file = self.state / 'scene-ipv6.json'
        # A watchdog scope change that has begun and not yet ended in a started
        # service: its stop may have run and its start may have written the
        # forward zone before the status says so.
        self.scope_move_file = self.state / 'dns-scope-move'
        # The latest verdict on the running core's DNS, which the routing
        # adapter requires before it redirects captured devices' DNS.
        self.dns_health_file = self.path(dns_probe.HEALTH_FILE)
        # Whether a start left the core running, and the automatic restarts
        # made for it; see RESTART_FILE.
        self.restart_file = self.path(RESTART_FILE)
        # How many stale fast TCP path connections the watchdog closed for
        # the running core; see STALE_FILE.
        self.stale_file = self.path(STALE_FILE)
        # Probes are timed with the system-wide monotonic clock, which the
        # routing adapter, another process, reads the verdict's age with.
        self.clock = time.monotonic
        # Wall time, for the one schedule that has to survive a reboot.
        self.wall = time.time
        self.update_attempt_file = self.state / 'sub-update-attempt'
        # The worker the schedule started, kept so that this process reaps it.
        self._update_worker = None
        # Since when, on self.clock, this process has seen the core running.
        self._update_settled = None
        self._update_stamp_failed = False
        self.sleep = time.sleep
        self.backup_transport = backup_transport or self._backup_transport
        self.proxy_api = proxy_api or self._proxy_api
        self._lock_depth = 0
        # config.yaml as last parsed, with the stat identity it was read at.
        self._applied_config = None
        # subscription.yaml as the backup mirror last parsed it, by digest.
        self._source_parse = None
        # The core's usage, read at most once in the current watchdog tick:
        # None outside a tick, empty until the tick reads it.
        self._tick_usage = None
        # When the memory guard last said it waits for the restart ladder.
        self._memory_wait = None
        self._applied_dns = None
        self._ipv6_offer = None
        self._validating = None
        # (when, answer) of the last look at IPv6 reaching a scene's devices.
        self._scene_ipv6 = None
        self._routing_context = None
        # The watchdog's look at IPv6 reaching captured devices: when it last
        # looked, what at, how many looks in a row disagree with the scope in
        # force, and when a failed change may be tried again.
        self._reach = None
        # The watchdog's scans for stale fast TCP path connections: when the
        # last began, for which core, its half-closed connections and its
        # FIN_WAIT_2 client sockets being watched, those of the latter
        # tcpdrop found already gone, how many it closed, and the failure
        # last logged.
        self._stale = None

    def path(self, path):
        return self.root / path.lstrip("/")

    @contextlib.contextmanager
    def lock(self, blocking=True):
        if self._lock_depth:
            yield
            return
        path = self.path("/var/run/os-mihomo.lock")
        path.parent.mkdir(parents=True, exist_ok=True)
        with path.open("a") as stream:
            os.chmod(path, 0o600)
            try:
                fcntl.flock(stream, fcntl.LOCK_EX | (0 if blocking else fcntl.LOCK_NB))
            except BlockingIOError:
                raise Error("Another Mihomo operation is in progress.") from None
            self._lock_depth += 1
            try:
                yield
            finally:
                self._lock_depth -= 1

    def _backup_read(self, path):
        for parent in [path, *path.parents]:
            if parent == self.root.parent:
                break
            if parent.is_symlink():
                raise Error('A Mihomo backup path traverses a symbolic link.')
        try:
            descriptor = os.open(path, os.O_RDONLY | os.O_NOFOLLOW)
        except FileNotFoundError:
            return None
        with os.fdopen(descriptor, 'rb') as handle:
            before = os.fstat(handle.fileno())
            if not stat.S_ISREG(before.st_mode) or before.st_size > MAX_CONFIG:
                raise Error('A Mihomo backup file exceeds its supported size or type.')
            content = handle.read(MAX_CONFIG + 1)
            after = os.fstat(handle.fileno())
        if len(content) > MAX_CONFIG or (before.st_dev, before.st_ino, before.st_size,
                before.st_mtime_ns, before.st_ctime_ns) != (after.st_dev, after.st_ino,
                after.st_size, after.st_mtime_ns, after.st_ctime_ns):
            raise Error('The Mihomo configuration changed while its backup was read.')
        return content

    def _backup_transport(self, action, payload=None):
        helper = self.path(MIRROR_HELPER)
        # Existing isolated backend fixtures never bootstrap the host's XML.
        if self.root != Path('/') and not helper.exists():
            return {} if action == 'import' else {'changed': False}
        try:
            answer = subprocess.run(['/usr/local/bin/php', str(helper), action],
                input=json.dumps(payload, ensure_ascii=True).encode() if payload is not None else None,
                stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, timeout=60, check=False)
            if answer.returncode or len(answer.stdout) > MAX_BACKUP:
                raise ValueError()
            decoded = json.loads(answer.stdout)
            if not isinstance(decoded, dict):
                raise ValueError()
            return decoded
        except (OSError, ValueError, subprocess.SubprocessError):
            raise Error('The native Mihomo configuration backup operation failed.') from None

    @staticmethod
    def _backup_checksum(payload):
        fields = {key: value for key, value in payload.items() if key != 'checksum'}
        if any(not isinstance(key, str) or not isinstance(value, str) for key, value in fields.items()):
            raise Error('The stored Mihomo configuration backup is invalid.')
        content = json.dumps(fields, ensure_ascii=True, sort_keys=True, separators=(',', ':')).encode()
        if len(content) > MAX_BACKUP:
            raise Error('The stored Mihomo configuration backup exceeds its size limit.')
        return hashlib.sha256(content).hexdigest()

    def _stored_backup(self, verify=True):
        stored = self.backup_transport('import')
        if not isinstance(stored, dict):
            raise Error('The stored Mihomo configuration backup is invalid.')
        checksum = self._backup_checksum(stored)
        if 'checksum' in stored and not isinstance(stored['checksum'], str):
            raise Error('The stored Mihomo configuration backup is invalid.')
        if verify and stored.get('checksum') and stored['checksum'] != checksum:
            raise BackupIntegrityError(BACKUP_INTEGRITY_WARNING)
        return stored, checksum

    @staticmethod
    def _backup_revision(stored):
        return hashlib.sha256(json.dumps(stored, ensure_ascii=True, sort_keys=True,
                              separators=(',', ':')).encode()).hexdigest()

    def _guard_backup(self):
        stored, checksum = self._stored_backup()
        marker = self._backup_read(self.backup_marker)
        if stored and (marker or b'').strip() != checksum.encode():
            raise Error('A restored Mihomo configuration is pending. Stop the service and restore it or reboot before saving.')
        return stored

    def _preset_path(self, name):
        if name not in ('full.yaml', 'tun-only.yaml', 'proxy-only.yaml'):
            raise Error('The stored Mihomo merge preset is invalid.')
        path = self.path(SHARE + '/presets/' + name)
        return path if path.exists() else Path(__file__).resolve().parents[3] / 'share/mihomo/presets' / name

    def _consent_scope(self):
        xml = self._backup_read(self.path('/conf/config.xml'))
        if xml:
            # The watchdog mirrors every tick; an unknown encoding declaration
            # raises LookupError, which would stop its loop.
            with contextlib.suppress(ElementTree.ParseError, ValueError, LookupError):
                doc = ElementTree.fromstring(xml)
                identity = [doc.findtext('./system/' + name, '') for name in ('uuid', 'hostname', 'domain')]
                if any(identity):
                    return hashlib.sha256('|'.join(identity).encode()).hexdigest()
        return ''

    def _source_parsed(self, content):
        """subscription.yaml's content parsed, again only when its bytes change; the result is only read.

        The watchdog mirrors the backup on every tick whether router DNS is on
        or not, and a subscription is as large as the configuration rendered
        from it: parsing both cost a 4 GB router two 0.69 s parses every five
        seconds. The key is a digest of the very bytes read, which the
        snapshot beside it is made from, so no rewrite can be answered from
        an older parse. merge_yaml() copies its base and _reference_paths()
        only reads, so the cached object is never changed.
        """
        digest = hashlib.sha256(content).digest()
        if self._source_parse is None or self._source_parse[0] != digest:
            self._source_parse = (digest, parse_yaml(content))
        return self._source_parse[1]

    def _mirror_payload(self):
        settings = self.settings()
        payload = {key: json.dumps(settings[key], ensure_ascii=True, separators=(',', ':'))
                   for key in BACKUP_KEYS if key in settings}
        merge = self._backup_read(self.merge_file) or b'{}\n'
        payload['merge_yaml'] = json.dumps(merge.decode('utf-8'), ensure_ascii=True)
        payload['merge_preset'] = ''
        actual = parse_yaml(merge)
        for name in ('full.yaml', 'tun-only.yaml', 'proxy-only.yaml'):
            preset = parse_yaml(self._preset_path(name).read_bytes())
            absorb_switches(preset, settings)
            if actual == preset:
                payload['merge_preset'] = name
                break
        source = self._backup_read(self.source_file)
        payload['subscription_snapshot'] = base64.b64encode(gzip.compress(source, mtime=0)).decode() if source is not None else ''
        data = self._source_parsed(source) if source is not None else {}
        local = []
        for path in self._reference_paths(data, actual):
            value = self._backup_read(self.path(path))
            local.append({'path': path, 'data': base64.b64encode(value).decode() if value is not None else None,
                          'mode': stat.S_IMODE(self.path(path).stat().st_mode) if value is not None else 0o600})
        raw = json.dumps({'version': 1, 'files': local}, sort_keys=True, separators=(',', ':')).encode()
        if len(raw) > MAX_CONFIG:
            raise Error('Referenced Mihomo configuration exceeds its backup size limit.')
        payload['local_files'] = base64.b64encode(gzip.compress(raw, mtime=0)).decode()
        payload['proxy_selections'] = (self._backup_read(self.selections_file) or b'{}').decode('utf-8')
        for field, filename in [('dns_state', 'dns-state.json'), ('tun_state', 'tun-state.json')]:
            value = self._backup_read(self.state / filename)
            payload[field] = json.dumps(value.decode('utf-8'), ensure_ascii=True) if value is not None else ''
        payload['consent_scope'] = self._consent_scope()
        payload['checksum'] = self._backup_checksum(payload)
        return payload

    def mirror_backup(self):
        with self.lock():
            try:
                stored = self._guard_backup()
                payload = {**stored, **self._mirror_payload()}
                payload['checksum'] = self._backup_checksum(payload)
                answer = self.backup_transport('export', {**payload, '_expected': self._backup_revision(stored)})
                if not isinstance(answer, dict):
                    raise ValueError()
                atomic_write(self.backup_marker, (payload['checksum'] + '\n').encode())
                self.backup_warning_file.unlink(missing_ok=True)
                if self.proxy_warning_file.exists():
                    raise Error(BACKUP_WARNING)
                return {'ok': True, 'changed': bool(answer.get('changed'))}
            except (Error, OSError, ValueError, TypeError, UnicodeError) as error:
                warning = BACKUP_INTEGRITY_WARNING if isinstance(error, BackupIntegrityError) else BACKUP_WARNING
                with contextlib.suppress(OSError):
                    atomic_write(self.backup_warning_file, warning.encode())
                return {'ok': False, 'warning': warning}

    def _mirrored_result(self, result):
        report = self.mirror_backup()
        if not report['ok']:
            result['warning'] = report['warning']
        with contextlib.suppress(Error, OSError, ValueError):
            status = json.loads(self.status_file.read_bytes()) if self.status_file.exists() else {}
            self.publish_status(dns_active=bool(status.get('dns_active')), error=status.get('error', ''))
        return result

    @staticmethod
    def _backup_text(value):
        try:
            decoded = json.loads(value)
            return decoded if isinstance(decoded, str) else value
        except ValueError:
            return value

    @staticmethod
    def _selection_map(value):
        mapping = json.loads(value)
        if (not isinstance(mapping, dict) or len(mapping) > 512 or any(
                not isinstance(key, str) or not isinstance(choice, str) or not key or
                len(key) > 4096 or len(choice) > 4096 for key, choice in mapping.items())):
            raise Error('The stored Mihomo proxy selections are invalid.')
        return mapping

    @staticmethod
    def _journal(field, raw):
        value = json.loads(raw)
        if not isinstance(value, dict):
            raise Error('The stored Mihomo ownership journal is invalid.')
        if field == 'dns_state':
            if (str(value.get('forwarding')) not in ('0', '1') or
                    type(value.get('had_fake_ip_private_address')) is not bool or
                    ('removed_fake_ip_private_address' in value and
                     type(value['removed_fake_ip_private_address']) is not bool) or
                    not isinstance(value.get('roots'), dict) or len(value['roots']) > 512 or any(
                        not re.fullmatch(r'[A-Za-z0-9-]{1,128}', key) or str(enabled) not in ('0', '1')
                        for key, enabled in value['roots'].items())):
                raise Error('The stored Mihomo ownership journal is invalid.')
        elif (not re.fullmatch(r'opt[0-9]{1,8}', value.get('interface', '')) or
              type(value.get('created_interface')) is not bool or type(value.get('created_rule')) is not bool):
            raise Error('The stored Mihomo ownership journal is invalid.')
        return raw

    def _reference_paths(self, data, overlay):
        merged = merge_yaml(data, overlay)
        paths = set()
        for field in ('proxy-providers', 'rule-providers'):
            providers = merged.get(field, {})
            if not isinstance(providers, dict):
                raise Error('The Mihomo provider configuration is invalid.')
            for provider in providers.values():
                if not isinstance(provider, dict) or provider.get('type') != 'file':
                    continue
                value = provider.get('path')
                if not isinstance(value, str) or not value or any(ord(c) < 32 for c in value):
                    raise Error('A local Mihomo provider has an unsupported configuration path.')
                path = os.path.normpath(value if value.startswith('/') else HOME + '/' + value)
                forbidden = ('/conf', '/dev', '/proc', '/boot', '/bin', '/sbin', '/usr/bin',
                    '/usr/sbin', '/usr/lib', '/usr/local/bin', '/usr/local/sbin', '/usr/local/lib',
                    '/usr/local/opnsense', '/etc/ssh', '/usr/local/etc/pkg', '/root/.ssh')
                critical = {'/', '/etc', '/usr', '/usr/local', '/usr/local/etc', '/var', '/var/db',
                    '/var/run', '/var/log', '/root', '/home', '/tmp', '/etc/passwd',
                    '/etc/master.passwd', '/etc/group', '/etc/rc', '/etc/rc.conf', '/etc/fstab'}
                if (path.startswith('//') or path in critical or path in (STATE, HOME, HOME + '/cache.db') or
                        any(path == root or path.startswith(root + '/') for root in forbidden) or
                        (path.startswith(STATE + '/') and not path.startswith(HOME + '/'))):
                    raise Error('A local Mihomo provider references a protected configuration path.')
                paths.add(path)
        if len(paths) > 512:
            raise Error('There are too many local Mihomo provider files to back up.')
        return sorted(paths)

    def _reference_restore(self, stored, data, overlay):
        paths = self._reference_paths(data, overlay)
        if 'local_files' not in stored:
            if paths:
                raise Error('The saved Mihomo backup is missing local provider files.')
            return {}
        compressed = base64.b64decode(stored['local_files'], validate=True)
        with gzip.GzipFile(fileobj=io.BytesIO(compressed)) as handle:
            raw = handle.read(MAX_CONFIG + 1)
        if len(raw) > MAX_CONFIG:
            raise ValueError()
        document = json.loads(raw)
        if (not isinstance(document, dict) or document.get('version') != 1 or
                not isinstance(document.get('files'), list) or len(document['files']) > 512 or
                any(not isinstance(entry, dict) or set(entry) != {'path', 'data', 'mode'}
                    or not isinstance(entry['path'], str) or
                    (entry['data'] is not None and not isinstance(entry['data'], str))
                    for entry in document['files']) or [e['path'] for e in document['files']] != paths):
            raise ValueError()
        restored = {}
        for entry in document['files']:
            if type(entry['mode']) is not int or not 0 <= entry['mode'] <= 0o777:
                raise ValueError()
            content = base64.b64decode(entry['data'], validate=True) if entry['data'] is not None else None
            if content is not None and len(content) > MAX_CONFIG:
                raise ValueError()
            restored[self.path(entry['path'])] = (content, entry['mode'])
        return restored

    def restore_backup(self, force=False, repair=False):
        with self.lock():
            stored, checksum = self._stored_backup(verify=not repair)
            if not stored:
                return {'restored': False, 'snapshot': False}
            if not force and (self._backup_read(self.backup_marker) or b'').strip() == checksum.encode():
                return {'restored': False, 'snapshot': True}
            if self.system.running():
                raise Error('Stop Mihomo before restoring its configuration backup.')
            try:
                settings = {
                    'subscription_url': '', 'secret': secrets.token_hex(32), 'device': 'router',
                    'transparent': False, 'transparent_consent': False, 'service_enabled': True,
                    'dns_fallback': True, **SWITCH_DEFAULTS}
                with contextlib.suppress(Error):
                    if self.settings_file.exists():
                        settings = self.settings()
                for field in BACKUP_KEYS:
                    if field not in stored or stored[field] == '':
                        continue
                    fallback = settings.get(field, [] if field in (*DNS_SERVER_FIELDS, *SCENE_SERVER_FIELDS, 'device_list', 'capture_interfaces') else
                                            'off' if field == 'device_mode'
                                            else False if field in ('tcp_redirect', 'ipv6_clients_restricted',
                                                                    'sub_auto_update', 'exit_block')
                                            else SUB_UPDATE_HOURS_DEFAULT if field == 'sub_update_hours'
                                            else DNS_SCOPE_DEFAULT if field == 'dns_scope'
                                            else DNS_SCENE_DEFAULT if field == 'dns_scene'
                                            else '' if field == 'dns_scene_group' else LOOPBACK_CONTROLLER)
                    decoded = json.loads(stored[field]) if not isinstance(fallback, str) else self._backup_text(stored[field])
                    if isinstance(fallback, bool) and type(decoded) is int and decoded in (0, 1):
                        decoded = bool(decoded)
                    if type(decoded) is not type(fallback):
                        raise ValueError()
                    settings[field] = decoded
                # A backup from before scenes keeps the box's scene beside its
                # own DNS switches; one they leave out of force is dropped.
                if scene_chosen(settings) and not scene_active(settings):
                    settings['dns_scene'] = DNS_SCENE_DEFAULT
                settings.update(transparent=False, transparent_consent=False,
                                state_schema=STATE_SCHEMA, switch_schema=SWITCH_SCHEMA)
                self.check_settings(settings)
                pending = {self.settings_file: (json.dumps(settings, indent=2) + '\n').encode()}
                merge = self._backup_read(self.merge_file)
                if stored.get('merge_preset'):
                    preset = parse_yaml(self._preset_path(self._backup_text(stored['merge_preset'])).read_bytes())
                    absorb_switches(preset, settings)
                    merge = yaml.safe_dump(preset, allow_unicode=True, sort_keys=False).encode()
                elif 'merge_yaml' in stored:
                    merge = self._backup_text(stored['merge_yaml']).encode('utf-8') or b'{}\n'
                if merge is None:
                    merge = self._preset_path('full.yaml').read_bytes()
                overlay = parse_yaml(merge)
                pending[self.merge_file] = merge
                source = self._backup_read(self.source_file)
                if 'subscription_snapshot' in stored:
                    if stored['subscription_snapshot']:
                        encoded = base64.b64decode(stored['subscription_snapshot'], validate=True)
                        with gzip.GzipFile(fileobj=io.BytesIO(encoded)) as handle:
                            source = handle.read(MAX_CONFIG + 1)
                        if len(source) > MAX_CONFIG:
                            raise ValueError()
                    else:
                        source = None
                    pending[self.source_file] = source
                data = parse_yaml(source) if source is not None else {'proxies': [], 'proxy-groups': [], 'rules': ['MATCH,DIRECT']}
                if source is not None:
                    check_subscription(data)
                # Nor is a scene kept whose route the restored configuration lacks.
                if (scene_active(settings) and settings['dns_scene_group']
                        not in proxy_names(merge_yaml(merge_yaml(baseline(data), data), overlay))):
                    settings['dns_scene'] = DNS_SCENE_DEFAULT
                    pending[self.settings_file] = (json.dumps(settings, indent=2) + '\n').encode()
                journals = {}
                scope = stored.get('consent_scope', '')
                if scope and not re.fullmatch('[a-f0-9]{64}', scope):
                    raise ValueError()
                current_scope = self._consent_scope()
                owned = bool(scope and scope == current_scope)
                for field, filename in [('dns_state', 'dns-state.json'), ('tun_state', 'tun-state.json')]:
                    if field in stored:
                        raw = self._backup_text(stored[field]) if stored[field] else ''
                        # Validate even untrusted journals, but never install them
                        # over local journals before their XML pairing is checked.
                        validated = self._journal(field, raw) if raw else None
                        journals[field] = json.loads(validated) if owned and validated else None
                    pending[self.state / filename] = None
                if 'proxy_selections' in stored:
                    selections = self._selection_map(stored['proxy_selections'] or '{}')
                    pending[self.selections_file] = json.dumps(selections, ensure_ascii=True, sort_keys=True).encode()
                    pending[self.replay_file] = b'pending\n' if selections else None
                references = self._reference_restore(stored, data, overlay)
                pending.update({path: content for path, (content, mode) in references.items()})
                upstreams, ipv6 = self.router_context(settings)
                config = render(data, settings, overlay=overlay, upstreams=upstreams, ipv6_advertised=ipv6,
                                local_names=self.local_names(settings))
                pending[self.config_file] = config
                pending[self.backup_marker] = (checksum + '\n').encode()
                self.state.mkdir(parents=True, mode=0o700, exist_ok=True)
                staged, originals, recovery, applied, created = {}, {}, {}, [], []
                committed = False
                try:
                    for path, content in pending.items():
                        originals[path] = self._backup_read(path)
                        parent = path.parent
                        while not parent.exists():
                            parent = parent.parent
                        if originals[path] is not None:
                            fd, name = tempfile.mkstemp(prefix='.backup-original-', dir=parent)
                            os.close(fd)
                            recovery[path] = Path(name)
                            atomic_write(recovery[path], originals[path], stat.S_IMODE(path.stat().st_mode))
                        if content is not None:
                            fd, name = tempfile.mkstemp(prefix='.backup-restore-', dir=parent)
                            os.close(fd)
                            staged[path] = Path(name)
                            atomic_write(staged[path], content, references.get(path, (None, 0o600))[1])
                    self.system.validate(staged[self.config_file])
                    for path in pending:
                        if path in (self.state / 'dns-state.json', self.state / 'tun-state.json'):
                            continue
                        missing = []
                        parent = path.parent
                        while not parent.exists():
                            missing.append(parent)
                            parent = parent.parent
                        for parent in reversed(missing):
                            parent.mkdir(mode=0o700)
                            created.append(parent)
                        if pending[path] is None:
                            path.unlink(missing_ok=True)
                        else:
                            os.replace(staged[path], path)
                        applied.append(path)
                    restore = getattr(self.system, 'restore_integration', self.system.dns)
                    payload = {'expected': self._backup_revision(stored), 'scope': scope, 'current_scope': current_scope,
                               'journals': journals, 'repair_checksum': checksum if repair else ''}
                    restore(settings, payload) if hasattr(self.system, 'restore_integration') else restore(False, settings)
                    committed = True
                except Exception:
                    for path in reversed(applied):
                        try:
                            if originals[path] is None:
                                path.unlink(missing_ok=True)
                            else:
                                os.replace(recovery[path], path)
                        except OSError:
                            pass
                    for parent in reversed(created):
                        with contextlib.suppress(OSError):
                            parent.rmdir()
                    raise
                finally:
                    for path in staged.values():
                        path.unlink(missing_ok=True)
                    for destination, path in recovery.items():
                        if committed or destination not in applied:
                            path.unlink(missing_ok=True)
                # Core caches are derived; proxy choices are replayed through API.
                result = {'restored': True, 'snapshot': True}
                if not owned and any(stored.get(field) for field in ('dns_state', 'tun_state')):
                    result['warning'] = 'The saved ownership journals do not match this system configuration and were not applied.'
                try:
                    (self.path(HOME) / 'cache.db').unlink(missing_ok=True)
                    self.backup_warning_file.unlink(missing_ok=True)
                    self.proxy_warning_file.unlink(missing_ok=True)
                    self.record_warnings(data, overlay, settings)
                    self.publish_status(settings)
                except (Error, OSError, ValueError):
                    result['warning'] = 'The Mihomo configuration was restored, but its derived status could not be refreshed.'
                return result
            except (Error, OSError, ValueError, TypeError, UnicodeError, EOFError, zlib.error):
                raise Error('The Mihomo configuration backup could not be restored; its saved copy was retained.') from None

    def _proxy_api(self, method, path, payload=None, limit=2 * 1024 * 1024, timeout=2, fields=None):
        """One request to the core's external controller, its answer parsed as JSON.

        limit bounds what is read. fields, when given, keeps only those keys
        of every object while the answer is parsed, so a long connection list
        never holds all of its fields in memory at once.
        """
        if self.root != Path('/'):
            return {'proxies': {}} if method == 'GET' else {}
        settings = self.settings()
        host, port = settings.get('controller', LOOPBACK_CONTROLLER).rsplit(':', 1)
        host = '127.0.0.1'
        request = urlrequest.Request('http://' + host + ':' + port + path,
            data=json.dumps(payload).encode() if payload is not None else None, method=method,
            headers={'Authorization': 'Bearer ' + settings['secret'], 'Content-Type': 'application/json'})
        opener = urlrequest.build_opener(urlrequest.ProxyHandler({}), LocalAPIHandler())
        with opener.open(request, timeout=timeout) as response:
            value = response.read(limit + 1)
        if len(value) > limit:
            raise ValueError('the answer is larger than %d MB' % (limit // (1024 * 1024)))
        if not value:
            return {}
        if fields is None:
            return json.loads(value)
        return json.loads(value, object_pairs_hook=lambda pairs: {key: item for key, item in pairs if key in fields})

    def proxy_tick(self):
        if not self.system.running():
            return False
        try:
            proxies = self.proxy_api('GET', '/proxies').get('proxies', {})
            if not isinstance(proxies, dict) or len(proxies) > 4096:
                raise ValueError()
            if self.replay_file.exists():
                saved = self._selection_map((self._backup_read(self.selections_file) or b'{}').decode())
                deadline, mutations, complete = time.monotonic() + 3, 0, True
                for name, choice in saved.items():
                    group = proxies.get(name, {})
                    if group.get('type', '').lower() != 'selector' or choice not in group.get('all', []):
                        continue
                    if group.get('now') != choice:
                        if mutations >= 32 or time.monotonic() >= deadline:
                            complete = False
                            break
                        self.proxy_api('PUT', '/proxies/' + urlparse.quote(name, safe=''), {'name': choice})
                        mutations += 1
                        group['now'] = choice
                if not complete:
                    return False
                self.replay_file.unlink(missing_ok=True)
            choices = {name: group['now'] for name, group in proxies.items() if isinstance(group, dict)
                       and group.get('type', '').lower() == 'selector' and group.get('all')
                       and isinstance(group.get('now'), str) and group['now'] != group['all'][0]}
            self._selection_map(json.dumps(choices))
            self.proxy_warning_file.unlink(missing_ok=True)
            content = json.dumps(choices, ensure_ascii=True, sort_keys=True).encode()
            if content != (self._backup_read(self.selections_file) or b'{}'):
                atomic_write(self.selections_file, content)
                return True
        except (OSError, ValueError, Error, TypeError, AttributeError):
            with contextlib.suppress(OSError):
                atomic_write(self.proxy_warning_file, BACKUP_WARNING.encode())
        return False

    def settings(self):
        try:
            value = json.loads(self.settings_file.read_bytes())
            for key, fallback in SWITCH_DEFAULTS.items():
                value.setdefault(key, fallback)
            self.check_settings(value)
            return value
        except (OSError, ValueError, TypeError, KeyError):
            raise Error("Mihomo settings are missing or invalid; run initialization first.") from None

    def check_settings(self, settings):
        for key in ("transparent", "dns_fallback", "service_enabled", 'router_dns',
                    'dns_override', 'ipv6', 'dns_hijack', 'allow_lan', 'tcp_redirect',
                    'ipv6_clients_restricted', 'sub_auto_update', 'exit_block'):
            # A switch newer than its settings file is off until stored.
            if key not in settings and (key in SWITCH_DEFAULTS
                                        or key in ('tcp_redirect', 'ipv6_clients_restricted',
                                                   'sub_auto_update', 'exit_block')):
                continue
            if not isinstance(settings.get(key), bool):
                raise Error("Service policies must be boolean values.")
        hours = settings.get('sub_update_hours', SUB_UPDATE_HOURS_DEFAULT)
        if type(hours) is not int or not SUB_UPDATE_HOURS[0] <= hours <= SUB_UPDATE_HOURS[1]:
            raise Error('The automatic update interval must be a whole number between %d and %d hours.'
                        % SUB_UPDATE_HOURS)
        if settings.get('dns_mode', DNS_MODE_DEFAULT) not in DNS_MODES:
            raise Error("The DNS mode must be one of: " + ", ".join(DNS_MODES) + ".")
        if settings.get('geo_source', GEO_SOURCE_DEFAULT) not in GEO_SOURCES:
            raise Error("The rule database must be one of: " + ", ".join(GEO_SOURCES) + ".")
        for field in DNS_SERVER_FIELDS:
            check_dns_servers(field, settings.get(field) or [])
        ports = {}
        for field, label in (('mixed_port', 'mixed'), ('socks_port', 'SOCKS')):
            value = settings.get(field, SWITCH_DEFAULTS[field])
            if isinstance(value, bool) or not isinstance(value, int) or not 1 <= value <= PORT_LIMIT:
                raise Error('The %s port must be a number between 1 and %d.' % (label, PORT_LIMIT))
            # 53 belongs to the resolver, 1053 to Mihomo's own, 9090 to the
            # dashboard. Taking one of them stops the core starting, and the
            # reason is buried in its log rather than shown here.
            if value in (53, DNS_LISTEN_PORT, CONTROLLER_PORT):
                raise Error('Port %d is already used by the router, so the %s port cannot take it.'
                            % (value, label))
            if value in ports:
                raise Error('The mixed and SOCKS ports cannot both be %d.' % value)
            ports[value] = field
        stack = settings.get('tun_stack', SWITCH_DEFAULTS['tun_stack'])
        if stack not in TUN_STACKS:
            raise Error('The TUN stack must be one of: ' + ', '.join(TUN_STACKS) + '.')
        mtu = settings.get('tun_mtu', SWITCH_DEFAULTS['tun_mtu'])
        if isinstance(mtu, bool) or not isinstance(mtu, int) or not MTU_RANGE[0] <= mtu <= MTU_RANGE[1]:
            raise Error('The TUN MTU must be a number between %d and %d.' % MTU_RANGE)
        bind = settings.get('bind_address', SWITCH_DEFAULTS['bind_address'])
        if not isinstance(bind, str) or not bind:
            raise Error('The bind address is required; use * to accept every address.')
        if bind != '*':
            try:
                ipaddress.ip_address(bind.strip('[]'))
            except ValueError:
                raise Error('The bind address must be an IP address, or * for every address.') from None
        if settings.get('device_mode', 'off') not in DEVICE_MODES:
            raise Error('The device policy must be one of: ' + ', '.join(DEVICE_MODES) + '.')
        # Router DNS with 'all' is not refused: it counts as off, so settings
        # every earlier release accepted still load, restore and save.
        if settings.get('dns_scope', DNS_SCOPE_DEFAULT) not in DNS_SCOPES:
            raise Error('The DNS scope must be one of: ' + ', '.join(DNS_SCOPES) + '.')
        scene = settings.get('dns_scene', DNS_SCENE_DEFAULT)
        if scene not in DNS_SCENES:
            raise Error('The DNS scene must be one of: ' + ', '.join(DNS_SCENES) + '.')
        check_scene_group(settings.get('dns_scene_group', ''))
        for field in SCENE_SERVER_FIELDS:
            check_scene_servers(field, settings.get(field))
        device_networks(settings.get('device_list'))
        capture_interfaces(settings.get('capture_interfaces'))
        if not isinstance(settings.get("secret"), str) or not settings["secret"]:
            raise Error("A nonempty dashboard secret is required.")
        controller = settings.get("controller", "127.0.0.1:9090")
        try:
            host, port = controller.rsplit(":", 1)
            ipaddress.IPv4Address(host)
            if not 1 <= int(port) <= 65535 or int(port) == 53:
                raise ValueError
        except (AttributeError, ValueError):
            raise Error("The controller must bind to an IPv4 address and port.") from None
        for key in ("subscription_url", "device"):
            if not isinstance(settings.get(key), str) or any(char in settings[key] for char in "\r\n\x00"):
                raise Error("Invalid subscription settings.")
        if not re.fullmatch(r"[A-Za-z0-9._-]{1,64}", settings["device"]):
            raise Error("The device label must contain only letters, digits, dots, underscores, or hyphens.")

    def write_settings(self, settings):
        self.check_settings(settings)
        atomic_write(self.settings_file, (json.dumps(settings, indent=2) + "\n").encode())

    def unbound_validating(self):
        """Whether Unbound validates DNSSEC, read where the integration helper reads it.

        The watchdog asks every tick while a captured scope runs, so, as in
        ipv6_offered(), config.xml is parsed again only when it changes.
        """
        path = self.path('/conf/config.xml')
        try:
            info = path.stat()
            key = (info.st_ino, info.st_mtime_ns, info.st_size)
            if self._validating is None or self._validating[0] != key:
                # The watchdog's loop survives only Error and OSError; an
                # unknown or multi-byte encoding declaration raises
                # LookupError or ValueError rather than ParseError.
                try:
                    root = ElementTree.fromstring(path.read_bytes())
                    validating = (root.findtext('./OPNsense/unboundplus/general/dnssec') or '').strip() == '1'
                except (ValueError, LookupError, ElementTree.ParseError):
                    validating = False
                self._validating = (key, validating)
        except OSError:
            self._validating = None
            return False
        return self._validating[1]

    def ipv6_reaching(self, settings):
        """Whether IPv6 reaches captured devices, which only a captured scope needs to know.

        It does when this router offers clients IPv6 and an interface
        transparent routing captures holds a global unicast IPv6 address
        right now: without a prefix on the interface, an offer such as the
        stock 26.7 Dnsmasq IPv6 range hands captured devices nothing. WAN-like
        interfaces, the TUN and loopback never count. A configuration or
        interface list that cannot be read counts as reaching, so the scope
        falls back to answering every client as earlier releases did. Without
        a usable routing context, which every filter reload writes and a start
        with transparent routing has written first, every interface but
        loopback and the TUN counts: that can only find more, so it answers no
        only when no interface of the router holds a global address at all.
        An administrator who declared that captured devices get no IPv6
        (ipv6_restricted()) is taken at their word, and nothing is read.
        """
        if settings.get('dns_scope') != 'captured' or ipv6_restricted(settings):
            return False
        offered = self.ipv6_offered()
        if offered is not True:
            return offered is None
        addresses = None
        with contextlib.suppress(Error, OSError, AttributeError):
            addresses = self.system.ipv6_addresses()
        if not isinstance(addresses, dict):
            return True
        devices = self.captured_devices(settings)
        for device, values in addresses.items():
            if devices is not None and device not in devices:
                continue
            if devices is None and (device == 'tun_mihomo' or device.startswith('lo')):
                continue
            if any(global_ipv6(value) for value in values):
                return True
        return False

    def reach_now(self, settings):
        """The IPv6 answer a captured scope follows now, and whether DNSSEC alone makes it no.

        While Unbound validates DNSSEC it declines to forward to Mihomo, so a
        captured scope falling back to every device would answer nobody and
        leave captured devices the router DNS's IPv6 answers anyway: it stays
        as it is, and the status says why.
        """
        reaching = self.ipv6_reaching(settings)
        if reaching and self.unbound_validating():
            return False, True
        return reaching, False

    def stopped_reason(self):
        """Why a scope change left the service stopped, or ''."""
        reason = (self.dns_observation() or {}).get('stopped')
        return reason if isinstance(reason, str) else ''

    def ipv6_offered(self):
        """Whether this router offers clients IPv6, or None when its configuration cannot be read.

        The watchdog asks every time it looks, so config.xml is parsed again
        only when it changes.
        """
        path = self.path('/conf/config.xml')
        try:
            info = path.stat()
            key = (info.st_ino, info.st_mtime_ns, info.st_size)
            if self._ipv6_offer is None or self._ipv6_offer[0] != key:
                try:
                    offered = advertises_ipv6(path.read_bytes())
                except Error:
                    offered = None
                self._ipv6_offer = (key, offered)
        except OSError:
            self._ipv6_offer = None
            return None
        return self._ipv6_offer[1]

    def captured_devices(self, settings):
        """The devices of the interfaces transparent routing captures, or None when unknown.

        Read from the routing context the firewall rewrites on every reload,
        narrowed by the capture selection as capture_scope() narrows it, and
        without the WAN-like interfaces, the TUN and loopback, which
        normalize_context() drops; parsed again only when the file changes.
        """
        path = self.state / 'routing-context.json'
        try:
            info = path.stat()
            key = (info.st_ino, info.st_mtime_ns, info.st_size)
            if self._routing_context is None or self._routing_context[0] != key:
                self._routing_context = (key, json.loads(path.read_bytes()))
            context = self._routing_context[1]
        except (OSError, ValueError):
            self._routing_context = None
            return None
        interfaces = context.get('interfaces') if isinstance(context, dict) else None
        if not isinstance(interfaces, list):
            return None
        selected = settings.get('capture_interfaces') or []
        devices = set()
        for item in interfaces:
            if (not isinstance(item, dict) or not isinstance(item.get('device'), str)
                    or not isinstance(item.get('wan'), bool)):
                return None
            if item['wan'] or item['device'] in ('tun_mihomo', 'lo0'):
                continue
            if not selected or item.get('name') in selected:
                devices.add(item['device'])
        return devices

    def reach_inputs(self):
        """What IPv6 reaching captured devices is read from, as file identities that change with them."""
        keys = []
        for path in (self.path('/conf/config.xml'), self.state / 'routing-context.json'):
            try:
                info = path.stat()
                keys.append((info.st_ino, info.st_mtime_ns, info.st_size))
            except OSError:
                keys.append(None)
        return tuple(keys)

    def observed_ipv6(self):
        """Whether IPv6 reached captured devices when the scope in force was decided; unknown counts as reaching."""
        observed = self.dns_observation()
        return not (isinstance(observed, dict) and observed.get('ipv6_reaching') is False)

    def dns_observation(self):
        """What the last start recorded in dns-scope.json, or None."""
        try:
            observed = json.loads(self.dns_scope_file.read_bytes())
        except (OSError, ValueError):
            return None
        return observed if isinstance(observed, dict) else None

    def _applied_parse(self):
        """config.yaml as parsed, and its stat identity; parsed again only when that identity changes.

        The watchdog reads the applied configuration on every tick, and a
        subscription's can be large: 470 KB of 9480 rules cost a 4 GB router
        0.69 s of CPU to parse, every five seconds. Every writer replaces the
        file whole (atomic_write()), so a rewrite has a new inode and new
        times, and the identity below, which includes the change time, never
        matches a parse of what was there before. A file that changes while
        it is read is parsed but not kept.

        The returned object is the cache itself, so it is only ever read:
        applied_dns_shape() and redirect_configured() take values out of it,
        and applied_config() hands every other caller a copy.
        """
        info = self.config_file.stat()
        key = (info.st_dev, info.st_ino, info.st_size, info.st_mtime_ns, info.st_ctime_ns)
        if self._applied_config is not None and self._applied_config[0] == key:
            return self._applied_config
        data = parse_yaml(self.config_file.read_bytes())
        after = self.config_file.stat()
        if key != (after.st_dev, after.st_ino, after.st_size, after.st_mtime_ns, after.st_ctime_ns):
            self._applied_config = None
            return None, data
        self._applied_config = (key, data)
        return self._applied_config

    def applied_config(self):
        """The applied configuration, parsed at most once per version of config.yaml.

        A private copy: what a caller does to it never reaches the cache.
        Raises Error or OSError as parsing the file would.
        """
        return copy.deepcopy(self._applied_parse()[1])

    def applied_dns_shape(self):
        """The parts of the applied configuration the DNS scope depends on, or None.

        Status is republished on every watchdog tick, so only the values the
        answer depends on are kept, alongside the parse they were read from.
        """
        try:
            key, generated = self._applied_parse()
            if key is None or self._applied_dns is None or self._applied_dns[0] != key:
                tun = generated.get('tun') if isinstance(generated.get('tun'), dict) else {}
                dns = generated.get('dns') if isinstance(generated.get('dns'), dict) else {}
                shape = {'ipv6': generated.get('ipv6'), 'tun': {'enable': tun.get('enable')},
                         'dns': {'enable': dns.get('enable'), 'listen': dns.get('listen'),
                                 'ipv6': dns.get('ipv6')}}
                self._applied_dns = (key, shape) if key is not None else None
                return shape
        except (Error, OSError):
            self._applied_dns = None
            return None
        return self._applied_dns[1]

    def applied_dns_scope(self, settings):
        """effective_dns_scope() for the applied configuration and the IPv6 reach the last start decided with."""
        shape = self.applied_dns_shape()
        return ('off', '') if shape is None else effective_dns_scope(settings, shape, self.observed_ipv6())

    def applied_dns_requested(self, settings):
        """dns_requested() for the applied configuration."""
        return self.applied_dns_scope(settings)[0] == 'all'

    def read_dns_health(self):
        """The recorded verdict on the running core's DNS, or None when there is no usable one."""
        try:
            record = json.loads(self.dns_health_file.read_bytes())
        except (OSError, ValueError):
            return None
        return record if dns_probe.valid(record) else None

    def write_dns_health(self, record):
        # Rewritten every tick, so not forced to disk each time: a torn or
        # missing verdict only reads as unhealthy.
        atomic_write(self.dns_health_file, (json.dumps(record, sort_keys=True) + '\n').encode(),
                     durable=False)

    def dns_redirect_armed(self):
        """Whether the routing adapter last reported the captured-device DNS redirect loaded."""
        with contextlib.suppress(OSError, ValueError):
            routing = json.loads((self.state / 'routing-state.json').read_bytes())
            return (isinstance(routing, dict) and routing.get('active') is True
                    and type(routing.get('dns_redirect_port')) is int)
        return False

    @contextlib.contextmanager
    def dns_redirect_logged(self, reason, failure=None):
        """Log whether the enclosed routing change armed or withdrew the DNS redirect.

        A withdrawal the DNS probes caused names their reason; one that came
        with an error names failure when given; any other names reason.
        """
        before = self.dns_redirect_armed()
        failed = False
        try:
            yield
        except BaseException:
            failed = True
            raise
        finally:
            after = self.dns_redirect_armed()
            if after and not before:
                self.core_log(DNS_ARMED_LOG)
            elif before and not after:
                record = self.read_dns_health()
                paused = record['reason'] if record is not None and not record['healthy'] else ''
                self.core_log(DNS_WITHDRAWN_LOG % DNS_WITHDRAW_REASONS.get(
                    paused, failure if failed and failure else reason))

    def _dns_ask(self, server, name, timeout):
        return self.system.dns_query(server, name, timeout)

    def probe_dns(self, settings):
        """Probe the running core's DNS for a captured scope, before the routing refresh acts on it.

        Any other scope keeps no verdict. A probe that cannot run or be
        recorded leaves the last verdict to go stale, and a stale verdict arms
        nothing, so every failure here hands captured devices back to the
        router DNS rather than holding them on a core nobody checked.
        """
        # The watchdog loop survives only Error and OSError; nothing here may
        # stop it, or no later failure would be withdrawn at all.
        with contextlib.suppress(Error, OSError, ValueError, TypeError, KeyError):
            if self.applied_dns_scope(settings)[0] != 'captured' or not hasattr(self.system, 'dns_query'):
                self.dns_health_file.unlink(missing_ok=True)
                return
            previous = self.read_dns_health()
            record = dns_probe.tick(previous, self.system.core_identity(), self.clock, self._dns_ask,
                                    sleep=self.sleep)
            self.write_dns_health(record)
            # The router DNS is asked again only in a tick without an upstream
            # round, so no tick probes for longer than that round.
            if previous is not None and record['next_upstream'] == previous['next_upstream']:
                self.recheck_router_dns()

    def observe_dns_redirect(self):
        """Record since when the redirect is armed, and look for a rule taking its DNS once a minute."""
        record = self.read_dns_health()
        if record is None:
            return
        with contextlib.suppress(Error, OSError, ValueError, TypeError, KeyError):
            now = self.clock()
            updated = dns_probe.observe_arming(record, self.dns_redirect_armed(), now)
            if dns_probe.activity_due(updated, now) and hasattr(self.system, 'dns_redirect_activity'):
                updated = dns_probe.observe_activity(updated, self.system.dns_redirect_activity(), now)
            if updated != record:
                self.write_dns_health(updated)

    def router_dns_answers(self):
        """Whether the router's own resolver answers, which captured devices' local names need.

        None when this system cannot ask.
        """
        if not hasattr(self.system, 'dns_query'):
            return None
        with contextlib.suppress(Error, OSError, ValueError):
            return dns_probe.verdict(self._dns_ask, dns_probe.ROUTER, dns_probe.LIVENESS_NAME,
                                     dns_probe.LIVENESS_TIMEOUT) == 'ok'
        return None

    def recheck_router_dns(self):
        """Clear a start's finding that the router DNS did not answer, once it does."""
        observed = self.dns_observation()
        if observed is None or observed.get('router_dns_answered') is not False:
            return
        if self.router_dns_answers():
            atomic_write(self.dns_scope_file,
                         (json.dumps(dict(observed, router_dns_answered=True)) + '\n').encode())

    def start_dns_probe(self):
        """Give a new core up to three seconds to answer, so the first routing enable can arm it.

        Never fails the start: an unanswered probe leaves arming to the watchdog.
        """
        if not hasattr(self.system, 'dns_query'):
            return
        with contextlib.suppress(Error, OSError, ValueError, TypeError, KeyError):
            self.write_dns_health(dns_probe.start(self.system.core_identity(), self.clock,
                                                  self._dns_ask, self.sleep))

    def annotate_observation(self, record, **changes):
        """Set, or drop with None, the watchdog's own fields in dns-scope.json; written only when they change.

        The start that decides the scope rewrites the whole record, so they
        last until the next start. A missing record is left missing: it reads
        as reaching, which a start settles.
        """
        if not record:
            return
        updated = dict(record)
        for key, value in changes.items():
            if value is None:
                updated.pop(key, None)
            else:
                updated[key] = value
        if updated != record:
            with contextlib.suppress(OSError):
                atomic_write(self.dns_scope_file, (json.dumps(updated) + '\n').encode())

    def follow_ipv6_reach(self, settings):
        """Change the DNS scope once IPv6 starts or stops reaching captured devices.

        Returns the status of a change, or None when the running service
        stays as it was. The watchdog looks only while the answer can change
        the scope of the running configuration: every IPV6_POLL seconds, at
        once when config.xml or the routing context changes, and on the next
        tick while a new answer waits for its confirmation or its wait has
        just ended. A look parses config.xml only when it changed and runs
        ifconfig at most once, and only while the router offers IPv6. A new
        answer must hold for IPV6_CONFIRM looks in a row; towards every
        device, the safe answer, the change then follows at once, and back to
        captured devices no sooner than SCOPE_CHANGE_INTERVAL after the last
        change, a start included. While Unbound validates DNSSEC the answer is
        no (see reach_now()), and leaving a fallback that then answers nobody
        is not held back either.
        """
        action = None
        # The watchdog loop survives only Error and OSError.
        with contextlib.suppress(Error, OSError, ValueError, TypeError, KeyError):
            shape = self.applied_dns_shape()
            if shape is None or not ipv6_matters(settings, shape):
                self._reach = None
                return None
            record = self.dns_observation() or {}
            # Unknown counts as reaching, as the routing adapter counts it.
            current = record.get('ipv6_reaching') is not False
            changed = record.get('changed')
            changed = float(changed) if type(changed) in (int, float) else None
            now = self.clock()
            state = self._reach
            if state is None or state['decision'] != (current, changed):
                # A start decided the scope anew: nothing seen before counts.
                state = self._reach = {'decision': (current, changed), 'checked': None, 'inputs': None,
                                       'count': 0, 'retry_at': None, 'failures': 0}
            inputs = self.reach_inputs()
            if state['checked'] is None or inputs != state['inputs']:
                due = True
            elif state['count']:
                # Confirming, or held back: look again as soon as that ends.
                due = (state['count'] < IPV6_CONFIRM or reach_verdict(
                    current, not current, state['count'], now, changed, state['retry_at'])[1] == 'move')
            else:
                due = False
            if not (due or not 0 <= now - state['checked'] < IPV6_POLL):
                return None
            observed, blocked = self.reach_now(settings)
            state.update(checked=now, inputs=inputs)
            validating = blocked or (current and not observed and self.unbound_validating())
            state['count'], action = reach_verdict(current, observed, state['count'], now,
                                                   None if validating else changed, state['retry_at'])
            changes = {'ipv6_dnssec': True if blocked else None}
            if action == 'stay':
                # The answer went back to what runs: an earlier failure or
                # wait no longer applies.
                changes.update(waiting=None, failed=None)
                state.update(retry_at=None, failures=0)
            elif action == 'hold' and not observed:
                changes['waiting'] = True
            self.annotate_observation(record, **changes)
        if action != 'move':
            return None
        return self.move_dns_scope(settings, observed, current)

    def move_dns_scope(self, settings, reaching, previous, announcement=None, check=True):
        """Restart the service with the scope IPv6 reaching captured devices now calls for.

        Both directions change what the core itself holds -- the local-name
        policy a captured scope has, and every device must never have -- so
        the change is a restart, as a WAN address change makes. The new
        configuration is first rendered and validated while the running core
        still answers, as apply() does, so one the new scope cannot run tears
        nothing down. Stop then withdraws the redirect and removes the forward
        zone before the core stops, and start records its decision in
        dns-scope.json before the core starts, then writes the zone or arms
        the redirect once the core answers; the router DNS answers throughout.
        A change that fails is rolled back to the previous scope and retried
        later, backing off with each failure in a row (retry_delay()); only if
        the rollback fails as well does the service stay stopped, with direct
        DNS restored or retried. Returns the status of the restart, or None
        when the check failed and the running service was left alone. check
        is False only to settle a change a dead watchdog left half done, which
        takes a restart whatever it renders.
        """
        self.core_log(announcement or IPV6_MOVE_LOGS[bool(reaching)])
        failures = (self._reach or {}).get('failures', 0) + 1
        if check:
            try:
                self.check_start(settings, reaching)
            except (Error, OSError, ValueError, TypeError, KeyError) as error:
                self.scope_move_failed(settings, reaching, error, failures, 'the current scope stays')
                return None
        # The new core replays the proxy selections saved here.
        self.proxy_tick()
        # Journaled before anything changes, for a watchdog that dies half way:
        # the next one restores direct DNS for a stopped core, or finishes the
        # change for a running one. A start that succeeds removes it, and so
        # does a rollback that stopped with direct DNS restored.
        atomic_write(self.scope_move_file, (json.dumps({'ipv6_reaching': bool(reaching)}) + '\n').encode())
        with self.planned_restart(settings):
            return self._move_dns_scope(settings, reaching, previous, failures)

    def _move_dns_scope(self, settings, reaching, previous, failures):
        try:
            self.stop(settings, withdrawal='the DNS scope changed')
            status = self.start(settings, reaching=reaching)
        except (Error, OSError, ValueError, TypeError, KeyError) as error:
            try:
                status = self.start(settings, reaching=previous)
            except (Error, OSError, ValueError, TypeError, KeyError):
                return self.scope_move_stopped(settings, error)
            self.scope_move_failed(settings, reaching, error, failures, 'Mihomo answers %s again' % (
                IPV6_SCOPE_NAMES.get(status.get('dns_scope'), 'no device')))
            return self.publish_status(settings, bool(status.get('dns_active')))
        self.core_log(IPV6_MOVED_LOG % IPV6_SCOPE_NAMES.get(status.get('dns_scope'), 'no device'))
        return status

    def check_start(self, settings, reaching):
        """Render and validate what start(settings, reaching) would run, changing nothing."""
        settings, data, _, cleaned, context, _ = self.start_inputs(routing_settings(settings), reaching)
        candidate = self.candidate(data, settings, overlay=cleaned, context=context)
        try:
            self.system.validate(candidate)
        finally:
            candidate.unlink(missing_ok=True)

    def scope_move_failed(self, settings, reaching, error, failures, outcome):
        """Record a scope change that failed while a service runs, and when it is tried again."""
        failure = bounded_routing_diagnostic(error) or 'the service could not restart'
        record = self.dns_observation() or {}
        self.annotate_observation(record, failed=failure)
        changed = record.get('changed')
        now = self.clock()
        delay = retry_delay(failures, reaching)
        # Keyed to the decision now in force, so the next look keeps waiting
        # for the retry instead of starting afresh.
        self._reach = {'decision': (record.get('ipv6_reaching') is not False,
                                    float(changed) if type(changed) in (int, float) else None),
                       'checked': now, 'inputs': self.reach_inputs(), 'count': 0,
                       'retry_at': now + delay, 'failures': failures}
        self.core_log(IPV6_MOVE_FAILED_LOG % (failure, IPV6_RETRY_LOG % (outcome, delay)))

    def scope_move_stopped(self, settings, error):
        """End a scope change whose rollback failed too: stopped, with direct DNS or its retry.

        Either failure may have been the forward zone's removal itself, so it
        is tried once more here. Until it succeeds the change stays journaled
        and the status reports the integration active, which is how the next
        ticks know to keep retrying it; the reason stays in the status until a
        start or a stop replaces it.
        """
        failure = bounded_routing_diagnostic(error) or 'the service could not restart'
        self._reach = None
        direct = False
        with contextlib.suppress(Error, OSError):
            self.system.dns(False, settings)
            direct = True
        if direct:
            self.scope_move_file.unlink(missing_ok=True)
        self.core_log(IPV6_MOVE_FAILED_LOG % (
            failure, 'the previous scope could not be restarted either, so the service is stopped.'))
        reason = IPV6_STOPPED_ERROR % failure
        self.annotate_observation(self.dns_observation(), stopped=reason)
        return self.publish_status(settings, not direct, error='' if direct else
                                   'Direct DNS recovery failed and will be retried.')

    def watched(self):
        if not hasattr(self.system, 'watching'):
            return None
        try:
            return bool(self.system.watching())
        except (Error, OSError):
            return None

    def publish_status(self, settings=None, dns_active=False, error=""):
        settings = settings or self.settings()
        running = self.system.running()
        # Derived here rather than passed in, so every caller that republishes
        # only dns_active and error -- the backup mirror, the watchdog --
        # keeps the explanation too.
        notes = []
        dns_scope = 'off'
        observed = self.dns_observation() or {}
        if running:
            dns_scope, scope_note = self.applied_dns_scope(settings)
            # What the watchdog last recorded about a scope change IPv6
            # reaching captured devices calls for, until a start replaces it.
            if observed.get('waiting') is True and scope_note == IPV6_NOTE:
                scope_note = IPV6_WAIT_NOTE
            notes.append(scope_note)
            if isinstance(observed.get('failed'), str) and observed['failed']:
                notes.append(IPV6_FAILED_NOTE % bounded_routing_diagnostic(observed['failed']))
            if dns_scope == 'all' and not dns_active:
                # Asked for, but Unbound is not forwarding: nobody is answered.
                dns_scope = 'off'
                notes.insert(0, DNSSEC_NOTE if self.unbound_validating() else DNS_RESTART_NOTE)
        if dns_active:
            # Also after a crash with DNS recovery off: Unbound still forwards.
            dns_scope = 'all'
        routing_active = tcp_redirect = dns_redirect = False
        with contextlib.suppress(OSError, ValueError, TypeError):
            routing = json.loads((self.state / 'routing-state.json').read_bytes())
            routing_active = running and settings['transparent'] and isinstance(routing, dict) and routing.get('active') is True
            tcp_redirect = routing_active and type(routing.get('tcp_redirect_port')) is int
            dns_redirect = (routing_active and dns_scope == 'captured'
                            and type(routing.get('dns_redirect_port')) is int)
        if dns_scope == 'captured':
            health = self.read_dns_health()
            if not dns_redirect:
                paused = health['reason'] if health is not None and not health['healthy'] else ''
                notes.append(PAUSED_NOTES.get(paused, CAPTURED_WAIT_NOTE))
            elif health is not None and health['hint']:
                notes.append(RULE_HINT_NOTE)
            if self.unbound_validating():
                if observed.get('ipv6_dnssec') is True:
                    notes.append(IPV6_DNSSEC_NOTE)
                notes.append(CAPTURED_DNSSEC_NOTE)
            if not settings.get('router_dns') and observed.get('router_dns_answered') is False:
                notes.append(SCENE_ROUTER_DNS_NOTE if scene_active(settings) and scene_uses_router_dns(settings)
                             else LOCAL_NAMES_NOTE)
            if scene_active(settings) and self.scene_ipv6(settings):
                notes.append(SCENE_IPV6_NOTE)
        if running and ipv6_restricted(settings):
            notes.append(self.restricted_note(settings, dns_scope))
        if scene_chosen(settings) and not scene_active(settings):
            notes.append(SCENE_INACTIVE_NOTE)
        dns_note = ' '.join(note for note in notes if note)
        # An automatic restart that waits, or that the budget refused, is said
        # until a start or a stop ends it, whoever republishes meanwhile. A
        # restart the watchdog cannot make now (held) promises no time.
        error = str(error) if error else ''
        restart = self.restart_record()
        notice = ''
        if restart['paused']:
            notice = MEMORY_PAUSED if restart['paused'] == 'memory' else RESTART_PAUSED
        elif not running and restart['pending'] is not None:
            notice = (RESTART_HELD % restart['pending']['reason'] if restart['held'] else
                      RESTART_PENDING % (restart['pending']['reason'],
                                         time.strftime('%H:%M:%S', time.localtime(restart['pending']['at']))))
        if notice and notice not in error:
            error = notice + (' ' + error if error else '')
        stopped = observed.get('stopped')
        if not running and isinstance(stopped, str) and stopped and not error.startswith(stopped):
            # A scope change left the service stopped: say so until a start
            # or a stop replaces the record, whatever else this call reports.
            error = stopped + (' ' + error if error else '')
        blocked = not running and self.capture_blocked()
        # A stored error is republished, so what it said of the block goes first.
        error = error.replace(BLOCKED_NOTE, '').strip()
        if blocked:
            error = (error + ' ' + BLOCKED_NOTE).strip()
        last = restart['last']
        restart_note = RESTART_NOTE % (time.strftime('%Y-%m-%d %H:%M:%S', time.localtime(last['time'])),
                                       last['reason']) if last else ''
        core_memory = stale_closed = None
        if running:
            usage = self.core_usage()
            if usage is not None and type(usage.get('resident')) is int:
                core_memory = usage['resident']
            # Counted for the core that runs now: a new core starts from 0.
            if usage is not None and usage.get('core') is not None:
                stale_closed = self.stale_closed(usage['core'])
        redirect_note = ''
        if settings.get('tcp_redirect') is True and routing_active and not tcp_redirect:
            redirect_note = ('TCP stays on the TUN: port %d is taken by another listener.' % REDIRECT_PORT
                             if not self.redirect_configured() else
                             'TCP stays on the TUN until the core listener and the firewall redirect hook are ready.')
        overrides = []
        if self.merge_file.exists():
            with contextlib.suppress(Error, OSError):
                overrides = switch_overrides(parse_yaml(self.merge_file.read_bytes()))
        status = {"running": running, "transparent": settings["transparent"],
                  "routing_active": routing_active, "capture_blocked": blocked, "tcp_redirect": tcp_redirect,
                  "tcp_redirect_note": redirect_note,
                  "dns_active": dns_active, "dns_scope": dns_scope, "dns_redirect": dns_redirect,
                  "dns_note": dns_note, "dns_fallback": settings["dns_fallback"],
                  "restart_note": restart_note, "last_restart": dict(last) if last else None,
                  # No limit while held: the memory guard does not run then.
                  "core_memory": core_memory, "core_memory_limit": None if restart['held'] else
                      memory_restart_limit(self.physical_memory()),
                  "stale_connections_closed": stale_closed,
                  "service_enabled": settings["service_enabled"], "overrides": overrides,
                  # Whether a watchdog keeps refreshing this status. Without
                  # one nothing changes it until the next action publishes,
                  # so its age says nothing about whether it still holds.
                  "watched": self.watched(),
                  # Only a watchdog carries out a planned restart.
                  "restart_pending": bool(not running and restart['pending'] is not None),
                  "error": bounded_routing_diagnostic(error), "backup_warning": self.backup_warning_file.read_text()
                      if self.backup_warning_file.exists() else BACKUP_WARNING
                      if self.proxy_warning_file.exists() else '', "updated": time.time()}
        atomic_write(self.status_file, json.dumps(status).encode(), 0o644)
        return status

    def scene_ipv6(self, settings):
        """Whether IPv6 that Mihomo does not carry reaches the devices a scene answers.

        A scene never widens to every device, so the watchdog never looks for
        it; the status asks here instead, at most once every IPV6_POLL seconds,
        so a prefix that arrives after boot is noted without a restart.
        DNSSEC has no bearing on it, unlike the captured scope's fallback.
        """
        shape = self.applied_dns_shape()
        if shape is None or carries_ipv6(shape) or ipv6_restricted(settings):
            return False
        now = self.clock()
        cached = self._scene_ipv6
        if cached is None:
            # Every status request is a new process, so the answer is kept
            # where the next one finds it; the monotonic clock is system-wide.
            with contextlib.suppress(OSError, ValueError, TypeError):
                stored = json.loads(self.scene_ipv6_file.read_bytes())
                if type(stored.get('at')) in (int, float) and isinstance(stored.get('reaching'), bool):
                    cached = (stored['at'], stored['reaching'])
        if cached is not None and 0 <= now - cached[0] < IPV6_POLL:
            return cached[1]
        answer = bool(self.ipv6_reaching(settings))
        self._scene_ipv6 = (now, answer)
        with contextlib.suppress(OSError):
            atomic_write(self.scene_ipv6_file, json.dumps({'at': now, 'reaching': answer}).encode())
        return answer

    def restricted_note(self, settings, dns_scope):
        """What the declaration that captured devices get no IPv6 does in the running service, or ''.

        Nothing while Mihomo carries IPv6, which leaves nothing to declare.
        With every device answered by Mihomo, the devices given IPv6 lose
        their AAAA records too, which the declaration exists to keep. With
        router DNS, or a captured scope, an IPv6 offer config.xml shows is
        what would have been refused or fallen back over, so the status says
        it was allowed; config.xml is parsed again only when it changes.
        """
        shape = self.applied_dns_shape()
        if shape is None or carries_ipv6(shape):
            return ''
        if dns_scope == 'all':
            return IPV6_RESTRICTED_ALL_NOTE
        if (settings.get('router_dns') or dns_scope == 'captured') and self.ipv6_offered() is True:
            return IPV6_RESTRICTED_NOTE
        return ''

    def redirect_configured(self):
        with contextlib.suppress(Error, OSError):
            # Read, never changed: the cached parse itself.
            listeners = self._applied_parse()[1].get('listeners')
            return isinstance(listeners, list) and any(
                isinstance(item, dict) and item.get('name') == REDIRECT_LISTENER for item in listeners)
        return False

    def core_log(self, message):
        """Append a line to the core's log, where the watchdog reports too."""
        line = time.strftime("[%Y-%m-%d %H:%M:%S] ") + message + "\n"
        path = self.path("/var/log/mihomo.log")
        try:
            path.parent.mkdir(parents=True, exist_ok=True)
            with os.fdopen(os.open(path, os.O_WRONLY | os.O_APPEND | os.O_CREAT, 0o600), "a") as stream:
                stream.write(line)
        except OSError:
            pass

    def log(self, message):
        message = time.strftime("[%Y-%m-%d %H:%M:%S] ") + message + "\n"
        path = self.path("/var/log/mihomo_sub.log")
        try:
            path.parent.mkdir(parents=True, exist_ok=True)
            fd = os.open(path, os.O_WRONLY | os.O_APPEND | os.O_CREAT, 0o640)
            with os.fdopen(fd, "a") as stream:
                os.chmod(path, 0o640)
                stream.write(message)
        except OSError:
            pass

    def initialize(self, upgrade=False):
        self._restore_for_start()
        self.state.mkdir(parents=True, exist_ok=True, mode=0o700)
        os.chmod(self.state, 0o700)
        if self.settings_file.exists():
            settings = self.settings()
        else:
            legacy = self.state / "migrate"
            source = legacy / "config.yaml"
            existing = parse_yaml(source.read_bytes()) if source.exists() else {}
            env = {}
            if (legacy / "env").exists():
                for line in (legacy / "env").read_text().splitlines():
                    try:
                        tokens = shlex.split(line)
                        if tokens and "=" in tokens[-1]:
                            key, value = tokens[-1].split("=", 1)
                            env[key] = value
                    except ValueError:
                        raise Error("The legacy subscription settings could not be read.") from None
            settings = {"subscription_url": env.get("mihomo_URL", ""),
                        "secret": env.get("mihomo_secret") or existing.get("secret") or secrets.token_hex(32),
                        "device": re.sub(r"[^A-Za-z0-9._-]", "-", socket.gethostname())[:64] or "router",
                        "transparent": False, "dns_fallback": True, "service_enabled": True,
                        **SWITCH_DEFAULTS}
            # Only a genuinely fresh installation starts with the narrower
            # scope. An upgrade from the legacy scripts or from a release that
            # kept no settings answers every client, as it always did.
            if not upgrade and not existing and not env:
                settings['dns_scope'] = DNS_SCOPE_FRESH
            if existing:
                atomic_write(self.source_file, source.read_bytes())
            self.write_settings(settings)
        recognized = (type(settings.get('state_schema')) is int
                      and settings['state_schema'] == STATE_SCHEMA
                      and isinstance(settings.get('transparent_consent'), bool))
        # Unmarked legacy policies are never evidence of explicit TUN consent.
        if not recognized:
            settings.update(transparent=False, service_enabled=True,
                            state_schema=STATE_SCHEMA, transparent_consent=False)
        elif settings['transparent'] and not settings['transparent_consent']:
            settings['transparent'] = False
        self.write_settings(settings)
        if not self.merge_file.exists():
            preset = self.path(SHARE + '/presets/full.yaml')
            if not preset.exists():
                preset = Path(__file__).resolve().parents[3] / 'share/mihomo/presets/full.yaml'
            overlay = parse_yaml(preset.read_bytes())
            if settings.get('controller'):
                overlay['external-controller'] = settings['controller']
            atomic_write(self.merge_file, yaml.safe_dump(overlay, sort_keys=False).encode())
        # The switches own these keys. Adopt whatever the installed configuration
        # already does, then lift any canonical value out of the stored overlay, so
        # a later toggle cannot be silently reverted by merge.yaml.
        migrating = settings.get('switch_schema') != SWITCH_SCHEMA
        rendered = {}
        if migrating and self.config_file.exists():
            with contextlib.suppress(Error, OSError):
                rendered = parse_yaml(self.config_file.read_bytes())
                settings = adopt_switches(rendered, settings)
        stored = parse_yaml(self.merge_file.read_bytes())
        cleaned = copy.deepcopy(stored)
        lifted = absorb_switches(cleaned, settings)
        if cleaned != stored:
            settings = lifted
            atomic_write(self.merge_file, yaml.safe_dump(cleaned, sort_keys=False, allow_unicode=True).encode())
        if migrating:
            # The stored overlay predates the address in use, so the running
            # configuration decides where the controller is bound, not the file.
            if isinstance(rendered.get('external-controller'), str):
                settings['controller'] = rendered['external-controller']
            settings.setdefault('controller', ANY_CONTROLLER)
            # Before this switch existed, any populated manual field always
            # replaced its subscription counterpart. Keep that effective intent.
            if any(settings.get(field) for field in DNS_SERVER_FIELDS):
                settings['dns_override'] = True
            settings['switch_schema'] = SWITCH_SCHEMA
        settings = routing_settings(settings)
        self.write_settings(settings)
        runtime_home = self.path(HOME)
        runtime_home.mkdir(parents=True, exist_ok=True, mode=0o700)
        for name in ('GeoIP.dat', 'GeoSite.dat'):
            target = runtime_home / name
            if not target.exists() and not target.is_symlink():
                target.symlink_to(SHARE + '/' + name)
        data = parse_yaml(self.source_file.read_bytes()) if self.source_file.exists() else {
            "proxies": [], "proxy-groups": [], "rules": ["MATCH,DIRECT"], "log-level": "info"}
        candidate = self.candidate(data, settings)
        try:
            self.system.validate(candidate)
            atomic_write(self.config_file, candidate.read_bytes())
        finally:
            candidate.unlink(missing_ok=True)
        # An upgrade replaces this file under a watchdog that already loaded the
        # previous one. Retire it here so the next start runs the installed code.
        self.system.stop_watch()
        self.publish_status(settings)
        return self._mirrored_result({"initialized": True, "transparent": settings["transparent"]})

    def router_context(self, settings, reaching=None):
        """The router DNS upstreams, and the IPv6 answer the DNS scope is decided with.

        Router DNS needs both and cannot start without them: whether clients
        are offered IPv6, which it refuses while Mihomo IPv6 is off unless
        the administrator declared that captured devices get none. A
        captured DNS scope needs only whether IPv6 reaches its devices, and
        never fails for it: see ipv6_reaching(). A watchdog scope change
        passes the answer it confirmed as reaching.
        """
        if not settings.get('router_dns'):
            return '', self.ipv6_reaching(settings) if reaching is None else bool(reaching)
        config = self.path('/conf/config.xml').read_bytes()
        upstreams = self.path('/var/unbound/etc/dot.conf').read_text()
        if (self.state / 'dns-state.json').exists():
            import xml.etree.ElementTree as ET
            snapshot = json.loads((self.state / 'dns-state.json').read_bytes())
            entries = ET.fromstring(config).findall('./OPNsense/unboundplus/dots/dot')
            upstreams = '\n'.join('forward-addr: ' + node.findtext('server', '') + '@' + node.findtext('port', '853')
                for node in entries if node.get('uuid') != 'b126bf65-a985-49ca-a9d2-16f156aac198'
                and (node.findtext('enabled') == '1' or snapshot.get('roots', {}).get(node.get('uuid')) == '1'))
        return upstreams, advertises_ipv6(config)

    def record_warnings(self, data, overlay=None, settings=None):
        """Publish what the applied configuration silently did not do."""
        if overlay is None:
            overlay = parse_yaml(self.merge_file.read_bytes()) if self.merge_file.exists() else {}
        base = apply_scene(merge_yaml(baseline(data), data), settings if settings is not None else self.settings())
        orphans = orphan_policy_keys(base, overlay)
        atomic_write(self.warnings_file, json.dumps({'policy_orphans': orphans,
                                                     'proxy_groups': proxy_groups(data)}).encode(), 0o644)

    def local_names(self, settings):
        """The router's local names, for a captured scope without router DNS only.

        Read when a configuration is rendered, that is at start and apply:
        a name added later reaches Mihomo with the next restart or change.
        """
        if settings.get('dns_scope') != 'captured' or settings.get('router_dns'):
            return []
        try:
            content = self.path('/conf/config.xml').read_bytes()
        except OSError:
            content = b''
        return local_domains(content)

    def candidate(self, data, settings, overlay=None, context=None):
        upstreams, ipv6 = context if context is not None else self.router_context(settings)
        content = render(data, settings, overlay=overlay if overlay is not None else parse_yaml(self.merge_file.read_bytes()),
                         upstreams=upstreams, ipv6_advertised=ipv6, local_names=self.local_names(settings))
        fd, name = tempfile.mkstemp(prefix=".candidate-", suffix=".yaml", dir=self.state)
        os.close(fd)
        path = Path(name)
        atomic_write(path, content)
        return path

    def start_inputs(self, settings, reaching=None):
        """What a start renders from: (settings, data, overlay, cleaned overlay, router context, why).

        settings are routing_settings(); transparent routing converts an
        effective fake-ip overlay to redir-host here. See start_context() for
        the context and why.
        """
        data = parse_yaml(self.source_file.read_bytes()) if self.source_file.exists() else {
            'proxies': [], 'proxy-groups': [], 'rules': ['MATCH,DIRECT']}
        overlay = parse_yaml(self.merge_file.read_bytes())
        cleaned = copy.deepcopy(overlay)
        dns = cleaned.get('dns')
        if settings.get('transparent') and isinstance(dns, dict) and dns.get('enhanced-mode') == 'fake-ip':
            dns.pop('enhanced-mode')
            settings = dict(settings, dns_mode='redir-host')
        context, why = self.start_context(settings, reaching)
        return settings, data, overlay, cleaned, context, why

    def start_context(self, settings, reaching=None):
        """router_context() for a start, and why its IPv6 answer is not the one it saw.

        reaching is an answer the watchdog confirmed, and is used as it is.
        Without one a start decides from a single look, which can catch a
        moment -- a WAN reconnect before the delegated prefix is back, a boot
        before it arrives -- so a captured scope only ever moves towards
        every device here: a yes the last start recorded stays yes ('kept'),
        and going back is the watchdog's, which confirms it and waits out
        SCOPE_CHANGE_INTERVAL from this start. With transparent routing the
        filter first writes a missing routing context, as it does on the
        first reload after installation, so the look tells captured
        interfaces from the WAN. While Unbound validates DNSSEC the answer is
        no ('dnssec' when it saw yes), as in reach_now(). Otherwise why is None.
        A declaration that captured devices get no IPv6 keeps no yes: the
        answer is no, and the scope never falls back.
        """
        captured = (settings.get('dns_scope') == 'captured' and not settings.get('router_dns')
                    and not ipv6_restricted(settings))
        if captured and reaching is None and settings.get('transparent'):
            ensure = getattr(self.system, 'ensure_routing_context', None)
            if ensure is not None:
                with contextlib.suppress(Error, OSError):
                    ensure()
        upstreams, answer = self.router_context(settings, reaching)
        if not captured or reaching is not None:
            return (upstreams, answer), None
        answer = bool(answer)
        kept = not answer and (self.dns_observation() or {}).get('ipv6_reaching') is True
        if not (answer or kept):
            return (upstreams, False), None
        if self.unbound_validating():
            return (upstreams, False), 'dnssec' if answer else None
        return (upstreams, True), 'kept' if kept else None

    @contextlib.contextmanager
    def planned_restart(self, settings):
        """Keep captured devices from going out directly while the core is replaced.

        They are blocked before anything is taken down, so neither their
        traffic nor their DNS leaves by the ordinary route, and released when
        the enclosed stop and start are over: into capture again, or, when no
        core came back, to the ordinary route -- unless the administrator
        keeps them blocked then too (blocks_after_exit()). A block that cannot
        be made never stops the restart. Only stop() outside of this, which is
        one somebody asked for, sends them out directly at once.
        """
        hold = getattr(self.system, 'hold', None)
        if hold is None or self._restarting or not settings.get('transparent'):
            yield
            return
        self._restarting = True
        over = threading.Event()
        renewal = threading.Thread(target=self.renew_hold, args=(over,), daemon=True)
        try:
            try:
                if hold():
                    self.core_log(HOLD_LOG)
                    renewal.start()
            except (Error, OSError, ValueError):
                self.system.holding = False
                self.core_log(HOLD_FAILED_LOG)
            yield
        finally:
            self._restarting = False
            over.set()
            if renewal.ident is not None:
                renewal.join()
            if self.system.holding:
                self.end_hold()

    def renew_hold(self, over):
        """Renew the hold of a restart until it is over; one that hangs loses it in the end."""
        for _ in range(HOLD_RENEWALS):
            if over.wait(HOLD_RENEW_SECONDS):
                return
            with contextlib.suppress(Error, OSError):
                self.system.renew_hold()

    def end_hold(self):
        with contextlib.suppress(Error, OSError, ValueError):
            if not self.system.running() and self.blocks_after_exit(self.settings()):
                # The watchdog renews it from here on.
                return
        try:
            self.system.release_hold()
        except (Error, OSError, ValueError) as error:
            # The routing guard ends the block at its deadline.
            self.core_log(routing_status_error('Ending the block of captured devices failed and will be retried.', error))
        # What the failed start published still said they were blocked.
        with contextlib.suppress(Error, OSError, ValueError):
            if not self.system.running():
                stored = json.loads(self.status_file.read_bytes())
                self.publish_status(dns_active=bool(stored.get('dns_active')), error=stored.get('error') or '')

    def blocks_after_exit(self, settings):
        """Whether captured devices stay blocked while no core runs that should."""
        return (settings.get('exit_block') is True and settings.get('transparent') is True
                and not self.restart_blocked(settings))

    def stop(self, settings=None, reason=None, withdrawal='the service stopped'):
        settings = settings or self.settings()
        if not self._restarting:
            self.system.holding = False
        self.forget_usage()
        # Every stop is meant, so the watchdog must not restart this core, nor
        # make a restart that still waits; a start that follows arms it again.
        # A stop and start nobody asked for, whose start fails, plans its own
        # restart afterwards (restart_failed_cycle()).
        with contextlib.suppress(OSError):
            self.disarm_restart()
        # This stop, and whatever start follows it, now explains the service.
        self.annotate_observation(self.dns_observation(), stopped=None)
        # Restore direct DNS before stopping the listener, even for fail-closed policy.
        failed = None
        try:
            self.system.dns(False, settings)
        except (Error, OSError) as error:
            failed = error
        try:
            with self.dns_redirect_logged(withdrawal):
                self.system.stop()
        finally:
            # The next core is probed afresh.
            with contextlib.suppress(OSError):
                self.dns_health_file.unlink(missing_ok=True)
            # A cleanup that works leaves nothing behind to explain itself, so
            # the caller's failure is what the status has to name: without it a
            # start that could not arm reads as a service nobody ever asked for.
            self.publish_status(settings, dns_active=failed is not None,
                error='DNS restoration failed; the core and TUN were stopped. Recovery will be retried.' if failed
                      else str(reason) if reason is not None else '')
        if failed:
            raise Error('DNS restoration failed; the core and TUN were stopped. Recovery will be retried.') from None

    def start(self, settings=None, reaching=None):
        original = settings or self.settings()
        settings = routing_settings(original)
        self.forget_usage()
        if not settings["service_enabled"]:
            self.publish_status(settings)
            return {"running": False, "message": "The service is administratively stopped."}
        # Direct DNS comes back before anything here can fail. Shutdown does not
        # stop the core, so at boot Unbound still forwards to a listener that is
        # not up yet; a configuration that no longer renders or validates would
        # otherwise leave it forwarding there for good.
        self.system.dns(False, settings)
        # Whatever TUN assignment a watchdog hand-back still owed, this start
        # makes its own.
        self.tun_reassign_file.unlink(missing_ok=True)
        try:
            # One reading of the router serves the render and the scope below,
            # so the local names in the configuration and the redirect agree.
            settings, data, overlay, cleaned, context, why = self.start_inputs(settings, reaching)
            candidate = self.candidate(data, settings, overlay=cleaned, context=context)
            try:
                self.system.validate(candidate)
                generated = parse_yaml(candidate.read_bytes())
                if settings != original:
                    self.write_settings(settings)
                if cleaned != overlay:
                    atomic_write(self.merge_file, yaml.safe_dump(cleaned, sort_keys=False, allow_unicode=True).encode())
                atomic_write(self.config_file, candidate.read_bytes())
            finally:
                candidate.unlink(missing_ok=True)
            self.record_warnings(data, settings=settings)
            tun = bool(generated.get('tun', {}).get('enable'))
            # Only 'all' asks Unbound to forward. A captured scope leaves it
            # alone and is reached by the routing redirect; 'off' leaves it
            # alone as well. The observation is saved before the core starts,
            # because arming the redirect reads it. It keeps when the answer
            # last changed, which the watchdog waits on before changing the
            # scope back; a time ahead of the clock is from before a reboot.
            # A yes kept against this look restarts that wait, so a prefix
            # slow to come back does not move the scope twice. An answer that
            # cannot change this configuration's scope is recorded as no, so
            # no later start keeps it (see start_context()); so is an offer
            # the administrator declared captured devices never get.
            ipv6_reaching = (bool(context[1]) and settings.get('dns_scope') == 'captured'
                             and not ipv6_restricted(settings)
                             and bool(settings.get('router_dns') or ipv6_matters(settings, generated)))
            requested = dns_requested(settings, generated, ipv6_reaching)
            captured = effective_dns_scope(settings, generated, ipv6_reaching)[0] == 'captured'
            previous = self.dns_observation() or {}
            changed = previous.get('changed')
            if (previous.get('ipv6_reaching') is not ipv6_reaching or type(changed) not in (int, float)
                    or not changed <= self.clock() or why == 'kept'):
                changed = self.clock()
            observed = {'ipv6_reaching': ipv6_reaching, 'changed': changed}
            if why == 'dnssec' and ipv6_matters(settings, generated):
                observed['ipv6_dnssec'] = True
            if captured and not settings.get('router_dns'):
                # Mihomo sends captured devices' local names to the router DNS;
                # one that does not answer only costs those names, so it is
                # reported rather than refused.
                answered = self.router_dns_answers()
                if answered is not None:
                    observed['router_dns_answered'] = answered
            atomic_write(self.dns_scope_file, (json.dumps(observed) + '\n').encode())
            dns_active = False
            if settings.get('router_dns'):
                self.system.check_router_dns()
        except (Error, OSError) as error:
            # Direct DNS is already back, so a status an earlier start published
            # must not go on reporting the integration -- the watchdog would
            # republish it indefinitely.
            with contextlib.suppress(Error, OSError):
                self.publish_status(settings, error=str(error))
            raise
        try:
            self.system.start(self.config_file, tun)
            if tun:
                if captured:
                    # Before routing is enabled, so an answering core has its
                    # redirect from the first enable instead of a tick later.
                    self.start_dns_probe()
                with self.dns_redirect_logged('transparent routing could not be armed'):
                    self.system.tun()
                if captured:
                    self.observe_dns_redirect()
            if requested:
                # The helper's answer, not the request: it leaves a validating
                # resolver on its own upstreams.
                dns_active = bool(self.system.dns(True, settings))
            if self.selections_file.exists():
                atomic_write(self.replay_file, b'pending\n')
            self.proxy_tick()
            # The watchdog starts only once arming has succeeded. Starting it
            # earlier would have it retry a failed arm every few seconds, which
            # is how one uptime consumed two thousand kernel routing tables, and
            # its first tick republishes ground truth anyway -- erasing the
            # reason Manager.stop just recorded. A failed arm stays failed and
            # stays explained.
            self.system.watch()
        except (Error, OSError) as error:
            self.stop(settings, reason=error)
            raise
        # From here an exit without a stop is the watchdog's to restart.
        self.arm_restart()
        status = self.publish_status(settings, dns_active)
        # Whatever scope change an earlier watchdog left unfinished, this start
        # decided the scope afresh and published what it did.
        self.scope_move_file.unlink(missing_ok=True)
        return status

    def apply(self, content, settings=None, subscription=True, overlay=None):
        self._guard_backup()
        settings = settings or self.settings()
        if overlay is not None:
            settings = absorb_switches(overlay, settings)
        settings = routing_settings(settings)
        self.check_settings(settings)
        data = parse_yaml(content)
        if subscription:
            check_subscription(data)
        candidate = self.candidate(data, settings, overlay)
        backup_dir = Path(tempfile.mkdtemp(prefix=".rollback-", dir=self.state))
        try:
            self.system.validate(candidate)
            before = {}
            for path in (self.config_file, self.source_file, self.settings_file, self.merge_file):
                backup = backup_dir / path.name
                if path.exists():
                    os.link(path, backup)
                    before[path] = backup
                else:
                    before[path] = None
            running = self.system.running()
            previous = self.settings()

            def write():
                atomic_write(self.config_file, candidate.read_bytes())
                if subscription:
                    atomic_write(self.source_file, content)
                self.write_settings(settings)
                if overlay is not None:
                    atomic_write(self.merge_file, yaml.safe_dump(overlay, sort_keys=False, allow_unicode=True).encode())
                self.record_warnings(data, overlay, settings)

            if not (running and self.reload(candidate, previous, settings, write)):
                with self.planned_restart(previous) if running else contextlib.nullcontext():
                    self._replace(previous, settings, write, before, running)
        finally:
            candidate.unlink(missing_ok=True)
            for path in backup_dir.iterdir():
                path.unlink(missing_ok=True)
            backup_dir.rmdir()
        return self._mirrored_result({"applied": True, "proxies": len(data.get("proxies", [])), "rules": len(data["rules"])})

    def reload(self, candidate, previous, settings, write):
        """Give the running core a new configuration without a restart; False when only a restart will do.

        The core keeps its process, TUN, listeners and connections, so capture
        never stops. Only a change confined to RELOAD_KEYS qualifies, and only
        while the settings stay the same. Afterwards the very same core must
        still run with capture in place; anything else is left to the restart,
        which also restores the files if it fails.
        """
        try:
            rendered = candidate.read_bytes()
            if (settings != previous or not self.scope_settled(settings)
                    or not reloadable(parse_yaml(self.config_file.read_bytes()), parse_yaml(rendered))):
                return False
            identify = getattr(self.system, 'core_identity', lambda: None)
            core = identify()
            # As for a restart: the selections saved here are replayed after it.
            self.proxy_tick()
            self._proxy_api('PUT', '/configs?force=true', {'payload': rendered.decode()}, timeout=RELOAD_TIMEOUT)
            if not self.system.running() or identify() != core:
                raise Error('The core exited.')
            # Only now: an updater that dies before this leaves the old files,
            # so the next scheduled update finds a change and applies it.
            write()
            if settings.get('transparent') and hasattr(self.system, 'routing'):
                self.system.routing('refresh')
                if json.loads((self.state / 'routing-state.json').read_bytes()).get('active') is not True:
                    raise Error('Capture was lost.')
        except (Error, OSError, ValueError, TypeError, KeyError, AttributeError,
                http.client.HTTPException):
            self.core_log(RELOAD_FAILED_LOG)
            return False
        if self.selections_file.exists():
            atomic_write(self.replay_file, b'pending\n')
        self.proxy_tick()
        self.core_log(RELOAD_LOG)
        self._start_or_resume(settings)
        return True

    def scope_settled(self, settings):
        """Whether a start would answer DNS for the same devices as the last one did.

        A reload decides no scope, so a change only a start takes up -- DNSSEC
        switched off again, IPv6 reaching captured devices or leaving them --
        gets the start it waits for.
        """
        stored = json.loads(self.status_file.read_bytes())
        if self.applied_dns_requested(settings) and not (stored.get('dns_active') or self.unbound_validating()):
            return False
        if settings.get('dns_scope') != 'captured' or not ipv6_matters(settings, self.applied_dns_shape() or {}):
            return True
        return self.reach_now(settings)[0] is self.observed_ipv6()

    def _replace(self, previous, settings, write, before, running):
        """Write the new files between a stop and a start, or put everything back."""
        try:
            if running:
                self.stop(previous)
            write()
            if running:
                self.start(settings)
            else:
                self.publish_status(settings)
        except (Error, OSError):
            # Recovery files must be restored even if a DNS cleanup fails.
            try:
                self.stop(settings)
            except (Error, OSError):
                with contextlib.suppress(Error, OSError):
                    self.system.stop()
            for path, original in before.items():
                if original is None:
                    path.unlink(missing_ok=True)
                else:
                    os.replace(original, path)
            if running:
                try:
                    self.system.dns(False, previous)
                    self.start(previous)
                except (Error, OSError):
                    direct = False
                    try:
                        self.system.dns(False, previous)
                        direct = True
                    except (Error, OSError):
                        pass
                    message = "Rollback restored the files; the service could not restart. " + (
                        "Direct DNS is active." if direct else "DNS restoration also failed; integration state is retained for recovery.")
                    self.publish_status(previous, error=message)
                    raise Error(message) from None
            raise Error("The change failed. The previous configuration and secret were restored.") from None

    def set_policy(self, enabled):
        settings = self.settings()
        settings["transparent"] = enabled
        settings['state_schema'] = STATE_SCHEMA
        settings['transparent_consent'] = enabled
        if enabled and not self.source_file.exists():
            raise Error("Fetch and validate a subscription before enabling transparent routing.")
        if enabled and not self.system.running():
            raise Error("Start the proxy service before enabling transparent routing.")
        if enabled and not parse_yaml(self.merge_file.read_bytes()).get('tun', {}).get('enable'):
            raise Error('Choose a TUN preset or enable TUN in merge YAML before activation.')
        if self.source_file.exists():
            result = self.apply(self.source_file.read_bytes(), settings)
        else:
            data = {"proxies": [], "proxy-groups": [], "rules": ["MATCH,DIRECT"]}
            result = self.apply(yaml.safe_dump(data).encode(), settings, subscription=False)
        return result

    def update_status(self, status, error=""):
        atomic_write(self.path("/var/run/mihomo-update.json"),
                     json.dumps({"status": status, "error": error, "updated": time.time()}).encode(), 0o644)

    def update(self, automatic=False):
        # Network waits must not prevent the watchdog from restoring DNS.
        path = self.path("/var/run/os-mihomo-sub.lock")
        path.parent.mkdir(parents=True, exist_ok=True)
        with path.open("a") as stream:
            os.chmod(path, 0o600)
            try:
                fcntl.flock(stream, fcntl.LOCK_EX | fcntl.LOCK_NB)
            except BlockingIOError:
                raise Error("A subscription update is already running.") from None
            with self.lock():
                self._guard_backup()
                settings = self.settings()
                proxy = ''
                if self.system.running():
                    current = parse_yaml(self.config_file.read_bytes())
                    port = current.get('socks-port') or current.get('mixed-port')
                    bind = current.get('bind-address', '127.0.0.1')
                    bind = '127.0.0.1' if bind in {'*', '0.0.0.0', '::'} else bind
                    if port:
                        proxy = ('[' + bind + ']' if ':' in bind else bind) + ':' + str(port)
            self.update_status("running")
            # Before the fetch, and whatever becomes of it: see SUB_UPDATE_HOURS.
            with contextlib.suppress(OSError):
                self.record_update_attempt()
            self.log("Fetching the subscription directly.")
            try:
                content = fetch_subscription(settings["subscription_url"], "OPNsense-Mihomo/1 (" + settings["device"] + ")", proxy)
                with self.lock():
                    latest = self.settings()
                    if (latest["subscription_url"], latest["device"]) != (settings["subscription_url"], settings["device"]):
                        raise Error("Subscription settings changed during download. The response was discarded.")
                    running = self.system.running()
                    if automatic and running and self.subscription_unchanged(content):
                        self.log(AUTO_UPDATE_UNCHANGED_LOG)
                        self.update_status("completed")
                        return {"applied": False, "unchanged": True}
                    try:
                        result = self.apply(content, latest)
                    except (Error, OSError, ValueError, TypeError, KeyError) as error:
                        # Mostly run from cron, with nobody there to press Start.
                        if running:
                            self.restart_failed_cycle(latest, RESTART_CYCLE_UPDATE, error)
                        raise
                self.log("Subscription validated and applied.")
                self.update_status("completed")
                return result
            except (Error, OSError) as error:
                message = str(error) if isinstance(error, Error) else "Unable to read or persist the subscription configuration."
                self.log(message)
                self.update_status("failed", message)
                raise

    def subscription_unchanged(self, content):
        """Whether content is exactly the subscription in use."""
        try:
            return self.source_file.read_bytes() == content
        except OSError:
            return False

    def queue_update(self, automatic=False):
        self.settings()
        path = self.path("/var/run/mihomo-update.pid")
        manual = ['/usr/local/bin/python3', SCRIPT, 'sub-update']
        scheduled = manual + ['auto']
        worker = scheduled if automatic else manual
        # Either kind may be the one the pid file names.
        if any(self.system.process_running(str(path), known[0], known) for known in (manual, scheduled)):
            raise Error("A subscription update is already queued or running.")
        process = subprocess.Popen(worker,
                                   stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL,
                                   stderr=subprocess.DEVNULL, start_new_session=True)
        self._update_worker = process
        atomic_write(path, str(process.pid).encode())
        return {"queued": True}

    def record_update_attempt(self):
        atomic_write(self.update_attempt_file, b'%d\n' % int(self.wall()))

    def last_update_attempt(self):
        """When a subscription fetch was last attempted, in wall seconds, or None."""
        try:
            text = self.update_attempt_file.read_text().strip()
        except (OSError, ValueError):
            return None
        return int(text) if re.fullmatch(r'[0-9]{1,12}', text) else None

    def auto_update_tick(self, settings):
        """Queue the subscription refresh the schedule owes, if it owes one; see SUB_UPDATE_HOURS.

        The watchdog calls this every tick. It queues the worker the manual
        button queues (queue_update()), so the fetch, the validation and the
        rollback to the last good configuration are the ones of that path;
        the one difference is that an unchanged subscription is not applied
        again (AUTO_UPDATE_UNCHANGED_LOG).
        Only a running core is refreshed: one that is down is being rescued
        or restarted, and an update would start a second change beside that.
        The attempt is recorded here as well as in update(), because a worker
        that dies before it fetches would otherwise be queued again five
        seconds later; if it cannot be recorded nothing is queued, and the
        log says so once. An attempt recorded less than a period in the
        future -- a clock correction -- still counts; one further ahead
        counts as none, or it would hold the schedule until then. Without a
        subscription URL there is nothing to fetch. Nothing here raises: this
        is housekeeping beside the watchdog's own work.
        """
        try:
            worker = self._update_worker
            if worker is not None:
                # Reaps it too: it is this long-lived process's child.
                if worker.poll() is None:
                    return
                self._update_worker = None
            if not self.system.running():
                self._update_settled = None
                return
            if self._update_settled is None:
                self._update_settled = self.clock()
            if settings.get('sub_auto_update') is not True or not settings.get('subscription_url'):
                return
            if self.clock() - self._update_settled < AUTO_UPDATE_SETTLE:
                return
            hours = settings.get('sub_update_hours', SUB_UPDATE_HOURS_DEFAULT)
            now = self.wall()
            last = self.last_update_attempt()
            if last is not None and abs(now - last) < hours * 3600:
                return
            try:
                self.record_update_attempt()
            except OSError:
                if not self._update_stamp_failed:
                    self._update_stamp_failed = True
                    self.log(AUTO_UPDATE_STAMP_LOG)
                return
            self._update_stamp_failed = False
            try:
                self.queue_update(automatic=True)
            except (Error, OSError) as error:
                self.log(AUTO_UPDATE_FAILED_LOG % (str(error) if isinstance(error, Error)
                                                   else 'the worker could not be started', hours))
                return
            self.log(AUTO_UPDATE_LOG % hours)
        except (Error, OSError, ValueError, TypeError):
            pass

    def core_usage(self):
        """The running core's identity and resident bytes, as System.core_usage() proves them, or None.

        Inside a watchdog tick it is read once, for the memory guard and the
        status alike: each reading proves the core's ownership again, which
        costs a kern.boottime sysctl process. A stop or a start in between
        (forget_usage()) makes the next caller read the new core.
        """
        if self._tick_usage:
            return self._tick_usage[0]
        usage = None
        reader = getattr(self.system, 'core_usage', None)
        if reader is not None:
            with contextlib.suppress(Error, OSError):
                usage = reader()
        if self._tick_usage is not None:
            self._tick_usage.append(usage)
        return usage

    def forget_usage(self):
        """The core is about to change: the tick's reading of its usage no longer holds."""
        if self._tick_usage:
            self._tick_usage.clear()

    def physical_memory(self):
        """hw.physmem in bytes, as System.physical_memory() reads it, or None."""
        reader = getattr(self.system, 'physical_memory', None)
        if reader is None:
            return None
        with contextlib.suppress(Error, OSError):
            return reader()
        return None

    def restart_record(self):
        """The automatic restart's record (RESTART_FILE); an unreadable one reads as empty.

        armed: a start left the core running and no stop has ended it, so its
        exit is one to restart; core: that core's identity, whose pid the
        kernel names when it kills it; kills: how many kernel kill lines that
        pid already had when the core was armed, None when dmesg could not
        say. attempts: when automatic restarts were made, on the system-wide
        monotonic clock the DNS probes use, so a new watchdog counts the same
        ones. pending: a restart waiting for its time, with why and the
        wall-clock time it is due at for the status. held: the watchdog's
        last tick could make no restart and guard no memory, because the
        backup guard failed or the rescue of a stopped core did not finish.
        paused: the budget refused one, and what met the spent budget:
        'exit' or 'memory'. last: when and why the last automatic restart
        succeeded. An empty record arms nothing, so an exit it cannot vouch
        for is not restarted; the next tick that finds a core running arms it
        again.
        """
        record = {'armed': False, 'core': None, 'kills': None, 'attempts': [], 'pending': None, 'held': False,
                  'paused': False, 'last': None}
        try:
            value = json.loads(self.restart_file.read_bytes())
        except (OSError, ValueError):
            return record

        def number(item):
            # Finite and in range: the status formats these as local times,
            # and every stop publishes the status.
            return isinstance(item, (int, float)) and not isinstance(item, bool) and -1e11 < item < 1e11

        pending, last = (value.get(key) if isinstance(value, dict) else None for key in ('pending', 'last'))
        if (not isinstance(value, dict) or value.get('version') != 1
                or set(value) != {'version', *record}
                or type(value['armed']) is not bool or type(value['held']) is not bool
                or not (value['paused'] is False or value['paused'] in ('exit', 'memory'))
                or not (value['core'] is None or dns_probe.core_identity(value['core']) == value['core'])
                or not (value['kills'] is None or (type(value['kills']) is int and 0 <= value['kills'] <= 65536))
                or not isinstance(value['attempts'], list) or len(value['attempts']) > 16
                or not all(number(item) for item in value['attempts'])
                or not (pending is None or (isinstance(pending, dict) and set(pending) == {'reason', 'due', 'at'}
                                            and isinstance(pending['reason'], str)
                                            and number(pending['due']) and number(pending['at'])))
                or not (last is None or (isinstance(last, dict) and set(last) == {'time', 'reason'}
                                         and isinstance(last['reason'], str) and number(last['time'])))):
            return record
        record.update({key: value[key] for key in record})
        return record

    def write_restart_record(self, record):
        """Replace the record when it changed; runtime state, so not forced to disk."""
        if record == self.restart_record():
            return
        atomic_write(self.restart_file, (json.dumps(dict(record, version=1), sort_keys=True) + '\n').encode(),
                     durable=False)

    def recent_attempts(self, record, now):
        """The automatic restarts within the rolling window that ends now."""
        return [moment for moment in record['attempts'] if 0 <= now - moment < RESTART_WINDOW]

    def kill_reasons(self, core):
        """The kernel's kill lines for this core's pid so far (System.kill_reasons()), or None when unknown."""
        reader = getattr(self.system, 'kill_reasons', None)
        pid = core.get('pid') if isinstance(core, dict) else None
        if reader is None or pid is None:
            return None
        with contextlib.suppress(Error, OSError):
            reasons = reader(pid)
            return reasons if isinstance(reasons, list) else None
        return None

    def kills_known(self, core):
        """How many kernel kill lines this core's pid has before it can have any; see restart_record()."""
        reasons = self.kill_reasons(core)
        return min(len(reasons), 65536) if reasons is not None else None

    def arm_restart(self):
        """Record that a start left the core running: an exit without a stop is now restarted.

        A start also ends a restart that waited or was refused; the attempts
        stay counted, because the watchdog's own restarts come through here.
        """
        identity = getattr(self.system, 'core_identity', None)
        core = None
        with contextlib.suppress(Error, OSError):
            core = identity() if identity is not None else None
        record = self.restart_record()
        record.update(armed=True, core=core, kills=self.kills_known(core), pending=None, held=False, paused=False)
        # A record that cannot be written arms on the watchdog's next tick.
        with contextlib.suppress(OSError):
            self.write_restart_record(record)

    def disarm_restart(self):
        """Record that the core stops on purpose, so nothing restarts it, nor a restart still waiting."""
        record = self.restart_record()
        record.update(armed=False, core=None, kills=None, pending=None, held=False)
        self.write_restart_record(record)

    def clear_restart_history(self):
        """An administrative start, restart or stop: the budget, a pause and the last restart are forgotten."""
        record = self.restart_record()
        record.update(attempts=[], pending=None, paused=False, last=None)
        self.write_restart_record(record)

    def hold_restart(self, held):
        """Record whether this tick could act on the core at all; the status reads it (see restart_record())."""
        record = self.restart_record()
        if record['held'] is not held:
            record['held'] = held
            with contextlib.suppress(OSError):
                self.write_restart_record(record)

    def restart_blocked(self, settings):
        """Why the core must stay down although nobody stopped it, as a RESTART_BLOCKERS key, or ''.

        Stop, remove, suspend and every stop the manager makes itself disarm
        the record first, so they never reach here; these are the intents a
        record cannot hold.
        """
        if not settings.get('service_enabled'):
            return 'disabled'
        if self.stopped_reason():
            # A scope change whose rollback failed leaves the service stopped
            # until a start or a stop, as the status says.
            return 'scope'
        owns = getattr(self.system, 'singbox_owns_routing', None)
        if settings.get('transparent') and owns is not None:
            with contextlib.suppress(Error, OSError):
                if owns():
                    return 'sing-box'
        return ''

    def schedule_restart(self, settings, record, reason):
        """Plan the restart of a core that just exited: when, or why not."""
        now = self.clock()
        record['pending'] = None
        blocked = self.restart_blocked(settings)
        if blocked:
            self.core_log(RESTART_DECLINED_LOG % (reason, RESTART_BLOCKERS[blocked]))
        elif record['paused'] or len(self.recent_attempts(record, now)) >= RESTART_BUDGET:
            # A pause the memory guard began keeps saying so.
            record['paused'] = record['paused'] or 'exit'
            self.core_log('Mihomo stopped (%s); %s' % (reason, RESTART_PAUSE_TAIL))
        else:
            delay = RESTART_DELAYS[min(len(self.recent_attempts(record, now)), len(RESTART_DELAYS) - 1)]
            record['pending'] = {'reason': reason, 'due': now + delay, 'at': time.time() + delay}
            self.core_log(RESTART_SCHEDULED_LOG % (reason, delay))
        self.write_restart_record(record)

    def recover_core(self, settings):
        """Restart a core that exited without a stop, once its crash rescue is done.

        The tick that finds the core a start left running gone (armed) asks
        the kernel message buffer why, by the recorded pid, and plans the
        restart RESTART_DELAYS after it; a later tick makes it, through the
        start action's own path. Only a kill line the pid did not have when
        the core was armed is this core's. Returns the status of an attempt,
        or None, and the caller then publishes as it always has.
        """
        record = self.restart_record()
        if record['armed']:
            killed = kernel_kill_reason(self.kill_reasons(record['core']), record['kills'])
            record.update(armed=False, core=None, kills=None)
            self.schedule_restart(settings, record, exit_reason(killed))
            return None
        pending = record['pending']
        if pending is None:
            return None
        blocked = self.restart_blocked(settings)
        if blocked:
            record['pending'] = None
            self.write_restart_record(record)
            self.core_log(RESTART_DECLINED_LOG % (pending['reason'], RESTART_BLOCKERS[blocked]))
            return None
        if self.clock() < pending['due']:
            return None
        return self.restart_core(record, pending['reason'])

    def guard_memory(self, settings):
        """Keep the record in step with the running core, and restart it once its memory passes the limit.

        Whatever started the core that runs now, its exit is one to restart,
        and a restart still waiting for an earlier one has nothing left to do.
        A resident size above MEMORY_RESTART_PERCENT of physical memory is
        restarted here, inside the budget and on the exit's ladder counted
        from the last attempt, before the kernel has to kill a process for
        memory; the soft limit the core starts with should keep it from
        getting there. Returns the status of a restart, or None.
        """
        usage = self.core_usage() or {}
        record = self.restart_record()
        core = usage.get('core')
        if not record['armed'] or record['pending'] is not None or (core is not None and record['core'] != core):
            if core is not None and record['core'] != core:
                record.update(core=core, kills=self.kills_known(core))
            record.update(armed=True, pending=None)
            self.write_restart_record(record)
        limit = memory_restart_limit(self.physical_memory())
        resident = usage.get('resident')
        if limit is None or type(resident) is not int or resident <= limit:
            return None
        sizes = (memory_text(resident), memory_text(limit))
        now = self.clock()
        recent = self.recent_attempts(record, now)
        if record['paused'] or len(recent) >= RESTART_BUDGET:
            if not record['paused']:
                record['paused'] = 'memory'
                self.write_restart_record(record)
                self.core_log(MEMORY_PAUSED_LOG % sizes)
            return None
        if self.restart_blocked(settings):
            return None
        if recent:
            # A new core that is above the limit again at once is not torn
            # down, routing and DNS with it, on every tick: the next restart
            # waits as long after the last attempt as one after an exit would.
            due = recent[-1] + RESTART_DELAYS[min(len(recent), len(RESTART_DELAYS) - 1)]
            if now < due:
                if self._memory_wait != due:
                    self._memory_wait = due
                    self.core_log(MEMORY_WAIT_LOG % (sizes + (round(now - recent[-1]), round(due - now))))
                return None
        self.core_log(MEMORY_RESTART_LOG % sizes)
        return self.restart_core(record, MEMORY_RESTART_REASON % sizes, settings)

    def restart_core(self, record, reason, stop=None):
        """Make one automatic restart: the start action's path, after a stop when the core still runs.

        stop holds the settings to stop a running core with first, as the
        memory guard asks. The attempt counts before it is made, so a start
        that fails, or a watchdog that dies in it, spends the budget too.
        """
        now = self.clock()
        attempts = self.recent_attempts(record, now) + [now]
        record.update(attempts=attempts, pending=None)
        self.write_restart_record(record)
        self.core_log(RESTART_ATTEMPT_LOG % (len(attempts), RESTART_BUDGET))
        settings = {}
        with contextlib.suppress(Error):
            settings = self.settings()
        with self.planned_restart(settings):
            return self._restart_core(reason, stop)

    def _restart_core(self, reason, stop):
        try:
            if stop is not None:
                # The new core replays the proxy selections saved here.
                self.proxy_tick()
                self.stop(stop, withdrawal='Mihomo was restarted')
            # As dispatch('start'). The tick that gets here passed the backup
            # guard, so no restored backup is pending and this reconciles
            # nothing; the settings are read afresh after it.
            self._restore_for_start()
            status = self.start()
        except (Error, OSError, ValueError, TypeError, KeyError) as error:
            return self.restart_failed(reason, error)
        if not status.get('running'):
            return status
        record = self.restart_record()
        record['last'] = {'time': time.time(), 'reason': reason}
        self.write_restart_record(record)
        self.core_log(RESTART_DONE_LOG)
        return self.publish_status(dns_active=bool(status.get('dns_active')))

    def restart_failed(self, reason, error):
        """Plan the next attempt after one that failed, or pause once the budget is spent."""
        failure = bounded_routing_diagnostic(error) or 'the service could not start'
        # The failed start's own stop disarmed the record and dropped nothing else.
        record = self.restart_record()
        now = self.clock()
        attempts = self.recent_attempts(record, now)
        if len(attempts) >= RESTART_BUDGET:
            record.update(pending=None, paused='exit')
            self.core_log(RESTART_FAILED_LOG % (failure, RESTART_PAUSE_TAIL))
        else:
            delay = RESTART_DELAYS[min(len(attempts), len(RESTART_DELAYS) - 1)]
            record['pending'] = {'reason': reason, 'due': now + delay, 'at': time.time() + delay}
            self.core_log(RESTART_FAILED_LOG % (failure, RESTART_RETRY_LOG % delay))
        self.write_restart_record(record)
        # The failed start published whether Unbound still forwards; the next
        # tick's rescue acts on that.
        active = False
        with contextlib.suppress(OSError, ValueError, AttributeError):
            active = bool(json.loads(self.status_file.read_bytes()).get('dns_active'))
        return self.publish_status(dns_active=active, error=RESTART_FAILED % failure)

    def restart_failed_cycle(self, settings, cause, error):
        """Plan the restart of a core that a stop and start nobody asked for left down.

        A WAN change (wan-restart), the watchdog's re-apply for new router DNS
        upstreams and a subscription update stop the running core and start
        it again. When that start fails, its stop has disarmed the record and
        the core is down without anyone meaning it to be, which on a router
        nobody watches is the same as an exit: the restart follows on the
        same ladder, inside the same budget, unless restart_blocked() holds
        it. The administrator's own Start, Restart and changes fail in front
        of them and are not retried. Callers pass only a cycle that found the
        core running; whatever goes wrong here leaves their error to report.
        """
        with contextlib.suppress(Error, OSError, ValueError, TypeError, KeyError):
            if self.system.running():
                return
            record = self.restart_record()
            if record['armed'] or record['pending'] is not None:
                return
            self.schedule_restart(settings, record, cause % (bounded_routing_diagnostic(error)
                                                             or 'the service could not start'))
            # Said now rather than at the next tick, beside the cycle's own error.
            stored = {}
            with contextlib.suppress(OSError, ValueError):
                stored = json.loads(self.status_file.read_bytes())
            stored = stored if isinstance(stored, dict) else {}
            self.publish_status(settings, dns_active=bool(stored.get('dns_active')), error=stored.get('error') or '')

    def stale_closed(self, core):
        """How many stale connections the watchdog closed for this core (STALE_FILE); 0 for any other core.

        The record names the core it counts for, so a new core reads 0 until
        its own first closure replaces it; an unreadable record reads as 0.
        """
        try:
            value = json.loads(self.stale_file.read_bytes())
        except (OSError, ValueError):
            return 0
        if (not isinstance(value, dict) or set(value) != {'version', 'core', 'closed'} or value['version'] != 1
                or dns_probe.core_identity(value['core']) != value['core'] or value['core'] != core
                or type(value['closed']) is not int or not 0 <= value['closed'] < 2 ** 53):
            return 0
        return value['closed']

    def tcp_redirect_armed(self, settings):
        """Whether the routing adapter last reported the fast TCP path's redirect loaded on its own port."""
        if not settings.get('transparent') or settings.get('tcp_redirect') is not True:
            return False
        with contextlib.suppress(OSError, ValueError):
            routing = json.loads((self.state / 'routing-state.json').read_bytes())
            return (isinstance(routing, dict) and routing.get('active') is True
                    and type(routing.get('tcp_redirect_port')) is int
                    and routing['tcp_redirect_port'] == REDIRECT_PORT)
        return False

    def reap_stale_connections(self, settings):
        """Release the fast TCP path's connections whose client has gone; see STALE_FILE.

        Runs at most once every STALE_INTERVAL seconds, only while the core
        runs with proven ownership and the redirect is loaded: the TUN path
        has no kernel socket per connection to consult. The controller's
        list is read before netstat, so every connection in it already has
        its client socket in netstat's list. Client sockets in FIN_WAIT_2 are
        dropped with tcpdrop (held_sockets()), the connections of those in
        CLOSE_WAIT or CLOSED closed through the controller
        (stale_connections()). Both stop after STALE_CLOSE_BUDGET seconds in
        all, and each at its own first failure; the rest waits for the next
        scan. A socket tcpdrop no longer finds (NoSuchSocketError) ended
        after netstat listed it, so it is skipped without counting it or
        stopping the drops behind it, and waits from the start if it is in
        FIN_WAIT_2 again; only a second miss on an endpoint netstat kept
        listing in FIN_WAIT_2 in between is a failure. A scan that released
        something logs one line with the count by reason, and a scan's
        failures are logged together once, until a scan has none or they
        change. Nothing here raises: this is housekeeping beside the
        watchdog's own work, which must go on whatever the controller,
        netstat or tcpdrop answer.
        """
        state = self._stale
        if state is None:
            state = self._stale = {'at': None, 'core': None, 'seen': {}, 'held': {}, 'vanished': set(), 'closed': 0,
                                   'failure': None}
        failures = []
        stage = 'the scan could not run'
        try:
            usage = self.core_usage() or {}
            core = usage.get('core')
            reader = getattr(self.system, 'redirect_sockets', None)
            dropper = getattr(self.system, 'drop_redirect_socket', None)
            if core is None or reader is None or dropper is None or not self.tcp_redirect_armed(settings):
                state.update(seen={}, held={}, vanished=set())
                return
            now = self.clock()
            if state['at'] is not None and 0 <= now - state['at'] < STALE_INTERVAL:
                return
            state['at'] = now
            if state['core'] != core:
                # The ids, the sockets and the count belong to one core.
                state.update(core=core, seen={}, held={}, vanished=set(), closed=self.stale_closed(core))
            stage = 'the controller did not list the connections'
            listed = self.proxy_api('GET', '/connections', limit=STALE_LIST_LIMIT, timeout=STALE_LIST_TIMEOUT,
                                    fields=CONNECTION_FIELDS)
            connections = fast_path_connections(listed, REDIRECT_PORT)
            stage = 'netstat did not list the sockets'
            sockets = reader(REDIRECT_PORT)
            due, state['seen'] = stale_connections(connections, sockets, state['seen'], now)
            drops, state['held'] = held_sockets(connections, sockets, state['held'], now)
            # A missed endpoint is remembered only while netstat goes on
            # listing it in FIN_WAIT_2; one that left is a new socket if it
            # comes back.
            state['vanished'] = {endpoint for endpoint in state['vanished'] if endpoint in state['held']}
            stage = 'the scan could not finish'

            def drop(endpoint):
                try:
                    dropper(REDIRECT_PORT, endpoint)
                except NoSuchSocketError:
                    # The socket ended between netstat and tcpdrop, which a
                    # backlog dropped over the whole budget after one
                    # listing makes likelier: nothing failed. A miss again
                    # after netstat listed it in FIN_WAIT_2 for a whole new
                    # wait means the kernel does not find what netstat
                    # shows, a failure to be logged.
                    if endpoint in state['vanished']:
                        raise
                    state['vanished'].add(endpoint)
                    state['held'].pop(endpoint, None)
                    return False
                state['held'].pop(endpoint, None)
                state['vanished'].discard(endpoint)
                return True

            def close(ident):
                # Mihomo stops listing a connection it closed, so the next
                # scan forgets its id.
                self.proxy_api('DELETE', '/connections/' + urlparse.quote(ident, safe=''))
                return True

            # Drops go first, while netstat's listing is youngest: tcpdrop
            # names a socket by its four-tuple, and the sooner it runs, the
            # less chance a held socket has ended and its client reused the
            # port meanwhile. A close names its connection by id. A failure
            # of one kind stops only that kind: tcpdrop failing must not keep
            # the controller from closing, nor the other way round.
            counts, left, started = {'closed': 0, 'idle': 0, 'held': 0}, 0, self.clock()
            for failed, act, work in (('tcpdrop did not drop a socket', drop,
                                       [(endpoint, 'held') for endpoint in drops]),
                                      ('the controller did not close a connection', close, due)):
                for position, (key, reason) in enumerate(work):
                    if self.clock() - started >= STALE_CLOSE_BUDGET:
                        left += len(work) - position
                        break
                    try:
                        released = act(key)
                    except STALE_FAILURES as error:
                        failures.append('%s: %s' % (failed, bounded_routing_diagnostic(error) or type(error).__name__))
                        left += len(work) - position
                        break
                    if released:
                        counts[reason] += 1
            done = sum(counts.values())
            if done:
                state['closed'] += done
                # Runtime state for the status, so not forced to disk; a record
                # that cannot be written only leaves the status behind.
                record = {'version': 1, 'core': core, 'closed': state['closed']}
                with contextlib.suppress(OSError):
                    atomic_write(self.stale_file, (json.dumps(record, sort_keys=True) + '\n').encode(), durable=False)
                self.core_log(STALE_LOG % (done, counts['closed'], counts['idle'], counts['held'])
                              + (STALE_DEFERRED_LOG % left if left else ''))
        except STALE_FAILURES as error:
            failures.append('%s: %s' % (stage, bounded_routing_diagnostic(error) or type(error).__name__))
        failure = '; '.join(failures) or None
        if failure is None:
            state['failure'] = None
        elif failure != state['failure']:
            state['failure'] = failure
            self.core_log(STALE_FAILED_LOG % failure)

    def watchdog_tick(self):
        # The memory guard and the status share one reading of the core's
        # usage per tick (core_usage()).
        self._tick_usage = []
        if not self._restarting:
            # Another process may have ended the block this one last made.
            self.system.holding = False
        try:
            return self._guarded_tick()
        finally:
            self._tick_usage = None

    def _guarded_tick(self):
        try:
            self._guard_backup()
        except Error as error:
            # Backup preservation must not disable the local crash rescue path.
            # Only the running-settings rewrite and mirror need the XML guard.
            # Neither the automatic restart nor the memory guard runs here,
            # and the status says so (hold_restart()).
            self.hold_restart(True)
            settings = self.settings()
            active = False
            with contextlib.suppress(OSError, ValueError):
                active = bool(json.loads(self.status_file.read_bytes()).get('dns_active'))
            rescue_error = ''
            if not self.system.running():
                # As in _watchdog_tick: an unfinished scope change may have
                # written the forward zone before any status said so.
                active = active or self.scope_move_file.exists()
                self.hold_after_exit(settings)
                try:
                    with self.dns_redirect_logged('Mihomo exited'):
                        self.system.destroy_tun()
                except (Error, OSError) as routing_failure:
                    rescue_error = routing_status_error(
                        'Routing cleanup failed and will be retried.', routing_failure) + ' '
                with contextlib.suppress(OSError):
                    self.dns_health_file.unlink(missing_ok=True)
                pending_dns = (self.state / 'dns-reload-pending').exists()
                if pending_dns or (active and (restores_direct_dns(settings) or not settings['service_enabled'])):
                    try:
                        if hasattr(self.system, 'rescue'):
                            self.system.rescue(settings)
                        else:
                            self.system.dns(False, settings)
                        active = False
                        self.scope_move_file.unlink(missing_ok=True)
                    except (Error, OSError):
                        rescue_error += 'Direct DNS recovery failed and will be retried. '
            elif active and self.unbound_validating():
                # The DNSSEC hand-back _watchdog_tick makes, done the way this
                # branch's crash rescue is: pending XML cannot be paired with
                # the local journals, so only the forward zone goes, which also
                # leaves the TUN assignment alone. The rest waits for the next
                # start, as it does after a crash here.
                try:
                    if hasattr(self.system, 'rescue'):
                        self.system.rescue(settings)
                    else:
                        self.system.dns(False, settings)
                    active = False
                except (Error, OSError):
                    rescue_error += 'Returning DNS to the validating resolver failed and will be retried. '
            elif (settings.get('transparent') and hasattr(self.system, 'routing')
                    and self.applied_dns_scope(settings)[0] == 'captured'):
                # A stalled core's DNS redirect is part of the rescue too:
                # captured devices must not wait for the backup to be repaired
                # to get their DNS back. Only the probe and the refresh run.
                self.probe_dns(settings)
                try:
                    with self.dns_redirect_logged(DNS_NOT_READY, 'transparent routing recovery failed'):
                        self.system.routing('refresh')
                except (Error, OSError) as routing_failure:
                    rescue_error += routing_status_error(
                        'Transparent routing recovery failed and will be retried.', routing_failure) + ' '
                self.observe_dns_redirect()
            if isinstance(error, BackupIntegrityError):
                atomic_write(self.backup_warning_file, BACKUP_INTEGRITY_WARNING.encode())
            return self.publish_status(settings, active, error=rescue_error + str(error))
        result = self._watchdog_tick()
        self.auto_update_tick(self.settings())
        self.proxy_tick()
        self.mirror_backup()
        result['backup_warning'] = BACKUP_WARNING if self.backup_warning_file.exists() or self.proxy_warning_file.exists() else ''
        atomic_write(self.status_file, json.dumps(result).encode(), 0o644)
        return result

    def hold_after_exit(self, settings):
        """Block captured devices, or keep them blocked, while an exited core is away, if the settings say so."""
        hold = getattr(self.system, 'hold', None)
        if hold is None:
            return False
        self.system.holding = False
        if self.blocks_after_exit(settings):
            before = self.capture_blocked()
            try:
                if hold() and not before:
                    self.core_log(EXIT_BLOCK_LOG)
            except (Error, OSError, ValueError):
                self.system.holding = False
                self.core_log(HOLD_FAILED_LOG)
        return self.system.holding

    def capture_blocked(self):
        """Whether the routing record says captured devices are blocked."""
        with contextlib.suppress(OSError, ValueError, KeyError, TypeError, AttributeError):
            routing = json.loads((self.state / 'routing-state.json').read_bytes())
            # A deadline in the past, or from before a reboot, blocks nothing.
            return (routing.get('active') is not True and routing.get('hold') is not None
                    and 0 < routing['hold']['until'] - time.monotonic() <= HOLD_SECONDS)
        return False

    def _watchdog_tick(self):
        settings = self.settings()
        try:
            status = json.loads(self.status_file.read_bytes())
        except (OSError, ValueError):
            status = {}
        active = bool(status.get("dns_active"))
        # A scope change a watchdog did not live to finish may have written
        # the forward zone before any status said so.
        interrupted = self.scope_move_file.exists()
        if not self.system.running():
            if interrupted:
                active = True
            routing_error = ''
            blocked = self.hold_after_exit(settings)
            try:
                # Whatever dns_fallback says: the redirect is withdrawn with
                # capture, so captured devices return to the router DNS.
                with self.dns_redirect_logged('Mihomo exited'):
                    self.system.destroy_tun()
            except (Error, OSError) as error:
                routing_error = routing_status_error(
                    'Routing cleanup failed and will be retried.', error) + ' '
            with contextlib.suppress(OSError):
                self.dns_health_file.unlink(missing_ok=True)
            restored = False
            if active and (restores_direct_dns(settings) or not settings['service_enabled'] or (self.state / 'dns-reload-pending').exists()):
                try:
                    self.system.dns(False, settings)
                    active = False
                except (Error, OSError):
                    self.hold_restart(True)
                    return self.publish_status(settings, active, error=routing_error + 'Direct DNS recovery failed and will be retried.')
                self.scope_move_file.unlink(missing_ok=True)
                restored = True
            # Until the rescue is complete no restart is made, and the status
            # promises none.
            self.hold_restart(bool(routing_error))
            if not routing_error:
                # The rescue is complete -- capture withdrawn, and direct DNS
                # back wherever it has to be -- so the core may come back.
                recovered = self.recover_core(settings)
                if recovered is not None:
                    return recovered
            if restored:
                restart = self.restart_record()
                return self.publish_status(settings, error=routing_error or (
                    'Direct DNS was restored.' if self.stopped_reason() or blocked else
                    # The restart notice already says that Mihomo stopped.
                    'Direct DNS and routing were restored automatically.'
                    if restart['pending'] is not None or restart['paused'] else
                    "Mihomo exited. Direct DNS and routing were restored automatically."))
            if routing_error:
                return self.publish_status(settings, active, error=routing_error)
        else:
            self.hold_restart(False)
            if interrupted:
                # Its new core runs, or its old one still does, and what
                # Unbound does may not be what the status says: a restart
                # decides the scope afresh and settles both.
                return self.move_dns_scope(settings, self.reach_now(settings)[0], self.observed_ipv6(),
                                           IPV6_FINISH_LOG, check=False)
            # Before anything else acts on a core that is about to be replaced.
            restarted = self.guard_memory(settings)
            if restarted is not None:
                return restarted
            if active and self.unbound_validating():
                # DNSSEC was switched on after the forward zone was written.
                # Unbound now validates what Mihomo answers, and every signed
                # zone fails until the next start, so hand the resolver back
                # once. Until that succeeds the integration still counts as
                # active and the next tick retries it. Switching DNSSEC off
                # again takes effect at the next restart or apply, and the
                # status says so.
                atomic_write(self.tun_reassign_file, b'pending\n')
                try:
                    self.system.dns(False, settings)
                except (Error, OSError) as error:
                    return self.publish_status(settings, active, error=routing_status_error(
                        'Returning DNS to the validating resolver failed and will be retried.', error))
                active = False
            if self.tun_reassign_file.exists():
                # Removing the integration also released the TUN assignment and
                # its pass rule, which the running core still needs. The marker
                # outlives a failure here, so the next tick retries this step
                # alone while the status already reports the resolver handed back.
                try:
                    self.system.tun()
                except (Error, OSError) as error:
                    return self.publish_status(settings, active, error=routing_status_error(
                        'DNS was returned to the validating resolver, but restoring the TUN assignment '
                        'failed and will be retried.', error))
                self.tun_reassign_file.unlink(missing_ok=True)
            if settings.get('transparent'):
                # A scope change restarts the service, which leaves nothing
                # for this tick to probe or refresh.
                moved = self.follow_ipv6_reach(settings)
                if moved is not None:
                    return moved
            if settings.get('transparent') and hasattr(self.system, 'routing'):
                # The verdict first: a change in it changes the policy the
                # refresh computes, which reloads the anchor and so withdraws
                # or re-arms the DNS redirect without touching the core.
                self.probe_dns(settings)
                try:
                    with self.dns_redirect_logged(DNS_NOT_READY, 'transparent routing recovery failed'):
                        self.system.routing('refresh')
                except (Error, OSError) as error:
                    return self.publish_status(settings, active, error=routing_status_error(
                        'Transparent routing recovery failed and will be retried.', error))
                self.observe_dns_redirect()
                # After the refresh, whose routing state says whether the
                # redirect is loaded; it never fails the tick.
                self.reap_stale_connections(settings)
        if settings.get('router_dns'):
            upstreams, ipv6 = self.router_context(settings)
            data = self.applied_config()
            # A declared offer is a status note (publish_status()), not an error.
            if (ipv6 and not ipv6_restricted(settings)
                    and not (data.get('ipv6') is True and data.get('dns', {}).get('ipv6') is True)):
                return self.publish_status(settings, active, error='IPv6 is now being advertised to clients while Mihomo IPv6 is disabled. Disable router DNS or validate IPv6 support.')
            pins = dns_transport_rules(upstreams)
            if self.system.running() and data.get('rules', [])[:len(pins)] != pins:
                try:
                    self.apply(self.source_file.read_bytes(), settings)
                except (Error, OSError, ValueError, TypeError, KeyError) as error:
                    self.restart_failed_cycle(settings, RESTART_CYCLE_APPLY, error)
                    raise
            return self.publish_status(settings, active)
        return self.publish_status(settings, active)

    def _restore_for_start(self):
        try:
            return self.restore_backup()
        except BackupIntegrityError as error:
            atomic_write(self.backup_warning_file, BACKUP_INTEGRITY_WARNING.encode())
            # A damaged XML mirror must not retire a usable local installation.
            # Fresh installs still fail with the explicit repair instructions.
            try:
                self.settings()
                parse_yaml(self.config_file.read_bytes())
            except (Error, OSError):
                raise error from None
            return {'restored': False, 'snapshot': True, 'warning': BACKUP_INTEGRITY_WARNING}

    def dispatch(self, action, argument=None):
        if action == 'repair-backup':
            return self.restore_backup(force=True, repair=True)
        if action == 'import-config':
            return self.restore_backup(force=True)
        if action == 'reconcile-backup':
            return self._restore_for_start()
        if action == 'mirror-backup':
            result = self.mirror_backup()
            if not result['ok']:
                raise Error(BACKUP_WARNING)
            return result
        if action in {'start', 'restart', 'stop'}:
            # The administrator has acted: the automatic restarts counted so
            # far, a pause and the last restart's note are history now.
            with contextlib.suppress(OSError):
                self.clear_restart_history()
        if action in {'start', 'restart', 'boot'}:
            if action == 'restart' and self.system.running():
                stored, checksum = self._stored_backup(verify=False)
                if stored and (self._backup_read(self.backup_marker) or b'').strip() != checksum.encode():
                    # Stop the old writer before applying newly restored intent;
                    # this stop is meant too, whatever the restore then does.
                    with contextlib.suppress(OSError):
                        self.disarm_restart()
                    self.system.stop_watch()
                    settings = {}
                    with contextlib.suppress(Error):
                        settings = self.settings()
                    with self.planned_restart(settings):
                        self.system.stop()
                        return self.dispatch(action, argument)
            self._restore_for_start()
        mutation = action not in {'status', 'devices', 'clear-log', 'clear-sub-log', 'queue-update'}
        if mutation and action not in {'init', 'restore-cron', 'stop', 'suspend', 'remove', 'start', 'restart', 'boot'}:
            self._guard_backup()
        if action in {'stop', 'suspend', 'remove'}:
            self.proxy_tick()
        result = self._dispatch(action, argument)
        if mutation and action not in {'init', 'restore-cron', 'sub-update', 'save-config', 'save-merge',
                'load-preset', 'set-settings', 'enable-transparent', 'disable-transparent'}:
            result = self._mirrored_result(result)
        return result

    def _dispatch(self, action, argument=None):
        if action in {"clear-log", "clear-sub-log"}:
            path = self.path("/var/log/mihomo.log" if action == "clear-log" else "/var/log/mihomo_sub.log")
            with path.open("w"):
                pass
            return {"cleared": True}
        if action == "init":
            return self.initialize(argument == "upgrade")
        if action == 'restore-cron':
            self.system.restore_cron()
            return {'restored': True}
        if action == 'devices':
            candidates = capture_candidates(self.state / 'routing-context.json')
            return {'devices': known_devices(self.system.run, self.root),
                    'rules': [],
                    'interfaces': candidates,
                    'routing': device_routing_policy(self.settings(), candidates)}
        if action == "queue-update":
            return self.queue_update()
        if action == "sub-update":
            return self.update()
        if action == "save-config":
            return self.apply(Path(argument).read_bytes())
        if action in {'save-merge', 'load-preset'}:
            path = Path(argument)
            if action == 'load-preset':
                name = argument if re.fullmatch(r'[a-z0-9-]+\.yaml', argument or '') else path.read_text().strip()
                if not re.fullmatch(r'[a-z0-9-]+\.yaml', name):
                    raise Error('Invalid preset name.')
                path = self.path(SHARE + '/presets/' + name)
            overlay = parse_yaml(path.read_bytes())
            content = self.source_file.read_bytes() if self.source_file.exists() else b'proxies: []\nproxy-groups: []\nrules: ["MATCH,DIRECT"]\n'
            return self.apply(content, subscription=self.source_file.exists(), overlay=overlay)
        if action == "set-settings":
            value = json.loads(Path(argument).read_bytes())
            settings = self.settings()
            for key in ("subscription_url", "secret", "device", "dns_fallback",
                        'router_dns', 'dns_scope', 'dns_override', 'ipv6', 'dns_hijack', 'dns_mode', 'geo_source',
                        'device_mode', 'device_list', 'capture_interfaces', 'mixed_port', 'socks_port',
                        'allow_lan', 'bind_address', 'tun_stack', 'tun_mtu', 'tcp_redirect',
                        'ipv6_clients_restricted', 'dns_scene', 'dns_scene_group', *SCENE_SERVER_FIELDS,
                        *DNS_SERVER_FIELDS, 'sub_auto_update', 'sub_update_hours', 'exit_block'):
                if key in value:
                    settings[key] = value[key]
            # Only a post that states the scene or a switch beside it decides
            # the combination; any other leaves a scene out of force as it is.
            if any(key in value for key in SCENE_COMPANIONS):
                check_scene_save(settings)
            if settings.get('tcp_redirect') is True and any(
                    key in value and settings.get(key) == REDIRECT_PORT for key in ('mixed_port', 'socks_port')):
                raise Error('Port %d is used by the transparent TCP listener, so the mixed and SOCKS ports '
                            'cannot take it while TCP redirection is on.' % REDIRECT_PORT)
            if 'capture_interfaces' in value:
                settings['capture_interfaces'] = capture_interfaces(value['capture_interfaces'])
            if 'dashboard_any' in value:
                current = settings.get('controller') or LOOPBACK_CONTROLLER
                port = current.rsplit(':', 1)[-1] if ':' in current else str(CONTROLLER_PORT)
                host = '0.0.0.0' if value['dashboard_any'] else '127.0.0.1'
                settings['controller'] = host + ':' + port
            stored = self.settings()

            def schedule(source):
                return (source.get('sub_auto_update') is True,
                        source.get('sub_update_hours', SUB_UPDATE_HOURS_DEFAULT),
                        source.get('exit_block') is True)
            # A store from before these keys existed holds none, and the page
            # then posts "off, 24 hours, off": that is no change.
            if (schedule(settings) != schedule(stored)
                    and all(settings.get(key) == stored.get(key)
                            for key in settings.keys() | stored.keys() if key not in MANAGER_KEYS)):
                # Only what the watchdog reads from the settings every tick
                # changed: nothing is rendered from it, so the
                # core and its connections are left running.
                self.write_settings(settings)
                return self._mirrored_result({'applied': False,
                                              'scheduled': settings.get('sub_auto_update') is True})
            if self.source_file.exists():
                return self.apply(self.source_file.read_bytes(), settings)
            base = {"proxies": [], "proxy-groups": [], "rules": ["MATCH,DIRECT"]}
            return self.apply(yaml.safe_dump(base).encode(), settings, subscription=False)
        if action in {"enable-transparent", "disable-transparent"}:
            return self.set_policy(action == "enable-transparent")
        settings = self.settings()
        if action in {"suspend", "stop", "remove"}:
            if action != 'suspend':
                settings['service_enabled'] = False
                self.write_settings(settings)
            self.stop(settings)
            self.system.stop_watch()
            if action != "suspend":
                settings["service_enabled"] = False
                if action == "remove":
                    settings["transparent"] = False
                    settings['transparent_consent'] = False
                    self.system.remove()
                self.write_settings(settings)
                self.publish_status(settings)
            return {"running": False}
        if action in {"start", "restart", "boot", "wan-restart"}:
            if action in {"start", "restart"}:
                settings["service_enabled"] = True
                self.write_settings(settings)
            if action == "wan-restart" and not self.system.running():
                return {"running": False}
            if action == "wan-restart" and argument == "inet6" and not settings.get("ipv6"):
                # With Mihomo IPv6 off nothing here depends on the WAN's IPv6
                # address, and every DHCPv6 renewal would otherwise reset all
                # proxied connections.
                return {"running": True}
            if action == 'wan-restart':
                # newwanip runs this with nobody watching, and here the core
                # runs: a stop and start that leaves it down is restarted.
                try:
                    with self.planned_restart(settings):
                        if self.system.running():
                            self.stop(settings)
                        return self._start_or_resume(settings)
                except (Error, OSError, ValueError, TypeError, KeyError) as error:
                    self.restart_failed_cycle(settings, RESTART_CYCLE_WAN, error)
                    raise
            if action != "restart" and self.system.running():
                return self._start_or_resume(settings)
            with self.planned_restart(settings):
                if self.system.running():
                    self.stop(settings)
                return self._start_or_resume(settings)
        if action == "status":
            try:
                status = json.loads(self.status_file.read_bytes())
            except (OSError, ValueError):
                status = {}
            return self.publish_status(settings, bool(status.get("dns_active")), error=status.get('error', ''))
        raise Error("Unknown action.")

    def _start_or_resume(self, settings):
        """Start the core, or, when it already runs, make sure its watchdog does and republish."""
        if self.system.running():
            self.system.watch()
            # A configuration that no longer parses fails here, as it
            # always has, instead of reading as a request for nothing.
            parse_yaml(self.config_file.read_bytes())
            # Nothing is applied here, so what the last start published
            # stands; the request alone cannot say whether a validating
            # resolver declined it. Without a published value the request
            # is reported, because a false positive costs the crash rescue
            # one harmless restoration and a false negative skips it.
            stored = None
            with contextlib.suppress(OSError, ValueError):
                published = json.loads(self.status_file.read_bytes())
                if isinstance(published, dict) and 'dns_active' in published:
                    stored = bool(published['dns_active'])
            return self.publish_status(settings, self.applied_dns_requested(settings) and stored is not False)
        return self.start(settings)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--json", action="store_true", help="Return structured action results for configd.")
    parser.add_argument("action")
    parser.add_argument("argument", nargs="?")
    args = parser.parse_args()
    if os.geteuid() != 0:
        print("Mihomo state changes require root privileges.", file=sys.stderr)
        return 1
    manager = Manager()
    if args.action == 'reopen-log':
        # newsyslog(8) runs this from cron after it rotates mihomo.log. It
        # takes no manager lock, which a start can hold for a minute, prints
        # nothing when it succeeds, and succeeds when nothing runs.
        try:
            manager.system.reopen_logs()
        except (Error, OSError) as error:
            print(str(error), file=sys.stderr)
            return 1
        return 0
    if args.action == "watch":
        reported = None
        while True:
            try:
                with manager.lock(blocking=False):
                    manager.watchdog_tick()
                reported = None
            except (Error, OSError) as failure:
                message = str(failure)
                if message != reported:
                    reported = message
                    print('watchdog tick failed: ' + message, flush=True)
            time.sleep(5)
    try:
        if args.action == "sub-update":
            result = manager.update(automatic=args.argument == 'auto')
        else:
            with manager.lock():
                result = manager.dispatch(args.action, args.argument)
        if args.json:
            print(json.dumps({"ok": True, "result": result}))
        else:
            print("Mihomo operation completed.")
        return 0
    except (Error, OSError, ValueError, TypeError, KeyError) as error:
        message = str(error) if isinstance(error, Error) else "Unable to read or persist Mihomo configuration."
        if args.json:
            print(json.dumps({"ok": False, "error": message}))
            return 0
        print(message, file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main())
