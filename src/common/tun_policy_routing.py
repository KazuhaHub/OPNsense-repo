"""Own private-FIB routes and PF flow selection for TUN plugins."""

import contextlib
import fcntl
import hashlib
import ipaddress
import json
import os
from pathlib import Path
import re
import stat
import subprocess
import tempfile
import time

from route_control import (IFNAME, RESERVE_ATTEMPTS, RESERVE_BACKOFF,
                           RouteError as RouteControlError,
                           format_command_failure, parse_network,
                           parse_route_table, private_fib_occupied,
                           reserve_private_fib, route_identity, route_key,
                           route_semantic)


LIMIT = 4 * 1024 * 1024
MAX_CONFIG = 16 * 1024 * 1024
MAX_STATES = 64 * 1024 * 1024
# How long captured sources stay blocked when nothing ends or renews the hold:
# longer than a core takes to come back, short enough to sit out.
HOLD_SECONDS = 60
# Firewall states are dropped one command each. What a busy router has too many
# of to drop while captured sources wait is continued by the next refreshes.
# Answered queries leave states only a client reusing the same port could use,
# so a hold, which devices wait for, spends little on those to the router.
HOLD_DNS_BUDGET = 2
SETTLE_BUDGET = 10
SETTLE_REFRESH_BUDGET = 3
SETTLE_SECONDS = 600
ROUTE_LIMIT = 8192
DEVICE_LIMIT = 128
DETAIL = 512
ROUTE_FIELDS = frozenset((
    'family', 'destination', 'scope', 'gateway', 'interface', 'flags', 'discard'))

# Router-bound DNS is redirected, and its translated states are dropped, on
# both transports: a resolver falls back to TCP for a truncated answer.
DNS_PROTOCOLS = ('udp', 'tcp')

__all__ = [
    'DETAIL', 'DEVICE_LIMIT', 'DNS_PROTOCOLS', 'IFNAME', 'LIMIT', 'MAX_CONFIG', 'MAX_STATES',
    'RESERVE_ATTEMPTS', 'RESERVE_BACKOFF', 'ROUTE_LIMIT', 'RouteControlError',
    'RoutingError', 'RoutingMutationAmbiguous', 'TunPolicyRouting', 'capture_states', 'failure', 'network',
    'foreign_rtable_rules', 'normalize_context', 'parse_routes', 'redirect_states', 'route_identity',
    'route_key', 'route_semantic', 'source_networks', 'state_tuple', 'translation_key',
    'untranslated_dns_states', 'valid_redirect_port',
]


class RoutingError(Exception):
    pass


class RoutingMutationAmbiguous(RoutingError):
    """A launched mutation may have reached the kernel before transport failed."""


def failure(args, value):
    return format_command_failure(args, value, DETAIL)


def network(value, family=None):
    try:
        return parse_network(value, family)
    except RouteControlError as error:
        raise RoutingError(str(error)) from None


def parse_routes(text, family):
    try:
        return parse_route_table(text, family, LIMIT, ROUTE_LIMIT)
    except RouteControlError as error:
        raise RoutingError(str(error)) from None


def normalize_context(context, tun):
    if (not isinstance(context, dict)
            or not isinstance(context.get('interfaces'), list)
            or not isinstance(context.get('local_addresses'), list)):
        raise RoutingError('The firewall routing context is unavailable.')
    if len(context['interfaces']) > 256 or len(context['local_addresses']) > 4096:
        raise RoutingError('The firewall routing context exceeds its supported limit.')
    interfaces, local = {}, set()
    for item in context['interfaces']:
        if (not isinstance(item, dict)
                or not IFNAME.fullmatch(item.get('device', ''))
                or not isinstance(item.get('wan'), bool)
                or not isinstance(item.get('networks'), list)):
            raise RoutingError('The firewall interface context is invalid.')
        nets = []
        for value in item['networks']:
            try:
                nets.append(ipaddress.ip_network(value, strict=False))
            except (TypeError, ValueError):
                raise RoutingError('An interface network is invalid.') from None
        if len(nets) > 256:
            raise RoutingError('An interface has too many networks.')
        if not item['wan'] and item['device'] != tun and item['device'] != 'lo0':
            interfaces.setdefault(item['device'], []).extend(nets)
    for value in context['local_addresses']:
        try:
            local.add(ipaddress.ip_address(value.split('%')[0]))
        except (AttributeError, ValueError):
            raise RoutingError('A local interface address is invalid.') from None
    return interfaces, local


def source_networks(lan, settings):
    mode, entries = settings.get('device_mode', 'off'), settings.get('device_list', [])
    if (mode not in ('off', 'blacklist', 'whitelist')
            or not isinstance(entries, list) or len(entries) > DEVICE_LIMIT):
        raise RoutingError('The device routing policy is invalid.')
    try:
        devices = [ipaddress.ip_network(value, strict=False) for value in entries]
    except (TypeError, ValueError):
        raise RoutingError('A device network is invalid.') from None
    selected = []
    for original in lan:
        if original.prefixlen == 0:
            raise RoutingError('A LAN interface must have a specific network.')
        applicable = [net for net in devices
                      if net.version == original.version and net.overlaps(original)]
        if mode == 'whitelist' and entries:
            selected.extend(net if net.subnet_of(original) else original for net in applicable)
        else:
            remaining = [original]
            if mode == 'blacklist':
                for excluded in applicable:
                    next_ranges = []
                    for net in remaining:
                        if net.subnet_of(excluded):
                            continue
                        next_ranges.extend(net.address_exclude(excluded)
                                           if excluded.subnet_of(net) else [net])
                    remaining = next_ranges
            selected.extend(remaining)
    result = []
    for family in (4, 6):
        result.extend(ipaddress.collapse_addresses(net for net in selected
                                                   if net.version == family))
    if len(result) > ROUTE_LIMIT:
        raise RoutingError('The device policy exceeds its supported prefix count.')
    return result


def state_tuple(block):
    """Normalize an untranslated PF transport tuple across either arrow."""
    headline = block.splitlines()[0] if block else ''
    found = re.fullmatch(r'\S+\s+(tcp|udp)\s+(\S+)\s+(?:<-|->)\s+(\S+)\s+\S+\s*', headline)
    if not found:
        return None
    endpoints = []
    for value in found.group(2, 3):
        endpoint = re.fullmatch(r'(.+)\[([0-9]+)\]', value)
        if endpoint is None:
            endpoint = re.fullmatch(r'([0-9.]+):([0-9]+)', value)
        if endpoint is None:
            return None
        try:
            address = ipaddress.ip_address(endpoint.group(1))
            port = int(endpoint.group(2))
            if not 0 <= port <= 65535:
                return None
        except ValueError:
            return None
        endpoints.append((address.version, str(address), port))
    if endpoints[0][0] != endpoints[1][0]:
        return None
    return found.group(1), tuple(sorted(endpoints))


def capture_states(text, fib, tun):
    """Select captured flows after the caller excludes foreign FIB rules."""
    if len(text.encode()) > MAX_STATES:
        raise RoutingError('The firewall state table exceeds its supported limit.')
    result, tuples, partners = [], set(), []
    for block in re.split(r'(?m)(?=^\S)', text):
        owned = bool(re.search(r'\brtable:\s+' + str(fib) + r'\b', block))
        origin = re.search(r'(?m)^\s+origif:\s+(\S+)\s*$', block)
        header = block.splitlines()[0].split() if block else []
        tun_origin = (origin is not None and origin.group(1) == tun) or (
            bool(header) and header[0] == tun)
        if not owned and not tun_origin:
            continue
        targets = re.findall(r'\b(?:route-to|reply-to|dup-to|gateway):\s+(\S+)', block)
        if any(not target.endswith('@' + tun) for target in targets):
            continue
        found = re.search(
            r'\bid:\s+([0-9a-fA-F]{16})\s+creatorid:\s+([0-9a-fA-F]{8})\b', block)
        if not found:
            if owned:
                raise RoutingError('An owned firewall state has no valid identifier.')
            continue
        identifier = found.group(1).lower() + '/' + found.group(2).lower()
        transport = state_tuple(block)
        if owned:
            result.append(identifier)
            if transport is not None:
                # Creator ID avoids associating a synchronized foreign state
                # with an otherwise equal transport tuple.
                tuples.add((found.group(2).lower(), transport))
        elif tun_origin and transport is not None:
            partners.append((identifier, found.group(2).lower(), transport))
    result.extend(identifier for identifier, creator, transport in partners
                  if (creator, transport) in tuples)
    return list(dict.fromkeys(result))


def inbound_flows(text, translated=False):
    """Yield the inbound TCP and UDP states: identifier, creator, interface, protocol, ends and text.

    The ends are (address, port) pairs, the source first. PF prints an inbound
    state as "destination <- source", and one it translated, which is yielded
    only when asked for, with the original destination in parentheses.
    """
    if len(text.encode()) > MAX_STATES:
        raise RoutingError('The firewall state table exceeds its supported limit.')
    for block in re.split(r'(?m)(?=^\S)', text):
        headline = block.splitlines()[0] if block else ''
        found = re.fullmatch(r'\S+\s+(tcp|udp)\s+(\S+)(\s+\(\S+\))?\s+<-\s+(\S+)\s+\S+\s*', headline)
        if found is None or (found.group(3) and not translated):
            continue
        origin = re.search(r'(?m)^\s+origif:\s+(\S+)\s*$', block)
        identifier = re.search(
            r'\bid:\s+([0-9a-fA-F]{16})\s+creatorid:\s+([0-9a-fA-F]{8})\b', block)
        ends = [state_endpoint(value) for value in (found.group(4), found.group(2))]
        if origin is None or identifier is None or None in ends:
            continue
        creator = identifier.group(2).lower()
        yield (identifier.group(1).lower() + '/' + creator, creator, origin.group(1),
               found.group(1), ends[0], ends[1], block)


def state_endpoint(value):
    """One printed state end as (address, port), or None."""
    found = re.fullmatch(r'(.+)\[([0-9]{1,5})\]', value) or re.fullmatch(r'([0-9.]+):([0-9]{1,5})', value)
    if found is None:
        return None
    try:
        return ipaddress.ip_address(found.group(1).split('%')[0]), int(found.group(2))
    except ValueError:
        return None


def direct_states(text, sources, local):
    """Select the flows captured sources opened directly before capture took them.

    A state outlives the rules, so a connection opened while capture was away
    would stay on the ordinary route for good. sources maps each interface to
    its captured networks and local lists the destinations capture leaves
    alone. A state with a routing table or a gateway of its own was placed by
    the capture or by an administrator's policy, and is not one of these. Each
    outbound partner comes right before its inbound side: while it lives, a
    reply can re-create that side.
    """
    inbound, partners = [], {}
    for identifier, creator, interface, protocol, source, target, block in inbound_flows(text):
        if (not any(source[0] in net for net in sources.get(interface, ()))
                or any(target[0] in net for net in local)
                or re.search(r'\b(?:rtable|route-to|reply-to|dup-to|gateway):\s', block)):
            continue
        partners[(creator, protocol, source, target)] = []
        inbound.append((identifier, partners[(creator, protocol, source, target)]))
    if not inbound:
        return []
    for block in re.split(r'(?m)(?=^\S)', text):
        # The address in parentheses is the source before outbound NAT.
        found = re.fullmatch(r'\S+\s+(tcp|udp)\s+(\S+)(?:\s+\((\S+)\))?\s+->\s+(\S+)\s+\S+\s*',
                             block.splitlines()[0] if block else '')
        identifier = re.search(
            r'\bid:\s+([0-9a-fA-F]{16})\s+creatorid:\s+([0-9a-fA-F]{8})\b', block) if found else None
        if identifier is None:
            continue
        partner = partners.get((identifier.group(2).lower(), found.group(1),
                                state_endpoint(found.group(3) or found.group(2)), state_endpoint(found.group(4))))
        if partner is not None:
            partner.append(identifier.group(1).lower() + '/' + identifier.group(2).lower())
    return list(dict.fromkeys(value for identifier, partner in inbound for value in (*partner, identifier)))


def valid_redirect_port(value):
    """A loopback TCP redirect port: an integer listener port other than DNS."""
    return type(value) is int and 1 <= value <= 65535 and value != 53


def redirect_states(text, port, protocol='tcp'):
    """Select states PF translated to the core's loopback redirect listener."""
    if len(text.encode()) > MAX_STATES:
        raise RoutingError('The firewall state table exceeds its supported limit.')
    if protocol not in ('tcp', 'udp'):
        raise RoutingError('The redirected transport is invalid.')
    result = []
    headline = re.compile(r'\S+\s+' + protocol + r'\s+127\.0\.0\.1:' + str(port)
                          + r'\s+\(\S+\)\s+<-\s+\S+\s+\S+\s*')
    for block in re.split(r'(?m)(?=^\S)', text):
        # The parenthesized original destination marks a translated state; an
        # untranslated connection to the listener is not one of ours.
        if not block or not headline.fullmatch(block.splitlines()[0]):
            continue
        found = re.search(
            r'\bid:\s+([0-9a-fA-F]{16})\s+creatorid:\s+([0-9a-fA-F]{8})\b', block)
        if not found:
            raise RoutingError('A redirected firewall state has no valid identifier.')
        result.append(found.group(1).lower() + '/' + found.group(2).lower())
    return list(dict.fromkeys(result))


def untranslated_dns_states(text, own, sources):
    """Select DNS states captured sources opened to the router itself without translation.

    A state outlives the redirect armed after it, so such a query keeps
    reaching the router's resolver: a downstream forwarder with a fixed source
    port, or a long TCP session, for good. Only inbound UDP and TCP port 53
    states to one of the router addresses in own, from a source network the
    redirect covers on the interface the state entered, qualify; own is a set
    of addresses and sources maps each interface to its networks.
    """
    if len(text.encode()) > MAX_STATES:
        raise RoutingError('The firewall state table exceeds its supported limit.')
    headline = re.compile(r'\S+\s+(?:udp|tcp)\s+([0-9.]+):53\s+<-\s+([0-9.]+):[0-9]{1,5}\s+\S+\s*')
    result = []
    for block in re.split(r'(?m)(?=^\S)', text):
        found = headline.fullmatch(block.splitlines()[0]) if block else None
        origin = re.search(r'(?m)^\s+origif:\s+(\S+)\s*$', block) if found else None
        identifier = re.search(
            r'\bid:\s+([0-9a-fA-F]{16})\s+creatorid:\s+([0-9a-fA-F]{8})\b', block) if origin else None
        if identifier is None:
            continue
        try:
            target, source = (ipaddress.ip_address(value) for value in found.groups())
        except ValueError:
            continue
        if target in own and any(source in net for net in sources.get(origin.group(1), ())):
            result.append(identifier.group(1).lower() + '/' + identifier.group(2).lower())
    return list(dict.fromkeys(result))


def translation_key(line):
    """One translation rule as generated, or as pfctl prints it back.

    pfctl spaces a negated table and names port 53 after its service; nothing
    else in the rules this module generates changes on the way back.
    """
    line = re.sub(r'\s+', ' ', line.strip()).replace('to ! <', 'to !<')
    return re.sub(r' port = (?:53|domain)(?= |$)', ' port 53', line)


def foreign_rtable_rules(text, fib, anchor, label):
    """Find recursive PF rules that reuse a plugin's private routing table."""
    if len(text.encode()) > MAX_CONFIG:
        raise RoutingError('The firewall ruleset exceeds its supported limit.')
    if (type(fib) is not int or fib < 1 or not isinstance(anchor, str)
            or not isinstance(label, str)):
        raise RoutingError('The firewall routing ownership is invalid.')
    stack = []
    for line in text.splitlines():
        opened = re.fullmatch(r'\s*anchor\s+"([^"\\]+)"(?:\s+.*?)?\s*\{\s*', line)
        if opened is not None:
            stack.append(opened.group(1))
            continue
        if re.fullmatch(r'\s*}\s*', line):
            if not stack:
                raise RoutingError('The recursive firewall ruleset is malformed.')
            stack.pop()
            continue
        if re.search(r'(?<!\S)rtable\s+' + str(fib) + r'(?!\S)', line):
            labels = re.findall(r'(?<!\S)label\s+"([^"\\]*)"', line)
            if stack != [anchor] or labels != [label]:
                return True
    if stack:
        raise RoutingError('The recursive firewall ruleset is malformed.')
    return False


def fib_states_present(text, fib):
    """Return whether any state still has an ambiguous private-FIB binding."""
    if len(text.encode()) > MAX_STATES:
        raise RoutingError('The firewall state table exceeds its supported limit.')
    return bool(re.search(r'(?<!\S)rtable:\s+' + str(fib) + r'(?!\S)', text))


class TunPolicyRouting:
    """Shared ownership state machine configured by a product adapter."""

    STATE = None
    TUN = None
    ANCHOR = None
    LABEL = None
    PF_PREFIX = None
    NATIVE_PYTHON = None
    NATIVE_HELPER = None
    ROUTING_LOCK = None
    SINGLE_FIB_FALLBACK = False
    # Adapters whose core listens for PF-redirected TCP opt in; every other
    # adapter keeps exactly the TUN-only anchor, commands and status.
    TCP_REDIRECT = False
    # The same opt-in, independent of the TCP one, for a core that answers
    # DNS the captured sources address to the router itself.
    DNS_REDIRECT = False
    # Adapters whose manager blocks the captured flows while it replaces the
    # core opt in; the others keep exactly their anchor, commands and record.
    HOLD = False

    def __init__(self, root=Path('/'), run=None, delay=None):
        required = (self.STATE, self.TUN, self.ANCHOR, self.LABEL,
                    self.PF_PREFIX, self.NATIVE_PYTHON, self.NATIVE_HELPER,
                    self.ROUTING_LOCK)
        if any(not value for value in required):
            raise RoutingError('The routing adapter is incomplete.')
        self.root = Path(root)
        self.state = self.path(self.STATE)
        self.marker = self.state / 'routing-state.json'
        self.runner = run or subprocess.run
        self.delay = delay or time.sleep

    def path(self, value):
        return self.root / value.lstrip('/')

    def command(self, args, check=True, limit=LIMIT):
        try:
            value = self.runner(args, capture_output=True, timeout=15)
        except subprocess.TimeoutExpired:
            raise RoutingMutationAmbiguous('A routing operation timed out after it was launched.') from None
        except OSError:
            raise RoutingError('A routing operation failed or timed out.') from None
        if len(value.stdout) + len(value.stderr) > limit:
            raise RoutingMutationAmbiguous('A completed routing operation produced too much output.')
        if check and value.returncode:
            raise RoutingError(failure(args, value))
        return value

    def read(self, path, default=None, private=False, limit=LIMIT):
        try:
            fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW)
        except FileNotFoundError:
            return default
        except OSError:
            raise RoutingError('A routing state file is unavailable.') from None
        with os.fdopen(fd, 'rb') as stream:
            info = os.fstat(stream.fileno())
            if (not stat.S_ISREG(info.st_mode) or info.st_uid != os.geteuid()
                    or info.st_size > limit
                    or (private and stat.S_IMODE(info.st_mode) != 0o600)):
                raise RoutingError('A routing state file has invalid ownership or size.')
            raw = stream.read(limit + 1)
        if len(raw) > limit:
            raise RoutingError('A routing state file exceeds its supported limit.')
        return raw

    def load(self):
        raw = self.read(self.marker, private=True)
        if raw is None:
            return {'schema': 1, 'fib': None, 'active': False,
                    'routes': {}, 'pending': False}
        try:
            record = json.loads(raw)
            if (record['schema'] != 1 or not isinstance(record['active'], bool)
                    or not isinstance(record['pending'], bool)
                    or not isinstance(record['routes'], dict)
                    or not isinstance(record.get('resume', False), bool)
                    or not isinstance(record.get('pf_collision', False), bool)
                    or not isinstance(record.get('route_recovery_ambiguous', False), bool)
                    or not isinstance(record.get('awaiting_sources', False), bool)):
                raise ValueError
            if record.get('pf_collision') and (
                    record['active'] or not record['pending']):
                raise ValueError
            # A failed inspection keeps its paid-for reservation so a status
            # poll cannot allocate another FIB before the next retry.
            for value in (record['fib'], record.get('reserved')):
                if value is not None and (
                        type(value) is not int or not 1 <= value <= 65534):
                    raise ValueError
            for key, route in record['routes'].items():
                self.validate_record_route(key, route)
            if len(record['routes']) > ROUTE_LIMIT:
                raise ValueError
            for field in ('tcp_redirect_port', 'dns_redirect_port'):
                if field in record and not valid_redirect_port(record[field]):
                    raise ValueError
            held = record.get('hold')
            if held is not None and (
                    not isinstance(held, dict) or set(held) != {'until', 'dns'}
                    or type(held['until']) not in (int, float) or not isinstance(held['dns'], bool)):
                raise ValueError
            if type(record.get('settling', 0)) not in (int, float):
                raise ValueError
            pending_route = record.get('pending_route')
            if pending_route is not None:
                if (not isinstance(pending_route, dict)
                        or set(pending_route) != {'key', 'route'}
                        or record['fib'] is None
                        or record['active'] or not record['pending']
                        or pending_route['key'] in record['routes']):
                    raise ValueError
                self.validate_record_route(
                    pending_route['key'], pending_route['route'])
                if len(record['routes']) == ROUTE_LIMIT:
                    raise ValueError
            elif record.get('route_recovery_ambiguous'):
                raise ValueError
            return record
        except (KeyError, TypeError, ValueError):
            raise RoutingError('The routing ownership record is invalid.') from None

    def save(self, record):
        name, directory = None, None
        try:
            self.state.mkdir(parents=True, exist_ok=True)
            flags = os.O_RDONLY | os.O_NOFOLLOW
            if hasattr(os, 'O_DIRECTORY'):
                flags |= os.O_DIRECTORY
            directory = os.open(self.state, flags)
            info = os.fstat(directory)
            if not stat.S_ISDIR(info.st_mode) or info.st_uid != os.geteuid():
                raise RoutingError('The routing state directory has invalid ownership.')
            fd, name = tempfile.mkstemp(prefix='.routing-', dir=self.state)
            with os.fdopen(fd, 'wb') as stream:
                os.fchmod(stream.fileno(), 0o600)
                stream.write(json.dumps(record, sort_keys=True).encode() + b'\n')
                stream.flush()
                os.fsync(stream.fileno())
            os.replace(name, self.marker)
            name = None
            # The rename is not a durable journal entry until its directory is
            # synchronized as well. Recovery decisions must survive a crash.
            os.fsync(directory)
        except OSError:
            raise RoutingError('The routing ownership record could not be saved.') from None
        finally:
            if name is not None:
                with contextlib.suppress(FileNotFoundError):
                    os.unlink(name)
            if directory is not None:
                os.close(directory)

    @staticmethod
    def validate_record_route(key, route):
        if (not isinstance(key, str) or not isinstance(route, dict)
                or set(route) != ROUTE_FIELDS
                or key != route_key(route)
                or not IFNAME.fullmatch(route['interface'])
                or route['family'] not in (4, 6)):
            raise ValueError
        network(route['destination'], route['family'])
        if route['scope'] and not IFNAME.fullmatch(route['scope']):
            raise ValueError
        if route['gateway'] != 'interface':
            address, _, zone = route['gateway'].partition('%')
            if ipaddress.ip_address(address).version != route['family']:
                raise ValueError
            if zone and not IFNAME.fullmatch(zone):
                raise ValueError
        if route['discard'] not in ('', 'blackhole', 'reject'):
            raise ValueError
        if (not isinstance(route['flags'], str)
                or not re.fullmatch(r'[A-Za-z0-9!]*', route['flags'])):
            raise ValueError

    def routes(self, fib):
        result = {}
        for family, flag in ((4, 'inet'), (6, 'inet6')):
            value = self.command(
                ['/usr/bin/netstat', '-rn', '-F', str(fib), '-f', flag],
                check=not self.SINGLE_FIB_FALLBACK)
            if value.returncode:
                # Some FreeBSD single-FIB kernels reject even explicit FIB 0.
                # Unqualified netstat is safe only for confirmed FIB 0.
                count = self.command(['/sbin/sysctl', '-n', 'net.fibs'], check=False)
                current = self.command(['/sbin/sysctl', '-n', 'net.my_fibnum'], check=False)
                if (not self.SINGLE_FIB_FALLBACK or fib != 0
                        or count.returncode or current.returncode
                        or count.stdout.strip() != b'1'
                        or current.stdout.strip() != b'0'):
                    raise RoutingError('The requested routing table could not be read.')
                value = self.command(['/usr/bin/netstat', '-rn', '-f', flag])
            result.update(parse_routes(value.stdout.decode(errors='strict'), family))
            if len(result) > ROUTE_LIMIT:
                raise RoutingError('The routing table exceeds the supported route count.')
        return result

    def core_alive(self):
        raise NotImplementedError

    def routing_inputs(self):
        """Return settings, routing context and whether IPv6 is enabled."""
        raise NotImplementedError

    def redirect_port(self, settings):
        """Return the loopback TCP redirect port the running core verifiably owns, or None."""
        return None

    def redirect_target(self, settings):
        """Redirect TCP only to a listener the core owns, through a hooked anchor.

        Without either, captured TCP stays on the TUN, so a missing listener
        or an unhooked anchor slows flows down but never lets them bypass.
        """
        if not self.TCP_REDIRECT:
            return None
        port = self.redirect_port(settings)
        if port is None:
            return None
        if not valid_redirect_port(port):
            raise RoutingError('The TCP redirect port is invalid.')
        return port if self.rdr_anchor_hooked() else None

    def dns_redirect_port(self, settings):
        """Return the loopback DNS port the running core verifiably owns on UDP and TCP, or None."""
        return None

    def dns_redirect_target(self, settings, tcp_redirect=None):
        """Redirect router-bound DNS only to a listener the core owns, through a hooked anchor.

        Without either, captured sources keep asking the router's own
        resolver, so a missing listener costs them the core's answers but
        never their DNS. One loopback port cannot serve both redirects.
        """
        if not self.DNS_REDIRECT:
            return None
        port = self.dns_redirect_port(settings)
        if port is None:
            return None
        if not valid_redirect_port(port):
            raise RoutingError('The DNS redirect port is invalid.')
        if port == tcp_redirect:
            return None
        return port if self.rdr_anchor_hooked() else None

    def rdr_anchor_hooked(self):
        """Whether the loaded main ruleset evaluates this anchor's translation rules."""
        value = self.command(['/sbin/pfctl', '-sn'], check=False, limit=MAX_CONFIG)
        if value.returncode:
            return False
        hook = 'rdr-anchor "%s" all' % self.ANCHOR
        return any(line.strip() == hook
                   for line in value.stdout.decode(errors='replace').splitlines())

    def anchor(self, content):
        self.check_anchor()
        fd, name = tempfile.mkstemp(prefix='.routing-pf-', dir=self.state)
        try:
            with os.fdopen(fd, 'wb') as stream:
                os.fchmod(stream.fileno(), 0o600)
                stream.write(content.encode())
            self.command(['/sbin/pfctl', '-a', self.ANCHOR, '-nf', name])
            self.command(['/sbin/pfctl', '-a', self.ANCHOR, '-f', name])
        finally:
            os.unlink(name)

    def check_anchor(self):
        return self.anchor_rules()[0]

    def anchor_rules(self):
        """Return the anchor's filter and translation rules once both are owned."""
        current = self.command(
            ['/sbin/pfctl', '-a', self.ANCHOR, '-sr']).stdout.decode(errors='strict')
        if any(line.strip() and not self.owned_anchor_line(line)
               for line in current.splitlines()):
            raise RoutingError('The routing anchor contains rules owned elsewhere.')
        translation = ''
        if self.TCP_REDIRECT or self.DNS_REDIRECT:
            # A load replaces the anchor's translation rules too, so a foreign
            # one must stop it instead of being flushed without notice.
            translation = self.command(
                ['/sbin/pfctl', '-a', self.ANCHOR, '-sn']).stdout.decode(errors='strict')
            if any(line.strip() and not self.owned_translation_line(line)
                   for line in translation.splitlines()):
                raise RoutingError('The routing anchor contains translation rules owned elsewhere.')
        return current, translation

    def owned_translation_line(self, line):
        """Recognize only the redirect rules this adapter can generate."""
        line = re.sub(r'\s+', ' ', line.strip()).replace('to !<', 'to ! <')
        prefix = re.escape(self.PF_PREFIX)
        interface = IFNAME.pattern.rstrip('\\Z')
        head = (r'on ' + interface + r' inet proto tcp from <'
                + prefix + r'_sources_[0-9]+> ')
        if re.fullmatch(r'no rdr ' + head + r'to any port = (?:53|domain)', line):
            return True
        found = re.fullmatch(r'rdr ' + head + r'to ! <' + prefix
                             + r'_local> -> 127\.0\.0\.1 port ([0-9]{1,5})', line)
        if found is None and self.DNS_REDIRECT:
            # pfctl prints the router-bound DNS rules with port 53 named
            # after its service, as it does the no rdr above.
            found = re.fullmatch(
                r'rdr on ' + interface + r' inet proto (?:udp|tcp) from <' + prefix
                + r'_sources_[0-9]+> to <' + prefix + r'_self> port = (?:53|domain) '
                r'-> 127\.0\.0\.1 port ([0-9]{1,5})', line)
        return found is not None and valid_redirect_port(int(found.group(1)))

    def kill_redirect_states(self, port, text=None, protocols=('tcp',)):
        if text is None:
            text = self.command(
                ['/sbin/pfctl', '-ss', '-vv'], limit=MAX_STATES
            ).stdout.decode(errors='strict')
        for protocol in protocols:
            for identifier in redirect_states(text, port, protocol):
                self.command(['/sbin/pfctl', '-k', 'id', '-k', identifier])

    def neutralize_sources(self):
        """Empty the anchor's source tables when a foreign rule blocks clearing it.

        Restoring the private FIB neutralizes the TUN match rules, but a
        redirect keeps working without it; empty sources stop both without
        touching the foreign rule. The router's own addresses are emptied as
        well, so the DNS redirect matches nothing even before its sources go.
        """
        with contextlib.suppress(RoutingError, OSError, UnicodeError):
            tables = self.command(
                ['/sbin/pfctl', '-a', self.ANCHOR, '-sT']).stdout.decode(errors='strict')
            pattern = re.escape(self.PF_PREFIX) + (
                r'_(?:sources_[0-9]+|self)' if self.DNS_REDIRECT else r'_sources_[0-9]+')
            for name in tables.split():
                if re.fullmatch(pattern, name):
                    self.command(['/sbin/pfctl', '-a', self.ANCHOR, '-t', name, '-T', 'flush'])

    def withdraw_dns_redirect(self, record):
        """Stop the DNS redirect alone when enable fails before it could reload the anchor.

        A refresh reloading the anchor is what withdraws the redirect from a
        core whose DNS stopped answering, so a failure before that point must
        not leave captured sources asking it. Emptying the router's address
        table stops the redirect and nothing else; the cleared fingerprint
        makes the next refresh reload the anchor in full. Best effort, like
        neutralize_sources(): the failure that got here is the one reported.
        """
        port = record.get('dns_redirect_port')
        if not self.DNS_REDIRECT or record.get('active') is not True or port is None:
            return
        with contextlib.suppress(RoutingError, OSError, UnicodeError):
            record['fingerprint'] = ''
            self.save(record)
            self.command(['/sbin/pfctl', '-a', self.ANCHOR, '-t', self.PF_PREFIX + '_self', '-T', 'flush'])
            self.kill_redirect_states(port, protocols=DNS_PROTOCOLS)
            record.pop('dns_redirect_port', None)
            self.save(record)

    def drop_untranslated_dns(self, content, states=None):
        """Hand captured sources' earlier router DNS states to the redirect just loaded.

        Best effort: a state left behind only keeps its client on the router's
        resolver a little longer, which never costs it DNS, so no failure here
        withdraws the redirect.
        """
        prefix = re.escape(self.PF_PREFIX)
        with contextlib.suppress(RoutingError, UnicodeError, ValueError):
            tables, covered = {}, {}
            for line in content.splitlines():
                table = re.fullmatch(r'table <(' + prefix + r'_(?:self|sources_[0-9]+))> \{ (.*) \}', line)
                if table is not None:
                    tables[table.group(1)] = [ipaddress.ip_network(value, strict=False)
                                              for value in table.group(2).split(', ') if value]
                rule = re.fullmatch(r'rdr on (\S+) inet proto udp from <(' + prefix + r'_sources_[0-9]+)> to <'
                                    + prefix + r'_self> port 53 -> .+', line)
                if rule is not None:
                    covered[rule.group(1)] = rule.group(2)
            own = {net.network_address for net in tables.get(self.PF_PREFIX + '_self', [])}
            sources = {interface: tables.get(name, []) for interface, name in covered.items()}
            if states is None:
                states = self.command(
                    ['/sbin/pfctl', '-ss', '-vv'], limit=MAX_STATES
                ).stdout.decode(errors='strict')
            for identifier in untranslated_dns_states(states, own, sources):
                self.command(['/sbin/pfctl', '-k', 'id', '-k', identifier])

    def owned_anchor_line(self, line):
        """Recognize only rules this adapter can generate, not a shared label."""
        line = re.sub(r'\s+', ' ', line.strip()).replace('to !<', 'to ! <')
        prefix = re.escape(self.PF_PREFIX)
        names = (r'local|sources_[0-9]+' + (r'|self' if self.DNS_REDIRECT else '')
                 + (r'|router' if self.HOLD else ''))
        table = re.fullmatch(
            r'table <(' + prefix + r'_(?:' + names + r'))> \{ (.+) \}',
            line)
        if table is not None:
            try:
                values = [value.strip() for value in table.group(2).split(',')]
                return bool(values) and all(values) and all(
                    str(ipaddress.ip_network(value, strict=True)) == value
                    for value in values)
            except ValueError:
                return False
        if self.HOLD and re.fullmatch(
                r'block drop in quick on ' + IFNAME.pattern.rstrip('\\Z')
                + r' (?:inet|inet6) proto (?:tcp|udp) from <' + prefix + r'_sources_[0-9]+> to <'
                + prefix + r'_router> port (?:= )?(?:53|domain) label "'
                + re.escape(self.hold_label()) + '"', line):
            return True
        match = re.fullmatch(
            r'match in on (' + IFNAME.pattern.rstrip('\\Z') + r') '
            r'(inet|inet6) proto (tcp|udp) from <(' + prefix
            + r'_sources_[0-9]+)> to ! <(' + prefix + r'_local)> (.+)',
            line)
        if match is None:
            return False
        family, protocol, tail = match.group(2), match.group(3), match.group(6)
        label = re.escape(self.LABEL)
        fib = r'(?:[1-9][0-9]{0,3}|[1-5][0-9]{4}|6[0-4][0-9]{3}|65[0-4][0-9]{2}|655[0-2][0-9]|6553[0-4])'
        actions = (
            r'label "' + label + r'" rtable ' + fib,
            r'rtable ' + fib + r' label "' + label + r'"',
        )
        if protocol == 'tcp':
            actions = tuple('flags S/SA ' + action for action in actions)
        return (family in ('inet', 'inet6')
                and any(re.fullmatch(action, tail) for action in actions))

    def check_firewall_ownership(self, record):
        """Fail closed until foreign FIB rules and their states have drained."""
        try:
            rules = self.command(
                ['/sbin/pfctl', '-a', '*', '-sr'], limit=MAX_CONFIG
            ).stdout.decode(errors='strict')
            collision = foreign_rtable_rules(
                rules, record['fib'], self.ANCHOR, self.LABEL)
            if not collision and record.get('pf_collision'):
                states = self.command(
                    ['/sbin/pfctl', '-ss', '-vv'], limit=MAX_STATES
                ).stdout.decode(errors='strict')
                collision = fib_states_present(states, record['fib'])
        except (RoutingError, OSError, UnicodeError):
            record.update(active=False, pending=True, pf_collision=True)
            self.save(record)
            raise RoutingError(
                'The recursive firewall routing ownership could not be verified.') from None
        if collision:
            record.update(active=False, pending=True, pf_collision=True)
            self.save(record)
            raise RoutingError(
                'Another firewall rule or surviving state uses this private routing table.')
        if record.pop('pf_collision', None) is not None:
            self.save(record)

    def occupied(self, fib):
        """Allow only unchanged interface routes cloned from the main FIB."""
        return private_fib_occupied(self.routes(0), self.routes(fib))

    def fib_count(self):
        """Return the kernel's current routing-table count, if readable."""
        value = self.command(['/sbin/sysctl', '-n', 'net.fibs'], check=False)
        if value.returncode:
            return None
        try:
            count = int(value.stdout.strip())
        except ValueError:
            return None
        return count if count >= 1 else None

    def allocate(self, record):
        def count():
            try:
                return int(self.command(
                    ['/sbin/sysctl', '-n', 'net.fibs']).stdout.strip())
            except ValueError:
                raise RouteControlError(
                    'No supported private routing table is available.') from None

        try:
            reserve_private_fib(
                record, count,
                lambda value: self.command(['/sbin/sysctl', 'net.fibs=' + str(value)]),
                self.occupied, self.save, self.delay,
                lock_path=self.path('/var/run/opnsense-route-fib.lock'))
        except RouteControlError as error:
            raise RoutingError(str(error)) from None

    def route_command(self, action, fib, route):
        if action == 'add' and route['gateway'] != 'interface':
            # route(8)'s netlink backend ignores -ifp for numeric gateways.
            # The native helper sends OIF and creates the prefix exclusively.
            self.command([self.NATIVE_PYTHON, str(self.path(self.NATIVE_HELPER)),
                          'add', '--fib', str(fib),
                          '--route', json.dumps(route, sort_keys=True)])
            return
        net = ipaddress.ip_network(route['destination'])
        destination = str(net.network_address)
        if route['scope']:
            destination += '%' + route['scope']
        host = net.prefixlen == net.max_prefixlen
        if not host:
            destination += '/' + str(net.prefixlen)
        args = ['/sbin/route', '-n', action, '-fib', str(fib),
                '-inet' if route['family'] == 4 else '-inet6',
                '-host' if host else '-net', destination]
        if route['gateway'] == 'interface':
            args.extend(['-iface', route['interface']])
        else:
            args.extend([route['gateway'], '-ifp', route['interface']])
        if route['discard']:
            args.append('-' + route['discard'])
        self.command(args)

    @staticmethod
    def foreign_routes(record, desired, snapshot, native):
        """Return entries that are neither owned nor exact native interface clones."""
        foreign = {}
        pending = record.get('pending_route') or {}
        for key, route in snapshot.items():
            previous = record['routes'].get(key)
            if (previous is not None
                    and route_identity(route) == route_identity(previous)):
                continue
            if (pending.get('key') == key
                    and route_semantic(route) == route_semantic(pending['route'])):
                continue
            source = native.get(key)
            borrowed = (source is not None
                        and ipaddress.ip_network(route['destination']).prefixlen != 0
                        and route.get('gateway') == 'interface'
                        and not route.get('discard')
                        and 'G' not in str(route.get('flags', ''))
                        and route_identity(route) == route_identity(source))
            if not borrowed:
                foreign[key] = route
        return foreign

    def recover_pending_route(self, record, desired, snapshot, strict):
        """Settle one write-ahead add without claiming a different live route."""
        pending = record.get('pending_route')
        if pending is None:
            return snapshot
        fib, key, intended = record['fib'], pending['key'], pending['route']
        existing = snapshot.get(key)
        wanted = desired.get(key)
        if existing is None:
            record.pop('pending_route', None)
            record.pop('route_recovery_ambiguous', None)
            self.save(record)
            return snapshot
        if route_semantic(existing) != route_semantic(intended):
            record.pop('pending_route', None)
            record.pop('route_recovery_ambiguous', None)
            self.save(record)
            if strict:
                raise RoutingError(
                    'A pending private routing destination is owned elsewhere.')
            return snapshot
        # The receipt was durable before the add was launched. After a crash,
        # an equal live route may therefore be either our result or a concurrent
        # administrator route. Equality cannot prove provenance, so never adopt
        # or delete it automatically.
        record['route_recovery_ambiguous'] = True
        self.save(record)
        raise RoutingError(
            'A pending private route has ambiguous ownership and was preserved.')

    def sync(self, record, desired, strict=True, native=None):
        """Never change a destination whose live identity differs from our journal."""
        fib = record['fib']
        snapshot = self.routes(fib)
        snapshot = self.recover_pending_route(
            record, desired, snapshot, strict)
        keys = set(record['routes']) | set(desired)
        if len(keys) > ROUTE_LIMIT:
            raise RoutingError('The routing update exceeds the supported route count.')
        foreign = self.foreign_routes(record, desired, snapshot, native or {})
        if strict and foreign:
            raise RoutingError('The private routing table contains a destination owned elsewhere.')
        # Restore ordinary defaults first so surviving gateway states retain a
        # complete fallback even when a later route fails during stop.
        ordered = sorted(
            keys,
            key=lambda value: (
                ipaddress.ip_network(
                    (desired.get(value) or record['routes'][value])['destination']
                ).prefixlen != 0,
                value))
        for key in ordered:
            previous = record['routes'].get(key)
            existing = snapshot.get(key)
            wanted = desired.get(key)
            if (previous is not None and existing is not None
                    and route_identity(existing) != route_identity(previous)):
                # Operator changes are foreign even when the destination is ours.
                del record['routes'][key]
                self.save(record)
                if strict:
                    raise RoutingError(
                        'A private routing destination was changed externally.')
                continue
            if existing is not None and previous is None:
                # Exact interface clones are borrowed. Every other unjournalled
                # destination remains foreign, even if its forwarding semantics
                # happen to match the requested route.
                source = (native or {}).get(key)
                if (source is not None
                        and ipaddress.ip_network(existing['destination']).prefixlen
                        and existing['gateway'] == 'interface'
                        and not existing['discard'] and 'G' not in existing['flags']
                        and route_identity(existing) == route_identity(source)):
                    continue
                if strict:
                    raise RoutingError('A private routing destination is owned elsewhere.')
                continue
            if (previous is not None and wanted is not None and existing is not None
                    and route_semantic(existing) == route_semantic(wanted)):
                continue
            # A full snapshot suffices for unchanged entries. Immediately
            # recheck only destinations about to be mutated.
            if existing is not None:
                latest = self.routes(fib).get(key)
                if latest is not None and route_identity(latest) != route_identity(existing):
                    raise RoutingError(
                        'A private routing destination changed concurrently.')
                existing = latest
            if existing is not None:
                try:
                    self.route_command('delete', fib, existing)
                except RoutingMutationAmbiguous:
                    latest = self.routes(fib).get(key)
                    if latest is not None:
                        if route_identity(latest) != route_identity(existing):
                            raise RoutingError(
                                'A private routing destination changed during deletion.')
                        raise
            record['routes'].pop(key, None)
            snapshot.pop(key, None)
            self.save(record)
            if wanted is not None:
                # Numeric adds use kernel EXCL; direct interface adds cannot
                # append a gateway path. Neither replaces a concurrent owner.
                record['pending_route'] = {'key': key, 'route': dict(wanted)}
                record.pop('route_recovery_ambiguous', None)
                self.save(record)
                ambiguous = False
                try:
                    self.route_command('add', fib, wanted)
                except RoutingMutationAmbiguous:
                    ambiguous = True
                except RoutingError:
                    inserted = self.routes(fib).get(key)
                    if (inserted is not None
                            and route_semantic(inserted) == route_semantic(wanted)):
                        record['route_recovery_ambiguous'] = True
                        self.save(record)
                        raise RoutingError(
                            'A failed private route add left an equal route with ambiguous ownership; it was preserved.') from None
                    record.pop('pending_route', None)
                    record.pop('route_recovery_ambiguous', None)
                    self.save(record)
                    raise
                inserted = self.routes(fib).get(key)
                if inserted is None or route_semantic(inserted) != route_semantic(wanted):
                    record.pop('pending_route', None)
                    record.pop('route_recovery_ambiguous', None)
                    self.save(record)
                    if ambiguous and inserted is None:
                        raise RoutingMutationAmbiguous(
                            'The private route result remained unknown after exact readback.')
                    raise RoutingError('The private route could not be verified.')
                if ambiguous:
                    record['route_recovery_ambiguous'] = True
                    self.save(record)
                    raise RoutingMutationAmbiguous(
                        'The private route exists after an ambiguous add and was preserved without claiming ownership.')
                record['routes'][key] = inserted
                record.pop('pending_route', None)
                record.pop('route_recovery_ambiguous', None)
                snapshot[key] = inserted
                self.save(record)

    def router_addresses(self, context, addresses):
        """The router's own IPv4 host addresses, which captured sources may ask for DNS.

        Only these are redirected: the connected networks and native routes in
        the local table also reach other resolvers on the LAN. Loopback,
        link-local and the TUN's own addresses are never a resolver a client
        uses, and IPv6 stays out because the core's resolver is IPv4 loopback.
        """
        tunnel = [ipaddress.ip_network(value, strict=False)
                  for item in context['interfaces'] if item['device'] == self.TUN
                  for value in item['networks']]
        own = sorted(address for address in addresses
                     if address.version == 4
                     and not (address.is_loopback or address.is_link_local
                              or address.is_multicast or address.is_unspecified)
                     and not any(address in net for net in tunnel))
        return [str(address) + '/32' for address in own]

    def policy(self, settings, context, native, families, fib, redirect=None, dns_redirect=None):
        interfaces, addresses = normalize_context(context, self.TUN)
        bypass = {
            str(ipaddress.ip_network(str(address) + (
                '/32' if address.version == 4 else '/128')))
            for address in addresses
        }
        for route in native.values():
            net = ipaddress.ip_network(route['destination'])
            if route['interface'] != self.TUN and net.prefixlen:
                bypass.add(route['destination'])
            # Include devices behind known LAN static/VPN routes as well as
            # directly connected devices, without trusting arbitrary sources.
            if (route['interface'] in interfaces and net.prefixlen
                    and not (net.is_loopback or net.is_link_local or net.is_multicast)):
                interfaces[route['interface']].append(net)
        # Local and control traffic must never enter a proxy stack.
        bypass.update(('127.0.0.0/8', '169.254.0.0/16', '224.0.0.0/4',
                       '255.255.255.255/32', '::1/128', 'fe80::/10', 'ff00::/8'))
        local_table = self.PF_PREFIX + '_local'
        lines = ['table <%s> { %s }' % (local_table, ', '.join(sorted(bypass)))]
        self_table = self.PF_PREFIX + '_self'
        own = (self.router_addresses(context, addresses)
               if dns_redirect is not None and 4 in families else [])
        tables, translation, matches = [], [], []
        source_count, interface_count = 0, 0
        for index, (interface, lan) in enumerate(sorted(interfaces.items())):
            selected = [net for net in source_networks(lan, settings)
                        if net.version in families]
            if not selected:
                continue
            interface_count += 1
            source_count += len(selected)
            table = self.PF_PREFIX + '_sources_' + str(index)
            tables.append('table <%s> { %s }' % (table, ', '.join(map(str, selected))))
            rules = []
            ipv4 = 4 in families and any(net.version == 4 for net in selected)
            if own and ipv4:
                # DNS these sources address to the router itself reaches the
                # core's loopback resolver instead. Translation is first match,
                # so these precede the fast path's no rdr below, which matches
                # TCP 53 to the router too and would keep it on the router's
                # resolver.
                for protocol in ('udp', 'tcp'):
                    translation.append(
                        'rdr on %s inet proto %s from <%s> to <%s> port 53 -> 127.0.0.1 port %d'
                        % (interface, protocol, table, self_table, dns_redirect))
            if redirect is not None and ipv4:
                # New IPv4 TCP reaches the core's loopback listener through the
                # kernel stack. DNS stays on the TUN for its hijack, and the
                # TUN match below still carries TCP whenever this is absent.
                translation.append('no rdr on %s inet proto tcp from <%s> to any port 53'
                                   % (interface, table))
                translation.append('rdr on %s inet proto tcp from <%s> to !<%s> -> 127.0.0.1 port %d'
                                   % (interface, table, local_table, redirect))
            for family in sorted(families):
                if any(net.version == family for net in selected):
                    prefix = 'match in on %s %s ' % (
                        interface, 'inet' if family == 4 else 'inet6')
                    suffix = 'from <%s> to !<%s> ' % (table, local_table)
                    action = 'rtable %d label "%s"' % (fib, self.LABEL)
                    # An unmatched DNAT reply must not become a new captured
                    # LAN flow under an interface-bound state policy.
                    rules.append(prefix + 'proto tcp ' + suffix
                                 + 'flags S/SA ' + action)
                    # ICMP forwarding in these cores is direct. Keep it on the
                    # native path, including diagnostics and PMTUD.
                    rules.append(prefix + 'proto udp ' + suffix + action)
            if redirect is None and not own:
                lines.extend(tables[-1:] + rules)
            else:
                matches.extend(rules)
        if any(' to <%s> ' % self_table in line for line in translation):
            lines.append('table <%s> { %s }' % (self_table, ', '.join(own)))
        if redirect is not None or own:
            # PF parses translation rules only before any filter rule.
            lines.extend(tables + translation + matches)
        return '\n'.join(lines) + '\n', interface_count, source_count

    def hold_label(self):
        return self.LABEL + '-hold'

    def block_dns(self, settings):
        """Whether the core answers DNS for captured sources, so a hold has to block theirs as well."""
        return False

    def blocks_on_exit(self):
        """Whether the administrator wants captured sources blocked once the core exits."""
        return False

    def ensure_guard(self):
        """Make sure a process outside the manager will end the hold, or raise."""
        raise RoutingError('The routing adapter has no hold guard.')

    def hold_expired(self, record):
        # A deadline further away than a hold lasts is from before a reboot.
        left = record['hold']['until'] - self.clock()
        return not 0 < left <= HOLD_SECONDS

    def router_dns_block(self, context, content):
        """The rules that keep the sources of a policy from asking the router's own resolver."""
        _, addresses = normalize_context(context, self.TUN)
        own = [address for address in addresses
               if not (address.is_loopback or address.is_link_local
                       or address.is_multicast or address.is_unspecified)]
        table = self.PF_PREFIX + '_router'
        rules = []
        for interface, family, sources in dict.fromkeys(re.findall(
                r'(?m)^match in on (\S+) (inet6?) proto \S+ from <(\S+)> ', content)):
            if any((address.version == 4) == (family == 'inet') for address in own):
                rules += ['block drop in quick on %s %s proto %s from <%s> to <%s> port 53 label "%s"'
                          % (interface, family, protocol, sources, table, self.hold_label())
                          for protocol in ('tcp', 'udp')]
        if not rules:
            return ''
        return '\n'.join(['table <%s> { %s }' % (table, ', '.join(sorted(
            '%s/%d' % (address, address.max_prefixlen) for address in own)))] + rules) + '\n'

    def capture_default(self, family, blocked=False):
        """The private table's default: into the TUN, or nowhere while a hold lasts."""
        return {'family': family, 'destination': '0.0.0.0/0' if family == 4 else '::/0',
                'scope': '', 'gateway': 'interface', 'interface': 'lo0' if blocked else self.TUN,
                'flags': '', 'discard': 'blackhole' if blocked else ''}

    def hold(self, record, renew=True):
        """Keep what capture was taking from going out directly until capture returns.

        The capture rules stay, but their routing table leads nowhere, so the
        same flows are held as were captured and an administrator's rule with
        a gateway still wins. Local networks and the router itself stay
        reachable, except the router's resolver where the core was answering
        for it. It lasts HOLD_SECONDS unless the manager renews it, and
        ensure_guard() ends it when nothing else does. Asked without a capture
        to replace, this changes nothing, unless an exited core is to block.
        """
        captured = record['active'] or bool(record.get('hold'))
        if not captured and record.get('resume') is not True and not self.blocks_on_exit():
            return self.status(record)
        inputs = self.routing_inputs()
        if inputs is None:
            return self.disable(record)
        settings, context, ipv6_enabled = inputs
        families = {4, 6} if ipv6_enabled else {4}
        system = self.routes(0)
        native = {key: route for key, route in system.items() if route['interface'] != self.TUN}
        self.allocate(record)
        content, interface_count, _ = self.policy(settings, context, native, families, record['fib'])
        if not interface_count:
            return self.disable(record)
        dns = self.block_dns(settings)
        if dns:
            content += self.router_dns_block(context, content)
        fingerprint = hashlib.sha256(json.dumps([content, native], sort_keys=True).encode()).hexdigest()
        self.ensure_guard()
        held = record.get('hold')
        until = self.clock() + HOLD_SECONDS if renew or held is None else held['until']
        if (held is not None and not record['active'] and not record['pending']
                and fingerprint == record.get('fingerprint') and self.check_anchor().strip()):
            record['hold'] = {'until': until, 'dns': dns}
            self.save(record)
            return self.status(record)
        record['hold'] = {'until': until, 'dns': dns}
        record.update(active=False, pending=True, resume=False,
                      interface_count=0, source_count=0)
        self.save(record)
        desired = dict(native)
        for family in families:
            default = self.capture_default(family, blocked=True)
            desired[route_key(default)] = default
        unsettled = False
        try:
            self.sync(record, desired, native=system)
        except RoutingError:
            # The table may still lead into the TUN, which the core takes
            # along, or nowhere. Only an ordinary default lets anything out.
            live = self.routes(record['fib'])
            for family in families:
                default = live.get(route_key(self.capture_default(family)))
                if default is not None and default['interface'] != self.TUN and not default['discard']:
                    raise
            unsettled = True
        self.anchor(content)
        # Captured flows need no look: they keep the private table and now
        # lead nowhere. Dropping each would keep every device waiting for
        # seconds on a busy router. They meet the next core, or disable()
        # drops them. Queries to the router's resolver do need one, and so do
        # flows opened directly when no capture came before this.
        if dns:
            states = self.command(
                ['/sbin/pfctl', '-ss', '-vv'], limit=MAX_STATES).stdout.decode(errors='strict')
            self.drop_states(self.held_dns_states(content, states), HOLD_DNS_BUDGET)
        if not captured:
            record.pop('settling', None)
            self.settle(record, content, SETTLE_BUDGET)
        # A route change or a collision still to be settled stays journaled.
        record.update(pending=unsettled or 'pending_route' in record or bool(record.get('pf_collision')),
                      fingerprint=fingerprint)
        self.save(record)
        return self.status(record)

    def renew(self, record):
        """Extend a hold that has not ended; never begin one."""
        if record.get('hold') and not self.hold_expired(record):
            record['hold']['until'] = self.clock() + HOLD_SECONDS
            self.save(record)
        return self.status(record)

    def release(self, record):
        """End a hold: capture alone when it is back, the ordinary route otherwise."""
        if record.get('hold') is None:
            return self.status(record)
        if record['active'] and (self.core_alive() or self.blocks_on_exit()):
            return self.enable(record, refresh=True, release=True)
        try:
            return self.disable(record)
        finally:
            # Nobody asked for capture to end, so the next refresh with a core
            # alive brings it back. A stop clears this.
            record['resume'] = True
            self.save(record)

    def withdraw(self, record):
        """Give capture up: into the hold it belongs to while that lasts, else to the ordinary route."""
        if self.HOLD and record.get('hold') and not self.hold_expired(record):
            with contextlib.suppress(RoutingError, OSError, UnicodeError):
                return self.hold(record, renew=False)
        return self.disable(record)

    def guard_step(self, leave=lambda: None):
        """End a hold past its deadline; whether no hold is left to watch.

        leave runs under the routing lock then, so no hold begins between.
        """
        with self.locked() as record:
            if record.get('hold') and self.hold_expired(record):
                self.release(record)
            if record.get('hold'):
                return False
            leave()
            return True

    def drop_states(self, identifiers, budget):
        """Drop states one by one for at most budget seconds; whether all of them went."""
        end = self.clock() + budget
        for identifier in identifiers:
            if self.clock() >= end:
                return False
            self.command(['/sbin/pfctl', '-k', 'id', '-k', identifier])
        return True

    def settle(self, record, content, budget):
        """Bring the states from before a policy just loaded in line with it.

        Its sources lose what they had opened directly, and sources it no
        longer has lose what a hold left captured. What does not fit the
        budget, or fails, is journaled for the next refreshes and never costs
        the policy itself.
        """
        done = False
        with contextlib.suppress(RoutingError, OSError, UnicodeError):
            ports = {record[field] for field in ('tcp_redirect_port', 'dns_redirect_port') if field in record}
            done = self.drop_states(self.unsettled_states(content, record['fib'], ports), budget)
        if done:
            record.pop('settling', None)
        else:
            record.setdefault('settling', self.clock() + SETTLE_SECONDS)

    def unsettled_states(self, content, fib, ports):
        prefix = re.escape(self.PF_PREFIX)
        tables = {name: [ipaddress.ip_network(value) for value in values.split(', ')]
                  for name, values in re.findall(
                      r'(?m)^table <(' + prefix + r'_(?:local|sources_[0-9]+))> \{ (.*) \}$', content)}
        sources = {interface: tables[name] for interface, name in re.findall(
            r'(?m)^match in on (\S+) \S+ proto \S+ from <(\S+)> ', content)}
        states = self.command(
            ['/sbin/pfctl', '-ss', '-vv'], limit=MAX_STATES).stdout.decode(errors='strict')
        private = re.compile(r'\brtable:\s+%d\b' % fib)
        dropped = [identifier for identifier, _, interface, _, source, target, block
                   in inbound_flows(states, translated=True)
                   if (private.search(block) or str(target[0]) == '127.0.0.1' and target[1] in ports)
                   and not any(source[0] in net for net in sources.get(interface, ()))]
        return dropped + direct_states(states, sources, tables[self.PF_PREFIX + '_local'])

    def held_dns_states(self, content, states):
        """The router DNS states of the sources a hold has just blocked."""
        prefix = re.escape(self.PF_PREFIX)
        tables = {name: [ipaddress.ip_network(value) for value in values.split(', ')]
                  for name, values in re.findall(
                      r'(?m)^table <(' + prefix + r'_(?:router|sources_[0-9]+))> \{ (.*) \}$', content)}
        sources = {interface: tables[name] for interface, name in re.findall(
            r'(?m)^block drop in quick on (\S+) \S+ proto \S+ from <(\S+)> to <\S+> port 53 ', content)}
        return [identifier for identifier, _, interface, _, source, target, _ in inbound_flows(states)
                if target[1] == 53 and any(target[0] in net for net in tables.get(self.PF_PREFIX + '_router', ()))
                and any(source[0] in net for net in sources.get(interface, ()))]

    def disable(self, record):
        held = record.get('hold') is not None
        if held:
            # Over, but journaled until its rules are really gone: its guard
            # and every refresh retry a clean-up that fails here.
            record['hold']['until'] = 0
        record.pop('settling', None)
        # Clearing the anchor and restoring routes are externally visible
        # mutations. Persist the recovery state before either can occur.
        record.update(active=False, pending=True, resume=False,
                      interface_count=0, source_count=0)
        self.save(record)
        port = record.get('tcp_redirect_port')
        dns_port = record.get('dns_redirect_port')
        anchor_error = None
        try:
            self.anchor('')
            if held:
                # Without its rules nothing is held any more. Whatever else
                # fails below is pending, as after any stop.
                record.pop('hold')
                self.save(record)
        except (RoutingError, OSError, UnicodeError) as error:
            # Foreign anchor contents must remain intact. Restoring our FIB
            # default still removes capture without rewriting their rules.
            anchor_error = error
            if port is not None or dns_port is not None or held:
                # A redirect needs no private FIB, so restoring the FIB alone
                # would leave it sending traffic to a listener about to stop.
                # Nor does the block of the router's resolver.
                self.neutralize_sources()
        if record['fib'] is None:
            if anchor_error is not None:
                raise RoutingError('The routing anchor could not be cleared safely.') from None
            if port is not None or dns_port is not None:
                try:
                    states = self.command(
                        ['/sbin/pfctl', '-ss', '-vv'], limit=MAX_STATES
                    ).stdout.decode(errors='strict')
                    if port is not None:
                        self.kill_redirect_states(port, states)
                    if dns_port is not None:
                        self.kill_redirect_states(dns_port, states, DNS_PROTOCOLS)
                except (RoutingError, UnicodeError):
                    raise RoutingError('Owned firewall state cleanup will be retried.') from None
            record.pop('tcp_redirect_port', None)
            record.pop('dns_redirect_port', None)
            record.update(pending=False, fingerprint='')
            self.save(record)
            return self.status(record)
        state_error, collision_error = None, None
        try:
            self.check_firewall_ownership(record)
        except RoutingError as error:
            collision_error = error
        if collision_error is None:
            try:
                states = self.command(
                    ['/sbin/pfctl', '-ss', '-vv'], limit=MAX_STATES
                ).stdout.decode(errors='strict')
                owned = capture_states(states, record['fib'], self.TUN)
                if port is not None:
                    owned += redirect_states(states, port)
                if dns_port is not None:
                    for protocol in DNS_PROTOCOLS:
                        owned += redirect_states(states, dns_port, protocol)
                for identifier in dict.fromkeys(owned):
                    self.command(['/sbin/pfctl', '-k', 'id', '-k', identifier])
            except (RoutingError, UnicodeError) as error:
                state_error = error
        count = self.fib_count()
        if count is not None and record['fib'] >= count:
            # net.fibs does not survive a reboot, so a journaled table number
            # can fall outside the kernel's current range. A table the kernel
            # never created cannot hold routes: never query or rewrite it, and
            # release the number so the next start reserves a valid one.
            record['routes'].clear()
            record.pop('pending_route', None)
            record.pop('route_recovery_ambiguous', None)
            record['fib'] = None
        else:
            # Preserve ordinary routes, including the system default, for
            # surviving explicit gateway states. This private table can be
            # reused next start.
            system = self.routes(0)
            native = {key: route for key, route in system.items()
                      if route['interface'] != self.TUN}
            self.sync(record, native, strict=False, native=system)
        if (anchor_error is not None or state_error is not None
                or collision_error is not None):
            raise RoutingError('Owned firewall state cleanup will be retried.') from None
        record.pop('tcp_redirect_port', None)
        record.pop('dns_redirect_port', None)
        record.update(pending=False, fingerprint='')
        self.save(record)
        return self.status(record)

    def sources_available(self, record):
        """Whether capture withdrawn for lack of sources could select one now.

        None means capture is no longer wanted at all: the core is down or the
        routing inputs are off. This only evaluates the policy; it changes no
        route, anchor or state.
        """
        if not self.core_alive():
            return None
        inputs = self.routing_inputs()
        if inputs is None:
            return None
        settings, context, ipv6_enabled = inputs
        native = {key: route for key, route in self.routes(0).items()
                  if route['interface'] != self.TUN}
        _, interface_count, _ = self.policy(
            settings, context, native, {4, 6} if ipv6_enabled else {4},
            record['fib'] or 1)
        return interface_count > 0

    def enable(self, record, refresh=False, release=False):
        resume = refresh or record.get('resume') is True
        captured = record['active']
        if refresh and not record['active']:
            # Whoever replaces the core shuts the watchdog out, so a hold its
            # refresh finds was left by an updater that died before it could
            # arm the new core. One that disable() ended (until is 0) is
            # only waiting to be cleaned up.
            if record.get('resume') is True or (record.get('hold') or {}).get('until'):
                # Arming that fails must leave the next refresh the same task.
                record['resume'] = True
                return self.enable(record)
            if record['pending']:
                return self.disable(record)
            # An interface can gain its address after the core started, with
            # no WAN event to restart it, so a capture withdrawn for lack of
            # sources keeps looking instead of staying off until a restart.
            if record.get('awaiting_sources') is True:
                available = self.sources_available(record)
                if available is not False:
                    record.pop('awaiting_sources', None)
                    self.save(record)
                if available:
                    return self.enable(record)
            return self.status(record)
        record.pop('awaiting_sources', None)
        if not self.core_alive():
            if self.HOLD and captured and self.blocks_on_exit():
                # The core died before its watchdog looked: what the watchdog
                # would hold must not go out directly until it does.
                with contextlib.suppress(RoutingError, OSError, UnicodeError):
                    return self.hold(record)
            return self.withdraw(record)
        inputs = self.routing_inputs()
        if inputs is None:
            return self.disable(record)
        settings, context, ipv6_enabled = inputs
        interface = self.command(['/sbin/ifconfig', self.TUN]).stdout.decode(errors='strict')
        families = {4} if re.search(r'\binet\s+', interface) else set()
        if ipv6_enabled and re.search(r'\binet6\s+', interface):
            families.add(6)
        if not families:
            raise RoutingError('The proxy interface has no usable address family.')
        system = self.routes(0)
        native = {key: route for key, route in system.items()
                  if route['interface'] != self.TUN}
        self.allocate(record)
        redirect = self.redirect_target(settings) if 4 in families else None
        dns_redirect = self.dns_redirect_target(settings, redirect) if 4 in families else None
        content, interface_count, source_count = self.policy(
            settings, context, native, families, record['fib'], redirect, dns_redirect)
        # A redirect with no IPv4 source to take from generated no rule, and
        # neither is armed or journaled then.
        generated = [line for line in content.splitlines() if line.startswith(('rdr ', 'no rdr '))]
        if not any(' to !<%s_local> -> ' % self.PF_PREFIX in line for line in generated):
            redirect = None
        if not any(' to <%s_self> port 53 -> ' % self.PF_PREFIX in line for line in generated):
            dns_redirect = None
        held = record.get('hold')
        over = held is not None and (release or not held['dns'] or self.hold_expired(record))
        if held is not None and not over:
            # Until the manager releases the hold the router's resolver may
            # still answer on its own. A redirected query never meets these.
            content += self.router_dns_block(context, content)
        fingerprint = hashlib.sha256(
            json.dumps([content, native], sort_keys=True).encode()).hexdigest()
        desired = dict(native)
        for family in families:
            default = self.capture_default(family)
            desired[route_key(default)] = default
        if not interface_count:
            result = self.disable(record)
            record['awaiting_sources'] = True
            self.save(record)
            return result
        try:
            current_anchor, current_translation = self.anchor_rules()
            self.check_firewall_ownership(record)
        except RoutingError:
            # Do not trust a no-op refresh after another owner changed rules.
            try:
                self.withdraw(record)
            finally:
                record['resume'] = resume
                self.save(record)
            raise
        live = self.routes(record['fib'])
        intact = not self.foreign_routes(record, desired, live, system) and all(
            key in live and route_identity(route) == route_identity(live[key])
            for key, route in record['routes'].items())
        # A reload also replaces translation rules flushed or left behind
        # without our fingerprint changing, whichever redirect they belong to.
        loaded = sorted(translation_key(line) for line in current_translation.splitlines()
                        if line.strip())
        if (not refresh or fingerprint != record.get('fingerprint')
                or not current_anchor.strip() or not intact
                or loaded != sorted(translation_key(line) for line in generated)):
            # A crash at any later instruction must leave enough durable state
            # for refresh to finish or withdraw capture safely.
            previous = record.get('tcp_redirect_port')
            previous_dns = record.get('dns_redirect_port')
            record.update(active=False, pending=True, resume=resume,
                          interface_count=0, source_count=0)
            if redirect is not None:
                # Journal the port first so recovery can find its states.
                record['tcp_redirect_port'] = redirect
            if dns_redirect is not None:
                record['dns_redirect_port'] = dns_redirect
            self.save(record)
            try:
                self.sync(record, desired, native=system)
                self.check_firewall_ownership(record)
                self.anchor(content)
                self.check_firewall_ownership(record)
                if record.get('pending_route') is not None:
                    raise RoutingError('A private route mutation remains unsettled.')
                stale = [(port, protocols) for port, current, protocols in (
                    (previous, redirect, ('tcp',)), (previous_dns, dns_redirect, DNS_PROTOCOLS))
                    if port is not None and port != current]
                states = None
                if stale:
                    # A translated state outlives its rule; drop connections
                    # and queries still bound to a listener this policy no
                    # longer uses, so a withdrawn DNS redirect hands captured
                    # sources back to the router's resolver at once.
                    states = self.command(
                        ['/sbin/pfctl', '-ss', '-vv'], limit=MAX_STATES
                    ).stdout.decode(errors='strict')
                    for port, protocols in stale:
                        self.kill_redirect_states(port, states, protocols)
                if dns_redirect is not None:
                    # The reverse holds for queries the loaded redirect now
                    # takes: an untranslated state would keep them on the
                    # router's resolver.
                    self.drop_untranslated_dns(content, states)
                if self.HOLD and not captured:
                    record.pop('settling', None)
                    self.settle(record, content, SETTLE_BUDGET)
                if redirect is None:
                    record.pop('tcp_redirect_port', None)
                if dns_redirect is None:
                    record.pop('dns_redirect_port', None)
                record.update(active=True, pending=False, resume=False,
                              fingerprint=fingerprint,
                              interface_count=interface_count,
                              source_count=source_count)
                if over:
                    record.pop('hold')
                self.save(record)
            except (RoutingError, OSError, UnicodeError):
                with contextlib.suppress(RoutingError, OSError, UnicodeError):
                    self.withdraw(record)
                record['resume'] = resume
                with contextlib.suppress(RoutingError, OSError, UnicodeError):
                    self.save(record)
                raise
        elif over:
            record.pop('hold')
            self.save(record)
        if captured and 'settling' in record:
            if 0 < record['settling'] - self.clock() <= SETTLE_SECONDS:
                self.settle(record, content, SETTLE_REFRESH_BUDGET)
            else:
                record.pop('settling')
            self.save(record)
        return self.status(record)

    @staticmethod
    def status(record):
        result = {key: record.get(key, 0)
                  for key in ('active', 'pending', 'fib',
                              'interface_count', 'source_count',
                              'route_recovery_ambiguous')}
        for field in ('tcp_redirect_port', 'dns_redirect_port'):
            if field in record:
                result[field] = record[field]
        if 'hold' in record:
            result['held'] = True
        return result

    @contextlib.contextmanager
    def locked(self, blocking=True):
        """The ownership record under the routing lock; None when it is taken and this may not wait."""
        self.state.mkdir(parents=True, exist_ok=True)
        lockpath = self.path(self.ROUTING_LOCK)
        lockpath.parent.mkdir(parents=True, exist_ok=True)
        fd = os.open(lockpath, os.O_RDWR | os.O_CREAT | os.O_NOFOLLOW, 0o600)
        with os.fdopen(fd, 'a') as stream:
            info = os.fstat(stream.fileno())
            if (not stat.S_ISREG(info.st_mode) or info.st_uid != os.geteuid()
                    or stat.S_IMODE(info.st_mode) != 0o600):
                raise RoutingError('The routing lock has invalid ownership.')
            try:
                fcntl.flock(
                    stream,
                    fcntl.LOCK_EX | (0 if blocking else fcntl.LOCK_NB))
            except BlockingIOError:
                yield None
                return
            yield self.load()

    def execute(self, action):
        with self.locked(blocking=action != 'refresh') as record:
            if record is None:
                return {'busy': True}
            if action == 'status':
                return self.status(record)
            if action == 'disable':
                return self.disable(record)
            if action == 'release':
                return self.release(record)
            if action == 'renew':
                return self.renew(record)
            if action == 'hold':
                try:
                    return dict({'held': False}, **self.hold(record))
                except (RoutingError, OSError, UnicodeError):
                    # Half a hold is none: the caller goes on without one.
                    self.disable(record)
                    raise
            try:
                return self.enable(record, refresh=action == 'refresh')
            except (RoutingError, OSError, UnicodeError):
                self.withdraw_dns_redirect(record)
                raise
