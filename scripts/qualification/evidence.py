#!/usr/bin/env python3
"""Record qualification context and export a bounded, public-safe projection."""
import argparse
from collections import deque
import ctypes
from datetime import datetime, timezone
import hashlib
import ipaddress
import itertools
import json
import os
from pathlib import Path
import platform
import re
import subprocess
import sys

if __package__:
    from . import failure_details as lifecycle
else:  # evidence.py CLI or qualification test discovery
    import failure_details as lifecycle

ROOT = Path(__file__).resolve().parents[2]
MIB = 1024 * 1024
ARTIFACT_LIMIT = 24 * MIB
FILE_LIMIT = 2 * MIB
FILE_COUNT = 512
STAGE = r'(?:release-build|(?:default|full)-(?:build|vet|test)|race(?:-test)?|product-smoke|snell-interop)'
NAME = r'[A-Za-z0-9_.:@/+%\[\]=-]{1,400}'
STAMP = r'\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d(?:\.\d{1,12})?(?:Z|[+-]\d\d:\d\d)'
ENDPOINT = r'(?:127\.\d{1,3}\.\d{1,3}\.\d{1,3}|\[::1\]|192\.0\.2\.29|\[2001:db8::29\]):\d{1,5}'
GO_KEYS = ('GOVERSION', 'GOHOSTOS', 'GOHOSTARCH', 'GOOS', 'GOARCH', 'GOAMD64', 'CGO_ENABLED',
           'GOTOOLCHAIN', 'GOENV', 'GOFLAGS', 'GOTELEMETRY')
ACTIONS = ('start', 'run', 'pause', 'cont', 'pass', 'fail', 'skip', 'output', 'build-output', 'build-fail')


def timestamp():
    return datetime.now(timezone.utc).isoformat()


def json_bytes(value):
    return (json.dumps(value, indent=2, sort_keys=True) + '\n').encode('utf-8')


def sha256(data):
    return hashlib.sha256(data).hexdigest()


def save(path, value):
    path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    path.write_bytes(json_bytes(value))


def probe(args, env=None, limit=128 * 1024):
    try:
        result = subprocess.run(args, cwd=ROOT, env=env, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
                                timeout=5, check=True)
        if len(result.stdout) <= limit:
            return result.stdout.decode('utf-8', errors='replace').strip()
    except (subprocess.SubprocessError, OSError):
        return None


def read_small(path, limit=4096):
    try:
        with Path(path).open(encoding='ascii', errors='replace') as file:
            return file.read(limit).strip()
    except OSError:
        return None


def go_settings(env=None):
    env = os.environ if env is None else env
    value = json.loads(probe(['go', 'env', '-json', *GO_KEYS], env) or '{}')
    # GOENV may otherwise expose a user-specific path. Record the explicit
    # process settings used by the qualification commands.
    value['GOENV'] = 'off' if value.get('GOENV') == 'off' else 'default'
    value['GOMAXPROCS'] = env.get('GOMAXPROCS')
    return value


def resources():
    value = {'logical_cpus': os.cpu_count(), 'cpu_model': platform.processor() or None}
    if os.name == 'nt':
        # MEMORYSTATUSEX has two DWORDs followed by seven unsigned 64-bit fields.
        class MemoryStatus(ctypes.Structure):
            _fields_ = [('length', ctypes.c_uint32), ('load', ctypes.c_uint32), ('totals', ctypes.c_uint64 * 7)]
        memory = MemoryStatus(length=ctypes.sizeof(MemoryStatus))
        if ctypes.windll.kernel32.GlobalMemoryStatusEx(ctypes.byref(memory)):
            value.update(memory_bytes=memory.totals[0], available_memory_bytes=memory.totals[1])
        handles = ctypes.c_uint32()
        kernel = ctypes.windll.kernel32
        process = ctypes.c_void_p(-1)
        if kernel.GetProcessHandleCount(process, ctypes.byref(handles)):
            value['collector_handle_count'] = handles.value
        affinity, system_affinity = ctypes.c_size_t(), ctypes.c_size_t()
        if kernel.GetProcessAffinityMask(process, ctypes.byref(affinity), ctypes.byref(system_affinity)):
            value['available_cpus'] = bin(affinity.value).count('1')
        return value
    import resource
    affinity = getattr(os, 'sched_getaffinity', None)
    value['available_cpus'] = len(affinity(0)) if affinity else os.cpu_count()
    if platform.system() != 'Linux':
        # Development-host observations only. The OS/architecture fingerprint
        # remains Darwin/arm64; native Linux admission is checked separately.
        value['limits'] = {name: resource.getrlimit(getattr(resource, 'RLIMIT_' + name))
                           for name in ('NOFILE', 'NPROC', 'AS', 'MEMLOCK')}
        return value
    memory = read_small('/proc/meminfo') or ''
    for field, key in [('MemTotal', 'memory_bytes'), ('MemAvailable', 'available_memory_bytes')]:
        match = re.search(r'^' + field + r':\s+(\d+) kB', memory, re.M)
        if match:
            value[key] = int(match[1]) * 1024
    cpu = re.search(r'^model name\s*:\s*([^\n]+)', read_small('/proc/cpuinfo') or '', re.M)
    if cpu:
        value['cpu_model'] = cpu[1]
    value['load_average'] = list(os.getloadavg())
    value['limits'] = {name: resource.getrlimit(getattr(resource, 'RLIMIT_' + name))
                       for name in ('NOFILE', 'NPROC', 'AS', 'MEMLOCK')}
    value['collector_fd_count'] = len(list(Path('/proc/self/fd').iterdir()))
    value['cgroup_limits'] = {name: read_small('/sys/fs/cgroup/' + name)
                              for name in ('cpu.max', 'memory.max', 'pids.max')}
    return value


def namespace(env):
    if platform.system() != 'Linux':
        return {'private': False, 'kind': 'windows-host'}
    addresses = json.loads(probe(['ip', '-j', 'address', 'show', 'dev', 'lo'], env) or '[]')
    loopback = [record['local'] for interface in addresses for record in interface.get('addr_info', [])
                if test_endpoint(record.get('local', ''))]
    return {'private': env.get('SPLICORE_PRIVATE_NETNS') == '1', 'kind': 'linux-netns',
            'id': os.stat('/proc/self/ns/net').st_ino, 'loopback_mtu': read_small('/sys/class/net/lo/mtu'),
            'loopback_addresses': sorted(loopback),
            'kernel_fixtures': env.get('SPLICORE_PHASE36_KERNEL') == '1',
            'ephemeral_ports': read_small('/proc/sys/net/ipv4/ip_local_port_range'),
            'reserved_ports': read_small('/proc/sys/net/ipv4/ip_local_reserved_ports')}


def windows_port_ranges():
    ranges = {}
    for family, protocol, query in itertools.product(('ipv4', 'ipv6'), ('tcp', 'udp'),
                                                     ('dynamicport', 'excludedportrange')):
        output = probe(['netsh', 'interface', family, 'show', query, 'protocol=' + protocol])
        ranges[f'{family}/{protocol}/{query}'] = ([list(map(int, re.findall(r'\d+', line)))
                                                   for line in output.splitlines()[:128]
                                                   if re.fullmatch(r'\s*(?:[^\d:]+:\s*)?\d+(?:\s+\d+)?\s*\*?\s*', line)]
                                                  if output is not None else None)
    return ranges


def fingerprint(target, label, kind):
    names = ('REPOSITORY', 'EVENT_NAME', 'REF', 'RUN_ID', 'RUN_ATTEMPT', 'JOB', 'SHA')
    env = os.environ
    run = {name.lower(): env.get('GITHUB_' + name) for name in names}
    return {'schema': 1, 'kind': kind, 'target': target, 'recorded_at': timestamp(), 'run': run,
            'source': {'commit': probe(['git', 'rev-parse', 'HEAD']), 'tree': probe(['git', 'rev-parse', 'HEAD^{tree}'])},
            'runner': {'label': label, 'image_os': env.get('ImageOS'), 'image_version': env.get('ImageVersion'),
                       'os': platform.system(), 'architecture': platform.machine(), 'kernel': platform.release(),
                       'kernel_version': platform.version(), 'runner_arch': env.get('RUNNER_ARCH')},
            'go': go_settings(), 'resources': resources(), 'network': namespace(env),
            'windows_port_ranges': windows_port_ranges() if os.name == 'nt' else None}


def test_context(env):
    return {'go': go_settings(env), 'network': namespace(env)}


def test_endpoint(address):
    try:
        ip = ipaddress.ip_address(address)
    except ValueError:
        return False
    return ip.is_loopback or str(ip) in ('192.0.2.29', '2001:db8::29')


def local_sockets():
    if os.name == 'nt':
        output = probe(['netstat', '-ano'])
        if output is None:
            return None
        rows = []
        for line in output.splitlines():
            fields = line.split()
            if len(fields) >= 4 and fields[0] in ('TCP', 'UDP') and re.fullmatch(ENDPOINT, fields[1]) and fields[-1].isdigit():
                rows.append({'protocol': fields[0], 'local': fields[1], 'pid': int(fields[-1]),
                             'state': fields[3] if fields[0] == 'TCP' else 'BOUND'})
        return rows[:64]
    rows = []
    for name in ('tcp', 'tcp6', 'udp', 'udp6'):
        try:
            with Path('/proc/self/net', name).open(encoding='ascii') as table:
                next(table, None)
                for line in itertools.islice(table, 256):
                    _, local, _, state, queues, *_ = line.split()
                    addr, port = local.split(':')
                    raw = bytes.fromhex(addr)
                    if sys.byteorder == 'little':
                        raw = b''.join(raw[i:i + 4][::-1] for i in range(0, len(raw), 4))
                    ip = str(ipaddress.ip_address(raw))
                    if test_endpoint(ip):
                        tx, rx = (int(q, 16) for q in queues.split(':'))
                        rows.append({'protocol': name, 'local_address': ip, 'port': int(port, 16),
                                     'state': state, 'tx_queue': tx, 'rx_queue': rx})
        except OSError:
            continue
    return rows[:64]


def failure_snapshot(path, env, *, writer):
    try:
        writer(path, {'recorded_at': timestamp(), 'resources': resources(), 'network': namespace(env),
                      'local_sockets': local_sockets()})
    except Exception:
        # This snapshot is advisory and must preserve the command's exit status.
        print('Failure snapshot unavailable', flush=True)


def safe_output(line):
    """Keep known diagnostic fields. Unclassified text can contain fixture secrets."""
    if not isinstance(line, str) or lifecycle.FAMILY in line:
        return '[redacted]\n'
    line = line.strip()
    location = re.match(r'([\w.-]+\.go:\d+):\s*', line)
    prefix = location[0] if location else ''
    body = line[len(prefix):]
    if body in ('WARNING: DATA RACE', '==================', 'testing: race detected during execution of test',
                'FAIL', 'PASS', 'Start snell quic proxy server'):
        return prefix + body
    if re.fullmatch(r'(?:Read|Write|Previous read|Previous write) at 0x[0-9a-f]+ by goroutine \d+:', body):
        return body
    if re.fullmatch(r'Goroutine \d+ \((?:running|finished)\) created at:', body):
        return body
    frame = re.fullmatch(r'([\w./*()\[\]-]+)\(.*\)(?:\s*\+0x[0-9a-f]+)?', body)
    if frame:
        return frame[1] + '([arguments omitted])'
    source = re.fullmatch(r'.*[/\\]([\w.-]+\.go:\d+)(?: \+0x[0-9a-f]+)?', body)
    if source:
        return source[1]
    # Keep fixed fixture events and only the stable fields of older log formats.
    fields = [r'(?:xray_peer_start|peer_start) pid=\d+ address=(?:' + ENDPOINT + r'|pending)(?: handoff=(?:true|false) release_at=' + STAMP + r')? started_at=' + STAMP,
              r'peer_exit pid=\d+ exit_code=-?\d+ at=' + STAMP,
              r'peer_ready pid=\d+ (?:address=' + ENDPOINT + r'|assigned_port=\d{1,5}) at=' + STAMP,
              r'xray_peer_rebind network=(?:tcp|udp) address=' + ENDPOINT + r' at=' + STAMP,
              r'peer_rebind address=' + ENDPOINT + r' TCP=(?:true|false) UDP=(?:true|false)',
              r'peer_handoff at=' + STAMP + r' address=' + ENDPOINT + r' parent_TCP_and_UDP=released child_start=next no_start_retry=true',
              r'peer_listeners pid=\d+ address=' + ENDPOINT + r' TCP=SOCKS-sentinel-verified UDP=H3-marker-and-occupied actual_H3_payload=required-next']
    if any(re.fullmatch(pattern, body) for pattern in fields):
        return prefix + body
    owner = re.fullmatch(r'child_socket_owner pid=(\d+) socket=.{1,180} network=(tcp|udp) address=('
                         + ENDPOINT + r') at=(' + STAMP + r')', body)
    if owner:
        pid, protocol, address, at = owner.groups()
        return f'{prefix}child_socket_owner pid={pid} network={protocol} address={address} at={at}'
    missing_owner = re.fullmatch(r'child pid=(\d+) does not own (tcp|udp) listener at (' + ENDPOINT + ')', body)
    if missing_owner:
        return prefix + missing_owner[0]
    ready = re.search(r'\[Warning\] core: Xray (\d+\.\d+\.\d+) started\b', body)
    if ready:
        return f'Xray {ready[1]} started'
    if 'Start snell quic proxy server' in body:
        return 'Start snell quic proxy server'
    for marker in ('i/o timeout', 'context deadline exceeded', 'connection refused', 'connection reset by peer',
                   'address already in use', 'permission denied', 'test timed out', 'Xray rejected profile',
                   'external Xray startup timeout', 'official listener not ready', 'tcp_connect'):
        if marker in body:
            return prefix + marker
    return '[redacted]\n' if line else ''


DNS_FALLBACK_RESULT = r'(?:ok|timeout|socket_error|error) errno=\d{1,10}'
DNS_FALLBACK_FIELDS = (
    r'dns_fallback_stage stage=(?:tcp_bind|tcp_retry_close|tcp_ready|tcp_shutdown|tcp_serve|udp_bind|udp_ready|udp_shutdown|udp_serve|'
    r'underlay_begin|engine_start|lookup) port=\d{1,5} result=' + DNS_FALLBACK_RESULT,
    r'dns_fallback_reply network=(?:udp|tcp) id=\d{1,5} tc=(?:true|false) rcode=\d{1,4} answers=\d{1,5} result='
    + DNS_FALLBACK_RESULT,
    r'dns_fallback_answer addresses=\d{1,5} matched=(?:true|false)',
    r'dns_fallback_assertion check=(?:answer|counts|protection)',
    r'dns_fallback_counts udp=\d{1,9} tcp=\d{1,9} protection=\d{1,9} fallback=(?:unobserved|tcp_protect|matching_tcp_reply)',
)
HYSTERIA2_UDP_FIELDS = (
    r'hy2_udp_read user=[01] flow=[01] start_ms=[0-9]{1,6} read_ms=[0-9]{1,6} '
    r'udp_sessions=[0-2] upload=[0-9]{1,7} download=[0-9]{1,7} listener_drops=(?:unknown|[0-9]{1,10})',
)
SNELL_V5_ECHO = r'snell_v5_echo port=\d{1,5} received=\d{1,9} sent=\d{1,9}'
SNELL_V5_FIELDS = (
    r'snell_v5_flow id=(?:[1-9]|1[0-2]) udp_port=\d{1,5} echo_port=\d{1,5} written=\d{1,5} received=\d{1,5} '
    r'phase=(?:listen|write|read|payload|complete) timeout=(?:true|false) elapsed_ms=\d{1,8}',
    SNELL_V5_ECHO,
    r'snell_v5_peer pid=\d{1,10} exit_code=-?\d{1,10} cleanup_kill=(?:requested|already_done|error)',
)
PHASE20_COUNT = r'(?:0|[1-9]\d{0,8})'
PHASE20_ROUND = r'(?:[1-9]|1[0-9]|2[0-5])'
PHASE20_SCOPE = r'(?:stage=warmup round=0|stage=round round=' + PHASE20_ROUND + r')'
PHASE20_RESOURCES = (r'goroutines=' + PHASE20_COUNT + r' fds=' + PHASE20_COUNT +
                     r' listeners=' + PHASE20_COUNT + r' sessions=' + PHASE20_COUNT +
                     r' udp_workers=' + PHASE20_COUNT + r' fds_known=(?:true|false)'
                     r' status_known=(?:true|false) stack_complete=(?:true|false)')
# The snapshot uses a fixed-size buffer. Six digits suffice for captured headers
# and keep even the widest sample within the existing 512-byte output allowance.
PHASE20_SAMPLE_COUNT = r'(?:0|[1-9][0-9]{0,5})'
PHASE20_LIFECYCLE_FIELDS = (
    r'phase20_lifecycle stage=setup round=0 event=runtime_stop result=(?:ok|plan_error|apply_error)',
    r'phase20_lifecycle ' + PHASE20_SCOPE +
    r' event=runtime_(?:start|stop) result=(?:ok|plan_error|apply_error)',
    r'phase20_lifecycle ' + PHASE20_SCOPE + r' event=idle_wait result=(?:ok|error)',
    r'phase20_lifecycle stage=(?:baseline round=0|final round=25) event=sql_cleanup '
    r'result=(?:ok|timeout|incomplete) initial_watchers=' + PHASE20_SAMPLE_COUNT,
    r'phase20_lifecycle ' + PHASE20_SCOPE +
    r' event=running_sample result=observed stopped=false ' + PHASE20_RESOURCES,
    r'phase20_lifecycle ' + PHASE20_SCOPE +
    r' event=stopped_sample result=observed stopped=true ' + PHASE20_RESOURCES,
    r'phase20_lifecycle stage=warmup round=0 event=complete result=ok stopped=true ' + PHASE20_RESOURCES,
    r'phase20_lifecycle stage=warmup round=0 event=fd_category '
    r'(?:result=observed category=(?:socket|pipe|anon_inode|file|unknown) count=' + PHASE20_COUNT +
    r'|result=unavailable category=(?:socket|pipe|anon_inode|file|unknown) count=0)',
    r'phase20_lifecycle stage=round round=' + PHASE20_ROUND + r' event=resource_check result=ok',
    r'phase20_lifecycle stage=final round=25 event=resource_check result=observed '
    r'baseline_goroutines=' + PHASE20_COUNT + r' baseline_fds=' + PHASE20_COUNT +
    r' baseline_listeners=' + PHASE20_COUNT + r' baseline_sessions=' + PHASE20_COUNT +
    r' baseline_udp_workers=' + PHASE20_COUNT + r' baseline_fds_known=(?:true|false)'
    r' baseline_status_known=(?:true|false) baseline_stack_complete=(?:true|false)'
    r' final_goroutines=' + PHASE20_COUNT + r' final_fds=' + PHASE20_COUNT +
    r' final_listeners=' + PHASE20_COUNT + r' final_sessions=' + PHASE20_COUNT +
    r' final_udp_workers=' + PHASE20_COUNT + r' final_fds_known=(?:true|false)'
    r' final_status_known=(?:true|false) final_stack_complete=(?:true|false)',
    r'phase20_lifecycle stage=assertion round=25 event=failure result=fail check=goroutines '
    r'baseline=' + PHASE20_COUNT + r' actual=' + PHASE20_COUNT + r' limit=' + PHASE20_COUNT,
    r'phase20_lifecycle stage=assertion round=' + PHASE20_ROUND +
    r' event=failure result=fail check=(?:fds|sessions|udp_workers) '
    r'baseline=' + PHASE20_COUNT + r' actual=' + PHASE20_COUNT + r' limit=' + PHASE20_COUNT,
    r'phase20_lifecycle stage=assertion round=(?:0|' + PHASE20_ROUND +
    r') event=failure result=fail check=(?:idle|wrong_auth)',
    r'phase20_lifecycle stage=assertion round=25 event=failure result=fail '
    r'check=(?:status|account_count|account_stats|status_secret)',
    r'phase20_lifecycle stage=classification round=25 event=goroutine_snapshot result=observed '
    r'captured=' + PHASE20_COUNT + r' truncated=(?:true|false)',
    r'phase20_lifecycle stage=classification round=25 event=goroutine_category result=observed '
    r'category=(?:testing|sql|echo_accept|echo_connection|client_listener|client_udp|runtime_background|unknown) '
    r'count=' + PHASE20_COUNT,
    r'phase20_lifecycle stage=final round=25 event=assertion result=ok check=goroutines '
    r'baseline=' + PHASE20_COUNT + r' actual=' + PHASE20_COUNT + r' limit=' + PHASE20_COUNT,
    r'phase20_lifecycle stage=final round=25 event=complete result=ok',
)
PHASE20_SAMPLE_SCOPES = ('baseline round=0', 'stopped round=25', 'final round=25')
PHASE20_SAMPLE_NS = r'(?:0|[1-9][0-9]{0,12})'
PHASE20_SAMPLE_CATEGORIES = ('testing', 'sql_opener', 'sql_tx_wait', 'sql_rows_wait', 'echo_accept',
                             'echo_connection', 'client_listener', 'client_session', 'client_udp',
                             'runtime_background', 'unknown')
PHASE20_SAMPLE_FIELDS = re.compile(
    r'phase20_lifecycle stage=(?P<scope>' + '|'.join(PHASE20_SAMPLE_SCOPES) + r') '
    r'event=goroutine_sample result=observed num_before=[1-9][0-9]{0,8} num_after=[1-9][0-9]{0,8} '
    r'stack_begin_ns=(?P<begin>' + PHASE20_SAMPLE_NS + r') stack_end_ns=(?P<end>' + PHASE20_SAMPLE_NS + r') '
    r'captured=(?P<captured>' + PHASE20_SAMPLE_COUNT + r') truncated=(?P<truncated>true|false) '
    r'parse_complete=(?P<parse_complete>true|false)'
    + ''.join(f' {name}=(?P<{name}>{PHASE20_SAMPLE_COUNT})' for name in PHASE20_SAMPLE_CATEGORIES)
)
SENSITIVE_OBSERVATION = re.compile(
    r'(?:authorization|cookie|set-cookie|password|passwd|psk|private[_-]?key|secret|token|bearer|credential|api[_-]?key)\s*[:=]',
    re.IGNORECASE,
)


def phase20_goroutine_sample(body):
    match = PHASE20_SAMPLE_FIELDS.fullmatch(body)
    if not match:
        return None
    begin, end = int(match['begin']), int(match['end'])
    if begin > end or (match['truncated'] == 'true' and match['parse_complete'] == 'true'):
        return None
    if sum(int(match[name]) for name in PHASE20_SAMPLE_CATEGORIES) != int(match['captured']):
        return None
    return match['scope'], begin, end


def protocol_observation(event):
    if not isinstance(event, dict) or event.get('Action') != 'output':
        return ''
    package, test = event.get('Package'), event.get('Test')
    output = event.get('Output')
    if (not isinstance(test, str) or not isinstance(output, str) or lifecycle.target(package, test)
            or lifecycle.FAMILY in output
            or len(output) > 512 or len(output.encode('utf-8', errors='surrogatepass')) > 512):
        return ''
    if SENSITIVE_OBSERVATION.search(output):
        return ''
    if (package == 'github.com/ike-sh/Splicore/internal/splicore/networkruntime'
            and test == 'TestProtectedDNSUDPTruncationFallsBackToTCP'):
        source, fields = 'dns_fallback_test.go', DNS_FALLBACK_FIELDS
        line = output.strip()
        site = re.match(re.escape(source) + r':\d{1,6}: ', line)
    elif (package == 'github.com/ike-sh/Splicore/internal/splicore/engine/native'
          and test == 'TestOwnedHysteria2ParallelAuthAttributionAndDomainTargets'):
        if not output.isascii() or '\r' in output or not output.endswith('\n') or output.count('\n') != 1:
            return ''
        fields = HYSTERIA2_UDP_FIELDS
        line = output[:-1].removeprefix('    ')
        site = re.match(r'hysteria2_owned_test\.go:[1-9][0-9]{0,5}: ', line)
    elif (package == 'github.com/ike-sh/Splicore/internal/splicore/engine/native'
          and re.fullmatch(r'TestSnellV5SourceEndpointReuse/Official_(?:true|false)', test)):
        # Keep the deliberate collision separate from the healthy 12-flow runs.
        if not output.isascii() or not re.fullmatch(r'(?:    )?snell_v5_test\.go:[1-9][0-9]{0,5}: ' + SNELL_V5_ECHO + r'\n', output):
            return ''
        return output.strip()
    elif (package == 'github.com/ike-sh/Splicore/internal/splicore/engine/native'
          and re.fullmatch(r'TestSnellV5NativeAndOfficial/Official_(?:true|false)(?:/(?:127\.0\.0\.1|::1))?', test)):
        source, fields = 'snell_v5_test.go', SNELL_V5_FIELDS
        line = output.strip()
        site = re.match(re.escape(source) + r':\d{1,6}: ', line)
    elif (package == 'github.com/ike-sh/Splicore/internal/splicore/application'
          and test == 'TestPhase20ProxyLifetimeAuthRotation25'):
        if '\r' in output or not output.endswith('\n') or output.count('\n') != 1:
            return ''
        line = output[:-1]
        if line.startswith('    '):
            line = line[4:]
        elif line != line.lstrip(' '):
            return ''
        source, fields = 'proxy_interfaces_test.go', PHASE20_LIFECYCLE_FIELDS
        site = re.match(re.escape(source) + r':[1-9]\d{0,5}: ', line)
    else:
        return ''
    if site:
        body = line[site.end():]
        if any(re.fullmatch(pattern, body) for pattern in fields):
            return line
        if fields is PHASE20_LIFECYCLE_FIELDS and line.isascii() and phase20_goroutine_sample(body) is not None:
            return line
    return ''


def protocol_observations(path):
    """Preserve the selected fixture observations outside the general log tail."""
    scanned = 0
    lines = []
    # Only the near-count samples participate in this command-local sequence.
    next_sample = 0
    previous_end = 0
    limit = b'{"Evidence":"protocol observation scan reached its limit"}\n'
    with path.open('rb') as stream:
        for raw in stream:
            scanned += len(raw)
            if scanned > 64 * MIB or len(lines) >= 256:
                return b''.join(lines) + limit
            if not raw.startswith(b'{') or not any(marker in raw for marker in
                    (b'snell_v5_', b'dns_fallback_', b'hy2_udp_read ', b'phase20_lifecycle')):
                continue
            event = lifecycle.obj(raw)
            if not (observation := protocol_observation(event)):
                continue
            sample = phase20_goroutine_sample(observation.partition(': ')[2])
            if sample is not None:
                scope, begin, end = sample
                if (next_sample >= len(PHASE20_SAMPLE_SCOPES) or scope != PHASE20_SAMPLE_SCOPES[next_sample]
                        or begin < previous_end):
                    continue
                next_sample += 1
                previous_end = end
            lines.append((_project_event(event, include_phase20=True) + '\n').encode('utf-8'))
    return b''.join(lines)


def safe_event(line, include_phase20=False):
    return _project_event(lifecycle.obj(line), include_phase20)


def _project_event(event, include_phase20=False):
    if not isinstance(event, dict) or event.get('Action') not in ACTIONS:
        return ''
    action, package, test, output = (event.get(k) for k in ('Action', 'Package', 'Test', 'Output'))
    if any(k in event and type(event[k]) is not str for k in ('Package', 'Test', 'Output')):
        return ''
    trusted = lifecycle.target(package, test)
    # Never apply generic frame/filename/error regexes to this fixture. An old,
    # unknown or misplaced marker does not authorize copying its identity either.
    named = type(test) is str and (test == lifecycle.TEST or test.startswith(lifecycle.TEST + '/'))
    if named or (type(output) is str and lifecycle.FAMILY in output):
        result = {'Action': action}
        if trusted and lifecycle.go_envelope(event, action):
            result.update({k: event[k] for k in ('Package', 'Test', 'Time', 'Elapsed') if k in event})
        if action == 'output':
            result['Output'] = '[redacted]\n'
        return json.dumps(result, separators=(',', ':'))
    result = {'Action': event['Action']}
    for field in ('Package', 'Test', 'ImportPath', 'FailedBuild', 'Time'):
        if isinstance(event.get(field), str) and re.fullmatch(STAMP if field == 'Time' else NAME, event[field]):
            result[field] = event[field]
    if type(event.get('Elapsed')) in (int, float):
        result['Elapsed'] = event['Elapsed']
    if isinstance(event.get('Output'), str):
        observation = protocol_observation(event)
        if observation and ' phase20_lifecycle ' in observation and not include_phase20:
            observation = ''
        result['Output'] = (observation or '\n'.join(
            safe_output(part).rstrip('\n') for part in event['Output'].splitlines())) + '\n'
    return json.dumps(result, separators=(',', ':'))


def plain_file(path):
    # Windows directory junctions are reparse points but not all are symlinks.
    for entry in (path, *path.parents):
        metadata = entry.lstat()
        if entry.is_symlink() or getattr(metadata, 'st_file_attributes', 0) & 0x400:
            return False
    return path.is_file()


def projected_log(path):
    with path.open('rb') as stream:
        truncated = path.stat().st_size > 8 * MIB
        if truncated:
            stream.seek(-8 * MIB, os.SEEK_END)
            # Never treat the middle of a private JSON record as a plain stack frame.
            while (part := stream.readline(16 * 1024)) and not part.endswith(b'\n'):
                pass
        lines = deque()
        size = 0
        for raw in stream:
            try:
                text = raw.decode('utf-8')
            except UnicodeDecodeError:
                continue
            safe = safe_event(text) if text.lstrip().startswith('{') else safe_output(text)
            if not safe:
                continue
            data = (safe.rstrip('\n') + '\n').encode('utf-8')
            lines.append(data)
            size += len(data)
            while size > FILE_LIMIT - 64:
                size -= len(lines.popleft())
                truncated = True
        prefix = b'{"Evidence":"truncated; retained tail"}\n' if truncated else b''
        return prefix + b''.join(lines)


def failure_events(path, status):
    """Preserve the failing Go tests' events even if the general log loses its head."""
    def identities(key):
        values = status.get(key) if isinstance(status, dict) else None
        return {v for v in values if type(v) is str} if isinstance(values, list) else set()

    tests, packages = identities('failed_tests'), identities('failing_packages')
    selected = bytearray()
    consumed = 0
    truncated = b'{"Evidence":"failure event scan reached its limit"}\n'
    with path.open('rb') as stream:
        for raw in stream:
            consumed += len(raw)
            if consumed > 64 * MIB:
                return bytes(selected) + truncated
            if not raw.startswith(b'{'):
                continue
            event = lifecycle.obj(raw)
            if event is None:
                continue
            package, test = event.get('Package', ''), event.get('Test', '')
            if not isinstance(package, str) or not isinstance(test, str):
                continue
            if (event.get('Action') not in ('fail', 'build-fail')
                    and f'{package}/{test}' not in tests and (test or package not in packages)):
                continue
            if not (safe := _project_event(event)):
                continue
            data = (safe + '\n').encode('utf-8')
            if len(selected) + len(data) + len(truncated) > FILE_LIMIT:
                return bytes(selected) + truncated
            selected.extend(data)
    return bytes(selected)


def read_json(path):
    try:
        if plain_file(path) and path.stat().st_size <= FILE_LIMIT:
            value = json.loads(path.read_bytes())
            if isinstance(value, dict):
                return value
    except (OSError, ValueError):
        pass


def public_command(command):
    public = []
    for index, arg in enumerate(command):
        if index == 0 or (index == 1 and arg.endswith('.py')):
            arg = arg.replace('\\', '/').rsplit('/', 1)[-1]
        if index and command[index - 1] == '-o':
            arg = '${RELEASE_OUTPUT}/' + arg.replace('\\', '/').rsplit('/', 1)[-1]
        public.append(arg)
    return public


def stage_record(value):
    result = {key: value[key] for key in ('started_at', 'finished_at', 'exit_code', 'result', 'child_pid',
                                          'timeout_seconds', 'execution', 'test_counts', 'failed_tests',
                                          'failing_packages', 'behavior_policy', 'policy_result', 'policy_failed_tests') if key in value}
    result['command'] = public_command(value['command'])
    return result


def test_identities(tests):
    # Use the same identity boundary as Go JSON events, without log payloads.
    results = {name: action for name, action in tests.items()
               if name.startswith('github.com/ike-sh/Splicore/') and re.fullmatch(NAME, name)
               and action in ('pass', 'fail', 'skip')}
    return {'results': results, 'omitted': len(tests) - len(results)}


def peer_logs(root):
    for scope in ('vless-encryption-evidence', 'h3-evidence', 'wg-evidence', 'snell-evidence'):
        folder = root / scope
        if not folder.is_dir() or folder.is_symlink():
            continue
        for path in sorted(itertools.islice(itertools.chain(folder.glob('*/*'), folder.glob('*')), 2048)):
            if path.name in ('peer.log', 'official.log') or re.fullmatch(r'[\w.-]+\.peer\.log|official-[\w.-]+\.stderr', path.name):
                yield path
            elif re.fullmatch(r'[\w.-]+\.peer-exit\.json', path.name):
                yield path


def peer_identity(reference, compiler):
    pinned = read_json(reference / 'REFERENCE_MANIFEST.json') or {}
    sources = dict(xray=read_json(reference / 'xray/reference.json'), snell=pinned.get('snell'),
                   mihomo=pinned.get('mihomo'), sing_box=pinned.get('sing-box'),
                   wireguard=pinned.get('wireguard'), windows_race_toolchain=read_json(compiler / 'toolchain.json'))
    fields = {'version': r'v[\d.]+', 'binary_sha256': r'[a-f0-9]{64}', 'archive_sha256': r'[a-f0-9]{64}',
              'sha256': r'[a-f0-9]{64}', 'source': r'scripts/dev/wireguard-peer',
              'engine': r'golang\.zx2c4\.com/wireguard@v[\d.-]+[a-f0-9]+', 'status': r'NOT EXECUTED',
              'url': r'https://(?:github\.com/(?:XTLS/Xray-core|mstorsjo/llvm-mingw)/releases/download|dl\.nssurge\.com/snell)/[A-Za-z0-9/_.-]+'}
    return {name: {field: value[field] for field, pattern in fields.items()
                   if isinstance(value.get(field), str) and re.fullmatch(pattern, value[field])}
            for name, value in sources.items() if isinstance(value, dict)}


SNELL_CASE = r'(?:mihomo|sing-box|splicore)-v[456]--(?:mihomo|sing-box|splicore)-v[456]'
SNELL_OUTCOMES = ('PASS', 'FAIL', 'NOT_EXECUTED')
SNELL_PHASES = ('export-correct', 'manual-wrong', 'restart-correct', 'rotation-old', 'rotation-new',
                'native-correct', 'native-wrong')


SNELL_SETUP_STEPS = (
    'case_credentials', 'command_directories', 'backend_lease', 'wire_tap', 'core_initialize',
    'private_directory', 'bootstrap_write', 'key_init', 'core_spawn', 'core_ready', 'core_status',
    'managed_inbound', 'inbound_write', 'inbound_plan', 'plan_write', 'inbound_apply',
    'apply_json', 'binding_shape', 'backend_ready',
)
SNELL_CLEANUP_STEPS = ('core_cleanup', 'wire_tap_cleanup', 'port_rebind')
SNELL_STEPS = ('setup', 'export', 'application', 'stop_and_rebind', 'restore_start',
               'restore_listener', 'restore_export', 'restore_identity', 'rotation_apply') + SNELL_SETUP_STEPS + SNELL_CLEANUP_STEPS
SNELL_ERRORS = ('OSError', 'TimeoutError', 'PermissionError', 'FileNotFoundError',
                'ValueError', 'RuntimeError', 'KeyError', 'ConnectionRefusedError', 'SecurityStop',
                'CLICommandFailure', 'ProcessExitedBeforeReady', 'JSONDecodeError', 'FileExistsError',
                'NotADirectoryError', 'IsADirectoryError', 'ConnectionResetError', 'UnicodeDecodeError',
                'TypeError', 'AttributeError', 'IndexError', 'OverflowError')
SNELL_DIAG_REASONS = ('command_timeout', 'command_exit', 'process_exited_before_ready',
                      'timeout', 'os_error', 'operation_error')
SNELL_CLI_CODES = (
    'invalid', 'revision_conflict', 'not_found', 'duplicate', 'not_implemented',
    'unsupported_export', 'unsupported_engine_for_protocol', 'unsupported_policy_for_engine',
    'unsupported_engine_feature', 'port_conflict', 'unavailable', 'corrupt_state',
    'storage_integrity_unverified',
)
SNELL_TRACE_FUNCTIONS = (
    'run_case', 'run', 'ready', '__init__', 'managed', 'apply', 'cli', 'listen', 'put', 'wait_tcp',
    'start', 'close', 'cleanup', 'publish_process', 'graceful', 'check_rebind',
)


def snell_project_exception_chain(chain):
    if not isinstance(chain, list):
        return []
    result = []
    for item in chain[:4]:
        if not isinstance(item, dict):
            continue
        known = item.get('type')
        row = {'type': known if known in SNELL_ERRORS else 'other'}
        if item.get('reason') in SNELL_DIAG_REASONS:
            row['reason'] = item['reason']
        if item.get('cli_code') in SNELL_CLI_CODES:
            row['cli_code'] = item['cli_code']
        for slot in ('returncode', 'errno', 'winerror'):
            v = item.get(slot)
            if type(v) is int and -(1 << 31) <= v < 1 << 32:
                row[slot] = v
        if type(item.get('timed_out')) is bool:
            row['timed_out'] = item['timed_out']
        if isinstance(item.get('stack'), list):
            row['stack'] = [{'function': f['function'], 'line': f['line']} for f in item['stack'][:8]
                            if isinstance(f, dict) and f.get('function') in SNELL_TRACE_FUNCTIONS
                            and type(f.get('line')) is int and 0 < f['line'] <= 10000]
        result.append(row)
    return result


def snell_lifecycle_event(event, phase):
    kind = event.get('kind')
    if phase not in (*SNELL_PHASES, 'setup', 'final') or kind not in (
        'core_cleanup', 'core_not_alive_before_shutdown', 'checkpoint', 'stage_error', 'binding_stats',
        'setup_complete', 'cleanup_error',
    ):
        return None
    if (kind == 'setup_complete' and (phase != 'setup' or event.get('step') != 'backend_ready') or
            kind == 'cleanup_error' and (phase != 'final' or event.get('step') not in SNELL_CLEANUP_STEPS)):
        return None
    row = {'case': event['case'], 'phase': phase, 'kind': kind}

    def add_typed(source, fields, convert):
        if isinstance(source, dict):
            for key in fields:
                val = source.get(key)
                if convert(val):
                    row[key] = val

    if kind == 'core_cleanup':
        add_typed(event, ('pass_check',), lambda v: type(v) is bool)
        proc = event.get('process')
        add_typed(proc, ('started', 'already_exited', 'graceful_timeout', 'terminate', 'kill'), lambda v: type(v) is bool)
        value_is_code = lambda v: type(v) is int and -(1 << 31) <= v < 1 << 32
        add_typed(proc, ('graceful_cli_exit', 'returncode'), value_is_code)
        rebind = event.get('port_rebind')
        add_typed(rebind, ('rebound',), lambda v: type(v) is bool)
        add_typed(rebind, ('errno', 'winerror'), value_is_code)
    elif kind in ('checkpoint', 'stage_error', 'setup_complete', 'cleanup_error'):
        if event.get('step') in SNELL_STEPS:
            row['step'] = event['step']
        error = event.get('error')
        if isinstance(error, dict) and error.get('type') in SNELL_ERRORS:
            row['error_type'] = error['type']
        if (kind == 'stage_error' and phase == 'setup') or kind == 'cleanup_error':
            if phase == 'setup' and event.get('last_completed') in SNELL_SETUP_STEPS:
                row['last_completed'] = event['last_completed']
            if chain := snell_project_exception_chain(event.get('diagnostics')):
                row['diagnostics'] = chain
    elif kind == 'binding_stats':
        add_typed(event, ('idle',), lambda v: type(v) is bool)
        if isinstance(event.get('delta'), dict) and type(event['delta'].get('pass')) is bool:
            row['binding_delta_pass'] = event['delta']['pass']
    return row


def snell_matrix(folder):
    summary = read_json(folder / 'summary.json') or {}
    raw = folder / 'results.jsonl'
    if not raw.is_file() or not plain_file(raw):
        return None
    cases = {}
    case_data = summary.get('cases')
    for name, values in (case_data.items() if isinstance(case_data, dict) else ()):
        if re.fullmatch(SNELL_CASE, name) and isinstance(values, dict):
            cases[name] = {k: values[k] for k in SNELL_OUTCOMES if type(values.get(k)) is int and 0 <= values[k] <= 30}
            if type(values.get('checks_pass')) is bool:
                cases[name]['checks_pass'] = values['checks_pass']
    rows, lifecycle = [], []
    with raw.open('rb') as stream:
        # Qualification has exactly 252 payload outcomes; bound failure processing too.
        for _ in range(512):
            data = stream.readline(32769)
            if not data or len(data) > 32768:
                break
            try:
                event = json.loads(data)
            except ValueError:
                continue
            if not isinstance(event, dict) or not re.fullmatch(SNELL_CASE, str(event.get('case', ''))):
                continue
            phase, outcome = event.get('phase'), event.get('outcome')
            kind, addr = event.get('transport'), event.get('address_kind')
            if len(lifecycle) < 128 and (observation := snell_lifecycle_event(event, phase)) is not None:
                lifecycle.append(observation)
            if phase not in SNELL_PHASES or outcome not in SNELL_OUTCOMES or kind not in ('tcp', 'udp') or addr not in ('ipv4', 'ipv6', 'domain'):
                continue
            row = {'case': event['case'], 'phase': phase, 'outcome': outcome, 'transport': kind, 'address_kind': addr}
            for name in ('request_sha256', 'expected_reply_sha256'):
                val = event.get(name)
                if isinstance(val, str) and re.fullmatch(r'[a-f0-9]{64}', val):
                    row[name] = val
            trace = event.get('trace')
            if isinstance(trace, dict) and type(trace.get('response_bytes')) is int and 0 <= trace['response_bytes'] <= 65535:
                row['response_bytes'] = trace['response_bytes']
                val = trace.get('response_sha256')
                if isinstance(val, str) and re.fullmatch(r'[a-f0-9]{64}', val):
                    row['response_sha256'] = val
            for name in ('target_threads_joined', 'processes_alive'):
                if type(event.get(name)) is bool:
                    row[name] = event[name]
            if type(event.get('target_ingress')) is int and 0 <= event['target_ingress'] <= 65535:
                row['target_ingress'] = event['target_ingress']
            checks = event.get('checks')
            if outcome == 'FAIL' and isinstance(checks, dict):
                allowed = ('reply_matched', 'target_request', 'target_reply', 'wire_c2s', 'wire_s2c', 'wire_bidirectional')
                flags = {name: checks[name] for name in allowed if type(checks.get(name)) is bool}
                if flags:
                    row['checks'] = flags
            # Never serialize diagnostic strings, command/config content, or raw wire data.
            rows.append(row)
    return {'schema': 1, 'passed': summary.get('passed') is True, 'cases': cases, 'trials': rows, 'lifecycle': lifecycle}


def performance_summary(path):
    source = read_json(path)
    if source is None:
        return None
    metrics = ('connections', 'tcp_goodput_mbps', 'udp_sent', 'udp_received', 'udp_loss_percent',
               'udp_goodput_mbps', 'peak_rss_bytes', 'peak_goroutines', 'peak_os_resources')
    profiles = json.loads((ROOT / 'scripts/performance/profiles.json').read_bytes())['profiles']['ci']
    scenarios = {row['name'] for row in profiles}
    runs = {}
    for name, run in source.get('runs', {}).items():
        if not re.fullmatch(r'\d{5}-clean', name):
            continue
        runs[name] = {'exit_code': run['exit_code'], 'elapsed_seconds': run['elapsed_seconds'], 'results': {
            scenario: {key: row[key] for key in metrics if type(row.get(key)) in (int, float)}
            for scenario, row in run['results'].items() if scenario in scenarios}}
    return {'classification': source['classification'], 'failed_runs': source['failed_runs'], 'runs': runs}


def export(private, public, target, label, kind):
    if private == public or private in public.parents or public in private.parents:
        raise ValueError('Public and private evidence directories must be disjoint')
    public.mkdir(parents=True, exist_ok=False)
    manifest = {'schema': 1, 'files': {}, 'limits': {'total_bytes': ARTIFACT_LIMIT, 'file_bytes': FILE_LIMIT,
                                                   'file_count': FILE_COUNT}, 'omitted_by_limits': 0}
    used = 0

    def add(name, data):
        nonlocal used
        # Reserve the full per-file allowance for the final SHA256 inventory.
        if len(data) > FILE_LIMIT or used + len(data) > ARTIFACT_LIMIT - FILE_LIMIT or len(manifest['files']) >= FILE_COUNT - 1:
            manifest['omitted_by_limits'] += 1
            return
        path = public / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(data)
        manifest['files'][name] = {'bytes': len(data), 'sha256': sha256(data)}
        used += len(data)

    reference = private / 'reference'
    runner_file = private / 'runner.json'
    runner = read_json(runner_file) or fingerprint(target, label, kind)
    runner['reference'] = peer_identity(reference, private / 'compiler')
    stages = {}
    indexes = {}
    for path in sorted((private / 'raw').glob('*.json')):
        if re.fullmatch(STAGE, path.stem):
            value = read_json(path)
            if value is not None:
                status = stage_record(value)
                stages[path.stem] = status
                add('commands/' + path.name, json_bytes(status))
                if isinstance(value.get('tests'), dict) and value['tests']:
                    indexes[path.stem] = test_identities(value['tests'])
    runner['test_commands'] = {name: {key: value[key] for key in ('command', 'timeout_seconds', 'execution')}
                               for name, value in stages.items() if '-test' in name or name == 'race'}
    runner['fingerprint_sha256'] = sha256(json_bytes(runner))
    add('fingerprint.json', json_bytes(runner))

    for name, status in stages.items():
        if status['result'] == 'PASS' and status.get('policy_result') != 'FAIL':
            continue
        path = private / 'raw' / (name + '.stdout')
        if path.is_file() and plain_file(path):
            if name in lifecycle.STAGES and name in indexes:
                details = lifecycle.failure_details(path, dict(status, tests=indexes[name]['results']))
                if details:
                    add(f'commands/{name}.failure-details.jsonl', details)
            if events := failure_events(path, status):
                add('commands/' + name + '.failures.jsonl', events)
    for name, index in indexes.items():
        add(f'commands/{name}.test-identities.json', json_bytes(index))
        path = private / 'raw' / (name + '.stdout')
        if path.is_file() and plain_file(path) and (observations := protocol_observations(path)):
            add(f'commands/{name}.protocol-observations.jsonl', observations)
    for path in sorted((private / 'raw').glob('*')):
        if not re.fullmatch(STAGE + r'\.(?:stdout|stderr|failure\.json)', path.name) or not plain_file(path):
            continue
        if path.suffix == '.json':
            if (value := read_json(path)) is not None:
                add('commands/' + path.name, json_bytes(value))
        else:
            add('commands/' + path.name, projected_log(path))
    for path in peer_logs(reference):
        if len(manifest['files']) >= FILE_COUNT - 2:
            manifest['omitted_by_limits'] += 1
            break
        if not plain_file(path):
            continue
        key = 'peers/' + path.relative_to(reference).as_posix()
        if path.suffix == '.json':
            if (value := read_json(path)) is not None:
                fields = ('exit_code', 'exited_before_cleanup', 'cleanup_kill_requested')
                add(key, json_bytes({field: value[field] for field in fields if type(value.get(field)) in (bool, int)}))
        else:
            add(key, projected_log(path))
    if kind == 'release' and (matrix := snell_matrix(private / 'raw/snell-interop-matrix')) is not None:
        add('snell-interop-matrix.json', json_bytes(matrix))
    summary_file = private / 'raw/summary.json'
    if summary_file.is_file() and (value := read_json(summary_file)) is not None:
        fields = ('classification', 'target', 'power_loss', 'native_startup', 'native_traffic', 'native_full_qualification')
        add('native-summary.json', json_bytes({key: value[key] for key in fields if key in value}))
    if kind == 'performance' and (value := performance_summary(private / 'performance/summary.json')) is not None:
        add('performance-summary.json', json_bytes(value))
    manifest.update(source=runner['source'], run=runner['run'], target=target, kind=kind)
    save(public / 'SHA256_MANIFEST.json', manifest)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('action', choices=('fingerprint', 'export'))
    parser.add_argument('--private', required=True, type=Path)
    parser.add_argument('--public', type=Path)
    parser.add_argument('--target', required=True)
    parser.add_argument('--label', required=True)
    parser.add_argument('--kind', default='release',
                        choices=('release', 'windows-race', 'performance', 'product-smoke'))
    args = parser.parse_args()
    if args.action == 'fingerprint':
        save(args.private.resolve() / 'runner.json', fingerprint(args.target, args.label, args.kind))
    else:
        if args.public is None:
            parser.error('--public is required for export')
        export(args.private.resolve(), args.public.resolve(), args.target, args.label, args.kind)


if __name__ == '__main__':
    main()
