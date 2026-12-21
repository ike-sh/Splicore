"""Project the test-owned Mieru lifecycle transcript, never arbitrary Go output."""
from datetime import datetime, timezone
import json
import re

PACKAGE = 'github.com/ike-sh/Splicore/protocol/mieru/backend'
TEST = 'TestMieruNativeMultiInboundLifecycle10x'
PREFIX = 'mieru_lifecycle_v2'
FAMILY = 'mieru_lifecycle_'
STAGES = ('default-test', 'full-test', 'race', 'race-test')
LEAVES = {f'{TEST}/{cycle}/{transport}': (cycle, transport)
          for cycle in range(10) for transport in ('tcp', 'udp')}
LINE_BYTES = 16 << 10
OUTPUT_BYTES = 1 << 20
SDK_MAX = 1_000_000
US_MAX = 3_600_000_000
MS_MAX = 253_402_300_799_999
SITE = re.compile(r'    mieru_lifecycle_observation_test\.go:[1-9][0-9]{0,5}: '
                  + PREFIX + r' (\{[^\r\n]*\})\n', re.ASCII)
PRIVATE_PREFIX = 'mieru_lifecycle_private'
CYCLES = {f'{TEST}/{cycle}' for cycle in range(10)}


def target(package, test):
    return package == PACKAGE and type(test) is str and (test == TEST or test in CYCLES or test in LEAVES)


STAMP = re.compile(r'[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}'
                   r'(?:\.[0-9]{1,9})?(?:Z|[+-][0-9]{2}:[0-9]{2})')
BASE = {'cycle', 'transport', 'stage', 'op', 'error'}
CLOSE = {'start_unix_ms', 'end_unix_ms', 'elapsed_us', 'remaining_before_us', 'remaining_after_us', 'done_before', 'done_after',
         'closers_before', 'closers_after', 'workers'}
SDK = {'sdk_goroutines', 'baseline', 'final', 'stack_truncated'}
IO_ERRORS = ('deadline', 'canceled', 'timeout', 'closed', 'eof', 'unexpected_eof', 'short_write', 'other')
ACTUAL_ERRORS = (*IO_ERRORS, 'unavailable', 'port_conflict')
MAIN = ('setup', 'start_a', 'start_b', 'clients', *('flow',)*16, 'large', 'close_a', 'survivor',
        'close_b', 'stats_a', 'stats_b', 'active', 'redaction')


def unique(pairs):
    obj = dict(pairs)
    if len(obj) != len(pairs):
        raise ValueError('duplicate field')
    return obj


def invalid_constant(_):
    raise ValueError('non-finite number')


def obj(text):
    if type(text) not in (str, bytes):
        return None
    try:
        if type(text) is bytes:
            text = text.decode('utf-8')  # json.loads(bytes) silently accepts UTF-16/32
        value = json.loads(text, object_pairs_hook=unique, parse_constant=invalid_constant)
    except (ValueError, RecursionError):
        return None
    return value if type(value) is dict else None


def integer(value, low, high):
    return type(value) is int and low <= value <= high


def snapshot(v, stage):
    fields = {'sample_point', 'sample_unix_ms', 'goroutines', 'sdk_goroutines', 'stack_truncated'}
    for side in ('a', 'b'):
        counts = {k + '_' + side: limit for k, limit in (
            ('active', SDK_MAX), ('sessions', SDK_MAX), ('upload', (1 << 63) - 1), ('download', (1 << 63) - 1))}
        if type(v) is not dict or not all(integer(v.get(k), -1, limit) for k, limit in counts.items()):
            return False
        if len({v[k] == -1 for k in counts}) != 1:  # no handle means *all* its counters are unavailable
            return False
        fields.update(counts)
    if stage in ('close_a', 'close_b', 'cleanup_a', 'cleanup_b'):
        fields.add('joiner')
        if v.get('joiner') not in ('unproven', 'sdk_stop', 'workers_wait'):
            return False
    return (v.keys() == fields and v['sample_point'] == ('cleanup_return' if stage.startswith('cleanup_') else 'body_end')
            and integer(v['sample_unix_ms'], 0, MS_MAX) and type(v['stack_truncated']) is bool
            and all(integer(v[k], 0, SDK_MAX) for k in ('goroutines', 'sdk_goroutines')))


def cause(v):
    return (type(v) is dict and v.keys() == {'net_op', 'net_network', 'net_error', 'net_timeout', 'syscall', 'errno'}
            and v['net_op'] in ('none', 'dial', 'read', 'write', 'listen', 'accept', 'close', 'set', 'other')
            and v['net_network'] in ('none', 'tcp', 'tcp4', 'tcp6', 'udp', 'udp4', 'udp6', 'other')
            and type(v['net_error']) is bool and type(v['net_timeout']) is bool
            and (v['net_op'] == 'none') == (v['net_network'] == 'none')
            and (v['net_op'] == 'none' or v['net_error']) and (not v['net_timeout'] or v['net_error'])
            and integer(v['errno'], 0, (1 << 32) - 1)
            and v['syscall'] in ('none', 'accept', 'acceptex', 'bind', 'connect', 'connectex', 'getsockopt',
                                 'setsockopt', 'listen', 'read', 'write', 'recvfrom', 'sendto', 'socket', 'shutdown',
                                 'wsarecv', 'wsasend', 'wsarecvfrom', 'wsasendto', 'other'))


def observation(test, output):
    if type(test) is not str or type(output) is not str or len(output) > 1152 or not output.isascii():
        return None
    site = SITE.fullmatch(output)
    if (not site or len(site[1]) > 1024 or not (v := obj(site[1])) or not BASE <= v.keys()
            or not all(type(v[k]) is str for k in ('stage', 'transport', 'op', 'error'))):
        return None
    # No raw output is public. Check the exact key set, even for nested values.
    stage, op, err = v['stage'], v['op'], v['error']
    fields = BASE.copy()
    if err != 'none':
        fields.add('failure_unix_ms')
        if not integer(v.get('failure_unix_ms'), 0, MS_MAX):
            return None
        if test != TEST:
            fields.add('snapshot')
            if not snapshot(v.get('snapshot'), stage):
                return None
        if err not in ('assertion', 'helper_failed', 'mismatch'):
            fields.add('cause')
            if not cause(v.get('cause')):
                return None
    if test == TEST:
        fields.update(SDK)
        if (not integer(v['cycle'], -1, -1) or v['transport'] != 'none' or stage != 'sdk_leak' or op != 'none'
                or err not in ('none', 'assertion') or not all(integer(v.get(k), 0, SDK_MAX)
                                                              for k in ('sdk_goroutines', 'baseline', 'final'))
                or type(v.get('stack_truncated')) is not bool or (err == 'assertion') != (v['sdk_goroutines'] != 0)):
            return None
    else:
        if test not in LEAVES or not integer(v['cycle'], 0, 9) or (v['cycle'], v['transport']) != LEAVES[test]:
            return None
        if stage == 'setup' and op == 'none':
            errors = ('none', 'helper_failed')
        elif stage == 'setup' and op == 'listen_packet':
            errors = ACTUAL_ERRORS
        elif stage == 'clients' and op == 'none':
            errors = ('none',)
        elif ((stage == 'clients' and op in ('store', 'start')) or (stage == 'cleanup_client' and op == 'stop')):
            fields.add('index')
            if not integer(v.get('index'), 0, 3):
                return None
            errors = ('none', *ACTUAL_ERRORS) if stage == 'cleanup_client' else ACTUAL_ERRORS
        elif stage in ('start_a', 'start_b') and op == 'none':
            errors = ('none', 'unavailable', 'port_conflict', 'other')
        elif stage in ('flow', 'large', 'survivor'):
            fields.update(('dst_network', 'elapsed_us', 'io_op'))
            dst = 'tcp'
            if stage == 'flow':
                fields.add('index')
                if not integer(v.get('index'), 0, 15):
                    return None
                dst = 'udp' if v['index'] % 2 else 'tcp'
            io_op = {'none': 'none', 'dial': 'dial_context', 'read': 'read_full' if dst == 'tcp' else 'read_from',
                     'write': 'write' if dst == 'tcp' else 'write_to', 'payload': 'payload'}.get(op)
            if not io_op or v.get('dst_network') != dst or v.get('io_op') != io_op or not integer(v.get('elapsed_us'), 0, US_MAX):
                return None
            errors = ('none',) if op == 'none' else ('mismatch',) if op == 'payload' else IO_ERRORS
        elif stage in ('close_a', 'close_b', 'cleanup_b', 'cleanup_a') and op == 'none':
            fields.update(CLOSE)
            errors = ('none', 'unavailable')
            if (not all(integer(v.get(k), 0, MS_MAX) for k in ('start_unix_ms', 'end_unix_ms'))
                    or (err != 'none' and v['failure_unix_ms'] != v['end_unix_ms'])
                    or not all(integer(v.get(k), -US_MAX, US_MAX) for k in ('remaining_before_us', 'remaining_after_us'))
                    or not integer(v.get('elapsed_us'), 0, US_MAX)
                    or not all(integer(v.get(k), 0, SDK_MAX) for k in ('closers_before', 'closers_after'))
                    or not all(type(v.get(k)) is bool for k in ('done_before', 'done_after'))
                    or (v['done_before'] and not v['done_after']) or v['remaining_after_us'] > v['remaining_before_us']
                    or v.get('workers') != ('joined' if v['done_after'] else 'unproven')
                    or (err == 'none' and not v['done_after'])
                    or (err != 'none' and (v['done_after'] or v['snapshot']['stack_truncated'])
                        and v['snapshot']['joiner'] != 'unproven')):
                return None
        elif stage in ('stats_a', 'stats_b', 'active', 'redaction') and op == 'none':
            errors = ('none', 'assertion')
        else:
            return None
        if err not in errors:
            return None
    # Go json.Marshal emits compact JSON with no escapes in any allowed value.
    if v.keys() != fields or json.dumps(v, separators=(',', ':')) != site[1]:
        return None
    return v


def complete(test, rows):
    """Validate an entire invocation, including early fatal and LIFO cleanup paths."""
    if not rows or not any(r['error'] != 'none' for r in rows):
        # A parent fail propagates descendant failures. All-success rows on a
        # failed leaf don't identify its failure either (e.g. an unseen cleanup).
        return False
    if test == TEST:
        return len(rows) == 1  # only sdk_leak is legal at the top-level identity
    stages = [r['stage'] for r in rows]
    n = next((i for i, s in enumerate(stages) if s.startswith('cleanup_')), len(rows))
    main = rows[:n]
    names = tuple(stages[:n])
    if not names or names != MAIN[:n]:
        return False
    flows = [r for r in main if r['stage'] == 'flow']
    if flows and [r['index'] for r in flows] != list(range(16)):
        return False
    # An error ends the main path. In the concurrent batch all sixteen outcomes
    # are joined and reported, even if several fail. Never infer unexecuted stages.
    for r in main:
        if r['error'] != 'none' and r['stage'] != names[-1]:
            return False
    if n != len(MAIN) and not any(r['error'] != 'none' for r in main):
        return False
    registered = []
    for r in main:
        if r['stage'] in ('start_a', 'start_b'):
            side = r['stage'][-1]
            # Compile failure precedes both assignment and cleanup registration;
            # start/health failure follows both. Use the body-end observation.
            if r['error'] == 'none' or r['snapshot']['active_' + side] != -1:
                registered.append(('cleanup_' + side, None))
        elif r['stage'] == 'clients':
            count = 4 if r['error'] == 'none' else r['index']
            registered.extend(('cleanup_client', i) for i in range(count))
    handles = set()
    for r in rows:
        if r['stage'] in ('start_a', 'start_b'):
            side = r['stage'][-1]
            if r['error'] == 'none' or r['snapshot']['active_' + side] != -1:
                handles.add(side)
        if 'snapshot' in r and {s for s in ('a', 'b') if r['snapshot']['active_' + s] >= 0} != handles:
            return False
    return [(r['stage'], r.get('index')) for r in rows[n:]] == registered[::-1]


def stamp_ms(text):
    if type(text) is not str or not STAMP.fullmatch(text):
        return None
    try:
        if text[-1] != 'Z' and int(text[-2:]) >= 60:
            return None
        text = re.sub(r'\.([0-9]+)', lambda m: '.' + m[1][:6].ljust(6, '0'), text)
        value = datetime.fromisoformat(text.replace('Z', '+00:00'))
        delta = value - datetime(1970, 1, 1, tzinfo=timezone.utc)
        return (delta.days * 86400 + delta.seconds) * 1000 + delta.microseconds // 1000
    except (ValueError, OverflowError):
        return None


def consistent_times(rows, status, terminal_ms):
    # test2json timestamps come from the converter. In particular, buffered
    # output can arrive after the underlying work: do not use run as a lower bound.
    start, finish = (stamp_ms(status.get(k)) for k in ('started_at', 'finished_at'))
    if any(k in status and v is None for k, v in (('started_at', start), ('finished_at', finish))):
        return False
    upper = min(v for v in (finish, terminal_ms, MS_MAX) if v is not None)
    lower = start if start is not None else 0
    if lower > upper:
        return False
    previous_close_end = None
    previous_remaining = None
    body_sample = None
    for r in rows:
        times = [r['failure_unix_ms']] if 'failure_unix_ms' in r else []
        if 'snapshot' in r:
            snap = r['snapshot']
            times.append(snap['sample_unix_ms'])
            if times[0] > times[-1]:
                return False
            if snap['sample_point'] == 'body_end':
                if body_sample is not None and snap != body_sample:
                    return False
                body_sample = snap  # concurrent flow errors share one delayed body sample
        if 'start_unix_ms' in r:
            begin, end = r['start_unix_ms'], r['end_unix_ms']
            times.extend((begin, end))
            before, after = r['remaining_before_us'], r['remaining_after_us']
            elapsed = r['elapsed_us']
            if (begin > end or (previous_close_end is not None and begin < previous_close_end)
                    or (max(abs(before), abs(after), elapsed) < US_MAX and abs(before - after - elapsed) > 2)
                    or (r['stage'] == 'close_b' and previous_remaining is not None and before > previous_remaining)):
                return False
            previous_close_end, previous_remaining = end, after
        if any(not lower <= t <= upper for t in times):
            return False
    return True


def go_envelope(event, action):
    if (type(event) is not dict or event.get('Action') != action or not {'Action', 'Package', 'Test'} <= event.keys()
            or not target(event['Package'], event['Test'])):
        return False
    fields = {'Time', 'Action', 'Package', 'Test'}
    if 'Time' in event and stamp_ms(event['Time']) is None:
        return False
    if action == 'output':
        if type(event.get('Output')) is not str:
            return False
        fields.add('Output')
    elif action in ('fail', 'pass', 'skip'):
        fields.add('Elapsed')
        v = event.get('Elapsed', 0)
        if type(v) not in (int, float) or not 0 <= v <= 86400:
            return False
    return event.keys() <= fields


def failure_details(path, status):
    """Return a bounded JSONL projection or no bytes, never modify raw evidence.

    Bind both source metadata representations AND one raw run..fail span. Do
    not use a parent failure, a joined package/test string in raw, a stage tail,
    or a partial/ambiguous invocation as a substitute for that span.
    """
    if type(status) is not dict:
        return b''
    failed, tests = status.get('failed_tests'), status.get('tests')
    if (status.get('result') not in ('FAIL', 'TIMEOUT') or type(status.get('exit_code')) is not int or status['exit_code'] == 0
            or type(failed) is not list or type(tests) is not dict):
        return b''
    wanted = [t for t in (TEST, *LEAVES) if failed.count(PACKAGE + '/' + t) == 1 and tests.get(PACKAGE + '/' + t) == 'fail']
    if not wanted:
        return b''
    states = dict.fromkeys(wanted, 'before')
    rows = {t: {} for t in wanted}
    duplicate = {t: set() for t in wanted}
    tainted = set()
    terminals = {}
    # Always traverse to EOF. A large unrelated package must not hide the one
    # failure. Drain oversized physical lines as units, never parse their suffix.
    needle = TEST.encode('ascii')
    with path.open('rb') as stream:
        while raw := stream.readline(LINE_BYTES + 1):
            if len(raw) > LINE_BYTES:
                while raw and not raw.endswith(b'\n'):
                    raw = stream.readline(LINE_BYTES)
                continue
            if (not raw.startswith(b'{') or not raw.endswith(b'\n') or (needle not in raw and b'\\u' not in raw)
                    or not (event := obj(raw)) or event.get('Package') != PACKAGE):
                continue
            t, a = event.get('Test'), event.get('Action')
            if type(t) is not str or t not in states or a not in ('run', 'fail', 'pass', 'skip', 'output'):
                continue
            output = event.get('Output')
            candidate = type(output) is str and re.match(r'    mieru_lifecycle_observation_test\.go:[0-9]+: (?:mieru_lifecycle_v|Mieru observation unavailable)', output)
            if not go_envelope(event, a):
                if a != 'output':
                    states[t] = 'invalid'
                elif candidate and states[t] == 'running':
                    tainted.add(t)
                continue
            if a == 'run':
                states[t] = 'running' if states[t] == 'before' else 'invalid'
            elif a != 'output':
                terminals[t] = stamp_ms(event.get('Time'))
                states[t] = 'failed' if a == 'fail' and states[t] == 'running' else 'invalid'
            elif states[t] == 'running' and (row := observation(t, event.get('Output'))) is not None:
                key = row['stage'], row.get('index')
                if key in rows[t]:
                    duplicate[t].add(key)  # neither of two competing rows is attributable
                else:
                    rows[t][key] = row  # finite stage/index space; no attacker-controlled keys
            elif states[t] == 'running' and candidate:
                tainted.add(t)
    result = bytearray()
    for t in wanted:
        if states[t] != 'failed' or not rows[t]:
            continue
        valid = [row for k, row in rows[t].items() if k not in duplicate[t]]
        unambiguous = t not in tainted and not duplicate[t]
        coherent = consistent_times(valid, status, terminals[t])
        header = dict(Package=PACKAGE, Test=t, complete=unambiguous and coherent and complete(t, valid))
        if not header['complete']:
            own_failure = any(r['error'] != 'none' for r in valid)
            header['reason'] = ('no_observed_failure' if unambiguous and valid and not own_failure
                                else 'timing_unverified' if unambiguous and not coherent else 'incomplete_trace')
        block = b''.join((json.dumps({**header, **row}, sort_keys=True, separators=(',', ':')) + '\n').encode('ascii')
                         for row in valid or [{}])
        if len(result) + len(block) > OUTPUT_BYTES - 128:
            return bytes(result) + b'{"complete":false,"reason":"output_limit"}\n'
        result.extend(block)
    return bytes(result)
