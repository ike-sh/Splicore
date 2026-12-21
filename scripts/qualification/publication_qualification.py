"""Read-only checks of the contents of Official release artifacts. Never run an artifact."""
from collections import Counter
from datetime import datetime
import hashlib
from importlib import import_module
import io
import json
from pathlib import Path, PurePosixPath, PureWindowsPath
import re
import stat
import sys
import tarfile
import tempfile
import zipfile

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import release
from qualification import evidence

check = release.require
sha = release.digest
TARGETS = release.TARGETS
# Windows labels remain readable by historical receipt unit tests only.
LABELS = {'linux-amd64': 'ubuntu-24.04', 'windows-amd64': 'windows-2025-vs2026'}
SUM = r'[0-9a-f]{64}'
MIB = 1 << 20
STAGES = ('release-build', 'default-build', 'default-vet', 'default-test', 'full-build', 'full-vet', 'full-test', 'snell-interop')


def parse(raw):
    def unique(pairs):
        obj = dict(pairs)
        check(len(pairs) == len(obj), 'duplicate JSON field')
        return obj
    return json.loads(raw, object_pairs_hook=unique, parse_constant=lambda _: check(False, 'non-finite number'))


def same(left, right):
    # Python bool compares equal to 0/1; never coerce receipt fields across JSON types.
    return evidence.json_bytes(left) == evidence.json_bytes(right)


def positive(value):
    return type(value) is int and value > 0


def select(obj, keys):
    return {k: obj[k] for k in keys.split()}


def timestamp(text):
    # Go emits up to nine fractional digits. Normalize to datetime precision
    # before parsing so Python 3.9 and newer runners compare the same instant.
    text = re.sub(r'(?<=\d\d:\d\d:\d\d)\.([0-9]{1,9})(?=Z$|[+-]\d\d:\d\d$)',
                  lambda m: '.' + m[1][:6].ljust(6, '0'), text)
    when = datetime.fromisoformat(text.replace('Z', '+00:00'))
    check(when.tzinfo is not None, 'missing timestamp zone')
    return when


def unzip(raw, budget):
    with zipfile.ZipFile(io.BytesIO(raw)) as archive:
        items = archive.infolist()
        check(0 < len(items) <= evidence.FILE_COUNT and sum(i.file_size for i in items) <= budget, 'ZIP expansion budget')
        data = {}
        for i in items:
            name = i.filename
            check(name == i.orig_filename and release.safe_name(name) and name not in data and not i.is_dir()
                  and stat.S_IFMT(i.external_attr >> 16) in (0, stat.S_IFREG) and not i.flag_bits & 1,
                  'unsafe or duplicate artifact member')
            data[name] = archive.read(i)  # fully read every member, including CRC validation
        return data


def assets_info(files):
    return {name: {'size': len(raw), 'sha256': sha(raw)} for name, raw in files.items()}


def candidate(files, source, version, git_files):
    expected = release.asset_names(version)
    check(set(files) == {'final/' + n for n in expected} | {'RELEASE_NOTES.md'}, 'candidate ZIP inventory')
    assets = {n: files['final/' + n] for n in expected}
    m = parse(assets['RELEASE_MANIFEST.json'])
    check(select(m['release'], 'tree commit') == source and m['release']['version'] == version
          and m['release']['build_tags'] == release.TAGS and same(m['release']['cgo_enabled'], 0), 'candidate source identity')
    # Bound inner expansion before reusing the repository archive/format/checksum verifier.
    # Also prove every tracked blob (not just SOURCE_ID.json) is from the exact Git tree.
    source_name = f'splicore-{version}-source.tar.gz'
    prefix = source_name.removesuffix('.tar.gz') + '/'
    for name in (release.archive_name(version, t) for t in TARGETS):
        if name.endswith('.zip'):
            with zipfile.ZipFile(io.BytesIO(assets[name])) as z:
                check(len(z.infolist()) <= 4096 and sum(x.file_size for x in z.infolist()) <= 256*MIB, 'inner package budget')
        else:
            with tarfile.open(fileobj=io.BytesIO(assets[name]), mode='r|gz') as tar:
                total = 0
                for i, member in enumerate(tar):
                    total += member.size
                    check(i < 4096 and member.isfile() and 0 <= member.size and total <= 256*MIB, 'inner package budget')
    seen, total = set(), 0
    with tarfile.open(fileobj=io.BytesIO(assets[source_name]), mode='r|gz') as tar:
        for member in tar:
            name = member.name.removeprefix(prefix)
            total += member.size
            check(member.name.startswith(prefix) and release.safe_name(name) and name not in seen and member.isfile()
                  and len(seen) < 100000 and 0 <= member.size <= 128*MIB and total <= 768*MIB, 'source member identity/budget')
            seen.add(name)
            if name in git_files:
                mode, blob = git_files[name]
                h = hashlib.sha1(f'blob {member.size}\0'.encode())
                stream = tar.extractfile(member)
                for chunk in iter(lambda: stream.read(MIB), b''):
                    h.update(chunk)
                check(h.hexdigest() == blob and member.mode == (0o755 if mode == '100755' else 0o644), 'corresponding tracked source mismatch')
            else:
                check(name.startswith('vendor/') or name in ('SOURCE_ID.json', 'BUILDING.md'), 'unexpected corresponding source member')
    check(git_files.keys() <= seen and {'vendor/modules.txt', 'SOURCE_ID.json', 'BUILDING.md'} <= seen, 'incomplete tracked source')
    with tempfile.TemporaryDirectory(dir=release.local_paths.temporary(release.ROOT)) as folder:
        dest = Path(folder)
        for name, raw in assets.items():
            (dest / name).write_bytes(raw)
        release.verify(dest)  # no extract_target: does not execute downloaded code
    return m, assets_info(assets), sha(files['RELEASE_NOTES.md'])


def manifest(files, run, source, target, kind, job, ref, owner):
    inventory = parse(files['SHA256_MANIFEST.json'])
    check(same(inventory['omitted_by_limits'], 0) and same(inventory['files'], {
        n: {'bytes': len(b), 'sha256': sha(b)} for n, b in files.items() if n != 'SHA256_MANIFEST.json'
    }), 'manifest bytes, inventory or omissions')
    fp = parse(files['fingerprint.json'])
    checksum = fp.pop('fingerprint_sha256')
    check(checksum == sha(evidence.json_bytes(fp)), 'fingerprint self checksum')
    identity = {'repository': run['repository']['full_name'], 'event_name': run['event'], 'ref': ref,
                'run_id': str(run['id']), 'run_attempt': '1', 'job': job, 'sha': source['commit']}
    context = dict(source=source, run=identity, target=target, kind=kind)
    check(all(same(select(obj, 'source run target kind'), context) for obj in (inventory, fp)), 'fingerprint or manifest source/run mismatch')
    start, end = timestamp(owner['started_at']), timestamp(owner['completed_at'])
    check(start <= timestamp(fp['recorded_at']) <= end
          and fp['runner']['label'] == LABELS[target] and fp['runner']['runner_arch'] == 'X64', 'runner identity')
    stages = (STAGES + (('race',) if target == 'linux-amd64' else ()) if kind == 'release' else
              ('race-test', 'release-build') if kind == 'windows-race' else ('product-smoke',))
    recorded = {n for n in files if re.fullmatch(r'commands/' + evidence.STAGE + r'\.json', n)}
    check(recorded == {'commands/'+s+'.json' for s in stages}, 'command stage inventory mismatch')
    test_commands = {}
    for stage in stages:
        row = parse(files['commands/' + stage + '.json'])
        check(start <= timestamp(row['started_at']) <= timestamp(row['finished_at']) <= end, 'native command outside job')
        if stage.endswith('-test') or stage == 'race':
            test_commands[stage] = select(row, 'command timeout_seconds execution')
    check(same(fp['test_commands'], test_commands), 'fingerprint test command mismatch')
    return fp, checksum


def go_argv(stage, target, build):
    """Expected *public* argv from release.build/qualify/smoke and native.py."""
    win = target == 'windows-amd64'
    tags = '-tags=' + release.TAGS
    if stage == 'release-build':
        check(build and build['target'] == target, 'missing release build subject')
        binary = 'splicore.exe' if win else 'splicore'
        return ['go', 'build', '-mod=readonly', '-trimpath', tags, '-ldflags=' + release.flags(build),
                '-o', '${RELEASE_OUTPUT}/' + binary, './cmd/splicore']
    if stage == 'product-smoke':
        pattern = '^(' + '|'.join(release.qualification_policy.RUNTIME_TESTS) + ')$'
        return ['go', 'test', '-count=1', '-v', '-json', '-timeout=90s', '-tags', release.TAGS,
                '-run', pattern, './cmd/splicore']
    test = ['-json', '-count=1', '-timeout=1200s']
    if stage == 'race':
        check(not win, 'unexpected Linux Race target')
        return ['go', 'test', '-race', *test, tags, './internal/splicore/...', './protocol/...']
    if stage == 'race-test':
        check(win, 'unexpected Windows Race target')
        return ['go', 'test', '-mod=readonly', '-race', tags, *test, '-p=1', './...']
    profile, action = stage.split('-')
    return ['go', action, '-mod=readonly', *(test if action == 'test' else ()),
            *(['-p=1'] if action == 'test' and win else []), *([tags] if profile == 'full' else []), './...']


def native_context(ctx, stage, target, build):
    system = target.split('-')[0]
    # go env's recorded projection is not the requested process environment:
    # real hosted Go reports GOENV=default and GOTELEMETRY=local despite goenv().
    # Do not claim the projection independently proves those env assignments.
    go = ctx['go']
    goversion = 'go' + re.search(r'^go (\d+\.\d+\.\d+)$', (release.ROOT/'go.mod').read_text(), re.M)[1]
    expected = dict(GOARCH='amd64', GOHOSTARCH='amd64', GOOS=system, GOHOSTOS=system, GOAMD64='v1',
                    CGO_ENABLED='1' if stage in ('race', 'race-test') else '0', GOMAXPROCS='4',
                    GOTOOLCHAIN='local', GOFLAGS='-mod=readonly', GOVERSION=goversion)
    check(all(go.get(k) == v for k, v in expected.items()) and go['GOENV'] in ('default', 'off')
          and go['GOTELEMETRY'] in ('local', 'off') and (build is None or build['go_version'] == goversion),
          'wrong native Go context: ' + stage)
    net = ctx['network']
    if system == 'windows':
        check(same(net, dict(kind='windows-host', private=False)), 'wrong Windows host context')
    else:
        isolated = stage not in ('release-build', 'product-smoke')
        addresses = {'127.0.0.1', '::1'} | ({'192.0.2.29', '2001:db8::29'} if isolated else set())
        check(net['kind'] == 'linux-netns' and net['private'] is isolated and positive(net['id'])
              and net['kernel_fixtures'] is isolated and addresses <= set(net['loopback_addresses']), 'wrong Linux fixture namespace')


def test_results(files, base, row, stage, target):
    idx = parse(files[base + '.test-identities.json'])
    ids, omitted = idx['results'], idx['omitted']
    check(type(ids) is dict and type(omitted) is int and omitted >= 0 and set(ids.values()) <= {'pass', 'skip'}
          and evidence.test_identities(ids)['results'] == ids, 'invalid public test identities')
    counts, visible = row['test_counts'], Counter()
    for name, status in ids.items():
        match = re.fullmatch(r'(.+?)/((?:Test|Fuzz|Example|Benchmark)[^/]*)(/.*)?', name)
        check(match is not None, 'invalid Go test identity')
        package = match[1].removeprefix(release.qualification_policy.PREFIX)
        if stage == 'race':
            check(package.startswith(('internal/splicore/', 'protocol/')) or package in ('internal/splicore','protocol'), 'identity outside Linux Race package set')
        elif stage == 'product-smoke':
            check(package == 'cmd/splicore' and match[2] in release.qualification_policy.RUNTIME_TESTS, 'identity outside smoke selection')
        visible[('subtest_' if match[3] else 'parent_') + status] += 1
    valid = {'parent_pass', 'subtest_pass', 'parent_skip', 'subtest_skip'}
    check(set(counts) <= valid and all(positive(n) for n in counts.values())
          and all(counts.get(k, 0) >= visible[k] if k.endswith('_pass') else counts.get(k, 0) == visible[k] for k in valid)
          and sum(counts.values()) == len(ids) + omitted, 'raw test results do not reconcile')

    # The general stdout is a bounded/redacted projection, not the original Go
    # event log. Every retained attributable terminal event must agree. Only
    # require full coverage when the projected stream is complete.
    terminals = set()
    stdout = files[base + '.stdout']
    for line in stdout.splitlines():
        if not line.startswith(b'{'):
            continue
        ev = parse(line)
        action = ev.get('Action')
        check(action not in ('fail', 'build-fail'), 'failure in projected Go events')
        if action in ('pass', 'skip') and ev.get('Test') and ev.get('Package'):
            name = ev['Package'] + '/' + ev['Test']
            if re.fullmatch(evidence.NAME, name):
                check(ids.get(name) == action, 'projected Go event contradicts identity: ' + name)
                terminals.add(name)
    check(terminals and (stdout.startswith(b'{"Evidence":"truncated; retained tail"}\n') or terminals == ids.keys()),
          'missing projected Go terminal events')

    if stage in ('race-test', 'product-smoke'):
        # Windows Race uses process_leaves=True in addition to its Race selection.
        release.require_runtime_tests({'tests': ids})
    if stage == 'product-smoke':
        check(omitted == 0 and 'skip' not in ids.values() and 'behavior_policy' not in row, 'incomplete smoke results')
        return
    policy = parse((release.ROOT/'distribution/qualification-profile.json').read_bytes())
    gates = parse((release.ROOT/'distribution/feature-gates.json').read_bytes())
    profile = 'race' if stage in ('race', 'race-test') else stage.split('-')[0]
    # Real symlink creation/cleanup and exact Windows run/pass event counts
    # are proved on the *private* log by validate() in the reviewed build job.
    # Never fabricate those markers or pass public truncated stdout as raw.
    expected = release.qualification_policy.identity_projection(ids, target, profile, hosted=True, policy=policy, gates=gates)
    reported = row['behavior_policy'].copy()
    reported['not_executed'] = sorted(reported['not_executed'], key=lambda r: r['test'])
    expected['not_executed'].sort(key=lambda r: r['test'])
    check(same(expected, reported), 'behavior selection or documented skip reasons differ')
    if target == 'windows-amd64':
        for optional in policy['windows_optional_nic_ipv6']:
            parent = release.qualification_policy.PREFIX + optional.rsplit('/', 1)[0]
            check(ids.get(parent + '/nic-ipv6') in ('pass', 'skip') and all(ids.get(parent + suffix) == 'pass'
                  for suffix in ('', '/loopback-ipv4', '/loopback-ipv6', '/nic-ipv4')), 'missing Windows address-family results')


def command(files, stage, target, build=None):
    # Historical Windows receipts remain inspectable; only TARGETS can enter
    # a new Candidate/ready record through the complete release verifier.
    check(target in (*TARGETS, 'windows-amd64') and stage in (*STAGES, 'race', 'race-test', 'product-smoke'), 'unknown native stage')
    base = 'commands/' + stage
    row = parse(files[base + '.json'])
    check(row['result'] == 'PASS' and same(row['exit_code'], 0) and positive(row['child_pid'])
          and row['failed_tests'] == row['failing_packages'] == [] and 'policy_result' not in row and 'policy_failed_tests' not in row
          and same(row['timeout_seconds'], None if stage == 'release-build' else 2100)
          and base + '.stdout' in files and base + '.stderr' in files, 'missing or failed raw native command: ' + stage)
    native_context(row['execution'], stage, target, build)
    if stage != 'snell-interop':
        check(row['command'] == go_argv(stage, target, build), 'wrong native argv: ' + stage)
    if stage.endswith('-test') or stage in ('race', 'product-smoke'):
        test_results(files, base, row, stage, target)
    else:
        check(row['test_counts'] == {} and 'behavior_policy' not in row, 'unexpected test data for non-test stage')
    return row


def snell_command(argv, source, binary, target):
    win = target == 'windows-amd64'
    path_type, ext = (PureWindowsPath, '.exe') if win else (PurePosixPath, '')
    # Public projection retains these paths, with runner-dependent roots.
    # Inspect them as strings in the producing OS's syntax; never open them.
    check(type(argv) is list and len(argv) == 16, 'wrong Snell argv length')
    paths = [path_type(argv[i]) for i in (3, 11, 13, 15)]
    core, mihomo, sing_box, out = paths
    check(all(p.is_absolute() and '..' not in p.parts for p in paths)
          and core.parts[-4:] == ('build', 'release', target, 'splicore'+ext)
          and mihomo.parts[-3:] == ('splicore-private', 'reference', 'mihomo'+ext)
          and sing_box == mihomo.with_name('sing-box'+ext)
          and out == mihomo.parent.parent / 'raw' / 'snell-interop-matrix', 'wrong Snell fixture/peer paths')
    check(argv == ['python'+ext, 'snell-interop.py', '--splicore', argv[3], '--expected-splicore-commit', source['commit'],
                   '--expect-splicore-sha256', binary, '--include-reverse', '--lifecycle', '--mihomo', argv[11],
                   '--sing-box', argv[13], '--out', argv[15]], 'wrong Snell invocation or subject')


def snell_lifecycle(rows, forward, phases):
    # Only forward cases export success lifecycle observations. Reverse cases
    # retain their checks_pass + per-cell trials; do not invent private events.
    expected = []
    for case in forward:
        def event(phase, kind, **fields):
            expected.append(dict(case=case, phase=phase, kind=kind, **fields))

        def cleanup(phase):
            event(phase, 'core_cleanup', started=True, already_exited=False, graceful_cli_exit=0,
                  returncode=0, rebound=True, pass_check=True)

        event('setup', 'setup_complete', step='backend_ready')
        for phase in phases:
            if phase == 'restart-correct':
                cleanup(phase)
                for step in ('restore_start', 'restore_listener', 'restore_export'):
                    event(phase, 'checkpoint', step=step)
            event(phase, 'binding_stats', idle=True, binding_delta_pass=True)
        cleanup('final')
    observed = []
    for row in rows:
        r = row.copy()
        if r['kind'] == 'core_cleanup':
            # fully_stopped(): these flags may be absent but may never be true.
            for key in ('terminate', 'kill', 'graceful_timeout'):
                check(r.pop(key, False) is False, 'Snell core did not stop gracefully')
        observed.append(r)
    check(same(observed, expected), 'incomplete or contradictory Snell lifecycle projection')


def snell(files, raw, source, binary, target, fp, lock):
    snell_command(raw['command'], source, binary, target)
    check(set(lock) == {'mihomo', 'sing-box'}, 'missing independent Snell peer pins')
    peers = {}
    for peer, pinned in lock.items():
        identity = dict(version=pinned['tag'], **select(pinned['assets'][target], 'archive_sha256 binary_sha256'))
        check(fp['reference'][peer.replace('-', '_')] == identity, 'Snell independent peer differs from source pin')
        peers[peer] = identity
    matrix = parse(files['snell-interop-matrix.json'])
    # Import the trusted local fixture's static plan, never downloaded code.
    fixture = import_module('qualification.snell-interop')
    forward = [fixture.B.ident(case) for case in fixture.SERVER_CASES]
    phases = dict.fromkeys(forward, fixture.STAGES)
    phases.update({fixture.B.ident(c): fixture.REVERSE_STAGES for c in fixture.REVERSE_CASES})
    expected = {(case, phase, transport, addr) for case, stages in phases.items() for phase in stages
                for transport, addr, _ in fixture.B.TRIALS}
    check(same(matrix['schema'], 1) and matrix['passed'] is True and set(matrix['cases']) == phases.keys()
          and len(matrix['trials']) == len(expected) == 252, 'Snell matrix shape')
    snell_lifecycle(matrix['lifecycle'], forward, fixture.STAGES)
    for case, stats in matrix['cases'].items():
        check(same(stats, dict(PASS=len(phases[case])*6, FAIL=0, NOT_EXECUTED=0, checks_pass=True)), 'Snell case failed')
    good = neg = 0
    requests, replies = set(), set()
    common = {'case', 'phase', 'transport', 'address_kind', 'outcome', 'target_ingress', 'processes_alive',
              'target_threads_joined', 'request_sha256', 'expected_reply_sha256'}
    for row in matrix['trials']:
        key = tuple(row[k] for k in ('case','phase','transport','address_kind'))
        request, reply = row['request_sha256'], row['expected_reply_sha256']
        check(key in expected and row['outcome'] == 'PASS' and row['target_threads_joined'] is True and row['processes_alive'] is True
              and re.fullmatch(SUM, request) and re.fullmatch(SUM, reply) and request not in requests and reply not in replies,
              'missing, reused or nonpassing Snell trial')
        expected.remove(key); requests.add(request); replies.add(reply)
        if key[1] in ('manual-wrong','rotation-old','native-wrong'):
            check(set(row) == common and same(row['target_ingress'], 0), 'unexpected wrong/old PSK reply')
            neg += 1
        else:
            check(set(row) == common | {'response_bytes', 'response_sha256'} and same(row['target_ingress'], 1)
                  and same(row['response_bytes'], 59) and row['response_sha256'] == reply, 'Snell reply not matched')
            good += 1
    check((good,neg) == (144,108), 'Snell transport outcome counts')
    return dict(passed=252, matching_replies=good, zero_ingress_no_reply=neg, matrix_sha256=sha(files['snell-interop-matrix.json']),
                raw_command_sha256=sha(files['commands/snell-interop.json']), exit_code=raw['exit_code'], binary_sha256=binary, peers=peers)


def smoke_subject(target, input_name, archive, archive_sha, binary_sha, sums_sha, draft_id, snapshot_sha):
    return dict(target=target, input_artifact=input_name, archive=archive, archive_sha256=archive_sha,
                binary_sha256=binary_sha, sums_sha256=sums_sha, draft_id=draft_id, draft_snapshot_sha256=snapshot_sha)


def record_smoke(env):
    target = env['SMOKE_TARGET']
    check(target == release.native_target(), 'not the native smoke subject')
    tag = env['GITHUB_REF_TYPE'] == 'tag'
    version = (release.ROOT/'distribution/RELEASE_VERSION').read_text().strip()
    assets = Path('.local/build/draft-roundtrip' if tag else '.local/build/downloaded-candidate/final')
    name = release.archive_name(version, target)
    binary = Path('.local/build/downloaded-core') / ('splicore.exe' if target.startswith('windows') else 'splicore')
    dest = Path(env['RUNNER_TEMP']) / 'splicore-public'
    check(parse((dest/'commands/product-smoke.json').read_bytes())['result'] == 'PASS', 'smoke did not pass')
    subject = smoke_subject(target, 'release-draft-roundtrip' if tag else 'release-candidate', name, sha((assets/name).read_bytes()),
                            sha(binary.read_bytes()), sha((assets/'SHA256SUMS').read_bytes()), int(env['DRAFT_ID']) if tag else None,
                            env['DRAFT_SNAPSHOT_SHA256'] if tag else None)
    raw = evidence.json_bytes(subject)
    inventory = dest/'SHA256_MANIFEST.json'
    doc = parse(inventory.read_bytes())
    with (dest/'smoke-subject.json').open('xb') as stream:
        stream.write(raw)
    doc['files']['smoke-subject.json'] = {'sha256': sha(raw), 'bytes': len(raw)}
    evidence.save(inventory, doc)
