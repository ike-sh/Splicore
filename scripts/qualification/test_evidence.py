import importlib.util
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

import evidence

SCRIPTS = Path(__file__).resolve().parent
sys.path.insert(0, str(SCRIPTS.parent))
import release

spec = importlib.util.spec_from_file_location('comparison', SCRIPTS / 'compare-environments.py')
comparison = importlib.util.module_from_spec(spec)
spec.loader.exec_module(comparison)


EXIT = 42
PACKAGE = 'github.com/ike-sh/Splicore/scripts/qualification/diagnostic'
TEST = 'TestInjectedRequired/child'
MARKER = 'synthetic-fixture-secret-only'
PHASE20_PACKAGE = 'github.com/ike-sh/Splicore/internal/splicore/application'
PHASE20_TEST = 'TestPhase20ProxyLifetimeAuthRotation25'
PHASE20_ORIGINAL_OUTPUTS = (
    'proxy_interfaces_test.go:370: phase20_lifecycle stage=warmup round=0 event=runtime_start result=ok',
    ('proxy_interfaces_test.go:420: phase20_lifecycle stage=round round=25 event=stopped_sample '
     'result=observed stopped=true goroutines=4 fds=12 listeners=0 sessions=0 udp_workers=0 '
     'fds_known=true status_known=true stack_complete=true'),
    ('proxy_interfaces_test.go:440: phase20_lifecycle stage=assertion round=25 event=failure result=fail '
     'check=goroutines baseline=4 actual=16 limit=5'),
    ('proxy_interfaces_test.go:440: phase20_lifecycle stage=assertion round=1 event=failure result=fail '
     'check=fds baseline=12 actual=13 limit=12'),
    ('proxy_interfaces_test.go:440: phase20_lifecycle stage=assertion round=1 event=failure result=fail '
     'check=sessions baseline=0 actual=1 limit=0'),
    ('proxy_interfaces_test.go:440: phase20_lifecycle stage=assertion round=1 event=failure result=fail '
     'check=udp_workers baseline=0 actual=1 limit=0'),
    'proxy_interfaces_test.go:440: phase20_lifecycle stage=assertion round=1 event=failure result=fail check=idle',
    ('proxy_interfaces_test.go:441: phase20_lifecycle stage=classification round=25 '
     'event=goroutine_category result=observed category=unknown count=12'),
)


def phase20_output(line, **overrides):
    return {'Action': 'output', 'Package': PHASE20_PACKAGE, 'Test': PHASE20_TEST,
            'Output': '    ' + line + '\n', **overrides}


def phase20_sample(scope, begin, end):
    return (f'proxy_interfaces_test.go:420: phase20_lifecycle stage={scope} event=goroutine_sample result=observed '
            f'num_before=4 num_after=4 stack_begin_ns={begin} stack_end_ns={end} captured=4 truncated=false '
            'parse_complete=true testing=2 sql_opener=1 sql_tx_wait=0 sql_rows_wait=0 echo_accept=1 echo_connection=0 '
            'client_listener=0 client_session=0 client_udp=0 runtime_background=0 unknown=0')


def fixture():
    print(json.dumps(dict(Action='run', Package=PACKAGE, Test=TEST, Time=evidence.timestamp())))
    for line in ('WARNING: DATA RACE', 'injected_test.go:42: i/o timeout', 'vault_master_key=' + MARKER):
        print(json.dumps(dict(Action='output', Package=PACKAGE, Test=TEST, Output=line + '\n')))
    print(json.dumps(dict(Action='fail', Package=PACKAGE, Test=TEST, Time=evidence.timestamp(), Elapsed=0)))
    print('Authorization: Bearer ' + MARKER, file=sys.stderr)
    return EXIT


def run_fixture(private):
    peer = private / 'reference/wg-evidence/TestInjectedRequired'
    peer.mkdir(mode=0o700, parents=True)
    (peer / 'config.json').write_text(json.dumps({'private_key': MARKER}), encoding='utf-8')
    (peer / 'peer.log').write_text('[Warning] core: Xray 26.10.21 started\npassword=' + MARKER + '\n', encoding='utf-8')
    try:
        release.run_logged([sys.executable, str(Path(__file__).resolve()), '--fixture'], os.environ.copy(),
                           private / 'raw', 'full-test', timeout=30)
    except release.LoggedFailure as error:
        print(error, file=sys.stderr)
        return error.exit_code
    raise RuntimeError('Synthetic required test unexpectedly succeeded')


class EvidenceTests(unittest.TestCase):
    def test_snell_trial_checks_are_boolean_and_failure_only(self):
        flags = dict(reply_matched=True, target_request=True, target_reply=True,
                     wire_c2s=True, wire_s2c=False, wire_bidirectional=False)
        trial = dict(case='sing-box-v6--splicore-v6', phase='restart-correct', transport='tcp',
                     address_kind='ipv4', checks=dict(flags, private_path=MARKER), wire=[{'error': MARKER}])
        records = [dict(trial, outcome=status) for status in ('FAIL', 'PASS', 'NOT_EXECUTED')]
        records += [dict(trial, outcome='FAIL', checks=value) for value in (
            {'reply_matched': 1, 'wire_c2s': MARKER, 'wire_s2c': None, 'target_request': []}, [MARKER])]
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            (root/'results.jsonl').write_text(''.join(json.dumps(row)+'\n' for row in records), encoding='utf-8')
            matrix = evidence.snell_matrix(root)
        self.assertNotIn(MARKER, json.dumps(matrix))
        self.assertEqual(len(matrix['trials']), len(records))
        self.assertEqual(matrix['trials'][0]['checks'], flags)
        self.assertTrue(all('checks' not in row for row in matrix['trials'][1:]))

    def test_snell_restart_telemetry_projects_only_typed_fields(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp).resolve()
            case = 'mihomo-v6--splicore-v6'
            base = dict(case=case, phase='restart-correct')
            hidden = {'private_path': MARKER, 'psk': MARKER, 'error': {'message': MARKER}}
            records = [
                dict(base, kind='core_cleanup', pass_check=False, process=dict(hidden, started=True,
                     already_exited=False, graceful_cli_exit=0, returncode=0, graceful_timeout=False),
                     port_rebind=dict(hidden, rebound=False, winerror=10048, errno=10048)),
                dict(base, kind='stage_error', step='stop_and_rebind', error={'type': 'RuntimeError', 'message': MARKER}),
                dict(base, kind='checkpoint', step='restore_start', **hidden),
                dict(base, kind='binding_stats', idle=True, delta={'pass': False, 'private_path': MARKER}, **hidden),
                dict(base, kind='stage_error', step=MARKER, error={'type': MARKER, 'message': MARKER}),
                dict(base, kind=MARKER),
                dict(base, phase=MARKER, kind='stage_error'),
                dict(base, address_kind='ipv4', transport='tcp', outcome='NOT_EXECUTED', **hidden),
            ]
            (root/'results.jsonl').write_text(''.join(json.dumps(line)+'\n' for line in records), encoding='utf-8')
            matrix = evidence.snell_matrix(root)
            self.assertNotIn(MARKER, json.dumps(matrix))
            life = matrix['lifecycle']
            self.assertEqual(len(life), 5)
            self.assertEqual(life[0], dict(base, kind='core_cleanup', pass_check=False, started=True,
                                  already_exited=False, graceful_cli_exit=0, returncode=0, graceful_timeout=False,
                                  rebound=False, winerror=10048, errno=10048))
            self.assertEqual(life[1], dict(base, kind='stage_error', step='stop_and_rebind', error_type='RuntimeError'))
            self.assertEqual(life[2], dict(base, kind='checkpoint', step='restore_start'))
            self.assertEqual(life[3], dict(base, kind='binding_stats', idle=True, binding_delta_pass=False))
            self.assertEqual(life[4], dict(base, kind='stage_error'))
            self.assertEqual(matrix['trials'], [dict(base, address_kind='ipv4', transport='tcp', outcome='NOT_EXECUTED')])

    def test_windows_snell_uses_owned_runtime_temp_before_start(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp).resolve()
            target = 'windows-amd64'
            out = root/'out'
            binary = out/target/'splicore.exe'
            binary.parent.mkdir(parents=True)
            binary.write_bytes(b'fixture-only release identity')
            meta = {'commit': 'a'*40, 'binary_sha256': release.digest(binary.read_bytes())}
            release.save(out/target/'build.json', meta)
            peer_vars = ('SPLICORE_VLESS_ENCRYPTION_REFERENCE', 'SPLICORE_XHTTP_H3_REFERENCE',
                         'SPLICORE_PHASE34_WG_REFERENCE', 'SPLICORE_PHASE34_XRAY_REFERENCE')
            ambient = str(root/'synthetic-short-alias')
            scopes = []

            def scratch(env):
                path = Path(env['TEMP'])
                self.assertNotEqual(str(path), ambient)
                self.assertEqual(env['TEMP'], env['TMP'])
                self.assertEqual(env['TMP'], env['GOTMPDIR'])
                self.assertEqual(path.parent, out/'runtime-tmp')
                self.assertEqual(path, path.resolve(strict=True))
                self.assertTrue(path.is_dir())
                scopes.append(path)

            def peer(binary_arg, meta_arg, target_arg, env, output):
                self.assertEqual((binary_arg, meta_arg, target_arg), (binary, meta, target))
                scratch(env)
                return {'result': 'PASS'}

            def go(args, env, folder, stage):
                self.assertEqual(len(scopes) > 0, True)
                scratch(env)
                return {'result': 'PASS'}

            with (patch.dict(os.environ, dict.fromkeys(peer_vars, str(binary))),
                  patch.object(release, 'native_target', return_value=target),
                  patch.object(release, 'identity', return_value={'commit': meta['commit']}),
                  patch.object(release, 'goenv', return_value={'TEMP': ambient, 'TMP': ambient}),
                  patch.object(release, 'qualify_snell', side_effect=peer),
                  patch.object(release, 'run_logged', side_effect=go),
                  patch.object(release, 'check_behavior')):
                release.qualify(out, target, root/'raw')
            self.assertEqual(len(scopes), 7)
            self.assertEqual(len(set(scopes)), 1)
            self.assertFalse(scopes[0].exists())
            self.assertTrue(json.loads((out/target/'qualification.json').read_bytes())['all_native_gates_passed'])

    def test_injected_exit_and_public_projection(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp).resolve()
            private, public = root / 'private', root / 'public'
            target = release.native_target() or 'host-development'
            args = ['--private', str(private), '--target', target, '--label', 'unit-test', '--kind', 'release']
            env = dict(os.environ, PYTHONDONTWRITEBYTECODE='1', GH_TOKEN='unit-test-env-secret-marker')
            subprocess.run([sys.executable, str(SCRIPTS / 'evidence.py'), 'fingerprint', *args], env=env, check=True)
            failed = subprocess.run([sys.executable, str(Path(__file__).resolve()), '--run-fixture', str(private)],
                                    env=env, capture_output=True)
            self.assertEqual(failed.returncode, 42, failed.stderr)
            stdout = private / 'raw/full-test.stdout'
            stderr = private / 'raw/full-test.stderr'
            original = stdout.read_bytes(), stderr.read_bytes()
            secret = b'synthetic-fixture-secret-only'
            self.assertTrue(all(secret in stream for stream in original))
            self.assertNotIn(secret, failed.stdout + failed.stderr)
            export = [sys.executable, str(SCRIPTS / 'evidence.py'), 'export', *args, '--public', str(public)]
            subprocess.run(export, check=True, env=env)
            self.assertEqual((stdout.read_bytes(), stderr.read_bytes()), original)
            manifest = json.loads((public / 'SHA256_MANIFEST.json').read_bytes())
            self.assertEqual(manifest['kind'], 'release')
            self.assertIn('commands/full-test.failure.json', manifest['files'])
            status = json.loads((public / 'commands/full-test.json').read_bytes())
            self.assertEqual(status['exit_code'], 42)
            self.assertEqual(status['result'], 'FAIL')
            self.assertEqual(status['failed_tests'], ['github.com/ike-sh/Splicore/scripts/qualification/diagnostic/TestInjectedRequired/child'])
            index = json.loads((public / 'commands/full-test.test-identities.json').read_bytes())
            self.assertEqual(index['omitted'], 0)
            self.assertEqual({name for name, result in index['results'].items() if result == 'fail'}, set(status['failed_tests']))
            self.assertGreaterEqual(status['finished_at'], status['started_at'])
            recorded = json.loads((public / 'fingerprint.json').read_bytes())
            self.assertIn('full-test', recorded['test_commands'])
            self.assertEqual(recorded['target'], target)
            self.assertTrue(recorded['runner']['kernel'])
            self.assertTrue(recorded['runner']['architecture'])
            self.assertIn(b'WARNING: DATA RACE', (public / 'commands/full-test.stdout').read_bytes())
            self.assertIn(b'WARNING: DATA RACE', (public / 'commands/full-test.failures.jsonl').read_bytes())
            self.assertIn(b'Xray 26.10.21 started', (public / 'peers/wg-evidence/TestInjectedRequired/peer.log').read_bytes())
            for name, entry in manifest['files'].items():
                data = (public / name).read_bytes()
                self.assertEqual(entry, {'bytes': len(data), 'sha256': evidence.sha256(data)})
                self.assertNotIn(secret, data)
                self.assertNotIn(b'unit-test-env-secret-marker', data)
            self.assertFalse(list(public.rglob('config.json')))
            self.assertFalse(list(private.rglob('RELEASE_MANIFEST.json')))

    def test_identity_index_filters_non_test_fields(self):
        prefix = 'github.com/ike-sh/Splicore/protocol/test/TestCase'
        self.assertEqual(evidence.test_identities({
            prefix + '/::1': 'pass', prefix + '/unsupported': 'skip',
            prefix + '/<private>': 'pass', prefix + '/unclassified': 'output',
            'external.invalid/private': 'pass',
        }), {'results': {prefix + '/::1': 'pass', prefix + '/unsupported': 'skip'}, 'omitted': 3})

    def test_timeout_diagnostics_and_original_output_are_preserved(self):
        with tempfile.TemporaryDirectory() as temp:
            path = Path(temp)
            command = [sys.executable, '-c', 'import time; print("before timeout", flush=True); time.sleep(30)']
            with self.assertRaises(release.LoggedFailure) as failure:
                release.run_logged(command, os.environ.copy(), path, 'full-test', timeout=1)
            self.assertEqual(failure.exception.exit_code, 124)
            self.assertIn(b'before timeout', (path / 'full-test.stdout').read_bytes())
            status = json.loads((path / 'full-test.json').read_bytes())
            self.assertEqual(status['result'], 'TIMEOUT')
            self.assertIsInstance(status['exit_code'], int)
            raw_status = (path / 'full-test.json').read_bytes()
            raw_output = (path / 'full-test.stdout').read_bytes()
            with self.assertRaisesRegex(RuntimeError, 'refusing existing stage evidence: full-test.json'):
                release.run_logged(command, os.environ.copy(), path, 'full-test', timeout=1)
            self.assertEqual((path / 'full-test.json').read_bytes(), raw_status)
            self.assertEqual((path / 'full-test.stdout').read_bytes(), raw_output)

    def test_export_bounds_log_and_drops_non_fixture_files(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp).resolve()
            private, public = root / 'private', root / 'public'
            raw = private / 'raw'
            raw.mkdir(parents=True)
            log = raw / 'full-test.stdout'
            with log.open('wb') as output:
                for _ in range(10000):
                    output.write(b'private log text ' * 60 + b'\n')
                output.write(b'WARNING: DATA RACE\n')
            (raw / 'support-bundle.zip').write_bytes(b'excluded')
            fingerprint = evidence.fingerprint(release.native_target(), 'unit-test', 'release')
            with patch.object(evidence, 'fingerprint', return_value=fingerprint):
                evidence.export(private, public, release.native_target(), 'unit-test', 'release')
            safe = (public / 'commands/full-test.stdout').read_bytes()
            self.assertTrue(safe.startswith(b'{"Evidence":"truncated; retained tail"}'))
            self.assertLessEqual(len(safe), evidence.FILE_LIMIT)
            self.assertTrue(safe.endswith(b'WARNING: DATA RACE\n'))
            self.assertFalse(list(public.rglob('support-bundle.zip')))

    def test_peer_log_links_are_ineligible(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp).resolve()
            secret = root / 'outside.log'
            secret.write_text('WARNING: DATA RACE', encoding='utf-8')
            log = root / 'peer.log'
            try:
                log.symlink_to(secret)
            except OSError:
                self.skipTest('Symlink creation is unavailable on this host')
            self.assertFalse(evidence.plain_file(log))

    def test_failure_events_survive_general_log_truncation(self):
        with tempfile.TemporaryDirectory() as temp:
            log = Path(temp) / 'race.stdout'
            package = 'github.com/ike-sh/Splicore/protocol/synthetic'
            test = 'TestRace/subtest'
            with log.open('w', encoding='utf-8') as stream:
                for action, output in [('run', ''), ('output', 'WARNING: DATA RACE'),
                                       ('output', 'password=synthetic-failure-event-marker'), ('fail', '')]:
                    stream.write(json.dumps(dict(Action=action, Package=package, Test=test, Output=output)) + '\n')
                for _ in range(1000):
                    stream.write(json.dumps(dict(Action='pass', Package=package, Test='TestPassing')) + '\n')
            with patch.object(evidence, 'FILE_LIMIT', 2048):
                self.assertNotIn(b'WARNING: DATA RACE', evidence.projected_log(log))
                failure = evidence.failure_events(log, {'failed_tests': [package + '/' + test]})
            self.assertIn(b'WARNING: DATA RACE', failure)
            self.assertIn(b'"Action":"fail"', failure)
            self.assertNotIn(b'synthetic-failure-event-marker', failure)
            self.assertNotIn(b'TestPassing', failure)


    def test_hysteria2_udp_failure_projects_only_scoped_counters(self):
        line = ('hysteria2_owned_test.go:280: hy2_udp_read user=0 flow=1 start_ms=2 read_ms=3 '
                'udp_sessions=1 upload=1052672 download=1052672 listener_drops=42')
        event = dict(Action='output', Package='github.com/ike-sh/Splicore/internal/splicore/engine/native',
                     Test='TestOwnedHysteria2ParallelAuthAttributionAndDomainTargets',
                     Output='    ' + line + '\n')
        self.assertEqual(evidence.protocol_observation(event), line)
        self.assertEqual(json.loads(evidence.safe_event(json.dumps(event)))['Output'], line + '\n')
        unknown = line.replace('drops=42', 'drops=unknown')
        self.assertEqual(evidence.protocol_observation(dict(event, Output=unknown + '\n')), unknown)
        with tempfile.TemporaryDirectory() as temp:
            log = Path(temp) / 'full-test.stdout'
            rows = [dict(event, Test=event['Test'] + '/other'), event, dict(event, Output=unknown + '\n'),
                    dict(event, Output=line + ' token=' + MARKER + '\n')]
            log.write_text(''.join(json.dumps(row) + '\n' for row in rows), encoding='utf-8')
            exported = evidence.protocol_observations(log).splitlines()
            self.assertEqual([json.loads(row)['Output'] for row in exported], [line + '\n', unknown + '\n'])
        for bad in (dict(event, Package=PACKAGE), dict(event, Test=event['Test'] + '/other'),
                    dict(event, Action='fail'), dict(event, Output=line + ' token=' + MARKER + '\n'),
                    dict(event, Output=line + '\n' + MARKER + '\n'),
                    dict(event, Output=line.replace('user=0', 'user=2') + '\n'),
                    dict(event, Output=line.replace('flow=1', 'flow=11') + '\n'),
                    dict(event, Output=line.replace('drops=42', 'drops=' + '0' * 11) + '\n'),
                    dict(event, Output=line.replace('owned_test', 'other_test') + '\n')):
            self.assertEqual(evidence.protocol_observation(bad), '')
            self.assertNotIn('hy2_udp_read', evidence.safe_event(json.dumps(bad)))

    def test_snell_reuse_control_only_exports_echo_counts(self):
        line = 'snell_v5_test.go:158: snell_v5_echo port=40197 received=11 sent=11'
        for peer in ('Official_false', 'Official_true'):
            event = dict(Action='output', Package='github.com/ike-sh/Splicore/internal/splicore/engine/native',
                         Test='TestSnellV5SourceEndpointReuse/' + peer, Output='    ' + line + '\n')
            self.assertEqual(evidence.protocol_observation(event), line)
            for bad in (dict(event, Test=event['Test'] + '/child'), dict(event, Package='other'),
                        dict(event, Output=line + ' extra=1\n'), dict(event, Output=line + '\n' + MARKER),
                        dict(event, Output='snell_v5_test.go:12: snell_v5_peer pid=1 exit_code=0 cleanup_kill=requested\n')):
                self.assertEqual(evidence.protocol_observation(bad), '')

    def test_protocol_observations_use_only_known_test_fields(self):
        dns = 'github.com/ike-sh/Splicore/internal/splicore/networkruntime'
        snell = 'github.com/ike-sh/Splicore/internal/splicore/engine/native'
        phase20 = 'github.com/ike-sh/Splicore/internal/splicore/application'
        dns_test = 'TestProtectedDNSUDPTruncationFallsBackToTCP'
        snell_test = 'TestSnellV5NativeAndOfficial/Official_true/::1'
        phase20_test = 'TestPhase20ProxyLifetimeAuthRotation25'
        bind = 'dns_fallback_test.go:90: dns_fallback_stage stage=udp_bind port=58189 result=socket_error errno=10013'
        retry_close = 'dns_fallback_test.go:91: dns_fallback_stage stage=tcp_retry_close port=58189 result=ok errno=0'
        check = 'dns_fallback_test.go:125: dns_fallback_assertion check=protection'
        flow = ('snell_v5_test.go:250: snell_v5_flow id=12 udp_port=42000 echo_port=43100 written=1200 received=0 '
                'phase=read timeout=true elapsed_ms=5000')
        phase20_sample = ('proxy_interfaces_test.go:420: phase20_lifecycle stage=round round=25 event=stopped_sample '
                          'result=observed stopped=true goroutines=4 fds=12 listeners=0 sessions=0 udp_workers=0 '
                          'fds_known=true status_known=true stack_complete=true')
        phase20_final = ('proxy_interfaces_test.go:440: phase20_lifecycle stage=final round=25 event=resource_check '
                         'result=observed baseline_goroutines=4 baseline_fds=12 baseline_listeners=0 '
                         'baseline_sessions=0 baseline_udp_workers=0 baseline_fds_known=true baseline_status_known=true '
                         'baseline_stack_complete=true final_goroutines=4 final_fds=12 final_listeners=0 '
                         'final_sessions=0 final_udp_workers=0 final_fds_known=true final_status_known=true '
                         'final_stack_complete=true')
        output = [
            (dns, dns_test, bind), (dns, dns_test, retry_close), (dns, dns_test, check), (snell, snell_test, flow),
            (phase20, phase20_test, phase20_sample), (phase20, phase20_test, phase20_final),
            (dns, dns_test, bind + ' password=' + MARKER),
            (dns, 'TestOther', check), (PACKAGE, snell_test, flow),
            (snell, snell_test, flow.replace('phase=read', 'phase=' + MARKER)),
            (dns, dns_test, check + '\n' + MARKER),
            (phase20, phase20_test + '/child', phase20_sample),
            (PACKAGE, phase20_test, phase20_sample),
            (phase20, phase20_test, phase20_sample + ' extra=1'),
            (phase20, phase20_test, phase20_sample + ' token=' + MARKER),
        ]
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp).resolve()
            private, public = root / 'private', root / 'public'
            raw = private / 'raw'
            raw.mkdir(parents=True)
            log = raw / 'full-test.stdout'
            log.write_text(''.join(json.dumps(dict(Action='output', Package=p, Test=t, Output=line + '\n')) + '\n'
                                   for p, t, line in output), encoding='utf-8')
            saved = log.read_bytes()
            evidence.save(raw / 'full-test.json', {'result': 'FAIL', 'exit_code': 1, 'command': ['go', 'test'],
                          'timeout_seconds': 5, 'execution': {},
                          'tests': {dns + '/' + dns_test: 'fail',
                                    phase20 + '/' + phase20_test: 'fail'},
                          'failed_tests': [dns + '/' + dns_test, phase20 + '/' + phase20_test]})
            target = release.native_target()
            with patch.object(evidence, 'fingerprint', return_value=evidence.fingerprint(target, 'unit-test', 'release')):
                evidence.export(private, public, target, 'unit-test', 'release')
            self.assertEqual(log.read_bytes(), saved)
            name = 'commands/full-test.protocol-observations.jsonl'
            projected = (public / name).read_bytes()
            self.assertEqual([json.loads(line)['Output'].rstrip() for line in projected.splitlines()],
                             [bind, retry_close, check, flow, phase20_sample, phase20_final])
            general = (public / 'commands/full-test.stdout').read_bytes()
            failures = (public / 'commands/full-test.failures.jsonl').read_bytes()
            self.assertNotIn(b'phase20_lifecycle', general)
            self.assertNotIn(b'phase20_lifecycle', failures)
            self.assertNotIn(phase20_sample.encode(), general)
            self.assertNotIn(phase20_final.encode(), failures)
            self.assertIn(b'[redacted]', general)
            self.assertIn(b'[redacted]', failures)
            self.assertNotIn(MARKER.encode(), failures)
            self.assertIn(bind.encode(), failures)
            manifest = json.loads((public / 'SHA256_MANIFEST.json').read_bytes())
            self.assertEqual(manifest['files'][name]['sha256'], evidence.sha256(projected))
            self.assertEqual(json.loads((public / 'commands/full-test.json').read_bytes())['exit_code'], 1)
    def test_phase20_lifecycle_observations_are_strict(self):
        package, test = PHASE20_PACKAGE, PHASE20_TEST
        valid = PHASE20_ORIGINAL_OUTPUTS
        for line in valid:
            event = dict(Action='output', Package=package, Test=test, Output='    ' + line + '\n')
            self.assertEqual(evidence.protocol_observation(event), line)
        base = dict(Action='output', Package=package, Test=test, Output=valid[1] + '\n')
        invalid = [
            dict(base, Action='pass'),
            dict(base, Package=PACKAGE),
            dict(base, Test=test + '/child'),
            dict(base, Test='TestOther'),
            dict(base, Output=valid[1].replace('sessions=0', 'session_count=0') + '\n'),
            dict(base, Output=valid[1].replace('goroutines=4', 'goroutines=04') + '\n'),
            dict(base, Output='proxy_interfaces_test.go:1: phase20_lifecycle stage=setup round=0 event=runtime_start result=ok\n'),
            dict(base, Output=('proxy_interfaces_test.go:1: phase20_lifecycle stage=assertion round=1 '
                               'event=failure result=fail check=goroutines baseline=4 actual=16 limit=5\n')),
            dict(base, Output=valid[1] + ' extra=1\n'),
            dict(base, Output='prefix ' + valid[1] + '\n'),
            dict(base, Output=valid[1] + ' password=' + MARKER + '\n'),
            dict(base, Output=valid[1] + ' Authorization: Bearer ' + MARKER + '\n'),
            dict(base, Output=valid[1] + '\r\n'),
            dict(base, Output=valid[1] + '\nsecond line\n'),
            dict(base, Output=valid[1]),
            dict(base, Output=('界' * 171) + '\n'),
            dict(base, Output=('x' * 512) + '\n'),
        ]
        for event in invalid:
            self.assertEqual(evidence.protocol_observation(event), '', event)

    def test_phase20_sql_cleanup_schema(self):
        baseline = ('proxy_interfaces_test.go:420: phase20_lifecycle stage=baseline round=0 '
                    'event=sql_cleanup result=ok initial_watchers=0')
        final = baseline.replace('baseline round=0', 'final round=25').replace('watchers=0', 'watchers=12')
        for line in (baseline, final, final.replace('=ok', '=timeout'), baseline.replace('=ok', '=incomplete')):
            event = phase20_output(line)
            self.assertEqual(evidence.protocol_observation(event), line)
            self.assertEqual(json.loads(evidence.safe_event(json.dumps(event)))['Output'], '[redacted]\n')
        for event in (
            phase20_output(final.replace('round=25', 'round=24')),
            phase20_output(baseline.replace('baseline', 'final')),
            phase20_output(final.replace('final', 'stopped')),
            phase20_output(final.replace('=ok', '=ignored')),
            phase20_output(final.replace('=12', '=012')),
            phase20_output(final.replace('=12', '=-1')),
            phase20_output(final.replace('=12', '=1000000')),
            phase20_output(final + ' token=' + MARKER),
            phase20_output(final, Package=PACKAGE), phase20_output(final, Test=PHASE20_TEST + '/child'),
        ):
            self.assertEqual(evidence.protocol_observation(event), '')

    def test_phase20_goroutine_sample_schema(self):
        baseline = phase20_sample('baseline round=0', 10, 20)
        stopped = phase20_sample('stopped round=25', 20, 30)
        final = phase20_sample('final round=25', 30, 40)
        wide = (phase20_sample('baseline round=0', 9999999999999, 9999999999999)
                .replace('.go:420:', '.go:999999:').replace('num_before=4 num_after=4',
                                                           'num_before=999999999 num_after=999999999')
                .replace('captured=4', 'captured=999999').replace('testing=2', 'testing=999997'))
        empty = (phase20_sample('baseline round=0', 0, 0).replace('captured=4', 'captured=0')
                 .replace('testing=2', 'testing=0').replace('sql_opener=1', 'sql_opener=0')
                 .replace('echo_accept=1', 'echo_accept=0')
                 .replace('truncated=false parse_complete=true', 'truncated=true parse_complete=false'))
        for line in (baseline, stopped, final, wide, empty):
            with self.subTest(valid=line):
                event = phase20_output(line)
                self.assertLessEqual(len(event['Output'].encode('utf-8')), 512)
                self.assertEqual(evidence.protocol_observation(event), line)
                self.assertEqual(json.loads(evidence.safe_event(json.dumps(event)))['Output'], '[redacted]\n')

        for old, new in (
            ('proxy_interfaces_test.go', 'other_test.go'), ('go:420:', 'go:0420:'), ('go:420:', 'go:4\u06620:'),
            ('baseline round=0', 'baseline round=25'), ('baseline round=0', 'stopped round=0'),
            ('baseline round=0', 'warmup round=0'), ('result=observed', 'result=ok'),
            ('num_before=4 num_after=4', 'num_after=4 num_before=4'),
            ('num_before=4', 'num_before=0'), ('num_after=4', 'num_after=0'),
            ('num_after=4', 'num_after=04'), ('num_after=4', 'num_after=4\u0662'),
            ('num_before=4', 'num_before=1000000000'), ('num_before=4', 'num_before=+4'),
            ('stack_begin_ns=10', 'stack_begin_ns=21'), ('stack_begin_ns=10', 'stack_begin_ns=-1'),
            ('stack_end_ns=20', 'stack_end_ns=020'), ('stack_end_ns=20', 'stack_end_ns=10000000000000'),
            ('captured=4', 'captured=3'), ('captured=4', 'captured=1000000'),
            ('testing=2', 'testing=1000000'), ('unknown=0', 'unknown=00'),
            ('sql_rows_wait=0 ', ''), ('sql_tx_wait=0', 'sql_tx_wait=0 sql_tx_wait=0'),
            ('client_session=0', 'client_sessions=0'), ('truncated=false', 'truncated=true'),
            ('parse_complete=true', 'parse_complete=1'),
        ):
            with self.subTest(replacement=(old, new)):
                self.assertEqual(evidence.protocol_observation(phase20_output(baseline.replace(old, new))), '')
        for event in (
            phase20_output(baseline, Action='pass'), phase20_output(baseline, Package=PACKAGE),
            phase20_output(baseline, Test=PHASE20_TEST + '/child'), phase20_output(baseline, Test='TestOther'),
            phase20_output(baseline + ' extra=1'), phase20_output(baseline + ' token=' + MARKER),
            phase20_output(baseline + '\r'), phase20_output(baseline + '\nsecond line'),
            phase20_output(baseline, Output=baseline),
        ):
            with self.subTest(invalid=event):
                self.assertEqual(evidence.protocol_observation(event), '')

    def test_phase20_goroutine_samples_preserve_failing_command_observations(self):
        original = PHASE20_ORIGINAL_OUTPUTS
        baseline = phase20_sample('baseline round=0', 10, 20)
        stopped = phase20_sample('stopped round=25', 20, 30)
        final = phase20_sample('final round=25', 30, 40)
        early_stopped = phase20_sample('stopped round=25', 2, 8)
        early_final = phase20_sample('final round=25', 35, 39)
        overlap_stopped = phase20_sample('stopped round=25', 19, 21)
        overlap_final = phase20_sample('final round=25', 29, 31)
        full = [*original[:2], early_stopped, early_final, baseline, baseline, original[2], overlap_stopped,
                early_final, stopped, stopped, overlap_final, final, final, *original[3:]]
        timeout = ('proxy_interfaces_test.go:420: phase20_lifecycle stage=final round=25 '
                   'event=sql_cleanup result=timeout initial_watchers=12')
        followup = [early_final, *original[:2], baseline, overlap_stopped, *original[2:4], timeout]
        expected = {'full-test': [*original[:2], baseline, original[2], stopped, final, *original[3:]],
                    'default-test': [*original[:2], baseline, *original[2:4], timeout]}
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp).resolve()
            private, public = root / 'private', root / 'public'
            evidence.save(private / 'runner.json', {'source': {}, 'run': {}})
            target = release.native_target()
            raw = private / 'raw'
            failure = dict(Action='fail', Package=PHASE20_PACKAGE, Test=PHASE20_TEST)
            payloads = {}
            for stage, lines in (('full-test', full), ('default-test', followup)):
                events = [phase20_output(line) for line in lines]
                events.append(failure)
                payload = ''.join(json.dumps(event) + '\n' for event in events)
                payloads[stage] = payload.encode('utf-8')
                env = dict(os.environ, SPLICORE_UNIT_TEST_OUTPUT=payload)
                command = [sys.executable, '-c', 'import os, sys; '
                           'sys.stdout.buffer.write(os.environ["SPLICORE_UNIT_TEST_OUTPUT"].encode()); '
                           f'sys.exit({EXIT})']
                with (patch.object(evidence, 'test_context', return_value={}),
                      patch.object(evidence, 'failure_snapshot'),
                      self.assertRaises(release.LoggedFailure) as failed):
                    release.run_logged(command, env, raw, stage, timeout=30)
                self.assertEqual(failed.exception.exit_code, EXIT)
            evidence.export(private, public, target, 'unit-test', 'release')
            for stage, originals in (('full-test', 8), ('default-test', 5)):
                with self.subTest(stage=stage):
                    self.assertEqual((raw / f'{stage}.stdout').read_bytes(), payloads[stage])
                    command = public / 'commands' / stage
                    projected = command.with_suffix('.protocol-observations.jsonl').read_bytes()
                    projected_lines = [json.loads(row)['Output'].rstrip('\n') for row in projected.splitlines()]
                    self.assertEqual(projected_lines, expected[stage])
                    self.assertEqual(sum(' event=goroutine_sample ' not in line for line in projected_lines), originals)
                    for suffix in ('.stdout', '.failures.jsonl'):
                        redacted = command.with_suffix(suffix).read_bytes()
                        self.assertIn(b'[redacted]', redacted)
                        self.assertNotIn(b'phase20_lifecycle', redacted)
                        self.assertIn(b'"Action":"fail"', redacted)
                    status = json.loads(command.with_suffix('.json').read_bytes())
                    self.assertEqual(status['exit_code'], EXIT)
                    self.assertEqual(status['result'], 'FAIL')

    def test_phase20_lifecycle_observation_total_limit(self):
        package = 'github.com/ike-sh/Splicore/internal/splicore/application'
        test = 'TestPhase20ProxyLifetimeAuthRotation25'
        line = 'proxy_interfaces_test.go:370: phase20_lifecycle stage=warmup round=0 event=runtime_start result=ok\n'
        with tempfile.TemporaryDirectory() as temp:
            path = Path(temp) / 'default-test.stdout'
            path.write_text(''.join(json.dumps(dict(Action='output', Package=package, Test=test, Output=line)) + '\n'
                                    for _ in range(257)), encoding='utf-8')
            projected = evidence.protocol_observations(path).splitlines()
        self.assertEqual(len(projected), 257)
        self.assertTrue(all(json.loads(raw).get('Output', '').rstrip().endswith('result=ok') for raw in projected[:256]))
        self.assertEqual(json.loads(projected[-1]), {'Evidence': 'protocol observation scan reached its limit'})


class ComparisonTests(unittest.TestCase):
    def test_tree_identity_and_host_image_drift(self):
        def row(commit, tree, image, node):
            return {'source': {'commit': commit, 'tree': tree}, 'runner': {'image_version': image},
                    'go': {'GOVERSION': 'go1.26.3'}, 'network': {'id': node}, 'resources': {'load_average': [node]},
                    'test_commands': {name: {'command': ['go', 'test'], 'execution': {}}
                                      for name in ('default-test', 'full-test', 'race')}, 'reference': {}, 'windows_port_ranges': None}

        pr = {'linux-amd64': row('pr', 'same-tree', '20261116.376.1', 1)}
        tag = {'linux-amd64': row('tag', 'same-tree', '20261111.127.1', 2)}
        results = comparison.compare(pr, tag, 'same-tree')
        self.assertEqual(results['linux-amd64']['result'], 'DIFFERENCES')
        self.assertEqual(results['linux-amd64']['differences'], [{'field': 'runner.image_version',
                                                                 'pr': '20261116.376.1', 'current': '20261111.127.1'}])
        self.assertEqual(set(results), {'linux-amd64'})
        tag['linux-amd64']['runner']['image_version'] = None
        self.assertEqual(comparison.compare(pr, tag, 'same-tree')['linux-amd64']['result'], 'INCOMPLETE')
        self.assertEqual(comparison.compare(pr, tag, 'different-tree')['linux-amd64']['result'], 'NOT_EXECUTED')


if __name__ == '__main__':
    if sys.argv[1:] == ['--fixture']:
        sys.exit(fixture())
    if len(sys.argv) == 3 and sys.argv[1] == '--run-fixture':
        sys.exit(run_fixture(Path(sys.argv[2])))
    unittest.main()
