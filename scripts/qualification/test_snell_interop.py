"""Exercise the Snell qualification checks without starting a protocol process."""
from contextlib import nullcontext
import errno
import json
from itertools import product
from pathlib import Path
import runpy
import subprocess
import tempfile
import threading
import time
from types import SimpleNamespace
import unittest
from unittest.mock import Mock, patch

SCRIPTS = Path(__file__).resolve().parent
RUNNER = runpy.run_path(str(SCRIPTS / 'snell-interop.py'))
SNELL_MATRIX = runpy.run_path(str(SCRIPTS / 'evidence.py'))['snell_matrix']


class SnellInteropChecks(unittest.TestCase):
    def test_private_case_paths_fit_linux_socket_limit(self):
        helpers = RUNNER['B']
        # Reproduce the hosted checkout length without storing a machine path.
        root = Path('/' + 'x' * 34) / '.local/tmp/spc-12345678'
        suffix = Path('sp-12345678/ctl/core.sock')
        private = set()
        for case in helpers.MATRIX:
            with self.subTest(case=helpers.ident(case)):
                old = root / helpers.ident(case) / suffix
                self.assertGreaterEqual(len(old.as_posix().encode()), 108)
                work = RUNNER['case_scratch'](root, case)
                self.assertEqual(work.parent, root)
                self.assertNotIn(work, private)
                private.add(work)
                self.assertLess(len((work / suffix).as_posix().encode()), 108)

    def test_clean_stop_rejects_early_exit_timeout_and_forced_cleanup(self):
        stop = RUNNER['fully_stopped']
        clean = {'started': True, 'already_exited': False, 'graceful_cli_exit': 0, 'returncode': 0}
        self.assertTrue(stop(clean))
        for field in ('already_exited', 'graceful_timeout', 'terminate', 'kill'):
            with self.subTest(field=field):
                self.assertFalse(stop(dict(clean, **{field: True})))
        self.assertFalse(stop(dict(clean, started=False)))
        self.assertFalse(stop(dict(clean, returncode=1)))
        self.assertFalse(stop({'started': True, 'already_exited': False}))

    def test_idleness_requires_all_binding_and_listener_counters_zero(self):
        idle = RUNNER['sessions_idle']
        keys = RUNNER['ACTIVE_COUNTERS']
        zero = dict.fromkeys(keys, 0)
        scopes = ('inbound', 'binding')
        self.assertTrue(idle(dict.fromkeys(scopes, zero)))
        for scope in scopes:
            for key in keys:
                with self.subTest(scope=scope, key=key):
                    snapshot = dict.fromkeys(scopes, zero)
                    snapshot[scope] = dict(zero, **{key: 1})
                    self.assertFalse(idle(snapshot))


class SnellRelayObservation(unittest.TestCase):
    def setUp(self):
        self.tap = RUNNER['B'].WireTap(0)
        self.addCleanup(lambda: self.assertTrue(self.tap.close()))

    def test_forwarded_reply_precedes_accounting(self):
        # Pause the real copy loop after forwarding, before it can record the bytes.
        row = dict(backend_connected=True, c2s=61, s2c=0)
        self.tap.rows.append(row)
        forwarded, release = threading.Event(), threading.Event()
        source, destination = Mock(), Mock()
        source.recv.side_effect = [b'r' * 59, b'']

        def send(data):
            forwarded.set()
            release.wait(3)

        destination.sendall.side_effect = send
        worker = threading.Thread(target=self.tap.copy, args=(source, destination, row, 's2c'))
        worker.start()
        try:
            self.assertTrue(forwarded.wait(2))
            self.assertEqual(self.tap.after(0)[0]['s2c'], 0)
            wait = self.tap.progress.wait

            def publish(timeout):
                release.set()
                return wait(timeout)

            with patch.object(self.tap.progress, 'wait', side_effect=publish) as blocked:
                snapshot = self.tap.after(0, bidirectional_until=time.monotonic() + 2)
            blocked.assert_called()
            self.assertEqual(snapshot[0]['s2c'], 59)
        finally:
            release.set()
            worker.join(3)
        self.assertFalse(worker.is_alive())

    def test_only_one_new_connected_row_can_prove_both_directions(self):
        bidirectional = RUNNER['B'].bidirectional
        self.tap.rows.append(dict(backend_connected=True, c2s=1, s2c=1))
        cursor = self.tap.cursor()
        self.tap.rows.extend([dict(backend_connected=True, c2s=1, s2c=0),
                              dict(backend_connected=True, c2s=0, s2c=1),
                              dict(backend_connected=False, c2s=1, s2c=1)])
        with patch.object(self.tap.progress, 'wait', side_effect=AssertionError('unexpected wait')):
            self.assertFalse(bidirectional(self.tap.after(cursor)))
            expired = self.tap.after(cursor, bidirectional_until=0)
            self.tap.rows[-1]['backend_connected'] = True
            self.assertTrue(bidirectional(self.tap.after(cursor, bidirectional_until=time.monotonic() + 1)))
        self.assertFalse(bidirectional(expired))

    def test_failed_send_cannot_supply_missing_direction(self):
        row = dict(backend_connected=True, c2s=61, s2c=0)
        source, destination = Mock(), Mock()
        source.recv.return_value = b'reply'
        destination.sendall.side_effect = BrokenPipeError()
        self.tap.copy(source, destination, row, 's2c')
        self.assertEqual(row['s2c'], 0)
        self.assertFalse(RUNNER['B'].bidirectional([row]))

    def test_target_and_relay_share_one_capped_window(self):
        observe = RUNNER['B'].observe_trial
        for now, deadline in ((1.0, 1.1), (3.98, 4.0)):
            with self.subTest(now=now):
                clock = Mock()
                clock.monotonic.side_effect = [now, now, deadline - .005]
                fixture = SimpleNamespace(lock=threading.Lock(), sent=Mock(), events=[])
                with (patch.dict(observe.__globals__, {'time': clock}),
                      patch.object(self.tap.progress, 'wait', return_value=False) as wait):
                    self.assertEqual(observe(fixture, self.tap, 0, 0, 'correct', True), ([], []))
                self.assertAlmostEqual(fixture.sent.wait.call_args.args[0], deadline - now)
                self.assertAlmostEqual(wait.call_args.args[0], .005)
                clock.sleep.assert_not_called()

    def test_wrong_key_keeps_full_observation_and_bad_reply_never_waits_for_success(self):
        observe = RUNNER['B'].observe_trial
        clock = Mock()
        clock.monotonic.return_value = 1
        fixture = SimpleNamespace(lock=threading.Lock(), sent=Mock(), events=[])
        with (patch.dict(observe.__globals__, {'time': clock}),
              patch.object(self.tap.progress, 'wait', side_effect=AssertionError('unexpected relay wait'))):
            observe(fixture, self.tap, 0, 0, 'wrong', True)
            observe(fixture, self.tap, 0, 0, 'correct', False)
        clock.sleep.assert_called_once_with(RUNNER['B'].NEGATIVE_OBSERVE_SECS - 1)
        fixture.sent.wait.assert_not_called()


class SnellSetupDiagnostics(unittest.TestCase):
    CASE = ('mihomo', 6, 'splicore', 6)
    CASE_ID = 'mihomo-v6--splicore-v6'
    MESSAGE = 'arbitrary-private-diagnostic-marker'
    PATH = '/unpublished/fixture-private-path-marker'
    CREDENTIAL = 'Synthetic-Snell-fixture-token-one'
    COUNTS = {'PASS': 0, 'FAIL': 0, 'NOT_EXECUTED': 30, 'checks_pass': False}

    def run_fixture(self, *, directory_error=False, apply_failure=None, backend_exit=None, cleanup_error=False,
                    cleanup_leak=False, cleanup_security=False):
        run_case = RUNNER['run_case']
        helpers, core = RUNNER['B'], RUNNER['Core']
        private_text = f'{self.MESSAGE} {self.PATH} {self.CREDENTIAL}'

        def fail_directories(*_):
            cause = PermissionError(errno.EACCES, self.MESSAGE, self.PATH)
            cause.winerror = 5  # Inject both OS code fields on every platform.
            raise RuntimeError(private_text) from cause

        def initialize(instance, commands, scratch):
            instance.commands = commands
            instance.config = scratch / 'unused-bootstrap.yaml'
            instance.process = helpers.Process(commands, 'splicore', [])
            instance.process.proc = SimpleNamespace(poll=lambda: backend_exit)
            if cleanup_leak:
                instance.process.log.write_text(commands.psks[0], encoding="utf-8")

        def run_cli(args, **_):
            command = args[1:3]
            if command == ['inbound', 'plan']:
                return subprocess.CompletedProcess(args, 0, b'{}', b'')
            self.assertEqual(command, ['inbound', 'apply'])
            if apply_failure == 'exit':
                stderr = f'port_conflict: {self.MESSAGE} {self.PATH}\n'.encode()
                return subprocess.CompletedProcess(args, 47, b'', stderr)
            if apply_failure == 'timeout':
                raise subprocess.TimeoutExpired(args, 12)
            binding = b'{"inbound_id": "fixture-inbound", "bindings": [{"binding_id": "fixture-binding"}]}'
            return subprocess.CompletedProcess(args, 0, binding, b'')

        def unexpected(*_, **__):
            self.fail('unexpected process, socket, sleep, or payload trial')

        lease = nullcontext(SimpleNamespace(getsockname=lambda: ('127.0.0.1', 32001)))
        tap = SimpleNamespace(port=32002, close=lambda: True, after=lambda _: [])
        clean_stop = {'started': True, 'already_exited': False, 'graceful_cli_exit': 0, 'returncode': 0}
        socket_probe = Mock(return_value=nullcontext())
        close_error = RuntimeError(private_text) if cleanup_error else None
        if cleanup_security:
            close_error = RUNNER['SecurityStop']('known fixture security stop')
        close = Mock(return_value=clean_stop, side_effect=close_error)
        no_publish = Mock(side_effect=OSError('later evidence I/O'))
        # Let a successful setup reach export, then stop before any payload trials.
        export = Mock(side_effect=RuntimeError(private_text))
        globals_override = {
            'secrets': SimpleNamespace(token_hex=Mock(side_effect=['fixture-token-one', 'fixture-token-two',
                                                                  'fixture-token-three'])),
            'subprocess': SimpleNamespace(run=run_cli, TimeoutExpired=subprocess.TimeoutExpired,
                                          DEVNULL=subprocess.DEVNULL, Popen=unexpected),
            'socket': SimpleNamespace(socket=unexpected, create_connection=socket_probe),
            'time': SimpleNamespace(monotonic=lambda: 0, sleep=unexpected),
        }
        if cleanup_security:
            globals_override['publish_process'] = no_publish
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            pub, scratch = root / 'public', root / 'fixture-private-path-marker'
            pub.mkdir()
            directory_patch = (patch.object(RUNNER['Commands'], '__init__', fail_directories)
                               if directory_error else nullcontext())
            with (patch.dict(run_case.__globals__, globals_override),
                  directory_patch,
                  patch.object(helpers, 'listen', return_value=lease) as listen,
                  patch.object(helpers, 'WireTap', return_value=tap),
                  patch.object(helpers, 'check_rebind', return_value={'rebound': True}),
                  patch.object(helpers, 'trial', unexpected),
                  patch.object(core, '__init__', initialize),
                  patch.object(core, 'close', close),
                  patch.object(core, 'export', export),
                  (pub / 'results.jsonl').open('w', encoding='utf-8') as raw):
                counts, stopped = run_case(self.CASE, {'splicore': scratch / 'unused-splicore'},
                                           pub, scratch, raw, lifecycle=True)
            if cleanup_security:
                self.assertEqual(stopped, dict(case=self.CASE_ID, phase='final', message='known fixture security stop'))
                no_publish.assert_not_called()
            elif cleanup_leak:
                self.assertEqual(stopped, dict(case=self.CASE_ID, phase='final',
                                               message='synthetic PSK exposed in ordinary Splicore process log'))
            elif cleanup_error:
                self.assertEqual(stopped, dict(case=self.CASE_ID, phase='final', category='cleanup_error'))
            else:
                self.assertIsNone(stopped)
            self.assertEqual(counts, self.COUNTS)
            if directory_error:
                listen.assert_not_called()
            if directory_error or apply_failure is not None or backend_exit is not None:
                export.assert_not_called()
                socket_probe.assert_not_called()
            else:
                export.assert_called_once()
                socket_probe.assert_called_once_with(('127.0.0.1', 32001), .12)
            if cleanup_error:
                close.assert_called_once()
            (pub / 'summary.json').write_text(json.dumps({'passed': False, 'cases': {self.CASE_ID: counts}}),
                                              encoding='utf-8')
            records = [json.loads(line) for line in (pub / 'results.jsonl').read_text(encoding='utf-8').splitlines()]
            matrix = SNELL_MATRIX(pub)
        self.assertIs(matrix['passed'], False)
        self.assertEqual(matrix['cases'], {self.CASE_ID: self.COUNTS})
        expected_cells = set(product(('export-correct', 'manual-wrong', 'restart-correct', 'rotation-old',
                                      'rotation-new'), ('tcp', 'udp'), ('ipv4', 'ipv6', 'domain')))
        for trials in ([row for row in records if 'outcome' in row], matrix['trials']):
            self.assertEqual(len(trials), 30)
            self.assertEqual({(row['phase'], row['transport'], row['address_kind']) for row in trials}, expected_cells)
            self.assertEqual({row['outcome'] for row in trials}, {'NOT_EXECUTED'})
        self.assert_private_text_absent(matrix)
        return records, matrix

    def assert_private_text_absent(self, value):
        serialized = json.dumps(value)
        for marker in (self.MESSAGE, 'fixture-private-path-marker', self.CREDENTIAL):
            self.assertNotIn(marker, serialized)

    def assert_setup_error(self, records, matrix, step, last_completed, error_type, *, omitted_fields=()):
        errors = [row for row in records if row.get('kind') == 'stage_error']
        self.assertEqual(len(errors), 1)
        base = dict(case=self.CASE_ID, phase='setup', kind='stage_error', step=step, last_completed=last_completed)
        chain = errors[0]['diagnostics']
        self.assertEqual(errors[0], dict(base, error={'type': error_type}, diagnostics=chain))
        projected = [{key: value for key, value in item.items() if key not in omitted_fields} for item in chain]
        self.assertEqual(matrix['lifecycle'][0], dict(base, error_type=error_type, diagnostics=projected))
        self.assertFalse(any(row.get('kind') == 'setup_complete' for row in records))
        self.assert_private_text_absent(records)
        return chain

    def assert_diagnostic(self, diagnostic, functions, **fields):
        stack = diagnostic['stack']
        self.assertEqual([frame['function'] for frame in stack], list(functions))
        for frame in stack:
            self.assertEqual(set(frame), {'function', 'line'})
            self.assertIs(type(frame['line']), int)
            self.assertGreater(frame['line'], 0)
        self.assertEqual(diagnostic, dict(fields, stack=stack))

    def test_command_directories_failure_retains_previous_step_and_os_cause(self):
        records, matrix = self.run_fixture(directory_error=True)
        chain = self.assert_setup_error(records, matrix, 'command_directories', 'case_credentials', 'RuntimeError')
        self.assertEqual(len(chain), 2)
        self.assert_diagnostic(chain[0], ('run_case',), type='RuntimeError', reason='operation_error')
        self.assert_diagnostic(chain[1], (), type='PermissionError', reason='os_error', errno=errno.EACCES, winerror=5)

    def test_inbound_apply_retains_plan_checkpoint_and_distinguishes_exit_from_timeout(self):
        cases = (
            ('exit', dict(reason='command_exit', returncode=47, timed_out=False, cli_code='port_conflict')),
            ('timeout', dict(reason='command_timeout', returncode=None, timed_out=True, cli_code=None)),
        )
        for failure, details in cases:
            with self.subTest(failure=failure):
                records, matrix = self.run_fixture(apply_failure=failure)
                # The public projection drops nullable command codes rather than coercing them.
                omitted = ('returncode', 'cli_code') if failure == 'timeout' else ()
                chain = self.assert_setup_error(records, matrix, 'inbound_apply', 'plan_write', 'CLICommandFailure',
                                                omitted_fields=omitted)
                self.assertEqual(len(chain), 1)
                self.assert_diagnostic(chain[0], ('run_case', 'managed', 'apply', 'cli', 'run'),
                                       type='CLICommandFailure', **details)

    def test_backend_ready_failure_retains_binding_checkpoint_and_original_child_exit(self):
        records, matrix = self.run_fixture(backend_exit=73)
        chain = self.assert_setup_error(records, matrix, 'backend_ready', 'binding_shape', 'ProcessExitedBeforeReady')
        self.assertEqual(len(chain), 1)
        self.assert_diagnostic(chain[0], ('run_case', 'wait_tcp', 'ready'),
                               type='ProcessExitedBeforeReady', reason='process_exited_before_ready', returncode=73)

    def test_cleanup_exception_is_separate_from_primary_and_does_not_fill_trials(self):
        baseline, _ = self.run_fixture(apply_failure='exit')
        records, matrix = self.run_fixture(apply_failure='exit', cleanup_error=True)
        self.assert_setup_error(records, matrix, 'inbound_apply', 'plan_write', 'CLICommandFailure')
        self.assertEqual(records[0], baseline[0])
        cleanup, = [row for row in records if row.get('kind') == 'cleanup_error']
        chain = cleanup['diagnostics']
        self.assertEqual(cleanup, dict(case=self.CASE_ID, phase='final', kind='cleanup_error',
                                       step='core_cleanup', diagnostics=chain))
        self.assertEqual(len(chain), 1)
        self.assert_diagnostic(chain[0], ('run_case', 'graceful'), type='RuntimeError', reason='operation_error')
        self.assertEqual(matrix['lifecycle'][1], cleanup)

    def test_cleanup_failure_still_checks_process_log_and_security_stops(self):
        records, matrix = self.run_fixture(apply_failure='exit', cleanup_error=True, cleanup_leak=True)
        self.assertEqual(records[0]['step'], 'inbound_apply')
        self.assertEqual(matrix['lifecycle'][0]['step'], 'inbound_apply')
        self.assertTrue(any(row.get('kind') == 'security_stop' and row.get('phase') == 'final' for row in records))
        self.assertTrue(all(row.get('stage') == 'security_stop' for row in records if 'outcome' in row))
        self.assertNotIn('fixture-token-one', json.dumps(records))

    def test_close_security_stop_precedes_evidence_io(self):
        records, matrix = self.run_fixture(apply_failure='exit', cleanup_security=True)
        self.assertEqual(matrix['lifecycle'][0]['step'], 'inbound_apply')
        self.assertEqual([x['kind'] for x in records if x.get('phase') == 'final' and 'kind' in x][:1],
                         ['security_stop'])
        self.assertTrue(all(row.get('stage') == 'security_stop' for row in records if 'outcome' in row))

    def test_setup_complete_projects_only_after_backend_ready(self):
        records, matrix = self.run_fixture()
        complete = dict(case=self.CASE_ID, phase='setup', kind='setup_complete', step='backend_ready')
        self.assertEqual(records[0], complete)
        self.assertEqual(matrix['lifecycle'][0], complete)
        self.assertEqual((records[1]['phase'], records[1]['step']), ('export-correct', 'export'))

    def test_public_projection_drops_invalid_fields_and_caps_diagnostics(self):
        hidden = {'message': self.MESSAGE, 'path': self.PATH, 'psk': self.CREDENTIAL}
        setup = dict(case=self.CASE_ID, phase='setup')
        frame = {'function': 'run_case', 'line': 42}
        chain = [
            dict(hidden, type='CLICommandFailure', reason='command_exit', cli_code='port_conflict', returncode=47,
                 timed_out=False, stack=[dict(frame, **hidden), {'function': self.PATH, 'line': 10},
                                         {'function': 'run', 'line': True}, {'function': 'start', 'line': 0},
                                         {'function': 'wait_tcp', 'line': 10001}, None,
                                         {'function': 'cli', 'line': 10000}, {'function': 'apply', 'line': 41},
                                         {'function': 'managed', 'line': 40}]),
            dict(hidden, type=self.CREDENTIAL, reason=self.MESSAGE, cli_code=self.PATH, returncode=1 << 32,
                 errno=True, winerror=-(1 << 31) - 1, timed_out=1, stack={}),
            dict(type='OSError', reason='os_error', errno=errno.EACCES, winerror=5),
            dict(type='RuntimeError', reason='operation_error'),
            dict(type='TimeoutError', reason='timeout'),
        ]
        records = [
            dict(setup, **hidden, kind='stage_error', step=self.PATH, last_completed=self.CREDENTIAL,
                 error={'type': self.MESSAGE, 'message': self.MESSAGE}, diagnostics=chain),
            dict(setup, kind='setup_complete', step='binding_shape'),
            dict(setup, kind='setup_complete', step='backend_ready', phase='final'),
            dict(setup, kind='cleanup_error', step='core_cleanup'),
            dict(setup, kind='cleanup_error', step=self.PATH, phase='final'),
            dict(setup, **hidden, phase='export-correct', outcome='NOT_EXECUTED', transport='tcp', address_kind='ipv4',
                 request_sha256=self.PATH, trace={'response_bytes': 65536, 'response_sha256': self.CREDENTIAL},
                 target_threads_joined=1, processes_alive=False, target_ingress=-1),
        ]
        summary = dict(passed=1, cases={self.CASE_ID: {'PASS': True, 'FAIL': -1, 'NOT_EXECUTED': 31,
                                                      'checks_pass': 1, **hidden}, self.PATH: self.COUNTS})
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            (root / 'results.jsonl').write_text(''.join(json.dumps(row) + '\n' for row in records), encoding='utf-8')
            (root / 'summary.json').write_text(json.dumps(summary), encoding='utf-8')
            matrix = SNELL_MATRIX(root)
        self.assert_private_text_absent(matrix)
        self.assertEqual(matrix, {
            'schema': 1, 'passed': False, 'cases': {self.CASE_ID: {}},
            'trials': [dict(case=self.CASE_ID, phase='export-correct', outcome='NOT_EXECUTED', transport='tcp',
                            address_kind='ipv4', processes_alive=False)],
            'lifecycle': [dict(setup, kind='stage_error', diagnostics=[
                dict(type='CLICommandFailure', reason='command_exit', cli_code='port_conflict', returncode=47,
                     timed_out=False, stack=[frame, {'function': 'cli', 'line': 10000},
                                             {'function': 'apply', 'line': 41}]),
                {'type': 'other'},
                dict(type='OSError', reason='os_error', errno=errno.EACCES, winerror=5),
                dict(type='RuntimeError', reason='operation_error'),
            ])],
        })


if __name__ == '__main__':
    unittest.main()
