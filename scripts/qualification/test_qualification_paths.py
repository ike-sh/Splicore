"""Regression tests for the qualification wrapper's evidence path contract.

Go and Snell probes are mocked here. The standalone argument guard is exercised
at its real output-creation boundary, before it can start a peer. Stage metadata
checks use a synthetic subprocess and real filesystem entries in a temp fixture.
"""
from contextlib import ExitStack, redirect_stderr, redirect_stdout
import errno
import hashlib
import io
import json
import os
from pathlib import Path
import runpy
import stat
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

SCRIPTS = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(SCRIPTS))
import release

PEERS = ('SPLICORE_VLESS_ENCRYPTION_REFERENCE', 'SPLICORE_XHTTP_H3_REFERENCE',
         'SPLICORE_PHASE34_WG_REFERENCE', 'SPLICORE_PHASE34_XRAY_REFERENCE')


class ReachesOutputCreation(Exception):
    pass


class EvidenceOutputBoundary(unittest.TestCase):
    def test_cli_rejects_non_ci_external_evidence_before_launch(self):
        outside = SCRIPTS.parent.parent / 'splicore-evidence-validation-only'
        with patch.dict(os.environ, GITHUB_ACTIONS='', RUNNER_TEMP=str(outside.parent)):
            for action in ('build', 'qualify', 'smoke'):
                argv = ['release.py', action, '--target', 'linux-amd64',
                        '--evidence-dir', str(outside), '--runtime-binary', 'fixture']
                with self.subTest(action=action), patch.object(sys, 'argv', argv), \
                        patch.object(release, action) as launch:
                    with self.assertRaisesRegex(RuntimeError, r'\.local/ boundary'):
                        release.main()
                    launch.assert_not_called()

    def test_hosted_exception_is_limited_to_runner_temp(self):
        with tempfile.TemporaryDirectory() as tmp:
            parent = Path(tmp).resolve()
            checkout, runner = parent / 'checkout', parent / 'runner'
            checkout.mkdir()
            runner.mkdir()
            raw = runner / 'splicore-private/raw'
            with patch.object(release, 'ROOT', checkout), \
                    patch.object(release.local_paths, 'canonical_root', return_value=checkout), \
                    patch.dict(os.environ, GITHUB_ACTIONS='true', RUNNER_TEMP=str(runner)):
                self.assertEqual(release.evidence_output(raw), raw)
                with self.assertRaisesRegex(RuntimeError, r'\.local/ boundary'):
                    release.evidence_output(parent / 'elsewhere')
                self.assertFalse(raw.exists())


class QualificationEvidencePaths(unittest.TestCase):
    def setUp(self):
        fixture = tempfile.TemporaryDirectory()
        self.addCleanup(fixture.cleanup)
        self.root = Path(fixture.name).resolve()
        self.checkout = self.root/'source'
        self.checkout.mkdir()
        (self.checkout/'.git').mkdir()
        (self.checkout/'go.mod').touch()
        self.temp = self.root/'temp'
        self.temp.mkdir()
        self.target = 'linux-amd64'
        self.props = {'commit': 'a'*40, 'binary_sha256': release.digest(b'test core')}
        self.snell_dirs = []
        self.log = io.StringIO()
        mocks = ExitStack()
        self.addCleanup(mocks.close)
        mocks.enter_context(patch.object(release, 'ROOT', self.checkout))
        # This inert source marker is not a Git checkout. Mock only the new
        # outer output/root contract here; these tests exercise stage/evidence
        # behavior. Real canonical-root and .local validation are tested against
        # the maintainer checkout, without creating another repository.
        original_output = release.local_paths.output_path
        mocks.enter_context(patch.object(release.local_paths, 'output_path', side_effect=lambda root, value, **kw:
            Path(value).resolve() if root == self.checkout else original_output(root, value, **kw)))
        original = release.excluded_local_evidence
        # The source marker is deliberately an inert fixture, not another Git
        # checkout. Simulate only its local exclude receipt; real exclusion and
        # forced-tracking rejection have separate regressions below.
        mocks.enter_context(patch.object(release, 'excluded_local_evidence', side_effect=lambda path, root:
            root / '.local' in path.parents if root == self.checkout else original(path, root)))
        mocks.enter_context(patch.object(release.tempfile, 'gettempdir', return_value=str(self.temp)))
        mocks.enter_context(patch.object(release, 'native_target', return_value=self.target))
        mocks.enter_context(patch.object(release, 'identity', return_value={'commit': self.props['commit']}))
        mocks.enter_context(patch.dict(os.environ, dict.fromkeys(PEERS, str(self.checkout/'go.mod'))))
        mocks.enter_context(patch.dict(os.environ, {'SPLICORE_PRIVATE_NETNS': '1'}))
        mocks.enter_context(redirect_stdout(self.log))
        self.snell = mocks.enter_context(patch.object(release, 'qualify_snell', side_effect=self.snell_stage))
        self.go = mocks.enter_context(patch.object(release, 'run_logged', return_value={'result': 'PASS'}))
        mocks.enter_context(patch.object(release, 'check_behavior'))

    def invoke(self, out=None, evidence=None):
        build = out or self.checkout/'.local/build/release'
        binary = build/self.target/'splicore'
        binary.parent.mkdir(parents=True, exist_ok=True)
        binary.write_bytes(b'test core')
        release.save(binary.with_name('build.json'), self.props)
        argv = ['release.py','qualify','--target',self.target]
        for flag, val in (('--output', out), ('--evidence-dir', evidence)):
            if val is not None:
                argv.extend((flag,str(val)))
        with patch.object(sys, 'argv', argv):
            release.main()
        self.assertTrue(json.loads(binary.with_name('qualification.json').read_bytes())['all_native_gates_passed'])
        return self.snell_dirs[-1]

    def snell_stage(self, binary, meta, target, env, directory):
        self.snell_dirs.append(directory)
        self.assertEqual(directory/'persistence', Path(env['SPLICORE_PERSISTENCE_EVIDENCE']))
        self.assertEqual(Path(env['TMPDIR']), Path(env['GOTMPDIR']))
        self.assertNotEqual(Path(env['TMPDIR']), directory)
        for name in ('plan','results','summary'):
            # Keep the real evidence names without simulating network success.
            self.assertTrue((directory/'persistence').is_dir())
            f = directory/'snell-interop-matrix'/(name+('.jsonl' if name=='results' else '.json'))
            f.parent.mkdir(exist_ok=True)
            f.write_text('{}\n', encoding='utf-8')
        evidence = directory/'snell-interop.stderr'
        evidence.write_text('synthetic test-stage evidence\n', encoding='utf-8')
        return {'result': 'PASS'}

    def assert_default_path(self, path):
        self.assertEqual(path.parent,self.checkout/'.local/evidence')
        self.assertEqual(path,path.resolve(strict=True))
        self.assertIn(self.checkout/'.local',path.parents)
        if os.name=='posix':
            self.assertEqual(path.stat().st_mode&0o777,0o700)
        self.assertIn('Qualification evidence directory: '+str(path),self.log.getvalue())

    def test_omitted_evidence_with_default_cli_output(self):
        destination=self.invoke()
        self.assert_default_path(destination)
        self.assertFalse((self.checkout/'build/release/qualification').exists())
        self.assertTrue((destination/'snell-interop-matrix/results.jsonl').is_file())

    def test_omitted_evidence_with_custom_output_and_two_runs(self):
        out=self.root/'release-output'
        first=self.invoke(out=out)
        second=self.invoke(out=out)
        self.assert_default_path(first)
        self.assert_default_path(second)
        self.assertNotEqual(first,second)
        self.assertTrue((first/'snell-interop-matrix/summary.json').is_file())
        self.assertFalse((out/'qualification').exists())

    def test_explicit_official_layout_is_unchanged(self):
        raw=self.root/'runner-temp/splicore-private/raw'
        raw.mkdir(parents=True)
        (raw/'release-build.stdout').touch()
        self.assertEqual(self.invoke(evidence=raw),raw)
        self.assertTrue((raw/'release-build.stdout').is_file())
        self.assertTrue((raw/'persistence').is_dir())
        self.assertTrue((raw/'snell-interop-matrix/plan.json').is_file())
        self.assertEqual(list(self.temp.iterdir()),[])

    def assert_rejected(self, **kwargs):
        with self.assertRaisesRegex(RuntimeError,'qualification evidence must be outside a source checkout'):
            self.invoke(**kwargs)
        self.snell.assert_not_called()
        self.go.assert_not_called()
        self.assertFalse((self.checkout/'.local/build/release'/self.target/'qualification.json').exists())

    def test_explicit_source_and_dotdot_paths_reject_before_any_probe(self):
        for path in (self.checkout/'raw',self.root/'temp/../source/not-created'):
            with self.subTest(path=path):
                self.assert_rejected(evidence=path)
                self.assertFalse(path.resolve().exists())

    def test_temp_inside_another_checkout_is_not_reused(self):
        checkout=self.root/'another-checkout'
        checkout.mkdir()
        (checkout/'.git').touch()  # also covers a Git worktree marker
        tmp=checkout/'scratch'
        tmp.mkdir()
        with patch.object(release.tempfile,'gettempdir',return_value=str(tmp)):
            self.assert_default_path(self.invoke())
        self.assertEqual(list(tmp.iterdir()),[])

    def test_symlink_or_junction_into_source_is_rejected(self):
        link=self.root/'alias-into-source'
        try:
            link.symlink_to(self.checkout,target_is_directory=True)
        except OSError:
            if os.name!='nt':
                self.skipTest('directory aliases unavailable on this host')
            j=subprocess.run(['cmd.exe','/d','/c','mklink','/J',str(link),str(self.checkout)],capture_output=True)
            if j.returncode:
                self.skipTest('directory aliases unavailable on this host')
            self.addCleanup(os.rmdir,link)
        else:
            self.addCleanup(link.unlink)
        self.assertEqual(link.resolve(),self.checkout)
        self.assert_rejected(evidence=link/'raw')
        # A preexisting nested alias must not send private persistence or Snell data into source.
        raw=self.root/'external-raw'
        raw.mkdir()
        sub=raw/'persistence'
        try:
            sub.symlink_to(self.checkout,target_is_directory=True)
        except OSError:
            j=subprocess.run(['cmd.exe','/d','/c','mklink','/J',str(sub),str(self.checkout)],capture_output=True)
            self.assertEqual(j.returncode,0)
            self.addCleanup(os.rmdir,sub)
        else:
            self.addCleanup(sub.unlink)
        self.assert_rejected(evidence=raw)
        self.assertFalse((self.checkout/'raw').exists())
        with patch.object(release.tempfile,'gettempdir',return_value=str(link)):
            self.assert_default_path(self.invoke())

    def test_failure_retains_evidence_and_original_exit_code(self):
        def fail(*a):
            self.snell_stage(*a)
            raise release.LoggedFailure('snell-interop',{'result':'FAIL','exit_code':23})
        self.snell.side_effect=fail
        with self.assertRaises(release.LoggedFailure) as got:
            self.invoke()
        self.assertEqual(got.exception.exit_code,23)
        destination=self.snell_dirs[0]
        self.assert_default_path(destination)
        self.assertTrue((destination/'snell-interop.stderr').is_file())
        self.assertTrue((destination/'snell-interop-matrix/results.jsonl').is_file())
        self.assertFalse((self.checkout/'.local/build/release'/self.target/'qualification.json').exists())
        self.go.assert_not_called()

    def test_standalone_guard_rejects_checkout_and_accepts_wrapper_path(self):
        runner_path=SCRIPTS/'qualification/snell-interop.py'
        entry=runpy.run_path(str(runner_path))['main']
        allowed=self.invoke()/'snell-interop-matrix-validation-only'
        for where in (SCRIPTS.parent/'build/qualification-no-write',allowed):
            args=[str(runner_path),'--splicore','dummy','--mihomo','dummy','--sing-box','dummy','--out',str(where)]
            err=io.StringIO()
            with (patch.object(sys,'argv',args),redirect_stderr(err),
                  patch('platform.system', return_value='Linux'), patch('platform.machine', return_value='x86_64'),
                  patch('pathlib.Path.mkdir',side_effect=ReachesOutputCreation)):
                if where==allowed:
                    with self.assertRaises(ReachesOutputCreation):
                        entry()
                    self.assertEqual(err.getvalue(),'')
                else:
                    with self.assertRaises(SystemExit) as got:
                        entry()
                    self.assertEqual(got.exception.code,2)
                    self.assertIn('--out must not target a source checkout',err.getvalue())
            self.assertFalse(where.exists())


class StageEvidencePaths(unittest.TestCase):
    STAGE = 'default-test'
    TARGET = 'windows-amd64'
    EXIT = 23
    PROTECTED = b'{"checkout": "protected fixture"}\n'
    FOREIGN = b'{"origin": "another writer"}\n'
    POLICY_ERROR = 'Missing/failed/skipped required behaviors: '

    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        root = Path(temp.name).resolve()
        self.checkout = root / 'checkout'
        self.checkout.mkdir()
        (self.checkout / '.git').mkdir()
        (self.checkout / 'go.mod').touch()
        self.protected = self.checkout / 'protected.json'
        self.protected.write_bytes(self.PROTECTED)
        self.absent = self.checkout / 'must-stay-absent.json'
        self.raw = root / 'evidence'
        self.raw.mkdir()
        self.metadata = self.raw / (self.STAGE + '.json')
        self.sidecar = self.raw / (self.STAGE + '.failure.json')
        self.marker = root / 'child-started'
        self.events = root / 'fixture-events'
        self.events.write_bytes(b'fixture stdout\n')
        profile = self.checkout / 'distribution/qualification-profile.json'
        profile.parent.mkdir()
        profile.write_bytes(b'{}\n')

        self.log = io.StringIO()
        mocks = ExitStack()
        self.addCleanup(mocks.close)
        mocks.enter_context(patch.object(release, 'ROOT', self.checkout))
        # This inert source marker is not a Git checkout. Mock only the new
        # outer output/root contract here; these tests exercise stage/evidence
        # behavior. Real canonical-root and .local validation are tested against
        # the maintainer checkout, without creating another repository.
        original_output = release.local_paths.output_path
        mocks.enter_context(patch.object(release.local_paths, 'output_path', side_effect=lambda root, value, **kw:
            Path(value).resolve() if root == self.checkout else original_output(root, value, **kw)))
        mocks.enter_context(patch.dict(os.environ, {'GITHUB_ACTIONS': ''}))
        mocks.enter_context(redirect_stdout(self.log))
        # Do not start Go or consult host resources/network for evidence context.
        mocks.enter_context(patch.object(release.evidence, 'test_context', return_value={}))
        mocks.enter_context(patch.object(release.evidence, 'resources', return_value={'logical_cpus': 1}))
        mocks.enter_context(patch.object(release.evidence, 'namespace', return_value={'private': False}))
        mocks.enter_context(patch.object(release.evidence, 'local_sockets', return_value=[]))

    def run_stage(self, exit_code=0, *, directory=None, stage=None, competing_metadata=False, runner=None, **options):
        script = (
            'from pathlib import Path\n'
            'import sys\n'
            'Path(sys.argv[1]).write_bytes(b"child started\\n")\n'
            'sys.stdout.buffer.write(Path(sys.argv[2]).read_bytes())\n'
            'sys.stderr.buffer.write(b"fixture stderr\\n")\n'
            'if len(sys.argv) > 4:\n'
            '    with Path(sys.argv[4]).open("xb") as stream:\n'
            '        stream.write(bytes.fromhex(sys.argv[5]))\n'
            'raise SystemExit(int(sys.argv[3]))\n'
        )
        args = [sys.executable, '-I', '-S', '-c', script,
                str(self.marker), str(self.events), str(exit_code)]
        if competing_metadata:
            args.extend((str(self.metadata), self.FOREIGN.hex()))
        return (runner or release.run_logged)(args, os.environ.copy(), directory or self.raw,
                                             stage or self.STAGE, timeout=30, **options)

    def run_policy_ready_stage(self):
        # Keep this fixture aligned with the real default policy without copying
        # its required suite here. Only the child events are synthetic.
        policy = release.qualification_policy
        with self.assertRaisesRegex(RuntimeError, '^' + self.POLICY_ERROR) as missing:
            policy.validate(self.checkout, {'tests': {}}, self.TARGET, 'default')
        required = str(missing.exception).removeprefix(self.POLICY_ERROR).split(', ')
        with self.events.open('w', encoding='utf-8') as stream:
            for name in required:
                package, separator, test = name.partition('/Test')
                self.assertTrue(package and separator and test, name)
                stream.write(json.dumps(dict(Action='pass', Package=policy.PREFIX + package,
                                             Test='Test' + test)) + '\n')
        return self.run_stage()

    def check_stage(self, result):
        release.check_behavior(result, self.raw, self.STAGE, self.TARGET, 'default')

    def make_symlink(self, link, target):
        try:
            link.symlink_to(target)
        except OSError as error:
            if os.name == 'nt' and getattr(error, 'winerror', None) == 1314:
                self.skipTest('Windows file symlinks require Developer Mode or SeCreateSymbolicLinkPrivilege')
            raise
        self.assertTrue(link.is_symlink())
        return os.readlink(link)

    def make_hardlink(self, target, link):
        try:
            os.link(target, link)
        except OSError as error:
            unsupported = {getattr(errno, name, None) for name in ('ENOSYS', 'ENOTSUP', 'EOPNOTSUPP')}
            if error.errno in unsupported - {None} or getattr(error, 'winerror', None) in {1, 50}:
                self.skipTest(f'Temporary filesystem does not support hard links: {error}')
            raise
        self.assertTrue(link.samefile(target))
        self.assertEqual(link.lstat().st_nlink, 2)

    def assert_unchanged(self, path, expected):
        actual = path.read_bytes()
        self.assertEqual(hashlib.sha256(actual).hexdigest(), hashlib.sha256(expected).hexdigest())
        self.assertEqual(actual, expected)

    def assert_checkout_protected(self):
        self.assert_unchanged(self.protected, self.PROTECTED)
        with self.assertRaises(FileNotFoundError):
            self.absent.lstat()

    def assert_initial_rejected(self, directory=None, stage=None, **options):
        directory = directory or self.raw
        before = sorted(directory.iterdir())
        with self.assertRaisesRegex(RuntimeError, '^refusing existing stage evidence: '):
            self.run_stage(directory=directory, stage=stage, **options)
        self.assertEqual(sorted(directory.iterdir()), before)
        self.assertFalse(self.marker.exists(), 'preflight must reject before spawning the child')
        self.assert_checkout_protected()

    def move_owned_metadata(self):
        original = self.metadata.with_name('original-stage.json')
        original_bytes = self.metadata.read_bytes()
        self.metadata.rename(original)
        return original, original_bytes

    def assert_update_rejected(self, result):
        before = sorted(self.raw.iterdir())
        with self.assertRaisesRegex(RuntimeError, 'stage metadata|unsafe stage evidence entry'):
            self.check_stage(result)
        self.assertEqual(sorted(self.raw.iterdir()), before)
        self.assert_checkout_protected()

    def assert_snapshot_saved(self):
        info = self.sidecar.lstat()
        self.assertTrue(stat.S_ISREG(info.st_mode))
        self.assertEqual(info.st_nlink, 1)
        snapshot = json.loads(self.sidecar.read_bytes())
        self.assertIn('recorded_at', snapshot)
        self.assertEqual(snapshot['resources'], {'logical_cpus': 1})
        self.assertNotIn('Failure snapshot unavailable', self.log.getvalue())

    def assert_child_failure(self):
        with self.assertRaises(release.LoggedFailure) as got:
            self.run_stage(self.EXIT)
        self.assertEqual(got.exception.exit_code, self.EXIT)
        record = json.loads(self.metadata.read_bytes())
        self.assertEqual((record['result'], record['exit_code']), ('FAIL', self.EXIT))
        self.assert_unchanged(self.raw / (self.STAGE + '.stdout'), b'fixture stdout\n')
        self.assert_unchanged(self.raw / (self.STAGE + '.stderr'), b'fixture stderr\n')

    def assert_policy_failure(self):
        result = self.run_stage()
        with self.assertRaisesRegex(RuntimeError, '^' + self.POLICY_ERROR) as got:
            self.check_stage(result)
        record = json.loads(self.metadata.read_bytes())
        self.assertEqual((record['result'], record['exit_code']), ('PASS', 0))
        self.assertEqual(record['policy_result'], 'FAIL')
        self.assertEqual(record['policy_error'], str(got.exception))
        self.assertNotIn('behavior_policy', record)

    def test_stage_default_rejects_checkout_parent_before_creation(self):
        inside = self.checkout / 'build' / 'not-created'
        with self.assertRaisesRegex(RuntimeError, 'qualification evidence must be outside a source checkout'):
            self.run_stage(directory=inside)
        self.assertFalse(inside.exists())
        self.assertFalse(self.marker.exists())
        self.assert_checkout_protected()

    def test_build_opt_out_allows_checkout_output_but_not_reuse(self):
        inside = self.checkout / 'build' / 'release'
        result = self.run_stage(directory=inside, stage='release-build', outside_checkout=False)
        build_record = inside / 'release-build.json'
        old = build_record.read_bytes()
        self.assertEqual(json.loads(old), result)
        self.assertEqual(result['result'], 'PASS')
        self.marker.unlink()
        self.assert_initial_rejected(directory=inside, stage='release-build', outside_checkout=False)
        self.assert_unchanged(build_record, old)

    def test_stage_initial_rejects_symlink_to_checkout_file(self):
        link = self.make_symlink(self.metadata, self.protected)
        self.assert_initial_rejected()
        self.assertEqual(os.readlink(self.metadata), link)

    def test_stage_initial_rejects_dangling_symlink_into_checkout(self):
        link = self.make_symlink(self.metadata, self.absent)
        self.assert_initial_rejected()
        self.assertEqual(os.readlink(self.metadata), link)

    def test_stage_initial_rejects_hardlink_to_checkout_file(self):
        self.make_hardlink(self.protected, self.metadata)
        self.assert_initial_rejected()
        self.assertTrue(self.metadata.samefile(self.protected))
        self.assertEqual(self.metadata.lstat().st_nlink, 2)

    def test_stage_initial_rejects_existing_foreign_regular_file(self):
        self.metadata.write_bytes(self.FOREIGN)
        self.assert_initial_rejected()
        self.assert_unchanged(self.metadata, self.FOREIGN)

    def test_stage_initial_writer_keeps_late_regular_file(self):
        # The child simulates a late writer after preflight, without sleeps or races.
        with self.assertRaisesRegex(RuntimeError, '^refusing existing stage evidence: '):
            self.run_stage(competing_metadata=True)
        self.assertTrue(self.marker.is_file())
        self.assert_unchanged(self.metadata, self.FOREIGN)
        self.assert_checkout_protected()

    def test_stage_update_rejects_symlink_to_checkout_file(self):
        result = self.run_policy_ready_stage()
        original, original_bytes = self.move_owned_metadata()
        link = self.make_symlink(self.metadata, self.protected)
        self.assert_update_rejected(result)
        self.assertEqual(os.readlink(self.metadata), link)
        self.assert_unchanged(original, original_bytes)

    def test_stage_update_rejects_dangling_symlink_into_checkout(self):
        result = self.run_policy_ready_stage()
        original, original_bytes = self.move_owned_metadata()
        link = self.make_symlink(self.metadata, self.absent)
        self.assert_update_rejected(result)
        self.assertEqual(os.readlink(self.metadata), link)
        self.assert_unchanged(original, original_bytes)

    def test_stage_update_rejects_owned_file_after_hardlink_added(self):
        result = self.run_policy_ready_stage()
        old = self.metadata.read_bytes()
        link = self.checkout / 'linked-stage.json'
        self.make_hardlink(self.metadata, link)
        self.assert_update_rejected(result)
        self.assertTrue(self.metadata.samefile(link))
        self.assertEqual(self.metadata.lstat().st_nlink, 2)
        self.assert_unchanged(link, old)
        self.assert_unchanged(self.metadata, old)

    def test_stage_update_rejects_foreign_regular_even_with_identical_bytes(self):
        result = self.run_policy_ready_stage()
        original, original_bytes = self.move_owned_metadata()
        self.metadata.write_bytes(original_bytes)
        self.assertFalse(self.metadata.samefile(original))
        self.assertEqual(self.metadata.lstat().st_nlink, 1)
        self.assert_update_rejected(result)
        self.assert_unchanged(self.metadata, original_bytes)
        self.assert_unchanged(original, original_bytes)

    def test_stage_update_does_not_recreate_missing_metadata(self):
        result = self.run_policy_ready_stage()
        original, original_bytes = self.move_owned_metadata()
        self.assert_update_rejected(result)
        with self.assertRaises(FileNotFoundError):
            self.metadata.lstat()
        self.assert_unchanged(original, original_bytes)

    def test_stage_update_rejects_detached_copy_of_owned_result(self):
        result = self.run_policy_ready_stage()
        old = self.metadata.read_bytes()
        detached = json.loads(json.dumps(result))
        self.assert_update_rejected(detached)
        self.assert_unchanged(self.metadata, old)

    def test_stage_same_run_metadata_is_json_serializable_and_atomically_updated(self):
        result = self.run_policy_ready_stage()
        self.assertIsInstance(result, dict)
        self.assertIsNot(type(result), dict)
        initial = json.loads(self.metadata.read_bytes())
        self.assertEqual(initial, json.loads(json.dumps(result)))
        self.assertEqual((initial['result'], initial['exit_code']), ('PASS', 0))
        self.assertNotIn('behavior_policy', initial)
        original = self.metadata.lstat()
        self.assertTrue(stat.S_ISREG(original.st_mode))
        self.assertEqual(original.st_nlink, 1)
        before = sorted(self.raw.iterdir())

        self.check_stage(result)

        updated = self.metadata.lstat()
        self.assertTrue(stat.S_ISREG(updated.st_mode))
        self.assertEqual(updated.st_nlink, 1)
        self.assertNotEqual((updated.st_dev, updated.st_ino), (original.st_dev, original.st_ino))
        record = json.loads(self.metadata.read_bytes())
        self.assertEqual(record, json.loads(json.dumps(result)))
        self.assertEqual(record['behavior_policy']['result'], 'PASS')
        self.assertEqual(sorted(self.raw.iterdir()), before)
        self.assert_checkout_protected()

    def test_smoke_keeps_existing_checkout_local_evidence_layout(self):
        policy = release.qualification_policy
        binary = self.checkout / 'dummy-core.exe'
        binary.touch()
        directory = self.checkout / 'build/local-smoke-evidence'
        with self.events.open('w', encoding='utf-8') as stream:
            for case in policy.RUNTIME_CASES:
                package, _, name = case.partition('/Test')
                stream.write(json.dumps(dict(Action='pass', Package=policy.PREFIX + package, Test='Test' + name)) + '\n')
        runner = release.run_logged

        def fixture_command(_args, _env, path, stage, **options):
            self.assertEqual(stage, 'product-smoke')
            return self.run_stage(directory=path, stage=stage, runner=runner, **options)

        with patch.object(release, 'native_target', return_value=self.TARGET), \
                patch.object(release, 'run_logged', side_effect=fixture_command):
            release.smoke(self.checkout / 'build', self.TARGET, binary, directory)
        record = json.loads((directory / 'product-smoke.json').read_bytes())
        self.assertEqual((record['result'], record['exit_code']), ('PASS', 0))
        self.assertEqual(set(record['tests']), {policy.PREFIX + case for case in policy.RUNTIME_CASES})
        self.assertFalse(any(directory.glob('.stage-*.tmp')))
        self.assert_checkout_protected()

    def test_child_failure_creates_new_snapshot_and_keeps_original_exit(self):
        self.assert_child_failure()
        self.assert_snapshot_saved()
        self.assert_checkout_protected()

    def test_child_failure_rejects_hardlinked_snapshot_and_keeps_original_exit(self):
        self.make_hardlink(self.protected, self.sidecar)
        self.assert_child_failure()
        self.assertIn('Failure snapshot unavailable', self.log.getvalue())
        self.assertTrue(self.sidecar.samefile(self.protected))
        self.assertEqual(self.sidecar.lstat().st_nlink, 2)
        self.assert_checkout_protected()

    def test_policy_failure_creates_new_snapshot_and_keeps_original_error(self):
        self.assert_policy_failure()
        self.assert_snapshot_saved()
        self.assert_checkout_protected()

    def test_policy_failure_rejects_symlink_snapshot_and_keeps_original_error(self):
        link = self.make_symlink(self.sidecar, self.protected)
        self.assert_policy_failure()
        self.assertIn('Failure snapshot unavailable', self.log.getvalue())
        self.assertEqual(os.readlink(self.sidecar), link)
        self.assert_checkout_protected()

    def test_policy_failure_rejects_existing_regular_snapshot_and_keeps_original_error(self):
        self.sidecar.write_bytes(self.FOREIGN)
        self.assert_policy_failure()
        self.assertIn('Failure snapshot unavailable', self.log.getvalue())
        self.assert_unchanged(self.sidecar, self.FOREIGN)
        self.assert_checkout_protected()

    def test_failed_atomic_replace_preserves_process_record_and_cleans_temp(self):
        result = self.run_policy_ready_stage()
        old = self.metadata.read_bytes()
        before = sorted(self.raw.iterdir())

        def fail_replace(source, destination):
            source, destination = Path(source), Path(destination)
            self.assertEqual(destination, self.metadata)
            self.assertEqual(source.parent, self.raw)
            self.assertNotEqual(source, destination)
            self.assertEqual(json.loads(source.read_bytes())['behavior_policy']['result'], 'PASS')
            self.assert_unchanged(self.metadata, old)
            raise OSError(errno.EACCES, 'synthetic os.replace failure')

        with patch.object(release.os, 'replace', side_effect=fail_replace) as replace:
            with self.assertRaisesRegex(RuntimeError, 'stage metadata'):
                self.check_stage(result)
        replace.assert_called_once()
        self.assert_unchanged(self.metadata, old)
        self.assertEqual(sorted(self.raw.iterdir()), before)
        record = json.loads(self.metadata.read_bytes())
        self.assertEqual((record['result'], record['exit_code']), ('PASS', 0))
        self.assertNotIn('behavior_policy', record)
        self.assertNotEqual(record.get('policy_result'), 'PASS')
        self.assertNotIn('all_native_gates_passed', record)
        self.assert_checkout_protected()


if __name__=='__main__':
    unittest.main()
