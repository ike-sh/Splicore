"""Regression tests for the qualification wrapper's evidence path contract.

Go and Snell probes are mocked here. The standalone argument guard is exercised
at its real output-creation boundary, before it can start a peer.
"""
from contextlib import ExitStack, redirect_stderr, redirect_stdout
import io
import json
import os
from pathlib import Path
import runpy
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
        self.target = 'windows-amd64'
        self.props = {'commit': 'a'*40, 'binary_sha256': release.digest(b'test core')}
        self.snell_dirs = []
        self.log = io.StringIO()
        mocks = ExitStack()
        self.addCleanup(mocks.close)
        mocks.enter_context(patch.object(release, 'ROOT', self.checkout))
        mocks.enter_context(patch.object(release.tempfile, 'gettempdir', return_value=str(self.temp)))
        mocks.enter_context(patch.object(release, 'native_target', return_value=self.target))
        mocks.enter_context(patch.object(release, 'identity', return_value={'commit': self.props['commit']}))
        mocks.enter_context(patch.dict(os.environ, dict.fromkeys(PEERS, str(self.checkout/'go.mod'))))
        mocks.enter_context(redirect_stdout(self.log))
        self.snell = mocks.enter_context(patch.object(release, 'qualify_snell', side_effect=self.snell_stage))
        self.go = mocks.enter_context(patch.object(release, 'run_logged', return_value={'result': 'PASS'}))
        mocks.enter_context(patch.object(release, 'check_behavior'))

    def invoke(self, out=None, evidence=None):
        build = out or self.checkout/'build/release'
        binary = build/self.target/'splicore.exe'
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
        self.assertEqual(Path(env['TEMP']), Path(env['TMP']))
        self.assertNotEqual(Path(env['TEMP']), directory)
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
        self.assertEqual(path.parent,self.temp)
        self.assertEqual(path,path.resolve(strict=True))
        self.assertNotIn(self.checkout,path.parents)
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
        self.assertFalse((self.checkout/'build/release'/self.target/'qualification.json').exists())

    def test_explicit_source_and_dotdot_paths_reject_before_any_probe(self):
        for path in (self.checkout/'raw',self.root/'temp/../source/not-created'):
            with self.subTest(path=path):
                self.assert_rejected(evidence=path)
                self.assertFalse(path.resolve().exists())

    def test_temp_inside_another_checkout_is_rejected_not_reused(self):
        checkout=self.root/'another-checkout'
        checkout.mkdir()
        (checkout/'.git').touch()  # also covers a Git worktree marker
        tmp=checkout/'scratch'
        tmp.mkdir()
        with patch.object(release.tempfile,'gettempdir',return_value=str(tmp)):
            self.assert_rejected()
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
        with patch.object(release.tempfile,'gettempdir',return_value=str(link)):
            self.assert_rejected()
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
        self.assertFalse((self.checkout/'build/release'/self.target/'qualification.json').exists())
        self.go.assert_not_called()

    def test_standalone_guard_rejects_checkout_and_accepts_wrapper_path(self):
        runner_path=SCRIPTS/'qualification/snell-interop.py'
        entry=runpy.run_path(str(runner_path))['main']
        allowed=self.invoke()/'snell-interop-matrix-validation-only'
        for where in (SCRIPTS.parent/'build/qualification-no-write',allowed):
            args=[str(runner_path),'--splicore','dummy','--mihomo','dummy','--sing-box','dummy','--out',str(where)]
            err=io.StringIO()
            with (patch.object(sys,'argv',args),redirect_stderr(err),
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


if __name__=='__main__':
    unittest.main()
