import importlib.util
import io
import json
import os
from pathlib import Path
import struct
import tempfile
import unittest
from unittest.mock import Mock, patch
import zipfile

import evidence


def import_script(name):
    spec = importlib.util.spec_from_file_location(name, Path(__file__).with_name(name + '.py'))
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


compare = import_script('compare-environments')
draft = import_script('release-draft')
REPO = 'ike-sh/Splicore'
REF = 'refs/pull/19/merge'
HEAD = 'a' * 40
MERGE = 'b' * 40
TREE = 'c' * 40


class QualificationProvenance(unittest.TestCase):
    def setUp(self):
        self.run = {'id': 51, 'run_attempt': 1, 'head_sha': HEAD, 'path': compare.WORKFLOW,
                    'event': 'pull_request', 'repository': {'id': 6, 'full_name': REPO}}
        self.history = []
        self.artifacts = []
        self.zips = {}
        for target in compare.TARGETS:
            self.add_job(target, 1)
            self.add_artifact(target, 1)

    def add_job(self, target, attempt, *, copied=False, conclusion='success'):
        time = 1 if copied else attempt
        job = {'id': len(self.history) + 1, 'name': compare.JOBS[target], 'run_id': self.run['id'],
               'head_sha': HEAD, 'run_attempt': attempt, 'status': 'completed', 'conclusion': conclusion,
               'runner_id': time, 'started_at': f'2026-11-20T0{time}:00:00Z',
               'completed_at': f'2026-11-20T0{time}:02:00Z', 'steps': [{'name': 'Qualify'}]}
        self.history.append(job)
        return job

    def add_artifact(self, target, attempt, *, tree=TREE, bad_inventory=False, fingerprint_attempt=None):
        run = {'run_id': '51', 'run_attempt': str(fingerprint_attempt or attempt), 'repository': REPO, 'event_name': 'pull_request',
               'job': 'build', 'ref': REF, 'sha': MERGE}
        source = {'commit': MERGE, 'tree': tree}
        value = {'kind': 'release', 'target': target, 'source': source, 'run': run,
                 'recorded_at': f'2026-11-20T0{attempt}:01:00Z',
                 'runner': {'image_version': '20261115.219.1'}, 'go': {'GOVERSION': 'go1.26.3'},
                 'network': {}, 'resources': {}, 'reference': {}, 'windows_port_ranges': None,
                 'test_commands': {name: {'command': ['go', 'test'], 'execution': {}}
                                   for name in ('default-test', 'full-test', 'race')}}
        value['fingerprint_sha256'] = evidence.sha256(evidence.json_bytes(value))
        fingerprint = evidence.json_bytes(value)
        manifest = {'target': target, 'kind': 'release', 'run': run, 'source': source,
                    'files': {'fingerprint.json': {'sha256': 'd' * 64 if bad_inventory else evidence.sha256(fingerprint),
                                                  'bytes': len(fingerprint)}}}
        stream = io.BytesIO()
        with zipfile.ZipFile(stream, 'w') as archive:
            archive.writestr('fingerprint.json', fingerprint)
            archive.writestr('SHA256_MANIFEST.json', evidence.json_bytes(manifest))
        data = stream.getvalue()
        artifact = {'id': len(self.artifacts) + 1, 'expired': False, 'digest': 'sha256:' + evidence.sha256(data),
                    'size_in_bytes': len(data), 'name': f'qualification-{target}-r51-a{attempt}',
                    'created_at': f'2026-11-20T0{attempt}:01:30Z',
                    'workflow_run': {'id': 51, 'head_sha': HEAD, 'repository_id': 6}}
        self.artifacts.append(artifact)
        self.zips[artifact['id']] = data
        return artifact

    def inspect(self):
        latest = [max((job for job in self.history if job['name'] == name), key=lambda job: job['run_attempt'])
                  for name in compare.JOBS.values()]

        def pages(path, field):
            if field == 'artifacts':
                return self.artifacts
            return latest if 'filter=latest' in path else self.history

        def api(path):
            if '/git/commits/' in path:
                return {'sha': MERGE, 'tree': {'sha': TREE}, 'parents': [{'sha': 'd' * 40}, {'sha': HEAD}]}
            return self.run

        with patch.object(compare, 'pages', side_effect=pages), patch.object(compare, 'api', side_effect=api), \
                patch.object(compare, 'gh', side_effect=lambda args: self.zips[int(args[1].split('/')[-2])]) as downloads:
            result = compare.inspect_run(REPO, self.run, REF, TREE)
        self.downloaded = [int(call.args[0][1].split('/')[-2]) for call in downloads.call_args_list]
        return result

    def rerun(self, conclusion='success'):
        self.run['run_attempt'] = 2
        for target in compare.TARGETS:
            # Mirror GitHub's new attempt-2 ID for the carried Windows job.
            selected = target == 'linux-amd64'
            self.add_job(target, 2, copied=not selected, conclusion=conclusion if selected else 'success')

    def test_complete_first_attempt(self):
        rows, proof = self.inspect()
        self.assertEqual(set(rows), {'linux-amd64'})
        self.assertEqual(compare.TARGETS, draft.release.TARGETS)
        self.assertTrue(all(data['attempt'] == 1 and data['original_job'] == data['effective_job'] for data in proof.values()))

    def test_partial_rerun_and_failure_then_success(self):
        self.history[0]['conclusion'] = 'failure'
        self.rerun()
        new = self.add_artifact('linux-amd64', 2)
        rows, proof = self.inspect()
        self.assertEqual(set(rows), set(compare.TARGETS))
        self.assertEqual(proof['linux-amd64']['artifact_id'], new['id'])
        self.assertEqual(proof['linux-amd64']['attempt'], 2)
        self.assertEqual([job['conclusion'] for job in proof['linux-amd64']['history']], ['failure', 'success'])
        self.assertNotIn('windows-amd64', proof)
        self.assertNotIn(1, self.downloaded)

    def test_new_failure_invalidates_older_success(self):
        self.rerun('failure')
        rows, proof = self.inspect()
        self.assertNotIn('linux-amd64', rows)
        self.assertIn('did not succeed', proof['linux-amd64']['reason'])
        self.assertNotIn(1, self.downloaded)

    def test_missing_supported_target_is_incomplete(self):
        self.artifacts.pop()
        rows, proof = self.inspect()
        self.assertEqual(proof['linux-amd64']['result'], 'INCOMPLETE')
        self.assertEqual(compare.compare(rows, rows, TREE)['linux-amd64']['result'], 'INCOMPLETE')

    def test_missing_artifact_for_new_success_does_not_fall_back(self):
        self.rerun()
        rows, proof = self.inspect()
        self.assertNotIn('linux-amd64', rows)
        self.assertIn('Artifact missing', proof['linux-amd64']['reason'])
        self.assertNotIn(1, self.downloaded)

    def test_sha256_validation_for_archive_and_fingerprint(self):
        self.artifacts[0]['digest'] = 'sha256:' + '0' * 64
        self.rerun()
        archive = self.add_artifact('linux-amd64', 2, bad_inventory=True)
        archive['digest'] = 'sha256:' + '0' * 64
        rows, proof = self.inspect()
        self.assertNotIn('linux-amd64', rows)
        self.assertIn('Artifact ZIP SHA256', proof['linux-amd64']['reason'])
        archive['digest'] = 'sha256:' + evidence.sha256(self.zips[archive['id']])
        rows, proof = self.inspect()
        self.assertNotIn('linux-amd64', rows)
        self.assertIn('Fingerprint SHA256', proof['linux-amd64']['reason'])

    def test_wrong_tree_and_attempt_are_rejected(self):
        self.rerun()
        wrong_tree = self.add_artifact('linux-amd64', 2, tree='d' * 40)
        rows, proof = self.inspect()
        self.assertNotIn('linux-amd64', rows)
        self.assertIn('source tree', proof['linux-amd64']['reason'])
        wrong_tree['expired'] = True
        self.add_artifact('linux-amd64', 2, fingerprint_attempt=1)
        rows, proof = self.inspect()
        self.assertNotIn('linux-amd64', rows)
        self.assertIn('original execution', proof['linux-amd64']['reason'])

    def test_latest_pr_lookup_does_not_filter_out_failures(self):
        pr = {'number': 19, 'merged_at': '2026-11-20', 'merge_commit_sha': MERGE,
              'base': {'ref': 'main'}, 'head': {'sha': HEAD, 'ref': 'codex/review', 'repo': {'id': 6}}}
        run = dict(self.run, head_branch='codex/review', head_repository={'id': 6}, created_at='2026-11-20T10:00:00Z')
        first = dict(run, conclusion='success')
        latest = dict(run, id=52, created_at='2026-11-20T11:00:00Z', conclusion='failure')
        with patch.object(compare, 'api', side_effect=[[pr], {'workflow_runs': [first, latest]}]) as api:
            self.assertEqual(compare.latest_pr_run(REPO, MERGE), (19, latest))
            self.assertNotIn('status=success', api.call_args.args[0])


class DraftStage(unittest.TestCase):
    version = 'v0.99.0'
    tag_oid = 'd' * 40
    ref = 'refs/tags/' + version
    template = '# Splicore v0.99.0\n\nCommit `{{COMMIT}}`.\n\nUnicode: café.\n'.encode()

    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)
        self.payload = self.root / 'payload'
        self.candidate = self.payload / 'final'
        self.candidate.mkdir(parents=True)
        self.notes = self.template.replace(b'{{COMMIT}}', HEAD.encode())
        (self.payload / 'RELEASE_NOTES.md').write_bytes(self.notes)
        self.source = dict(version=self.version, commit=HEAD, tree=TREE, build_time='2026-01-01T00:00:00Z',
                           epoch=1767225600, build_tags=draft.release.TAGS, cgo_enabled=0)
        self.make_candidate()
        self.event = {'ref': self.ref, 'created': True, 'deleted': False, 'forced': False,
                      'before': '0' * 40, 'after': self.tag_oid,
                      'repository': {'full_name': REPO, 'id': 1405893338, 'default_branch': 'main',
                                     'owner': {'id': 178590596, 'login': 'ike-sh'}}}
        event_path = self.root / 'event.json'
        event_path.write_bytes(evidence.json_bytes(self.event))
        env = {'GITHUB_ACTIONS': 'true', 'GITHUB_REPOSITORY': REPO, 'GITHUB_REPOSITORY_ID': '1405893338',
               'GITHUB_REPOSITORY_OWNER': 'ike-sh', 'GITHUB_REPOSITORY_OWNER_ID': '178590596',
               'GITHUB_SERVER_URL': 'https://github.com', 'GITHUB_API_URL': 'https://api.github.com',
               'GITHUB_EVENT_NAME': 'push', 'GITHUB_JOB': 'draft', 'GITHUB_REF': self.ref,
               'GITHUB_REF_TYPE': 'tag', 'GITHUB_REF_NAME': self.version, 'GITHUB_SHA': HEAD,
               'GITHUB_WORKFLOW_REF': f'{REPO}/.github/workflows/release.yml@{self.ref}', 'GITHUB_WORKFLOW_SHA': HEAD,
               'RELEASE_TAG_OBJECT': self.tag_oid, 'RELEASE_TREE': TREE, 'GITHUB_RUN_ATTEMPT': '1',
               'GITHUB_EVENT_PATH': str(event_path), 'GH_TOKEN': 'fixture-only', 'GITHUB_RUN_ID': '581'}
        self.patch(patch.object(os, 'environ', env))
        self.patch(patch.object(draft.release, 'identity', side_effect=lambda: self.source))
        self.git = {('cat-file', 'blob', HEAD + ':distribution/RELEASE_VERSION'): (self.version + '\n').encode(),
                    ('cat-file', 'blob', f'{HEAD}:docs/releases/{self.version}.md'): self.template}
        for ref, value in ((self.ref, self.tag_oid), (self.ref + '^{commit}', HEAD), ('refs/remotes/origin/main', HEAD),
                           ('HEAD', HEAD), ('HEAD^{tree}', TREE)):
            self.git[('rev-parse', '--verify', ref)] = (value + '\n').encode()
        self.patch(patch.object(draft, 'git_bytes', side_effect=lambda *args: self.git[args]))
        self.route = '/repos/ike-sh/Splicore/releases'
        self.record = {'id': 42, 'draft': True, 'prerelease': False, 'name': 'Splicore ' + self.version,
                       'tag_name': self.version, 'target_commitish': HEAD, 'body': self.notes.decode(),
                       'assets': [{'id': i, 'name': p.name, 'state': 'uploaded', 'size': p.stat().st_size,
                                   'label': None, 'content_type': 'application/octet-stream',
                                   'url': f'https://api.github.com{self.route}/assets/{i}',
                                   'digest': 'sha256:' + draft.file_sha256(p)}
                                  for i, p in enumerate(sorted(self.candidate.iterdir()), 1)]}
        self.created = dict(self.record, assets=[], published_at=None,
                            url=f'https://api.github.com{self.route}/42',
                            upload_url=f'https://uploads.github.com{self.route}/42/assets{{?name,label}}')
        self.receipts = {a['name']: dict(a) for a in self.record['assets']}
        self.posts, self.reply = [], {}  # (host, path); per-path (HTTP status, raw JSON) or transport exception
        official = dict(full_name=REPO, id=1405893338)
        self.run = dict(id=581, workflow_id=413680083, name='Official release', path='.github/workflows/release.yml',
                        run_attempt=1, event='push', head_branch=self.version, head_sha=HEAD, head_commit=dict(id=HEAD, tree_id=TREE),
                        repository=official.copy(), head_repository=official.copy(), status='in_progress', conclusion=None)
        self.job = dict(id=901, run_id=581, run_attempt=1, name='draft', head_branch=self.version, head_sha=HEAD,
                        workflow_name='Official release', status='in_progress', conclusion=None)
        self.jobs_path = 'actions/runs/581/attempts/1/jobs?per_page=100'
        self.rows = {'': dict(official, default_branch='main', owner=dict(login='ike-sh', id=178590596)),
                     'actions/runs/581': self.run, self.jobs_path: {'total_count': 1, 'jobs': [self.job]},
                     'releases?per_page=100': [[]], 'releases/42': self.record,
                     'git/ref/tags/' + self.version: {'ref': self.ref, 'object': {'type': 'tag', 'sha': self.tag_oid}},
                     'git/tags/' + self.tag_oid: {'tag': self.version, 'sha': self.tag_oid,
                                                  'object': {'type': 'commit', 'sha': HEAD}},
                     'git/commits/' + HEAD: {'sha': HEAD, 'tree': {'sha': TREE}},
                     'git/ref/heads/main': {'ref': 'refs/heads/main', 'object': {'type': 'commit', 'sha': HEAD}}}
        self.patch(patch.object(draft, 'HTTPSConnection', side_effect=self.fake_connection))
        self.download_bytes = {a['id']: (self.candidate / a['name']).read_bytes() for a in self.record['assets']}
        self.cli = self.patch(patch.object(draft, 'gh', side_effect=self.fake_gh))
        self.patch(patch.object(draft.release, 'native_identity', side_effect=AssertionError('writer executed a binary')))

    def patch(self, patcher):
        value = patcher.start()
        self.addCleanup(patcher.stop)
        return value

    def upload_path(self, name):
        return f'{self.route}/{self.created["id"]}/assets?name={name}'

    def fake_connection(self, host, timeout):
        conn = Mock()

        def request(method, path, body, headers):
            self.assertEqual(method, 'POST')
            self.posts.append((host, path))
            data = body if isinstance(body, bytes) else body.read()
            self.assertEqual(headers['Content-Length'], str(len(data)))
            self.assertEqual(headers['Authorization'], 'Bearer fixture-only')
            if host == 'api.github.com':
                self.assertEqual(path, self.route)
                self.assertEqual(headers['Content-Type'], 'application/json')
                self.assertEqual(json.loads(data), dict(tag_name=self.version, target_commitish=HEAD, draft=True,
                                 prerelease=False, body=self.notes.decode(), name='Splicore ' + self.version))
                self.assertIs(json.loads(data)['draft'], True)
                self.assertIs(json.loads(data)['prerelease'], False)
                receipt = self.created
            else:
                self.assertEqual(host, 'uploads.github.com')
                self.assertEqual(headers['Content-Type'], 'application/octet-stream')
                name, = (n for n in self.receipts if path == self.upload_path(n))
                self.assertEqual(data, (self.candidate / name).read_bytes())
                receipt = self.receipts[name]
            reply = self.reply.get(path, (201, json.dumps(receipt).encode()))
            if isinstance(reply, Exception):
                conn.getresponse.side_effect = reply
            else:
                status, raw = reply
                response = io.BytesIO(raw)
                response.status = status
                conn.getresponse.return_value = response

        conn.request.side_effect = request
        return conn

    def fake_gh(self, *args, output=None):
        self.assertEqual(args[0], 'api')
        self.assertEqual(args[args.index('--method') + 1], 'GET')
        self.assertEqual(args[args.index('--hostname') + 1], 'github.com')
        base = f'repos/{REPO}'
        endpoint, = (a for a in args if a == base or a.startswith(base + '/'))
        path = endpoint[len(base):].removeprefix('/')
        if output is not None:
            self.assertTrue(path.startswith('releases/assets/'))
            self.assertIn('Accept: application/octet-stream', args)
            output.write(self.download_bytes[int(path.split('/')[-1])])
            return None
        if path.startswith('releases?'):
            self.assertIn('--paginate', args)
            self.assertIn('--slurp', args)
        return json.dumps(self.rows[path]).encode()

    def make_candidate(self):
        # Real, inert archives: verify runs its ELF/PE, manifest, source and checksum gates without execution.
        meta = self.source
        rows = []
        for target in draft.release.TARGETS:
            binary = bytearray(256)
            if target.startswith('linux'):
                binary[:6] = b'\x7fELF\x02\x01'
                struct.pack_into('<H', binary, 18, 62)
                exe = 'splicore'
            else:
                binary[:2] = b'MZ'
                struct.pack_into('<I', binary, 0x3c, 0x40)
                binary[0x40:0x44] = b'PE\0\0'
                struct.pack_into('<H', binary, 0x44, 0x8664)
                struct.pack_into('<H', binary, 0x58, 0x20b)
                exe = 'splicore.exe'
            build = dict(meta, target=target, binary_sha256=evidence.sha256(binary))
            files = dict.fromkeys(('LICENSE', 'NOTICE.md', 'THIRD_PARTY_NOTICES.md', 'licenses/GPL-3.0.txt',
                                   'RUNNING.md', 'examples/splicore.yaml', 'examples/vless-loopback.json'), b'fixture')
            files.update({exe: bytes(binary), 'BUILD_INFO.json': evidence.json_bytes(build)})
            files['SHA256SUMS'] = ''.join(f'{evidence.sha256(data)}  {name}\n' for name, data in files.items()).encode()
            name = draft.release.archive_name(self.version, target)
            draft.release.write_archive(self.candidate / name, name.removesuffix('.tar.gz').removesuffix('.zip'),
                                        files, meta['epoch'])
            rows.append({'build': build})
        prefix = f'splicore-{self.version}-source'
        source_name = prefix + '.tar.gz'
        draft.release.write_archive(self.candidate / source_name, prefix,
                                    {'vendor/modules.txt': b'offline', 'SOURCE_ID.json': evidence.json_bytes(meta)}, meta['epoch'])
        manifest = {'release': meta, 'platforms': rows, 'corresponding_source': source_name,
                    'assets': {p.name: draft.file_sha256(p) for p in self.candidate.iterdir()},
                    'platform_policy': draft.release.PLATFORM_POLICY}
        (self.candidate / 'RELEASE_MANIFEST.json').write_bytes(evidence.json_bytes(manifest))
        (self.candidate / 'SHA256SUMS').write_bytes(''.join(f'{draft.file_sha256(p)}  {p.name}\n'
                                                           for p in sorted(self.candidate.iterdir())).encode())

    def stage(self, repo=REPO, version=None, commit=HEAD):
        return draft.stage(repo, version or self.version, commit, self.payload, self.root / 'roundtrip')

    def test_stage_returns_qualified_download_and_wire_contract(self):
        outputs = self.stage()
        self.assertEqual(self.posts, [('api.github.com', self.route)] + [
            ('uploads.github.com', self.upload_path(n)) for n in sorted(draft.release.asset_names(self.version))])
        self.assertEqual(set(outputs), {'id', 'snapshot_json', 'snapshot_sha256', 'sums_sha256'})
        check = json.loads(outputs['snapshot_json'])
        self.assertEqual(check, {'id': 42, 'version': self.version, 'commit': HEAD, 'draft': True, 'prerelease': False,
                                 'title': 'Splicore ' + self.version, 'body_sha256': evidence.sha256(self.notes),
                                 'assets': {a['name']: {k: a[k] for k in ('id', 'size', 'digest')}
                                            for a in self.record['assets']}})
        self.assertEqual(outputs['snapshot_json'], json.dumps(check, ensure_ascii=True, separators=(',', ':'), sort_keys=True))
        self.assertEqual(outputs['snapshot_sha256'], evidence.sha256(evidence.json_bytes(check)))
        self.assertEqual(outputs['sums_sha256'], draft.file_sha256(self.root / 'roundtrip/SHA256SUMS'))
        self.assertEqual(sorted(p.name for p in (self.root / 'roundtrip').iterdir()), sorted(draft.release.asset_names(self.version)))
        output = self.root / 'gh-output'
        draft.write_outputs(output, outputs)
        lines = output.read_bytes().decode('ascii').splitlines()
        self.assertEqual(len(lines), 4)
        self.assertEqual(dict(line.split('=', 1) for line in lines), {k: str(v) for k, v in outputs.items()})
        paths = [next(arg for arg in call.args if arg.startswith('repos/')) for call in self.cli.call_args_list]
        self.assertEqual(paths, [f'repos/{REPO}/releases?per_page=100', f'repos/{REPO}'] + [f'repos/{REPO}/' + p for p in (
            'actions/runs/581', self.jobs_path, 'git/ref/tags/' + self.version, 'git/tags/' + self.tag_oid, 'git/commits/' + HEAD,
            'git/ref/heads/main', 'releases/42', *(f'releases/assets/{a["id"]}' for a in self.record['assets']))])

    def test_output_injection_is_encoded_or_rejected_before_append(self):
        value = {'x': '\r\ninjected=1\u2028\x00é'}
        transport = draft.snapshot_json(value)
        self.assertEqual(transport.encode('ascii').splitlines(), [transport.encode('ascii')])
        self.assertEqual(json.loads(transport), value)
        path = self.root / 'output'
        with self.assertRaisesRegex(RuntimeError, 'unsafe workflow output'):
            draft.write_outputs(path, dict(id=42, snapshot_json=transport, snapshot_sha256='bad\nnext=1', sums_sha256='a' * 64))
        self.assertFalse(path.exists())

    def test_no_legacy_publication_entrypoint_even_with_old_gate(self):
        self.assertFalse(hasattr(draft, 'publish'))
        with patch.dict(os.environ, {'PUBLICATION_GATE': 'success'}), patch('sys.argv', ['release-draft.py', 'publish',
                '--payload', str(self.payload), '--output', str(self.root / 'x')]), patch('sys.stderr', new_callable=io.StringIO):
            with self.assertRaises(SystemExit) as exc:
                draft.main()
            self.assertEqual(exc.exception.code, 2)
        self.cli.assert_not_called()

    def test_nonofficial_env_wrong_tag_or_source_never_creates(self):
        for key, value in (('GITHUB_ACTIONS', ''), ('GITHUB_RUN_ATTEMPT', '2'),
                ('GITHUB_REPOSITORY', 'other/Splicore'), ('GITHUB_REPOSITORY_ID', '1'),
                ('GITHUB_REPOSITORY_OWNER', 'another'), ('GITHUB_REPOSITORY_OWNER_ID', '1'), ('GITHUB_EVENT_NAME', 'workflow_dispatch'),
                ('GITHUB_EVENT_NAME', 'pull_request'), ('GITHUB_REF', 'refs/heads/main'), ('GITHUB_REF_TYPE', 'branch'),
                ('GITHUB_REF_NAME', 'v0.6.7'), ('GITHUB_SHA', MERGE), ('GITHUB_WORKFLOW_SHA', MERGE),
                ('GITHUB_WORKFLOW_REF', f'{REPO}/.github/workflows/other.yml@{self.ref}'), ('GITHUB_JOB', 'other')):
            with self.subTest(key=key, value=value), patch.dict(os.environ, {key: value, 'PUBLICATION_GATE': 'success'}):
                with self.assertRaisesRegex(RuntimeError, 'official repository, workflow and Tag'):
                    self.stage()
        for repo, version, commit in (('other/Splicore', self.version, HEAD), (REPO, 'v0.1.01', HEAD),
                                      (REPO, self.version + '\nOUTPUT=1', HEAD), (REPO, self.version, 'HEAD'),
                                      (REPO, self.version, '0' * 40)):
            with self.subTest(repo=repo, version=version, commit=commit), self.assertRaises(RuntimeError):
                self.stage(repo, version, commit)
        self.cli.assert_not_called()

    def test_ref_creation_push_payload_required(self):
        for change in ({'deleted': True}, {'created': False}, {'forced': True}, {'before': HEAD}, {'after': '0' * 40},
                       {'ref': 'refs/heads/main'}, {'repository': dict(self.event['repository'], id=1)},
                       {'repository': dict(self.event['repository'], full_name='other/Splicore')},
                       {'repository': dict(self.event['repository'], default_branch='test')},
                       {'repository': dict(self.event['repository'], owner={'id': 1, 'login': 'any'})}):
            with self.subTest(change=change), self.assertRaisesRegex(RuntimeError, 'not a new Tag push'):
                Path(os.environ['GITHUB_EVENT_PATH']).write_bytes(evidence.json_bytes(dict(self.event, **change)))
                self.stage()
        self.cli.assert_not_called()

    def test_local_and_remote_refs_all_checked_before_creation(self):
        for key in (self.ref, self.ref + '^{commit}', 'refs/remotes/origin/main', 'HEAD', 'HEAD^{tree}'):
            with self.subTest(key=key), patch.dict(self.git, {('rev-parse', '--verify', key): (MERGE + '\n').encode()}):
                with self.assertRaises(RuntimeError):
                    self.stage()
        for path, change in (('git/ref/tags/' + self.version, {'ref': 'refs/heads/' + self.version}),
                ('git/ref/tags/' + self.version, {'object': {'sha': MERGE, 'type': 'tag'}}),
                ('git/tags/' + self.tag_oid, {'sha': MERGE}), ('git/tags/' + self.tag_oid, {'tag': 'v0.6.7'}),
                ('git/tags/' + self.tag_oid, {'object': {'type': 'tag', 'sha': HEAD}}),
                ('git/tags/' + self.tag_oid, {'object': {'type': 'commit', 'sha': MERGE}}),
                ('git/commits/' + HEAD, {'tree': {'sha': MERGE}}), ('git/commits/' + HEAD, {'sha': MERGE}),
                ('git/ref/heads/main', {'object': {'type': 'commit', 'sha': MERGE}})):
            with self.subTest(path=path, change=change), patch.dict(self.rows[path], change), self.assertRaises(RuntimeError):
                self.stage()
        Path(os.environ['GITHUB_EVENT_PATH']).write_bytes(evidence.json_bytes(dict(self.event, after=MERGE)))
        with self.assertRaisesRegex(RuntimeError, 'Tag push object'):
            self.stage()
        self.assertEqual(self.posts, [])

    def test_forged_event_and_valid_refs_without_a_live_tag_run_never_create(self):
        for value in ('', '-1', '0581', '1e2', '../581', str(2**63)):
            with self.subTest(run_id=value), patch.dict(os.environ, GITHUB_RUN_ID=value):
                with self.assertRaisesRegex(RuntimeError, 'invalid workflow run ID'):
                    self.stage()
        # An unavailable Actions API, including an unknown run or missing actions:read,
        # is a hard stop even with a correct local push payload, source and Git refs.
        for suffix in ('actions/runs/581', self.jobs_path):
            def unavailable(*args, **kwargs):
                if f'repos/{REPO}/{suffix}' in args:
                    raise draft.subprocess.CalledProcessError(1, ['gh', 'api', '--method', 'GET'])
                return self.fake_gh(*args, **kwargs)
            with self.subTest(unavailable=suffix), patch.object(draft, 'gh', side_effect=unavailable):
                with self.assertRaises(draft.subprocess.CalledProcessError):
                    self.stage()
        self.assertEqual(self.posts, [])

    def test_live_repo_and_first_attempt_tag_run_are_required(self):
        for doc, change in ((self.rows[''], {'id': 999}), (self.rows[''], {'full_name': 'fork/Splicore'}),
                            (self.rows[''], {'default_branch': 'other'}), (self.rows['']['owner'], {'id': 999}),
                            (self.run, {'id': 582}), (self.run, {'workflow_id': 7}),
                            (self.run, {'path': '.github/workflows/other.yml'}), (self.run, {'name': 'Fake'}),
                            (self.run, {'event': 'workflow_dispatch'}), (self.run, {'event': 'pull_request'}),
                            (self.run, {'run_attempt': 2}), (self.run, {'run_attempt': True}),
                            (self.run, {'head_branch': 'main'}), (self.run, {'head_sha': MERGE}),
                            (self.run['head_commit'], {'id': MERGE}), (self.run['head_commit'], {'tree_id': MERGE}),
                            (self.run['repository'], {'id': 999}), (self.run['head_repository'], {'full_name': 'fork/Splicore'}),
                            (self.run, {'status': 'completed'}), (self.run, {'conclusion': 'success'})):
            with self.subTest(change=change), patch.dict(doc, change), self.assertRaises(RuntimeError):
                self.stage()
        self.assertEqual(self.posts, [])

    def test_exact_attempt_must_have_one_active_matching_draft_job(self):
        inventory = self.rows[self.jobs_path]
        for change in ({'total_count': 2}, {'total_count': True}, {'jobs': [], 'total_count': 0},
                       {'jobs': [self.job, dict(self.job, id=902)], 'total_count': 2},
                       {'jobs': [dict(self.job, name='assemble')]}, {'jobs': [self.job]*100, 'total_count': 100}):
            with self.subTest(change=str(change)[:50]), patch.dict(inventory, change), self.assertRaises(RuntimeError):
                self.stage()
        for key, value in (('id', True), ('run_id', 582), ('run_attempt', 2), ('run_attempt', True),
                           ('workflow_name', 'Fake'), ('head_branch', 'main'), ('head_sha', MERGE), ('status', 'queued'),
                           ('status', 'completed'), ('conclusion', 'skipped')):
            with self.subTest(key=key, value=value), patch.dict(self.job, {key: value}), self.assertRaises(RuntimeError):
                self.stage()
        self.assertEqual(self.posts, [])

    def test_prepared_tag_object_and_tree_cannot_be_rebound(self):
        # GitHub may deliver the peeled commit as `after` for a new annotated Tag.
        # This alone must not allow a different tag object for that same commit.
        Path(os.environ['GITHUB_EVENT_PATH']).write_bytes(evidence.json_bytes(dict(self.event, after=HEAD)))
        for key in ('RELEASE_TAG_OBJECT', 'RELEASE_TREE'):
            for value in (MERGE, ''):
                with self.subTest(key=key, value=value), patch.dict(os.environ, {key: value}), \
                        self.assertRaisesRegex(RuntimeError, 'prepared Tag object or tree changed'):
                    self.stage()
        self.assertEqual(self.posts, [])

    def test_lightweight_tag_cannot_stage_even_when_commit_matches(self):
        Path(os.environ['GITHUB_EVENT_PATH']).write_bytes(evidence.json_bytes(dict(self.event, after=HEAD)))
        with patch.dict(os.environ, {'RELEASE_TAG_OBJECT': HEAD}), \
                patch.dict(self.git, {('rev-parse', '--verify', self.ref): (HEAD + '\n').encode()}), \
                patch.dict(self.rows['git/ref/tags/' + self.version], {'object': {'type': 'commit', 'sha': HEAD}}), \
                self.assertRaisesRegex(RuntimeError, 'requires an annotated Tag'):
            self.stage()
        self.assertEqual(self.posts, [])

    def test_candidate_must_match_tracked_notes_identity_and_inventory(self):
        with patch.dict(self.source, {'tree': MERGE}), self.assertRaisesRegex(RuntimeError, 'source differs'):
            self.stage()
        with patch.dict(self.git, {('cat-file', 'blob', HEAD + ':distribution/RELEASE_VERSION'): b'v0.6.7\n'}), \
                self.assertRaisesRegex(RuntimeError, 'tracked release version'):
            self.stage()
        notes = self.payload / 'RELEASE_NOTES.md'
        for data in (self.notes[:-1], self.notes + b'\n', self.notes.replace(b'\n', b'\r\n'), b'# CI release candidate\n'):
            with self.subTest(data=data), self.assertRaisesRegex(RuntimeError, 'candidate notes'):
                notes.write_bytes(data)
                self.stage()
        notes.write_bytes(self.notes)
        extra = self.candidate / 'extra.txt'
        extra.touch()
        with self.assertRaisesRegex(RuntimeError, 'asset inventory'):
            self.stage()
        extra.unlink()
        (self.candidate / draft.release.archive_name(self.version, 'linux-amd64')).write_bytes(b'swapped candidate')
        with self.assertRaisesRegex(RuntimeError, 'download checksum mismatch'):
            self.stage()
        self.assertEqual(self.posts, [])

    def test_existing_draft_or_public_release_on_later_page_blocks_create(self):
        for state in (True, False):
            self.rows['releases?per_page=100'] = [[{'tag_name': 'v0.6.7'}], [{'tag_name': self.version, 'draft': state}]]
            with self.subTest(draft=state), self.assertRaisesRegex(RuntimeError, 'existing draft or published'):
                self.stage()
        self.assertEqual(self.posts, [])

    def test_snapshot_rejects_wrong_notes_title_target_and_classification(self):
        for key, values in (('id', (0, True)), ('draft', (1, False)), ('prerelease', (0, True)),
                            ('tag_name', ('other',)), ('target_commitish', ('main', MERGE)),
                            ('name', ('Splicore', self.version + '\nx=1')),
                            ('body', (None, self.notes.decode()[:-1], self.notes.decode() + '\n', self.template.decode()))):
            for value in values:
                with self.subTest(key=key, value=value), self.assertRaises(RuntimeError):
                    draft.snapshot(dict(self.record, **{key: value}), self.version, HEAD)
        for key in ('draft', 'prerelease', 'name', 'body', 'target_commitish', 'assets'):
            with self.subTest(missing=key), self.assertRaises(KeyError):
                draft.snapshot({k: v for k, v in self.record.items() if k != key}, self.version, HEAD)

    def test_snapshot_requires_five_unique_uploaded_asset_identities(self):
        assets = self.record['assets']
        bad = [assets[:-1], assets + [assets[0]], assets[:-1] + [dict(assets[-1], id=assets[0]['id'])]]
        for change in ({'id': True}, {'id': 0}, {'size': False}, {'size': 1.5}, {'size': -1}, {'digest': ''},
                       {'digest': 'sha256:' + 'A' * 64}, {'digest': 'sha256:' + '0' * 64 + '\n'},
                       {'name': '../SHA256SUMS'}, {'name': f'splicore-{self.version}-windows-arm64.zip'}, {'state': 'new'}):
            bad.append(assets[:-1] + [dict(assets[-1], **change)])
        for value in bad:
            with self.subTest(last=value[-1]), self.assertRaises(RuntimeError):
                draft.snapshot(dict(self.record, assets=value), self.version, HEAD)

    def test_created_201_id_is_the_only_upload_and_snapshot_target(self):
        # Same-tag decoy with exactly the same bytes is available by another ID.
        rid = 709
        self.created.update(id=rid, url=f'https://api.github.com{self.route}/{rid}',
                            upload_url=f'https://uploads.github.com{self.route}/{rid}/assets{{?name,label}}')
        self.rows[f'releases/{rid}'] = dict(self.record, id=rid)
        outputs = self.stage()
        self.assertEqual(outputs['id'], rid)
        self.assertEqual(len(self.posts), 1 + len(self.receipts))
        self.assertTrue(all(path.startswith(f'{self.route}/{rid}/assets?name=') for _, path in self.posts[1:]))
        self.assertFalse(any(f'repos/{REPO}/releases/42' in c.args for c in self.cli.call_args_list))

    def test_create_requires_unambiguous_201_no_redirect_fallback_or_retry(self):
        good = json.dumps(self.created).encode()
        for reply in (TimeoutError('ambiguous creation'), (200, good), (202, good), (307, good), (422, good),
                      (502, good), (201, b''), (201, b'null'), (201, b'{"id":43,' + good[1:])):
            with self.subTest(reply=str(reply)[:40]), patch.dict(self.reply, {self.route: reply}):
                self.posts.clear()
                with self.assertRaises((OSError, ValueError, RuntimeError)):
                    self.stage()
                self.assertEqual(self.posts, [('api.github.com', self.route)])
                self.assertFalse((self.root / 'roundtrip').exists())

    def test_created_resource_must_be_empty_canonical_exact_draft_before_upload(self):
        for key, value in (('id', '../assets'), ('id', True), ('id', 2**63), ('draft', False), ('draft', 1),
                           ('prerelease', True), ('body', self.notes.decode()[:-1]), ('name', 'other'),
                           ('tag_name', 'v0.99.1'), ('target_commitish', MERGE), ('published_at', '2026-01-01T00:00:00Z'),
                           ('assets', [self.record['assets'][0]]), ('url', f'https://api.github.com{self.route}/43'),
                           ('upload_url', f'https://uploads.github.com{self.route}/43/assets{{?name,label}}'),
                           ('upload_url', 'https://elsewhere.invalid/assets{?name,label}')):
            with self.subTest(key=key, value=value), patch.dict(self.created, {key: value}):
                self.posts.clear()
                with self.assertRaises(RuntimeError):
                    self.stage()
                self.assertEqual(self.posts, [('api.github.com', self.route)])

    def test_upload_requires_201_no_retry_cleanup_or_remaining_uploads(self):
        name = sorted(self.receipts)[2]
        good = json.dumps(self.receipts[name]).encode()
        for reply in ((200, good), (307, good), (422, good), (502, good), (201, b'{'), TimeoutError('upload uncertain')):
            with self.subTest(reply=str(reply)[:40]), patch.dict(self.reply, {self.upload_path(name): reply}):
                self.posts.clear()
                with self.assertRaises((RuntimeError, OSError, ValueError)):
                    self.stage()
                self.assertEqual(self.posts, [('api.github.com', self.route)] + [
                    ('uploads.github.com', self.upload_path(n)) for n in sorted(self.receipts)[:3]])
                self.assertFalse((self.root / 'roundtrip').exists())

    def test_each_upload_receipt_binds_unique_id_name_size_digest_and_visible_metadata(self):
        first, name = sorted(self.receipts)[:2]
        receipt = self.receipts[name]
        for change in ({'id': True}, {'id': -1}, {'id': self.receipts[first]['id'], 'url': self.receipts[first]['url']},
                       {'url': self.receipts[first]['url']}, {'name': first}, {'size': True}, {'size': receipt['size']+1},
                       {'digest': 'sha256:' + 'f'*64}, {'state': 'starter'}, {'label': 'download here'}, {'label': False},
                       {'content_type': 'application/zip'}, {'content_type': None}, {'content_type': 'application/octet-stream '}):
            with self.subTest(change=change), patch.dict(receipt, change):
                self.posts.clear()
                with self.assertRaises(RuntimeError):
                    self.stage()
                self.assertEqual(len(self.posts), 3)
                self.assertFalse((self.root / 'roundtrip').exists())
        for key in ('id', 'name', 'size', 'digest', 'state', 'url', 'label', 'content_type'):
            with self.subTest(missing=key), patch.dict(receipt):
                del receipt[key]
                self.posts.clear()
                with self.assertRaises(KeyError):
                    self.stage()
                self.assertEqual(len(self.posts), 3)

    def test_snapshot_rejects_rebound_id_and_hidden_label_or_content_type_changes(self):
        asset = self.record['assets'][0]
        for change in ({'id': 501}, {'size': asset['size']+1}, {'digest': 'sha256:' + 'f'*64},
                       {'label': 'look-alike'}, {'label': False}, {'content_type': 'text/html'}):
            with self.subTest(change=change), patch.dict(asset, change):
                self.posts.clear()
                with self.assertRaises(RuntimeError):
                    self.stage()
                self.assertEqual(len(self.posts), 1 + len(self.receipts))
                self.assertFalse((self.root / 'roundtrip').exists())
        for key in ('label', 'content_type'):
            with self.subTest(missing=key), patch.dict(asset):
                del asset[key]
                with self.assertRaises(KeyError):
                    draft.snapshot(self.record, self.version, HEAD)
        with patch.dict(self.receipts[asset['name']], label=''), patch.dict(asset, label=''):
            check = json.loads(self.stage()['snapshot_json'])
            self.assertEqual(set(check['assets'][asset['name']]), {'id', 'size', 'digest'})

    def test_creation_requires_exact_returned_id_candidate_assets_and_download(self):
        with patch.dict(self.record, id=43), self.assertRaisesRegex(RuntimeError, 'different release'):
            self.stage()
        asset = self.record['assets'][0]
        self.download_bytes[asset['id']] = b'Z' * asset['size']
        with self.assertRaisesRegex(RuntimeError, 'SHA256 mismatch'):
            self.stage()
        self.assertEqual(len(self.posts), 2 * (1 + len(self.receipts)))  # Two independent attempts; neither repaired or edited the release.

    def test_read_only_downloader_rejects_injected_filename_before_any_io(self):
        check = draft.snapshot(self.record, self.version, HEAD)
        info = check['assets'].pop('SHA256SUMS')
        check['assets']['../escape'] = info
        with self.assertRaisesRegex(RuntimeError, 'inventory mismatch'):
            draft.download_verified(REPO, check, self.root / 'download')
        self.cli.assert_not_called()
        self.assertFalse((self.root / 'download').exists())


class BuildQualification(unittest.TestCase):
    version = DraftStage.version

    def test_linux_only_release_inventory_keeps_source_and_both_checksum_manifests(self):
        self.assertEqual(draft.release.TARGETS, ('linux-amd64',))
        self.assertEqual(draft.release.asset_names(self.version), {
            f'splicore-{self.version}-linux-amd64.tar.gz', f'splicore-{self.version}-source.tar.gz',
            'RELEASE_MANIFEST.json', 'SHA256SUMS'})
        self.assertNotIn('windows-amd64', compare.JOBS)
        with self.assertRaisesRegex(RuntimeError, 'unsupported release target'):
            draft.release.package(Path('unused'), 'windows-amd64')

    def test_local_evidence_requires_real_exclusion_and_no_tracked_entries(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp).resolve()
            (root/'.local').mkdir()
            path = root/'.local/evidence/exclusion-validation-only'
            with patch.object(draft.release.subprocess, 'run', return_value=Mock(returncode=0)) as ignored, \
                    patch.object(draft.release.subprocess, 'check_output', return_value='') as tracked:
                self.assertTrue(draft.release.excluded_local_evidence(path, root))
                ignored.return_value.returncode = 1
                with self.assertRaisesRegex(RuntimeError, 'Git-excluded'):
                    draft.release.excluded_local_evidence(path, root)
                ignored.return_value.returncode = 0
                tracked.return_value = '.local/forced-entry'
                with self.assertRaisesRegex(RuntimeError, 'no tracked files'):
                    draft.release.excluded_local_evidence(path, root)

    def test_missing_smoke_identity_is_not_a_pass(self):
        policy = draft.release.qualification_policy
        tests = dict.fromkeys((policy.PREFIX + case for case in policy.RUNTIME_CASES), 'pass')
        vless = policy.PREFIX + 'cmd/splicore/TestRuntimeBinaryTrafficShutdownAndRestart/plain-native-sudoku'
        socks = policy.PREFIX + 'cmd/splicore/TestManagedSOCKS5Processes/two-core-outbound-and-restart'
        del tests[vless]
        with self.assertRaisesRegex(RuntimeError, 'plain-native-sudoku'):
            draft.release.require_runtime_tests({'tests': tests})
        tests[vless] = 'pass'
        tests[socks] = 'skip'
        with self.assertRaisesRegex(RuntimeError, 'two-core-outbound-and-restart'):
            draft.release.require_runtime_tests({'tests': tests})
        tests[socks] = 'pass'
        draft.release.require_runtime_tests({'tests': tests})

    def test_assembly_rejects_missing_amd64_transfer(self):
        with tempfile.TemporaryDirectory() as temp:
            out = Path(temp)
            transfer = out / 'transfer'
            transfer.mkdir()
            # The supported target's metadata is genuinely missing.
            (transfer / f'splicore-{self.version}-linux-amd64.tar.gz').touch()
            with patch.object(draft.release, 'identity', return_value={'version': self.version}), \
                    patch.object(draft.release, 'windows_race_result', return_value={'result': 'PASS'}):
                with self.assertRaisesRegex(RuntimeError, 'transfer inventory mismatch'):
                    draft.release.assemble(out)

    def test_windows_race_evidence_requires_success_and_matching_source(self):
        source = {'commit': HEAD, 'tree': TREE}
        fingerprint = {'source': source, 'run': {'job': 'windows-race', 'sha': HEAD},
                       'kind': 'windows-race', 'target': 'windows-amd64', 'runner': {},
                       'reference': {'windows_race_toolchain': {'archive_sha256': '0' * 64}}}
        race = {'result': 'PASS', 'exit_code': 0, 'command': ['go', 'test', '-race'],
                'behavior_policy': {'result': 'PASS'}}
        with tempfile.TemporaryDirectory() as temp, patch.dict('os.environ', {'GITHUB_ACTIONS': ''}):
            out = Path(temp)
            manifest = {key: fingerprint[key] for key in ('source', 'target', 'kind', 'run')}
            for exit_code in (0, 1):
                race['exit_code'] = exit_code
                manifest['files'] = {}
                for name, value in (('fingerprint.json', fingerprint), ('commands/race-test.json', race)):
                    path = out / name
                    draft.release.save(path, value)
                    data = path.read_bytes()
                    manifest['files'][name] = {'bytes': len(data), 'sha256': evidence.sha256(data)}
                draft.release.save(out/'SHA256_MANIFEST.json', manifest)
                if exit_code == 0:
                    self.assertEqual(draft.release.windows_race_result(out, source)['result'], 'PASS')
                    with self.assertRaisesRegex(RuntimeError, 'source or job mismatch'):
                        draft.release.windows_race_result(out, dict(source, tree='d' * 40))
                else:
                    with self.assertRaisesRegex(RuntimeError, 'Windows Race did not pass'):
                        draft.release.windows_race_result(out, source)


if __name__ == '__main__':
    unittest.main()
