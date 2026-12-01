"""Deterministic Stage 2 state machine tests. No GitHub token, network or writable Git repository."""
import base64
import copy
import hashlib
import importlib.util
import json
from pathlib import Path
import unittest
from unittest.mock import Mock, call, patch

import publish_release as p
import test_release_parity as parity

spec = importlib.util.spec_from_file_location('test_stage2_draft', Path(__file__).with_name('release-draft.py'))
draft = importlib.util.module_from_spec(spec)
spec.loader.exec_module(draft)

TAG, COMMIT, TREE, HEAD = parity.DraftStage.tag_oid, parity.HEAD, parity.TREE, 'e' * 40
VERSION = 'v0.6.8'
READY_SHA, SUMS = '7' * 64, '8' * 64
PATH = 'docs/release-reviews/' + VERSION + '.json'
OWNER = {'id': p.OWNER_ID, 'type': 'User', 'login': 'ike-sh'}
AUTHOR = {'id': 102, 'type': 'User', 'login': 'reporter'}
REPO = {'id': p.REPO_ID, 'full_name': p.REPO}
OLD = {'id': 43, 'tag_name': 'v0.6.7', 'draft': False, 'prerelease': False, 'published_at': '2026-01-02T00:00:00Z'}
PR, APPROVAL, SUBMISSION = 57, 12345678901, 12345678900


def sha(x):
    return hashlib.sha256(x).hexdigest()


def stamp(second):
    return f'2026-01-03T00:00:{second:02d}Z'


def setkey(obj, path, value):
    for key in path[:-1]:
        obj = obj[key]
    obj[path[-1]] = value


class Fixture:
    def __init__(self, version=VERSION, release_id=44, previous=OLD, stage=None, run_id=11, tag_oid=TAG):
        self.gets, self.patches = [], []
        self.error_after_patch = False
        self.inputs = dict(version=version, stage1_run_id=str(run_id), stage1_attempt='1', draft_id=str(release_id),
                           ready_sha256=READY_SHA, evidence_pr=str(PR), evidence_head=HEAD, review_id=str(APPROVAL),
                           report_sha256='0' * 64, decision=f'publish-exact-draft:{release_id}:make-latest')
        self.env = dict(GITHUB_ACTIONS='true', GITHUB_EVENT_NAME='workflow_dispatch', GITHUB_SHA=COMMIT, GITHUB_REF_TYPE='branch',
                        GITHUB_REF=p.MAIN, GITHUB_WORKFLOW_REF=f'{p.REPO}/{p.WORKFLOW}@{p.MAIN}',
                        GITHUB_WORKFLOW_SHA=COMMIT, GITHUB_WORKFLOW=p.TITLE, GITHUB_ACTOR_ID=str(p.OWNER_ID), GITHUB_RUN_ATTEMPT='1',
                        GITHUB_RUN_ID='12', GITHUB_REPOSITORY_ID=str(p.REPO_ID), GITHUB_REPOSITORY=p.REPO,
                        GITHUB_SERVER_URL='https://github.com', GITHUB_API_URL='https://api.github.com')
        self.event = dict(ref='main', repository=dict(REPO, owner=OWNER.copy()), sender=OWNER.copy(), inputs=self.inputs)
        self.record = dict(id=release_id, draft=True, tag_name=version, target_commitish=COMMIT, prerelease=False,
                           published_at=None, name='Splicore ' + version, body='test notes\n', assets=[])
        if stage is None:
            for i, name in enumerate(sorted(draft.release.asset_names(version))):
                self.record['assets'].append(dict(name=name, state='uploaded', id=700+i, size=1000+i, label=None,
                                                  content_type='application/octet-stream',
                                                  digest='sha256:' + (SUMS if name == 'SHA256SUMS' else sha(name.encode()))))
            snapshot = draft.snapshot(self.record, version, COMMIT)
            snapshot_sha, sums = draft.snapshot_digest(snapshot), SUMS
        else:
            record, outputs = stage
            self.record.update(copy.deepcopy(record))
            snapshot = json.loads(outputs['snapshot_json'])
            snapshot_sha, sums = outputs['snapshot_sha256'], outputs['sums_sha256']
        self.ready = dict(repository=p.REPO, version=version, run_id=run_id, attempt=1, commit=COMMIT, tree=TREE,
                          tag_object_sha=tag_oid, draft=snapshot, draft_snapshot_sha256=snapshot_sha,
                          candidate={'id': 501, 'size': 251, 'sha256': '9' * 64}, sums_sha256=sums)
        self.report = {'schema': 'splicore-independent-review-v1', 'reviewer_id': AUTHOR['id'], 'verdict': 'ACCEPT',
                       'coverage': {}}
        expected = {'candidate_and_scope': self.ready['candidate']}
        for n, stage in enumerate(('main', 'tag')):
            run = self.ready[stage+'_run'] = {'id': run_id if stage == 'tag' else run_id - 1, 'attempt': 1, 'artifacts': {}}
            for i, (slot, prefix) in enumerate(p.SLOTS.items()):
                name = f'{prefix}-r{run["id"]}-a1'
                row = {'id': 200+10*n+i, 'size': 10, 'sha256': sha(name.encode())}
                run['artifacts'][name] = row
                expected[stage+'_'+slot] = row
        expected['main_candidate_and_tag_comparison'] = self.ready['main_run']['artifacts']['release-candidate'] = {
            'id': 498, 'size': 247, 'sha256': sha(b'main candidate')}
        for key, row in expected.items():
            self.report['coverage'][key] = {'artifact_id': row['id'], 'artifact_sha256': row['sha256'],
                                            'observation': f'Inspected exact recorded native results and checksum inventory for {key}.'}
        self.ready_sha = self.inputs['ready_sha256'] = sha(draft.evidence.json_bytes(self.ready))
        # This ZIP receipt exists only after upload and is not inside its own hashed JSON member.
        self.ready['ready_artifact'] = dict(id=888, size=2048, sha256=sha(b'ready ZIP'), job_id=404,
                                            created_at=stamp(9), expires_at='2026-04-03T00:00:09Z')
        self.report['subject'] = copy.deepcopy(p.report_subject(
            self.dispatch(), self.ready, {k: previous[k] for k in ('id', 'tag_name')}))
        prefix = f'pulls/{PR}'
        self.pr = {'number': PR, 'base': {'ref': 'main', 'sha': COMMIT, 'repo': REPO.copy()}, 'head': {'sha': HEAD, 'repo': {'id': 444}},
                   'state': 'open', 'draft': False, 'merged': False, 'user': AUTHOR.copy(), 'changed_files': 1, 'created_at': stamp(11)}
        self.owner_review = dict(id=APPROVAL, node_id='NodeOwner', state='APPROVED', user=OWNER.copy(),
                                 commit_id=HEAD, submitted_at=stamp(13))
        self.author_review = dict(id=SUBMISSION, node_id='NodeAuthor', state='COMMENTED', user=AUTHOR.copy(),
                                  commit_id=HEAD, submitted_at=stamp(12))
        self.rows = [self.author_review, self.owner_review]
        self.runs = {12: dict(id=12, workflow_id=321, run_attempt=1, path=p.WORKFLOW, event='workflow_dispatch',
                              head_branch='main', head_sha=COMMIT, status='in_progress', conclusion=None, repository=REPO.copy(),
                              head_repository=REPO.copy(), actor=OWNER.copy(), triggering_actor=OWNER.copy(), created_at=stamp(14)),
                     run_id: dict(id=run_id, run_attempt=1, path='.github/workflows/release.yml', event='push', head_branch=version,
                              head_sha=COMMIT, status='completed', conclusion='success', repository=REPO.copy(),
                              head_repository=REPO.copy(), updated_at=stamp(10))}
        self.apis = {'': dict(**REPO, default_branch='main', archived=False, disabled=False, fork=False, owner=OWNER.copy()),
                     'actions/workflows/publish-release.yml': dict(id=321, state='active', path=p.WORKFLOW, name=p.TITLE),
                     'actions/runs/12': self.runs[12], f'actions/runs/{run_id}': self.runs[run_id],
                     'git/ref/heads/main': dict(ref=p.MAIN, object={'type': 'commit', 'sha': COMMIT}),
                     'git/ref/tags/'+version: dict(ref='refs/tags/'+version, object={'type': 'tag', 'sha': tag_oid}),
                     'git/tags/'+tag_oid: dict(tag=version, sha=tag_oid, object={'type': 'commit', 'sha': COMMIT}),
                     'git/commits/'+COMMIT: dict(sha=COMMIT, tree={'sha': TREE}), prefix: self.pr,
                     prefix+'/reviews/'+str(APPROVAL): self.owner_review, f'releases/{release_id}': self.record}
        self.current = previous.copy()
        self.releases = [self.record, previous.copy()]
        self.report_bytes()
        self.load = Mock(side_effect=lambda v, r, a: (copy.deepcopy(self.ready), self.ready_sha))
        self.recheck = Mock()
        self.download = Mock(return_value=sums)
        self.module = Mock(snapshot=draft.snapshot, snapshot_digest=draft.snapshot_digest, download_verified=self.download)
        self.client = p.GitHub('inert-test-token')
        self.client.request = Mock(side_effect=self.respond)  # Real client routing; no network.

    def dispatch(self):
        return p.Dispatch.read(self.event, self.env, COMMIT)

    def report_bytes(self, raw=None):
        raw = json.dumps(self.report).encode() if raw is None else raw
        blob = hashlib.sha1(b'blob ' + str(len(raw)).encode() + b'\0' + raw).hexdigest()
        self.inputs['report_sha256'] = digest = sha(raw)
        path = f'docs/release-reviews/{self.inputs["version"]}.json'
        self.apis[f'contents/{path}?ref={HEAD}'] = dict(type='file', path=path, encoding='base64', size=len(raw),
                                                       sha=blob, content=base64.b64encode(raw).decode())
        self.apis[f'pulls/{PR}/files?per_page=2'] = [dict(status='added', filename=path, sha=blob)]
        self.pr['body'] = self.author_review['body'] = 'submit-evidence-v1 sha256:' + digest
        self.owner_review['body'] = 'publish-evidence-v1 sha256:' + digest
        self.graph = {'repository': {'pullRequest': dict(headRefOid=HEAD, reviewDecision=None, lastEditedAt=None,
                                                         body=self.pr['body'])}}
        for key, row in (('node', self.owner_review), ('submission', self.author_review)):
            self.graph[key] = dict(id=row['node_id'], lastEditedAt=None, isMinimized=False, state=row['state'],
                                   body=row['body'], commit={'oid': HEAD}, pullRequest={'number': PR})

    def get(self, suffix):
        self.gets.append(suffix)
        return copy.deepcopy(self.apis[suffix])

    def respond(self, method, path, body=None):
        repo = f'repos/{p.REPO}'
        if method == 'GET' and body is None:
            fork = 'repositories/444/contents/'
            if path.startswith(fork):
                return self.get('contents/' + path[len(fork):])
            if path == repo or path.startswith(repo + '/'):
                suffix = path[len(repo):].lstrip('/')
                if suffix == 'releases/latest':
                    return copy.deepcopy(self.current)
                pages = {'releases': self.releases, f'pulls/{PR}/reviews': self.rows}
                for endpoint, rows in pages.items():
                    if suffix == endpoint + '?per_page=100&page=1':
                        return copy.deepcopy(rows)
                return self.get(suffix)
        if method == 'POST' and path == 'graphql' and body['variables'] == {
                'pr': PR, 'node': 'NodeOwner', 'submission': 'NodeAuthor'}:
            if not body['query'].lstrip().startswith('query(') or 'mutation' in body['query'].lower():
                raise AssertionError('verification must use a read-only GraphQL query')
            return {'data': copy.deepcopy(self.graph)}
        if (method == 'PATCH' and path == f'{repo}/releases/{self.inputs["draft_id"]}'
                and body == {'draft': False, 'make_latest': 'true'}):
            return self.publish(int(path.rsplit('/', 1)[1]))
        raise AssertionError(f'unexpected workflow request: {method} {path} {body}')

    def release_state(self):
        return copy.deepcopy((self.record, self.current, self.releases))

    def another_dispatch(self):
        self.env['GITHUB_RUN_ID'] = '13'
        self.apis['actions/runs/13'] = dict(self.runs[12], id=13, created_at=stamp(15))
        return self.dispatch()

    def publish(self, rid):
        self.patches.append(rid)
        self.make_public()
        if self.error_after_patch:
            raise TimeoutError('ambiguous action')
        return copy.deepcopy(self.record)

    def make_public(self):
        self.record.update(draft=False, published_at=stamp(15))
        self.current = self.record.copy()

    def execute(self, mode='publish', dispatch=None):
        return p.run(mode, dispatch or self.dispatch(), self.client, self.load, self.module, self.recheck)


class PublicationTest(unittest.TestCase):
    def setUp(self):
        self.addCleanup(patch.stopall)
        patch.object(draft, 'rendered_notes', return_value=b'test notes\n').start()
        self.clock = patch.object(p, 'utc_now', return_value=p.instant(stamp(15))).start()

    def assert_read_only(self, calls):
        for request in calls:
            if request.args[0] == 'GET':
                self.assertEqual(len(request.args), 2, request)
                continue
            method, path, body = request.args
            self.assertEqual((method, path), ('POST', 'graphql'), request)
            self.assertRegex(body['query'], r'^\s*query\b')
            self.assertNotRegex(body['query'].lower(), r'\bmutation\b')

    def rejects(self, f, *, during_download=None, reason='.+'):
        expected = f.release_state()
        if during_download is not None:
            def external_change(*_):
                nonlocal expected
                self.assertEqual(f.release_state(), expected)
                during_download(f)  # Simulated external actor, not a workflow write.
                expected = f.release_state()
                return f.ready['sums_sha256']
            f.download.side_effect = external_change
        with self.assertRaisesRegex((ValueError, KeyError, TypeError, RuntimeError), reason):
            f.execute()
        self.assert_read_only(f.client.request.call_args_list)
        self.assertEqual(f.patches, [])
        self.assertEqual(f.release_state(), expected)
        if during_download is not None:
            f.download.assert_called_once()

    def test_serialized_authorized_dispatches_publish_exactly_once(self):
        # Model only the order after workflow concurrency admits each request; this is not a platform lock test.
        f = Fixture()
        first, second = f.dispatch(), f.another_dispatch()
        self.assertNotEqual(first.publisher_run, second.publisher_run)
        for request in (first, second):
            self.assertIn('read-only', f.execute('plan', request))
        self.assert_read_only(f.client.request.call_args_list)
        self.assertIn('Published exact', f.execute('publish', first))
        self.assertEqual(f.patches, [44])
        f.recheck.assert_called_once_with(f.ready, f.ready_sha)
        published_state, boundary = f.release_state(), len(f.client.request.call_args_list)
        with self.assertRaisesRegex(ValueError, 'ALREADY_PUBLIC_MATCH_READ_ONLY'):
            f.execute('publish', second)
        self.assert_read_only(f.client.request.call_args_list[boundary:])
        self.assertEqual(f.patches, [44])  # Cumulative, never cleared between the two admitted requests.
        self.assertEqual(f.release_state(), published_state)
        self.assertEqual(f.download.call_count, 2)

    def test_stage2_publishes_exact_stage1_draft_with_five_verified_assets(self):
        # Reuse the actual Stage 1 test transport and inert ELF/PE/source archives, not five checksum placeholders.
        stage = parity.DraftStage()
        self.addCleanup(stage.doCleanups)
        stage.setUp()
        outputs = stage.stage()
        rid = outputs['id']
        f = Fixture(version=stage.version, release_id=rid, run_id=stage.run['id'], stage=(stage.record, outputs))
        f.module = parity.draft  # Exercise real Stage 2 snapshot, download_verified and release.verify.
        before, data, stage1_posts = copy.deepcopy(f.record), dict(stage.download_bytes), list(stage.posts)
        self.assertIs(before['draft'], True)
        self.assertIsNone(before['published_at'])
        self.assertEqual(len(before['assets']), 5)
        self.assertEqual({a['name'] for a in before['assets']}, parity.draft.release.asset_names(stage.version))
        boundary = len(stage.cli.call_args_list)
        with patch.object(parity.draft.release, 'verify', wraps=parity.draft.release.verify) as verify, \
                patch.object(parity.draft.release, 'native_identity', side_effect=AssertionError('executed a binary')) as native:
            self.assertIn(f'Published exact verified draft {rid} as latest', f.execute())
        verify.assert_called_once()
        self.assertEqual(verify.call_args.kwargs, {'checksums_sha256': outputs['sums_sha256']})
        native.assert_not_called()
        f.recheck.assert_called_once_with(f.ready, f.ready_sha)
        downloads = [x.args for x in stage.cli.call_args_list[boundary:]]
        self.assertCountEqual(downloads, [('api', f'repos/{p.REPO}/releases/assets/{a["id"]}', '--hostname', 'github.com',
                                           '--method', 'GET', '-H', 'Accept: application/octet-stream') for a in before['assets']])
        writes = [x for x in f.client.request.call_args_list if x.args[0] == 'PATCH']
        self.assertEqual(writes, [call('PATCH', f'repos/{p.REPO}/releases/{rid}', {'draft': False, 'make_latest': 'true'})])
        self.assert_read_only([x for x in f.client.request.call_args_list if x not in writes])
        self.assertEqual(f.patches, [rid])
        self.assertEqual(f.record, dict(before, draft=False, published_at=stamp(15)))
        self.assertEqual(f.current, f.record)
        self.assertEqual(stage.download_bytes, data)
        self.assertEqual(stage.posts, stage1_posts)  # No create or upload after the Stage 1 handoff.
        self.assertGreaterEqual(f.gets.count(f'pulls/{PR}/reviews/{APPROVAL}'), 2)

    def test_plan_verification_requests_are_read_only(self):
        f = Fixture()
        before = f.release_state()
        self.assertIn('read-only', f.execute('plan'))
        f.load.assert_called_once_with(VERSION, 11, 1)
        f.download.assert_not_called()
        requests = f.client.request.call_args_list
        self.assert_read_only(requests)
        self.assertIn(call('GET', f'repositories/444/contents/{PATH}?ref={HEAD}'), requests)
        self.assertIn(call('GET', f'repos/{p.REPO}/pulls/{PR}/reviews/{APPROVAL}'), requests)
        graph, = (x for x in requests if x.args[0] == 'POST')
        self.assertEqual(graph.args[2]['variables'], {'pr': PR, 'node': 'NodeOwner', 'submission': 'NodeAuthor'})
        self.assertNotIn('releases/44', f.gets)
        self.assertEqual(f.patches, [])
        self.assertEqual(f.release_state(), before)

    def test_non_dispatch_event_sources_never_reach_github(self):
        for event in ('push', 'pull_request', 'schedule', 'workflow_run'):
            with self.subTest(event=event):
                f = Fixture()  # Even with otherwise valid owner, decision, approvals and inputs.
                f.env['GITHUB_EVENT_NAME'] = event
                self.rejects(f, reason='not a first attempt of the official reviewed main workflow')
                f.client.request.assert_not_called()
                f.load.assert_not_called()

    def test_no_credentials_from_dispatch_inputs_or_environment_success(self):
        for scope, key, val in (
                ('env','GITHUB_EVENT_NAME','repository_dispatch'), ('env','GITHUB_RUN_ATTEMPT','2'),
                ('env','GITHUB_REF','refs/tags/'+VERSION), ('env','GITHUB_SERVER_URL','https://example.test'),
                ('env','GITHUB_ACTOR_ID','102'), ('env','GITHUB_REPOSITORY_ID','178'), ('env','GITHUB_REPOSITORY','fork/Splicore'),
                ('env','GITHUB_WORKFLOW_REF',f'{p.REPO}/.github/workflows/else.yml@{p.MAIN}'),
                ('env','GITHUB_WORKFLOW_SHA',HEAD), ('env','GITHUB_WORKFLOW','Fake'), ('event','ref','test'),
                ('event','sender',dict(OWNER,type='Bot')), ('event','repository',dict(REPO,id=100)),
                ('inputs','caller_username','ike-sh'), ('inputs','decision','publish'), ('inputs','decision','make-latest'),
                ('inputs','decision','publish-exact-draft:49:make-latest'), ('inputs','version','v0.06.8'),
                ('inputs','draft_id','044'), ('inputs','stage1_attempt','2'), ('env','GITHUB_ACTIONS','false'),
                ('inputs','stage1_attempt',True), ('inputs','ready_sha256','oops'),
                ('inputs','evidence_head','main'), ('inputs','review_id','0'), ('inputs','report_sha256','XYZ')):
            with self.subTest(scope=scope, key=key, value=val):
                f = Fixture(); f.env['PUBLICATION_GATE'] = 'success'
                getattr(f, scope)[key] = val
                self.rejects(f)

    def test_live_authority_stage_and_workflow_identity(self):
        for path, key, value in (
                ('','owner',dict(OWNER,id=999)), ('','owner',dict(OWNER,type='Organization')), ('','id',7), ('','fork',True),
                ('','default_branch','new'), ('actions/workflows/publish-release.yml','state','disabled_manually'),
                ('actions/workflows/publish-release.yml','id',999), ('actions/workflows/publish-release.yml','path','fake.yml'),
                ('actions/runs/12','triggering_actor',AUTHOR), ('actions/runs/12','actor',dict(OWNER,type='Bot')),
                ('actions/runs/12','event','push'), ('actions/runs/12','run_attempt',2), ('actions/runs/12','status','completed'),
                ('actions/runs/12','path','.github/workflows/release.yml'), ('actions/runs/12','head_repository',dict(REPO,id=25)),
                ('actions/runs/12','head_sha',HEAD), ('git/ref/heads/main','object',dict(type='commit',sha=HEAD)),
                ('actions/runs/11','run_attempt',2), ('actions/runs/11','head_branch','main'), ('actions/runs/11','head_sha',HEAD),
                ('actions/runs/11','status','in_progress'), ('actions/runs/11','conclusion','failure'),
                ('actions/runs/11','updated_at',stamp(12)), ('git/ref/tags/'+VERSION,'object',dict(type='commit',sha=COMMIT)),
                ('git/ref/tags/'+VERSION,'object',dict(type='tag',sha=HEAD)), ('git/tags/'+TAG,'tag','v0.6.7'),
                ('git/tags/'+TAG,'object',dict(type='commit',sha=HEAD)), ('git/commits/'+COMMIT,'tree',dict(sha=HEAD))):
            with self.subTest(path=path, key=key, value=value):
                f = Fixture(); f.apis[path][key] = value; self.rejects(f)

    def test_immutable_report_and_current_approvals(self):
        for prop, field, value in (
                ('pr','state','closed'), ('pr','merged',True), ('pr','user',OWNER), ('pr','changed_files',2),
                ('pr','head',{'sha':COMMIT}), ('pr','body','replaced'), ('pr','created_at',stamp(9)),
                ('owner_review','commit_id',COMMIT), ('owner_review','state','DISMISSED'), ('owner_review','body','approved'),
                ('owner_review','id',12), ('owner_review','user',AUTHOR), ('owner_review','submitted_at',stamp(15)),
                ('author_review','submitted_at',stamp(13)), ('author_review','state','DISMISSED'), ('author_review','user',OWNER),
                ('author_review','commit_id',COMMIT), ('author_review','body','PASS')):
            with self.subTest(prop=prop, field=field, value=value):
                f = Fixture(); getattr(f, prop)[field] = value; self.rejects(f)
        for path, val in ((('submission','lastEditedAt'),stamp(16)), (('node','id'),'Other'), (('node','isMinimized'),True),
                          (('node','state'),'DISMISSED'), (('node','pullRequest','number'),123),
                          (('node','body'),'replacement'), (('repository','pullRequest','lastEditedAt'),stamp(17)),
                          (('repository','pullRequest','reviewDecision'),'REVIEW_REQUIRED'),
                          (('repository','pullRequest','reviewDecision'),'CHANGES_REQUESTED')):
            with self.subTest(node=path):
                f = Fixture(); setkey(f.graph, path, val); self.rejects(f)
        for change in (lambda f: f.rows.clear(), lambda f: f.rows.remove(f.author_review),
                       lambda f: f.rows.append(dict(f.author_review, id=250)),
                       lambda f: f.rows.append(dict(f.owner_review, id=250, submitted_at=stamp(14))),
                       lambda f: f.rows.append(dict(f.owner_review, id=250, submitted_at=stamp(13))),
                       lambda f: f.rows.append(dict(f.owner_review, id=251, user=dict(AUTHOR,id=103), state='CHANGES_REQUESTED')),
                       lambda f: f.apis[f'contents/{PATH}?ref={HEAD}'].update(content='OK'),
                       lambda f: f.apis[f'pulls/{PR}/files?per_page=2'][0].update(filename='code.py'),
                       lambda f: f.apis[f'pulls/{PR}/files?per_page=2'][0].update(status='modified')):
            f = Fixture(); change(f); self.rejects(f)

    def assert_report_replay_rejected(self, donor, target, reason):
        # First prove the *entire* unchanged report, blob and both reviews authorize their own subject.
        self.assertIn('read-only', donor.execute('plan'))
        self.assert_read_only(donor.client.request.call_args_list)
        self.assertNotEqual(donor.ready_sha, target.ready_sha)
        # The second owner dispatch selects its own valid Stage 1 ready and exact decision but cites the old PR.
        for key in ('evidence_pr', 'evidence_head', 'review_id', 'report_sha256'):
            target.inputs[key] = donor.inputs[key]
        evidence_keys = ('pulls/', 'contents/')
        target.apis = {k: v for k, v in target.apis.items() if not k.startswith(evidence_keys)}
        target.apis.update(copy.deepcopy({k: v for k, v in donor.apis.items() if k.startswith(evidence_keys)}))
        target.rows, target.graph = copy.deepcopy((donor.rows, donor.graph))
        self.assertNotEqual(target.another_dispatch().publisher_run, donor.dispatch().publisher_run)
        self.rejects(target, reason=reason)
        target.load.assert_called_once_with(target.inputs['version'], int(target.inputs['stage1_run_id']), 1)
        target.download.assert_not_called()

    def test_previous_version_report_and_approval_cannot_authorize_new_dispatch(self):
        prior_latest = dict(OLD, tag_name='v0.6.6')
        donor = Fixture(version='v0.6.7', release_id=41, previous=prior_latest, run_id=9, tag_oid='3'*40)
        self.assert_report_replay_rejected(donor, Fixture(previous=prior_latest), 'unexpected evidence PR change')

    def test_other_draft_report_and_approval_cannot_authorize_new_dispatch(self):
        target = Fixture()
        self.assert_report_replay_rejected(Fixture(release_id=42), target, 'review is for a different subject')
        # Same version/path: it got past the immutable blob, exact owner approval and effective review check.
        self.assertIn(f'pulls/{PR}/reviews/{APPROVAL}', target.gets)
        self.assertTrue(any(x.args[:2] == ('POST', 'graphql') for x in target.client.request.call_args_list))

    def test_meaningful_subject_and_coverage_even_with_authentic_review(self):
        for path, value in ((('verdict',),True), (('schema',),'new'), (('reviewer_id',),101), (('subject','repository_id'),99),
                            (('subject','attempt'),True), (('subject','candidate','size'),252), (('subject','tag_object_sha'),HEAD),
                            (('subject','draft','title'),'surprise'), (('subject','sums_sha256'),'0'*64),
                            (('subject','latest_before','tag_name'),'v0.6.9'), (('subject','latest_before','id'),99),
                            (('subject','ready_sha256'),'0'*64), (('subject','ready_artifact','id'),777),
                            (('coverage','main_candidate_and_tag_comparison','artifact_id'),501),
                            (('coverage',),True), (('coverage','tag_windows_race'),{}),
                            (('coverage','main_windows_smoke','artifact_id'),999), (('coverage','tag_environment_diff','artifact_sha256'),SUMS),
                            (('coverage','candidate_and_scope','observation'),'PASS')):
            with self.subTest(path=path, value=value):
                f = Fixture(); setkey(f.report,path,value); f.report_bytes(); self.rejects(f)
        f = Fixture(); del f.report['coverage']['tag_linux_smoke']; f.report_bytes(); self.rejects(f)
        f = Fixture(); f.report['coverage']['tag_linux_smoke']['observation'] = f.report['coverage']['tag_linux_native']['observation']
        f.report_bytes(); self.rejects(f)
        f = Fixture(); f.report_bytes(b'{"schema":1,"schema":2}'); self.rejects(f)

    def test_revalidated_evidence_and_final_drift_never_patch(self):
        for mutation in (
                lambda f: f.record.update(id=99), lambda f: f.record.update(target_commitish=HEAD),
                lambda f: f.record.update(name='changed'), lambda f: f.record.update(body='test notes'),
                lambda f: f.record.update(prerelease=True), lambda f: f.record.update(published_at=stamp(15)),
                lambda f: f.record['assets'].pop(), lambda f: f.record['assets'][0].update(digest='sha256:'+SUMS, size=4),
                lambda f: f.record['assets'][0].update(id=f.record['assets'][1]['id']),
                lambda f: f.releases.append(dict(f.record,id=4)), lambda f: f.releases.append(dict(OLD,id=1,tag_name='v0.7.1')),
                lambda f: setattr(f,'current',dict(OLD,id=168)), lambda f: setattr(f,'current',None),
                lambda f: f.current.update(prerelease=True),
                lambda f: f.apis[''].update(owner=AUTHOR), lambda f: f.runs[12].update(triggering_actor=AUTHOR),
                lambda f: f.runs[11].update(run_attempt=2), lambda f: f.apis['git/ref/heads/main']['object'].update(sha=HEAD),
                lambda f: f.graph['node'].update(state='DISMISSED'), lambda f: f.pr['head'].update(sha=COMMIT),
                lambda f: f.apis['git/tags/'+TAG]['object'].update(sha=HEAD), lambda f: f.pr.update(merged=True)):
            with self.subTest(line=mutation.__code__.co_firstlineno):
                self.rejects(Fixture(), during_download=mutation)
        f = Fixture(); f.load.side_effect = RuntimeError('invalid nested evidence'); self.rejects(f)
        f = Fixture(); f.load.side_effect = None; f.load.return_value = (f.ready, 'f'*64); self.rejects(f)
        f = Fixture(); f.recheck.side_effect = RuntimeError('expired/replaced evidence'); self.rejects(f)
        f = Fixture(); f.download.return_value = 'f'*64; self.rejects(f)

    def test_external_snapshot_or_public_transition_during_verification(self):
        for change, reason in ((lambda f: f.record['assets'][0].update(id=90), 'asset inventory changed'),
                               (lambda f: f.make_public(), 'release changed during verification')):
            with self.subTest(reason=reason):
                f = Fixture()
                self.rejects(f, during_download=change, reason=reason)
                f.recheck.assert_called_once_with(f.ready, f.ready_sha)

    def test_already_public_conflicting_state(self):
        f = Fixture(); f.make_public(); f.record['body'] = 'different'; self.rejects(f)
        f = Fixture(); f.make_public(); f.current = OLD.copy(); self.rejects(f)
        f = Fixture(); f.make_public(); f.record['prerelease'] = True; self.rejects(f)

    def assert_single_patch_then_readonly(self, f, reason='PUBLISH_ATTEMPTED_AMBIGUOUS'):
        with self.assertRaisesRegex(RuntimeError, reason):
            f.execute()
        calls = f.client.request.call_args_list
        only_write, = [i for i, x in enumerate(calls) if x.args[0] == 'PATCH']
        self.assertEqual(calls[only_write], call('PATCH', f'repos/{p.REPO}/releases/44', {'draft': False, 'make_latest': 'true'}))
        self.assert_read_only(calls[:only_write] + calls[only_write+1:])
        self.assertIn(call('GET', f'repos/{p.REPO}/releases/44'), calls[only_write+1:])
        self.assertEqual(f.patches, [44])

    def test_lost_patch_receipt_is_reconciled_read_only(self):
        f = Fixture()
        before = copy.deepcopy(f.record)
        f.error_after_patch = True  # Server committed; client did not receive its response.
        self.assert_single_patch_then_readonly(f)
        self.assertEqual(f.record, dict(before, draft=False, published_at=stamp(15)))
        self.assertEqual(f.current, f.record)

    def test_inconsistent_patch_receipt_not_hidden_by_matching_get(self):
        for field, change in ((('name',), 'wrong title'), (('assets', 0, 'id'), 999)):
            with self.subTest(field=field):
                f = Fixture()
                before, send = copy.deepcopy(f.record), f.publish

                def inconsistent_receipt(rid):
                    receipt = send(rid)  # Server publishes the correct release; only its response is wrong.
                    setkey(receipt, field, change)
                    return receipt

                f.publish = inconsistent_receipt
                self.assert_single_patch_then_readonly(f, 'PUBLISH_ATTEMPTED_AMBIGUOUS: matching public latest observed')
                self.assertEqual(f.record, dict(before, draft=False, published_at=stamp(15)))
                self.assertEqual(f.current, f.record)

    def test_asset_drift_after_patch_is_not_repaired_or_retried(self):
        f = Fixture()
        before, send = copy.deepcopy(f.record), f.publish
        def replace_externally(rid):
            receipt = send(rid)
            f.record['assets'][0]['id'] = 999  # Same name, length and digest; different API asset ID.
            return receipt
        f.publish = replace_externally
        self.assert_single_patch_then_readonly(f)
        before['assets'][0]['id'] = 999
        self.assertEqual(f.record, dict(before, draft=False, published_at=stamp(15)))

    def test_tag_drift_after_patch_is_not_retried(self):
        f = Fixture()
        send = f.publish
        def move_after_patch(rid):
            receipt = send(rid)
            f.apis['git/ref/tags/'+VERSION]['object']['sha'] = HEAD
            return receipt
        f.publish = move_after_patch
        self.assert_single_patch_then_readonly(f)

    def test_failed_real_qualification_validators_never_patch(self):
        import test_publication_qualification as qa
        import test_publication_ready as receipts

        r = receipts.r
        run = receipts.run()
        source = {'commit': COMMIT, 'tree': TREE}
        run['head_commit']['tree_id'] = TREE
        jobs = receipts.jobs(tag=True)
        next(row for row in jobs if row['name'] == r.BUILD['windows-amd64'])['conclusion'] = 'skipped'
        packed = receipts.zip_bytes({'evidence': b'original bytes'})
        artifact = receipts.receipt('release-candidate', packed)
        job = next(row for row in jobs if row['name'] == 'assemble')
        ids, _ = qa.outcomes(qa.LINUX, 'product-smoke')
        ids.pop(qa.P.PREFIX + qa.P.RUNTIME_CASES[0])
        smoke = qa.receipt('product-smoke', qa.LINUX, ids=ids)
        qa.SnellTests.setUpClass()
        snell = qa.SnellTests()
        matrix = copy.deepcopy(snell.matrix)
        matrix['trials'][0]['outcome'] = 'NOT_EXECUTED'

        def official(**change):
            with patch.object(r, 'api', return_value=dict(run, **change)):
                return r.official(run['id'], VERSION, source)

        def skipped_job():
            with patch.object(r, 'listing', return_value=jobs):
                return r.jobs_for(run, tag=True, active=False)

        def download(row, data):
            with patch.object(r, 'get', return_value=data):
                return r.artifact(row, run, job)

        cases = (('wrong attempt', 'load', lambda: official(run_attempt=2), 'workflow run identity'),
                 ('wrong run', 'load', lambda: official(id=404), 'workflow run identity'),
                 ('skipped native job', 'load', skipped_job, 'job did not complete'),
                 ('missing smoke case', 'load', lambda: qa.q.command(smoke, 'product-smoke', qa.LINUX), 'required behaviors'),
                 ('expired artifact', 'recheck', lambda: download(dict(artifact, expired=True), packed), 'artifact expired'),
                 ('replaced artifact', 'recheck', lambda: download(artifact, packed[:-1]+b'X'), 'length/SHA256'),
                 ('unexecuted Snell trial', 'load', lambda: snell.verify(matrix), 'nonpassing Snell trial'))
        for name, at, validate, reason in cases:
            with self.subTest(fault=name, boundary=at):
                f = Fixture(run_id=run['id'])
                getattr(f, at).side_effect = lambda *_: validate()
                self.rejects(f, reason=reason)
                getattr(f, at).assert_called_once()
                self.assertEqual(f.download.call_count, int(at == 'recheck'))

    def test_report_approval_and_dispatch_expiry_independently(self):
        f = Fixture(); f.pr['created_at'] = '2025-12-29T00:00:01Z'; f.runs[11]['updated_at'] = '2025-12-29T00:00:00Z'
        self.rejects(f)
        f = Fixture(); f.pr['created_at'] = '2026-01-01T02:00:01Z'; f.runs[11]['updated_at'] = '2026-01-01T02:00:00Z'
        f.author_review['submitted_at'] = '2026-01-01T02:00:02Z'; f.owner_review['submitted_at'] = '2026-01-01T02:00:03Z'
        self.rejects(f)
        f = Fixture()
        def expire_during_download(*_):
            self.clock.return_value = p.instant('2026-01-03T04:00:15Z')
            return SUMS
        f.download.side_effect = expire_during_download; self.rejects(f); f.download.assert_called_once()

    def test_transport_exact_only_patch_and_query(self):
        client = p.GitHub('fake'); client.request = Mock(return_value={})
        client.publish(44)
        client.request.assert_called_once_with('PATCH', 'repos/ike-sh/Splicore/releases/44', {'draft':False, 'make_latest':'true'})


if __name__ == '__main__':
    unittest.main()
