#!/usr/bin/env python3
"""Accept an owner dispatch + a distinct contributor's owner-reviewed, immutable report.

All code runs from reviewed canonical main. Never check out/execute the evidence PR,
never build/re-upload, and never retry a publication request (even on transport error).
"""
import argparse
import base64
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import re
import subprocess
import sys
import tempfile
import urllib.error
import urllib.request

HERE = Path(__file__).resolve().parent
REPO, REPO_ID, OWNER_ID = 'ike-sh/Splicore', 1405893338, 178590596
WORKFLOW = '.github/workflows/publish-release.yml'
TITLE = 'Publish reviewed draft'
MAIN = 'refs/heads/main'
SHA = r'[0-9a-f]{40}'
DIGEST = r'[0-9a-f]{64}'
VERSION = r'v0\.[1-9][0-9]{0,8}\.(?:0|[1-9][0-9]{0,8})'
INPUTS = {'version', 'stage1_run_id', 'stage1_attempt', 'draft_id', 'ready_sha256',
          'evidence_pr', 'evidence_head', 'review_id', 'report_sha256', 'decision'}
SLOTS = {'linux_native': 'qualification-linux-amd64', 'windows_native': 'qualification-windows-amd64',
         'windows_race': 'native-windows-race', 'linux_smoke': 'product-smoke-linux-amd64',
         'windows_smoke': 'product-smoke-windows-amd64', 'environment_diff': 'environment-diff'}


def check(ok, why):
    if not ok:
        raise ValueError(why)


def checked_json(raw):
    def unique(pairs):
        obj = dict(pairs)
        check(len(obj) == len(pairs), 'duplicate JSON key')
        return obj
    return json.loads(raw.decode('utf-8'), object_pairs_hook=unique,
                      parse_constant=lambda _: check(False, 'unexpected JSON constant'))


def identical(left, right):
    # Python treats True == 1 and integral floats == integers; authenticated JSON must not.
    return json.dumps(left, sort_keys=True, allow_nan=False) == json.dumps(right, sort_keys=True, allow_nan=False)


def positive(value):
    return type(value) is int and 0 < value < 2**63


def number(text):
    check(isinstance(text, str) and re.fullmatch(r'[1-9][0-9]{0,18}', text) and positive(int(text)),
          'expected canonical positive integer')
    return int(text)


def matches(pattern, value):
    return type(value) is str and re.fullmatch(pattern, value) is not None


def instant(value):
    check(matches(r'\d{4}-\d\d-\d\dT\d\d:\d\d:\d\dZ', value), 'missing GitHub UTC timestamp')
    return datetime.fromisoformat(value[:-1] + '+00:00')


def utc_now():
    return datetime.now(timezone.utc)


def canonical(repo):
    return identical(repo['id'], REPO_ID) and repo['full_name'] == REPO


def human(user):
    check(user['type'] == 'User' and positive(user['id']) and matches(r'[A-Za-z0-9-]{1,39}', user['login']),
          'GitHub User identity required')
    return user['id']


@dataclass(frozen=True)
class Dispatch:
    version: str
    run: int
    attempt: int
    draft: int
    ready_sha: str
    pr: int
    head: str
    review: int
    report_sha: str
    publisher_run: int
    main: str
    actor: int

    @classmethod
    def read(cls, event, env, checkout):
        check(env['GITHUB_ACTIONS'] == 'true' and env['GITHUB_SERVER_URL'] == 'https://github.com'
              and env['GITHUB_API_URL'] == 'https://api.github.com'
              and env['GITHUB_REPOSITORY'] == REPO and env['GITHUB_REPOSITORY_ID'] == str(REPO_ID)
              and env['GITHUB_EVENT_NAME'] == 'workflow_dispatch' and env['GITHUB_RUN_ATTEMPT'] == '1'
              and env['GITHUB_REF'] == MAIN and env['GITHUB_REF_TYPE'] == 'branch'
              and env['GITHUB_WORKFLOW_REF'] == f'{REPO}/{WORKFLOW}@{MAIN}' and env['GITHUB_WORKFLOW'] == TITLE
              and env['GITHUB_WORKFLOW_SHA'] == env['GITHUB_SHA'] == checkout and matches(SHA, checkout),
              'not a first attempt of the official reviewed main workflow')
        actor = number(env['GITHUB_ACTOR_ID'])
        check(event['ref'] in ('main', MAIN) and canonical(event['repository'])
              and event['repository']['owner']['login'] == 'ike-sh'
              and human(event['repository']['owner']) == human(event['sender']) == actor == OWNER_ID,
              'wrong dispatch sender, branch or repository')
        inputs = event['inputs']
        check(type(inputs) is dict and inputs.keys() == INPUTS, 'exact dispatch inputs required')
        draft = number(inputs['draft_id'])
        check(inputs['stage1_attempt'] == '1' and matches(VERSION, inputs['version']) and matches(SHA, inputs['evidence_head'])
              and matches(DIGEST, inputs['ready_sha256']) and matches(DIGEST, inputs['report_sha256'])
              and inputs['decision'] == f'publish-exact-draft:{draft}:make-latest', 'missing or invalid exact decision')
        return cls(inputs['version'], number(inputs['stage1_run_id']), number(inputs['stage1_attempt']), draft,
                   inputs['ready_sha256'], number(inputs['evidence_pr']), inputs['evidence_head'],
                   number(inputs['review_id']), inputs['report_sha256'], number(env['GITHUB_RUN_ID']), checkout, actor)


class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


class GitHub:
    """Fixed github.com authority, no redirects, no curl retries, no arbitrary endpoints from reports."""
    def __init__(self, token):
        check(bool(token), 'missing workflow token')
        self.opener = urllib.request.build_opener(NoRedirect())
        self.headers = {'Authorization': 'Bearer ' + token, 'X-GitHub-Api-Version': '2022-11-28',
                        'User-Agent': 'Splicore-publication', 'Accept': 'application/vnd.github+json'}

    def request(self, method, path, body=None):
        req = urllib.request.Request('https://api.github.com/' + path, method=method, headers=self.headers,
                                     data=None if body is None else json.dumps(body).encode())
        if body is not None:
            req.add_header('Content-Type', 'application/json')
        with self.opener.open(req, timeout=45) as response:
            if method == 'PATCH':
                request_id = response.headers.get('X-GitHub-Request-Id', '')
                self.patch_request_id = request_id if matches(r'[A-Za-z0-9:_-]{1,128}', request_id) else None
            check(response.status == 200, 'unexpected GitHub response')
            raw = response.read(16 * 1024 * 1024 + 1)
            check(len(raw) <= 16 * 1024 * 1024, 'oversized GitHub response')
            return checked_json(raw)

    def get(self, suffix):
        return self.request('GET', f'repos/{REPO}' + ('/' + suffix if suffix else ''))

    def content(self, head_repo_id, path, head):
        check(positive(head_repo_id) and matches(r'docs/release-reviews/' + VERSION + r'\.json', path)
              and matches(SHA, head), 'unexpected evidence repository/path/ref')
        return self.request('GET', f'repositories/{head_repo_id}/contents/{path}?ref={head}')

    def pages(self, suffix):
        rows = []
        for page in range(1, 101):
            batch = self.get(f'{suffix}?per_page=100&page={page}')
            check(type(batch) is list and len(batch) <= 100, 'invalid GitHub page')
            rows.extend(batch)
            if len(batch) < 100:
                return rows
        raise ValueError('ambiguous or excessive inventory')

    def latest(self):
        try:
            return self.get('releases/latest')
        except urllib.error.HTTPError as exc:
            if exc.code != 404:
                raise
            return None

    def effective_review(self, pr, node, submission):
        # A read-only query. Null reviewDecision is normal without a branch review rule.
        query = '''query($pr:Int!,$node:ID!,$submission:ID!){repository(owner:"ike-sh",name:"Splicore"){
          pullRequest(number:$pr){headRefOid reviewDecision lastEditedAt body}}
          node(id:$node){... reviewFields} submission:node(id:$submission){... reviewFields}}
          fragment reviewFields on PullRequestReview{id lastEditedAt isMinimized state body commit{oid} pullRequest{number}}'''
        result = self.request('POST', 'graphql', {'query': query, 'variables': {'pr': pr, 'node': node, 'submission': submission}})
        check(not result.get('errors'), 'incomplete GitHub review state')
        return result['data']

    def publish(self, release_id):
        return self.request('PATCH', f'repos/{REPO}/releases/{release_id}', {'draft': False, 'make_latest': 'true'})


def authority(api, d):
    repo = api.get('')
    check(canonical(repo) and repo['default_branch'] == 'main' and not repo['archived'] and not repo['disabled']
          and not repo['fork'] and repo['owner']['login'] == 'ike-sh' and human(repo['owner']) == d.actor == OWNER_ID,
          'dispatch actor is not the designated current personal repository owner')
    workflow = api.get('actions/workflows/publish-release.yml')
    run = api.get(f'actions/runs/{d.publisher_run}')
    check(positive(workflow['id']) and workflow['state'] == 'active' and workflow['path'] == WORKFLOW
          and workflow['name'] == TITLE and identical(run['workflow_id'], workflow['id'])
          and identical(run['id'], d.publisher_run) and identical(run['run_attempt'], 1) and run['path'] == WORKFLOW
          and run['event'] == 'workflow_dispatch' and run['head_branch'] == 'main' and run['head_sha'] == d.main
          and run['status'] == 'in_progress' and run['conclusion'] is None and canonical(run['repository'])
          and canonical(run['head_repository']) and human(run['actor']) == human(run['triggering_actor']) == d.actor,
          'live run is not the original canonical owner dispatch')
    main = api.get('git/ref/heads/main')
    check(main['ref'] == MAIN and main['object']['type'] == 'commit' and main['object']['sha'] == d.main,
          'main or workflow checkout is stale')
    return instant(run['created_at'])


def stage1(api, d, ready):
    run = api.get(f'actions/runs/{d.run}')
    check(identical(run['id'], d.run) and identical(run['run_attempt'], d.attempt)
          and run['event'] == 'push' and run['path'] == '.github/workflows/release.yml' and run['status'] == 'completed'
          and run['conclusion'] == 'success' and run['head_sha'] == ready['commit'] == d.main
          and run['head_branch'] == d.version and canonical(run['repository']) and canonical(run['head_repository']),
          'qualified tag run changed or no longer completed on the reviewed main commit')
    tag = api.get('git/ref/tags/' + d.version)
    obj = tag['object']
    check(tag['ref'] == 'refs/tags/' + d.version and obj['type'] == 'tag' and matches(SHA, obj['sha'])
          and obj['sha'] == ready['tag_object_sha'], 'annotated tag object changed or missing')
    annotated = api.get('git/tags/' + obj['sha'])
    check(annotated['tag'] == d.version and annotated['sha'] == obj['sha'], 'annotated tag mismatch')
    obj = annotated['object']
    check(obj['type'] == 'commit' and obj['sha'] == ready['commit'], 'tag does not point directly to the qualified commit')
    commit = api.get('git/commits/' + obj['sha'])
    check(commit['sha'] == obj['sha'] and matches(SHA, ready['tree']) and commit['tree']['sha'] == ready['tree'],
          'qualified source tree changed')
    return instant(run['updated_at'])


def review(api, d, finished, dispatched):
    prefix = f'pulls/{d.pr}'
    pr = api.get(prefix)
    path = f'docs/release-reviews/{d.version}.json'
    check(identical(pr['number'], d.pr) and pr['state'] == 'open' and pr['draft'] is False and pr['merged'] is False
          and canonical(pr['base']['repo']) and pr['base']['ref'] == 'main' and pr['base']['sha'] == d.main
          and pr['head']['sha'] == d.head and d.head != d.main and human(pr['user']) != d.actor
          and pr['body'] == 'submit-evidence-v1 sha256:' + d.report_sha
          and identical(pr['changed_files'], 1), 'not a distinct contributor\'s open exact-head evidence-only PR')
    files = api.get(prefix + '/files?per_page=2')
    check(type(files) is list and len(files) == 1 and files[0]['status'] == 'added' and files[0]['filename'] == path
          and matches(SHA, files[0]['sha']), 'unexpected evidence PR change')
    # No PR checkout, raw URL, file from main or dependence on fork objects being accessible in the base repo.
    head_repo_id = pr['head']['repo']['id']
    check(positive(head_repo_id), 'source repository of evidence PR unavailable')
    content = api.content(head_repo_id, path, d.head)
    check(content['type'] == 'file' and content['path'] == path and content['encoding'] == 'base64'
          and 0 < content['size'] <= 65536 and content['sha'] == files[0]['sha'], 'invalid immutable report file')
    raw = base64.b64decode(content['content'].replace('\n', ''), validate=True)
    check(len(raw) == content['size'] and hashlib.sha256(raw).hexdigest() == d.report_sha
          and hashlib.sha1(b'blob ' + str(len(raw)).encode() + b'\0' + raw).hexdigest() == content['sha'],
          'reviewed report blob/digest mismatch')

    item = api.get(prefix + f'/reviews/{d.review}')
    check(identical(item['id'], d.review) and human(item['user']) == d.actor and item['state'] == 'APPROVED'
          and item['commit_id'] == d.head and item['body'] == 'publish-evidence-v1 sha256:' + d.report_sha,
          'exact GitHub owner approval missing or withdrawn')
    submitted = instant(item['submitted_at'])
    now = utc_now()
    created = instant(pr['created_at'])
    check(finished < created <= submitted < dispatched <= now and now - created <= timedelta(hours=72)
          and now - submitted <= timedelta(hours=24) and now - dispatched <= timedelta(hours=4),
          'report, owner approval or dispatch is expired or out of order')
    rows = api.pages(prefix + '/reviews')
    check(len({row['id'] for row in rows}) == len(rows) and sum(row['id'] == d.review for row in rows) == 1,
          'approval missing/duplicated in live review history')
    submissions = [row for row in rows if row['user']['id'] == pr['user']['id'] and row['body'] == pr['body']]
    check(len(submissions) == 1, 'missing or ambiguous independent contributor attestation')
    reporter = submissions[0]
    check(positive(reporter['id']) and reporter['id'] != d.review and human(reporter['user']) == human(pr['user'])
          and reporter['state'] == 'COMMENTED' and reporter['commit_id'] == d.head
          and instant(pr['created_at']) <= instant(reporter['submitted_at']) < submitted,
          'report author did not attest exact immutable evidence head before owner approval')
    latest = {}
    for row in rows:
        state = row['state']
        check(state in ('APPROVED', 'DISMISSED', 'CHANGES_REQUESTED', 'COMMENTED', 'PENDING'), 'unknown review state')
        if state in ('COMMENTED', 'PENDING'):
            continue
        actor = row['user']['id']
        check(positive(actor) and positive(row['id']), 'invalid review history identity')
        when = instant(row['submitted_at'])
        if actor in latest:
            check(latest[actor][0] != when, 'ambiguous review ordering')
        if actor not in latest or when > latest[actor][0]:
            latest[actor] = (when, row['id'], state)
    check(latest.get(d.actor) == (submitted, d.review, 'APPROVED')
          and not any(state == 'CHANGES_REQUESTED' for _, _, state in latest.values()), 'superseded or conflicting review')
    status = api.effective_review(d.pr, item['node_id'], reporter['node_id'])
    current = status['repository']['pullRequest']
    check(current['headRefOid'] == d.head and current['reviewDecision'] in (None, 'APPROVED')
          and current['lastEditedAt'] is None and current['body'] == pr['body'], 'edited PR or no longer approved')
    for opinion, rest in ((status['node'], item), (status['submission'], reporter)):
        check(opinion['id'] == rest['node_id'] and opinion['body'] == rest['body'] and opinion['isMinimized'] is False
              and opinion['lastEditedAt'] is None and opinion['state'] == rest['state']
              and opinion['commit']['oid'] == d.head and identical(opinion['pullRequest']['number'], d.pr),
              'review edited, revoked, hidden or detached from current evidence head')
    report = checked_json(raw)
    check(type(report) is dict and identical(report.get('reviewer_id'), human(pr['user'])), 'wrong independent reviewer ID')
    return report


def report_subject(d, ready, previous):
    keys = ('repository', 'version', 'run_id', 'attempt', 'commit', 'tree', 'tag_object_sha', 'candidate', 'draft',
            'draft_snapshot_sha256', 'sums_sha256', 'ready_artifact')
    return {**{key: ready[key] for key in keys}, 'repository_id': REPO_ID, 'ready_sha256': d.ready_sha,
            'latest_before': previous}


def semver(value):
    check(matches(r'v(?:0|[1-9][0-9]{0,8})\.(?:0|[1-9][0-9]{0,8})\.(?:0|[1-9][0-9]{0,8})', value),
          'unexpected stable release version')
    return tuple(map(int, value[1:].split('.')))


def validate_report(d, ready, report):
    check(type(report) is dict and report.keys() == {'schema', 'reviewer_id', 'subject', 'verdict', 'coverage'}
          and report['schema'] == 'splicore-independent-review-v1' and report['verdict'] == 'ACCEPT',
          'structured independent acceptance report required')
    previous = report['subject']['latest_before']
    check(previous is None or (type(previous) is dict and previous.keys() == {'id', 'tag_name'}
                               and positive(previous['id']) and previous['id'] != d.draft
                               and semver(previous['tag_name']) < semver(d.version)), 'invalid or non-forward latest transition')
    check(identical(report['subject'], report_subject(d, ready, previous)), 'review is for a different subject')
    expected = {'candidate_and_scope': ready['candidate'],
                'main_candidate_and_tag_comparison': ready['main_run']['artifacts']['release-candidate']}
    for stage in ('main', 'tag'):
        run = ready[stage + '_run']
        for slot, prefix in SLOTS.items():
            pattern = re.escape(prefix) + '-r' + str(run['id']) + r'-a[1-9][0-9]*'
            matches_by_name = [row for name, row in run['artifacts'].items() if matches(pattern, name)]
            check(len(matches_by_name) == 1, 'missing/ambiguous verified artifact for ' + stage + '_' + slot)
            expected[stage + '_' + slot] = matches_by_name[0]
    coverage = report['coverage']
    check(type(coverage) is dict and coverage.keys() == expected.keys(), 'incomplete independent review coverage')
    observations = set()
    for key, artifact in expected.items():
        row = coverage[key]
        check(type(row) is dict and row.keys() == {'artifact_id', 'artifact_sha256', 'observation'}
              and identical(row['artifact_id'], artifact['id']) and row['artifact_sha256'] == artifact['sha256'],
              'finding does not cite exact verified artifact: ' + key)
        text = row['observation']
        check(type(text) is str and 32 <= len(text.strip()) <= 2000 and len(set(text.casefold().split())) >= 5
              and text.strip().casefold() not in observations, 'missing or repeated substantive observation: ' + key)
        observations.add(text.strip().casefold())
    return previous


def latest_identity(api):
    current = api.latest()
    if current is None:
        return None
    check(positive(current['id']) and current['draft'] is False and current['prerelease'] is False
          and instant(current['published_at']), 'invalid current latest release')
    semver(current['tag_name'])
    return {'id': current['id'], 'tag_name': current['tag_name']}


def authenticate(api, d, ready):
    dispatched = authority(api, d)
    finished = stage1(api, d, ready)
    previous = validate_report(d, ready, review(api, d, finished, dispatched))
    current = latest_identity(api)
    check(current in (previous, {'id': d.draft, 'tag_name': d.version}), 'latest changed since independent review')
    return previous


def live_release(api, draft_module, d, ready, previous):
    rows = api.pages('releases')
    check(len({r['id'] for r in rows}) == len(rows) and [r['id'] for r in rows if r['tag_name'] == d.version] == [d.draft],
          'ambiguous, replaced or missing release for exact tag')
    public_ids = set()
    for row in rows:
        check(positive(row['id']) and type(row['draft']) is bool and type(row['prerelease']) is bool,
              'incomplete release inventory')
        if row['draft'] is False and row['prerelease'] is False:
            check(semver(row['tag_name']) <= semver(d.version), 'newer stable release exists')
            public_ids.add(row['id'])
    current = latest_identity(api)
    check((current is None and not public_ids) or (current is not None and current['id'] in public_ids),
          'inconsistent public release/latest inventory')
    record = api.get(f'releases/{d.draft}')
    check(identical(record['id'], d.draft) and type(record['draft']) is bool, 'wrong release by ID')
    if record['draft']:
        check(current == previous and d.draft not in public_ids and record['published_at'] is None,
              'draft or prior latest changed')
    else:
        check(current == {'id': d.draft, 'tag_name': d.version} and d.draft in public_ids and instant(record['published_at']),
              'public release is not the exact expected latest')
    # The one allowed transition only changes draft/latest. Validate every invariant in either state.
    snapshot = draft_module.snapshot(dict(record, draft=True), d.version, ready['commit'])
    check(identical(snapshot, ready['draft']) and draft_module.snapshot_digest(snapshot) == ready['draft_snapshot_sha256'],
          'release metadata, notes, classification or asset inventory changed')
    return record['draft'], snapshot


def run(mode, d, api, load_ready, draft_module, recheck_live):
    check(mode in ('plan', 'publish'), 'unexpected mode')
    authority(api, d)  # Reject unrelated identities before reading large artifacts.
    ready, raw_sha = load_ready(d.version, d.run, d.attempt)
    check(raw_sha == d.ready_sha and ready['version'] == d.version and ready['repository'] == REPO
          and identical(ready['run_id'], d.run) and identical(ready['attempt'], d.attempt)
          and identical(ready['draft']['id'], d.draft), 'dispatch does not select this exact verified ready record')
    previous = authenticate(api, d, ready)
    if mode == 'plan':
        return 'Verified read-only publication plan'
    initial, snapshot = live_release(api, draft_module, d, ready, previous)
    with tempfile.TemporaryDirectory(prefix='splicore-publish-') as directory:
        actual_sums = draft_module.download_verified(REPO, snapshot, Path(directory) / 'assets', ready['sums_sha256'])
    check(actual_sums == ready['sums_sha256'], 'downloaded release checksum list changed')
    # After lengthy downloads: do not carry a past success flag, run actor, review, tag, latest or draft state forward.
    recheck_live(ready, raw_sha)
    check(identical(authenticate(api, d, ready), previous), 'review changed during verification')
    still_draft, _ = live_release(api, draft_module, d, ready, previous)
    check(still_draft == initial, 'release changed during verification; inspect without retrying')
    if not still_draft:
        raise ValueError('ALREADY_PUBLIC_MATCH_READ_ONLY: identical public latest; no mutation; prior authorization not proven')
    print(f'Publication intent: draft={d.draft} tag_run={d.run}/{d.attempt} dispatch={d.publisher_run} '
          f'owner={d.actor} review={d.review} snapshot_sha256={ready["draft_snapshot_sha256"]} '
          f'report_sha256={d.report_sha}', flush=True)
    try:
        receipt = api.publish(d.draft)  # Only mutation. Never retry a failed, ambiguous or timed-out response.
        check(receipt['draft'] is False and instant(receipt['published_at'])
              and identical(draft_module.snapshot(dict(receipt, draft=True), d.version, ready['commit']), snapshot),
              'unexpected PATCH release snapshot')
        check(identical(authenticate(api, d, ready), previous), 'authorization changed after PATCH')
        now_draft, _ = live_release(api, draft_module, d, ready, previous)
        check(not now_draft, 'publication postcondition not observed')
    except Exception as exc:
        # Losing a PATCH response is not evidence that GitHub rejected the write.
        # Observe only; even a matching public state is not our missing receipt.
        observation = 'release state not independently confirmed'
        try:
            still_private, _ = live_release(api, draft_module, d, ready, previous)
            observation = 'matching draft observed' if still_private else 'matching public latest observed'
        except Exception:
            pass  # Observation failed too; preserve the original write exception as the cause.
        request_id = getattr(api, 'patch_request_id', None) or 'unavailable'
        raise RuntimeError(f'PUBLISH_ATTEMPTED_AMBIGUOUS: {observation}; request_id={request_id}; inspect release and refs; do not retry or roll back') from exc
    return (f'Published exact verified draft {d.draft} as latest; dispatch={d.publisher_run} owner={d.actor} '
            f'published_at={receipt["published_at"]} request_id={getattr(api, "patch_request_id", None) or "unavailable"} '
            f'approval={d.review} evidence_pr={d.pr}@{d.head} ready_sha256={raw_sha} report_sha256={d.report_sha}')


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('action', choices=('plan', 'publish'))
    args = parser.parse_args()
    check(os.environ['GITHUB_JOB'] == args.action, 'wrong publication job identity')
    checkout = subprocess.check_output(['git', 'rev-parse', 'HEAD'], text=True).strip()
    d = Dispatch.read(checked_json(Path(os.environ['GITHUB_EVENT_PATH']).read_bytes()), os.environ, checkout)
    from publication_ready import load_verified, recheck_live
    spec = importlib.util.spec_from_file_location('release_draft', HERE / 'release-draft.py')
    draft = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(draft)
    print(run(args.action, d, GitHub(os.environ['GH_TOKEN']), load_verified, draft, recheck_live), flush=True)


if __name__ == '__main__':
    try:
        main()
    except (ValueError, TypeError, KeyError, RuntimeError, OSError, subprocess.SubprocessError) as error:
        sys.exit(str(error))
