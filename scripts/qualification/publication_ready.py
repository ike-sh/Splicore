#!/usr/bin/env python3
"""Issue and independently reconstruct a Tag publication-ready receipt. All remote operations are GETs."""
import argparse
import base64
from datetime import datetime, timezone
import importlib.util
import os
from pathlib import Path
import re
import shutil
import subprocess
import sys

sys.dont_write_bytecode = True
from publication_qualification import (LABELS, MIB, STAGES, SUM, TARGETS, assets_info, candidate, check, command,
                                       evidence, manifest, parse, positive, record_smoke, release, same, select,
                                       sha, smoke_subject, snell, timestamp, unzip)

REPO = 'ike-sh/Splicore'
REPO_ID = 1405893338
WORKFLOW = '.github/workflows/release.yml'
WORKFLOW_ID = 413680083
VERSION = r'v0\.[1-9][0-9]*\.[0-9]+'
OID = r'[0-9a-f]{40}'
READY = 'publication-ready'
READY_FILE = 'PUBLICATION-READY.json'
BUILD = {t: f'build ({t})' for t in TARGETS}
SMOKE = {t: f'download-test ({t}, {LABELS[t]})' for t in TARGETS}
CAND_STEP = 'Download candidate for native smoke'
DRAFT_STEP = 'Download Draft round trip for native smoke'
UPLOAD_ACTION = 'Run actions/upload-artifact@ea165f8d65b6e75b540449e92b4886f43607fa02'
STEPS = {
    'prepare': ('Check exact source and version',),
    'build': ('Verify Git guards, feature inventory and qualification scripts', 'Build exact native release core and inspect format',
              'Fetch pinned independent protocol test peers', 'Native default/full builds, vet, tests and Linux Race', 'Package the qualified target'),
    'windows-race': ('Fetch fixed test-only compiler and independent protocol peers', 'Native Windows amd64 Race, including process lifecycle and disk state'),
    'assemble': ('Verify native qualification and package the corresponding source', UPLOAD_ACTION),
    'environment-diff': ('Compare source-matched PR and current runner evidence',),
    'draft': ('Create the draft and verify all assets downloaded by ID',),
    'download-test': ('Verify the downloaded archives and run the native core', 'Bind the verified native smoke subject'),
    READY: ('Verify actual qualification and bind Draft round trip', 'Upload publication-ready evidence only'),
}


def get(path):
    # No caller can supply a URL, HTTP method, headers or gh flags from artifact data.
    check(path.startswith(('actions/', 'git/', 'commits/')), 'invalid API route')
    cli = shutil.which('gh') or 'gh'
    return subprocess.check_output([cli, 'api', '--hostname', 'github.com', '--method', 'GET', f'repos/{REPO}/{path}'], timeout=240)


def api(path):
    return parse(get(path))


def listing(path, field):
    doc = api(path + ('&' if '?' in path else '?') + 'per_page=100')
    rows = doc[field]
    check(type(rows) is list and same(doc['total_count'], len(rows)) and len(rows) < 100, 'incomplete API listing')
    return rows


def by_name(rows, expected, kind):
    mapping = {r['name']: r for r in rows}
    check(len(rows) == len(mapping) == len({r['id'] for r in rows}) and all(positive(r['id']) for r in rows)
          and set(mapping) == set(expected), 'missing, extra or duplicate ' + kind)
    return mapping


def object_id(value):
    check(type(value) is str and re.fullmatch(OID, value), 'invalid Git object ID')
    return value


def inputs(version, run_id, attempt):
    check(type(version) is str and re.fullmatch(VERSION, version) and positive(run_id) and same(attempt, 1),
          'an exact version and complete first attempt are required')


def git_ref(ref):
    doc = api('git/ref/' + ref)
    check(doc['ref'] == 'refs/' + ref, 'unexpected Git ref')
    object_id(doc['object']['sha'])
    return doc['object']


def tag_subject(version):
    ref = git_ref('tags/' + version)
    tag_oid = ref['sha']
    check(ref['type'] == 'tag', 'publication requires an annotated Tag')
    tag = api('git/tags/' + tag_oid)
    check(tag['sha'] == tag_oid and tag['tag'] == version, 'annotated Tag object mismatch')
    ref = tag['object']
    check(ref['type'] == 'commit', 'Tag does not directly identify a commit')
    commit = object_id(ref['sha'])
    doc = api('git/commits/' + commit)
    check(doc['sha'] == commit, 'Tag commit response mismatch')
    return dict(commit=commit, tree=object_id(doc['tree']['sha'])), tag_oid


def git_tree(source):
    doc = api('git/trees/' + source['tree'] + '?recursive=1')
    check(doc['sha'] == source['tree'] and doc['truncated'] is False and doc['tree'], 'incomplete Git source tree')
    files = {}
    for item in doc['tree']:
        if item['type'] == 'tree' and item['mode'] == '040000':
            continue
        name = item['path']
        check(item['type'] == 'blob' and item['mode'] in ('100644','100755') and release.safe_name(name) and name not in files,
              'unexpected tracked source entry')
        files[name] = (item['mode'], object_id(item['sha']))
    return files


def blob(files, name):
    oid = files[name][1]
    doc = api('git/blobs/' + oid)
    check(doc['sha'] == oid and doc['encoding'] == 'base64', 'Git blob identity mismatch')
    raw = base64.b64decode(''.join(doc['content'].split()), validate=True)
    import hashlib
    check(hashlib.sha1(f'blob {len(raw)}\0'.encode() + raw).hexdigest() == oid, 'Git blob content mismatch')
    return raw


def official(run_id, branch, source, active=False):
    run = api(f'actions/runs/{run_id}')
    check(positive(run['id']) and run['id'] == run_id and same(run['run_attempt'], 1) and run['event'] == 'push'
          and run['name'] == 'Official release' and run['workflow_id'] == WORKFLOW_ID and run['path'] == WORKFLOW
          and run['head_branch'] == branch and run['head_sha'] == run['head_commit']['id'] == source['commit']
          and run['head_commit']['tree_id'] == source['tree'] and all(run[k]['full_name'] == REPO and run[k]['id'] == REPO_ID
          for k in ('repository','head_repository')), 'wrong official workflow run identity')
    check((run['status'], run['conclusion']) == (('in_progress', None) if active else ('completed','success')), 'wrong official workflow run status')
    return run


def reviewed_main(source, tag_run):
    # A merged PR with this exact merge SHA, not merely a matching version/tree.
    merged = api(f'commits/{source["commit"]}/pulls?per_page=100')
    prs = [pr for pr in merged if pr['merge_commit_sha'] == source['commit'] and pr['merged_at'] and pr['state'] == 'closed'
           and pr['base']['ref'] == 'main' and pr['base']['repo']['id'] == REPO_ID and pr['base']['repo']['full_name'] == REPO]
    check(len(merged) < 100 and len(prs) == 1, 'expected exactly one merged PR for reviewed main commit')
    pr = prs[0]
    head = object_id(pr['head']['sha'])
    runs = listing(f'actions/workflows/{WORKFLOW_ID}/runs?event=push&branch=main&head_sha={source["commit"]}', 'workflow_runs')
    check(len(runs) == 1, 'missing or ambiguous main qualification')
    run = official(runs[0]['id'], 'main', source)
    check(timestamp(pr['merged_at']) <= timestamp(run['updated_at']) <= timestamp(tag_run['created_at']), 'main qualification did not precede Tag')
    baseline = listing(f'actions/workflows/{WORKFLOW_ID}/runs?event=pull_request&head_sha={head}', 'workflow_runs')
    matched = [r for r in baseline if r['head_branch'] == pr['head']['ref'] and r['head_repository']['id'] == pr['head']['repo']['id']]
    check(matched, 'missing PR qualification')
    pr_run = max(matched, key=lambda r: (r['created_at'], r['id']))
    check(pr_run['head_sha'] == head and pr_run['workflow_id'] == WORKFLOW_ID and pr_run['path'] == WORKFLOW and pr_run['event'] == 'pull_request'
          and pr_run['repository']['id'] == REPO_ID and same(pr_run['run_attempt'], 1) and pr_run['status'] == 'completed'
          and pr_run['conclusion'] == 'success' and timestamp(pr_run['updated_at']) <= timestamp(run['created_at']), 'unqualified latest PR run')
    return run, dict(pr=pr['number'], run_id=pr_run['id'], attempt=1, status='completed', conclusion='success'), head


def jobs_for(run, tag, active):
    rows = listing(f'actions/runs/{run["id"]}/attempts/1/jobs', 'jobs')
    expected = {'prepare','windows-race','environment-diff','assemble','draft',READY,*BUILD.values(),*SMOKE.values()}
    jobs = by_name(rows, expected, 'jobs')
    proof = {}
    for name,j in jobs.items():
        base = name.split(' (')[0]
        check(j['run_id'] == run['id'] and same(j['run_attempt'], 1) and j['head_sha'] == run['head_sha'] and j['head_branch'] == run['head_branch']
              and j['workflow_name'] == run['name'], 'job identity mismatch: ' + name)
        if active and name == READY:
            check((j['status'],j['conclusion']) == ('in_progress',None), 'ready verifier is not the active job')
            continue
        skipped = not tag and name in ('draft',READY)
        check((j['status'],j['conclusion']) == ('completed','skipped' if skipped else 'success'), 'job did not complete as required: ' + name)
        if skipped:
            check(not j.get('steps'), 'skipped job executed steps')
        else:
            label = LABELS['windows-amd64'] if 'windows' in name else LABELS['linux-amd64']
            check(positive(j['runner_id']) and j['labels'] == [label] and timestamp(j['started_at']) <= timestamp(j['completed_at']), 'missing native job execution')
            needed = set(STEPS[base]); skip_step = None
            if base == 'download-test':
                needed.update((CAND_STEP,DRAFT_STEP)); skip_step = CAND_STEP if tag else DRAFT_STEP
            for n in needed:
                check(sum(s['name'] == n for s in j['steps']) == 1, 'missing or ambiguous job step: ' + n)
            check(all(s['status'] == 'completed' and s['conclusion'] == ('skipped' if s['name'] == skip_step else 'success')
                      for s in j['steps']), 'wrong job step result: ' + name)
        # Never include the self job in the ready payload. In stage two its final
        # successful steps are checked above and its output is checked separately.
        if not (tag and name == READY):
            proof[name] = select(j, 'id run_attempt status conclusion started_at completed_at runner_id labels')
            proof[name]['steps_sha256'] = sha(evidence.json_bytes(j.get('steps') or []))
    return jobs, proof


def owners(run_id, tag, active):
    suffix = f'-r{run_id}-a1'
    result = {'release-candidate':'assemble','windows-race-transfer':'windows-race','native-windows-race'+suffix:'windows-race',
              'environment-diff'+suffix:'environment-diff'}
    for t in TARGETS:
        result['qualification-'+t+suffix] = result['release-transfer-'+t] = BUILD[t]
        result['product-smoke-'+t+suffix] = SMOKE[t]
    if tag:
        result['release-draft-roundtrip'] = 'draft'
        if not active:
            result[READY+suffix] = READY
    return result


def artifact_receipt(row, run, job):
    name = row['name']; owner = row['workflow_run']
    now = datetime.now(timezone.utc)
    check(row['expired'] is False and timestamp(row['expires_at']) > now and owner['id'] == run['id']
          and owner['head_branch'] == run['head_branch'] and owner['head_sha'] == run['head_sha']
          and owner['repository_id'] == owner['head_repository_id'] == REPO_ID
          and timestamp(job['started_at']) <= timestamp(row['created_at']) <= timestamp(job['completed_at']), 'artifact expired or incorrect owner: ' + name)
    budget = 192*MIB if name in ('release-candidate','release-draft-roundtrip') or name.startswith('release-transfer-') else 25*MIB
    if name.startswith(READY+'-'):
        budget = MIB
    size = row['size_in_bytes']
    check(positive(row['id']) and positive(size) and size <= budget and re.fullmatch('sha256:'+SUM,row['digest']), 'invalid artifact receipt')
    return dict(id=row['id'], size=size, sha256=row['digest'][7:], job_id=job['id'],
                created_at=row['created_at'], expires_at=row['expires_at']), budget


def artifact(row, run, job):
    receipt, budget = artifact_receipt(row, run, job)
    data = get(f'actions/artifacts/{receipt["id"]}/zip')
    check(len(data) == receipt['size'] and sha(data) == receipt['sha256'], 'artifact ZIP length/SHA256 mismatch: ' + row['name'])
    return unzip(data, budget), receipt


def environment(data, run, source, reviewed, pr_head, ref, proof, fingerprints):
    check(set(data) == {'environment-diff.json'}, 'environment archive inventory')
    doc = parse(data['environment-diff.json'])
    check(doc['schema'] == 3 and doc['source_commit'] == source['commit'] and doc['source_tree'] == source['tree']
          and doc['run_id'] == str(run['id']) and doc['attempt'] == '1' and doc['event'] == 'push' and doc['ref'] == ref
          and same(doc['pr'], reviewed) and set(doc['targets']) == set(TARGETS), 'environment run or PR source mismatch')
    diff_results = {'DIFFERENCES','NO_RECORDED_DIFFERENCES'}
    for target in TARGETS:
        curr = doc['current_evidence'][target]; prior = doc['pr_evidence'][target]; verdict = doc['targets'][target]
        name = f'qualification-{target}-r{run["id"]}-a1'; item = proof[name]
        check(curr['result'] == 'VERIFIED' and curr['effective_job'] == curr['original_job'] == item['job_id'] and same(curr['attempt'], 1)
              and curr['artifact_id'] == item['id'] and curr['artifact_name'] == name and curr['sha256'] == 'sha256:'+item['sha256']
              and curr['fingerprint_sha256'] == fingerprints[target] and curr['source'] == source, 'current environment fingerprint mismatch')
        check(prior['result'] == 'VERIFIED' and prior['artifact_name'] == f'qualification-{target}-r{reviewed["run_id"]}-a1'
              and same(prior['attempt'], 1) and prior['effective_job'] == prior['original_job'] and positive(prior['artifact_id'])
              and prior['source']['tree'] == source['tree'], 'prior environment fingerprint mismatch')
        pr_commit = object_id(prior['source']['commit']); git = api('git/commits/' + pr_commit)
        check(git['sha'] == pr_commit and git['tree']['sha'] == source['tree'] and len(git['parents']) == 2 and git['parents'][1]['sha'] == pr_head,
              'PR merge source mismatch')
        check(verdict['result'] in diff_results and verdict['result'] == ('DIFFERENCES' if verdict['differences'] else 'NO_RECORDED_DIFFERENCES')
              and not verdict['missing'] and verdict['pr_source'] == prior['source'] and verdict['current_source'] == source, 'incomplete environment comparison')
    result = 'DIFFERENCES' if any(t['differences'] for t in doc['targets'].values()) else 'NO_RECORDED_DIFFERENCES'
    check(doc['result'] == result, 'incorrect aggregate environment comparison')
    return dict(result=result, sha256=sha(data['environment-diff.json']), pr=reviewed)


def original_pr_artifacts(reviewed, head):
    """Resolve live attempt-specific jobs and the two original PR qualification archive owners."""
    pr_id = reviewed['run_id']
    pr_run = api(f'actions/runs/{pr_id}')
    check(pr_run['id'] == pr_id and same(pr_run['run_attempt'], 1) and pr_run['event'] == 'pull_request'
          and pr_run['head_sha'] == head and pr_run['path'] == WORKFLOW and pr_run['workflow_id'] == WORKFLOW_ID
          and pr_run['name'] == 'Official release' and pr_run['repository']['id'] == REPO_ID and pr_run['repository']['full_name'] == REPO
          and (pr_run['status'],pr_run['conclusion']) == ('completed','success'), 'invalid PR comparison run')
    pr_jobs,_ = jobs_for(pr_run,False,False)
    owned = owners(pr_id,False,False)
    receipts = by_name(listing(f'actions/runs/{pr_id}/artifacts','artifacts'),owned,'PR artifacts')
    return pr_run, {t: (receipts[f'qualification-{t}-r{pr_id}-a1'], pr_jobs[BUILD[t]]) for t in TARGETS}


def verify_environment_baseline(doc, run, source, reviewed, head, current):
    """Recompute from original PR fingerprints, then seal their live ZIP and job receipts."""
    pr_run, items = original_pr_artifacts(reviewed, head)
    prior, verified = {}, {}
    for t, (row, j) in items.items():
        proof = doc['pr_evidence'][t]
        fs, receipt = artifact(row, pr_run, j)
        verified[t] = receipt
        prior[t], fp_sha = manifest(fs,pr_run,proof['source'],t,'release','build',f'refs/pull/{reviewed["pr"]}/merge',j)
        check(proof['artifact_id'] == receipt['id'] and proof['sha256'] == 'sha256:'+receipt['sha256']
              and proof['effective_job'] == j['id'] and proof['fingerprint_sha256'] == fp_sha, 'live PR artifact differs from comparison')
    spec = importlib.util.spec_from_file_location('environment_compare', Path(__file__).with_name('compare-environments.py'))
    comparison = importlib.util.module_from_spec(spec); spec.loader.exec_module(comparison)
    check(same(comparison.compare(prior,current,source['tree']), doc['targets']), 'environment difference does not reproduce')
    return verified


def job_log(job):
    data = get(f'actions/jobs/{job["id"]}/logs')
    check(0 < len(data) <= 128*MIB, 'missing or oversized raw job log')
    return data


def raw_exit(job, row, raw=None):
    # Keep only the numeric exit receipt and digest; never export raw logs/paths.
    raw = job_log(job) if raw is None else raw
    matches = re.findall(rb'(?m)^\d{4}-\d\d-\d\dT[0-9:.]+Z snell-interop (\{[^\r\n]*\})\r?$', raw)
    check(len(matches) == 1 and same(parse(matches[0]), select(row,'result exit_code test_counts')), 'Snell raw log exit mismatch')
    return sha(matches[0])


def step_lines(job, name, raw):
    step, = (s for s in job['steps'] if s['name'] == name)
    # REST step timestamps have whole-second precision; preserve the final second.
    start, end = timestamp(step['started_at']), timestamp(step['completed_at'])
    for stamp, line in re.findall(rb'(?m)^(?:\xef\xbb\xbf)?(\d{4}-\d\d-\d\dT[0-9:.]+Z) ([^\r\n]*)', raw):
        if start <= timestamp(stamp.decode()).replace(microsecond=0) <= end:
            yield line


def verify_upload(job, name, receipt):
    """A time window alone cannot attribute a run-level artifact to its uploader."""
    candidate_upload = name == 'release-candidate'
    check((candidate_upload and job['name'] == 'assemble') or
          (job['name'] == READY and name == f'{READY}-r{job["run_id"]}-a1'), 'unexpected upload owner')
    step_name = UPLOAD_ACTION if candidate_upload else STEPS[READY][1]
    step, = (s for s in job['steps'] if s['name'] == step_name)
    check(job['id'] == receipt['job_id'] and (job['status'],job['conclusion']) == ('completed','success')
          and (step['status'],step['conclusion']) == ('completed','success'), 'upload did not complete')
    lines = list(step_lines(job,step_name,job_log(job)))
    header = b'##[group]' + UPLOAD_ACTION.encode()
    check(lines.count(header) == 1, 'missing or ambiguous pinned upload action')
    # The previous or next step can share a whole-second REST timestamp. Only
    # consume the pinned action group and its output, never surrounding commands.
    tail = lines[lines.index(header)+1:]
    tail = tail[:next((i for i,l in enumerate(tail) if l.startswith(b'##[group]Run ')),len(tail))]
    end = next((i for i,l in enumerate(tail) if l == b'##[endgroup]'),None)
    check(end is not None and [l for l in tail[:end] if l.startswith(b'  name: ')] ==
          [b'  name: '+name.encode()], 'wrong uploaded artifact name')
    lines = tail[end+1:]
    digest = b'SHA256 digest of uploaded artifact zip is '
    marker = b' has been successfully uploaded! Final size is '
    expected = f'Artifact {name} has been successfully uploaded! Final size is {receipt["size"]} bytes. Artifact ID is {receipt["id"]}'.encode()
    check([l for l in lines if l.startswith(digest)] == [digest+receipt['sha256'].encode()] and
          [l for l in lines if l.startswith(b'Artifact ') and marker in l] == [expected] and
          lines.index(digest+receipt['sha256'].encode()) < lines.index(expected), 'upload log differs from artifact receipt')


def stage_log_exit(job, step, stage, raw, row):
    prefix = stage.encode() + b' '
    entries = [line[len(prefix):] for line in step_lines(job,step,raw) if line.startswith(prefix+b'{')]
    check(len(entries) == 1 and same(parse(entries[0]), select(row, 'result exit_code test_counts')), 'raw job log disagrees with '+stage)
    return sha(entries[0])


def python_suites(job, raw):
    lines = list(step_lines(job,STEPS['build'][0],raw))
    results = [int(m[1]) for s in lines if (m := re.fullmatch(rb'Ran (\d+) tests in [0-9.]+s', s))]
    check(len(results) == 2 and min(results) > 0 and lines.count(b'OK') == 2 and not any(s.startswith((b'FAILED (',b'OK (skipped=')) for s in lines),
          'both actual Python suites must pass without skips')
    return dict(dev=results[0], qualification=results[1])


def snapshot_check(draft, version, source, notes_sha, assets):
    check(set(draft) == {'id','version','commit','title','body_sha256','draft','prerelease','assets'} and positive(draft['id'])
          and draft['version'] == version and draft['commit'] == source['commit'] and draft['title'] == 'Splicore '+version
          and draft['draft'] is True and draft['prerelease'] is False and draft['body_sha256'] == notes_sha
          and draft['assets'].keys() == assets.keys(), 'draft metadata or inventory mismatch')
    ids = set()
    for name, expected in assets.items():
        a = draft['assets'][name]
        check(set(a) == {'id','size','digest'} and positive(a['id']) and a['id'] not in ids and same(a['size'], expected['size'])
              and a['digest'] == 'sha256:'+expected['sha256'], 'draft asset receipt mismatch')
        ids.add(a['id'])


def verify_run(run, version, source, tree, lock, reviewed, pr_head, notes_sha, *, tag, active, draft=None):
    jobs, job_proof = jobs_for(run, tag, active)
    rid = run['id']; suffix = f'-r{rid}-a1'; ready_name = READY+suffix
    ref = 'refs/tags/'+version if tag else 'refs/heads/main'
    ownership = owners(rid, tag, active)
    rows = by_name(listing(f'actions/runs/{rid}/artifacts', 'artifacts'), ownership, 'artifacts')
    proof = {}
    def download(name):
        files, proof[name] = artifact(rows[name], run, jobs[ownership[name]])
        return files
    sealed = raw_hash = ready_receipt = None
    if tag and not active:
        files = download(ready_name)
        ready_receipt = proof.pop(ready_name)  # intentionally outside its own statement
        verify_upload(jobs[READY], ready_name, ready_receipt)
        check(set(files) == {READY_FILE}, 'ready artifact must have exactly one member')
        sealed = parse(files[READY_FILE]); raw_hash = sha(files[READY_FILE]); draft = sealed['draft']
    m, assets, actual_notes = candidate(download('release-candidate'), source, version, tree)
    verify_upload(jobs['assemble'], 'release-candidate', proof['release-candidate'])
    commit_time = int(release.command(['git','show','-s','--format=%ct',source['commit']]))
    check(same(m['release']['epoch'],commit_time) and m['release']['build_time'] == datetime.fromtimestamp(commit_time,timezone.utc).strftime('%Y-%m-%dT%H:%M:%SZ'),
          'candidate build timestamp differs from exact source')
    check(actual_notes == notes_sha, 'candidate release notes source mismatch')
    if tag:
        snapshot_check(draft, version, source, notes_sha, assets)
        check(assets_info(download('release-draft-roundtrip')) == assets, 'draft round-trip differs from candidate')
    qualifications = {}; fingerprints = {}; current = {}; snap_sha = sha(evidence.json_bytes(draft)) if tag else None
    for target, platform in zip(TARGETS, m['platforms']):
        qname = 'qualification-'+target+suffix
        files = download(qname); fp, fingerprints[target] = manifest(files, run, source, target, 'release','build',ref,jobs[BUILD[target]])
        current[target] = fp
        log = job_log(jobs[BUILD[target]])
        suites = python_suites(jobs[BUILD[target]], log)
        stages = {}; name = release.archive_name(version,target); binary = platform['build']['binary_sha256']
        check(platform['qualification_status'] == 'NATIVE_TESTED' and platform['archive'] == name and platform['archive_sha256'] == assets[name]['sha256']
              and platform['qualification']['all_native_gates_passed'] is True, 'platform qualification missing')
        for s in STAGES + (('race',) if target == 'linux-amd64' else ()):
            row = command(files, s, target, platform['build'])
            if s != 'release-build':
                original = platform['qualification'][s]
                check(same(evidence.stage_record(original), row), 'candidate native stage differs from qualification')
                if s in ('default-test', 'full-test', 'race'):
                    check(same(evidence.test_identities(original['tests']), parse(files[f'commands/{s}.test-identities.json'])),
                          'candidate original tests disagree with qualification identities')
            step = STEPS['build'][1 if s == 'release-build' else 3]
            exit_sha = stage_log_exit(jobs[BUILD[target]],step,s,log,row)
            stages[s] = dict(result=row['result'], exit_code=row['exit_code'], command_sha256=sha(files['commands/'+s+'.json']), raw_log_exit_sha256=exit_sha)
            if s == 'snell-interop':
                matrix = snell(files,row,source,binary,target,fp,lock)
                matrix['raw_log_exit_sha256'] = raw_exit(jobs[BUILD[target]], row, log)
        transfer = download('release-transfer-'+target)
        check(set(transfer) == {name,target+'.json'} and same(parse(transfer[target+'.json']), platform)
              and sha(transfer[name]) == assets[name]['sha256'], 'transfer/candidate mismatch')
        smoke = download('product-smoke-'+target+suffix)
        manifest(smoke,run,source,target,'product-smoke','download-test',ref,jobs[SMOKE[target]])
        smoke_row = command(smoke, 'product-smoke', target)
        smoke_exit = stage_log_exit(jobs[SMOKE[target]],STEPS['download-test'][0],'product-smoke',job_log(jobs[SMOKE[target]]),smoke_row)
        subj = smoke_subject(target, 'release-draft-roundtrip' if tag else 'release-candidate', name, assets[name]['sha256'], binary,
                             assets['SHA256SUMS']['sha256'], draft['id'] if tag else None, snap_sha)
        check(same(parse(smoke['smoke-subject.json']), subj), 'actual smoke subject mismatch')
        qualifications[target] = dict(stages=stages,python_suites=suites,snell=matrix,smoke=subj,smoke_command_sha256=sha(smoke['commands/product-smoke.json']),
                                      smoke_log_exit_sha256=smoke_exit,fingerprint_sha256=fingerprints[target])
    race = download('native-windows-race'+suffix); fp, _ = manifest(race,run,source,'windows-amd64','windows-race','windows-race',ref,jobs['windows-race'])
    row = command(race, 'race-test', 'windows-amd64')
    race_build = command(race, 'release-build', 'windows-amd64', m['platforms'][1]['build'])
    race_log = job_log(jobs['windows-race'])
    for name,raw in [('release-build',race_build),('race-test',row)]:
        exit_sha = stage_log_exit(jobs['windows-race'],STEPS['windows-race'][1],name,race_log,raw)
        qualifications['windows-amd64']['stages']['race-control-build' if name == 'release-build' else name] = dict(
            result='PASS',exit_code=0,command_sha256=sha(race['commands/'+name+'.json']),raw_log_exit_sha256=exit_sha)
    transfer = download('windows-race-transfer')
    check(set(transfer) == {'commands/race-test.json','fingerprint.json','SHA256_MANIFEST.json'} and all(race[n] == b for n,b in transfer.items()), 'Race transfer mismatch')
    check(same(m['windows_race'], dict(result='PASS',source=source,run=fp['run'],command=row['command'],runner=fp['runner'],
                                       toolchain=fp['reference']['windows_race_toolchain'])), 'candidate Windows Race mismatch')
    limitations = parse(race['native-summary.json'])
    check(limitations == dict(classification='QUALIFIED_WITH_LIMITATIONS',native_full_qualification='NOT EXECUTED', native_startup='PASS',native_traffic='PASS',
                              power_loss='NOT EXECUTED', target='windows-amd64'), 'Windows qualification limits differ')
    env_data = download('environment-diff'+suffix)
    diff = environment(env_data,run,source,reviewed,pr_head,ref,proof,fingerprints)
    diff['pr_artifacts'] = verify_environment_baseline(parse(env_data['environment-diff.json']),run,source,reviewed,pr_head,current)
    result = dict(id=rid, attempt=1, workflow_id=WORKFLOW_ID, ref=ref, jobs=job_proof, artifacts=proof, qualification=qualifications,
                  environment=diff, assets=assets, corresponding_source=m['corresponding_source'], windows_limits=limitations)
    return result, draft, sealed, raw_hash, ready_receipt


def release_limits(notes):
    sections = re.findall(r'(?ms)^## Known limits[^\n]*\n(.*?)(?=^## |\Z)', notes.decode('utf-8'))
    check(len(sections) == 1 and 0 < len(sections[0].strip()) <= 16384, 'missing or ambiguous tracked release limitations')
    return sections[0].strip()


def reconstruct(version, run_id, *, active, handoff=None):
    source, tag_oid = tag_subject(version)
    check(git_ref('heads/main')['sha'] == source['commit'] == release.command(['git', 'rev-parse', 'HEAD']),
          'local verifier or main is not the frozen Tag source')
    tag = official(run_id, version, source, active)
    main, reviewed, head = reviewed_main(source, tag)
    tree = git_tree(source)
    check(blob(tree, 'distribution/RELEASE_VERSION').decode().strip() == version, 'version differs from checked-out source')
    lock = parse(blob(tree, 'scripts/dev/snell-reference.json'))
    notes = blob(tree, f'docs/releases/{version}.md').decode().replace('{{COMMIT}}',source['commit']).encode()
    ci_notes = f'# CI release candidate\n\nVersion {version} from `{source["commit"]}`.\n'.encode()
    main_proof = verify_run(main,version,source,tree,lock,reviewed,head,sha(ci_notes),tag=False,active=False)[0]
    tag_proof,draft,sealed,raw_hash,ready_receipt = verify_run(tag,version,source,tree,lock,reviewed,head,sha(notes),tag=True,active=active,
                                                             draft=handoff['draft'] if active else None)
    source_name = f'splicore-{version}-source.tar.gz'
    check(main_proof['corresponding_source'] == tag_proof['corresponding_source'] == source_name and
          same(main_proof['assets'][source_name], tag_proof['assets'][source_name]), 'main/Tag corresponding-source differs')
    check(same(main_proof['environment']['pr_artifacts'],tag_proof['environment']['pr_artifacts']), 'main/Tag PR baseline receipts differ')
    value = dict(schema=1, version=version, repository=REPO, repository_id=REPO_ID, run_id=run_id, attempt=1, **source, tag_object_sha=tag_oid,
                 workflow=dict(path=WORKFLOW, id=WORKFLOW_ID, blob_sha=object_id(tree[WORKFLOW][1]), commit=source['commit'], tag_ref='refs/tags/'+version),
                 candidate=select(tag_proof['artifacts']['release-candidate'],'id size sha256'), draft=draft,
                 draft_snapshot_sha256=sha(evidence.json_bytes(draft)), sums_sha256=tag_proof['assets']['SHA256SUMS']['sha256'],
                 tag_run=tag_proof, main_run=main_proof, reviewed_pr=reviewed,
                 limitations=dict(supported_platforms=list(TARGETS), arm64='PAUSED', signing='SHA256 only; no digital signature supplied',
                                  release_notes_path=f'docs/releases/{version}.md', release_notes_sha256=sha(notes),
                                  known_limits=release_limits(notes),
                                  snell='Base TCP/UDP-over-TCP on loopback, not arbitrary networks or all Snell modes.'))
    if active:
        check(all(same(value[k], v) for k,v in handoff.items() if k != 'main_run_id') and main['id'] == handoff['main_run_id']
              and git_ref('heads/main')['sha'] == source['commit'], 'Tag handoff or exact main changed')
    else:
        check(same(sealed, value), 'ready statement differs from live verified evidence')
    check(tag_subject(version) == (source, tag_oid) and git_ref('heads/main')['sha'] == source['commit'],
          'Tag or frozen main changed during verification')
    official(run_id, version, source, active); official(main['id'], 'main', source)
    return value if active else dict(value,ready_artifact=ready_receipt), raw_hash


def load_verified(version: str, run_id: int, attempt: int) -> tuple[dict,str]:
    """Return the verified statement plus its external ZIP receipt, and the original member SHA256."""
    inputs(version, run_id, attempt)
    return reconstruct(version, run_id, active=False)


def recheck_live(ready: dict, ready_sha256: str):
    """Refresh mutable state after expensive verification without repeating immutable large downloads."""
    version, rid = ready['version'], ready['run_id']
    inputs(version, rid, ready['attempt'])
    source, tag_oid = tag_subject(version)
    check(source == select(ready,'commit tree') and ready['tag_object_sha'] == tag_oid and git_ref('heads/main')['sha'] == source['commit'], 'stale Tag or main')
    tag_run = official(rid, version, source)
    main, pr, head = reviewed_main(source, tag_run)
    check(pr == ready['reviewed_pr'], 'PR evidence changed')
    sealed = {k:v for k,v in ready.items() if k != 'ready_artifact'}
    for tag, run in ((False, main), (True, tag_run)):
        saved = ready['tag_run' if tag else 'main_run']
        jobs, proof = jobs_for(run, tag, False)
        check(run['id'] == saved['id'] and same(proof, saved['jobs']), 'job receipts changed')
        owned = owners(run['id'],tag,False)
        rows = by_name(listing(f'actions/runs/{run["id"]}/artifacts','artifacts'),owned,'artifacts')
        current = {}
        for name, j in owned.items():
            if j == READY:
                files, receipt = artifact(rows[name],run,jobs[j])
                check(same(receipt,ready['ready_artifact']), 'ready ZIP receipt changed')
                verify_upload(jobs[j],name,receipt)
                check(set(files) == {READY_FILE} and sha(files[READY_FILE]) == ready_sha256 and same(parse(files[READY_FILE]), sealed),
                      'ready artifact changed during verification')
            else:
                current[name] = artifact_receipt(rows[name],run,jobs[j])[0]
        check(same(current, saved['artifacts']), 'qualification artifact receipts changed')
        verify_upload(jobs['assemble'],'release-candidate',current['release-candidate'])
    pr_run, items = original_pr_artifacts(pr, head)
    live_pr = {t: artifact_receipt(row,pr_run,job)[0] for t,(row,job) in items.items()}
    check(all(same(live_pr, ready[k]['environment']['pr_artifacts']) for k in ('main_run','tag_run')), 'PR qualification artifact receipts changed')


def cli():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('action', choices=('prepare','create','smoke-subject'))
    action = parser.parse_args().action
    env = os.environ
    if action == 'smoke-subject':
        record_smoke(env); return
    version = env['GITHUB_REF_NAME']; run_id = int(env['GITHUB_RUN_ID']); attempt = int(env['GITHUB_RUN_ATTEMPT'])
    inputs(version, run_id, attempt)
    check(env['GITHUB_REPOSITORY'] == REPO and env['GITHUB_EVENT_NAME'] == 'push' and env['GITHUB_REF'] == 'refs/tags/'+version
          and env['GITHUB_REF_TYPE'] == 'tag', 'requires exact Tag push')
    source, tag_oid = tag_subject(version)
    event = parse(Path(env['GITHUB_EVENT_PATH']).read_bytes())
    check(event['ref'] == env['GITHUB_REF'] and event['repository']['id'] == REPO_ID and event['created'] is True and event['deleted'] is False
          and event['before'] == '0'*40 and event['after'] in (source['commit'],tag_oid), 'requires a fresh Tag push')
    check(env['GITHUB_SHA'] == release.command(['git','rev-parse','HEAD']) == source['commit'] == git_ref('heads/main')['sha']
          and release.command(['git','rev-parse','HEAD^{tree}']) == source['tree'] and release.command(['git','rev-parse','refs/tags/'+version]) == tag_oid,
          'local Tag/checkout differs from reviewed main')
    if action == 'prepare':
        run = official(run_id, version, source, active=True)
        main, _, _ = reviewed_main(source, run); jobs_for(main, False, False)
        with open(env['GITHUB_OUTPUT'], 'a', encoding='utf-8') as stream:
            stream.write(f'tag_object_sha={tag_oid}\ntree={source["tree"]}\nmain_run_id={main["id"]}\n')
        return
    draft = parse(env['DRAFT_SNAPSHOT_JSON'])
    check(env['RELEASE_VERSION'] == version and same(draft['id'],int(env['DRAFT_ID'])), 'incorrect draft output')
    handoff = dict(draft=draft, draft_snapshot_sha256=env['DRAFT_SNAPSHOT_SHA256'], sums_sha256=env['DRAFT_SUMS_SHA256'], commit=env['RELEASE_COMMIT'],
                   tree=env['RELEASE_TREE'],tag_object_sha=env['TAG_OBJECT_SHA'], main_run_id=int(env['MAIN_RUN_ID']))
    value,_ = reconstruct(version,run_id,active=True,handoff=handoff)
    with (Path(env['RUNNER_TEMP'])/READY_FILE).open('xb') as stream:
        stream.write(evidence.json_bytes(value))


if __name__ == '__main__':
    cli()
