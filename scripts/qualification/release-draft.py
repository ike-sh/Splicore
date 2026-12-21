#!/usr/bin/env python3
"""Stage a new, source-bound GitHub draft. This writer never publishes or edits a release."""
import argparse
import hashlib
from http.client import HTTPSConnection
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import sys
from urllib.parse import urlencode

sys.dont_write_bytecode = True
sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import release
from qualification import evidence

REPO = 'ike-sh/Splicore'
REPO_ID = 1405893338
OWNER_ID = 178590596
WORKFLOW = '.github/workflows/release.yml'
WORKFLOW_ID = 413680083
WORKFLOW_NAME = 'Official release'
ZERO = '0' * 40
API_HOST = 'api.github.com'
UPLOAD_HOST = 'uploads.github.com'
RELEASES = f'/repos/{REPO}/releases'
OCTETS = 'application/octet-stream'


def api_json(raw):
    def unique(pairs):
        obj = dict(pairs)
        release.require(len(obj) == len(pairs), 'ambiguous GitHub response: duplicate JSON key')
        return obj

    return json.loads(raw.decode('utf-8'), object_pairs_hook=unique)


def post_created(host, path, body, size, content_type):
    """One fixed-authority HTTPS request; http.client neither follows redirects nor retries writes."""
    release.require(host in (API_HOST, UPLOAD_HOST), 'unexpected GitHub write host')
    conn = HTTPSConnection(host, timeout=180)
    try:
        conn.request('POST', path, body=body, headers={
            'Accept': 'application/vnd.github+json', 'X-GitHub-Api-Version': '2022-11-28',
            'User-Agent': 'Splicore-draft', 'Authorization': 'Bearer ' + os.environ['GH_TOKEN'],
            'Content-Type': content_type, 'Content-Length': str(size),
        })
        with conn.getresponse() as response:
            release.require(response.status == 201, f'expected 201 Created, got {response.status}; no retry')
            limit = 4 * 1024 * 1024
            raw = response.read(limit + 1)
            release.require(len(raw) <= limit, 'oversized GitHub creation receipt')
            receipt = api_json(raw)
            release.require(isinstance(receipt, dict), 'invalid GitHub creation receipt')
            return receipt
    finally:
        conn.close()


def gh(*args, output=subprocess.PIPE):
    cli = shutil.which('gh') or shutil.which('gh.exe') or 'gh'
    return subprocess.run([cli, *args], stdout=output, check=True, timeout=180).stdout


def api(repo, suffix, *, paginate=False):
    release.require(repo == REPO, 'wrong release repository')
    path = f'repos/{repo}' + ('/' + suffix if suffix else '')
    return api_json(gh('api', '--hostname', 'github.com', '--method', 'GET', path,
                       *(['--paginate', '--slurp'] if paginate else [])))


def git_bytes(*args):
    return subprocess.check_output(['git', *args], cwd=release.ROOT, timeout=30)


def sha1(value):
    return isinstance(value, str) and re.fullmatch('[a-f0-9]{40}', value) and value != ZERO


def positive_id(value):
    return type(value) is int and 0 < value < 2**63


def require_source_args(version, commit):
    release.require(isinstance(version, str) and re.fullmatch(r'v0\.[1-9][0-9]*\.(?:0|[1-9][0-9]*)', version)
                    and sha1(commit), 'invalid release version or commit')


def rendered_notes(version, commit):
    """Read the commit's blob, not a candidate path. Preserve every byte except the substitution."""
    require_source_args(version, commit)
    template = git_bytes('cat-file', 'blob', f'{commit}:docs/releases/{version}.md')
    template.decode('utf-8', errors='strict')
    release.require(b'{{COMMIT}}' in template and b'\r' not in template, 'expected LF, commit-bound tracked notes')
    return template.replace(b'{{COMMIT}}', commit.encode('ascii'))


def require_tag(repo, version, commit):
    require_source_args(version, commit)
    ref = 'refs/tags/' + version
    expected_env = {
        'GITHUB_ACTIONS': 'true', 'GITHUB_REPOSITORY': REPO, 'GITHUB_REPOSITORY_ID': str(REPO_ID),
        'GITHUB_REPOSITORY_OWNER': 'ike-sh', 'GITHUB_REPOSITORY_OWNER_ID': str(OWNER_ID),
        'GITHUB_SERVER_URL': 'https://github.com', 'GITHUB_API_URL': 'https://api.github.com',
        'GITHUB_EVENT_NAME': 'push', 'GITHUB_RUN_ATTEMPT': '1', 'GITHUB_JOB': 'draft', 'GITHUB_REF_TYPE': 'tag',
        'GITHUB_REF': ref, 'GITHUB_REF_NAME': version, 'GITHUB_SHA': commit,
        'GITHUB_WORKFLOW_REF': f'{REPO}/{WORKFLOW}@{ref}', 'GITHUB_WORKFLOW_SHA': commit,
    }
    release.require(repo == REPO and all(os.environ.get(k) == v for k, v in expected_env.items()),
                    'draft creation requires the exact official repository, workflow and Tag push')
    push = json.loads(Path(os.environ['GITHUB_EVENT_PATH']).read_bytes())
    source_repo = push['repository']
    release.require(push['ref'] == ref and push['created'] is True and push['deleted'] is False
                    and push['forced'] is False and push['before'] == ZERO and sha1(push['after'])
                    and source_repo['full_name'] == repo and source_repo['id'] == REPO_ID
                    and source_repo['owner']['id'] == OWNER_ID and source_repo['owner']['login'] == 'ike-sh'
                    and source_repo['default_branch'] == 'main', 'not a new Tag push in the official repository')
    return push['after']


def require_live_draft_job(repo, version, commit, tree):
    """The event file and runner environment alone do not establish an active Tag workflow."""
    raw = os.environ.get('GITHUB_RUN_ID', '')
    release.require(re.fullmatch(r'[1-9][0-9]{0,18}', raw) and positive_id(int(raw)), 'invalid workflow run ID')
    run_id = int(raw)

    def exact_id(value, expected):
        return positive_id(value) and value == expected

    def official(repository):
        return repository['full_name'] == REPO and exact_id(repository['id'], REPO_ID)

    repository = api(repo, '')
    release.require(official(repository) and repository['default_branch'] == 'main'
                    and repository['owner']['login'] == 'ike-sh' and exact_id(repository['owner']['id'], OWNER_ID),
                    'wrong live repository, owner or default branch')
    prefix = f'actions/runs/{run_id}'
    run = api(repo, prefix)
    release.require(exact_id(run['id'], run_id) and exact_id(run['workflow_id'], WORKFLOW_ID)
                    and run['name'] == WORKFLOW_NAME and run['path'] == WORKFLOW and run['event'] == 'push'
                    and run['head_branch'] == version and run['head_sha'] == run['head_commit']['id'] == commit
                    and run['head_commit']['tree_id'] == tree and exact_id(run['run_attempt'], 1)
                    and official(run['repository']) and official(run['head_repository'])
                    and run['status'] == 'in_progress' and run['conclusion'] is None,
                    'not the active first attempt of the official Tag push run')
    inventory = api(repo, prefix + '/attempts/1/jobs?per_page=100')
    jobs = inventory['jobs']
    release.require(isinstance(jobs, list) and 0 < len(jobs) < 100 and exact_id(inventory['total_count'], len(jobs)),
                    'missing or incomplete attempt-specific job inventory')
    selected = [job for job in jobs if job['name'] == 'draft']
    release.require(len(selected) == 1, 'no unique draft job for this attempt')
    job = selected[0]
    release.require(positive_id(job['id']) and exact_id(job['run_id'], run_id) and exact_id(job['run_attempt'], 1)
                    and job['workflow_name'] == WORKFLOW_NAME and job['head_branch'] == version and job['head_sha'] == commit
                    and job['status'] == 'in_progress' and job['conclusion'] is None,
                    'not the active draft job of the official Tag push attempt')


def check_refs(repo, version, commit, tree, after):
    """Check exact Git references again at the write boundary, including the annotated object."""
    tag_ref = 'refs/tags/' + version

    def rev(ref):
        return git_bytes('rev-parse', '--verify', ref).decode('ascii').strip()

    tag_oid = rev(tag_ref)
    release.require(sha1(tag_oid) and sha1(tree) and tag_oid == os.environ.get('RELEASE_TAG_OBJECT')
                    and tree == os.environ.get('RELEASE_TREE'), 'prepared Tag object or tree changed')
    release.require(rev(tag_ref + '^{commit}') == commit
                    and rev('refs/remotes/origin/main') == commit and rev('HEAD') == commit
                    and rev('HEAD^{tree}') == tree and after in (commit, tag_oid),
                    'checked-out main, Tag push object, peeled commit or tree mismatch')
    tag = api(repo, 'git/ref/tags/' + version)
    release.require(tag['ref'] == tag_ref and tag['object']['sha'] == tag_oid, 'live Tag reference changed')
    release.require(tag['object']['type'] == 'tag', 'formal release requires an annotated Tag')
    annotated = api(repo, 'git/tags/' + tag_oid)
    release.require(annotated['sha'] == tag_oid and annotated['tag'] == version, 'wrong annotated Tag object')
    obj = annotated['object']
    release.require(obj['type'] == 'commit' and obj['sha'] == commit, 'live Tag target commit mismatch')
    target = api(repo, 'git/commits/' + commit)
    release.require(target['sha'] == commit and target['tree']['sha'] == tree, 'live commit or tree mismatch')
    main = api(repo, 'git/ref/heads/main')
    release.require(main['ref'] == 'refs/heads/main' and main['object']['type'] == 'commit'
                    and main['object']['sha'] == commit, 'live main is not the exact release commit')


def file_sha256(path):
    digest = hashlib.sha256()
    with path.open('rb') as stream:
        for block in iter(lambda: stream.read(1024 * 1024), b''):
            digest.update(block)
    return digest.hexdigest()


def asset_info_valid(info):
    return (isinstance(info, dict) and info.keys() == {'id', 'size', 'digest'}
            and positive_id(info['id']) and positive_id(info['size']) and isinstance(info['digest'], str)
            and re.fullmatch(r'sha256:[a-f0-9]{64}', info['digest']))


def validate_assets(assets, version):
    release.require(isinstance(assets, dict) and assets.keys() == release.asset_names(version),
                    'release asset inventory mismatch')
    ids = set()
    for asset in assets.values():
        release.require(asset_info_valid(asset) and asset['id'] not in ids,
                        'duplicate asset ID or incomplete release asset metadata')
        ids.add(asset['id'])


def asset_info(asset):
    # These visible fields are constants, not additions to the sealed snapshot format. Require
    # their presence even on subsequent live reads; an omitted field is not proof of its value.
    release.require(asset['state'] == 'uploaded' and asset['label'] in (None, '') and asset['content_type'] == OCTETS,
                    'unexpected release asset state, label or content type')
    info = {key: asset[key] for key in ('id', 'size', 'digest')}
    release.require(asset_info_valid(info), 'invalid release asset ID, size or digest')
    return info


def release_metadata(record, version, commit, body):
    title = 'Splicore ' + version
    release.require(positive_id(record['id']) and record['draft'] is True and record['prerelease'] is False
                    and record['tag_name'] == version and record['target_commitish'] == commit
                    and record['name'] == title, 'release ID, draft state, classification, tag, title or target mismatch')
    release.require(isinstance(record['body'], str) and record['body'].encode('utf-8') == body,
                    'release body differs from Tag-rendered notes')
    return {'id': record['id'], 'version': version, 'commit': commit, 'title': title,
            'draft': True, 'prerelease': False, 'body_sha256': evidence.sha256(body)}


def snapshot(record, version, commit):
    result = release_metadata(record, version, commit, rendered_notes(version, commit))
    assets = {}
    expected = release.asset_names(version)
    release.require(isinstance(record['assets'], list), 'invalid release asset inventory')
    for asset in record['assets']:
        name = asset['name']
        release.require(isinstance(name, str) and name in expected and name not in assets, 'unexpected release asset')
        assets[name] = asset_info(asset)
    validate_assets(assets, version)
    return dict(result, assets=assets)


def snapshot_json(record):
    """Single ASCII line for GITHUB_OUTPUT. This transport encoding is NOT the digest input."""
    return json.dumps(record, sort_keys=True, separators=(',', ':'), ensure_ascii=True, allow_nan=False)


def snapshot_digest(record):
    return evidence.sha256(evidence.json_bytes(record))


def download_verified(repo, record, destination, expected_sums=None):
    release.require(repo == REPO, 'wrong release repository')
    require_source_args(record['version'], record['commit'])
    validate_assets(record['assets'], record['version'])  # Even a deserialized input must not supply a path or ID.
    sums = record['assets']['SHA256SUMS']['digest'].removeprefix('sha256:')
    release.require(expected_sums is None or expected_sums == sums, 'candidate checksums differ from draft')
    destination.mkdir(parents=True)
    for name, asset in record['assets'].items():
        path = destination / name
        with path.open('xb') as stream:
            gh('api', f'repos/{repo}/releases/assets/{asset["id"]}', '--hostname', 'github.com',
               '--method', 'GET', '-H', 'Accept: application/octet-stream', output=stream)
        release.require(path.stat().st_size == asset['size'] and 'sha256:' + file_sha256(path) == asset['digest'],
                        'release download size or SHA256 mismatch: ' + name)
    # Deliberately no extract_target: the writer only inspects bytes; smoke belongs to read-only native jobs.
    meta = release.verify(destination, checksums_sha256=sums)
    release.require(meta['version'] == record['version'] and meta['commit'] == record['commit'],
                    'downloaded release source identity mismatch')
    return sums


def stage(repo, version, commit, payload, destination):
    after = require_tag(repo, version, commit)
    source = release.identity()
    release.require(source['version'] == version and source['commit'] == commit
                    and git_bytes('cat-file', 'blob', commit + ':distribution/RELEASE_VERSION') == (version + '\n').encode('ascii'),
                    'tracked release version or checked-out commit mismatch')
    release.stage_entry(payload, directory=True)
    release.require({path.name for path in payload.iterdir()} == {'final', 'RELEASE_NOTES.md'}, 'unexpected candidate payload')
    candidate = payload / 'final'
    notes = payload / 'RELEASE_NOTES.md'
    release.stage_entry(candidate, directory=True)
    release.stage_entry(notes)
    body = rendered_notes(version, commit)
    release.require(notes.read_bytes() == body, 'candidate notes differ from Tag-rendered notes')
    files = sorted(candidate.iterdir())
    release.require({p.name for p in files} == release.asset_names(version), 'candidate asset inventory mismatch')
    for path in files:
        release.stage_entry(path)
    release.verify(candidate, expected_source=source)
    sums = file_sha256(candidate / 'SHA256SUMS')
    # SHA256SUMS transitively binds the three other verified files; check the API metadata before downloading too.
    hashes = release.checksums((candidate / 'SHA256SUMS').read_bytes().decode('utf-8'))
    hashes['SHA256SUMS'] = sums
    pages = api(repo, 'releases?per_page=100', paginate=True)
    release.require(isinstance(pages, list) and pages and all(isinstance(page, list) for page in pages),
                    'invalid release listing')
    release.require(all(row['tag_name'] != version for page in pages for row in page),
                    'Refusing to modify an existing draft or published Release')
    require_live_draft_job(repo, version, commit, source['tree'])
    check_refs(repo, version, commit, source['tree'], after)
    # POST /releases returns the new resource (201); never rediscover it by a mutable tag.
    request = json.dumps({'tag_name': version, 'target_commitish': commit, 'name': 'Splicore ' + version,
                          'body': body.decode('utf-8'), 'draft': True, 'prerelease': False}).encode('utf-8')
    created = post_created(API_HOST, RELEASES, request, len(request), 'application/json')
    draft_id = release_metadata(created, version, commit, body)['id']
    resource = f'{RELEASES}/{draft_id}'
    upload_path = resource + '/assets'
    release.require(created['assets'] == [] and created['published_at'] is None
                    and created['url'] == f'https://{API_HOST}{resource}'
                    and created['upload_url'] == f'https://{UPLOAD_HOST}{upload_path}{{?name,label}}',
                    'expected an empty newly created draft with canonical numeric URLs')

    receipts, ids = {}, set()
    for path in files:
        # Upload raw bytes; send no label and never overwrite, retry or clean up a partial draft.
        with path.open('rb') as stream:
            size = os.fstat(stream.fileno()).st_size
            asset = post_created(UPLOAD_HOST, upload_path + '?' + urlencode({'name': path.name}), stream, size, OCTETS)
        info = asset_info(asset)
        release.require(asset['name'] == path.name and info['id'] not in ids
                        and asset['url'] == f'https://{API_HOST}{RELEASES}/assets/{info["id"]}'
                        and info['size'] == size and info['digest'] == 'sha256:' + hashes[path.name],
                        'upload receipt differs from candidate or reuses an asset ID: ' + path.name)
        receipts[path.name] = info
        ids.add(info['id'])
    draft = snapshot(api(repo, f'releases/{draft_id}'), version, commit)
    release.require(draft['id'] == draft_id, 'draft lookup returned a different release')
    release.require(draft['assets'] == receipts, 'draft snapshot differs from upload receipts')
    download_verified(repo, draft, destination, sums)
    return {'id': draft_id, 'snapshot_json': snapshot_json(draft), 'snapshot_sha256': snapshot_digest(draft), 'sums_sha256': sums}


def write_outputs(path, outputs):
    keys = ('id', 'snapshot_json', 'snapshot_sha256', 'sums_sha256')
    release.require(outputs.keys() == set(keys) and all(str(outputs[k]).isascii() and '\n' not in str(outputs[k])
                    and '\r' not in str(outputs[k]) for k in keys), 'unsafe workflow output')
    with path.open('a', encoding='ascii', newline='\n') as stream:
        stream.writelines(f'{key}={outputs[key]}\n' for key in keys)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('action', choices=('stage',))
    parser.add_argument('--output', type=Path, required=True)
    parser.add_argument('--payload', type=Path, required=True)
    args = parser.parse_args()
    outputs = stage(os.environ['GITHUB_REPOSITORY'], os.environ['RELEASE_VERSION'], os.environ['RELEASE_COMMIT'],
                    release.local_paths.output_path(release.ROOT, args.payload),
                    release.local_paths.output_path(release.ROOT, args.output))
    write_outputs(Path(os.environ['GITHUB_OUTPUT']), outputs)
    print(snapshot_json(outputs), flush=True)


if __name__ == '__main__':
    try:
        main()
    except (RuntimeError, subprocess.SubprocessError, OSError, ValueError, KeyError) as error:
        sys.exit(str(error))
