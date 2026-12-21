"""Transport, provenance, raw evidence, and two-stage handoff tests. No network or release mutations."""
from contextlib import ExitStack
from copy import deepcopy
import io
import json
import os
import subprocess
import unittest
from unittest.mock import patch
import zipfile

import publication_ready as r

VERSION = 'v0.6.8'
SOURCE = {'commit':'a'*40, 'tree':'b'*40}
TAG = 'c'*40
PR_HEAD = 'd'*40
RUN_ID = 201
MAIN_ID = 199
PR = dict(pr=44, run_id=197, attempt=1, status='completed', conclusion='success')
REPO = dict(full_name=r.REPO, id=r.REPO_ID)
START, END = '2026-10-01T01:01:01Z','2026-10-01T02:01:01Z'
NOTES = 'notes for {{COMMIT}}\n\n## Known limits\n\nARM64 paused.\n'


def zip_bytes(files):
    stream = io.BytesIO()
    with zipfile.ZipFile(stream,'w') as archive:
        for name, value in files.items():
            archive.writestr(name,value)
    return stream.getvalue()


def run(tag=True, active=False):
    return dict(id=RUN_ID if tag else MAIN_ID, run_attempt=1, head_sha=SOURCE['commit'], head_branch=VERSION if tag else 'main',
                repository=REPO, head_repository=REPO, workflow_id=r.WORKFLOW_ID, path=r.WORKFLOW, name='Official release',
                event='push', head_commit=dict(id=SOURCE['commit'],tree_id=SOURCE['tree']),
                status='in_progress' if active else 'completed', conclusion=None if active else 'success',
                created_at=START, updated_at=END)


def jobs(tag, active=False):
    result = []
    names = ('prepare',*r.BUILD.values(),'environment-diff','assemble','draft',*r.SMOKE.values(),r.READY)
    for k,name in enumerate(names, 1):
        base = name.split(' (')[0]; row = run(tag,active)
        skipped = not tag and base in ('draft',r.READY)
        required = list(r.STEPS[base]); skip = None
        if base == 'download-test':
            required += [r.CAND_STEP, r.DRAFT_STEP]; skip = r.CAND_STEP if tag else r.DRAFT_STEP
        job = dict(id=1000*row['id']+k, run_id=row['id'], run_attempt=1, name=name, workflow_name=row['name'], head_branch=row['head_branch'],
                   head_sha=row['head_sha'], runner_id=None if skipped else k, labels=[r.LABELS['windows-amd64' if 'windows' in name else 'linux-amd64']],
                   started_at=START, completed_at=END,status='completed', conclusion='skipped' if skipped else 'success')
        if not skipped:
            job['steps'] = [dict(name=n, started_at=START, completed_at=END, status='completed', conclusion='skipped' if n == skip else 'success') for n in required]
        if active and base == r.READY:
            job.update(status='in_progress', conclusion=None,completed_at=None)
        result.append(job)
    return result


def receipt(name, raw, tag=True, aid=172):
    rr = run(tag)
    return dict(id=aid, name=name, size_in_bytes=len(raw), digest='sha256:'+r.sha(raw), expired=False,
                created_at=START, expires_at='2099-10-01T02:02:00Z', workflow_run=dict(id=rr['id'],
                repository_id=r.REPO_ID, head_repository_id=r.REPO_ID, head_branch=rr['head_branch'], head_sha=SOURCE['commit']))


def upload_log(name, rec):
    lines = ['##[group]'+r.UPLOAD_ACTION,'with:', '  name: '+name,'##[endgroup]',
             'SHA256 digest of uploaded artifact zip is '+rec['sha256'],
             f'Artifact {name} has been successfully uploaded! Final size is {rec["size"]} bytes. Artifact ID is {rec["id"]}']
    return b''.join(f'{START} {line}\r\n'.encode() for line in lines)


def original_pr_fixture():
    pr = dict(run(False), id=PR['run_id'], event='pull_request', head_sha=PR_HEAD, head_branch='feature')
    js = [dict(j,id=7000+i,run_id=pr['id'],head_branch='feature',head_sha=PR_HEAD) for i,j in enumerate(jobs(False))]
    ar = [receipt(n,b'original qualification',False,9000+i) for i,n in enumerate(r.owners(pr['id'],False,False))]
    for a in ar: a['workflow_run'].update(id=pr['id'],head_branch='feature',head_sha=PR_HEAD)
    return pr,js,ar


class LiveGate(unittest.TestCase):
    def setUp(self):
        # Even a broken early-return/rejection test must never invoke a real gh executable.
        for name in ('check_output', 'Popen'):
            p = patch.object(subprocess, name, side_effect=AssertionError('unexpected subprocess in offline test'))
            p.start(); self.addCleanup(p.stop)

    def test_read_transport_can_only_get_fixed_canonical_repo(self):
        with patch.object(r.shutil,'which',return_value='gh'), patch.object(subprocess,'check_output',return_value=b'{}') as call:
            self.assertEqual(r.api('actions/runs/12'), {})
            call.assert_called_once_with(['gh','api','--hostname','github.com','--method','GET','repos/ike-sh/Splicore/actions/runs/12'],timeout=240)
            for path in ('--method=PATCH', 'https://bad/', 'releases/12'):
                with self.assertRaises(RuntimeError): r.get(path)

    def test_only_numeric_job_logs_allow_raw_bytes_on_a_private_pipe(self):
        raw = b'\xef\xbb\xbf2026-12-01T15:29:42.4368776Z \x1b[36mRun tests\x1b[0m\r\n'
        with patch.object(r.shutil, 'which', return_value='gh'), patch.object(subprocess, 'Popen') as popen:
            proc = popen.return_value.__enter__.return_value
            proc.stdout = io.BytesIO(raw)
            proc.wait.return_value = 0
            self.assertEqual(r.job_log({'id': 123}), raw)
            popen.assert_called_once_with(
                ['gh', 'api', '--hostname', 'github.com', '--method', 'GET',
                 'repos/ike-sh/Splicore/actions/jobs/123/logs', '--allow-escape-sequences'],
                stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL)
            for bad in (False, True, 0, -1, 1.0, '123', '1/logs?other=1'):
                with self.subTest(job_id=bad), self.assertRaisesRegex(RuntimeError, 'invalid job log ID'):
                    r.job_log({'id': bad})
            with patch.object(subprocess, 'check_output', return_value=b'{}') as normal:
                for path in ('git/ref/heads/main', 'actions/artifacts/123/zip', 'actions/jobs/123/logs?x=1',
                             'actions/jobs/0/logs', 'actions/jobs/123/logs/extra'):
                    r.get(path)
                    self.assertNotIn('--allow-escape-sequences', normal.call_args.args[0])
            popen.assert_called_once()

    def test_log_read_is_bounded_and_rejects_failed_or_partial_output(self):
        with patch.object(r, 'JOB_LOG_LIMIT', 8), patch.object(subprocess, 'Popen') as popen, \
             patch.object(r.threading, 'Timer') as timer:
            proc = popen.return_value.__enter__.return_value
            proc.stdout = io.BytesIO(b'x' * 32)
            proc.poll.return_value = None
            with self.assertRaisesRegex(RuntimeError, 'oversized'):
                r.job_log({'id': 7})
            self.assertEqual(proc.stdout.tell(), 9)
            proc.kill.assert_called_once()
            proc.wait.assert_not_called()
            timer.assert_called_once_with(240, proc.kill)
            timer.return_value.start.assert_called_once()
            timer.return_value.cancel.assert_called_once()
            timer.return_value.join.assert_called_once()
            for data, code, message in ((b'', 0, 'missing'), (b'\x1b[0m', 1, 'request failed'),
                                        (b'partial', -9, 'request failed')):
                proc.stdout = io.BytesIO(data)
                proc.wait.return_value = proc.poll.return_value = code
                with self.subTest(code=code), self.assertRaisesRegex(RuntimeError, message):
                    r.job_log({'id': 7})

    def test_color_in_unrelated_output_does_not_change_upload_receipt_matching(self):
        job = next(j for j in jobs(False) if j['name'] == 'assemble')
        rec = dict(id=41, size=123, sha256='b'*64, job_id=job['id'])
        header = START.encode() + b' \x1b[36mRun test\x1b[0m\r\n'
        raw = header + upload_log('release-candidate', rec)
        with patch.object(subprocess, 'Popen') as popen:
            proc = popen.return_value.__enter__.return_value
            proc.wait.return_value = 0
            proc.stdout = io.BytesIO(raw)
            r.verify_upload(job, 'release-candidate', rec)
            # Stripping ANSI globally would turn this corrupted ID into a match.
            proc.stdout = io.BytesIO(raw.replace(b'ID is 41', b'ID is 4\x1b[0m1'))
            with self.assertRaisesRegex(RuntimeError, 'upload log differs'):
                r.verify_upload(job, 'release-candidate', rec)

    def test_exact_first_attempt_completed_official_tag_not_main_or_fork(self):
        values = [('run_attempt',2),('event','pull_request'),('head_branch','main'),('head_sha',PR_HEAD),('head_repository',dict(id=2,full_name=r.REPO)),
                  ('repository',dict(id=r.REPO_ID,full_name='other/repo')),('path','.github/workflows/ci.yml'),('workflow_id',9),('status','in_progress'),('conclusion','cancelled')]
        with patch.object(r,'api',return_value=run()): self.assertEqual(r.official(RUN_ID,VERSION,SOURCE),run())
        for key,value in values:
            with self.subTest(key=key), patch.object(r,'api',return_value=dict(run(),**{key:value})), self.assertRaises(RuntimeError):
                r.official(RUN_ID,VERSION,SOURCE)
        for value in (True,0,2,'1'):
            with self.subTest(attempt=value), patch.object(r,'get') as get, self.assertRaises(RuntimeError):
                r.load_verified(VERSION,RUN_ID,value)
            get.assert_not_called()

    def test_annotated_tag_only_and_matching_tree(self):
        ref = {'ref':'refs/tags/'+VERSION, 'object':dict(type='tag',sha=TAG)}
        tag = {'sha':TAG,'tag':VERSION,'object':dict(type='commit',sha=SOURCE['commit'])}
        commit = {'sha':SOURCE['commit'],'tree':{'sha':SOURCE['tree']}}
        with patch.object(r,'api',side_effect=[ref,tag,commit]): self.assertEqual(r.tag_subject(VERSION),(SOURCE,TAG))
        for bad in ([dict(ref,object=tag['object'])], [ref,dict(tag,tag='other')], [ref,dict(tag,object=ref['object'])], [ref,tag,dict(commit,sha=TAG)]):
            with self.subTest(bad=bad), patch.object(r,'api',side_effect=bad), self.assertRaises(RuntimeError): r.tag_subject(VERSION)

    def test_actual_job_inventory_and_both_distinct_native_smoke_steps(self):
        for tag,active in ((True,False),(True,True),(False,False)):
            rows = jobs(tag,active)
            with patch.object(r,'listing',return_value=rows):
                js, proof = r.jobs_for(run(tag,active),tag,active)
                self.assertEqual(len(js),7)
                self.assertEqual(r.READY in proof,not tag)
            bad_cases = [rows[:-1], rows+[rows[-1]], [dict(rows[0],run_attempt=2),*rows[1:]], [dict(rows[0],head_sha=PR_HEAD),*rows[1:]]]
            for target in r.TARGETS:
                for n in (r.STEPS['download-test'][0],r.DRAFT_STEP,r.CAND_STEP):
                    broken = deepcopy(rows); item = next(x for x in broken if x['name'] == r.SMOKE[target]); step=next(s for s in item['steps'] if s['name']==n)
                    step['conclusion']='skipped' if step['conclusion']=='success' else 'success'; bad_cases.append(broken)
            for bad in bad_cases:
                with self.subTest(tag=tag,active=active), patch.object(r,'listing',return_value=bad), self.assertRaises(RuntimeError):
                    r.jobs_for(run(tag,active),tag,active)

    def test_artifact_expiry_owner_attempt_window_size_hash_and_zip(self):
        raw = zip_bytes({'member':b'testing'}); row = receipt('release-candidate',raw); j = jobs(True)[0]
        mutations = [dict(expired=True),dict(expires_at='2020-01-01T01:01:01Z'),dict(size_in_bytes=len(raw)+1),dict(digest='sha256:'+'0'*64),
                     dict(created_at='2020-01-01T01:01:01Z'),*(dict(workflow_run=dict(row['workflow_run'],**{key:value}))
                       for key,value in [('id',1),('head_branch','main'),('head_sha',PR_HEAD),('head_repository_id',3),('repository_id',4)])]
        with patch.object(r,'get',return_value=raw):
            files, p=r.artifact(row,run(),j); self.assertEqual(files,{'member':b'testing'}); self.assertEqual(p['sha256'],r.sha(raw))
            for changes in mutations:
                with self.subTest(changes=changes), self.assertRaises(RuntimeError): r.artifact(dict(row,**changes),run(),j)
        for data in (b'not a zip',zip_bytes({'../oops':b'bad'})):
            with patch.object(r,'get',return_value=data), self.assertRaises((RuntimeError,zipfile.BadZipFile)):
                r.artifact(receipt('bad',data),run(),j)

    def test_upload_receipt_is_scoped_to_pinned_action_in_successful_owner_job(self):
        job=next(j for j in jobs(False) if j['name']=='assemble'); name='release-candidate'
        # Values/format from the historical pinned action, no dependence on private archive paths.
        rec=dict(id=15507162009,size=86094805,sha256='433bacc3951227bd1a3daec38c712540a6e45a5c9e98c06f6bca2df8fa9d1973',job_id=job['id'])
        raw=upload_log(name,rec); header=(r.UPLOAD_ACTION).encode(); last=raw.splitlines(keepends=True)[-1]
        with patch.object(r,'get',return_value=b'\xef\xbb\xbf'+raw) as g:
            r.verify_upload(job,name,rec); g.assert_called_once_with(f'actions/jobs/{job["id"]}/logs')
        for broken in (raw.replace(header,b'Run sh'), raw.replace(b'name: release-candidate',b'name: wrong'),raw.replace(b'Artifact release-candidate ',b'Artifact wrong '),
                       raw.replace(b'86094805',b'86094806'),raw.replace(b'15507162009',b'15507162008'),raw.replace(rec['sha256'].encode(),b'1'*64),
                       raw+last,raw.replace(last,b'')+last.replace(START.encode(),b'2026-10-01T03:00:00Z'),last+raw.replace(last,b''),
                       raw.replace(last,f'{START} ##[group]Run something-else\n'.encode()+last)):
            with self.subTest(broken=r.sha(broken)),patch.object(r,'get',return_value=broken),self.assertRaises(RuntimeError): r.verify_upload(job,name,rec)
        active=next(j for j in jobs(True,True) if j['name']==r.READY)
        with patch.object(r,'get') as g,self.assertRaisesRegex(RuntimeError,'did not complete'):
            r.verify_upload(active,f'{r.READY}-r{RUN_ID}-a1',dict(rec,job_id=active['id']))
        g.assert_not_called()

    def test_draft_snapshot_checks_metadata_and_all_five_unique_assets(self):
        assets = {n:dict(size=2,sha256=r.sha(n.encode())) for n in r.release.asset_names(VERSION)}
        snapshot = dict(id=7,version=VERSION,commit=SOURCE['commit'],title='Splicore '+VERSION,body_sha256=TAG,draft=True,prerelease=False,
                        assets={n:dict(id=i,size=v['size'],digest='sha256:'+v['sha256']) for i,(n,v) in enumerate(assets.items(),1)})
        r.snapshot_check(snapshot,VERSION,SOURCE,TAG,assets)
        for field,val in [('id',True),('body_sha256','z'),('draft',False),('prerelease',True),('title','other'),('commit',PR_HEAD)]:
            with self.subTest(field=field), self.assertRaises(RuntimeError): r.snapshot_check(dict(snapshot,**{field:val}),VERSION,SOURCE,TAG,assets)
        pair=list(assets)[:2]; snapshot['assets'][pair[1]]['id']=snapshot['assets'][pair[0]]['id']
        with self.assertRaises(RuntimeError): r.snapshot_check(snapshot,VERSION,SOURCE,TAG,assets)

    def test_raw_snell_exit_must_match_exported_real_result(self):
        row = dict(result='PASS',exit_code=0,test_counts={})
        msg = b'2026-12-01T15:29:42.4368776Z snell-interop '+json.dumps(row).encode()+b'\r\n'
        with patch.object(r,'get',return_value=msg): self.assertEqual(r.raw_exit({'id':2},row),r.sha(json.dumps(row).encode()))
        for raw in (b'', msg+msg, msg.replace(b'"exit_code": 0',b'"exit_code": 2')):
            with patch.object(r,'get',return_value=raw), self.assertRaises(RuntimeError): r.raw_exit({'id':2},row)

    def test_load_verified_recomputes_qualification_and_rejects_tampered_fields(self):
        # The stage-content checks have their own archive/command tests. Isolate the
        # reducer so stale self-declared record fields never replace live results.
        candidate = dict(id=500,size=77,sha256='7'*64)
        source_name=f'splicore-{VERSION}-source.tar.gz'
        proof = dict(id=RUN_ID, artifacts={'release-candidate':candidate}, assets={'SHA256SUMS':{'sha256':'8'*64},source_name:{'size':7,'sha256':'5'*64}},
                     jobs={'prepare':{'id':19}},qualification={'linux-amd64':{'snell':{'passed':252}}},
                     corresponding_source=source_name,environment={'pr_artifacts':{}})
        receipt_ext=dict(id=11,size=900,sha256='0'*64,job_id=23,expires_at=END,created_at=START)
        snapshot = dict(id=600); handoff = dict(main_run_id=MAIN_ID,draft=snapshot)
        state = {'sealed':None,'hash':None,'main':dict(deepcopy(proof),id=MAIN_ID)}
        def verify(*args,tag,active,**kwargs):
            return (deepcopy(proof) if tag else deepcopy(state['main']),snapshot,state['sealed'],state['hash'],receipt_ext if tag and not active else None)
        with ExitStack() as stack:
            def mock(name,**kwargs): return stack.enter_context(patch.object(r,name,**kwargs))
            mock('tag_subject',return_value=(SOURCE,TAG));mock('git_ref',return_value={'sha':SOURCE['commit']});mock('official',side_effect=lambda i,*a:run(i==RUN_ID));
            stack.enter_context(patch.object(r.release,'command',return_value=SOURCE['commit']));mock('reviewed_main',return_value=(run(False),PR,PR_HEAD));
            mock('git_tree',return_value={r.WORKFLOW:('100644',TAG)});mock('blob',side_effect=lambda tree,n: (b'{}' if n.endswith('.json') else NOTES.encode() if n.endswith('.md') else VERSION.encode()));
            mock('verify_run',side_effect=verify)
            ready,_=r.reconstruct(VERSION,RUN_ID,active=True,handoff=handoff)
            state.update(sealed=deepcopy(ready),hash=r.sha(json.dumps(ready).encode()))
            self.assertNotIn('ready_artifact',ready)
            self.assertEqual(ready['workflow'], dict(path=r.WORKFLOW,id=r.WORKFLOW_ID,blob_sha=TAG,commit=SOURCE['commit'],tag_ref='refs/tags/'+VERSION))
            self.assertEqual(r.load_verified(VERSION,RUN_ID,1),(dict(ready,ready_artifact=receipt_ext),state['hash']))
            for key,mutation,err in [('assets',{**proof['assets'],source_name:{'size':7,'sha256':'4'*64}},'corresponding-source'),
                                     ('corresponding_source','other.tar.gz','corresponding-source'),
                                     ('environment',{'pr_artifacts':{'changed':True}},'PR baseline')]:
                with self.subTest(key=key),patch.dict(state['main'],{key:mutation}),self.assertRaisesRegex(RuntimeError,err):
                    r.load_verified(VERSION,RUN_ID,1)
            state['sealed']['ready_artifact']=receipt_ext
            with self.assertRaisesRegex(RuntimeError,'differs from live'): r.load_verified(VERSION,RUN_ID,1)
            for path,value in [(('tag_run','jobs','prepare','id'),20),(('tag_run','qualification','linux-amd64','snell','passed'),251),
                               (('candidate','id'),501),(('main_run','id'),RUN_ID),(('attempt',),True),(('tag_object_sha',),PR_HEAD)]:
                state['sealed'] = deepcopy(ready); dst=state['sealed']
                for k in path[:-1]: dst=dst[k]
                dst[path[-1]]=value
                with self.subTest(path=path), self.assertRaisesRegex(RuntimeError,'differs from live'): r.load_verified(VERSION,RUN_ID,1)

    def test_stage2_stops_on_live_run_jobs_artifact_and_native_gate(self):
        # Exercise the live Stage2 entrypoint, not just the JSON reducer. Stop at
        # the earliest inconsistent GET in each case, without any network write.
        for fault in ('run','jobs','artifact','qualification'):
            with self.subTest(fault=fault), ExitStack() as stack:
                def mock(name,**kwargs): return stack.enter_context(patch.object(r,name,**kwargs))
                mock('tag_subject',return_value=(SOURCE,TAG)); mock('git_ref',return_value={'sha':SOURCE['commit']})
                stack.enter_context(patch.object(r.release,'command',return_value=SOURCE['commit']))
                def get_run(path):
                    self.assertEqual(path,f'actions/runs/{RUN_ID}')
                    return dict(run(),status='queued') if fault=='run' else run()
                mock('api',side_effect=get_run); mock('reviewed_main',return_value=(run(False),PR,PR_HEAD)); mock('git_tree',return_value={})
                mock('blob',side_effect=lambda tree,n: b'{}' if n.endswith('.json') else NOTES.encode() if n.endswith('.md') else VERSION.encode())
                raw=zip_bytes({'unqualified':b'not a release'})
                def list_receipts(path,field):
                    if field == 'jobs': return jobs(False)[:-1] if fault=='jobs' else jobs(False)
                    self.assertEqual(field,'artifacts')
                    return [receipt(n,raw,False,k) for k,n in enumerate(r.owners(MAIN_ID,False,False),1)]
                mock('listing',side_effect=list_receipts)
                mock('get',return_value=b'bytes changed' if fault=='artifact' else raw)
                expected={'run':'workflow run status','jobs':'duplicate jobs','artifact':'length/SHA256','qualification':'candidate ZIP inventory'}[fault]
                with self.assertRaisesRegex(RuntimeError,expected): r.load_verified(VERSION,RUN_ID,1)

    def test_final_freshness_checks_raw_ready_bytes_and_all_receipts(self):
        value=dict(commit=SOURCE['commit'],tree=SOURCE['tree'],tag_object_sha=TAG,reviewed_pr=PR,version=VERSION,run_id=RUN_ID,attempt=1)
        listing={}; logs={}; chosen=None
        pr,pr_js,pr_ar=original_pr_fixture()
        listing[f'actions/runs/{pr["id"]}/attempts/1/jobs']=pr_js; listing[f'actions/runs/{pr["id"]}/artifacts']=pr_ar
        def get_pr(path):
            self.assertEqual(path,f'actions/runs/{pr["id"]}'); return pr
        with patch.object(r,'api',side_effect=get_pr),patch.object(r,'listing',side_effect=lambda path,f:listing[path]):
            _,items=r.original_pr_artifacts(PR,PR_HEAD)
            baseline={t:r.artifact_receipt(a,pr,j)[0] for t,(a,j) in items.items()}
        for is_tag in (False,True):
            rr=run(is_tag); js=jobs(is_tag); rid=rr['id']; owned=r.owners(rid,is_tag,False)
            with patch.object(r,'listing',return_value=js): mapping,proof=r.jobs_for(rr,is_tag,False)
            ar=[]; checked={}
            for i,(name,j) in enumerate(owned.items(),1):
                a=receipt(name,b'valid zip checked earlier',is_tag,rid*100+i); ar.append(a)
                if j != r.READY: checked[name]=r.artifact_receipt(a,rr,mapping[j])[0]
                else: chosen=a
            value['tag_run' if is_tag else 'main_run']=dict(id=rid,jobs=proof,artifacts=checked,environment={'pr_artifacts':deepcopy(baseline)})
            listing[f'actions/runs/{rid}/attempts/1/jobs']=js; listing[f'actions/runs/{rid}/artifacts']=ar
            logs[f'actions/jobs/{mapping["assemble"]["id"]}/logs']=upload_log('release-candidate',checked['release-candidate'])
        raw=json.dumps(value,sort_keys=False).encode(); packed=zip_bytes({r.READY_FILE:raw}); chosen.update(size_in_bytes=len(packed),digest='sha256:'+r.sha(packed))
        value['ready_artifact']=r.artifact_receipt(chosen,rr,mapping[r.READY])[0]
        logs[f'actions/artifacts/{chosen["id"]}/zip']=packed; log_key=f'actions/jobs/{mapping[r.READY]["id"]}/logs'
        logs[log_key]=upload_log(chosen['name'],value['ready_artifact'])
        with patch.object(r,'tag_subject',return_value=(SOURCE,TAG)),patch.object(r,'git_ref',return_value={'sha':SOURCE['commit']}), \
             patch.object(r,'official',return_value=run()),patch.object(r,'reviewed_main',return_value=(run(False),PR,PR_HEAD)), \
             patch.object(r,'api',side_effect=get_pr),patch.object(r,'listing',side_effect=lambda p,f:listing[p]),patch.object(r,'get',side_effect=logs.__getitem__):
            r.recheck_live(value,r.sha(raw))
            with self.assertRaisesRegex(RuntimeError,'ready artifact changed'): r.recheck_live(value,r.sha(r.evidence.json_bytes(value)))
            # Passed once; a later fresh listing must reject mutable PR expiry, metadata and original job-ID drift.
            a,j=items[r.TARGETS[0]]
            for field,v,err in [('expired',True,'expired'),('expires_at','2020-01-01T00:00:00Z','expired'),('id',99999,'receipts changed'),
                                ('size_in_bytes',73,'receipts changed'),('digest','sha256:'+'a'*64,'receipts changed')]:
                with self.subTest(field=field),patch.dict(a,{field:v}),self.assertRaisesRegex(RuntimeError,err): r.recheck_live(value,r.sha(raw))
            with patch.dict(j,id=123456),self.assertRaisesRegex(RuntimeError,'PR qualification artifact receipts changed'): r.recheck_live(value,r.sha(raw))
            with patch.dict(value['ready_artifact'],id=1),self.assertRaisesRegex(RuntimeError,'ready ZIP receipt changed'): r.recheck_live(value,r.sha(raw))
            with patch.dict(logs,{log_key:b'no upload receipt'}),self.assertRaisesRegex(RuntimeError,'upload action'): r.recheck_live(value,r.sha(raw))
            listing[f'actions/runs/{MAIN_ID}/artifacts'][0]['digest']='sha256:'+'f'*64
            with self.assertRaisesRegex(RuntimeError,'receipts changed'): r.recheck_live(value,r.sha(raw))


if __name__ == '__main__':
    unittest.main()
