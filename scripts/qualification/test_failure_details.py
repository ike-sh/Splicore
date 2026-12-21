"""Offline producer-shaped controls; no Go process, network peer or retry."""
import copy
import json
import os
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import patch

import evidence
import failure_details as fd
import publication_qualification as verify

PKG = 'github.com/ike-sh/Splicore/protocol/mieru/backend'
TOP = 'TestMieruNativeMultiInboundLifecycle10x'
LEAF = TOP + '/5/udp'
OTHER = TOP + '/2/tcp'
SITE = '    mieru_lifecycle_observation_test.go:273: mieru_lifecycle_v2 '
SECRET = 'private-fixture-marker'
AT = '2026-11-04T12:00:00.1234567Z'
BEGIN = '2026-11-04T11:59:59.5Z'
FAIL_MS = 1793793600100
EXIT = 42


def compact(record):
    return json.dumps(record, separators=(',', ':'))


def output(record):
    return SITE + compact(record) + '\n'


def go(action, test=LEAF, **fields):
    return dict(Time=BEGIN if action == 'run' else AT, Action=action, Package=PKG, Test=test, **fields)


def stream(events):
    return (''.join((ev if isinstance(ev, str) else compact(ev)) + '\n' for ev in events)).encode('utf-8')


def status(*failed):
    ids = [PKG + '/' + t for t in failed]
    return dict(result='FAIL', exit_code=EXIT, failed_tests=ids, tests=dict.fromkeys(ids, 'fail'))


def row(stage, err='none', test=LEAF, op='none', index=None):
    cycle, transport = test.split('/')[1:] if test != TOP else ('-1', 'none')
    r = dict(cycle=int(cycle), transport=transport, stage=stage, op=op, error=err)
    if index is not None:
        r['index'] = index
    if stage in ('flow', 'large', 'survivor'):
        udp = (index or 0) % 2 == 1
        r.update(dst_network='udp' if udp else 'tcp', elapsed_us=371,
                 io_op={'none': 'none', 'dial': 'dial_context', 'read': 'read_from' if udp else 'read_full',
                        'write': 'write_to' if udp else 'write', 'payload': 'payload'}[op])
    if stage == 'sdk_leak':
        r.update(sdk_goroutines=int(err != 'none'), baseline=4, final=5, stack_truncated=False)
    if stage in ('close_a', 'close_b', 'cleanup_a', 'cleanup_b'):
        r.update(start_unix_ms=FAIL_MS, end_unix_ms=FAIL_MS,
                 elapsed_us=200, remaining_before_us=100, remaining_after_us=-100, done_before=False,
                 done_after=err == 'none', closers_before=1, closers_after=0,
                 workers='joined' if err == 'none' else 'unproven')
        if stage == 'close_b':
            r.update(remaining_before_us=-200, remaining_after_us=-400)
    if err != 'none':
        r['failure_unix_ms'] = FAIL_MS
        if test != TOP:
            r['snapshot'] = dict(sample_point='cleanup_return' if stage.startswith('cleanup_') else 'body_end',
                                 sample_unix_ms=FAIL_MS + 20, goroutines=5, sdk_goroutines=2,
                                 stack_truncated=False, active_a=0, active_b=1, sessions_a=4, sessions_b=5,
                                 upload_a=4800, download_a=4799, upload_b=202, download_b=200)
            if stage in ('close_a', 'close_b', 'cleanup_a', 'cleanup_b'):
                r['snapshot']['joiner'] = 'workers_wait'
            for side in ('a', 'b'):
                if stage == 'setup' or (stage == 'start_a' and side == 'b'):
                    r['snapshot'].update({k + '_' + side: -1 for k in ('active', 'sessions', 'upload', 'download')})
        if err not in ('mismatch', 'helper_failed', 'assertion'):
            r['cause'] = dict(net_op='read', net_network='udp', net_error=True, net_timeout=True,
                              syscall='wsarecvfrom', errno=10060)
    return r


def client_cleanups(test=LEAF, count=4):
    return [row('cleanup_client', test=test, op='stop', index=i) for i in reversed(range(count))]


def cleanups(test=LEAF):
    return [*client_cleanups(test), row('cleanup_b', test=test), row('cleanup_a', test=test)]


def body_success():
    return ([row(s) for s in ('setup', 'start_a', 'start_b', 'clients')] + [row('flow', index=i) for i in range(16)]
            + [row(s) for s in ('large', 'close_a', 'survivor', 'close_b', 'stats_a', 'stats_b', 'active', 'redaction')])


def flow_failure(test=LEAF):
    rows = [row(s, test=test) for s in ('setup', 'start_a', 'start_b', 'clients')]
    for i in range(16):
        op, err = {3: ('read', 'timeout'), 6: ('payload', 'mismatch')}.get(i, ('none', 'none'))
        rows.append(row('flow', err, test, op, i))
    return rows + cleanups(test)


def invocation(rows, test=LEAF, terminal='fail'):
    return [go('run', test), *(go('output', test, Output=output(r)) for r in rows), go(terminal, test, Elapsed=.01)]


class FailureDetailTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name).resolve()
        self.log = self.root/'raw.stdout'

    def project(self, events, meta=None):
        self.log.write_bytes(stream(events))
        raw = fd.failure_details(self.log, meta if meta is not None else status(LEAF))
        return [json.loads(b) for b in raw.splitlines()]

    def test_all_outcomes_and_two_interleaved_failed_identities(self):
        flows = flow_failure()
        start_error = [row('setup', test=OTHER), row('start_a', 'port_conflict', OTHER), row('cleanup_a', test=OTHER)]
        left, right = invocation(flows), invocation(start_error, OTHER)
        # These are output interleavings of distinct Go identities, not arrival order as a flow id.
        events = [go('run', TOP), *left[:5], *right[:2], *left[5:8], *right[2:], *left[8:],
                  go('output', TOP, Output=output(row('sdk_leak', test=TOP))), go('fail', TOP)]
        out = self.project(events, status(LEAF, OTHER, TOP))
        for t, expected in ((LEAF, flows), (OTHER, start_error)):
            self.assertEqual([v for v in out if v['Test'] == t],
                             [dict(Package=PKG, Test=t, complete=True, **r) for r in expected])
        self.assertEqual([v for v in out if v['Test'] == TOP], [dict(Package=PKG, Test=TOP, complete=False,
                         reason='no_observed_failure', **row('sdk_leak', test=TOP))])
        failed = [(r['index'], r['op'], r['error']) for r in out if r.get('stage') == 'flow' and r['error'] != 'none']
        self.assertEqual(failed, [(3, 'read', 'timeout'), (6, 'payload', 'mismatch')])

    def test_go_identity_boundaries_and_metadata_are_not_interchangeable(self):
        good = invocation([row('setup', 'helper_failed')]); run, line, fail = good
        # Raw (Package,Test) and its one run..fail boundary must both agree with BOTH metadata witnesses.
        fake_join = [dict(e, Package=PKG + '/' + TOP, Test='5/udp') for e in good]
        for events in (fake_join, [run, dict(line, Test=TOP), fail], [run, dict(line, Package='example.invalid'), fail],
                       [run, dict(line, Test=TOP+'/5'), fail], [run, dict(line, Action='pass'), fail],
                       [dict(run, Test=TOP+'/5'), line, fail], [run, line, dict(fail, Test=TOP)],
                       [line, run, fail], [run, fail, line], [run, line], [line, fail], [*good, fail],
                       [*good, *good], [run, line, dict(fail, Action='skip')], [run, line, dict(fail, Action='pass')],
                       [run, dict(line, Time='secret'), fail], [run, dict(line, other=SECRET), fail],
                       [run, line, dict(fail, Elapsed=False)],
                       [run, compact(line).replace('"Test":','"Test":"spoof","Test":'), fail],
                       [run, dict(line, Output=output(row('setup','helper_failed', OTHER))), fail]):
            with self.subTest(events=events): self.assertEqual(self.project(events), [])
        for t in (TOP, TOP+'/5', TOP+'/05/udp', TOP+'/5/UDP', TOP+'/5/udp/child', TOP+'/10/tcp', OTHER):
            with self.subTest(metadata=t): self.assertEqual(self.project(good, status(t)), [])
        for changes in (dict(result='PASS'), dict(exit_code=0), dict(exit_code=True), dict(failed_tests=[]),
                        dict(tests={PKG+'/'+LEAF:'pass'}), dict(tests={}), dict(failed_tests=[PKG+'/'+LEAF]*2)):
            with self.subTest(changes=changes): self.assertEqual(self.project(good, dict(status(LEAF), **changes)), [])

    def test_completeness_and_competing_records_do_not_hide_an_independent_failure(self):
        flows = flow_failure()
        bad = [r for r in flows if r.get('index') != 0]
        bad.insert(5, row('flow', 'deadline', op='read', index=3))  # competes with the real flow 3
        other = [row('setup', 'helper_failed', OTHER)]
        out = self.project(invocation(bad) + invocation(other, OTHER), status(LEAF, OTHER))
        retained = [r for r in out if r['Test'] == LEAF]
        self.assertTrue(retained and all(r['complete'] is False and r['reason'] == 'incomplete_trace' for r in retained))
        flow_indexes = [r['index'] for r in retained if r['stage'] == 'flow']
        self.assertNotIn(3, flow_indexes); self.assertNotIn(0, flow_indexes)
        self.assertTrue(any(r['error'] == 'mismatch' and r['index'] == 6 for r in retained))
        self.assertEqual([r for r in out if r['Test'] == OTHER], [dict(Package=PKG, Test=OTHER, complete=True, **other[0])])
        for incomplete in (flows[::-1], flows[:-1], flows[:10], flows[:-2] + flows[-2:][::-1],
                           [*flows[:-2], row('large'), *flows[-2:]]):
            self.assertFalse(fd.complete(LEAF, incomplete))
        # Compile may fail before cleanup registration, or start may fail afterwards.
        start = [row('setup'),row('start_a','unavailable')]
        self.assertFalse(fd.complete(LEAF, start)); self.assertTrue(fd.complete(LEAF, start+[row('cleanup_a')]))
        self.assertFalse(fd.complete(LEAF, start+[row('cleanup_b')]))
        start[1]['snapshot'].update({k+'_a': -1 for k in ('active', 'sessions', 'upload', 'download')})
        self.assertTrue(fd.complete(LEAF, start)); self.assertFalse(fd.complete(LEAF, start+[row('cleanup_a')]))

    def test_non_flow_phases_and_top_level_are_strict(self):
        all_good = body_success()
        for stage,err,op in (('large','short_write','write'),('close_a','unavailable','none'),
                             ('survivor','eof','read'),('close_b','unavailable','none'),('stats_a','assertion','none'),
                             ('stats_b','assertion','none'),('active','assertion','none'),('redaction','assertion','none')):
            i = [r['stage'] for r in all_good].index(stage)
            rows = all_good[:i] + [row(stage,err,op=op), *cleanups()]
            with self.subTest(stage=stage):
                self.assertEqual(len(self.project(invocation(rows))), len(rows))
                self.assertTrue(fd.complete(LEAF, rows))
        for trace in ([*all_good,*client_cleanups(),row('cleanup_b','unavailable'),row('cleanup_a')],
                      [*all_good,*client_cleanups(),row('cleanup_b'),row('cleanup_a','unavailable')]):
            self.assertTrue(all(r['complete'] for r in self.project(invocation(trace))))
        for sdk in (row('sdk_leak','assertion',TOP), dict(row('sdk_leak',test=TOP), stack_truncated=True)):
            self.assertEqual(fd.observation(TOP,output(sdk)),sdk)
            self.assertIsNone(fd.observation(LEAF,output(sdk)))
        self.assertIsNone(fd.observation(TOP,output(dict(row('sdk_leak',test=TOP), sdk_goroutines=1))))

    def test_rejects_unknown_fields_types_ranges_and_source_format(self):
        r = row('flow','timeout',op='read',index=3); good = output(r)
        self.assertEqual(fd.observation(LEAF,good),r)
        for k, invalid in {'cycle':[True,-1,10], 'transport':['udp\n','tcp'], 'stage':['new'], 'extra':[SECRET],
                           'index':[True,16,-1,'3'], 'op':['net.OpError','write'], 'error':['none','assertion',SECRET],
                           'dst_network':['tcp','UDP'], 'elapsed_us':[True,-1,3600000001,1.0],
                           'failure_unix_ms':[-1,True,253402300800000], 'io_op':['read_full','other']}.items():
            for bad in invalid:
                with self.subTest(k=k,bad=bad): self.assertIsNone(fd.observation(LEAF,output(dict(r, **{k:bad}))))
        for group, cases in {'snapshot':{'sample_point':['cleanup_return'], 'sample_unix_ms':[True,-1], 'goroutines':[1000001],
                                        'sdk_goroutines':[-1],'stack_truncated':[0],'active_a':[False,-2], 'sessions_b':[1000001],
                                        'path':[SECRET]},
                             'cause':{'net_op':['Read',SECRET], 'net_network':['127.0.0.1:9'], 'syscall':['WSARecvFrom',[]],
                                      'net_error':[False,1], 'net_timeout':['true'], 'errno':[True,-1,2**32,'10060'], 'stack':[SECRET]}}.items():
            for k, invalid in cases.items():
                for bad in invalid:
                    v=copy.deepcopy(r); v[group][k]=bad
                    with self.subTest(group=group,k=k,bad=bad): self.assertIsNone(fd.observation(LEAF,output(v)))
        for k in r:
            with self.subTest(missing=k): self.assertIsNone(fd.observation(LEAF,output({s:v for s,v in r.items() if s!=k})))
        for bad in [good.lstrip(), good[:-1], good.replace('\n','\r\n'), good+'second\n',
                    good.replace('observation_test.go','fixture_test.go'), good.replace('.go:273:', '.go:0273:'),
                    good.replace('.go:273:', '.go:٢٧٣:'), good.replace('"op":','"op":"none","op":'),
                    good.replace('{','{ ',1), good.replace('"udp"','"\\u0075dp"',1), good.replace('10060','NaN'),
                    'nested '+good, good[:-1]+' '+SECRET+'\n', SITE+'(' + 'x'*2000 + ')\n']:
            with self.subTest(bad=bad): self.assertIsNone(fd.observation(LEAF,bad))
        close=row('close_b','unavailable')
        for k,bad in [('elapsed_us',-1), ('remaining_before_us',-3600000001),('remaining_after_us',101),
                      ('done_before',True),('done_after',1),('closers_before',1000001),('workers','joined')]:
            with self.subTest(k=k): self.assertIsNone(fd.observation(LEAF,output(dict(close,**{k:bad}))))

    def test_entire_raw_stream_is_scanned_without_decoding_oversized_lines(self):
        good = invocation([row('setup','helper_failed')]); tail = stream(good)
        with self.log.open('wb') as f:
            f.seek((64 << 20) + 1); f.write(b'x' * fd.LINE_BYTES + stream([good[0]]))
            f.write(tail); f.write(b'x'*(fd.LINE_BYTES+1)+stream([good[-1]]))
        out = fd.failure_details(self.log,status(LEAF))
        self.assertEqual(json.loads(out)['error'],'helper_failed')
        with patch.object(fd,'OUTPUT_BYTES',150):
            self.assertEqual(json.loads(fd.failure_details(self.log,status(LEAF))), {'complete':False,'reason':'output_limit'})

    def test_export_manifest_redaction_stage_scope_and_original_command_exit(self):
        private, public = self.root/'private', self.root/'public'
        raw = private/'raw'; evidence.save(private/'runner.json',dict(source={},run={}))
        flows = flow_failure(); events = invocation(flows)
        bad = dict(flows[0],secret=SECRET)
        events[3:3] = [go('output',Output=output(bad)),go('output',Output=SITE+SECRET+'()\n'+SECRET+'.go:88\n'),
                       go('output',Output=SECRET+'()\n'),go('output',Output='    message.go:7: i/o timeout '+SECRET+'\n'),
                       go('output', SECRET, Output='mieru_lifecycle_private '+SECRET+'()\n')]
        payload=stream(events); source=self.root/'fixture-input'; source.write_bytes(payload)
        command=[sys.executable,'-c','import os,sys; sys.stdout.buffer.write(open(os.environ["FIXTURE"],"rb").read()); sys.exit(42)']
        for stage in (*fd.STAGES,'product-smoke'):
            with patch.object(verify.release.evidence,'test_context',return_value={}), \
                 patch.object(verify.release.evidence,'failure_snapshot'), self.assertRaises(verify.release.LoggedFailure) as failed:
                verify.release.run_logged(command,dict(os.environ,FIXTURE=str(source)),raw,stage,timeout=20)
            self.assertEqual(failed.exception.exit_code,EXIT)
        originals={p.name:p.read_bytes() for p in raw.iterdir()}
        evidence.export(private,public,'windows-amd64','unit-test','release')
        self.assertEqual(originals,{p.name:p.read_bytes() for p in raw.iterdir()})
        manifest=json.loads((public/'SHA256_MANIFEST.json').read_bytes())
        self.assertEqual({k for k in manifest['files'] if '.failure-details' in k},
                         {f'commands/{s}.failure-details.jsonl' for s in ('default-test','full-test','race','race-test')})
        for n, entry in manifest['files'].items():
            data=(public/n).read_bytes()
            self.assertEqual(entry,dict(bytes=len(data),sha256=evidence.sha256(data)))
            self.assertNotIn(SECRET.encode(),data,n)
            if n.endswith(('.stdout','.failures.jsonl')):
                self.assertNotIn(b'mieru_lifecycle_',data)
            if n.endswith('.failure-details.jsonl'):
                self.assertEqual([json.loads(line) for line in data.splitlines()],
                                 [dict(Package=PKG,Test=LEAF,complete=False,reason='incomplete_trace',**r) for r in flows])
        self.assertEqual(json.loads((public/'commands/default-test.json').read_bytes())['exit_code'],EXIT)

    def test_failed_identity_needs_its_own_error_and_all_registered_stops(self):
        all_ok = body_success() + cleanups()
        self.assertEqual({(r['complete'], r['reason']) for r in self.project(invocation(all_ok))},
                         {(False, 'no_observed_failure')})
        for i in range(4):
            trace = copy.deepcopy(all_ok)
            trace[-3-i] = row('cleanup_client', 'closed', op='stop', index=i)
            out = self.project(invocation(trace))
            self.assertTrue(out and all(r['complete'] for r in out))
            self.assertEqual([(r['index'],r['op']) for r in out if r['error'] != 'none'], [(i,'stop')])
            self.assertFalse(fd.complete(LEAF, trace[:-3] + trace[-2:]))
            for op in ('store', 'start'):
                early = [*all_ok[:3], row('clients', 'other', op=op, index=i), *client_cleanups(count=i), *all_ok[-2:]]
                self.assertTrue(all(r['complete'] for r in self.project(invocation(early))))
                self.assertFalse(fd.complete(LEAF, [*early[:4], *client_cleanups(count=i+1), *all_ok[-2:]]))
        for op, err in (('none', 'helper_failed'), ('listen_packet', 'other')):
            self.assertTrue(self.project(invocation([row('setup', err, op=op)]))[0]['complete'])
        sdk = self.project(invocation([row('sdk_leak', 'assertion', TOP)], TOP), status(TOP))
        self.assertEqual([(r['Test'], r['complete'], r['error']) for r in sdk], [(TOP,True,'assertion')])

    def test_unverified_times_and_handle_snapshots_do_not_erase_observed_failure(self):
        meta = dict(status(LEAF), started_at=BEGIN, finished_at=AT)
        good = row('setup', 'helper_failed')
        bad_handle = copy.deepcopy(good)
        bad_handle['snapshot'].update(active_a=1, sessions_a=1, upload_a=1, download_a=1)
        self.assertEqual(self.project(invocation([bad_handle]), meta)[0]['reason'], 'incomplete_trace')
        for failure, sample in ((fd.MS_MAX, 0), (0, 1), (FAIL_MS, FAIL_MS-1), (FAIL_MS, fd.MS_MAX)):
            bad = copy.deepcopy(good); bad['failure_unix_ms'] = failure; bad['snapshot']['sample_unix_ms'] = sample
            out = self.project(invocation([bad]), meta)
            self.assertEqual((out[0]['complete'],out[0]['reason'],out[0]['error']), (False,'timing_unverified','helper_failed'))
        for changes in (dict(start_unix_ms=FAIL_MS+1), dict(elapsed_us=4000)):
            trace = body_success()[:21] + [dict(row('close_a','unavailable'), **changes), *cleanups()]
            out = self.project(invocation(trace), meta)
            self.assertTrue(out and all(r.get('reason') == 'timing_unverified' for r in out))
        flows = flow_failure(); flows[7]['failure_unix_ms'] += 2  # later failure need not have later flow index
        self.assertTrue(all(r['complete'] for r in self.project(invocation(flows),meta)))
        flows[7]['snapshot']['upload_b'] += 1
        self.assertFalse(any(r['complete'] for r in self.project(invocation(flows),meta)))
        late_run = invocation([good]); late_run[0]['Time'] = AT
        self.assertTrue(self.project(late_run, meta)[0]['complete'])  # converter buffered run, not syscall time

    def test_malformed_go_lines_and_old_markers_never_fall_back_to_public_text(self):
        sample = row('setup', 'helper_failed'); good = go('output',Output=output(sample))
        for value in (None, [], {}, 9, False):
            self.assertIsNone(fd.obj(value)); self.assertEqual(evidence.safe_event(value),'')
            self.assertEqual(fd.failure_details(self.log,value), b'')
        dup = compact(good).replace('"Test":','"Test":"'+SECRET+'","Test":')
        invalid = [dup.encode(), b'{"x":"\xff"}', compact(good).encode('utf-16'), b'{"x":'+b'['*1500+b']'*1500+b'}',
                   b'{not json} '+SECRET.encode()+b'.go:8: i/o timeout', b'null', b'[]', b'42', b'"string"']
        for data in invalid:
            self.assertEqual(evidence.safe_event(data),'')
        old = go('output',Output=output(sample).replace('mieru_lifecycle_v2','mieru_lifecycle_v1'))
        for malformed in (dict(good, Output=['mieru_lifecycle_private', SECRET], FailedBuild=SECRET),
                          dict(good, Test=TOP+'/'+SECRET, Output=SECRET+'()'),
                          dict(old, Test=SECRET), dict(good, ImportPath=SECRET), dict(good,Time=SECRET)):
            self.assertNotIn(SECRET,evidence.safe_event(compact(malformed)))
        self.log.write_bytes(b'\n'.join(invalid)+b'\n'+stream([go('run'),old,go('fail')]))
        self.assertEqual(fd.failure_details(self.log,status(LEAF)), b'')
        for projected in (evidence.projected_log(self.log), evidence.failure_events(self.log,status(LEAF)),
                          evidence.protocol_observations(self.log)):
            self.assertNotIn(SECRET.encode(),projected); self.assertNotIn(b'mieru_lifecycle_',projected)
        self.assertIsNone(fd.observation([],output(sample)))
        for key, value in (('snapshot',[]), ('snapshot',{'private':SECRET}), ('stage',{}), ('transport',[])):
            self.assertIsNone(fd.observation(LEAF,output(dict(sample,**{key:value}))))

    def test_joiner_and_client_schema_rejects_impossible_fields(self):
        close = row('close_a','unavailable'); self.assertEqual(fd.observation(LEAF,output(close)),close)
        for joiner in ('unproven','sdk_stop','workers_wait'):
            r = copy.deepcopy(close); r['snapshot']['joiner'] = joiner
            self.assertEqual(fd.observation(LEAF,output(r)),r)
        for change in ({'joiner':SECRET}, {'upload_b':False}, {'sessions_b':-1}, {'upload_a':1<<63}, {'stack_truncated':True}):
            r = copy.deepcopy(close); r['snapshot'].update(change)
            self.assertIsNone(fd.observation(LEAF,output(r)))
        for r in (dict(close,end_unix_ms=FAIL_MS+1),dict(close,start_unix_ms=False),dict(close,done_after=True,workers='joined'),
                  row('cleanup_client',op='stop',index=4),row('cleanup_client',op='stop',index=True),
                  row('clients','other',op='stop',index=0),row('clients',op='start',index=0)):
            self.assertIsNone(fd.observation(LEAF,output(r)))

    def test_no_details_for_pass_or_timeout_without_a_real_leaf_failure(self):
        good = invocation([row('setup', 'helper_failed')])
        self.assertEqual(self.project(good, dict(status(LEAF), result='TIMEOUT', exit_code=-9))[0]['error'], 'helper_failed')
        self.assertEqual(self.project(good[:-1], dict(status(LEAF), result='TIMEOUT', exit_code=-9)), [])
        private, public = self.root/'passing', self.root/'exported'
        evidence.save(private/'runner.json', dict(source={}, run={}))
        raw = private/'raw'; raw.mkdir()
        evs = invocation([row('sdk_leak', test=TOP)], TOP, 'pass')
        source = self.root/'pass-fixture'; source.write_bytes(stream(evs))
        cmd = [sys.executable, '-c', 'import os,sys; sys.stdout.buffer.write(open(os.environ["FIXTURE"],"rb").read())']
        with patch.object(verify.release.evidence, 'test_context', return_value={}):
            result = verify.release.run_logged(cmd, dict(os.environ, FIXTURE=str(source)), raw, 'full-test', timeout=20)
        self.assertEqual((result['result'], result['exit_code']), ('PASS', 0))
        evidence.export(private, public, 'windows-amd64', 'unit-test', 'release')
        self.assertFalse(list(public.rglob('*.failure-details.jsonl')))
        self.assertNotIn(fd.PREFIX.encode(), (public/'commands/full-test.stdout').read_bytes())

    def test_actual_publication_manifest_accepts_optional_member_not_failed_command(self):
        private, public = self.root/'private', self.root/'public'; raw=private/'raw'; target='windows-amd64'
        source = dict(commit='a'*40,tree='b'*40)
        run=dict(repository={'full_name':'org/project'},event='push',id=7)
        ref='refs/heads/main'; owner=dict(started_at='2026-11-04T11:59:00Z',completed_at='2026-11-04T12:01:00Z')
        fp=dict(source=source,run=dict(repository='org/project',event_name='push',ref=ref,run_id='7',run_attempt='1',
                job='windows-race',sha=source['commit']),target=target,kind='windows-race',recorded_at=AT,
                runner=dict(label=verify.LABELS[target],runner_arch='X64'))
        evidence.save(private/'runner.json',fp)
        for stage in ('race-test','release-build'):
            s=dict(status(LEAF),started_at=AT,finished_at=AT,command=['go','test'],timeout_seconds=2100,execution={})
            if stage=='release-build': s.update(result='PASS',exit_code=0,failed_tests=[],tests={})
            evidence.save(raw/(stage+'.json'),s)
            (raw/(stage+'.stdout')).write_bytes(stream(invocation([row('setup','helper_failed')])) if stage=='race-test' else b'')
        evidence.export(private,public,target,verify.LABELS[target],'windows-race')
        files={p.relative_to(public).as_posix():p.read_bytes() for p in public.rglob('*') if p.is_file()}
        n='commands/race-test.failure-details.jsonl'; self.assertIn(n,files)
        args=(run,source,target,'windows-race','windows-race',ref,owner)
        verify.manifest(files,*args)
        with self.assertRaisesRegex(RuntimeError,'failed raw native command'): verify.command(files,'race-test',target)
        files[n]+=b'\n'
        with self.assertRaisesRegex(RuntimeError,'manifest bytes'): verify.manifest(files,*args)
