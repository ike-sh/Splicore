"""Offline receipt regressions. Construct only public observations; never run a downloaded program."""
import collections
import copy
import json
from pathlib import Path
import re
import tempfile
import unittest
from unittest.mock import patch

import publication_qualification as q

P = q.release.qualification_policy
ROOT = q.release.ROOT
POLICY = q.parse((ROOT/'distribution/qualification-profile.json').read_bytes())
GATES = q.parse((ROOT/'distribution/feature-gates.json').read_bytes())
HOSTED = dict(hosted=True, policy=POLICY, gates=GATES)
OPTIONAL = 'internal/splicore/engine/native/TestAnyTLSOfficialCompatibility'
SYMLINK = 'internal/splicore/streamtransport/hysteria/' + P.SYMLINK_TEST
LINUX, WINDOWS = 'linux-amd64', 'windows-amd64'  # Historical receipt rejection cases remain.
TAG = '-tags=' + q.release.TAGS
GOVERSION = 'go' + re.search(r'^go (\S+)$', (ROOT/'go.mod').read_text(), re.M)[1]
BUILD = dict(commit='a'*40, version='v0.6.8', build_time='2026-01-01T00:00:00Z', go_version=GOVERSION)


def outcomes(target, stage):
    if stage == 'product-smoke':
        return {P.PREFIX + k: 'pass' for k in P.RUNTIME_CASES}, None
    profile = 'race' if stage.startswith('race') else stage.split('-')[0]
    names = P.required_behaviors(target, profile, **HOSTED)
    if stage == 'race-test':
        names.update(P.RUNTIME_CASES)
    ids = dict.fromkeys(sorted(names), 'pass')
    ids[OPTIONAL] = 'skip'
    if target == WINDOWS:
        for nic in POLICY['windows_optional_nic_ipv6']:
            parent = nic.rsplit('/', 1)[0]
            ids.update({parent+suffix: 'pass' for suffix in ('', '/loopback-ipv4', '/loopback-ipv6', '/nic-ipv4')})
            ids[nic] = 'skip'
    ids = {P.PREFIX + k: v for k, v in ids.items()}
    return ids, P.identity_projection(ids, target, profile, **HOSTED)


def receipt(stage, target, ids=None, policy=None, omitted=0):
    system = target.split('-')[0]
    isolated = system == 'linux' and stage not in ('product-smoke','release-build')
    net = (dict(kind='linux-netns', private=isolated, id=43, kernel_fixtures=isolated,
                loopback_addresses=['127.0.0.1','::1','192.0.2.29','2001:db8::29']) if system == 'linux' else
           dict(kind='windows-host', private=False))
    go = dict(GOARCH='amd64', GOHOSTARCH='amd64', GOOS=system, GOHOSTOS=system, GOAMD64='v1', GOENV='default',
              GOTELEMETRY='local', GOTOOLCHAIN='local', GOFLAGS='-mod=readonly', GOMAXPROCS='4', GOVERSION=GOVERSION,
              CGO_ENABLED='1' if stage.startswith('race') else '0')
    base = 'commands/' + stage
    build = dict(BUILD, target=target)
    row = dict(command=q.go_argv(stage, target, build), result='PASS', exit_code=0, child_pid=31,
               test_counts={}, failed_tests=[], failing_packages=[], execution=dict(network=net, go=go),
               timeout_seconds=None if stage == 'release-build' else 2100)
    files = {base+'.stdout': b'', base+'.stderr': b''}
    if stage.endswith('-test') or stage in ('race', 'product-smoke'):
        if ids is None:
            ids, policy = outcomes(target, stage)
        events, counts = [], collections.Counter()
        for k,v in ids.items():
            package, name = k.split('/Test', 1)
            counts[('subtest_' if '/' in name else 'parent_')+v] += 1
            events.append(json.dumps(dict(Action=v, Package=package, Test='Test'+name)))
        if omitted:
            counts['subtest_pass'] += omitted
        row['test_counts'] = dict(counts)
        if policy is not None:
            row['behavior_policy'] = policy
        files[base+'.test-identities.json'] = q.evidence.json_bytes(dict(omitted=omitted, results=ids))
        files[base+'.stdout'] = ('\n'.join(events)+'\n').encode()
    files[base+'.json'] = q.evidence.json_bytes(row)
    return files


class CommandTests(unittest.TestCase):
    def test_go_timestamp_fraction_and_zone_are_preserved_at_datetime_precision(self):
        for fraction in ('1', '1234', '123456', '1234567', '123456789'):
            with self.subTest(fraction=fraction):
                expected = fraction[:6].ljust(6, '0')
                self.assertEqual(q.timestamp('2026-11-04T12:00:00.' + fraction + 'Z'),
                                 q.timestamp('2026-11-04T13:00:00.' + expected + '+01:00'))
        with self.assertRaisesRegex(RuntimeError, 'missing timestamp zone'):
            q.timestamp('2026-11-04T12:00:00.123456')

    def verify(self, files, stage='full-test', target=LINUX):
        return q.command(files, stage, target, dict(BUILD, target=target))

    def test_all_hosted_go_shapes_and_optional_skips(self):
        for target in q.TARGETS:
            stages = ('default-test', 'full-test', 'race' if target == LINUX else 'race-test', 'product-smoke')
            for stage in stages:
                with self.subTest(target=target, stage=stage):
                    self.verify(receipt(stage, target, omitted=0 if stage == 'product-smoke' else 323), stage, target)
        for stage,target,required in [('default-test', WINDOWS, SYMLINK), ('full-test', LINUX, 'internal/splicore/engine/native/TestSnellV5IPv6UnderlayAndUDP443/false')]:
            ids, pol = outcomes(target,stage)
            self.assertIn(required, pol['required_passed'])
            self.assertEqual(ids[P.PREFIX+required], 'pass')

    def test_managed_wireguard_requires_the_independent_peer_and_ten_live_connections(self):
        package = 'internal/splicore/wireguardendpoint/TestManagedWireGuard'
        for stage in ('full-test', 'race'):
            for leaf in ('IndependentPeer', 'TenLivePeers', 'CommitIsolation', 'ReassignmentAndPolicy',
                         'SettingsRollback', 'SettingsConcurrent', 'EndpointUpdate'):
                ids, pol = outcomes(LINUX, stage)
                name = package + leaf
                self.assertIn(name, pol['required_passed'])
                ids[P.PREFIX + name] = 'skip'
                with self.subTest(stage=stage, name=name), self.assertRaisesRegex(RuntimeError, 'required behaviors'):
                    self.verify(receipt(stage, LINUX, ids, pol), stage, LINUX)

    def test_snell_v5_endpoint_controls_and_healthy_flows_are_mandatory(self):
        base = 'internal/splicore/engine/native/TestSnellV5'
        for stage in ('default-test', 'full-test', 'race'):
            for peer in ('Official_false', 'Official_true'):
                for leaf in (f'SourceEndpointReuse/{peer}', f'NativeAndOfficial/{peer}/127.0.0.1',
                             f'NativeAndOfficial/{peer}/::1'):
                    ids, pol = outcomes(LINUX, stage)
                    name = base + leaf
                    self.assertIn(name, pol['required_passed'])
                    ids[P.PREFIX + name] = 'skip'
                    with self.subTest(stage=stage, name=name), self.assertRaisesRegex(RuntimeError, 'required behaviors'):
                        self.verify(receipt(stage, LINUX, ids, pol), stage, LINUX)

    def test_removed_required_behavior_fails_even_if_all_counts_and_claims_agree(self):
        examples = [('full-test', LINUX, 'internal/splicore/storage/sqlite/TestCommitWitnessFailClosed'),
                    ('default-test', WINDOWS, SYMLINK),
                    ('default-test', WINDOWS, 'internal/splicore/engine/native/TestNativeHysteriaMasqueradeProtectedUnderlay/http6'),
                    ('race', LINUX, 'protocol/vless/encryption/TestPinnedReferenceRawMatrix'),
                    ('race-test', WINDOWS, 'cmd/splicore/TestManagedHTTPProxyProcesses/curl-connect'),
                    ('product-smoke', LINUX, 'cmd/splicore/TestManagedSOCKS5UDPProcesses/independent-rfc1928/ipv6')]
        for stage,target,name in examples:
            ids, pol = outcomes(target,stage)
            del ids[P.PREFIX+name]
            if pol and name in pol['required_passed']:
                pol['required_passed'].remove(name)
            # Hide it in the projection's legitimately nonzero omitted count, too.
            with self.subTest(stage=stage,name=name), self.assertRaisesRegex(RuntimeError,'required behaviors'):
                self.verify(receipt(stage,target,ids,pol,omitted=1),stage,target)

    def test_wrong_or_duplicate_reasons_and_required_selection(self):
        for mutation in ('reason','omit skip','duplicate skip','required subset','extra required','fake reason'):
            ids, pol = outcomes(LINUX,'full-test')
            if mutation == 'reason': pol['not_executed'][0]['reason'] = 'optional on this host'
            if mutation == 'omit skip': pol['not_executed'] = []
            if mutation == 'duplicate skip': pol['not_executed'] *= 2
            if mutation == 'required subset': pol['required_passed'].pop()
            if mutation == 'extra required': pol['required_passed'].append(OPTIONAL)
            if mutation == 'fake reason':
                ids[P.PREFIX+'protocol/test/TestUnknown'] = 'skip'
                pol['not_executed'].append(dict(test='protocol/test/TestUnknown', reason=POLICY['optional_campaigns'][OPTIONAL]))
            with self.subTest(mutation=mutation), self.assertRaisesRegex(RuntimeError,'selection|Unexpected skipped'):
                self.verify(receipt('full-test',LINUX,ids,pol))

    def test_required_skip_and_cross_profile_or_package_results_are_rejected(self):
        ids, pol = outcomes(LINUX, 'full-test')
        name = 'internal/splicore/storage/sqlite/TestCommitWitnessLegacyLifecycle'
        ids[P.PREFIX + name] = 'skip'
        pol['required_passed'].remove(name)
        pol['not_executed'].append(dict(test=name, reason=POLICY['optional_campaigns'][OPTIONAL]))
        with self.assertRaisesRegex(RuntimeError, 'required behaviors'):
            self.verify(receipt('full-test', LINUX, ids, pol))

        name = next(iter(POLICY['default_only']))
        ids, pol = outcomes(LINUX, 'full-test')
        ids[P.PREFIX + name] = 'skip'
        pol['not_executed'].append(dict(test=name, reason=POLICY['default_only'][name]))
        with self.assertRaisesRegex(RuntimeError, 'Unexpected skipped|required behaviors'):
            self.verify(receipt('full-test', LINUX, ids, pol))

        ids, pol = outcomes(LINUX, 'race')
        ids[P.PREFIX + P.RUNTIME_CASES[0]] = 'pass'
        with self.assertRaisesRegex(RuntimeError, 'outside Linux Race package set'):
            self.verify(receipt('race', LINUX, ids, pol), 'race', LINUX)

    def test_windows_ipv6_limitation_is_not_missing_loopback_evidence(self):
        ids, pol = outcomes(WINDOWS,'full-test')
        nic = POLICY['windows_optional_nic_ipv6'][0]
        for suffix in ('nic-ipv6','loopback-ipv6','nic-ipv4'):
            altered = ids.copy(); altered.pop(P.PREFIX+nic.rsplit('/',1)[0]+'/'+suffix)
            reported = copy.deepcopy(pol)
            if suffix == 'nic-ipv6': reported['not_executed'] = [r for r in reported['not_executed'] if r['test'] != nic]
            with self.subTest(suffix=suffix), self.assertRaisesRegex(RuntimeError,'address-family'):
                self.verify(receipt('full-test',WINDOWS,altered,reported),'full-test',WINDOWS)

    def test_private_windows_real_event_requirement_survives_refactor(self):
        ids, expected = outcomes(WINDOWS,'default-test')
        with patch.dict('os.environ', GITHUB_ACTIONS='true'), tempfile.TemporaryDirectory() as d:
            with self.assertRaisesRegex(RuntimeError,'Missing Windows file and underlay event log'):
                P.validate(ROOT, dict(tests=ids), WINDOWS, 'default')
            events = []
            for pkg,names in POLICY['windows_file_underlay'].items():
                events.append(dict(Package=P.PREFIX+pkg,Action='pass'))
                for n in names:
                    events.extend(dict(Package=P.PREFIX+pkg,Test=n,Action=a) for a in ('run','pass'))
                    if n == P.SYMLINK_TEST:
                        events.extend(dict(Package=P.PREFIX+pkg,Test=n,Action='output',Output=o) for o in sorted(P.SYMLINK_PROOFS))
            log = Path(d)/'events.jsonl'
            log.write_text('\n'.join(map(json.dumps,events)))
            self.assertEqual(P.validate(ROOT,dict(tests=ids),WINDOWS,'default',log),expected)
            log.write_text('\n'.join(json.dumps(ev) for ev in events if ev.get('Output') != 'real file symlink cleanup completed'))
            with self.assertRaisesRegex(RuntimeError, 'Missing Windows symlink evidence'):
                P.validate(ROOT,dict(tests=ids),WINDOWS,'default',log)
        # The public verifier requires the native identities, NOT imaginary unredacted markers.
        with patch.dict('os.environ', GITHUB_ACTIONS=''):
            self.verify(receipt('default-test',WINDOWS,ids,expected),'default-test',WINDOWS)

    def test_reject_weakened_argv_and_non_native_context(self):
        replacements = [ ('default-build',LINUX,'./...', './cmd/splicore'), ('full-vet',WINDOWS,TAG,'-tags=with_quic'),
                         ('default-test',WINDOWS,'-p=1','-p=2'), ('full-test',LINUX,'-count=1','-run=TestA'),
                         ('race',LINUX,'./protocol/...','./protocol/vless'), ('race-test',WINDOWS,'./...','./protocol/...'),
                         ('product-smoke',WINDOWS,'-timeout=90s','-timeout=1s'),
                         ('release-build',WINDOWS,'${RELEASE_OUTPUT}/splicore.exe','${RELEASE_OUTPUT}/other.exe'),
                         ('release-build',LINUX,'-ldflags='+q.release.flags(BUILD),'-ldflags=-s') ]
        for stage,target,before,after in replacements:
            files = receipt(stage,target); key = 'commands/'+stage+'.json'; row = q.parse(files[key]); cmd = row['command']
            cmd[cmd.index(before)] = after; files[key] = q.evidence.json_bytes(row)
            with self.subTest(stage=stage,target=target,before=before), self.assertRaisesRegex(RuntimeError,'argv'):
                self.verify(files,stage,target)
        for k,v in [('GOOS','windows'),('CGO_ENABLED','1'),('GOFLAGS','-run=none'),('GOARCH','arm64'),
                    ('GOTOOLCHAIN','auto'),('GOMAXPROCS',4),('GOTELEMETRY','on')]:
            files = receipt('default-vet',LINUX); key='commands/default-vet.json'; row=q.parse(files[key]); row['execution']['go'][k]=v
            files[key]=q.evidence.json_bytes(row)
            with self.subTest(k=k), self.assertRaisesRegex(RuntimeError,'native Go context'):
                self.verify(files,'default-vet',LINUX)
        files = receipt('full-build',LINUX); key='commands/full-build.json'; row=q.parse(files[key]); row['execution']['network']['private']=False
        files[key]=q.evidence.json_bytes(row)
        with self.assertRaisesRegex(RuntimeError,'namespace'):
            self.verify(files,'full-build',LINUX)

    def test_raw_failure_or_contradictory_index_and_typed_count(self):
        files = receipt('full-test',LINUX); key = 'commands/full-test.stdout'; lines = files[key].splitlines()
        ev=json.loads(lines[0]); ev['Action']='skip'; files[key]=b'\n'.join([json.dumps(ev).encode(),*lines[1:]])
        with self.assertRaisesRegex(RuntimeError,'contradicts identity'): self.verify(files)
        files[key] = b'{"Action":"fail"}\n'+files[key]
        with self.assertRaisesRegex(RuntimeError,'failure in projected'): self.verify(files)
        files=receipt('full-test',LINUX); key='commands/full-test.json'; row=q.parse(files[key]); row['test_counts']['parent_skip']=True
        files[key]=q.evidence.json_bytes(row)
        with self.assertRaisesRegex(RuntimeError,'reconcile'): self.verify(files)


class SnellTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        fixture=q.import_module('qualification.snell-interop'); cls.source={'commit':BUILD['commit']}; cls.binary='f'*64
        cls.argv=['python','snell-interop.py','--splicore','/fixture/build/release/linux-amd64/splicore',
                  '--expected-splicore-commit',cls.source['commit'],'--expect-splicore-sha256',cls.binary,'--include-reverse','--lifecycle',
                  '--mihomo','/tmp/splicore-private/reference/mihomo','--sing-box','/tmp/splicore-private/reference/sing-box',
                  '--out','/tmp/splicore-private/raw/snell-interop-matrix']
        cls.lock=q.parse((ROOT/'scripts/dev/snell-reference.json').read_bytes())
        cls.fp=dict(reference={k.replace('-','_'):dict(version=v['tag'], **q.select(v['assets'][LINUX],'archive_sha256 binary_sha256')) for k,v in cls.lock.items()})
        cases, trials, lifecycle = {}, [], []
        for c in fixture.B.MATRIX:
            case = fixture.B.ident(c); forward = c[2] == fixture.SP
            phases = fixture.STAGES if forward else fixture.REVERSE_STAGES
            cases[case]=dict(PASS=6*len(phases), FAIL=0, NOT_EXECUTED=0, checks_pass=True)
            def event(phase,kind,**fields):
                lifecycle.append(dict(case=case,phase=phase,kind=kind,**fields))
            cleanup = dict(started=True,already_exited=False,returncode=0,graceful_cli_exit=0,rebound=True,pass_check=True)
            if forward: event('setup','setup_complete',step='backend_ready')
            for ph in phases:
                if ph == 'restart-correct':
                    event(ph,'core_cleanup',**cleanup)
                    for s in ('restore_start','restore_listener','restore_export'): event(ph,'checkpoint',step=s)
                if forward: event(ph,'binding_stats',idle=True,binding_delta_pass=True)
                for transport,address,_ in fixture.B.TRIALS:
                    k=f'{case}/{ph}/{transport}/{address}'.encode(); reply=q.sha(b'reply'+k)
                    row=dict(case=case,phase=ph,transport=transport,address_kind=address,outcome='PASS',target_threads_joined=True,
                             processes_alive=True,request_sha256=q.sha(k),expected_reply_sha256=reply,target_ingress=0)
                    if ph not in ('manual-wrong','rotation-old','native-wrong'):
                        row.update(response_bytes=59,target_ingress=1,response_sha256=reply)
                    trials.append(row)
            if forward: event('final','core_cleanup',**cleanup)
        cls.matrix=dict(schema=1, passed=True, cases=cases,trials=trials,lifecycle=lifecycle)

    def verify(self,m,argv=None):
        row=dict(command=self.argv if argv is None else argv,exit_code=0)
        files={'commands/snell-interop.json':q.evidence.json_bytes(row),'snell-interop-matrix.json':q.evidence.json_bytes(m)}
        return q.snell(files,row,self.source,self.binary,LINUX,self.fp,self.lock)

    def test_complete_matrix_and_exact_command(self):
        result=self.verify(self.matrix)
        self.assertEqual((result['passed'],result['matching_replies'],result['zero_ingress_no_reply']),(252,144,108))
        for arg,val in [('--lifecycle','--list'),('snell-interop.py','other.py'),(self.binary,'0'*64),
                        (self.argv[11], '/tmp/other/mihomo')]:
            cmd=list(self.argv); cmd[cmd.index(arg)]=val
            with self.subTest(arg=arg), self.assertRaisesRegex(RuntimeError,'Snell'): self.verify(self.matrix,cmd)

    def test_each_trial_has_distinct_payload_and_exact_response_shape(self):
        for mutation in ('request', 'reply', 'ingress', 'length', 'unexpected response field'):
            with self.subTest(mutation=mutation):
                matrix = copy.deepcopy(self.matrix)
                first, second = matrix['trials'][:2]
                if mutation == 'request': second['request_sha256'] = first['request_sha256']
                if mutation == 'reply': second['expected_reply_sha256'] = second['response_sha256'] = first['expected_reply_sha256']
                if mutation == 'ingress': first['target_ingress'] = 2
                if mutation == 'length': first['response_bytes'] = 58
                if mutation == 'unexpected response field': next(x for x in matrix['trials'] if x['target_ingress'] == 0)['response_bytes'] = 0
                with self.assertRaisesRegex(RuntimeError, 'Snell|wrong/old'):
                    self.verify(matrix)

    def test_passing_case_flags_do_not_mask_missing_lifecycle_or_trial(self):
        for defect in ('setup','stats','checkpoint','cleanup','forced stop','duplicated trial','negative reply','reply hash','skip','extra error'):
            m=copy.deepcopy(self.matrix); life=m['lifecycle']; trials=m['trials']
            if defect == 'setup': life.pop(0)
            if defect == 'stats': life[1]['binding_delta_pass']=False
            if defect == 'checkpoint': life[5]=copy.deepcopy(life[4])
            if defect == 'cleanup': life[3]['returncode']=False
            if defect == 'forced stop': life[-1]['kill']=True
            if defect == 'duplicated trial': trials[1]=trials[0]
            if defect == 'negative reply': trials[6]['target_ingress']=1
            if defect == 'reply hash': trials[0]['response_sha256']='0'*64
            if defect == 'skip': trials[0]['outcome']='NOT_EXECUTED'
            if defect == 'extra error': life.append(dict(case=trials[-1]['case'],phase='final',kind='cleanup_error'))
            with self.subTest(defect=defect), self.assertRaisesRegex(RuntimeError,'Snell|wrong/old'): self.verify(m)


if __name__ == '__main__':
    unittest.main()
