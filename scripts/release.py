#!/usr/bin/env python3
"""Build, qualify and verify official archives using only Python/Go/Git.

Publishing is owned by the separate reviewed manual workflow, not this script.
"""
import argparse
import collections
import ctypes
import datetime
import gzip
import hashlib
import io
import json
import os
from pathlib import Path, PurePosixPath
import platform
import re
import shutil
import stat
import struct
import subprocess
import sys
import tarfile
import tempfile
import zipfile

sys.dont_write_bytecode = True
from dev import qualification_policy, local_paths
from qualification import evidence

ROOT = Path(__file__).resolve().parents[1]
TAGS = "with_quic,with_utls,with_gvisor"
TARGETS = ("linux-amd64",)
PLATFORM_POLICY = "LINUX_AMD64_ONLY"
VP = "github.com/ike-sh/Splicore/internal/splicore/version"


def require(condition, message):
    if not condition:
        raise RuntimeError(message)


def command(args, **kwargs):
    return subprocess.check_output(args, cwd=ROOT, text=True, **kwargs).strip()


def digest(data):
    return hashlib.sha256(data).hexdigest()


def safe_name(name):
    return (bool(name) and not PurePosixPath(name).is_absolute()
            and all(part not in ("", ".", "..") for part in name.split("/"))
            and not any(char in name for char in "\\:\x00\r\n"))


def save(path, value):
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(value, indent=2, sort_keys=True) + "\n", encoding="utf-8")


def identity():
    import runpy
    # Source presence complements the native regression/interop release gates.
    runpy.run_path(str(ROOT / 'scripts/dev/check-features.py'))['check'](ROOT, verbose=False)
    version = (ROOT / "distribution/RELEASE_VERSION").read_text().strip()
    require(re.fullmatch(r"v0\.[1-9][0-9]*\.[0-9]+", version), "invalid pre-1.0 release version")
    require(not command(["git", "status", "--porcelain"]), "release source must be clean")
    commit = command(["git", "rev-parse", "HEAD"])
    epoch = int(command(["git", "show", "-s", "--format=%ct", "HEAD"]))
    return dict(version=version, commit=commit, tree=command(["git", "rev-parse", "HEAD^{tree}"]),
                epoch=epoch, build_time=datetime.datetime.fromtimestamp(epoch, datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
                build_tags=TAGS, cgo_enabled=0)


def native_target():
    if os.name == "nt":
        # SYSTEM_INFO starts with the native processor architecture WORD.
        system_info = (ctypes.c_uint64 * 6)()
        ctypes.windll.kernel32.GetNativeSystemInfo(ctypes.byref(system_info))
        return "windows-amd64" if system_info[0] & 0xffff == 9 else None
    if platform.system() == "Linux" and platform.machine().casefold() in ("x86_64", "amd64"):
        return "linux-amd64"
    return None


def goenv(target, cgo="0"):
    system, arch = target.split("-")
    env = os.environ.copy()
    local_tmp = str(local_paths.temporary(ROOT))
    env.update(TMPDIR=local_tmp, GOTMPDIR=local_tmp, TMP=local_tmp, TEMP=local_tmp)
    env.update(GOENV="off", GOTOOLCHAIN="local", GOTELEMETRY="off", GOFLAGS="-mod=readonly",
               GOOS=system, GOARCH=arch, CGO_ENABLED=cgo)
    for key in ("NOTIFY_SOCKET", "LISTEN_PID", "LISTEN_FDS", "LISTEN_FDNAMES", "WATCHDOG_PID", "WATCHDOG_USEC"):
        env.pop(key, None)
    return env


def flags(meta):
    return " ".join(f"-X={VP}.{key}={value}" for key, value in {
        "ProductVersion": meta["version"], "Commit": meta["commit"], "Dirty": "false",
        "BuildTime": meta["build_time"], "BuildTags": TAGS}.items())


def binary_format(data, target):
    # Retain historical Windows format inspection without admitting a new asset.
    require(target in (*TARGETS, "windows-amd64"), "unsupported binary format target")
    system, arch = target.split("-")
    if system == "linux":
        require(data[:6] == b"\x7fELF\x02\x01", "expected little-endian ELF64")
        require(struct.unpack_from("<H", data, 18)[0] == 62, "ELF architecture mismatch")
        offset = struct.unpack_from("<Q", data, 32)[0]
        size, count = struct.unpack_from("<HH", data, 54)
        types = [struct.unpack_from("<I", data, offset + n * size)[0] for n in range(count)]
        require(2 not in types and 3 not in types, "ELF has dynamic section/interpreter")
        return dict(format="ELF64", architecture=arch, interpreter=False, dynamic_section=False)
    require(data[:2] == b"MZ", "expected Windows PE")
    off = struct.unpack_from("<I", data, 0x3c)[0]
    require(data[off:off + 4] == b"PE\0\0", "invalid PE signature")
    coff = off + 4
    machine, count = struct.unpack_from("<HH", data, coff)
    require(machine == 0x8664, "PE architecture mismatch")
    optsize = struct.unpack_from("<H", data, coff + 16)[0]
    opt = coff + 20
    require(struct.unpack_from("<H", data, opt)[0] == 0x20b, "expected PE32+")
    rva = struct.unpack_from("<I", data, opt + 112 + 8)[0]
    sections = [struct.unpack_from("<IIII", data, opt + optsize + i * 40 + 8) for i in range(count)]

    def at(value):
        for virtual_size, address, raw_size, pointer in sections:
            if address <= value < address + max(virtual_size, raw_size):
                return pointer + value - address
        raise RuntimeError("invalid PE RVA")

    imports = []
    if rva:
        pos = at(rva)
        while any(data[pos:pos + 20]):
            name = at(struct.unpack_from("<I", data, pos + 12)[0])
            imports.append(data[name:data.index(b"\0", name)].decode().lower())
            pos += 20
    require(set(imports) <= {"kernel32.dll"}, "unexpected PE static DLL import")
    return dict(format="PE32+", architecture=arch, static_imports=imports,
                optional_driver="Windows TUN requires external Wintun; not bundled or qualified")


def native_identity(binary, meta, target):
    value = json.loads(command([str(binary), "version", "--json"]))
    for key in ("version", "commit", "build_time", "build_tags"):
        require(value[key] == meta[key], f"native version mismatch: {key}")
    require(value["cgo_enabled"] == "0" and not value["dirty"] and value["platform"] == target.replace("-", "/"), "native build metadata mismatch")
    require("splicore run" in command([str(binary), "help"]), "offline help missing")
    return value


def build(out, target, evidence_dir=None):
    require(target in TARGETS and target == native_target(), "release build requires a supported native host")
    meta = identity()
    env = goenv(target)
    goversion = command(["go", "env", "GOVERSION"], env=env)
    match = re.fullmatch(r"go(\d+)\.(\d+)\.(\d+)", goversion)
    require(match and tuple(map(int, match.groups())) >= (1, 26, 3), "Go >=1.26.3 required")
    binary = out / target / ("splicore.exe" if target.startswith("windows") else "splicore")
    binary.parent.mkdir(parents=True, exist_ok=True)
    build_tmp = local_paths.directory(ROOT, local_paths.temporary(ROOT) / "release-build")
    env.update(GOTMPDIR=str(build_tmp), TMPDIR=str(build_tmp), TMP=str(build_tmp), TEMP=str(build_tmp))
    if target.startswith("windows") and os.name == "nt":
        env.update(TEMP=str(build_tmp), TMP=str(build_tmp))
    require(not binary.exists(), "refusing to replace a release build")
    def build_command(args, stage):
        if evidence_dir is None:
            subprocess.run(args, cwd=ROOT, env=env, check=True)
        else:
            run_logged(args, env, evidence_dir, stage, timeout=None, outside_checkout=False)

    build_command(["go", "build", "-mod=readonly", "-trimpath", "-tags=" + TAGS,
                   "-ldflags=" + flags(meta), "-o", str(binary), "./cmd/splicore"], "release-build")
    info = command(["go", "version", "-m", str(binary)], env=env)
    require("CGO_ENABLED=0" in info and "-tags=" + TAGS in info, "missing build settings")
    require("GOOS=" + target.split("-")[0] in info and "GOARCH=" + target.split("-")[1] in info, "build settings target mismatch")
    if "vcs.revision=" in info:
        require("vcs.revision=" + meta["commit"] in info and "vcs.modified=false" in info, "VCS mismatch")
    data = binary.read_bytes()
    meta.update(target=target, go_version=goversion, binary_sha256=digest(data), bytes=len(data),
                binary_format=binary_format(data, target), automatic_vcs_metadata="vcs.revision=" in info)
    (out / target / "go-build-info.txt").write_text(info + "\n", encoding="utf-8")
    meta["native_version"] = native_identity(binary, meta, target)
    save(out / target / "build.json", meta)
    print(json.dumps(meta), flush=True)


class LoggedFailure(RuntimeError):
    def __init__(self, name, status):
        super().__init__(f"{name}: {status['result']}; original stdout/stderr retained")
        code = status['exit_code']
        self.exit_code = (124 if status['result'] == 'TIMEOUT' else 127 if code is None
                          else 128 - code if code < 0 else code)


def create_stage_file(path, data):
    """Create one new stage evidence leaf, never open an existing entry for writing."""
    created = False
    try:
        with path.open('xb') as stream:
            created = True
            stream.write(data)
    except FileExistsError as error:
        raise RuntimeError(f'refusing existing stage evidence: {path.name}') from error
    except OSError as error:
        if created:
            path.unlink(missing_ok=True)
        raise RuntimeError(f'could not create stage evidence: {path.name}') from error


def stage_entry(path, *, directory=False):
    info = path.lstat()
    check_type = stat.S_ISDIR if directory else stat.S_ISREG
    require(check_type(info.st_mode) and info.st_ino != 0 and
            not (getattr(info, 'st_file_attributes', 0) & stat.FILE_ATTRIBUTE_REPARSE_POINT) and
            (directory or info.st_nlink == 1), f'unsafe stage evidence entry: {path.name}')
    key = (info.st_dev, info.st_ino)
    return key if directory else key + (info.st_size, info.st_mtime_ns, info.st_ctime_ns)


class StageResult(dict):
    """In-memory ownership of the metadata leaf; JSON gets only the original fields.

    The evidence directory and its ancestors must be controlled by the runner.
    Rechecks detect unexpected state, not arbitrary concurrent parent replacement.
    Exclusive creation and replacement do not follow a destination leaf alias.
    """
    def __init__(self, directory, name, outside_checkout, **fields):
        super().__init__(fields)
        self.directory = qualification_evidence_path(directory) if outside_checkout else directory.resolve()
        self.directory.mkdir(mode=0o700, parents=True, exist_ok=True)
        self._directory_key = stage_entry(self.directory, directory=True)
        self._outside_checkout = outside_checkout
        self.path = self.directory / (name + '.json')
        self.failure_path = self.directory / (name + '.failure.json')
        self._record_key = None
        # Reject stale metadata before launching the child; the actual create
        # below also uses O_EXCL, so a successful check is not write permission.
        try:
            self.path.lstat()
        except FileNotFoundError:
            pass
        else:
            raise RuntimeError(f'refusing existing stage evidence: {self.path.name}')

    def _check_directory(self):
        require(self.directory.resolve(strict=True) == self.directory and
                stage_entry(self.directory, directory=True) == self._directory_key,
                'stage evidence directory changed')
        if self._outside_checkout:
            qualification_evidence_path(self.directory)

    def _json_bytes(self):
        # Keep the raw stage JSON's pre-existing text-mode newline convention.
        return evidence.json_bytes(self).replace(b'\n', os.linesep.encode('ascii'))

    def write_initial(self):
        self._check_directory()
        create_stage_file(self.path, self._json_bytes())
        self._record_key = stage_entry(self.path)

    def _check_record(self):
        self._check_directory()
        require(self._record_key is not None and stage_entry(self.path) == self._record_key,
                'stage metadata no longer belongs to this run')

    def write_update(self):
        scratch = None
        try:
            self._check_record()
            with tempfile.NamedTemporaryFile(mode='wb', dir=self.directory, prefix='.stage-', suffix='.tmp', delete=False) as stream:
                scratch = Path(stream.name)
                stream.write(self._json_bytes())
            self._check_record()
            # Replace the directory entry itself; never resolve/open the destination.
            os.replace(scratch, self.path)
            self._record_key = stage_entry(self.path)
        except OSError as error:
            raise RuntimeError(f'could not update stage metadata: {self.path.name}') from error
        finally:
            if scratch is not None:
                scratch.unlink(missing_ok=True)

    def capture_failure(self, env):
        def write(path, value):
            self._check_directory()
            create_stage_file(path, evidence.json_bytes(value))
        evidence.failure_snapshot(self.failure_path, env, writer=write)


def run_logged(args, env, directory, name, timeout=2100, *, outside_checkout=True):
    require(re.fullmatch(r'[a-z0-9_-]+', name) is not None, 'invalid evidence stage name')
    status = StageResult(directory, name, outside_checkout, command=args, started_at=evidence.timestamp(),
                         timeout_seconds=timeout, exit_code=None, result='FAIL')
    try:
        status['execution'] = evidence.test_context(env)
    except (OSError, ValueError):
        status['execution'] = {'status': 'UNAVAILABLE'}
    directory = status.directory
    stdout_path = directory / (name + ".stdout")
    with stdout_path.open("xb") as stdout, (directory / (name + ".stderr")).open("xb") as stderr:
        try:
            with subprocess.Popen(args, cwd=ROOT, env=env, stdout=stdout, stderr=stderr) as process:
                status['child_pid'] = process.pid
                try:
                    status['exit_code'] = process.wait(timeout=timeout)
                    if status['exit_code'] == 0:
                        status['result'] = 'PASS'
                except subprocess.TimeoutExpired:
                    process.kill()
                    status.update(exit_code=process.wait(), result="TIMEOUT")
        except OSError as error:
            stderr.write((str(error) + "\n").encode("utf-8"))
    status['finished_at'] = evidence.timestamp()
    tests, counts = {}, collections.Counter()
    failed_tests, failing_packages = set(), set()
    with stdout_path.open('rb') as stdout:
        for line in stdout:
            if not line.startswith(b'{'):
                continue
            try:
                event = json.loads(line)
            except ValueError:
                continue
            if not isinstance(event, dict) or 'Package' not in event:
                continue
            action, test = event.get('Action'), event.get('Test')
            if test and action in ('pass', 'fail', 'skip'):
                identity = event['Package'] + '/' + test
                tests[identity] = action
                counts[('subtest_' if '/' in test else 'parent_') + action] += 1
                if action == 'fail':
                    failed_tests.add(identity)
            elif action == 'fail':
                failing_packages.add(event['Package'])
    status.update(test_counts=dict(counts), tests=tests, failed_tests=sorted(failed_tests),
                  failing_packages=sorted(failing_packages))
    try:
        status.write_initial()
    except (OSError, RuntimeError) as error:
        if status['result'] == 'PASS':
            raise
        print(f'Stage metadata unavailable: {error}', file=sys.stderr, flush=True)
        status.capture_failure(env)
        raise LoggedFailure(name, status) from error
    print(name, json.dumps({k: status[k] for k in ("result", "exit_code", "test_counts")}), flush=True)
    if status['result'] != 'PASS':
        status.capture_failure(env)
        raise LoggedFailure(name, status)
    return status


def require_runtime_tests(result):
    required = [qualification_policy.PREFIX + case for case in qualification_policy.RUNTIME_CASES]
    missing = [name for name in required if result['tests'].get(name) != 'pass']
    require(not missing, 'Missing/failed/skipped required behaviors: ' + ', '.join(missing))


def record_policy_failure(result, env):
    result.capture_failure(env)
    try:
        result.write_update()
    except (OSError, RuntimeError) as error:
        # A secondary evidence-write failure must not replace the policy error.
        print(f'Stage metadata unavailable: {error}', file=sys.stderr, flush=True)


def check_behavior(result, directory, stage, target, profile, process_leaves=False):
    require(isinstance(result, StageResult) and result.path == directory.resolve() / (stage + '.json'),
            'stage metadata does not belong to this run')
    try:
        result["behavior_policy"] = qualification_policy.validate(ROOT, result, target, profile, directory / (stage + '.stdout'))
        if process_leaves:
            require_runtime_tests(result)
    except RuntimeError as error:
        result['policy_result'] = 'FAIL'
        result['policy_error'] = str(error)
        result['policy_failed_tests'] = str(error).partition(': ')[2].split(', ')
        record_policy_failure(result, goenv(target))
        raise
    else:
        result.write_update()


def qualify_snell(binary, meta, target, env, directory):
    locks = json.loads((ROOT / 'scripts/dev/snell-reference.json').read_bytes())
    args = [sys.executable, str(ROOT / 'scripts/qualification/snell-interop.py'),
            '--splicore', str(binary), '--expected-splicore-commit', meta['commit'],
            '--expect-splicore-sha256', meta['binary_sha256'], '--include-reverse', '--lifecycle']
    for name, lock in locks.items():
        key = 'SPLICORE_SNELL_' + name.upper().replace('-', '_') + '_REFERENCE'
        peer = Path(env.get(key, ''))
        require(peer.is_absolute() and peer.is_file(), 'Snell qualification requires the fixed peer ' + key)
        require(digest(peer.read_bytes()) == lock['assets'][target]['binary_sha256'], 'Snell peer binary digest mismatch: ' + name)
        args.extend(['--' + name, str(peer)])
    matrix = (directory / 'snell-interop-matrix').resolve()
    stage = run_logged(args + ['--out', str(matrix)], env, directory, 'snell-interop')
    result = json.loads((matrix / 'summary.json').read_bytes())
    cases = result.get('cases', {})
    require(result.get('passed') is True and result.get('expected_trials') == 252
            and result.get('total') == {'PASS': 252, 'FAIL': 0, 'NOT_EXECUTED': 0}
            and len(cases) == 12 and all(v.get('checks_pass') is True for v in cases.values()),
            'Snell qualification requires all peer payload, auth, export and lifecycle gates')
    return stage


def excluded_local_evidence(path, root):
    local = root / '.local'
    if local not in path.parents:
        return False
    require(local.is_dir() and local.resolve() == local, "local evidence root must not be an alias")
    ignored = subprocess.run(['git', 'check-ignore', '--quiet', '--', str(path)], cwd=root,
                             stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, check=False)
    tracked = subprocess.check_output(['git', 'ls-files', '--', '.local'], cwd=root, text=True).strip()
    require(ignored.returncode == 0 and not tracked,
            "local evidence must be Git-excluded and contain no tracked files")
    return True


def qualification_evidence_path(path):
    try:
        local_paths.no_aliases(path.absolute())
        path = path.resolve()
    except (OSError, RuntimeError) as error:
        raise RuntimeError("qualification evidence must be outside a source checkout or in unaliased .local/; cannot resolve path") from error
    root = ROOT.resolve()
    if excluded_local_evidence(path, root):
        return path
    # A filesystem anchor may have an unrelated .git marker (e.g. the WSL
    # image root). Treat it as a project checkout only with a source marker,
    # as in the standalone Snell guard. Non-anchor Git roots are all excluded.
    require(path != root and root not in path.parents and not any(
        (parent / ".git").exists() and (parent != Path(parent.anchor) or (parent / "go.mod").is_file())
        and not (parent == Path(__file__).resolve().parents[1] and excluded_local_evidence(path, parent))
        for parent in (path, *path.parents)
    ), "qualification evidence must be outside a source checkout; use --evidence-dir")
    return path


def evidence_output(path):
    """Limit command-line evidence to private local space or hosted runner temp."""
    return local_paths.output_path(ROOT, qualification_evidence_path(path), ci_temp=True)


def qualification_evidence_directory(evidence_dir, target):
    if evidence_dir is None:
        local = ROOT.resolve() / '.local'
        local.mkdir(mode=0o700, exist_ok=True)
        require(local.resolve() == local and not local.is_symlink(), "local evidence root must not be an alias")
        parent = qualification_evidence_path(local / 'evidence')
        parent.mkdir(mode=0o700, exist_ok=True)
        # Retain the private directory even on failure. Unlike runtime scratch,
        # the matrix, raw stage logs and persistence evidence are deliverables.
        return Path(tempfile.mkdtemp(prefix=f"splicore-qualification-{target}-", dir=parent))
    directory = qualification_evidence_path(evidence_dir)
    for name in ("snell-interop-matrix", "persistence"):
        child = directory / name
        require(qualification_evidence_path(child) == child,
                "qualification evidence subdirectories must not be aliases")
    directory.mkdir(mode=0o700, parents=True, exist_ok=True)
    return directory


def qualify(out, target, evidence_dir=None):
    require(target == native_target(), "qualification must run natively")
    for name in ("SPLICORE_VLESS_ENCRYPTION_REFERENCE", "SPLICORE_XHTTP_H3_REFERENCE", "SPLICORE_PHASE34_WG_REFERENCE", "SPLICORE_PHASE34_XRAY_REFERENCE"):
        require(Path(os.environ.get(name, "")).is_file(), "qualification requires pinned independent peers; use scripts/dev/fetch-restoration-references.py: " + name)
    require(not target.startswith("linux") or os.environ.get("SPLICORE_PRIVATE_NETNS") == "1", "Linux qualification requires scripts/dev/isolated-linux.py")
    meta = json.loads((out / target / "build.json").read_text())
    require(meta["commit"] == identity()["commit"], "qualification source differs from build")
    binary = out / target / ("splicore.exe" if target.startswith("windows") else "splicore")
    require(digest(binary.read_bytes()) == meta["binary_sha256"], "qualification binary changed")
    directory = qualification_evidence_directory(evidence_dir, target)
    print(f"Qualification evidence directory: {directory}", flush=True)
    env = goenv(target)
    env["SPLICORE_RUNTIME_BINARY"] = str(binary)
    summary = {}
    persistence_evidence = directory / "persistence"
    persistence_evidence.mkdir(exist_ok=True)
    env["SPLICORE_PERSISTENCE_EVIDENCE"] = str(persistence_evidence)
    # Linux needs a private POSIX filesystem. Windows uses a canonical checkout
    # path: hosted TEMP can contain an 8.3 alias rejected by private-file policy.
    temp_parent = local_paths.temporary(ROOT)
    if target.startswith("windows"):
        temp_parent = out / "runtime-tmp"
        temp_parent.mkdir(exist_ok=True)
        print("Windows ambient TEMP:", tempfile.gettempdir(), "resolved:", Path(tempfile.gettempdir()).resolve(), flush=True)
    with tempfile.TemporaryDirectory(prefix="sr-", dir=temp_parent) as runtime_tmp:
        if target.startswith("linux"):
            os.chmod(runtime_tmp, 0o700)
            require(Path(runtime_tmp).stat().st_mode & 0o077 == 0, "Linux qualification needs a private POSIX temp directory")
            env.update(TMPDIR=runtime_tmp, GOTMPDIR=runtime_tmp)
        else:
            env.update(TEMP=runtime_tmp, TMP=runtime_tmp, GOTMPDIR=runtime_tmp)
        # Existing-state startup creates a private read-only witness snapshot
        # under the Core's OS temp directory. Like the Go process tests, the
        # Snell process matrix must not inherit an ambient Windows 8.3 alias.
        summary["snell-interop"] = qualify_snell(binary, meta, target, env, directory)
        for profile, tags in (("default", []), ("full", ["-tags=" + TAGS])):
            for action in ("build", "vet", "test"):
                args = ["go", action, "-mod=readonly"]
                if action == "test":
                    args += ["-json", "-count=1", "-timeout=1200s"]
                    if target.startswith("windows"):
                        # Keep unrelated packages' CPU-heavy crypto/mask fixtures
                        # from consuming each other's bounded I/O budgets. Their
                        # internal multi-stream/concurrent-user tests still run.
                        args += ["-p=1"]
                stage = profile + "-" + action
                result = run_logged(args + tags + ["./..."], env, directory, stage)
                if action == "test":
                    check_behavior(result, directory, stage, target, profile)
                summary[stage] = result
        if target.startswith("linux"):
            env["CGO_ENABLED"] = "1"
            summary["race"] = run_logged(["go", "test", "-race", "-json", "-count=1", "-timeout=1200s", "-tags=" + TAGS,
                                          "./internal/splicore/...", "./protocol/..."], env, directory, "race")
            check_behavior(summary["race"], directory, "race", target, "race")
    summary["all_native_gates_passed"] = True
    save(out / target / "qualification.json", summary)


def smoke(out, target, binary, directory):
    require(target == native_target() and binary.is_file(), "downloaded smoke test requires a native core")
    env = goenv(target)
    env['SPLICORE_RUNTIME_BINARY'] = str(binary)
    temp_parent = local_paths.temporary(ROOT)
    if target.startswith('windows'):
        temp_parent = out / 'runtime-tmp'
        temp_parent.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(prefix='sr-download-', dir=temp_parent) as runtime_tmp:
        env['GOTMPDIR'] = runtime_tmp
        if target.startswith('linux'):
            env['TMPDIR'] = runtime_tmp
        else:
            env.update(TEMP=runtime_tmp, TMP=runtime_tmp)
        stage = 'product-smoke'
        test_pattern = '^(' + '|'.join(qualification_policy.RUNTIME_TESTS) + ')$'
        result = run_logged(['go', 'test', '-count=1', '-v', '-json', '-timeout=90s', '-tags', TAGS,
                             '-run', test_pattern, './cmd/splicore'], env, directory, stage, outside_checkout=False)
        try:
            require_runtime_tests(result)
        except RuntimeError as error:
            result['policy_result'] = 'FAIL'
            result['policy_failed_tests'] = str(error).partition(': ')[2].split(', ')
            record_policy_failure(result, env)
            raise
        else:
            result.write_update()


def archive_name(version, target):
    return f"splicore-{version}-{target}" + (".zip" if target.startswith("windows") else ".tar.gz")


def asset_names(version):
    return {archive_name(version, target) for target in TARGETS} | {
        f"splicore-{version}-source.tar.gz", "SHA256SUMS", "RELEASE_MANIFEST.json",
    }


def write_archive(path, prefix, files, epoch, executable=()):
    require(not path.exists(), "refusing to overwrite an archive")
    if path.suffix == ".zip":
        stamp = datetime.datetime.fromtimestamp(epoch, datetime.timezone.utc).timetuple()[:6]
        with zipfile.ZipFile(path, "x", compression=zipfile.ZIP_DEFLATED, compresslevel=9) as archive:
            for name, data in sorted(files.items()):
                info = zipfile.ZipInfo(prefix + "/" + name, stamp)
                info.external_attr = ((0o100755 if name in executable else 0o100644) << 16)
                archive.writestr(info, data, compress_type=zipfile.ZIP_DEFLATED, compresslevel=9)
    else:
        with path.open("xb") as file, gzip.GzipFile(filename="", mode="wb", fileobj=file, mtime=epoch) as compressed, tarfile.open(fileobj=compressed, mode="w") as archive:
            for name, data in sorted(files.items()):
                info = tarfile.TarInfo(prefix + "/" + name)
                info.size, info.mode, info.mtime = len(data), 0o755 if name in executable else 0o644, epoch
                archive.addfile(info, io.BytesIO(data))


def package(out, target):
    require(target in TARGETS, "unsupported release target")
    meta = json.loads((out / target / "build.json").read_text())
    require(meta["commit"] == identity()["commit"], "package source differs from build")
    qualification = json.loads((out / target / "qualification.json").read_text())
    require(qualification.get("all_native_gates_passed") is True, "target has not completed native qualification")
    require(qualification.get("snell-interop", {}).get("result") == "PASS", "target has not completed Snell third-party qualification")
    binary_name = "splicore.exe" if target.startswith("windows") else "splicore"
    binary = (out / target / binary_name).read_bytes()
    require(digest(binary) == meta["binary_sha256"], "package binary changed")
    files = {binary_name: binary, "BUILD_INFO.json": (json.dumps(meta, indent=2, sort_keys=True) + "\n").encode()}
    for name in ("LICENSE", "NOTICE.md", "THIRD_PARTY_NOTICES.md"):
        files[name] = (ROOT / name).read_bytes()
    for file in sorted((ROOT / "licenses").rglob("*")):
        if file.is_file():
            files[file.relative_to(ROOT).as_posix()] = file.read_bytes()
    system = target.split("-")[0]
    files["RUNNING.md"] = (ROOT / f"docs/releases/RUNNING_{system}.md").read_bytes()
    files["examples/splicore.yaml"] = (ROOT / ("distribution/splicore-windows.yaml" if system == "windows" else "distribution/splicore.yaml")).read_bytes()
    files["examples/vless-loopback.json"] = (ROOT / "distribution/vless-loopback.json").read_bytes()
    files["SHA256SUMS"] = "".join(f"{digest(data)}  {name}\n" for name, data in sorted(files.items())).encode()
    transfer = out / "transfer"
    transfer.mkdir(exist_ok=True)
    name = archive_name(meta["version"], target)
    write_archive(transfer / name, name.removesuffix(".tar.gz").removesuffix(".zip"), files, meta["epoch"], [binary_name])
    save(transfer / (target + ".json"), dict(build=meta, qualification=qualification, archive=name,
                                            archive_sha256=digest((transfer / name).read_bytes()),
                                            qualification_status="NATIVE_TESTED"))


def source_archive(out, final, meta):
    source = out / "source"
    require(not source.exists(), "source export already exists")
    source.mkdir()
    tracked = command(["git", "ls-files"]).splitlines()
    require(all(not (ROOT / name).is_symlink() for name in tracked), "source symlinks require explicit packaging support")
    for name in tracked:
        destination = source / name
        destination.parent.mkdir(parents=True, exist_ok=True)
        shutil.copyfile(ROOT / name, destination)
    subprocess.run(["go", "mod", "vendor", "-o", str(source / "vendor")], cwd=ROOT, env=goenv("linux-amd64"), check=True)
    save(source / "SOURCE_ID.json", meta)
    (source / "BUILDING.md").write_text(
        "# Corresponding source\n\nThis archive includes the exact tracked release source and vendored Go dependencies.\n"
        "Use Go 1.26.3. From this directory, set GOOS=linux GOARCH=amd64 CGO_ENABLED=0, then run:\n\n"
        "```sh\ngo build -mod=vendor -trimpath -tags=" + TAGS + " -ldflags='" + flags(meta) + "' -o splicore ./cmd/splicore\n```\n"
        "Only Linux amd64 is maintained for this release. Historical platform sources are retained.\n", encoding="utf-8")
    # Prove this source distribution builds without Git metadata or a module download.
    env = goenv("linux-amd64")
    env.update(GOFLAGS="-mod=vendor", GOPROXY="off", GOSUMDB="off")
    rebuilt = out / "source-rebuilt-splicore"
    subprocess.run(["go", "build", "-mod=vendor", "-trimpath", "-tags=" + TAGS, "-ldflags=" + flags(meta),
                    "-o", str(rebuilt), "./cmd/splicore"], cwd=source, env=env, check=True)
    native_identity(rebuilt, meta, "linux-amd64")
    files = {p.relative_to(source).as_posix(): p.read_bytes() for p in source.rglob("*") if p.is_file()}
    name = f"splicore-{meta['version']}-source.tar.gz"
    executable = [line.split("\t", 1)[1] for line in command(["git", "ls-files", "--stage"]).splitlines()
                  if line.startswith("100755 ")]
    write_archive(final / name, name.removesuffix(".tar.gz"), files, meta["epoch"], executable)
    return name


def windows_race_result(directory, meta):
    manifest = json.loads((directory / "SHA256_MANIFEST.json").read_bytes())
    records = {}
    for name in ("fingerprint.json", "commands/race-test.json"):
        data = (directory / name).read_bytes()
        require(manifest["files"].get(name) == {"sha256": digest(data), "bytes": len(data)},
                "Windows Race evidence checksum mismatch: " + name)
        records[name] = json.loads(data)
    fingerprint = records["fingerprint.json"]
    race = records["commands/race-test.json"]
    run = fingerprint["run"]
    source = {key: meta[key] for key in ("commit", "tree")}
    require(all(fingerprint[key] == manifest[key] for key in ("source", "run", "target", "kind"))
            and fingerprint["source"] == source and fingerprint["target"] == "windows-amd64"
            and fingerprint["kind"] == run["job"] == "windows-race" and run["sha"] == meta["commit"],
            "Windows Race evidence source or job mismatch")
    if os.environ.get("GITHUB_ACTIONS") == "true":
        require(run["run_id"] == os.environ["GITHUB_RUN_ID"] and run["ref"] == os.environ["GITHUB_REF"]
                and run["repository"] == os.environ["GITHUB_REPOSITORY"]
                and 1 <= int(run["run_attempt"]) <= int(os.environ["GITHUB_RUN_ATTEMPT"]),
                "Windows Race evidence is from a different run")
    require(race["result"] == "PASS" and race["exit_code"] == 0
            and race.get("policy_result") != "FAIL" and race["behavior_policy"]["result"] == "PASS",
            "Windows Race did not pass")
    return dict(result="PASS", source=source, run=run, command=race["command"],
                runner=fingerprint["runner"], toolchain=fingerprint["reference"]["windows_race_toolchain"])


def assemble(out):
    meta = identity()
    transfer = out / "transfer"
    expected = {archive_name(meta["version"], target) for target in TARGETS} | {target + ".json" for target in TARGETS}
    require({path.name for path in transfer.iterdir()} == expected, "transfer inventory mismatch")
    final = out / "final"
    final.mkdir(exist_ok=True)
    require(not list(final.iterdir()), "final asset directory must be empty")
    rows = []
    for target in TARGETS:
        row = json.loads((transfer / (target + ".json")).read_text())
        require(all(row["build"][key] == meta[key] for key in ("version", "commit", "tree", "build_tags", "build_time")), "mixed source identities")
        require(row["build"]["target"] == target and row["qualification_status"] == "NATIVE_TESTED", "target qualification mismatch")
        require(row["archive"] == archive_name(meta["version"], target), "unexpected archive name")
        path = transfer / row["archive"]
        require(digest(path.read_bytes()) == row["archive_sha256"], "transfer checksum mismatch")
        require(row["qualification"].get("all_native_gates_passed") is True, "behavior qualification policy incomplete")
        require(row["qualification"].get("snell-interop", {}).get("result") == "PASS", "Snell third-party qualification incomplete: " + target)
        require(all(row["qualification"][p + "-" + a]["result"] == "PASS" for p in ("default", "full") for a in ("build", "vet", "test")), "native qualification incomplete")
        if target == "linux-amd64":
            require(row["qualification"]["race"]["result"] == "PASS", "Linux race did not pass")
        shutil.copyfile(path, final / path.name)
        rows.append(row)
    source_name = source_archive(out, final, meta)
    assets = {p.name: digest(p.read_bytes()) for p in final.iterdir()}
    manifest = dict(release=meta, platforms=rows, assets=assets, corresponding_source=source_name,
                    signing="SHA256 only; no digital signature supplied", platform_policy=PLATFORM_POLICY)
    save(final / "RELEASE_MANIFEST.json", manifest)
    (final / "SHA256SUMS").write_text("".join(f"{digest(p.read_bytes())}  {p.name}\n" for p in sorted(final.iterdir())), encoding="utf-8")
    if os.environ.get("GITHUB_REF_TYPE") == "tag":
        notes = (ROOT / "docs/releases" / (meta["version"] + ".md")).read_text(encoding="utf-8")
        notes = notes.replace("{{COMMIT}}", meta["commit"])
    else:
        notes = f"# CI release candidate\n\nVersion {meta['version']} from `{meta['commit']}`.\n"
    (out / "RELEASE_NOTES.md").write_text(notes, encoding="utf-8")
    verify(final)


def archive_files(path):
    files = {}
    if path.suffix == ".zip":
        with zipfile.ZipFile(path) as archive:
            for item in archive.infolist():
                require(not item.is_dir() and (item.external_attr >> 16) & 0o170000 != 0o120000, "archive link or directory")
                require(item.filename not in files, "duplicate archive member")
                files[item.filename] = archive.read(item)
    else:
        with tarfile.open(path, "r:gz") as archive:
            for item in archive:
                require(item.isfile(), "archive contains non-regular member")
                require(item.name not in files, "duplicate archive member")
                files[item.name] = archive.extractfile(item).read()
    for name in files:
        require(safe_name(name), "unsafe archive member")
    return files


def checksums(text):
    result = {}
    for line in text.splitlines():
        match = re.fullmatch(r"([0-9a-f]{64})  ([^\r\n]+)", line)
        require(match is not None, "invalid checksum record")
        checksum, name = match.groups()
        require(name not in result and safe_name(name), "unsafe/duplicate checksum name")
        result[name] = checksum
    return result


def verify(directory, extract_target=None, extract_dir=None, checksums_sha256=None, expected_source=None):
    manifest = json.loads((directory / "RELEASE_MANIFEST.json").read_text())
    meta = manifest["release"]
    version = meta["version"]
    require(re.fullmatch(r"v0\.[1-9][0-9]*\.[0-9]+", version), "invalid manifest version")
    if expected_source is not None:
        require(meta == expected_source, "downloaded source differs from the checked out source")
    expected = asset_names(version) - {"SHA256SUMS"}
    sums_data = (directory / "SHA256SUMS").read_bytes()
    if checksums_sha256 is not None:
        require(digest(sums_data) == checksums_sha256, "asset checksums differ from the verified draft download")
    sums = checksums(sums_data.decode('utf-8'))
    require(set(sums) == expected and {p.name for p in directory.iterdir()} == expected | {"SHA256SUMS"}, "asset inventory mismatch")
    require(manifest["assets"] == {name: sums[name] for name in expected if name != "RELEASE_MANIFEST.json"}, "manifest/checksum inventory mismatch")
    for name, checksum in sums.items():
        require(digest((directory / name).read_bytes()) == checksum, "download checksum mismatch: " + name)
    require([row["build"]["target"] for row in manifest["platforms"]] == list(TARGETS), "platform inventory mismatch")
    require(manifest.get("platform_policy") == PLATFORM_POLICY and "windows_race" not in manifest,
            "release platform policy mismatch")
    for row in manifest["platforms"]:
        target = row["build"]["target"]
        require(all(row["build"][key] == meta[key] for key in ("version", "commit", "tree", "build_time", "build_tags")), "manifest source mismatch")
        name = archive_name(version, target)
        prefix = name.removesuffix(".tar.gz").removesuffix(".zip") + "/"
        files = archive_files(directory / name)
        require(all(n.startswith(prefix) for n in files), "archive root mismatch")
        files = {n[len(prefix):]: data for n, data in files.items()}
        require(all(safe_name(name) for name in files), "unsafe relative package member")
        inner = checksums(files["SHA256SUMS"].decode())
        require(set(inner) == set(files) - {"SHA256SUMS"}, "inner inventory mismatch")
        require(all(digest(files[n]) == value for n, value in inner.items()), "inner checksum mismatch")
        binary_name = "splicore.exe" if target.startswith("windows") else "splicore"
        require({n for n in files if n.endswith(".exe") or n == "splicore"} == {binary_name}, "expected one core executable")
        require(digest(files[binary_name]) == row["build"]["binary_sha256"], "binary identity mismatch")
        require(json.loads(files["BUILD_INFO.json"]) == row["build"], "archive metadata mismatch")
        binary_format(files[binary_name], target)
        for required in ("LICENSE", "NOTICE.md", "THIRD_PARTY_NOTICES.md", "licenses/GPL-3.0.txt", "RUNNING.md", "examples/splicore.yaml", "examples/vless-loopback.json"):
            require(required in files, "missing packaged resource: " + required)
        if extract_target == target:
            require(extract_dir is not None and not extract_dir.exists(), "extraction destination must be new")
            for member, data in files.items():
                path = extract_dir / member
                path.parent.mkdir(parents=True, exist_ok=True)
                path.write_bytes(data)
            binary = extract_dir / binary_name
            if os.name != "nt":
                binary.chmod(0o755)
            if target == native_target():
                native_identity(binary, meta, target)
    source_name = f"splicore-{version}-source.tar.gz"
    require(manifest["corresponding_source"] == source_name, "unexpected corresponding source asset")
    source = archive_files(directory / source_name)
    prefix = f"splicore-{version}-source/"
    require(all(name.startswith(prefix) for name in source), "source archive root mismatch")
    require(prefix + "vendor/modules.txt" in source and json.loads(source[prefix + "SOURCE_ID.json"]) == meta, "corresponding source incomplete")
    print(f"Verified {len(sums) + 1} official assets for {version} at {meta['commit']}", flush=True)
    return meta


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("action", choices=("identity", "build", "qualify", "package", "assemble", "verify", "smoke"))
    parser.add_argument("--target", choices=TARGETS)
    parser.add_argument("--output", type=Path, default=ROOT / ".local/build/release")
    parser.add_argument("--evidence-dir", type=Path)
    parser.add_argument("--runtime-binary", type=Path)
    parser.add_argument("--extract-dir", type=Path)
    parser.add_argument("--checksums-sha256", help="Expected SHA256 of the verified SHA256SUMS file")
    args = parser.parse_args()
    out = local_paths.output_path(ROOT, args.output)
    local_paths.tree(out)
    if args.evidence_dir is not None:
        args.evidence_dir = evidence_output(args.evidence_dir)
    if args.action == "identity":
        print(json.dumps(identity(), sort_keys=True))
    elif args.action in ("build", "qualify"):
        require(args.target is not None, "target required")
        {"build": build, "qualify": qualify}[args.action](out, args.target,
                                                        args.evidence_dir if args.evidence_dir else None)
    elif args.action == "package":
        require(args.target is not None, "target required")
        package(out, args.target)
    elif args.action == "smoke":
        require(args.target and args.runtime_binary and args.evidence_dir, "smoke requires target, binary and evidence directory")
        smoke(out, args.target, args.runtime_binary.resolve(), args.evidence_dir)
    elif args.action == "assemble":
        assemble(out)
    else:
        verify(out, args.target, local_paths.output_path(ROOT, args.extract_dir) if args.extract_dir else None, args.checksums_sha256,
               expected_source=identity() if args.target else None)


if __name__ == "__main__":
    try:
        main()
    except LoggedFailure as error:
        print(error, file=sys.stderr)
        sys.exit(error.exit_code)
    except (RuntimeError, subprocess.CalledProcessError) as error:
        sys.exit(str(error))
