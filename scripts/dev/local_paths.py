"""Validated private output paths for the canonical checkout.

The checkout and output parents must be controlled by the caller. Rechecks do
not defend against an attacker concurrently replacing those parent directories.
"""
import argparse
import hashlib
import os
from pathlib import Path
import stat
import subprocess


def git(root, *args):
    return subprocess.check_output(['git', *args], cwd=root, env=dict(os.environ, GIT_OPTIONAL_LOCKS='0'))


def canonical_root(root):
    root = Path(root).absolute()
    if root.resolve(strict=True) != root:
        raise RuntimeError('checkout root must be a real canonical directory')
    actual = Path(os.fsdecode(git(root, 'rev-parse', '--show-toplevel')).strip()).resolve(strict=True)
    if actual != root:
        raise RuntimeError('output root differs from the Git checkout')
    # A configured canonical checkout is an additional constraint, not needed
    # on a fresh hosted runner. Do not modify local Git configuration here.
    result = subprocess.run(['git', 'config', '--local', '--get', 'splicore.canonicalRoot'], cwd=root,
                            env=dict(os.environ, GIT_OPTIONAL_LOCKS='0'), capture_output=True, text=True)
    if result.returncode not in (0, 1) or (result.returncode == 0 and Path(result.stdout.strip()).resolve() != root):
        raise RuntimeError('configured canonical checkout differs from output root')
    return root


def entry(path):
    info = path.lstat()
    owners = {os.getuid()} if hasattr(os, 'getuid') else set()
    if (hasattr(os, 'geteuid') and os.geteuid() == 0 and os.environ.get('GITHUB_ACTIONS') == 'true'
            and os.environ.get('SUDO_UID', '').isdigit()):
        owners.add(int(os.environ['SUDO_UID']))
    if (stat.S_ISLNK(info.st_mode) or getattr(info, 'st_file_attributes', 0) & stat.FILE_ATTRIBUTE_REPARSE_POINT
            or not (stat.S_ISDIR(info.st_mode) or stat.S_ISREG(info.st_mode))
            or (stat.S_ISREG(info.st_mode) and info.st_nlink != 1)
            or (owners and info.st_uid not in owners)):
        raise RuntimeError('unsafe output entry (alias, type, links or owner): ' + str(path))
    return info


def no_aliases(path):
    # Inspect the spelling before normalizing '..', so alias/../ cannot hide a
    # symlink. Missing ancestors may only be created after this validation.
    current = Path(path.anchor)
    for part in path.parts[1:]:
        current = current / part
        if current.exists() or current.is_symlink():
            info = current.lstat()
            if stat.S_ISLNK(info.st_mode) or getattr(info, 'st_file_attributes', 0) & stat.FILE_ATTRIBUTE_REPARSE_POINT:
                raise RuntimeError('output path must not contain a symlink or reparse point')


def output_path(root, value, *, ci_temp=False):
    root = canonical_root(root)
    raw = Path(value)
    raw = raw if raw.is_absolute() else root / raw
    no_aliases(raw)
    path = raw.resolve()
    local = root / '.local'
    boundary = root
    if local not in path.parents:
        # Existing formal CI evidence is explicitly runner-owned. This exception
        # never admits arbitrary external paths for local work or Git metadata.
        runner = Path(os.environ.get('RUNNER_TEMP', '/__not_a_runner__')).absolute()
        if not (ci_temp and os.environ.get('GITHUB_ACTIONS') == 'true' and runner.is_dir()
                and runner.resolve() == runner and runner in path.parents and root not in path.parents):
            raise RuntimeError('output must be below the canonical checkout .local/ boundary')
        boundary = runner.parent
    else:
        tracked = git(root, 'ls-files', '-z', '--', '.local')
        ignored = subprocess.run(['git', 'check-ignore', '--quiet', '--', str(path)], cwd=root,
                                 env=dict(os.environ, GIT_OPTIONAL_LOCKS='0')).returncode
        if tracked or ignored != 0:
            raise RuntimeError('.local/ must be Git-excluded and contain no tracked files')
    for parent in (path, *path.parents):
        if parent == boundary or parent == Path(parent.anchor):
            break
        if parent.name.casefold() == '.git' or (parent / '.git').exists():
            raise RuntimeError('output must not cover Git metadata or a nested checkout')
        if parent.exists():
            entry(parent)
    return path


def tree(path):
    if path.exists():
        entry(path)
        if path.is_dir():
            for base, dirs, files in os.walk(path, followlinks=False):
                for name in dirs + files:
                    child = Path(base) / name
                    entry(child)
                    if name.casefold() == '.git':
                        raise RuntimeError('Git metadata is not an output directory')


def directory(root, value, *, fresh=False, ci_temp=False):
    path = output_path(root, value, ci_temp=ci_temp)
    if path.exists():
        entry(path)
    if path.exists() and (not path.is_dir() or fresh and any(path.iterdir())):
        raise RuntimeError('use a fresh output directory; existing files are preserved')
    path.mkdir(mode=0o700, parents=True, exist_ok=True)
    return path


def temporary(root):
    return directory(root, Path(root) / '.local/tmp')


def build_output(root, value):
    path = output_path(root, value)
    receipt = output_path(root, str(path) + '.sha256')
    if path.exists():
        if not path.is_file() or not receipt.is_file():
            raise RuntimeError('refusing to overwrite an unrecorded build output')
        if receipt.read_text().strip() != hashlib.sha256(path.read_bytes()).hexdigest():
            raise RuntimeError('existing output differs from the recorded build hash')
    elif receipt.exists():
        raise RuntimeError('refusing an orphaned build receipt')
    path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    return path


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('action', choices=('directory', 'build-output', 'receipt'))
    parser.add_argument('path', type=Path)
    args = parser.parse_args()
    root = Path(__file__).resolve().parents[2]
    if args.action == 'directory':
        print(directory(root, args.path))
    elif args.action == 'build-output':
        print(build_output(root, args.path))
    else:
        path = output_path(root, args.path)
        receipt = output_path(root, str(path) + '.sha256')
        receipt.write_text(hashlib.sha256(path.read_bytes()).hexdigest() + '\n')


if __name__ == '__main__':
    main()
