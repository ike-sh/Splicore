"""Provision the stable Snell comparison processes; this is test-only code."""
import gzip
import hashlib
import io
import json
import os
from pathlib import Path
import subprocess
import tarfile
import zipfile

LOCK = Path(__file__).with_name('snell-reference.json')


def extract(archive, member):
    if archive.suffix == '.zip':
        with zipfile.ZipFile(archive) as files:
            if files.testzip() is not None:
                raise RuntimeError('Snell peer ZIP checksum failed: ' + archive.name)
            return files.read(member)
    data = gzip.decompress(archive.read_bytes())  # checks the gzip CRC
    if member is None:
        return data
    with tarfile.open(fileobj=io.BytesIO(data), mode='r:') as files:
        info = files.getmember(member)
        if not info.isfile():
            raise RuntimeError('Snell peer executable must be a regular archive member')
        return files.extractfile(info).read()


def fetch_snell_peers(root, fetch, target):
    if target not in ('linux-amd64', 'windows-amd64'):
        raise RuntimeError('Snell third-party qualification requires Linux or Windows amd64')
    peers, env = {}, {}
    suffix = '.exe' if target == 'windows-amd64' else ''
    for name, row in json.loads(LOCK.read_bytes()).items():
        asset = row['assets'][target]
        url = '/'.join((row['repository'], 'releases', 'download', row['tag'], asset['name']))
        archive = fetch(root / asset['name'], url, asset['archive_sha256'])
        binary = root / (name + suffix)
        data = extract(archive, asset.get('member'))
        if hashlib.sha256(data).hexdigest() != asset['binary_sha256']:
            raise RuntimeError('Snell peer binary hash mismatch: ' + name)
        if binary.exists() and (not binary.is_file() or binary.is_symlink() or binary.read_bytes() != data):
            raise RuntimeError('Refusing to replace a different Snell peer: ' + name)
        if not binary.exists():
            with binary.open('xb') as out:
                out.write(data)
        binary.chmod(0o755)
        version_arg = '-v' if name == 'mihomo' else 'version'
        observed = subprocess.run([str(binary), version_arg], capture_output=True, check=True, timeout=10,
                                  cwd=root, env=os.environ.copy()).stdout.decode('utf-8').strip()
        pinned = row['tag'].removeprefix('v')
        parts = {
            'mihomo': ('Mihomo Meta v' + pinned, target.replace('-', ' ')),
            'sing-box': ('sing-box version ' + pinned, target.replace('-', '/'), 'Revision: ' + row['source_commit']),
        }[name]
        if not all(part in observed for part in parts):
            raise RuntimeError('Snell peer reported unexpected version, platform, or source: ' + name)
        peers[name] = dict(version=row['tag'], source_commit=row['source_commit'], repository=row['repository'],
                           prerelease=row['prerelease'], release_id=row['release_id'], asset_id=asset['id'],
                           platform=target, asset=asset['name'], url=url, archive_sha256=asset['archive_sha256'],
                           binary_sha256=asset['binary_sha256'], version_output=observed, test_only=True)
        env['SPLICORE_SNELL_' + name.upper().replace('-', '_') + '_REFERENCE'] = str(binary)
    return peers, env
