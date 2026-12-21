# Installation

Current maintenance and new releases target Linux amd64 only. macOS ARM64 is
a development host; Windows/ARM64 sources and historical packages are retained.

## Build from source

Go 1.26.3 or newer and Python 3.9+ are required. From the canonical source checkout
on native Linux amd64:

```sh
make build
./.local/build/linux-amd64/splicore version
```

On a macOS ARM64 development host, use `make build GOOS=linux GOARCH=amd64`.
This produces Linux amd64 **BUILD ONLY** evidence, with CGO disabled; it is not
native execution or release qualification. The retained Windows source/build
helper belongs to historical investigation and does not resume Windows maintenance.

## Run the Linux Core

[distribution/splicore.yaml](../distribution/splicore.yaml) is a minimal bootstrap
for process paths and the protected local API socket. Prepare its state directory
for the account that will run the Core, and protect the configuration and state.
State, key and API socket parent directories must be owned by that account
and have mode 0700, without symlinks. For a fresh installation, provision the
configured key as that account before running the Core. `key init` creates a
new private 32-byte key and refuses to overwrite an existing file.

```sh
./splicore validate distribution/splicore.yaml
./splicore key init --file /var/lib/splicore/master.key
./splicore check --config distribution/splicore.yaml
./splicore run --config distribution/splicore.yaml
```

Startup loads the configured key and applies embedded SQLite migrations.
A missing or unsafe configured key is rejected. Never create a replacement key
for an existing database; preserve the database and its matching original key. The bootstrap creates no sample users or proxy
listeners. Manage resources through the [CLI](CLI.md) or [API](api/README.md).

## Historical Windows foreground reference (maintenance paused)

The following retained instructions describe the historical PowerShell entry,
including its original `build/` output. They are not current maintenance or
release qualification instructions. No new Windows support is asserted:

```powershell
./scripts/splicore-build.ps1
$core = './build/windows-amd64/splicore.exe'
& $core key init --file D:/Splicore/keys/master.key
& $core check --config distribution/splicore-windows.yaml
& $core run --config distribution/splicore-windows.yaml
# In another terminal:
& $core status --config distribution/splicore-windows.yaml
& $core stop --config distribution/splicore-windows.yaml
```

Customize paths before provisioning. New state/key directories are restricted
to the current owner and SYSTEM at creation; existing unsafe directories are
rejected rather than having their ACLs silently changed. File ownership accepts
the current user or the exact default owner supplied by its process token (an
elevated Windows token can create group-owned files); allowed DACL grants remain
current-user/SYSTEM only. Pipe authentication still requires the user SID. Use the same Core user
for provisioning and operation. The `api.unix_socket` path is a stable identity
for a local named pipe, not a filesystem socket on Windows. Native foreground
operation does not require an administrator for ordinary high-port listeners.
TUN remains separate: it needs an operator-supplied Wintun DLL/driver and elevated
permissions, and is not qualified by the foreground VLESS loopback test.
Windows service installation/backup operations remain unavailable.

The PowerShell builder accepts `-TargetOS`, `-TargetArch`, `-Action test|vet`,
and `-Output`. Git supplies commit/dirty metadata; an environment without native
Git must supply a verified `-Commit` and `-SourceDirty`. Existing outputs can be
rebuilt only when their accompanying build SHA256 matches. Temporary/cache/output
defaults of that frozen historical entry remain under `build/`. Current maintained
Linux tooling instead uses `.local/build/` and `.local/tmp/`; see
[local output policy](DEVELOPMENT.md#local-development-host).

## Native Linux packages

For a separately supplied, trusted native package, the retained
[installer](../scripts/install.sh) verifies a pinned local artifact and invokes
the Core's package verifier/installer. It requires Linux, systemd, GNU
tar/coreutils, useradd and root. It does not download a package or change firewall
rules. See [distribution](DISTRIBUTION.md) for the package contract.

```sh
sudo sh scripts/install.sh --artifact /absolute/path/splicore-linux-amd64.tar.gz \
  --sha256 EXACT_64_CHARACTER_SHA256 --start
```

Omit `--start` to enable the unit without starting it. The long-running service
uses the dedicated `splicore` account. The source checkout does not itself provide
a ready-made binary package. [Operations](OPERATIONS.md) describes service assets
and platform limits. The sole current release target is Linux amd64. Windows maintenance is paused;
retained Windows instructions describe historical builds.
