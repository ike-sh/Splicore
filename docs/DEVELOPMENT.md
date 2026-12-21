# Development from main

The [roadmap](ROADMAP.md) is the maintained development plan. Work starts from
the latest main and uses one short-lived `codex/` branch. `LINUX_AMD64_ONLY` limits
native CI and release qualification to Linux amd64. Windows maintenance is paused
and ARM64 remains frozen. macOS ARM64 local checks and cross-builds are development
evidence only; emulation is never native qualification.
Historical investigation results retain their original scope and qualification.

Use the maintainer's canonical checkout. Install local guards once from that
checkout (Python 3.9+ and Git are required):

```sh
git config --local splicore.canonicalRoot "$(pwd -P)"
git config --local core.hooksPath .githooks
git fetch origin
git switch -c codex/restore-feature origin/main
scripts/dev/preflight.sh
```

On Windows PowerShell, use `(Get-Location).Path` for `splicore.canonicalRoot` and
run `scripts/dev/preflight.ps1`. The path is local Git configuration, never a
public machine-specific policy. Windows drive paths and their WSL mount paths
refer to the same checkout; path case is ignored for Windows volumes.
The PowerShell entry can use WSL Python when native Python is unavailable.
Git for Windows hooks can also use WSL Python when native Python is absent;
the outgoing-ref input is preserved. WSL Git uses WSL Python directly.

Preflight verifies the repository identity, origin, branch ancestry, immutable
release commits, worktree inventory, pending restoration PRs, and clean status.
After integration, `scripts/dev/preflight.sh --verify-main` (PowerShell:
`-VerifyMain`) checks clean main against exact origin/main without authorizing
development, commit or push operations on main.
It uses authenticated `gh` when available, with a TLS-verified fixed public
GitHub GET fallback through `curl` for this public repository. Incomplete PR
inventories or network failures still stop the check; this fallback cannot write. Inspect and preserve existing changes before using
`--allow-dirty` (`-AllowDirty` in PowerShell). This option acknowledges dirty
state only; it does not bypass path, ancestry, PR, or content checks. A stale
registration for a nonexistent worktree is reported without deleting it.

The pre-commit hook checks staged paths and content. Pre-push checks the actual
destination and every outgoing ref and commit, including files added and later
removed. Push only the current `codex/` branch to `origin`, then open a PR with
base `main`. Direct main/release/tag pushes, other remotes, stacked or outdated
branches, private reports, `.local/`, build artifacts, and recognizable secrets reject.
Only one main integration PR may be open; finish integration before the next branch.

Formal development starts from main and returns to main after integration.
Review the complete historical feature inventory before every release; publishing
a version does not close an unresolved feature gap. Delete completed temporary
branches safely after integration. Valuable unadmitted historical work requires
a verified Git bundle, SHA256, original ref/commit, and a recorded qualification
blocker before retiring its active branch. Never move a published release tag.
AmneziaWG / Phase37 is retired; standard WireGuard is a separate endpoint.
WAL/P1-B candidates remain excluded. Windows WireGuard receive changes require
fresh native and independent-peer qualification; historical targeted Hotfix
reports alone cannot admit them.

Hooks are reversible local assistance. If a guard needs repair, inspect the
failure and fix it; an explicitly authorized exceptional operation can use Git's
standard `--no-verify`, or restore the previous local `core.hooksPath`. Neither
is permission to push main, alter tags, or skip qualification. No global Git
configuration is changed. Configure GitHub required PR review and required CI
checks separately with maintainer authorization.

The [release qualification contract](releases/QUALIFICATION.md) defines the
shared PR, main and Tag gates and the evidence available for troubleshooting.
Passing qualification is not release approval. Use the [publication runbook](releases/PUBLICATION.md)
for independent Draft acceptance and the separate maintainer dispatch; do not
use a development branch or a qualifying PR to publish.
Optional reference peers must be pinned and used only in test code.
Run `python3 -m unittest discover -s scripts/dev -p 'test_*.py'` to verify guard
rejection cases without creating another source checkout.

## Local development host

Keep local toolchains, module/build caches, temporary files, original failure logs,
backups and the single convergence report in `.local/`. Add `/.local/` to
`.git/info/exclude`; do not add machine paths or local artifacts to tracked files.
Use an absolute, resolved temporary path to avoid host symlink aliases. The local
qualification wrapper accepts only Git-excluded, untracked `.local/` evidence;
other source paths remain rejected. Official CI may supply its existing explicit
runner-owned evidence path. Do not change native target identity checks to admit
macOS, emulation or cross-compilation as Linux qualification.

The maintained Makefile and shell builder default to `.local/build/<os>-<arch>/`;
Release/Candidate tooling defaults to `.local/build/release/`. Candidate downloads
use `.local/build/{payload,draft-roundtrip,downloaded-candidate,downloaded-core}`.
Temporary files use `.local/tmp/`, diagnostics `.local/evidence/`, experiments
and their results `.local/tests/`, logs `.local/logs/`, backups `.local/backup/`,
and the private report `.local/reports/REPORT.md`. The versioned ignore rule and
staged/push guards exclude `.local/`; never force-add its contents.

Local output paths must resolve below the real canonical checkout's `.local/`.
Reject symlink/reparse aliases, tracked files, Git metadata and unsafe ownership
or hardlinks. Build overwrite requires the existing matching SHA256 receipt;
performance runs require fresh directories and own their subsequent updates.
`make clean` preserves outputs for explicit review rather than recursively deleting
private evidence. Existing formal CI may continue to supply explicit runner-owned
external evidence; this does not authorize external local output. Frozen historical
Windows helpers retain their original contracts and are not maintained entry points.

On a macOS ARM64 development host, `make build GOOS=linux GOARCH=amd64` is
**BUILD ONLY**, never native Linux execution. The builder does not add a macOS
product target. Formal qualification still requires the complete native Linux
amd64 gates. Archive member prefixes, asset names, four-asset inventory and
Stage 1/Stage 2 authorization and identity checks are unchanged by local paths.
