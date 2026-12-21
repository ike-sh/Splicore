# Persistence and native platform qualification

Current releases use `LINUX_AMD64_ONLY`. Windows maintenance is paused; its
entry points and past results are historical. Local private work belongs in
Git-excluded `.local/`; macOS and emulated/cross-build results do not qualify Linux.
Current official qualification uses native Linux amd64 under the
[LINUX_AMD64_ONLY release contract](../../docs/releases/QUALIFICATION.md).
The [roadmap](../../docs/ROADMAP.md) describes current development priorities.

`TestPersistenceReliability` uses disposable real files, SQLite transactions
and independent child processes. It extends rollback, concurrent access,
schema migration, encrypted credential and lifecycle tests.

For current native Linux amd64 diagnostics, use a fresh evidence directory and
private disk-backed temporary files under the canonical checkout:

```sh
mkdir -p .local/tmp .local/evidence .local/build/cache .local/build/modules .local/build/gopath
export TMPDIR="$PWD/.local/tmp" GOTMPDIR="$PWD/.local/tmp"
export GOCACHE="$PWD/.local/build/cache" GOMODCACHE="$PWD/.local/build/modules" GOPATH="$PWD/.local/build/gopath"
SPLICORE_PERSISTENCE_EVIDENCE="$PWD/.local/evidence/persistence-fresh" \
  go test -json -count=1 -timeout=10m -run '^TestPersistenceReliability$' ./internal/splicore/storage/sqlite
```

This targeted diagnostic does not replace the complete native release gates.
Use the Go version in `go.mod` and `GOMAXPROCS=4` as in CI. Production default/full
builds remain CGO-free; the native Linux Race gate remains mandatory. The release
contract defines all current Linux profiles, interoperability and artifact retention.

The retained Windows compiler/Race entry points describe historical investigation
only. Windows amd64 maintenance is paused, Linux ARM64 and Windows ARM64 are frozen,
and macOS ARM64 is a development host. Historical Windows commands and receipts
retain their original native identity and results; they are not current operating
instructions or requirements for a new release.

The persistent test evidence records actual `sqlite_version/source_id`, Schema,
journal_mode, synchronous, busy_timeout, foreign_keys, checkpoint threshold,
page size, cache/locking/mmap and connection pool limits. Expected current
Schema is 8. The official store already uses WAL; this test does not restore
the historical WAL/P1-B architecture or change transaction policy.

Each subprocess is stopped exactly after transaction begin, first write,
two writes before commit, acknowledged commit, or completed TRUNCATE checkpoint.
Normal Close is a separate case. `os.Exit(77)` and `Process.Kill` are distinct
process-failure injections. They are **not** OS crash or physical power loss.
Killing during an actual in-flight checkpoint/sync is **NOT EXECUTED**. Physical
power-loss testing is **POWER_LOSS_TEST_NOT_EXECUTED**. No random sleeps, traffic
retries, permission changes or weakened integrity assertions are used.

Pre-commit candidate rows must disappear, the acknowledged baseline must remain,
and the pending application journal must block mutation pending operator review.
Post-commit rows and counts must survive. Every reopened case runs full
`integrity_check`, `foreign_key_check` and application revision/content/count
checks. Original dead-child DB/WAL/SHM files are retained before recovery when
evidence is requested. A copy of files from a stopped test child is a diagnostic
capture; it is never called a coherent backup.

The native WAL diagnostic uses synthetic copies only: unchanged WAL, partial
uncommitted tail, last committed frame truncation and checksum corruption.
It reports native SQLite structural recovery separately from acknowledged-state
protection. The independent commit witness must reject a structurally valid
earlier state missing acknowledged rows with `storage_integrity_unverified`,
even when `integrity_check=ok`. A test PASS qualifies loss detection and
fail-closed admission; it does not certify automatic media-corruption recovery.
Retain the per-fault JSON classification. This is a bounded diagnostic, not
exhaustive WAL recovery qualification.

The committed-WAL safety-boundary diagnostic also captures real runtime-operation
commits, verifies commit-frame offsets, and uses separate native-reader and
application copies of each damaged input. It distinguishes structural validity,
acknowledged business rows/revision, witness comparison before writable Open,
and restoration from an intact verified DB+witness backup. Damage to either the
business or pending-journal commit frame must not reach startup `RecoverPending`
or a mutation callback when the surviving witness names a newer generation.
Preserve the original DB/WAL/SHM/witness before opening diagnostic copies. No
automatic repair or production WAL parser is added. The diagnostic records
journal row counts separately and retains the verified backup files, their
SHA256 values, and native/application/backup-restored copies.

Pinned Xray's h3-only server listens on UDP. The peer fixture reserves both
protocols at an OS-selected port on the exact IPv4/IPv6 address, then releases
the parent sockets immediately before starting the child without startup retry.
A separate loopback-only TCP SOCKS sentinel in that child verifies TCP binding
at the same endpoint; H3 application payload still exclusively uses the original
QUIC profile. Historical Windows diagnostics record dynamic/excluded ranges, actual socket outcomes
and child PID ownership; cleanup requires immediate TCP/UDP rebind.

Linux production MaintenanceBackup refuses the running store, then uses
lock-protected `VACUUM INTO` on the stopped source, verifies the snapshot's
logical digest, and persists the matching witness. A separately preserved
synthetic Vault key must decrypt the restored snapshot, survive a new witnessed
write and reopen, and wrong/missing keys must fail. Keys are never logged or put
in CI artifacts. AES-256-GCM protects secret fields; metadata is not whole-file
encrypted. Key identity is recorded without key bytes. Current production
maintenance is Linux-only: the Windows `VACUUM INTO` test is explicitly a
test-only snapshot with a copied verified witness, and production Windows backup
is **NOT EXECUTED**.

Use fresh output directories. Retain environment/source SHA, exact commands,
per-test events, per-fault JSON, original and recovered files, and checksums of
the artifacts. CI uploads evidence after failures as well as success. Do not
publish a release merely for these tests. Existing encrypted state, security,
protected underlays and all release assertions remain in force.
