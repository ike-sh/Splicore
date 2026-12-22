# Release qualification and CI evidence

`Official release` is the unified `LINUX_AMD64_ONLY` workflow for PRs to `main`,
pushes to `main` and version Tag pushes. Its build jobs check the Git guard,
feature inventory and qualification Python tests on native Linux amd64.
`Performance baseline` is a manual, independent workflow without a release SLO.

| Official target | Native runner | Required execution |
| --- | --- | --- |
| Linux amd64 | `ubuntu-24.04` | Release build, default/full build, vet, tests, Linux Race and downloaded-product smoke |

Windows maintenance is paused. Windows and ARM64 sources, prior assets and historical
qualification results remain unchanged. ARM64 sits outside future CI gates and releases.
macOS ARM64 development, amd64 emulation and cross-builds cannot establish native Linux qualification.
The [v0.6.4 record](v0.6.4.md) retains its historical seven-asset inventory.
The [roadmap](../ROADMAP.md) tracks development on main.

The workflow uses the Go version in `go.mod`, a local toolchain, readonly module
resolution, Go telemetry off and `GOMAXPROCS=4`. Product, default and full
builds use `CGO_ENABLED=0`. Full builds use `with_quic,with_utls,with_gvisor`.
Default and full tests run `./...` with `-json -count=1 -timeout=1200s`.
Linux Race uses CGO with the full tags and runs
`./internal/splicore/... ./protocol/...`. The per-command limit is 2,100 seconds.
The prior Windows default/full/Race and Symlink results retain their historical
scope and are not future Linux release gates.

Linux uses the owned loopback network namespace from `scripts/dev/isolated-linux.py`.
Xray, Snell on Linux amd64 and the wireguard-go fixture keep their pinned sources.
Their archive and executable digests are recorded where applicable.
The `snell-interop` stage requires pinned Mihomo v1.19.34 and sing-box v1.14.6
on the native Linux amd64 build runner. It executes 12 process directions
with 252 application probes: IPv4, IPv6 and localhost destinations, TCP and
UDP, correct/incorrect PSKs, actual CLI exports, durable listener restart,
credential rotation and old-key rejection, and single-binding payload counters.
Missing peers, skips or incomplete cleanup prevent packaging and assembly.
The protected v5 DRS/QUIC and official Linux peer tests remain separate.
The public `snell-interop-matrix.json` carries bounded results without
credential-bearing configuration. See the [profile limits](../protocol/SNELL.md).
After an exact reply, the target send event and bidirectional relay counters
share a 100 ms observation window capped by the original four-second trial
deadline. Each direction must have forwarded bytes on the same connected
relay socket pair opened during that trial. Wrong and old keys retain the
full negative observation period. Failed trials can include boolean `checks`
for the reply, target request and send, and each relay direction. Missing
flags are unknown. Raw relay records stay private.
`qualification_policy.py` enforces required traffic, lifecycle, safety,
interop and persistence identities and records approved skip reasons.

For a local native `python scripts/release.py qualify --target <target>` run,
omitting `--evidence-dir` allocates a unique private directory under the canonical
checkout's Git-excluded `.local/evidence/`. The directory is retained on success
or failure. The `.local/` root must be a real directory, excluded through local
Git configuration and contain no tracked entries. Other source paths remain
rejected. Official CI retains its explicitly supplied runner-owned evidence path.
Stage metadata is created without overwriting
existing entries; any later policy update replaces only that run's regular,
single-link record. A failure snapshot also never overwrites an existing entry.
Use a directory and ancestors controlled by the runner, not a directory tree
that other processes can concurrently rename or modify.

Persistence qualification requires `TestCommitWitnessFailClosed`,
`TestCommitWitnessLegacyLifecycle`, and `TestPersistenceReliability` in every
native Default, Full, and Race profile. The witness gates exercise the
SQLite-Commit-before-witness crash window, missing/corrupt/rolled-back/ahead
witnesses, same-Revision content mismatch, committed-journal identity loss,
partial witness writes, permission/no-space write failures, explicit legacy
baseline lineage, normal reopen/checkpoint, an interrupted-checkpoint main-file
state with its complete WAL, an older complete WAL replacement, and
committed-WAL frame damage. Linux backup tests require a matching copied
witness, retain legacy snapshots as unwitnessed, and reject pending, corrupt,
or rolled-back witness evidence. A PASS qualifies detection and fail-closed
admission; it does not qualify automatic reconstruction of missing
acknowledged rows. See the
[storage-integrity boundary](../architecture/STORAGE_INTEGRITY.md).

The same native profiles require the raw-evidence inspection regression and
the LF/CRLF migration-history compatibility regressions. Inspection derives its
SQLite SHM index only in a private, disposable snapshot and must leave the
source DB, WAL, SHM, witness and pending-file presence byte-for-byte unchanged.

`assemble` requires the qualified Linux target, including native Linux Race.
It verifies the Linux archive and corresponding offline-rebuilt source, then
writes `SHA256SUMS` and `RELEASE_MANIFEST.json` for the four-asset set. The
manifest binds `platform_policy=LINUX_AMD64_ONLY`; new Windows assets are rejected.
On PR and main, the Linux `download-test` job verifies and executes the downloaded
candidate, using the current source commit and tree. The smoke requires the VLESS
process lifecycle with all four traffic subtests, the managed HTTP process
suite, and both managed SOCKS5 TCP and UDP process suites. The UDP suite requires
real per-address-type datagrams, source isolation, scoped routing, a two-Core
TCP/UDP and DNS chain, credential revocation and recovery from the SQLite state.
Native Default, Full and Race also require the UDP socket and configuration
test identities recorded in `qualification_policy.py`.

A Tag push must match the distribution version and the exact `origin/main`
commit. The `draft` job stages a new Draft after build, Race, assembly and
provenance checks. It downloads all four assets by ID and verifies their
GitHub SHA256 digests and the exact candidate checksum list. The native Linux
smoke job uses the verified Draft download. The Tag-only `publication-ready`
job records the release identity **without publishing**. A successful Tag
run leaves a Draft, not an authorization to make it public. On failure the
available Draft and diagnostic evidence remain for review. New staging
rejects any existing Draft or Release for the same Tag.

After independent acceptance, only a separate manual dispatch of the
[publication workflow](../../.github/workflows/publish-release.yml) from
reviewed `main` may publish the existing Draft. It must not build, upload or
replace assets. See the [release publication runbook](PUBLICATION.md) for the
review record, maintainer decision, failure handling and trust boundary.

## Runner fingerprints

GitHub-hosted labels select an OS/architecture and allow rolling image updates.
The artifact records `ImageOS` and `ImageVersion`, kernel, architecture, CPU,
memory, relevant limits, Go settings, commands, peer digests and test port
environment. Command records include the actual native test namespace and each
command's Go settings, including the change to CGO for Race. Source commit,
tree, event, run ID, attempt and job bind the observations to a run.

`environment-diff` checks the effective result for each target against the
run’s job history. GitHub copies successful jobs into a partial rerun with new
job IDs and the original runner, timestamps and steps. The comparison follows
those copies back to the execution that produced the evidence. It validates
the Artifact ZIP digest, inventory and fingerprint hashes, the original
attempt, and the checked-out commit and Tree. A newer failed execution or a
missing or invalid Artifact produces `INCOMPLETE`. Each target retains the
conclusions of earlier attempts alongside the effective execution.

On main and Tag pushes, the job compares against the latest `Official release`
run of the associated merged PR when that run succeeded and used the same
source tree. PR jobs verify the current Linux target artifact. PR/main comparison
is `NOT_EXECUTED` until main or Tag runs. A required missing or unverifiable
comparison fails the gate and retains the JSON report.
Ephemeral namespace IDs and load snapshots appear in fingerprints and are
excluded from comparison. The result lists specific changed values. Missing
or expired artifacts, an incomplete runner fingerprint, or a different source
tree produce `NOT_EXECUTED` or `INCOMPLETE`. Provenance failures preserve the
original test outcomes and block the affected gate. Exact VM image pinning requires a runner
whose image version the operator controls. [GitHub-hosted runner images](https://docs.github.com/en/actions/concepts/runners/github-hosted-runners#runner-images)

## Evidence and retention

- The runner writes original command stdout and stderr under `RUNNER_TEMP`.
  Go output includes the original JSON stream. The command record keeps the
  actual exit code, start/end time, PID, test identities and the verdict.
- The bounded failure snapshot records local fixture sockets, Linux queues and
  namespace, and process resource limits where available. A post-exit snapshot
  can miss sockets already closed by the fixture. Go events record observed
  peer startup, readiness, ownership, exit and rebind checks.
- `commands/*.test-identities.json` records allowed Go test identities and their
  terminal results separately from bounded stdout. The index includes an omitted
  count for identifiers outside the public projection rules.
- `commands/*.protocol-observations.jsonl` retains bounded Snell v5 and protected
  DNS fallback fixture evidence outside the truncated log tail. It records
  synthetic socket ports, phase and byte counts, echo counts, peer cleanup,
  DNS transaction metadata and OS error codes. The projection accepts fixed
  fields only from the corresponding Go test identities.
- For `TestPhase20ProxyLifetimeAuthRotation25`, the same file records
  `sql_cleanup` before the warmup baseline and final count. The serial fixture
  waits for Go 1.26 `database/sql` transaction and row watchers, including
  their launch wrappers, within the original three-second idle deadline.
  `initial_watchers` counts matching frames in the first complete snapshot.
  An incomplete capture or expired deadline fails the test. The first raw
  goroutine count at each measurement still determines the baseline + 1
  check. The round 25 stopped sample precedes its own status query, which
  can launch more watchers. Only bounded counts and outcomes are retained.
- On a failed parallel Hysteria2 UDP read, the same file records synthetic
  user and flow numbers, elapsed milliseconds at write and read entry since
  the deadline was set, and the binding's session and byte counters. On
  Linux amd64, `listener_drops` samples the live loopback listener's kernel
  drop count across all flows. An unavailable sample is `unknown`. This
  count alone cannot identify a lost fragment or the cause of a timeout.
- For `TestMieruNativeMultiInboundLifecycle10x`, inspect `commands/<stage>.failure-details.jsonl`
  in a failing native Go stage. This projection binds diagnostic rows to the
  failed Go test identity. Version 2 requires an attributable `run`…`fail`
  span and the command's matching failed identity; a parent `fail` alone does
  not identify an SDK leak. `complete: true` requires that identity's own
  observed error, an ordered body (all 16 indexed outcomes if the batch ran),
  and every registered client Stop and handle Close in reverse registration
  order. `no_observed_failure`, `incomplete_trace` and `timing_unverified`
  describe the diagnostic evidence, never a new qualification verdict.
  Compare the failing operation and destination with Close entry/return UTC
  milliseconds and monotonic elapsed/remaining microseconds. A/B share one
  deadline; cleanup uses fresh deadlines. The failure snapshot is sampled at
  body end or cleanup return, not at the failing syscall. Its A/B counts and
  bytes are `-1` for an absent handle. A closed `done` proves the workers
  joined. `sdk_stop` or `workers_wait` is a later observed joiner frame, not
  the SDK Stop result; `unproven` is not proof of a stuck worker. The public
  file contains no raw errors, addresses, credentials or goroutine stacks.
  Missing rows and older markers do not establish that a phase passed.
  Earlier runs without these records cannot be retroactively diagnosed from a
  post-exit socket snapshot or a duration near the close deadline.
- The public projection preserves structured Go events and known diagnostic
  fields from race reports and peer logs. Unclassified messages and stack
  arguments are redacted. A separate selection retains failed Go test events
  when general stdout is truncated. Complete peer configuration, private keys, vault
  credentials, state DBs, environment dumps, binaries and support bundles
  stay out of public evidence. Hosted raw files remain private for the life
  of the runner. Retain raw reproduction evidence in a controlled operator
  workspace when troubleshooting after the job ends.
- Evidence collection and upload run after success or failure. The collector
  preserves the failed command and emits target-specific artifacts for 30 days
  (14 days for the independent performance baseline). Each artifact has a
  SHA256 inventory with byte counts and run identity. The projection limits
  the bundle to 24 MiB and 512 files, with at most 2 MiB per file. Look for
  truncation and omission markers when an artifact approaches its limits.
- Release transfer and candidate artifacts carry the required packages and
  verified manifests. They use the archive inventory from `release.py`.

## Verify failure handling

Run `python -m unittest discover -s scripts/qualification -p 'test_*.py'`
on the configured development host or native Linux. The tests exercise original exit propagation, bounded
redacted failure evidence, artifact and retry provenance, four-asset draft
inventory, downloads by asset ID and publication blocking after smoke failure.
PR and main runs exercise real candidate packaging and native downloaded smoke.
Only a version Tag push creates a formal Draft. Only the distinct reviewed-main manual publication workflow can make that existing Draft public after independent acceptance and an explicit owner decision. These are properties of the reviewed workflows, not repository-wide access controls.
