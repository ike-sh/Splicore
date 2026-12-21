# Publishing an existing qualified Draft

A successful `Official release` run is a technical result. It is **not** a decision to publish. Do not dispatch publication during development, PR qualification or main qualification.

| Event | Download subject | Permitted result |
|---|---|---|
| PR to `main`, push to `main` | Candidate Artifact | Native qualification and the Linux downloaded-product smoke; no Draft |
| Version Tag push | Verified Draft assets downloaded by numeric asset ID | Official qualification, the native Linux Draft smoke and a publication-ready record; stop with the Draft **private/unpublished** |
| Manual dispatch from reviewed `main` | That exact existing Draft | After a separate independent review and explicit maintainer decision, publish by Release ID and make Latest; never rebuild, upload, or replace assets |

## 1. Independent acceptance

Freeze the published subject: the version, annotated Tag object, peeled commit and source Tree must agree with the qualified main, not just its version string. Keep main frozen through dispatch. Do not reuse PR or main ZIPs in place of Tag or Draft evidence.

1. From the completed Tag run, independently fetch the actual Artifact receipts and download their ZIPs. Verify repository, workflow, event, Tag ref, run and attempt, expiry, size, SHA256 and ZIP CRC. Check the internal manifests, file inventory and omission records, actual command exits and permitted skip reasons. Do not infer missing tests from a green job.
2. For each native target verify Release/Default/Full builds and vet/tests, native Race, Python tests, Package, Snell 252/252 with no failed or unexecuted required cell, environment comparison, corresponding-source Tree and the official offline rebuild. Compare to the same-source qualified main. Account for run-specific packaging metadata; an outer ZIP digest is not a binary identity.
3. Download the Draft assets by their numeric IDs, or use the witnessed read and independent round-trip verification below if Draft reads are restricted. Check the complete four-asset inventory, file digests, internal checksums, the exact checkout, release title and the rendered tracked release notes. Confirm the native Linux smoke consumed the **Draft round trip**, not a workspace binary or the non-Tag Candidate download. Retain the notes, known limits and relevant evidence references in the review.
4. Fetch the ready Artifact from the actual completed Tag run, validate its outer receipt, then hash the **raw bytes of its `PUBLICATION-READY.json` member**. Do not reserialize the JSON to compute this digest. The producer cannot attest to its own final job conclusion or the ZIP ID/digest before upload; those are resolved from GitHub after the run completes.

### Record the independent findings

A contributor other than the publishing owner submits an open, non-draft, report-only pull request to `main`. It adds exactly `docs/release-reviews/<version>.json`. Use only information suitable for the public repository; keep raw private logs, test credentials, tokens, and operator paths out of the report. **Do not merge the evidence PR.** Its immutable HEAD binds the evidence without advancing the qualified main commit.

The review JSON uses schema `splicore-independent-review-v1`, verdict `ACCEPT`, an exact `subject`, and `coverage`. Copy identity values from the independently verified evidence, not the inputs of an unrelated dispatch. `subject` binds repository name and numeric ID, version, Tag run ID/attempt, commit, Tree, annotated Tag object, exact Candidate and Draft objects, Draft snapshot and checksum-list digests, ready member digest, and the current Latest release ID/tag (or no prior Latest). `coverage` contains findings for Tag and main Linux qualification including native Race and the downloaded Linux smokes, environment comparisons, plus the Candidate, corresponding source, assets and release scope. Each finding identifies the actual Artifact ID and SHA256 and states what the reviewer independently observed. Do not copy a generic “PASS” into every field. The accepted machine-readable form is defined by the [publication verifier](../../scripts/qualification/publish_release.py).

The report must include `reviewer_id` (the contributor's numeric GitHub User ID). In `subject.ready_artifact` include the **external ZIP receipt**, obtained only after the ready job completes: `id`, `size`, lower-case `sha256` (without a prefix), producing `job_id`, `created_at` and `expires_at`. These are GitHub API values, not fields to add to the Stage 1 ready JSON. Under `coverage`, use `candidate_and_scope`, `main_candidate_and_tag_comparison`, plus both `main_` and `tag_` followed by each of `linux_native`, `linux_smoke`, `environment_diff`. For `main_candidate_and_tag_comparison`, cite the qualified main Candidate and compare its corresponding source, Linux archives, binary identities and observed differences against the Tag Candidate. The corresponding source must agree. Do not assume binary equality solely from equal Git commits or accept an unexplained product difference. Each entry has `artifact_id`, `artifact_sha256` and a distinct substantive `observation`. A reviewer without direct access to the private Draft must independently retrieve the authenticated round-trip Artifact and its verified receipt and reconcile the exact asset IDs and bytes with a live read witnessed with the maintainer. Do not share credentials or claim a direct download that was not performed.

1. The contributor opens the evidence PR **after the Tag run completes**. The initial PR body must be exactly `submit-evidence-v1 sha256:<lowercase SHA256 of the raw report file>`. Do not edit it.
2. On that exact evidence HEAD, the **same contributor** submits one **Comment** pull request review (state `COMMENTED` in Files changed → Review changes). Use the same exact text as the initial PR body. A conversation/issue comment is not a submitted review. Do not edit, minimize or duplicate it.
3. **After** that review, the repository owner checks the evidence and submits an **Approve** review on the same HEAD. Its body is exactly `publish-evidence-v1 sha256:<lowercase SHA256 of the raw report file>`. Wait until GitHub has recorded a later submission timestamp. Neither review is the dispatch decision.
4. Save the report PR number, full HEAD SHA, numeric **owner approval** review ID and raw report digest. Use plain text, with no other lines or suffix. Dispatch after the approval timestamp. At final verification the PR must be no older than 72 hours, the approval no older than 24 hours, and the dispatch no older than 4 hours. Close the evidence PR to withdraw it before publication. A changed report, edited statement, withdrawn approval or conflicting review is not valid acceptance. An approval attests to the review; no software checksum can establish that a person actually performed it.

## 2. Make the separate publication decision

Only the repository owner acting through the reviewed [manual workflow](../../.github/workflows/publish-release.yml) may authorize publication under this policy. Select **main**, not the Tag or report PR branch. Before dispatch, inspect the intended change: the exact Draft is to become **public** and **Latest**.

| Dispatch field | Meaning |
|---|---|
| `version` | Exact release version |
| `stage1_run_id`, `stage1_attempt` | The official successful Tag qualification execution, not the PR, main or review-PR run |
| `draft_id`, `ready_sha256` | Numeric existing Draft ID; digest of raw ready JSON bytes binding the Candidate and Draft |
| `evidence_pr`, `evidence_head`, `review_id`, `report_sha256` | Exact report PR, immutable commit, effective GitHub approval and raw report digest |
| `decision` | Explicit `publish-exact-draft:<draft_id>:make-latest` decision naming this Draft |

Read-only verification comes first. The final writer obtains the live release and revalidates identity, credentialed actor and review, technical results and assets; it does not execute the downloaded core or reconstruct release packages. It targets **one numeric Release ID**. Do not run the publish program locally with artificial Actions variables. On a denied check, preserve the Draft and receipts. Do not retry a failed qualification, remove a Tag, delete a Release, or replace any asset to force approval.

## 3. Verify the public outcome

Take a fresh, preferably unauthenticated public download of every asset. Compare Release ID, tag, target, title, notes, `draft=false`, `prerelease=false`, Latest, all asset IDs/sizes/digests and the native Linux binary identity with the accepted Draft. Record the publication time and public URLs. If the result of a write is unknown or a release is already public, reconcile by reading; do not start another write merely to manufacture a receipt. Preserve any mismatch for maintainer review. The Tag and manual workflows share a per-version concurrency group; after its read-only plan, the final writer also serializes the repository-wide Latest transition. GitHub may replace an older **pending** job or run; this is not a FIFO queue or an approval receipt. The groups serialize participating jobs, **not** other API clients; GitHub does not offer an atomic multi-object compare-and-publish transaction.

## Trust and scope

`REVIEWED_MAIN_RELEASE_WORKFLOW_TRUST_BOUNDARY_ACCEPTED`: this procedure constrains the reviewed main implementation and assumes maintainers use it. `PLATFORM_LEVEL_UNREVIEWED_REF_WRITE_ISOLATION_NOT_ENFORCED`: a writer changing workflows or acting directly on a Release is not isolated by this application check. No unconfigured Environment name counts as approval. No extra long-lived publication credential is required. Only the Stage 1 Draft writer and Stage 2 final writer need release-write permission.

Linux amd64 is the only maintained formal target. Windows maintenance is paused;
ARM64 remains frozen. Historical assets and results stay unchanged. Preserve the known-limit statements from the versioned release notes and do not reinterpret technical qualification as resolving historical investigations.

Local Release and Candidate files use `.local/build/release/`; downloaded payload,
Draft roundtrip and smoke binaries use sibling directories under `.local/build/`.
This outer working path does not change the Candidate ZIP's `final/` plus
`RELEASE_NOTES.md`, archive member prefixes, or the four exact asset names.
Current formal maintenance/qualification/publication is native Linux amd64 only.
Windows amd64 maintenance is paused; both ARM64 targets remain frozen; macOS ARM64
is a development host. Historical platform receipts retain their original results.
