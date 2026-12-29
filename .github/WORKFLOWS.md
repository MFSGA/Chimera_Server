# GitHub Actions layout

The repository uses seven entry-point workflows and two shared local actions. Keep each workflow focused on one responsibility instead of copying setup and release logic between files.

## Workflows

| Workflow | Trigger | Responsibility |
| --- | --- | --- |
| `ci.yml` | `master` and `release-candidate-*` pushes, pull request, manual | Fast correctness gate: format, clippy, cross-platform tests, release-target builds |
| `dependabot-state.yml` | Pull request and review events | Sends an unprivileged notification for eligible Dependabot PRs. No checkout or write permission. |
| `auto-merge.yml` | Completion of `CI` or `Dependabot PR state` | Auto-merges eligible Cargo and GitHub Actions dependency PRs after required checks pass, then updates other eligible dependency PR branches so CI reruns on the new `master` |
| `xray-compatibility.yml` | Manual only | Runs a small real-client smoke suite against the checksum-verified pinned Xray binary |
| `proxy-throughput.yml` | Relevant pull requests, manual | End-to-end proxy throughput benchmark against the pinned Xray binary |
| `hysteria2-performance.yml` | Hysteria2-relevant pull requests, manual | RTT/loss/congestion benchmark under Linux netem |
| `release.yml` | Manual only | Generate an Xray-style UTC calendar version, validate/build a temporary release commit, then atomically advance `master` with the tag and publish |

Tag pushes do not run the ordinary CI workflow. A release already runs its own exact-SHA gates before creating the tag. The release preparation job checks out with `GITHUB_TOKEN` but sets `persist-credentials: false`, so that read-only credential cannot be reused by later Git commands. It pushes its temporary candidate branch with the repository `ADMIN_PAT` secret so the `push` event starts ordinary CI; `release.yml` waits for the unique successful `Required checks` job on that exact candidate SHA. The same repository-scoped secret is used by a separate, narrowly scoped Dependabot refresh step; its required permissions and restrictions are documented below. The final `master` and tag push still uses `GITHUB_TOKEN` and remains subject to branch protection.

## AI-assisted development governance

The authoritative Codex workflow and risk-based approval policy are in
[`docs/ai-development-governance.md`](../docs/ai-development-governance.md),
with independent review checks in
[`docs/ai-review-checklist.md`](../docs/ai-review-checklist.md).
Pull requests use `.github/pull_request_template.md`; confirmed failures
are recorded in `LESSONS.md`. These are **procedural rules**, not proof that
an autonomous coding or AI review GitHub Action has already been installed.

- The existing Rust CI jobs remain the authoritative mechanical quality gates.
  AI feedback is additive and cannot replace format, Clippy, Windows/Linux tests,
  feature-matrix checks or release candidate validation.
- The auto-merge workflow is limited to same-repository Dependabot Cargo
  dependency PRs and GitHub Actions pin-only PRs targeting `master`. It merges
  only after every required CI job succeeds and GitHub reports all remaining
  merge gates satisfied. Other `.github/**` and L3 changes remain manual. `master` requires CI but does not require a
  GitHub approval; repository review policy still applies to human-authored and
  out-of-scope PRs. Fork PRs are excluded, and labels do not grant authorization.
- AI review workflows must not run untrusted PR code with writable credentials
  or invoke privileged tooling on untrusted Issue/PR content.
- Stable releases remain **manual** via `release.yml`. Do not attach release
  publication to PR auto-merge, push events or an AI verdict.
- Any future nightly retrospective may suggest Lessons or PRs but cannot bypass
  review or weaken required checks.

## Shared actions

`actions/rust-ci-setup/action.yml` is for workflows that always run from the current repository revision. It owns stable Rust setup, Rust caching, and the pinned `cross` revision.

`actions/setup-pinned-xray/action.yml` owns benchmark Xray download and checksum verification. The selected version and checksum remain in `bench/.xray-version` and `bench/.xray-linux-64.sha256`.

The release workflow uses `actions/rust-ci-setup/action.yml` after it creates the candidate commit. Stable releases always start from the current `master`; historical backfills are intentionally kept out of the normal release path so the main workflow has one predictable versioning model.

`.github/scripts/release_version.py` owns the Xray-style calendar version and workspace-version edit. It formats the workflow's UTC date as `YY.M.D` (for example, `26.10.12`), writes that value to the workspace manifests and lockfile, and advances the final component when another release is made on the same date. Existing tags remain available as the changelog comparison point; generated versions must remain newer than the latest tag.

## CI contract

Ordinary CI runs four job groups and one aggregate. Keep all 12 job names in sync with the checks in `.github/scripts/auto_merge_after_ci.py`.

```text
lint            1    fmt, automation self-tests and Clippy
test            2    Ubuntu and Windows workspace tests
feature-matrix  5    default, minimal-vless, minimal-vless-tls, vless-reverse, vless-reverse-tls
build           3    Linux GNU, Linux musl and Windows MSVC release-target builds
required-checks 1    stable aggregate over every required CI job
```

Jobs run in parallel. A formatting failure should not hide a Windows compile failure, and one target failure should not cancel the other matrix entries.

## Xray compatibility smoke contract

`xray-compatibility.yml` is a manual smoke workflow and is not a required check. Select `master`
when dispatching it; a runtime check fails fast if another ref was selected. This check prevents
accidental ref selection but is not a security boundary: GitHub runs the workflow definition from
the selected ref. The job has read-only repository permissions, uses no secrets, and downloads Xray
through the existing checksum-verifying `setup-pinned-xray` action. It then runs exact ignored
real-client tests for VLESS over TCP, gRPC, and HTTPUpgrade against local TCP echo targets. The
workflow records the client version and Xray source-reference commit and uploads each test log for
30 days. A missing or unmatched test is treated as a failure rather than a successful empty run.

The client binary version comes from `bench/.xray-version` (currently `v26.7.28`) and its checksum
from `bench/.xray-linux-64.sha256`. This published client build is distinct from the checked-out
Xray source reference (`ref/xray-core` v26.10.10, commit
`701af60772cda123492f86e383e1fdba066614a9`); the workflow reports both and does not claim that the
older client binary is the reference source build. This smoke suite does not certify TLS/REALITY,
UDP, the full compatibility matrix, or Xray TUN/system-namespace behavior. Those checks still need
their explicitly recorded client versions and prerequisites.

Dependabot checks both Cargo and GitHub Actions dependencies daily. Updates are opened as separate PRs rather than grouped together, so independent updates can run CI in parallel. Repository administrators can also start a version-update check from **Insights → Dependency graph → Dependabot → Recent update jobs → Check for updates**.

`auto-merge.yml` checks successful PR CI completions and Dependabot PR/review state events. The live PR must be authored by `dependabot[bot]`, come from this repository, target `master`, be open and ready for review. Eligible changes are either Cargo manifests/lockfiles only, or GitHub Actions workflow/local-action YAML files whose complete diff only replaces immutable `uses: owner/action[/path]@<40-character SHA>` references with a different SHA for the same action. The Actions exception does not permit changes to `run`, permissions, triggers, expressions, local action logic, or any other workflow content. Ordinary PRs and other bots are skipped without changing their merge state. Dependabot PRs touching other `.github/**` paths, `docs/ai-*`, `ref/**`, `vendor/**`, release/install paths, `AGENTS.md`, `LESSONS.md`, `CODEOWNERS`, or any other file stay manual. Merge events are serialized per PR. The workflow checks every expected CI job on the matching head SHA and never checks out pull-request code or consumes its artifacts. It re-reads the PR, base, head and complete file list immediately before merging, and only proceeds when all of the following hold:

- The PR author is `dependabot[bot]`; it comes from this repository, targets `master`, is open, is not a draft, and its head has not changed since the successful CI run.
- The complete changed-file list is available and matches one allowed scope: Cargo manifests/lockfiles only, or immutable GitHub Actions reference replacements only. Other `.github/**` workflow edits and L3 paths are excluded.
- Required CI does not dispatch manual-only workflows such as release, compatibility-smoke, or performance workflows; an Actions pin update there receives the standard required PR CI, not a run of that manually dispatched workflow.
- The workflow does not classify dependency update versions; major Cargo or Actions updates are included if they satisfy the same diff, CI, and merge gates.
- Every expected CI job succeeded on that exact head SHA and run attempt.
- If the Jobs API has not exposed all expected jobs yet, the script re-reads it up to five times, two seconds apart. It fails closed with the remaining job names if the list is still incomplete; completed failed or duplicate jobs are not retried.
- `CHIMERA_AUTOMERGE_PROTECTION_CONFIRMED=true` is set. An administrator uses that variable to confirm that `CI / Required checks` still applies to the workflow token, no approval count is required on `master`, and no merge queue is configured. The configured administrator exception may remain; the Actions token must not be granted a bypass.
- The workflow accepts a `clean` merge state or `unstable` with `mergeable=true` after the required jobs pass. The synchronous merge API checks the verified head SHA and GitHub branch rules. If gates are still pending, it skips and retries on the next CI completion or PR event. It does not create a persistent GitHub Auto-merge request. The job uses `actions: read`, `contents: write`, and `pull-requests: write`, and executes only this trusted script from the default branch.

After an eligible Cargo or GitHub Actions Dependabot PR merges, the `workflow_run` refresh job waits for the merge job to finish, then checks the PR's live merged state and updates each remaining eligible Dependabot PR that is behind `master`. This handles the merge and refresh in the same workflow run; it does not rely on a `pull_request.closed` event that a `GITHUB_TOKEN` merge would suppress. The refresh step uses `ADMIN_PAT` only for the branch-update API so GitHub emits a normal `synchronize` event and starts CI on each new PR head. The job never merges those PRs; each must pass full required CI and merge checks on its updated head first. GitHub's strict required-check rule also blocks a PR that has not caught up with `master`.

The refresh job also handles a Dependabot PR merged manually through the normal pull-request event. There is no manual refresh entry point in this privileged workflow; after a missed refresh, a maintainer can update each eligible branch from its GitHub PR page or wait for the next successful eligible merge to refresh them. The script fetches the merged PR from GitHub and verifies it is a same-repository Dependabot PR targeting `master` with an allowed dependency-only diff before changing any other branch. The repository `ADMIN_PAT` must have `Contents: write` for release-candidate pushes and `Pull requests: write` for branch refresh; it must have no administration or bypass permission. The secret is exposed only to the narrowly scoped push and refresh steps. A missing or insufficient token permission makes the refresh job fail visibly without merging any additional PR.

The synchronous merge API does not support merge queues. The final live PR read and head-SHA pin also cannot atomically pin the base branch; if someone retargets a PR in the small interval before the merge request, GitHub may evaluate the then-current base. The workflow compares the base SHA and rechecks the file list immediately before merging to narrow this race.

The workflow skips when a prerequisite is absent. GitHub Actions `GITHUB_TOKEN` cannot read repository administration settings, so the workflow does not inspect branch protection or rulesets itself; setting the confirmation variable without required CI would allow an unsafe immediate merge. An administrator must verify the protections and set the confirmation variable before this automation can activate. GitHub's repository Auto-merge setting is not needed because the workflow uses only the synchronous merge API. The `master` protection was checked through the repository API; it keeps strict `Required checks` and has no approval requirement after this change.

Required CI and up-to-date branch protections remain enforced by GitHub when the workflow requests or completes an eligible Dependabot merge. GitHub no longer enforces an approval count for any PR on `master`; repository policy still expects human-authored PRs and Dependabot PRs outside the two narrow auto-merge scopes to be reviewed and merged manually. The administrator exception permits administrators to bypass the remaining protections for their own actions; the workflow token is not an administrator and must not be added as a bypass actor.

Build/reference rules:

- `chimera_server_proto/build.rs` and `chimera_geodata/build.rs` use vendored `protoc`. CI needs no system Protoc.
- `ref/shoes`, `ref/clash-rs`, and `ref/xray-core` are behavior references, not Cargo build dependencies; ordinary CI does not fetch submodules.
- GNU and Windows builds use native `cargo`; only musl uses `cross`.
- CI commands use the committed lockfile.
- Platform-specific code and ignored tests must still compile on every supported CI target unless explicitly guarded by `cfg`.

## Release contract

A release is an orchestration pipeline, not a second general CI system. The manual dispatch asks only for the release goal; the workflow generates the `YY.M.D` version from the UTC date so callers do not type a version manually.

```text
read current UTC date
            |
   format version as YY.M.D
            |
 update Cargo.toml + Cargo.lock
            |
 create temporary candidate commit/branch
            |
        +---------------------+-----------------------------+
        |                                                   |
        v                                                   v
 platform preflight + feature matrix + release gates   push candidate branch; CI starts
        |                                                   |
        v                                                   v
 Linux + Windows artifacts                         Required checks success
        |                                                   |
        +----------------------------+----------------------+
                                     |
                         verify artifacts + checksums
                    |
 re-check that origin/master did not move
                    |
 atomic push: master + annotated tag
                    |
             publish release
                    |
       delete candidate branch
```

The release candidate is a direct child of the `master` commit captured when the workflow starts. It is first pushed to a temporary `release-candidate-*` branch so all operating-system tests and release artifacts can validate the exact version-bump commit without modifying `master`. If validation fails, `master` and stable tags remain unchanged and cleanup removes the temporary branch.

The candidate release also runs the ordinary CI feature compatibility matrix, release-version
helper check, and locked builds on that exact commit. `ci.yml` listens for pushes to
`release-candidate-*`; the release preparation job uses the `ADMIN_PAT` repository secret only
for that candidate branch push, because a push made with `GITHUB_TOKEN` does not trigger another
workflow. Its checkout must keep `persist-credentials: false` so the read-only checkout token is
not retained as an HTTP auth header that could override the candidate-push credential. The candidate
CI job polls the Actions API and requires the unique `push` run for the
exact branch and full candidate SHA to complete successfully with one successful `Required checks`
job. This event supplies the check context GitHub accepts for protected branch updates; a
`workflow_dispatch` run is not a substitute. Keep the token repository-scoped with Contents write
and no administration/bypass permission. Its platform tests and release artifacts cover the same
Windows, Linux GNU, and Linux musl targets as normal CI before the tag can be published. If the
push, required check, or API verification fails or times out, publication is blocked and the
existing cleanup job removes the temporary candidate branch.

Before publication, the workflow verifies that remote `master` is still the original base commit. It then uses one atomic Git push for both the fast-forward of `master` and creation of the annotated stable tag. A concurrent change to `master` therefore fails closed and requires a fresh release dispatch.

Repository workflow permissions default to `contents: read`. The prepare job's `GITHUB_TOKEN` is read-only; `ADMIN_PAT` is exposed only to the candidate-push and Dependabot branch-refresh steps. Limit it to this repository, the required Contents and Pull requests write permissions, and no administration or bypass access. Candidate CI only reads Actions run data. The publish and cleanup jobs use `GITHUB_TOKEN` with `contents: write` for their narrowly defined release mutations. No stable tag or `master` version bump may become visible until candidate `Required checks`, both platform artifact jobs, and all expected checksum verifications have succeeded.

Release pages use the `Chimera Server vYY.M.D` title and a concise English release highlight,
platform downloads, compatibility link, and full changelog comparison. Release
archives follow the Xray-style platform ZIP layout for the targets Chimera currently builds:
Linux x86_64 GNU, Linux x86_64 musl, and Windows x86_64. Each archive contains the executable,
README, license, and a minimal example config; a sibling `.dgst` file contains SHA-256 and
SHA-512. The Linux installer downloads `Chimera-linux-64.zip`, verifies SHA-256, and extracts
the server binary. Cargo's three-part version field follows the same `YY.M.D` calendar format;
the components identify year, month, and day (or a same-day sequence) rather than SemVer
compatibility increments. Multiple releases on one UTC day use the next available final component,
matching Xray's same-day release sequence behavior.

The pinned Xray-core `v26.10.10` workflow builds and uploads artifacts after a GitHub Release is
published. Chimera follows its calendar version, platform ZIP, and `.dgst` conventions while
keeping candidate creation, cross-platform preflight, artifact verification, atomic tag/master
push, and Release creation in one gated workflow. This keeps the public tag and Release downstream
of the validation gates.

## Benchmark contract

Performance workflows are deliberately separate from correctness CI. They are path-filtered on pull requests and can also be dispatched manually for larger matrices.

The proxy job watches the main server build inputs, its three config templates and
Python probes. The separate Rust probe workspace, online comparison tools and
historical reports do not trigger a proxy build. HY2 also watches the QUIC
transport and the vendored Quinn sources. Changes to `bench/proxy_io.py` and its
tests run both probes. Neither path filter applies to required CI.

Both Python probes consume the complete SOCKS5 reply, wait for the upload
acknowledgement, then request the download explicitly and verify the echoed
bytes. Run `python3 -m unittest discover -s bench -p test_proxy_io.py` locally.
The previous SOCKS-only baseline used a different timer and accepted short
responses. It was retired. To compare matching runs from the same environment,
wrap the first JSONL output with `jq -s '{results: .}' first.jsonl > baseline.json`
and pass `--baseline baseline.json` to `bench/throughput.py`. Rows must match on
label, measurement version, payload size and run count. Only comparable uploads
receive the 10% regression warning.

Both benchmark workflows:

- use the repository-pinned and checksum-verified Xray binary;
- build Chimera in release mode with the lockfile;
- upload raw logs/results even when the benchmark fails;
- publish a readable GitHub Actions summary.

The throughput benchmark job is read-only. Its PR comment is handled by a separate best-effort job that does not check out PR code; failure to obtain comment permissions, such as on a fork pull request, must not turn a completed benchmark into a failed benchmark job.

## Maintenance rules

When changing workflow infrastructure:

1. Keep repository permissions at `contents: read` unless a specific job requires more.
2. Add shared setup to `.github/actions` only when historical checkout compatibility is not required.
3. Pin external build tools that are installed from Git rather than following their moving HEAD.
4. Avoid global secrets and environment variables unless every job needs them.
5. Prefer explicit job timeouts for network, benchmark, build, and release work.
6. Keep platform tests independent so one operating system cannot hide another operating system's failure.
7. Do not trigger `release.yml` merely to validate workflow edits; validate through ordinary CI and only dispatch a release when publication is explicitly requested.

## Dependency update policy

Dependency maintenance must preserve reproducibility and reviewability:

- Do not perform unrelated dependency upgrades during feature or bug-fix changes.
- Review dependency updates as behavior changes, including transitive changes that affect security, build reproducibility, or platform support.
- Keep `Cargo.lock` changes limited to intentional dependency updates or release version changes.
- Prefer updating dependencies through normal pull requests with CI coverage rather than changing versions directly in release workflows.
- Document compatibility-impacting dependency changes in the relevant change notes.

## Feature compatibility checks

Workflow changes and new capabilities must keep compatibility boundaries explicit:

- New protocol, transport, security, or platform capabilities require corresponding validation coverage before being described as supported.
- CI configuration must not silently skip required compatibility checks through feature flags, conditional jobs, or missing matrix entries.
- When a feature depends on optional Cargo features, verify the intended feature combination explicitly.
- Keep unsupported combinations visible through diagnostics or documentation rather than silently accepting them.

## Benchmark policy

Benchmarks are engineering measurements, not release substitutes:

- Benchmark changes must record the workload, binary versions, build mode, and environment assumptions.
- Compare measurements only when the client, server, transport, and security settings are equivalent.
- Avoid using benchmark results to justify compatibility claims unless correctness validation has also passed.
- Keep benchmark artifacts and logs available for investigation of regressions.

## GitHub Actions supply-chain policy

Actions and workflow dependencies must be controlled:

- Pin third-party GitHub Actions to reviewed versions or immutable references where practical.
- Avoid executing unreviewed remote scripts from workflows.
- Keep downloaded tools checksum-verified when they affect compatibility testing or releases.
- Limit workflow permissions and secrets to the smallest scope required by each job.
- Review changes to workflow dependencies with the same care as application dependencies.

## Version source of truth

Repository versioning must have one predictable source of truth:

- Workspace package versions and release tags must remain synchronized through the release workflow.
- Release automation calculates the next version from repository state rather than accepting arbitrary user-provided tags.
- Manual workflow inputs select the release increment or goal, not the final published version string.
- Development changes must not create stable release tags outside the documented release process.
