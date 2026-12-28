# Vectis Testing Guide

This document explains the current Vectis test suite, what each layer proves,
and how to run the tests consistently.

## Contents

[Testing Strategy](#testing-strategy) · [Release Validation and SCA](#release-validation-and-sca) · [Prerequisites](#prerequisites) · [Rust Checks](#rust-checks) · [Rust Crypto Integration Tests](#rust-crypto-integration-tests) · [PostgreSQL Storage Smoke Test](#postgresql-storage-smoke-test) · [Python HTTP Tests](#python-http-tests) · [Python CLI Tests](#python-cli-tests) · [Schemathesis OpenAPI Tests](#schemathesis-openapi-tests) · [Dynamic API Scanning With OWASP ZAP](#dynamic-api-scanning-with-owasp-zap) · [Performance Testing With k6](#performance-testing-with-k6) · [Native Fuzzing With cargo-fuzz](#native-fuzzing-with-cargo-fuzz) · [Aggregate Workflow](#aggregate-workflow) · [Test File Reference](#test-file-reference)

## Testing Strategy

Asymmetric identity tests cover every admitted algorithm with independent Botan
fixtures and numeric OIDs. They retain each public/private DER while changing
only the expected algorithm, including other parameter sets in the same family.
Exact expectations and the EdDSA/ML-DSA compact-signature slots have separate
matrices. Boundary regressions cover init, peers, operational cache loading and
SLH-DSA; encrypted fixtures are authenticated so failures reach semantic checks
rather than stopping at AEAD. Structural init/SLH fuzz targets deliberately do
not load DER and therefore do not prove algorithm/material correspondence.

`tests/config_contract.rs` classifies every registered environment variable by
meaning, consumer and activation condition. Set equality against the production
catalog makes an unclassified addition fail. Independent valid/invalid examples
exercise effective process and file values; isolated CLI cases cover delayed
failures, credential-bearing URLs, basenames and unrelated settings. Error
adapter tests verify explicit operational categories and synthetic driver errors without
requiring PostgreSQL in CI. Operational failures require integration tests, not
just successful parser execution.

Config reload tests cover missing and unreadable signature files and unreadable
config files: they require an exact generic `500` response and an unchanged
runtime snapshot. An adapter matrix covers both `ConfigErrorCategory` choices
against every `VectisError` variant, including the batch-budget error, and direct
or wrapped I/O causes. Both categories must return exact generic HTTP `500`
responses; independent semantic errors retain `400/403/404/409/413/429` contracts.
Logging tests inject diagnostic writers to check
once-per-kind reporting across write/flush, recovery, sanitization and a broken
diagnostic destination. Offline purge tests check that audit initialization
failures explicitly identify the pre-delete phase.

Additional regressions check bounded error-source traversal, cycles, nested SQLx
I/O causes without reclassification, and static errors without I/O. Log-name
tests cover the reserved operational namespace and prove that file-mode
conflicts fail before creating directories, while stdout permits coincident
names. A local subscriber captures config-load events for absent, empty valid,
populated valid and rejected files; success requires verification and semantic
validation, not merely an empty or nonempty runtime state.

Audit opening tests cover regular creation/append, final symlinks with existing
and absent targets, rejected directories, and accepted symlinked parents. Startup
tests ensure audit symlink targets remain untouched. CLI purge tests also reject
FIFOs with and without readers and Unix sockets under subprocess timeouts, with
unchanged database snapshots and sanitized errors. Descriptor tests verify that
the locked file is the one used by the writer after a path replacement and that
its resulting chain remains verifiable. Run filesystem/locking tests on Linux
and macOS; these checks do not establish resistance to hostile parent directories.

The existing `fuzz_config_loader` also checks basename acceptance and rejection,
preservation of valid text, and sanitized origin diagnostics. It performs no I/O;
its existing framing, target inventory and campaign budgets are unchanged.

Deterministic token coverage includes a 512-bit combined-key Wycheproof AES-SIV
known-answer vector (`aes_siv_cmac_test.json`, tcId 302), exact HKDF contexts,
Unicode maxima, tampering and strict
parsers. HTTP/CLI isolated cases exercise single/batch flows, independent grants,
subjects and lifecycle. The signed none/stored policy matrix is tested in single
and batch operations, including constructor guards, editor preservation/removal,
and unchanged derivation for previously issued subject tokens. Existing native `fuzz_tokenization_inputs`,
`fuzz_tokenization_roundtrip` and `fuzz_config_file` also cover the new family;
no separate workflow is required.

Vectis uses several test layers because each one protects a different part of
the system:

- Rust unit and property tests validate internal invariants without running a
  server.
- CLI tests validate local command behavior, config editing, and file isolation
  without requiring a running server.
- HTTP workflow tests validate the real API, storage, crypto flows, permissions,
  routing, and final app delivery behavior.
- Schemathesis validates that `doc/openapi.yaml` stays aligned with the running
  API through OpenAPI-based contract fuzzing.
- OWASP ZAP performs active dynamic security analysis against a disposable
  HTTPS API instance.
- k6 measures latency, throughput, and stability under load for a valid positive
  runtime flow.
- `cargo-fuzz` validates parser, validation, and canonicalization robustness
  against arbitrary byte input.

The layers are complementary. A passing HTTP workflow does not prove the OpenAPI
contract is accurate, and OpenAPI fuzzing or DAST does not replace
cryptographically valid happy-path tests. k6 does not prove correctness; it
measures how a known valid flow behaves under load.

## Release Validation and SCA

> The authoritative reference for pipeline architecture, triggers,
> blocking-vs-report policy, evidence and the release supply-chain chain of trust
> is [Pipelines.md](Pipelines.md). This section covers running and reasoning
> about these checks from a tester's perspective.

`Release Binaries` runs on `v*` tag pushes and manual dispatch. It calls the
local reusable CI and SCA workflows, and builds release packages in parallel
with validation. Every checkout explicitly selects the event SHA and records
the effective commit in the run summary. Nothing checks out `main` implicitly.

Publication requires successful metadata, all platform builds, both reusable
validations, and the non-publishing `release-ready` job. A failed, cancelled or
skipped prerequisite prevents publication. Manual dispatch exercises the gates
and readiness job but never uploads assets to a GitHub release. Cosign signing,
provenance and package verification retain their existing behavior.

Binary and image release workflows generate CycloneDX/SPDX inventories of the
actual executable or image, not a substitute scan of `Cargo.lock`. Missing or
invalid inventories, inconsistent components and failed image SBOM attestation
verification block publication or tag promotion. Manual runs without publication
retain evidence for 30 days. See [Build.md](Build.md#release-sboms) for scope,
Botan's separate native evidence, downloads and verification. SCA does not
generate these documents.

This establishes that the compiled commit passed the configured validation. It
does not establish reproducible builds or full test-suite execution against
every packaged platform binary; platform packages receive their smoke test and
the reusable CI suite runs on Linux.

`CI` (`ci.yml`) also runs directly on main pushes/PRs, manual dispatch and
reusable calls. Renaming the workflow preserves the `verify` and `integration`
job IDs, suites, budgets, caches and artifacts. Confirm displayed check names
in a real run before coordinating required-check changes; no remote protection
is updated by this rename.

The `verify` job uses **cargo-llvm-cov 0.9.0** to run Rust tests once with
`cargo llvm-cov --locked --all-targets --all-features --no-report`. After the
tests succeed, `cargo llvm-cov report` publishes its native table directly to
the Job Summary; report generation failures fail `verify`. Coverage measures
only Rust code exercised by these tests, without a minimum threshold. It does
not measure doctests, Python suites, external tests or native Botan code.
The `integration` job continues to run once against the ordinary,
non-instrumented binary. Because Release Binaries calls `ci.yml`, the same
coverage step also runs during releases.

### SCA policy and evidence

The SCA workflow runs on main pushes/PRs, daily at **04:17 UTC**, manual dispatch,
and reusable calls. Its three scans are independent: `Rust audit (main)`,
`Rust audit (fuzz)` and `Python lockfile audit`. The Rust matrix uses
`fail-fast: false`, so one lockfile failure does not cancel the other scan.

Dependency Review is an additional independent `dependency-review` job in
`sca.yml`, running only on pull requests. It retains the pinned Action, its
default findings policy and `comment-summary-in-pr: always`. Only this job
receives `pull-requests: write`; lockfile audits remain read-only. The reusable
release caller allows that permission to satisfy the workflow contract, but
Dependency Review is skipped on tag pushes and manual release runs.

Scorecard is an independent `Scorecard analysis` job in `sca.yml`, retaining
the pinned Action, `publish_results: true`, SARIF upload and five-day artifact
retention. It runs on main pushes, branch-protection-rule events on the default
branch, and daily at **04:17 UTC** alongside the lockfile audits, using SCA's
single cron. It does not run on PRs, manual dispatch or release tags.
Branch-protection events run only Scorecard, not the lockfile audits.

To preserve Scorecard publication, SCA has no workflow-level environment,
defaults or write permissions. Only the Scorecard job has `id-token: write`,
and its steps use only approved Actions, without shell steps or job environment.
The release caller permits `security-events: write` and `id-token: write` for
the reusable contract, but the audits do not receive them and Scorecard is
skipped there. The README badge URL remains unchanged. Verify a successful
publication and updated results on the default branch after migration; local
lint cannot validate OpenSSF's publication service.

| Context | Rust findings | Python findings |
| --- | --- | --- |
| Autonomous PR, push, schedule or manual (`ci`) | Blocking under current repository policy | HIGH/CRITICAL with a fix block |
| Called by Release Binaries (`release`) | Same blocking policy | Informational |

Only `ci` and `release` are valid reusable input values. Missing autonomous
inputs default to `ci`; explicitly invalid values fail. Technical failures,
timeouts, malformed reports, missing inventory and incomplete coverage block
in **both** contexts. Report-only is not permission to skip a scan.

Rust uses **cargo-audit 0.22.2**, executed from the checkout root with
`--file Cargo.lock` or `--file fuzz/Cargo.lock` and JSON output. It retains
`.cargo/audit.toml`, including existing ignores and nonblocking warnings; no
new exceptions or warning-denial flags are introduced. The workflow checks for
a valid dependency report and propagates cargo-audit's original exit status,
without recalculating its policy. The CI workflow no longer duplicates this
audit; the local `tests.sh` audit remains unchanged.

Python uses the SHA-pinned Trivy Action and **Trivy 0.70.0**, filesystem mode,
`--include-dev-deps`, all-package JSON inventory, all severities and unfixed
vulnerabilities. Its input directory contains only copies of `uv.lock` and
`pyproject.toml`, excluding installed packages, caches, build targets and corpora
by construction. A short Python-standard-library block inside the workflow
compares the inventory against all externally resolved names/versions in
`uv.lock`, excluding the virtual project; it does not reconstruct a dependency
graph. Both `fuzz` and `dast` groups must be present, including locked
Schemathesis and PyYAML. Zero vulnerabilities alone do not demonstrate coverage.
The Python scan uses its own empty ignore file, independent of image exceptions.
Its existing JSON is converted to native SARIF by the same Trivy installation,
without another scan, and published to GitHub Code scanning as `trivy-python`.
All severities and unfixed findings remain visible, independently of the
CI/release blocking policy. Conversion and upload run even after policy findings
fail the gate; technical failures remain blocking. SARIF is included in the
existing evidence artifact. Fork and Dependabot PRs skip only Code Scanning
upload, not scanning, policy validation or artifact retention. Package locations
retain the original report paths; their presentation against `uv.lock` must be
verified in Actions.

Each scan attempts evidence upload with `if: always()`, retaining JSON reports,
available diagnostics, commit/context and version information for **30 days**.
Artifacts have distinct scan/run/attempt names. A job stopped before scanning
may have only partial evidence; its missing report is not considered success.
Raw Python reports retain unfixed and lower-severity findings even when they
do not block. Neither findings policy changes the image scanner's thresholds.

### SAST workflow

See [Pipelines.md](Pipelines.md) for the authoritative SAST policy, triggers and
SARIF categories. `SAST` (`sast.yml`) consolidates CodeQL, Semgrep CE, Gitleaks
and zizmor as independent jobs, without dependencies between scanners. Action pins, scanner
versions, findings policies, artifacts and SARIF categories remain unchanged.
Permissions and concurrency are scoped per job; one scanner does not cancel
another. CodeQL retains its Actions/Rust matrix with `fail-fast: false`.

CodeQL, Semgrep and Gitleaks run on main pushes/PRs and manual dispatch.
SAST has no scheduled runs. zizmor retains main pushes and PRs against any
branch, without manual execution. Other scanners
are skipped for PRs targeting branches other than main. Existing fork-PR upload
handling remains unchanged.

Gitleaks also publishes its existing, natively redacted `results.sarif` as
`gitleaks` in GitHub Code scanning, including when findings fail the scan step.
This creates Code Scanning alerts, not native Secret Scanning alerts. Fork and
Dependabot PRs skip this upload but retain the scan, summary and artifact.
Python/Trivy and Gitleaks uploads use job-scoped `security-events: write` and
wait for GitHub processing. Upload errors fail the job and do not replace or
neutralize existing scanner or policy failures.

Confirm required checks and code-scanning tool status in a real PR after
migration, including a fork PR when available. Workflow-specific ruleset
references may need owner updates; this change does not edit remote protections.

### Verification before merge

Run workflow linting:

```sh
actionlint .github/workflows/ci.yml .github/workflows/sca.yml \
  .github/workflows/release.yml .github/workflows/sast.yml
git diff --check
```

Validate the inline gate blocks using temporary fixtures for both contexts,
fix/no-fix severities, invalid reports, missing coverage and technical failures.
There are no external SCA helper scripts or permanent gate-test harness.
Verify shell selection against a disposable fixture with a syntax error in a
script other than the first, including a name
with spaces. The workflow checks each selected file separately and logs its
count and name.

Before merge, verify the real Trivy report's group coverage and compare both
cargo-audit lockfile invocations with an isolated no-policy run against the same
advisory database. If current lockfiles do not exercise ignored advisories, use
a temporary synthetic lockfile containing affected packages; do not edit the
repository policy or lockfiles for that experiment.

After the changes are available on a review branch, use manual Release Binaries
dispatch to verify a single SHA across builds/scans and successful readiness
without publication. Repeat on a disposable branch with a deliberately failed
gate: readiness and publication must remain skipped, and independent SCA scans
must retain evidence. Local lint/tests do not replace this remote acceptance
check. Do not mark acceptance complete until these runs have been inspected.

For rulesets, retain the existing CI checks and require the three standalone
SCA check names above after confirming their displayed names in a real PR run.
If Dependency Review is already required, confirm its check under SCA and
update any workflow-specific ruleset reference before retiring the old check.
Reusable release runs may display caller prefixes. Updating remote protections
requires separate owner authorization; these workflow changes do not update
rulesets automatically. The added CI repetition during release is intentional;
measure its duration rather than assuming a fixed cost.

## Prerequisites

Token deletion coverage includes independent permissions, lifecycle, repeated
deletion, and races with one-time consumption in the positive HTTP suite.
The `token_delete` HTTP fuzz target mutates delete input. SQLite tests also
cover corrupt envelopes and rollback on DELETE or COMMIT failure.
The optional PostgreSQL deletion test requires a dedicated test database with
the Vectis schema:

```sh
VECTIS_TEST_POSTGRES_DSN='<test-dsn>' cargo test explicit_delete_is_atomic_and_single_use -- --ignored
```

Rust checks require the normal Rust toolchain used by the project.

The `token_batch_budget` HTTP fuzz target checks rejection of repeated reusable
tokens whose envelopes exceed 5 MiB, then verifies a smaller batch returns its
complete plaintexts. The positive HTTP suite additionally checks one-time tokens
remain available after budget rejection and that accepted responses may exceed
2 MiB. Storage tests cover exact limits, duplicate accounting and overflow;
PostgreSQL budget tests require `VECTIS_TEST_POSTGRES_DSN` and `--ignored`.

Subject-key HTTP cases cover independent grants, concurrent creation, subject
isolation, one-time batch races and deletion/recreation without legacy fallback.
Storage contracts run on SQLite and optionally on disposable PostgreSQL:

```sh
VECTIS_TEST_POSTGRES_DSN='<migrated-test-dsn>' cargo test postgres_subject_contract -- --ignored
```

The tokenization input and config fuzz targets accept `subject` and
`subject_mode`; the separate `fuzz_tokenization_roundtrip` crypto target also
checks authenticated seed opening, subject-key round trips and seed replacement.

Python tests are executed with [uv](https://docs.astral.sh/uv). Do not run the
Python scripts directly with `python3` for the standard workflow; use `uv run`
so the pinned interpreter and dependency groups are used consistently.

Native fuzzing requires:

```sh
cargo install cargo-fuzz
rustup toolchain install nightly
```

`tests_cargo-fuzz.sh` resolves the selected nightly toolchain through `rustup`
and prepends its binary directory to `PATH`. This also keeps nested Cargo
invocations on nightly when the system default comes from Homebrew or another
package manager.

GitHub Actions also runs all native fuzz targets weekly and on manual dispatch
through `.github/workflows/fuzz.yml` (FUZZ). The automated run uses the pinned
`nightly-2026-08-01` toolchain and `cargo-fuzz` 0.13.2.

## Rust Checks

Run these before submitting changes:

```sh
cargo fmt
cargo check
cargo clippy --all-targets --all-features -- -D warnings
cargo test
```

The optional live Cloudflare NTS interoperability check is intentionally ignored
by the normal suite because it requires external network access:

```sh
cargo test cloudflare_nts_smoke_test -- --ignored
```

`tests/integration/tls/tls.sh` is the canonical local TLS happy-path test; CI runs it
through `tests/ci/test-tls.sh` using the built artifact. It starts Vectis in
production HTTPS mode with a temporary self-signed certificate, drives the CLI
through health checks, creates signed config and profiles, exercises local
cryptographic operations, and verifies the audit log. The CLI disables
certificate verification only for this ephemeral self-signed test, so the
scenario validates HTTPS transport and CLI/server integration, not CA trust.

`cargo test --test tls_provider` checks AWS-LC initialization in an isolated
process, TLS 1.3 hybrid/classical negotiation and TLS 1.2 interoperability. It
uses OpenSSL to create a temporary certificate, checks trusted HTTPS without
disabling verification, and rejects untrusted, expired and wrong-hostname
certificates. Production runtime clients, the CLI and editor public-key fetch
also reject the untrusted laboratory certificate. No certificate is installed
in the system trust store and the temporary private key is removed afterward.

`cargo test` covers unit and property tests for validation, canonical JSON,
config loading, permissions, routes, remote routes, lifecycle policy, signing
input parsing, hash-chained audit records, hybrid-signed checkpoints, and their verification, and related
internal behavior.

## Rust Crypto Integration Tests

Run the focused Vectis/Botan integration smoke tests with:

```sh
cargo test --test crypto_integration
```

These tests do not try to duplicate Botan's own primitive test suite. They
validate Vectis' contract with Botan: supported algorithm names, DER/raw key
handling, profile key material generation, key validation, hybrid XECDH + ML-KEM
composition, HKDF-derived message keys, and symmetric encryption/decryption.

## PostgreSQL Storage Smoke Test

PostgreSQL is optional and is not required for the default test loop. When a
local PostgreSQL instance is available, apply the reference schema manually and
run Vectis with the PostgreSQL backend:

```sh
psql "postgres://vectis_usr:123456@127.0.0.1:5432/vectis" -f src/db/postgres_schema.sql
VECTIS_STORAGE=postgres \
VECTIS_POSTGRES_DSN='postgres://vectis_usr:123456@127.0.0.1:5432/vectis' \
cargo run -- serve
```

Then run the HTTP workflow. This validates the storage backend through the real
API. Vectis does not apply migrations and does not create PostgreSQL tables at
runtime.

## Python HTTP Tests

FPE coverage includes signed ASCII presets and Unicode custom alphabets,
optional authentication tags and authenticate-before-FF1 checks. Unit tests use
a thread-local counter to ensure no decrypt is attempted when any batch tag
fails. HTTP/CLI and existing fuzz targets cover required/forbidden tags, strict
encoding, context mutation and legacy outputs without a tag.
Coverage also includes preserved separator positions, effective-domain rejection and all-or-nothing
batch errors. CLI tests cover selector replacement, case inheritance/removal and
invalid edits without writes. Native `fuzz_fpe_roundtrip` exercises legacy,
preset and Unicode profiles, including insufficient effective domains; curated
input/config seeds cover incompatible selectors, nulls and overlap. Legacy
serialization and a deterministic ciphertext vector are regression-tested.

Stored FPE coverage shares an existing tokenization subject across both
capabilities, with authenticated and unauthenticated single/batch operations.
Tests cover FPE-only grants, creator-profile resolution, missing subjects,
deletion/recreation, lifecycle and strict CLI subject flags. Native round-trip
fuzzing includes stored contexts; input/config seeds include nullable subjects
and subject modes that must be rejected.

Subject symmetric coverage uses the same seed across tokens, FPE and symmetric
without token grants for the symmetric client. Tests cover canonical AAD,
tampering, missing/incompatible creator profiles, deletion/recreation, lifecycle,
strict CLI flags and legacy envelopes. Unit tests reject missing prepared
contexts and corrupt seeds with no fallback; native AEAD fuzzing covers derived
subject keys and failure under another seed or the general key.

The positive suite races eight subject creations and expects one `201` and
seven `200` responses with the same ID and unchanged seed. Storage tests cover
transactional token purging, stale-generation writes and encode/delete races.
Run its isolated server with
`VECTIS_MAX_CONCURRENT_CRYPTO=8` (or greater) so crypto admission does not turn
this storage-uniqueness check into an overload test. The CI integration runner
sets eight slots explicitly; the production default remains unchanged.

Install/sync the base Python environment:

```sh
uv sync
```

The HTTP suite is structured so that adding a case is adding one function:

- `tests/integration/http/cases/` holds the endpoint contracts, one module per
  capability (`positive_*.py` / `negative_*.py`). A case is a function decorated
  with `@cases("capability.contract")`, and each module exposes the resulting
  `CASES` tuple. `cases/registry.py` is the only place that composes the ordered
  execution across modules.
- `tests/integration/http/lib/` is private to this suite: transport clients,
  assertions, the `HttpTestContext` (`ctx`), configuration transactions,
  fixtures, and the case runner. Each suite owns these helpers and must not
  import another suite's private `lib/`. Only executable resolution is shared
  through `tests/support/vectis.py`.
- A case receives `ctx`: `ctx.http` for status-preserving requests, `ctx.client`
  for successful authenticated ones, `ctx.expect`/`ctx.require` for assertions,
  `ctx.set_*`/`ctx.write_config()` for signed-config changes (both config files
  are restored and reloaded during cleanup), and `ctx.fixtures` for ordered
  shared state produced by earlier cases.
- Counting: a negative case counts its `weight` (default 1); a positive case
  returns `CaseResult(passed=N)`. `http_positive.py` runs the positive suite
  with `require_result=True`, so a positive case that forgets its `CaseResult`
  fails loudly instead of silently undercounting the total.
- `tests/integration/http/lib/test_lib.py` holds structural guards, run with the
  standard-library runner (no server needed):

  ```sh
  PYTHONPATH=tests/integration:tests/integration/http \
    python3 -m unittest discover -s tests/integration/http/lib -p 'test_*.py'
  ```

  They keep the split from regressing: every declared `CASES` module must be
  composed by the registry and use the `@cases`/`ctx` model. Shared fixtures and
  assertions remain forbidden; `support.vectis` is the sole allowed shared helper.

### Adding an HTTP case

1. Put the endpoint-specific contract in the appropriate `cases/positive_*.py`
   or `cases/negative_*.py` module. Split a capability into its own module when
   it would make the existing one hard to scan.
2. Add a function decorated with the module's `@cases(...)` decorator. Adding a
   case is adding one function — no manual tuple entry and no registry edit for
   the case itself:

   ```python
   from lib.casekit import CaseSet

   cases = CaseSet()  # once, near the top

   @cases("tokenization.decode-rejects-unknown-profile")
   def _(ctx):
       status, _ = ctx.http.post("/token/decode", {"profile": "nope", ...})
       ctx.expect(status, 400)

   CASES = cases.tuple()  # once, at the bottom
   ```

   Only a *new module* needs an explicit entry in `cases/registry.py`; the
   `lib/test_lib.py` guards fail if you declare a `CASES` module the registry
   never composes.
3. The case receives `HttpTestContext` as `ctx`. Use `ctx.http` for
   status-preserving requests (keeps 4xx/5xx), `ctx.client` for successful
   authenticated requests, `ctx.expect`/`ctx.require` for assertions, and
   `ctx.fixtures` for ordered, suite-local shared data (positive cases currently
   also use the `ctx.artifacts` dict for the same purpose).
4. Change signed configuration through `ctx.set_*`, `ctx.write_config()`, or
   `ctx.write_unsigned_config()`. The context transaction restores both config
   files and reloads the restored runtime state during cleanup.
5. Counting: a negative case counts its `weight` (default 1); a positive case
   returns `CaseResult(passed=N)` with the number of sub-checks it makes. Use
   `@cases(..., weight=0)` for a setup/bootstrap case that counts nothing.
6. Keep endpoint-specific assertions next to the case. Move an abstraction into
   `lib/` only when more than one HTTP capability needs it.

The registry's order is intentional: positive runtime-metrics assertions run
after all capabilities have emitted metrics; negative authorization setup creates
fixtures reused by later groups, and config/lifecycle cases mutate and restore
shared state in sequence. Weighted positive cases must return `CaseResult` rather
than silently falling back to one result. Library tests enforce that case modules
are registered and do not reintroduce module-global configuration bridges.

The integration runner allows eight concurrent crypto workers for the eight-way
subject-create test, keeping its outcome about storage uniqueness rather than
machine-dependent admission rejection. The TLS laboratory owns its SQLite path
before invoking Vectis and verifies audit even if graceful shutdown reports an
error. These are isolated fixtures, not changes to production defaults.

## Python CLI Tests

Run the local CLI suite with:

```sh
uv run tests/integration/cli/cli_all.py
```

`tests/integration/cli/cli_all.py` runs:

- `tests/integration/cli/cli_init.py`: init overwrite protection and custom init file handling.
- `tests/integration/cli/cli_positive.py`: local `vectis config init`, section list/edit
  commands for `routes`, `remote-routes`, `permissions`, `fpe`, `token`, and full
  `config list` happy paths.
- `tests/integration/cli/cli_negative.py`: duplicate names, invalid fields, missing records, and
  mutation safety, including missing config files and overwrite refusal.

The CLI tests isolate runtime files with temporary paths:

```text
VECTIS_CONFIG_PATH
VECTIS_CONFIG_SIGN_PATH
VECTIS_INIT_KEYS_FILE
VECTIS_UNSEAL_KEY_FILE
```

They must not read or write the repository's real `config.json`, `init.json`,
`.unseal_key`, or `.env`.

Most CLI tests are local and do not need Vectis to be running. An optional
remote-route public-key import case can run when a server is available:

```sh
uv run tests/integration/cli/cli_all.py --base-url http://127.0.0.1:3000 --apikey <VECTIS_APIKEY>
```

Run the positive and negative HTTP suite against a running Vectis instance:

```sh
uv run tests/integration/http/http_all.py --base-url http://127.0.0.1:3000 --apikey <VECTIS_APIKEY>
```

`tests/integration/http/http_all.py` runs:

- `tests/integration/http/http_positive.py`: valid end-to-end workflows, including FPE and
  reversible tokenization.
- `tests/integration/http/http_negative.py`: invalid input, denied permission, lifecycle, and
  error-path checks, including FPE/tokenization validation failures.

Run targeted manual HTTP fuzzing with:

```sh
uv run tests/security/fuzz/http_fuzz.py --base-url http://127.0.0.1:3000 --apikey <VECTIS_APIKEY>
```

`tests/security/fuzz/http_fuzz.py` is a targeted mutation helper. It is separate from
Schemathesis and is useful for project-specific negative cases. It mutates
seeds across crypto profiles (ChaCha20 and AES-GCM variants) with domain-aware
mutations, and drives a table of targets (`--target`). Alongside the generic
surface targets, it includes deterministic contracts for compact hybrid
signatures (`compact_signature_integrity`), lifecycle (`lifecycle_contract`),
reusable and one-time token behavior, batch ordering and atomicity
(`*_batch_contract` and `index_batch_transaction`), and the single-item
cryptographic capabilities. `compact_signature_integrity` creates fresh tokens
and verifies the ML-DSA-before-EdDSA failure order for every compact segment.
`subject_contract` verifies `201/200` idempotent creation, preservation of the
seed on retry, and token unavailability after deletion and recreation. It uses
fresh names per iteration and redacts names, plaintexts and tokens in artifacts.
`time_attest_offline` temporarily configures loopback-only unavailable sources
and verifies the fail-closed `502` contract without using the Internet or
affecting readiness. `http_protocol` checks the 2 MiB request boundary,
content type, empty-body, method, and per-response latency contracts.
`lifecycle_contract` verifies that
new use requires an active KID, retired keys retain only historical
decrypt/verify capability, and disabled, compromised, and destroyed keys are
blocked consistently. Secret sharing has no batch endpoint. The `no_body`
target checks endpoints called without a body where that shape is useful.
Beyond crash/status hygiene it runs semantic oracles that flag verification,
AEAD, FPE, tokenization, batch-atomicity, lifecycle, and config-integrity
bypasses, plus a secret-leak oracle that fails any response containing the API
key or the on-disk unseal key; the entry point reads `.unseal_key` only to feed
that oracle, never to unseal. `--self-check` tests those oracles and campaign
measurements offline. Output ends with `SUMMARY fuzz passed=<N> failed=<M>`
(non-zero exit if any case failed or the server is unhealthy afterward). Run it
only against a disposable instance you own.

The harness combines random mutation with regression scenarios. Local runs
default to root seed `1337`; `--seed <integer>` selects a reproducible sequence
of mutation decisions when fixtures are identical. Each target has an independent
RNG derived using SHA-256 (`http-fuzz-target-seed-v1`), so selection or execution
order does not change another target's RNG. This does not reproduce server-generated
KIDs, signatures, ciphertexts, state or race scheduling. Findings include both
the root seed and derived target seed; rerun using the root seed and `--target`.

Use fresh exploration seeds with:

```sh
uv run tests/security/fuzz/http_fuzz.py --random-seed --mutation-only \
  --iterations 100 --summary-json .ci/http-fuzz/exploration.json
```

`--random-seed` generates and prints a 64-bit root seed before requests and is
mutually exclusive with `--seed`. `--mutation-only` selects body, path, headers
and config mutation targets, excluding deterministic scenarios and no-body probes.
An incompatible `--target` is rejected before bootstrap.

`--summary-json <path>` records run configuration, target seeds, completed cases,
passed/failed counts and primary status distributions. Status counts exclude
setup, downstream requests and health probes: they measure the response supplied
to the case oracle, not all HTTP traffic. Mutation targets also report generated,
unique and duplicate inputs. Fingerprints use complete input before description
truncation, never valid auth headers or responses, and remain only in memory.
Reports contain aggregate counts, not payloads, credentials or fingerprints.
Uniqueness is scoped to one target in one run; fresh fixtures make cross-run
comparisons unsuitable as accumulated coverage. The harness has neither
instrumented coverage nor an evolving corpus; saved findings are not seed input.
A run without findings does not establish saturation or absence of vulnerabilities.

The config mutation oracle predicts file-read rejection from complete bytes:
invalid UTF-8 or more than 8 MiB for `config.json` / 1 MiB for `config_sign.json`
must return exactly HTTP `500` with `{"error":"internal server error"}`. It compares
permission, route and remote-route listings before and after those rejected
reloads; this checks observable state, not every internal profile. A `500` for an
in-bounds UTF-8 mutation remains a finding. JSON/signature validation failures,
transport failures, secret detection and liveness checks retain their existing
rules. Mutated files are restored to baseline even if case execution raises.
Offline self-checks cover these boundaries and rejected-reload state changes.

`campaign.py` length-prefixes fingerprint components to prevent ambiguous
concatenations. Semantic oracles require exact response key sets where the
contract specifies them and treat accepting a non-object mutation with `200` as
a failure. Signed-config mutations compare observable loaded counts rather than
raw JSON bytes, avoiding false positives from equivalent canonical content.
One-time races scan complete responses for plaintext leakage, and blind-index
atomicity scenarios use fresh plaintexts so prior persisted rows cannot invalidate
the expected-missing baseline. Time-source failure probes respect admission
spacing; key-reload scenarios use their administrative response budget rather
than the malformed-input latency budget.

CI keeps the complete regression pass (`--seed 1337 --iterations 300`) and adds
an exploratory pass (`--random-seed --mutation-only --iterations 100`). The latter
still runs after regression findings if Vectis remains ready. Either failure fails
the step. Both JSON summaries are published for 30 days as
`http-fuzz-summaries-<run_id>`, with a Job Summary showing seeds, results and input
diversity. Missing reports are identified explicitly. Findings retain their
existing failure artifact publication.

The fuzz client uses direct HTTP/HTTPS connections with certificate validation,
without automatic redirects or environment proxies. Each request has a 15-second
deadline shared by upload and response reading. If the server rejects an upload
early, the client attempts to read the HTTP response on the same connection after
a broken pipe or reset; it never resends the request. Only a complete HTTP response
is accepted. A disconnect without a response remains status `0` and a finding,
even when a subsequent health probe succeeds.

The `token_delete` oracle checks the exact success shape and detects fixture-issued
tokens in response JSON strings (including nested values and keys) or non-JSON
text. Mutated tokens are checked as complete JSON values, not arbitrary
substrings: a mutation to `"t"` must not flag an ordinary error mentioning
`token`. Only the exact top-level `ref` echo in a successful response is exempt;
reflection elsewhere remains a finding. This does not attempt to attribute
arbitrary short fragments to a token leak.

Findings use `http-fuzz-finding-v3`. The JSON records seeds, case index, transport
phase, exception type/errno, request byte counts and timing, without arbitrary
exception messages or authentication headers. Body previews are at most 2,000
characters and explicitly marked when truncated. Each `responses` entry records
`response_body_preview` from the client's decoded response text and
`response_preview_truncated`, including for GET and empty responses. When that
exchange has a request body, its evidence is separate: `request_payload`,
`request_body_preview` and `request_preview_truncated`. Complete request bodies and
mutated config files are saved only for findings, as sibling `.payload.gz` files;
multi-request cases may include additional `.request-N.payload.gz` files. Payload
references include original and stored uncompressed sizes and SHA-256 hashes.
The declared API key and unseal key are redacted before previews and payloads are
written. A payload marked `redacted` is not a byte-for-byte reproduction of the
original. Summaries remain aggregate-only.

Historical v2 artifacts are not rewritten. Their `responses[].body_preview`
contains the submitted request body, not the actual HTTP response; those artifacts
cannot reconstruct the original response text. The top-level request payload
references retain their meaning in v3. Response previews are bounded decoded
text, not complete original wire bytes; response files and headers are not saved.

Payloads are published before their JSON metadata using atomic file replacement.
Storage failures propagate; existing artifacts, including historical truncated
ones, are not overwritten. To inspect a downloaded payload:

```sh
gzip -dc crash_<target>_<seed>_<index>.payload.gz > request-body.bin
sha256sum request-body.bin
```

Compare the uncompressed bytes with `stored_bytes` and `stored_sha256` in the
JSON, not the hash of the compressed file. Saved payloads may contain synthetic
sensitive test data; run and retain findings only for disposable laboratories.
There is no automatic replay command for this format.

`--self-check` includes offline transport and artifact regressions. To also run
disposable HTTP/HTTPS early-rejection tests (requires OpenSSL and local sockets):

```sh
uv run python -m unittest discover -s tests/security/fuzz -p test_fuzz_io.py -v
```

`http_fuzz.py` is only the entry point; the substance lives in sibling modules:
`targets.py` (the `TARGETS` table, one dict per target, and the runners),
`seeds.py` / `mutations.py` (domain-aware seed corpora and mutators),
`oracle.py` / `semantics.py` (the leak oracle and per-capability semantic
oracles), `campaign.py` (seed isolation and aggregate measurements), and
`self_check.py` (offline self-tests). Each of `client.py`, `config.py`,
`reporting.py` and `credentials.py` is private to this suite.

To add a target:

1. Add a seed factory (and any mutator) in `seeds.py` / `mutations.py`.
2. Append one dict to the `TARGETS` list in `targets.py`:

   ```python
   {"name": "my_capability", "runner": run_body, "seed_factory": my_seeds,
    "auth": True, "semantic": my_semantic_oracle},
   ```

   `run_body` covers most body endpoints; use a dedicated runner (e.g.
   `run_http_protocol`, `run_batch_contract`) for richer contracts. `--target`
   picks the new name up automatically because `TARGET_NAMES` is derived from
   `TARGETS`.
3. If the target asserts a semantic contract, add its oracle in `semantics.py`
   and cover it in `self_check.py` so `--self-check` protects it offline.

Cloudflare validation is deliberately manual and opt-in:

```sh
VECTIS_TIME_ATTESTATION_LIVE=1 \
uv run tests/manual/time_attestation_cloudflare.py \
  --base-url http://127.0.0.1:3000 --apikey <VECTIS_APIKEY>
```

It validates a complete authenticated NTS and verified Roughtime response, but
does not require `server_clock.acceptable: true`. It is not part of `tests.sh`,
CI, release workflows, or normal HTTP fuzzing.

For a disposable SQLite walkthrough that prints real HTTP requests and responses
as it runs, use `python3 tests/manual/http_happy_path.py`. It creates one API key,
one KID and one shared subject, chains local happy paths, and uses exactly three
items per batch. Protected messaging is excluded; live time attestation requires
external connectivity. This tool is also manual-only. See
[the manual walkthrough guide](../tests/manual/README.md) for cleanup, retained
debug labs and offline tests.

## Schemathesis OpenAPI Tests

Install/sync the fuzz dependency group:

```sh
uv sync --group fuzz
```

Run the default safe profile:

```sh
uv run tests/security/openapi/http_schemathesis.py --profile safe --base-url http://127.0.0.1:3000 --apikey <VECTIS_APIKEY>
```

Run the prepared profile:

```sh
uv run tests/security/openapi/http_schemathesis.py --profile prepared --base-url http://127.0.0.1:3000 --apikey <VECTIS_APIKEY>
```

Run the full contract only in disposable environments:

```sh
uv run tests/security/openapi/http_schemathesis.py --profile all --base-url http://127.0.0.1:3000 --apikey <VECTIS_APIKEY>
```

Schemathesis uses `doc/openapi.yaml` by default.

- `safe`: read-oriented endpoints only; does not intentionally mutate state.
- `prepared`: creates real keys, writes and signs temporary test config, reloads
  it, and injects a real KID example into a temporary OpenAPI schema.
- `all`: runs the full OpenAPI contract against prepared state and may mutate
  runtime state.

Schemathesis helps confirm that the OpenAPI schema and backend validation stay
in sync. It does not replace `tests/integration/http/http_positive.py`, which remains the source
of cryptographically valid happy paths.

## Dynamic API Scanning With OWASP ZAP

> Pipeline-level DAST policy (report-only, exit-code mapping) and the ZAP
> false-positive triage are documented in [Pipelines.md](Pipelines.md). This
> section explains the scan itself and how to run it.

GitHub Actions runs an OWASP ZAP API Scan on main pushes/PRs and manual dispatch
through `.github/workflows/dast.yml` (DAST). This is an active DAST scan: ZAP
imports the OpenAPI contract and sends attack payloads to the described API.
Run it only against systems that you own and are explicitly authorized to test.

There is no scheduled DAST run. A new commit cancels the previous execution for
the same event/ref, including an updated PR. Fork PRs use read-only permissions
and synthetic credentials from the disposable lab, without repository secrets.

The workflow never targets a deployed Vectis instance. Its dedicated
`tests/security/zap/zap_scan.sh` runner creates a disposable HTTPS node with temporary
SQLite storage, init material, signed profiles, an operational KID, and a
synthetic application API key. That identity has only data-protection and
signing permissions; administrative, lifecycle, messaging, routing, and time
attestation operations remain denied. The complete laboratory is removed after
the scan.

ZAP, Schemathesis, and `tests/security/fuzz/http_fuzz.py` answer different questions:

- ZAP looks for common API and web security vulnerabilities through active and
  passive scanner rules.
- Schemathesis checks whether generated requests and observed responses conform
  to `doc/openapi.yaml`.
- `tests/security/fuzz/http_fuzz.py` applies Vectis-specific mutations and semantic oracles.

The initial ZAP policy is report-only. Scanner exit codes that indicate alerts
do not fail the workflow, but Docker failures, scanner errors, and timeouts do.
Before scanning, the laboratory creates one KID, a limited application API key,
and one shared subject (created with bootstrap credentials, without granting
subject creation or admin to the scan identity). Signed profiles cover symmetric,
authenticated FPE, reusable random tokens, deterministic tokens, MACs, indexes,
masking, commitments, sharing and signatures. Subject-aware families have
separate `none` and `stored` profiles. The application identity is explicitly
checked to receive `403` from an administrative endpoint.

`zap_fixtures.py` sends valid synthetic requests to every selected operation,
using the laboratory TLS certificate and no personal proxy. Create results feed
verify/decode/combine requests; round trips, positive verification results and
three-item batch ordering are checked. A preflight failure stops preparation
before ZAP. Numeric fixtures are distinct 16-digit synthetic identifiers with
leading zeros and invalid Luhn checksums, intentionally avoiding card-like
plaintexts while keeping PII detection enabled. This does not guarantee that
random cryptographic outputs cannot incidentally match a detector. The file
`preflight.json` records its state and completed operations
without payloads or credentials. `sql-probes.json` separately records baseline
and boolean SQLi probe responses for MAC and commitment verification, single
and batch. Their hex fields are validated in `ops::mac::validate_verify_input`
and `ops::commitments::validate_verify_input` (and their batch equivalents)
before cryptographic verification; those fields are not SQL query text.
Rejecting probes with `400` alone is not proof that every SQLi alert is false.

Only an explicit operation allowlist is copied into `openapi-zap.json`, with
operation-specific request/schema examples and real KID/subject path examples.
The public OpenAPI is unchanged. Health, `/keys`, `/pub/{kid}` and local
non-destructive crypto operations are included. Administration, metrics,
self-tests, lifecycle, deletion, subject creation, `/message...` and
`/time/attest` are excluded from this scan, not granted wider permissions.
No alert rules are suppressed, including SQLi, security headers and caching.

Preflight coverage is distinct from ZAP attack coverage: both subject modes
are checked before scanning, but shared decode routes use the first (unscoped)
example for import. Importer selection of media/schema/array examples must be
verified with traffic or logs from the pinned image; multiple examples or a
high percentage of `4xx` responses do not establish coverage. Review findings
as unresolved vulnerabilities, hardening observations, intentional information
or possible false positives only after inspecting their evidence. Report
generation alone does not confirm or dismiss findings.

Run the private fixture tests offline with the existing DAST dependencies:

```sh
uv run --locked --group dast python -m unittest discover -s tests/security/zap -p 'test_*.py' -v
```

The workflow summary shows alert counts by risk and publishes HTML, Markdown,
JSON, XML, ZAP logs, and Vectis logs as a 30-day artifact. The synthetic API key
is redacted before upload. DAST results remain in the workflow summary and
artifacts, not GitHub Code scanning: ZAP reports HTTP URL locations, which
GitHub rejects as source-file locations. No SARIF adaptation or artificial
mapping to repository files is performed.

On Linux with Docker available, run the same isolated scan locally with:

```sh
cargo build --locked --all-features
VECTIS_BIN="$PWD/target/debug/vectis" \
ZAP_RESULTS_DIR="$PWD/zap-results" \
bash tests/security/zap/zap_scan.sh
```

Review real results before adding rule suppressions. Do not point this runner at
production, shared test environments, remote peers, or final applications.

## Performance Testing With k6

`tests/performance/k6.js` is a manual local performance suite. It is not part
of `tests.sh`, and it does not replace `tests/integration/http/http_positive.py`, Schemathesis,
or fuzzing.

`runCases` continues through the selected cases after an individual flow
fails; the measured flow has already recorded that failure. k6 excludes URL and
error-text tags so fixture KIDs and subjects do not become metric labels. Private
fixture validation never reflects malformed or secret values. The Python runner
passes admission overrides through unchanged, including empty strings, leaving
validation to Vectis. Cleanup and audit verification run after measurement or
sampler failures and terminal hangup; the measured child inherits the terminal
instead of being piped through a progress wrapper.

Prerequisites:

- `k6` must be installed locally.
- Rust, Python 3, and the Vectis build dependencies must be available.
- The runner selects a free loopback port and creates private SQLite, init,
  signed config, audit, one KID per measured profile and client fixtures below
  `tests/performance/local/site/<run-id>/<profile>/`.

Run the default four-iteration smoke for each of the four crypto profiles:

```sh
bash tests/performance/run.sh
```

Run a small load test:

```sh
bash tests/performance/run.sh --target fpe --subject --authenticated --vusr 10 --duration 1m
```

Select deterministic tokenization batch with a specific hybrid profile:

```sh
bash tests/performance/run.sh --target token-deterministic-batch --subject \
  --batch-size 3 --crypto-profile hybrid-standard-v1 --vusr 2 --duration 30s
```

The runner provisions one KID for each built-in crypto profile:

- `hybrid-performance-v1`;
- `hybrid-standard-v1`;
- `hybrid-high-assurance-v1`;
- `hybrid-long-term-v1`.

Profiles run sequentially in fresh SQLite laboratories, not by random VU
rotation. Random-token profiles are reusable across all four hybrids. Targets
select single or batch FPE, random/AES-SIV tokenization, MAC, indexes, commitments
or masking; symmetric, sign and sharing also have dedicated targets. Subject
variants and authenticated FPE are explicit. `all` runs every compatible variant
in fixed order each iteration, with three items per batch by default.

Warmup, health, public-key/self-test checks, subject preparation, final metrics
checks and audit verification are outside measured HTTP/flow statistics. The
runner stops Vectis after k6 exits and verifies the audit log. Messaging and
`/time/attest` remain excluded. No production behavior or secret caches change.

The measured process shows native k6 progress directly in the terminal, followed
by one aligned operation/flow table and CPU/RSS aggregates per profile. No
reports are saved by default, even on failure. Add `--save-results` to retain
sanitized manifests, k6 JSON, per-operation/flow TSV and Vectis CPU/RSS CSV in
`tests/performance/local/results/<run-id>/`, ignored by Git.
The summaries include sample counts, average, p95/p99, requests/values per second, HTTP
and transport failures, `429` and contract failures. Few iterations are a smoke
test, not evidence for p99 or capacity. CPU/RSS for `all` belong to its mixed
workload, not individual operations. SQLite and load-generator contention affect
results; PostgreSQL performance must be measured separately.
Successful campaigns remove their private laboratory after audit verification;
failed/interrupted campaigns retain it and print its location for debugging.
Previous laboratories and reports are left untouched.

`K6_VUS`, `K6_DURATION`, `K6_ITERATIONS` and `K6_P95_MS` remain supported; explicit
CLI options take precedence. See the [performance guide](../tests/performance/README.md)
for the complete target/options matrix, measurement boundaries and offline tests.
The performance suite owns a shared JSON target catalog and a private versioned
fixture file. Laboratory lifecycle, per-capability flows and reporting are
separate; the performance guide also documents how to add a target without
changing the campaign coordinator.

Crypto admission regression tests cover bounded waiting, zero queue, timeout,
cancellation before/after dispatch, FIFO semaphore waiters, panic/error cleanup
and the unchanged HTTP `429` body. Queue tests use local limiter instances and
channels/manual polling; timeout tests use Tokio's paused clock. Performance
comparisons may explicitly set the three admission environment variables; see
the performance guide for Q=0 versus default examples, successful-only latency
columns and queue metric deltas collected outside the measured target.

## Native Fuzzing With cargo-fuzz

The scheduled FUZZ workflow (cadence, budget, the `EXPECTED_TARGETS` invariant
and evidence) is documented in [Pipelines.md](Pipelines.md); this section covers
running the targets locally.

Run all native fuzz targets with:

```sh
./tests_cargo-fuzz.sh
```

The runner is non-interactive and can be invoked from a terminal or automation.
It uses the portable `nightly` rustup toolchain by default. Select another
installed nightly toolchain with:

```sh
TOOLCHAIN=nightly-2026-07-01 ./tests_cargo-fuzz.sh
```

Increase or reduce the number of runs per target with:

```sh
RUNS=100000 ./tests_cargo-fuzz.sh
```

Or bound each target by wall-clock time (seconds) for a longer hardening run:

```sh
MAX_TOTAL_TIME=120 ./tests_cargo-fuzz.sh
```

`MAX_TOTAL_TIME` takes precedence: when it is set, each target runs until the
time limit with no run-count cap; otherwise `RUNS` bounds each target. Both must
be positive integers.

By default the runner stops at the first target that reports a finding
(fail-fast). Set `KEEP_GOING=1` to run every target regardless and still exit
non-zero if any failed — useful for a broad sweep that collects every crash in a
single pass:

```sh
KEEP_GOING=1 ./tests_cargo-fuzz.sh
```

Instead of fuzzing, minimize the accumulated corpus to the smallest set that
preserves coverage (runs `cargo fuzz cmin` per target in place of `cargo fuzz
run`):

```sh
MINIMIZE=1 ./tests_cargo-fuzz.sh
```

Outside coverage mode, committed seeds in `fuzz/seeds/<target>/` are synchronized
into the (git-ignored) `fuzz/corpus/<target>/` before each run to bootstrap coverage
from realistic examples. Existing corpus entries discovered by libFuzzer are
preserved.

`SEEDS_ONLY=1` runs each committed seed with libFuzzer's `-runs=0`, without
exploring accumulated corpora; targets with no seeds are skipped. The runner
selects the host target triple so prebuilt musl cargo-fuzz executables do not
accidentally request an ASan-incompatible static libc target. `FUZZ_TRIPLE` remains
an explicit override. `PER_INPUT_TIMEOUT` detects individual hanging inputs,
independently of campaign duration; the shared dictionary supplies field names,
enum values and algorithm names to reach validation beyond malformed JSON.

### Corpus coverage

Measure the existing corpus without exploring or modifying it:

```sh
rustup component add llvm-tools-preview --toolchain nightly
./tests_cargo-fuzz.sh --coverage
./tests_cargo-fuzz.sh --coverage --target fuzz_message_inputs
INCLUDE_SLOW=0 ./tests_cargo-fuzz.sh --coverage
```

Coverage requires Python 3, a Git checkout with Git available, and the selected
toolchain's `llvm-cov` and `llvm-profdata`. There is no fallback to system LLVM
and no automatic installation.
`TOOLCHAIN`, `FUZZ_TRIPLE`, `PER_INPUT_TIMEOUT` and `KEEP_GOING` retain their meanings.
`RUNS`, `MAX_TOTAL_TIME` and the mutation dictionary do not apply. Coverage cannot
be combined with `MINIMIZE=1` or `SEEDS_ONLY=1`; `--target` requires `--coverage`
and must belong to the selection enabled by `INCLUDE_SLOW`.

Each target replays a temporary, content-deduplicated snapshot of both committed
seeds and accumulated corpus, using one worker. A missing source is allowed;
missing inputs or unreadable files fail the target. Same-named files with different
contents are retained. Empty files are valid inputs. Originals are never copied
back, renamed or minimized. Coverage builds are isolated in `fuzz/target/coverage/`;
the first measurement may require a lengthy additional compilation even after
normal fuzzing has been built. Do not run two measurements on the same checkout
simultaneously.

Generated evidence is ignored by Git:

- `fuzz/coverage/<target>/coverage.log`, `coverage.profdata` and `raw/` retain diagnostics and profiles.
- `fuzz/coverage/<target>/report/` contains `report.txt`, `coverage.json` and `html/index.html`.
- `fuzz/coverage/combined/report/html/index.html` is the combined browser report.
- `fuzz/coverage/summary.json` records overall and per-target status, input counts,
  function/line/region metrics, report locations, tool versions, commit and dirty state.

Selected targets' old profiles/reports and the previous combined result are
invalidated before measurement. Reports belonging to other targets are not merged.
Only a fully successful selection produces the combined report, using merged
profiles and all corresponding instrumented binaries, not averaged percentages.
With `KEEP_GOING=1`, successful individual reports remain available after another
target fails; the command still exits nonzero. Build, replay, processing and
output-write failures are errors, not empty successful measurements.

Reports include only production Rust files under `src/`, excluding harnesses,
dependencies and native libraries. Their denominator is the instrumented code
present in the selected binaries, not all project code. This is not formal branch
coverage, a security guarantee or directly interchangeable with unit-test coverage.
No coverage threshold or CI gate is imposed.

Offline runner and report tests use simulated tools:

```sh
python3 -m unittest discover -s tests/support -p 'test_cargo_fuzz_runner.py' -v
```

The script runs 27 targets: 23 structural/fast and four bounded crypto targets.

- `fuzz_canonical_json`
- `fuzz_sign_input`
- `fuzz_compact_signature`
- `fuzz_timestamp_token` (the compact `{kid, signature}` verification request)
- `fuzz_message_inputs`
- `fuzz_config_file`
- `fuzz_env_file`
- `fuzz_config_loader`
- `fuzz_keys_inputs`
- `fuzz_validation`
- `fuzz_routes_permissions`
- `fuzz_fpe_inputs`
- `fuzz_tokenization_inputs`
- `fuzz_mac_index_inputs`
- `fuzz_masking_commitment_inputs`
- `fuzz_sharing_inputs`
- `fuzz_share_envelope`
- `fuzz_audit_chain_line`
- `fuzz_slh_dsa_signature`
- `fuzz_slh_dsa_key_files`
- `fuzz_init_artifacts`
- `fuzz_protected_message_artifact`
- `fuzz_time_attestation_evaluate`

The slow group adds `fuzz_fpe_roundtrip`, `fuzz_tokenization_roundtrip`,
`fuzz_commitment_verify` and `fuzz_internal_encryption_roundtrip`.

### Native property boundaries

Arbitrary bytes may legitimately fail UTF-8/JSON parsing or lack enough input
to construct a fixture. Constructed valid cases instead use the shared
`require_success()` oracle: an unexpected error panics with a static operation
context, without printing the error or input. Such a failure is a harness
finding, not automatically a vulnerability. Deliberately invalid cases continue
to require rejection. Error hygiene is a separate property, not a substitute
for requiring success.

Validity follows the contract of the function under test, not HTTP restrictions.
For example, empty AEAD plaintext and JSON strings containing controls remain
valid primitive inputs; appending NUL to a commitment payload must still allow
commitment computation.

- `fuzz_canonical_json` requires canonicalization idempotence only for float-free
  JSON. Serde's fallback through `f64` is not bit-stable for all numeric inputs;
  float-containing input still exercises canonicalization for panics.
- `fuzz_protected_message_artifact` starts from an envelope with exact canonical
  AAD, checks stable parse/validate/canonicalize round trips, and independently
  mutates AAD-bound metadata and encodings to require rejection.
- `fuzz_fpe_roundtrip` initializes synthetic profiles/ciphers once per process
  and maps input into the permitted alphabet and length domain. Constructed valid
  plaintext must encrypt and decrypt to the original text. Its separate probes
  for insufficient effective domains must still be rejected.
- `fuzz_tokenization_roundtrip` preserves plaintext and metadata using a fixed
  profile and matching hashid/AAD. Metadata uses integers, avoiding unrelated
  floating-point re-encoding differences.
- `fuzz_commitment_verify` checks deterministic verification and binding to
  plaintext. Initial and NUL-perturbed payloads must both produce commitments.
  It requires enough input for the profile's complete opening.
- `fuzz_internal_encryption_roundtrip` tests AEAD round trips with fixed key and
  nonce while varying message and AAD. Initial AES-GCM encryption must succeed.
  It does not test nonce generation or uniqueness.
- `fuzz_routes_permissions` requires serialization of constructed JSON values to
  succeed. Subsequent configuration validation may reject them, but its errors
  must remain clean.
- `fuzz_time_attestation_evaluate` checks overflow-safe evaluation, serialization
  and verdict consistency against local/NTS-corrected bracket overlap. Wire
  parsing and signature verification belong to the upstream time libraries.

Init and SLH-DSA wrapper validators stop before unseal, decryption, DER loading
or key-algorithm authentication. The audit-line validator likewise proves shape,
not record hashes or checkpoint authenticity. Their runtime loaders and Rust
crypto tests cover those separate responsibilities.

The positive oracle has independent tests for successful ownership transfer and
sanitized panics on synthetic errors:

```sh
cargo +nightly test --locked --manifest-path fuzz/Cargo.toml --test positive_oracles
```

### Configuration fuzzing

`fuzz_config_file` covers only signed-config JSON canonicalization and profile
validation. `fuzz_env_file` covers the existing file grammar, including valid
unknown names; recognition and source policy belong to `fuzz_config_loader`.
Non-UTF-8 files remain covered by file-reader tests, not the UTF-8 parser wrapper.

The loader input is one scenario byte, four little-endian bytes for file length,
then file bytes and process bytes. Short headers are zero-filled; excessive file
lengths consume only the available payload. Process bytes become native Unix
values without UTF-8 conversion. Scenarios check precedence/source metadata,
invalid overrides, empty/absent values, unused settings, unconditional file
policy, admission limits/defaults and snapshot stability. Constructor errors
are checked too. Fixed canaries check error redaction in addition to the shared
control-character assertion.

Both targets use synthetic sources only: no filesystem, actual environment,
storage, networking, unseal, logging installation or crypto scheduling. Synthetic
admission defaults use four execution slots; production retains its CPU-based
calculation. Cancellation and permit ownership remain in deterministic Rust tests.

Versioned seeds include 128/129-byte names, 4096/4097-byte values and
65536/65537-byte files; loader file seeds include the five-byte header. The
generator never touches accumulated corpora:

```sh
python3 fuzz/tools/config_seeds.py
cargo test --locked --manifest-path fuzz/Cargo.toml --test config_harness
cargo +nightly fuzz run fuzz_env_file -- -runs=10000 -max_len=65537 -timeout=5
cargo +nightly fuzz run fuzz_config_loader -- -runs=10000 -max_len=131072 -timeout=5
```

Use `python3 fuzz/tools/config_seeds.py --write` only to regenerate those
synthetic fixtures. These short runs are smoke/regression, not exhaustive
coverage or a replacement for prolonged fuzzing campaigns.

SLH-DSA artifact signing has structural fuzz coverage for compact signatures
and key-file wrappers. Its Botan round-trip test still confirms the compiled
variant and randomized signing mode. Audit JSONL and init artifacts likewise
have structural fuzz coverage without loading private material.

These targets avoid real key loading, SQLite, PostgreSQL, networking, and server
startup inside the fuzz loop. They focus on parser
safety, complete semantic validation at the `ops` contract boundary, canonical
JSON determinism, config parsing robustness, compact signature encoding, audit
JSONL shape, key-file wrappers, and share-envelope encoding. Message inputs are
checked for KID, host, timestamp, algorithm, nonce, hex, AAD, and envelope
consistency. Key creation inputs are resolved under both `profile-only` and
`allow-overrides` policy.

The targets do not resolve real loaded-key state, enforce runtime lifecycle,
authenticate signed configuration, access storage, or exercise HTTP.
`fuzz_config_file` supplies dummy profile-derivation hooks, but profile validation
can still invoke Botan: HMAC MAC/index, commitment and sharing preparation can
derive keyed-tag subkeys through HKDF. These are not universally crypto-free
targets. Compact signatures, audit checkpoints, init artifacts,
SLH-DSA files, and share envelopes stop before cryptographic authentication.
Hash algorithm output sizes are validated without invoking Botan in the fuzz
loop and separately checked against Botan by Rust unit and integration tests.

### Error message hygiene

Some parse/validation targets assert that error messages contain no control
characters. Parser boundaries must construct safe errors themselves: request,
config, and CLI JSON use the shared Serde-detail sanitizer, while sensitive or
authenticated artifacts use fixed format errors. `ErrorResponse::new` in
`src/io/http/error.rs` remains a final transport defense, not the primary
guarantee. The fuzz-target assertions protect the same invariant outside HTTP.

By default the runner stops after the first finding or execution failure,
preserves the artifact under `fuzz/artifacts/<target>/`, prints a
passed/failed/skipped summary, and returns a non-zero status. The weekly
workflow runs with `KEEP_GOING=1` so every target is exercised in one pass even
if an earlier one crashes, gives every target up to 60 seconds, restores the
most recent accumulated corpus from GitHub Actions Cache, and saves the updated
corpus after the run. Cache availability is not required: the committed seeds
remain the reproducible starting point.

The corpus grows as libFuzzer discovers new inputs. To prune it, dispatch the
workflow manually with the `minimize_corpus` checkbox (or run
`MINIMIZE=1 ./tests_cargo-fuzz.sh` locally): this runs `cargo fuzz cmin` per
target and saves the reduced corpus back to the cache as the new baseline.

The workflow publishes its full log and any crash artifacts for 30 days. It is
a scheduled hardening check, not a required pull-request gate. Vectis' contract
with Botan is covered by `tests/crypto_integration.rs`.

If a fuzz target finds a crash, keep the minimized artifact, add a regression
test, fix the issue, and rerun the target against the artifact and the normal
short run.

## Aggregate Workflow

The high-level project test script is:

```sh
./tests.sh
```

It currently runs:

```sh
cargo fmt -- --check
cargo audit
cargo test --locked
cargo clippy --locked --all-targets --all-features -- -D warnings
cargo build --locked
export VECTIS_BIN="$PWD/target/debug/vectis"
uv sync --locked --group fuzz
export UV_NO_SYNC=1 UV_LOCKED=1
uv run --no-sync tests/integration/cli/cli_all.py
uv run --no-sync tests/integration/http/http_all.py
uv run --no-sync tests/security/fuzz/http_fuzz.py \
  --random-seed --mutation-only --iterations 100
uv run --no-sync tests/security/openapi/http_schemathesis.py --profile prepared
bash tests/integration/tls/tls.sh
```

`tests.sh` always runs from the repository root, including when invoked from
another directory. It runs Rust checks and builds the debug binary once, then
checks readiness before the CLI, HTTP, fuzz and Schemathesis suites. The operator
must start the main service separately against a disposable database; TLS creates
its own isolated server. HTTP tests need an API key available through the
environment or `.env` flow used by their local credential helper.

The runner exports an absolute `VECTIS_BIN` so every CLI invocation, including
HTTP fixture setup, config signing, fuzz setup and Schemathesis provisioning,
executes that binary directly. An explicitly configured binary must be an
executable file; an invalid path fails rather than falling back to Cargo.
Relative `VECTIS_BIN` paths used outside this runner resolve from the repository
root. Without the variable, standalone suites retain their Cargo fallbacks;
the standalone fuzzer builds once per process. Only binary resolution is shared
in `tests/support/vectis.py`; fixtures and assertions remain suite-private.

Python dependencies are synchronized once with the `fuzz` group. `UV_NO_SYNC`
and `UV_LOCKED` also apply to nested Schemathesis invocations. Rust tests still
compile their own test artifacts; `cargo test` already includes
`crypto_integration`, so no separate invocation is needed. Suites remain sequential.

The local fuzz pass uses a fresh seed and 100 iterations per mutation target.
It excludes deterministic scenarios and non-mutation probes; CI retains the
complete regression pass with seed `1337` and 300 iterations, plus its exploration
pass. Run the complete suite explicitly when changing those scenarios or before
a release. Use the printed seed with `--seed` to repeat mutation decisions with
identical fixtures; this does not restore remote state or scheduling.

Each stage records elapsed wall-clock seconds and its exit code. A final table
and total duration are printed on success or failure; the runner stops at the
first failed stage and preserves its exit code. Timing output contains stage
names, never command arguments or credentials. Compare warm-cache runs under
equivalent conditions before attributing improvements to these changes.

Run the resolver and runner regression checks offline with:

```sh
python3 -m unittest discover -s tests/support -v
```

`tests_cargo-fuzz.sh` is intentionally separate because it requires nightly,
uses sanitizer builds, and is heavier than the normal HTTP test suite.

## Test File Reference

- `tests/integration/cli/cli_all.py`: streaming CLI summary runner.
- `tests/integration/cli/cli_init.py`: CLI init behavior.
- `tests/integration/cli/cli_negative.py`: invalid local CLI config-editing workflows.
- `tests/integration/cli/cli_positive.py`: valid local CLI config-editing workflows.
- `tests/integration/cli/lib/`: private Python helpers for CLI workflows.
- `tests/crypto_integration.rs`: focused Vectis/Botan crypto integration smoke
  tests.
- `tests/manual/final_app_server.py`: manual mock final-app receiver and decrypt helper; it is not part of CI or `tests.sh`.
- `tests/integration/http/http_all.py`: positive + negative summary runner.
- `tests/security/fuzz/http_fuzz.py`: targeted manual HTTP mutation and semantic contract tests.
- `tests/integration/http/http_negative.py`: invalid, denied, and error-path workflows.
- `tests/integration/http/http_positive.py`: valid end-to-end runtime workflows.
- `tests/security/openapi/http_schemathesis.py`: OpenAPI contract fuzzing via Schemathesis.
- `tests/integration/http/cases/`: HTTP endpoint contracts as `@cases` functions
  (one module per capability) plus `registry.py`, which composes their order.
- `tests/integration/http/lib/`: private client, fixtures, configuration and assertion helpers for HTTP cases.
- `tests/integration/http/lib/test_lib.py`: harness unit tests and structural guards that keep the case split from regressing.
- `tests/performance/run.sh`: single entry point for the isolated local k6
  harness.
- `tests/performance/k6.js`: selective local k6 flows, with an explicit mixed `all` target.
- Each HTTP, fuzzing, OpenAPI and manual suite owns its API-key loading helper.
- `tests_cargo-fuzz.sh`: native fuzz runner for all cargo-fuzz targets.
