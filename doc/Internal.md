# Vectis Internals

## Purpose

This document explains how data moves through the Vectis implementation.

It is for contributors, maintainers, and auditors reading the code. It is not an
API contract, a threat model, a test plan, or a replacement for source code. It
documents the implementation flow and the internal invariants that should not be
broken when changing Vectis.

For system design, read [doc/Reference.md](Reference.md). For HTTP contracts,
read [doc/API.md](API.md). For testing, read [doc/Test.md](Test.md).

## Contents

[Purpose](#purpose) · [Layer Map](#layer-map) · [Time Attestation](#time-attestation) · [Startup Flow](#startup-flow) · [HttpState](#httpstate) · [HTTP Request Flow](#http-request-flow) · [Key Flow](#key-flow) · [Message Flow](#message-flow) · [Signed Config Flow](#signed-config-flow) · [Zeroizing and Memory](#zeroizing-and-memory) · [Logging, Audit, and Metrics](#logging-audit-and-metrics) · [Error Boundary](#error-boundary) · [Internal Invariants](#internal-invariants)

## Layer Map

## Time Attestation

`POST /time/attest` runs authenticated NTS and verified Roughtime queries in
parallel under a fixed five-second deadline. The effective policy is the
compiled Cloudflare default merged with the optional signed
`time_attestation` config object. Both sources are required; the endpoint does
not return partial evidence and does not participate in readiness.

The NTS adapter uses `rkik-nts` with TLS certificate validation enabled and
accepts only authenticated NTP responses. It does not fall back to unauthenticated
SNTP. The response reports the authenticated offset and round-trip time; it does
not expose NTP stratum.

`evaluate_time_attestation` compares the complete local query bracket with the
signed Roughtime interval, not just a midpoint sample. A correct remote timestamp
can fall anywhere between request start and response end; reducing that bracket
to a point would incorrectly reject clocks by as much as the query latency.
`query_roughtime` marks an observation verified only after `verify_response`
accepts it. HTTP admission uses an atomic compare-and-exchange on the last
attempt time, admitting at most one authorized request per configured interval
across concurrent callers.

The Roughtime adapter explicitly selects the Google protocol over UDP in
`roughtime` 0.3.1, with its RustCrypto backend (`ed25519-dalek`, `sha2` and
`getrandom`). It retains the configured server and public key, a 64-byte nonce
and the existing Base64 evidence fields. It does not use the library's high-level
client, DNSCrypt, retries, TCP fallback or multi-server measurement. This backend
choice does not change Rustls's AWS-LC provider or Botan's operational cryptography.
The library's static anti-rollback floor moves from July 1 to December 15, 2026
00:00:00 UTC: older signed timestamps are rejected even if their signatures are
valid. The optional build-time floor remains disabled. Historical verifier
fixtures must respect this floor; synthetic observations used only to test
policy evaluation do not pass through the verifier.
`query_roughtime` enforces its own deadline of `INTERNAL_TIME_ATTEST_TIMEOUT_SEC`
in addition to the endpoint deadline. While waiting for the reply it discards
datagrams whose source is not one of the resolved server addresses, and datagrams
from those addresses that fail Roughtime verification, because UDP source
addresses can be forged. The first verified reply is accepted; otherwise the
deadline ends the wait and the query reports the last verification failure, or
an unavailable source when no datagram from the server arrived.

Vectis uses three main code layers:

- `core`: reusable primitives and infrastructure;
- `ops`: Vectis business operations and protocol flows;
- `io`: input/output adapters, currently HTTP and CLI.

The dependency direction is one way:

```text
io -> ops -> core
io -> core
```

`core` should not depend on `ops` or `io`. `ops` should not depend on HTTP or
CLI details. `io/http` and `io/cli` translate external input into internal
operations and map internal results back to the caller.

Important `core` responsibilities:

- configuration loading and validation;
- canonical JSON;
- cryptographic helper functions;
- external input validators;
- signed config loading;
- routes, remote routes, permissions, FPE profiles, random and deterministic
  tokenization profiles, MAC profiles, commitment profiles, sharing profiles,
  masking profiles, and time-attestation configuration;
- storage abstraction and SQLite/PostgreSQL backends;
- HTTP client construction;
- operational logs, audit logs, and metrics;
- blocking-task isolation for CPU-bound crypto.

Important `ops` responsibilities:

- init key material creation and validation;
- HKDF-derived internal keys;
- operational key creation, loading, lifecycle, and storage encryption;
- public key output;
- hybrid timestamp signing and verification;
- local SLH-DSA artifact key handling, compact signatures, and offline verification;
- protected message send, receive, decrypt, and symmetric encryption;
- FPE, random and deterministic tokenization, subjects, MAC/index, commitment,
  sharing, and masking operations;
- API key generation.

Important `io/http` responsibilities:

- server startup;
- router construction;
- `HttpState`;
- request context and `X-Request-Id`;
- authentication and permission checks;
- endpoint adapters;
- public error mapping.

Important `io/cli` responsibilities:

- local bootstrap commands such as `init`, `serve`, `apikey create`, and
  `config sign`;
- HTTP client commands for runtime operations;
- local config editing helpers.

Storage is reached through `core/storage/mod.rs`. SQLite and PostgreSQL share
the same logical storage contract.

## Startup Flow

Before constructing a rustls client or server configuration, call
`core::tls::ensure_crypto_provider`. Transitive dependencies can enable both
`ring` and `aws-lc-rs`, preventing rustls from selecting a provider automatically.
The helper installs `aws-lc-rs` once per process; an already-installed provider is
accepted, but a warning is logged when it lacks `X25519MLKEM768`. Library users
and in-process tests need this initialization too, not only the CLI entrypoint.
`query_nts` calls the helper itself, because `rkik-nts` otherwise installs Ring
as the global provider on first use.

Rustls uses AWS-LC's default TLS key-exchange groups, preferring the hybrid
`X25519MLKEM768` group while retaining classical alternatives for interoperability.
This does not require peers to support post-quantum key exchange, guarantee its
use on every connection, or imply FIPS compliance. Botan and operational-key
algorithms, formats and storage are unchanged. Ring can remain a transitive
dependency without being Vectis' selected global TLS provider.

`vectis serve` starts the HTTP service. The high-level flow is:

1. Load process environment and `.env`.
2. Build and validate `AppConfig`.
3. Validate the encrypted init key file path and file permissions.
4. Resolve the unseal key from environment, unseal key file, or hidden prompt.
5. Decrypt and validate init key material.
6. Derive internal keys with `INTERNAL_KEYS_HKDF`.
7. Initialize logging, audit logging, and metrics.
8. Initialize the configured storage backend.
9. Load operational keys from storage into local memory.
10. Load signed config state.
11. Build `HttpState`.
12. Start the HTTP server.

```mermaid
flowchart TD
    ENV["Load env and .env"] --> CFG["Build and validate AppConfig"]
    CFG --> INITF["Validate init key file path and permissions"]
    INITF --> UNSEAL["Resolve unseal key: env, file, or prompt"]
    UNSEAL --> DEC["Decrypt and validate init key material"]
    DEC --> IK["Derive internal keys with INTERNAL_KEYS_HKDF"]
    IK --> OBS["Init logging, audit, metrics"]
    OBS --> STORE["Init storage backend"]
    STORE --> KEYS["Load operational keys into memory"]
    KEYS --> SIGN["Load signed config state"]
    SIGN --> STATE["Build HttpState"]
    STATE --> MODE{"VECTIS_MODE"}
    MODE -->|dev| HTTP["Start HTTP server"]
    MODE -->|prod| HTTPS["Start HTTPS server, TLS cert and key"]
```

`VECTIS_MODE=dev` starts an HTTP server. `VECTIS_MODE=prod` starts HTTPS and
requires TLS certificate and key paths.

Startup is strict for files that exist and claim to be security state. If
`config.json` exists, it must be valid and signed. If it is missing, the node can
start with empty config state. Runtime reload is explicit.

## HttpState

`HttpState` is the long-lived in-memory state used by HTTP handlers.

It contains:

- loaded `AppConfig`;
- precomputed auth state for the root API key hash;
- validated init key state;
- HKDF-derived internal keys;
- storage backend handle;
- service startup timestamp;
- loaded operational keys;
- signed config runtime state;
- cached peer public key state when needed by the current design;
- optional Prometheus metrics handle.

`HttpState` should not contain plaintext request payloads, plaintext API keys,
unseal key text after unseal, or temporary crypto outputs beyond the operation
that needs them.

Shared runtime state uses `Arc` and `RwLock` where handlers need concurrent
read access and explicit replacement. Loaded operational keys are stored behind
`Arc<LoadedOpsKey>` so handlers can hold a key without deep-cloning private
material.

Reload boundaries are explicit:

- `POST /keys/reload` refreshes loaded key state from storage.
- `POST /config/reload` refreshes signed routes, remote routes, permissions,
  FPE profiles, random and deterministic tokenization profiles, MAC profiles,
  commitment profiles, sharing profiles, masking profiles and time attestation.
- missing-key lazy-load loads one key from storage if a request references a
  valid `kid` not present in memory.

`KeyLoadSingleflight` coalesces concurrent loads for the same KID. Its registry
holds weak references rather than retaining completed loads or negative results.
`KeyLoadLease::drop` releases its flight reference while holding the registry
mutex, then removes an entry only if it still names that flight and has no
participants. Moving the release outside the lock can leave an abandoned entry;
removing without checking identity can remove a newer flight for the same KID.
The registry mutex is not held across storage or decryption.

The cluster rule applies inside the process too:

> Storage can be shared. Runtime state is local. Reload is explicit.

## HTTP Request Flow

The normal protected endpoint flow is:

1. Request enters Axum router.
2. Middleware creates a `request_id` from a process nonce and atomic counter.
3. Middleware records request context in tracing spans.
4. Handler authorizes `X-API-Key`.
5. Handler checks required permission.
6. Handler validates path/query/body input.
7. Handler delegates business work to `ops`.
8. `ops` uses `core` primitives, storage, and crypto helpers.
9. Handler maps success or failure into a public HTTP response.
10. Middleware records HTTP metrics.
11. Response includes `X-Request-Id`.

```mermaid
sequenceDiagram
    participant C as Client
    participant M as Router and middleware
    participant H as Handler
    participant O as ops
    participant K as core, crypto, storage
    C->>M: Request with X-API-Key
    M->>M: Assign request_id, open tracing span
    M->>H: Dispatch
    H->>H: Authorize X-API-Key
    H->>H: Check required permission
    H->>H: Validate path, query, body
    H->>O: Delegate business work
    O->>K: Use primitives, storage, crypto
    K-->>O: Result
    O-->>H: Result
    H-->>M: Map public success or error
    M->>M: Record HTTP metrics and audit
    M-->>C: Response with X-Request-Id
```

Handlers should stay thin. They should deal with transport concerns,
authentication, permission checks, state access, and error mapping. Protocol and
business logic belongs in `ops`.

Audit is emitted for security-relevant decisions and operations. Metrics are
updated with low-cardinality labels. Operational logs can include request
context and non-secret summaries.

`CryptoLimiter::acquire` owns a queue position and a `CryptoQueueWait` metric
guard while waiting for an execution permit. Both waiting guards are dropped
before blocking dispatch, including on timeout or cancellation. Once dispatched,
the worker owns its execution permit until it finishes; cancelling the HTTP
future must not release capacity for work that is still executing. Metric guards
retain their handles so cancellation remains correct on a different thread.

`spawn_blocking_crypto` depends on process-wide initialization: the HTTP server
calls `init_crypto_limit` before accepting requests. If the limiter has not been
initialized, the helper deliberately falls back to `spawn_blocking_unbounded`.
This preserves CLI/test use without server initialization, but applies none of
Vectis' crypto execution, queue-position or queue-wait limits. Tokio's own
blocking-pool limits still apply; "unbounded" does not mean unlimited threads.
Any new entrypoint requiring bounded crypto admission must initialize the limiter
before dispatching work. Making this choice explicit in the helper's interface
remains technical debt; the fallback is not an initialization error today.

## Key Flow

Asymmetric DER loaders require a `KeyExpectation`. Exact expectations compare
the declared algorithm to the numeric OID returned by Botan; EdDSA and ML-DSA
family expectations are reserved for compact-signature slots without variant
metadata. `core::crypto::key_algorithm` owns the closed catalog. Human-readable
Botan names do not identify ML-DSA/ML-KEM parameter sets reliably.

Init, peer bundles, SLH-DSA files and operational material use exact checks.
Operational checks run before cache publication in complete and lazy loads;
invalid rows retain partial-load attribution and metrics. Administrative row
authentication used by destroyed-key purge remains separate from operational
algorithm validation. Identity checks do not replace public/private pair tests,
raw X25519/X448 size checks, AEAD or context binding. Field prefixes come from
the consuming boundary; no DER or backend error detail enters these diagnostics.

`POST /keys` creates operational key material.

The flow is:

1. Authenticate and require `admin`.
2. Parse and validate the request.
3. Resolve crypto profile and policy.
4. Generate key material.
5. Build encrypted `keys`.
6. Build encrypted `properties`.
7. Store both encrypted blobs in `opskeys`.
8. Load the created key into local `KeysDbState`.
9. Return the new `kid`.

```mermaid
flowchart TD
    subgraph Create["POST /keys"]
        A1["Authenticate, require admin"] --> A2["Validate request"]
        A2 --> A3["Resolve crypto profile and policy"]
        A3 --> A4["Generate key material"]
        A4 --> A5["Encrypt keys and properties, bound by AAD"]
        A5 --> A6["Store blobs in opskeys"]
        A6 --> A7["Load into KeysDbState"]
        A7 --> A8["Return kid"]
    end
    subgraph Load["Missing-key lazy-load"]
        B1["Request references missing kid"] --> B2["Single-flight coalesces concurrent loads for that kid"]
        B2 --> B3["Read and decrypt row from storage"]
        B3 --> B4["Validate kid, payload, properties binding"]
        B4 --> B5["Arc of LoadedOpsKey in KeysDbState"]
    end
    subgraph BulkLoad["Startup / explicit key reload"]
        C1["Startup or POST /keys/reload"] --> C2["Read key rows; bounded blocking-pool decryption"]
        C2 --> C3["Validate entries and report skipped keys"]
        C3 --> C4["Install node-local KeysDbState"]
    end
```

Storage has two encrypted fields:

- `keys`: encrypted operational key material;
- `properties`: encrypted key properties and lifecycle metadata.

Both are bound to context through AAD. The `kid` is tied to the encrypted key
payload. On load, Vectis validates that stored fields still belong together.

Key loading happens at startup, explicit reload, or missing-key lazy-load.
`GET /keys` lists node-local loaded keys, not every row in shared storage.

Lifecycle changes update encrypted `properties`. The update uses
compare-and-swap semantics against the previous encrypted properties blob. This
rejects writes based on obsolete encrypted properties, rather than silently
overwriting a later storage update. Retired and compromised keys can advance
toward logical destruction, but cannot return to active service.

After the storage write, the endpoint reads the key again and upserts the local
cache. These are separate operations: concurrent updates or reloads may
interleave, so CAS does not guarantee monotonic cache publication. This existing
limitation is not corrected by the expanded transition policy. Post-update
crypto blocking is tested locally and sequentially without concurrent reloads
or updates. Other nodes must explicitly reload keys or restart.

Moving a disabled key to retired deliberately restores recovery/verification,
not production or public key exposure. No dependent-record cleanup is required.
Logical destruction retains encrypted key material; cleanup grants remain
independent. Updates do not cancel in-flight work or revoke external verification.

## Message Flow

### Send

`POST /message/{sender_kid}` sends a protected message to another Vectis
instance.

The flow is:

1. Authenticate and require `message` permission for `sender_kid`.
2. Validate and load the sender key.
3. Parse request body.
4. Resolve recipient route from signed `remote_routes`.
5. Ensure the route is active and allows the local sender KID.
6. Read peer public keys from signed config.
7. Build canonical protected-message payload metadata.
8. Create hybrid KEM material using XECDH and ML-KEM.
9. Derive a message key.
10. Encrypt plaintext with AEAD.
11. Sign the envelope with local EdDSA and ML-DSA keys.
12. Send the envelope to the remote `/message` endpoint.

```mermaid
sequenceDiagram
    participant A as Caller
    participant S as Sender node
    participant Cfg as Signed config
    participant R as Remote message endpoint
    A->>S: POST /message/{sender_kid}
    S->>S: Authenticate, require message grant
    S->>S: Validate and load sender key
    S->>Cfg: Resolve remote route and peer public keys
    Cfg-->>S: Active route, sender allowed, keys
    S->>S: Build canonical payload metadata
    S->>S: Hybrid KEM XECDH and ML-KEM, derive message key
    S->>S: AEAD encrypt plaintext
    S->>S: Sign envelope EdDSA and ML-DSA
    S->>R: Send signed envelope
    R-->>S: Accepted
```

The caller does not provide a remote host. Remote addresses and peer public keys
come from signed config.

### Receive

`POST /message` receives a protected message from another Vectis instance.

The receiver flow is:

1. Parse the envelope.
2. Load the recipient key.
3. Enforce lifecycle for decrypt/verify use.
4. Resolve sender public keys from signed `remote_routes`.
5. Verify signatures before decrypting.
6. Decapsulate ML-KEM and compute XECDH shared secret.
7. Derive the message key.
8. Decrypt AEAD ciphertext.
9. Re-encrypt plaintext with the local recipient key's symmetric algorithm.
10. Deliver the encrypted internal message to the configured final app route.

```mermaid
sequenceDiagram
    participant Snd as Sender node
    participant V as Receiver node
    participant Cfg as Signed config
    participant App as Final app route
    Snd->>V: POST /message with envelope
    V->>V: Parse envelope, load recipient key
    V->>V: Enforce decrypt or verify lifecycle
    V->>Cfg: Resolve sender public keys
    V->>V: Verify signatures before decrypt
    V->>V: ML-KEM decapsulate and XECDH, derive message key
    V->>V: AEAD decrypt ciphertext
    V->>V: Re-encrypt with local symmetric key
    V->>App: Deliver re-encrypted payload
```

Verify-before-decrypt is mandatory. A message must not be decrypted until the
sender identity and signatures have been validated.

The runtime HTTP client uses `INTERNAL_HTTP_MAX_SIZE` (2 MiB), also used for
incoming requests, to bound each successful response received from a peer or
final app. Status validation occurs first without reading non-success bodies.
For successful responses, an excessive Content-Length is rejected immediately;
incremental reads enforce the same inclusive limit without that header or with
chunked transfers. Only a complete body within the bound is deserialized, with
no partial result or automatic retry. The existing 30-second request timeout
continues through body reading and is not reset for each chunk.

This client disables all HTTP redirects, including same-origin redirects, for
both peer and final-app deliveries. Configured routes must name the final
destination; deployments relying on redirects must adjust those routes. A `3xx`
is rejected by status validation without reading its body, forwarding the POST
to `Location` or retrying. This does not undo effects at the original destination.

This bounds accumulated body bytes, not total heap usage or emitted responses;
The CLI separately bounds all received HTTP response bodies to the same inclusive
2 MiB limit, before lossy UTF-8 decoding and output formatting; it emits no
partial output on excess. This is not a limit on formatted output size.
The destination may already have processed
the request before its response is rejected. Delivery errors do not imply
rollback and must not trigger blind retries.

### Symmetric Encryption

`POST /symmetric/encrypt/{kid}` encrypts a local plaintext using the
local symmetric key for `kid`.

`POST /symmetric/decrypt` decrypts that symmetric envelope.

These local operations require the per-KID `symmetric` grant, independently of
protected messaging's `message` grant. Without subject, the AAD retains
`type=internal-message`. The subject encrypt route appends `/subject/{subject}`;
decrypt selects that context through its `subject` field, never by fallback.
This context derives a temporary key from the operational key and authenticated
subject seed, uses the KID's cipher, and binds `type=subject-symmetric`, KID,
subject, timestamp and cipher in AAD. It stores no ciphertext in Vectis.
Audit action is `symmetric`; the metrics are preserved and the event names are:

- `symmetric.encrypt.*`;
- `symmetric.decrypt.*`.

Remote message send uses `message.send.*`. The audit log must be able to tell
local symmetric encryption from remote delivery.

### FPE Flow

`POST /fpe/encrypt/{kid}` and `POST /fpe/decrypt` are local field operations.
The request selects a profile name, but the profile parameters come from signed
config:

- alphabet;
- minimum and maximum length;
- `tweak_aad` labels in `key=value;key=value` form;
- `fpe_version`;
- bound local `kid`.

The FPE key is derived from the loaded key's symmetric key with `INTERNAL_KEYS_HKDF`,
using the profile name, KID, and FPE version as AAD-style info. Encrypt requires
an `active` key. Decrypt allows `active` and `retired`. FPE preserves format but
does not authenticate data in legacy profiles and is not part of the remote
message protocol. Authenticated profiles use an independent MAC key and verify
the separate tag before FF1; batch authenticates every item before decryption.

The signed profile also controls presets, case, preserved characters and
`subject_mode`. For `stored`, encrypt requires the subject route and decrypt
requires subject in JSON; `none` prohibits it. A stored context derives temporary
FF1 and, when authenticated, MAC keys from their profile parents and the opened
seed. Seed opening and context preparation happen once per batch.

Authenticated batch decrypt checks every item's tag before recovering any
plaintext. `fpe_transform` reserves four bytes per Unicode scalar when rebuilding
the result so it need not reallocate a partially decrypted UTF-8 string.

### Tokenization Flow

`POST /token/encode/{kid}` and `POST /token/decode` are local reversible
tokenization operations. The request selects a profile name, but the profile
parameters come from signed config:

- `token_prefix`, a short visible prefix capped at 16 characters;
- `token_len`;
- `max_plaintext_len`;
- `one_time`, which consumes a successfully decoded token when enabled;
- bound local `kid`.

Config loading derives and stores tokenization hash/data keys from the loaded
key's symmetric key. The derivation binds profile name, KID, and the fixed
internal tokenization scheme `token-random-v1`; `tokens.data` AAD also binds
that scheme.

Encode generates a random visible token, hashes it to a storage `hashid`,
encrypts plaintext plus optional metadata, and stores the row in `tokens`.
Decode hashes the presented token, loads `tokens.data`, decrypts the payload,
validates that the stored profile matches the request, and returns plaintext
plus optional metadata. Encode metadata must be a JSON object capped at 128
characters after compact JSON serialization. The database stores `kid`,
`hashid`, encrypted `data`, and nullable `subject`, not the visible token,
plaintext, metadata or profile as separate columns. Envelope context is public.

For an one-time profile, Vectis decrypts the token before deleting its storage
row, then returns plaintext only after that delete commits. Batch consumption is
transactional: every token is consumed or none are consumed.

Random-token profiles enforce the same `none|stored` policy. Subject-bound
inserts check the seed generation inside the storage transaction so a concurrent
delete/recreate cannot persist tokens under an obsolete seed. Explicit token
deletion requires `token-delete`, does not decrypt token data, and permits any
lifecycle state after key existence and profile binding checks.

### Deterministic Tokenization Flow

`/token/deterministic/` uses signed deterministic profiles and AES-256-SIV,
independent of the operational key's selected cipher. It returns a self-contained
`Base64URL(canonical context).Base64URL(SIV result)` token; no token row is stored.
The canonical context is authenticated and reconstructed from trusted profile
policy and request identity. Equal inputs in the same context reveal equality.

HTTP performs fail-fast checks; `ops::prepare` authoritatively enforces
profile/KID binding, lifecycle and subject mode and returns an opaque prepared
operation. Workers consume that prepared context, authenticate before returning
plaintext, and preserve batch order and all-or-nothing responses. Encode applies
the current profile's plaintext bounds; decode does not reapply those bounds to
previously issued authenticated plaintext.

### Shared Subject Seed Resolution

Random tokens, FPE, deterministic tokens and symmetric can use the same stored
seed. Authorization and applicable lifecycle/profile checks precede seed lookup.
The stored envelope's creator-profile name is only a lookup hint: the resolver
requires the original signed tokenization profile for the same KID and verifies
the full expected AAD before opening the seed. No capability may trust stored
AAD as policy or fall back to its general key when seed resolution fails.

Each capability derives purpose-separated temporary keys from the authenticated,
zeroizing seed. Shared configuration is held through `Arc`; seeds and temporary
keys are request-scoped, not cached. See [Cryptography](Cryptography.md) for exact
derivations. Subject deletion uses its administrative permission without loading
the operational key or imposing lifecycle restrictions; it atomically purges
associated random-token rows and the seed. It blocks future seed lookups for all
four capabilities, not operations that already opened the seed, and does not
delete externally held ciphertexts. Backups can restore that seed and access.

### MAC Flow

MAC profiles are loaded from signed config. Each profile binds `name`, `kid`,
and structured `context` labels. Config loading derives a MAC key from the
loaded key's symmetric key with `INTERNAL_KEYS_HKDF`; the HKDF info binds
profile, KID, context, and the resolved MAC algorithm.

If the operational key hash algorithm is `SHA-3(N)`, MAC uses `KMAC-N` with an
`N`-bit digest and binds the context through the native KMAC customization.
Otherwise MAC uses HMAC with the operational key hash algorithm over a
per-context subkey derived from the MAC key with a second HKDF. In both variants
the MAC covers the plaintext and the digest is bound to the signed context.
Create requires an `active` key. Verify allows `active` and `retired` and uses
constant-time digest comparison.

Blind indexes reuse `mac_profiles`: `/index` computes the same deterministic
MAC digest and persists only `(kid, digest)` in `indexes`. `/index/verify`
recomputes the digest and checks storage membership.

### Commitment Flow

Commitment profiles are loaded from signed config under
`commitment_profiles`. Each profile binds `name`, `kid`, structured `context`
labels, `max_plaintext_len`, and `opening_len`. Config loading resolves the MAC
algorithm from the operational key hash algorithm, then derives a commitment key
from the loaded key's symmetric key. The HKDF info is built with
`build_mac_domain_aad` and binds purpose, profile, KID, resolved public MAC
algorithm, and context labels.

`/commit/{kid}` generates a random opening, computes a keyed commitment over a
canonical payload, and returns both commitment and opening. `/commit/verify`
recomputes the commitment from plaintext, opening, profile, KID, and context.
Batch variants preserve order and fail all-or-nothing for validation and
execution errors. Commitments are stateless; Vectis does not store plaintext,
opening, commitment, or `ref`.

### Secret Sharing Flow

Sharing profiles bind a KID, threshold, total share count, UTF-8 secret bound,
and structured context. Config load resolves the same HMAC/KMAC algorithm policy
as MAC, then derives share-authentication material with HKDF and
`build_mac_domain_aad` using `purpose=sharing-key`.

`/shares/split/{kid}` generates a random 16-byte set ID and Shamir byte-string
shares over GF(256). Each self-contained `vectis-sss-v1` envelope carries its
profile/KID/set/threshold/index metadata and an HMAC or KMAC tag. `/shares/combine`
authenticates every envelope before interpolation, rejects mixed or duplicate
shares, verifies extra shares against the reconstructed polynomial, and then
returns UTF-8 plaintext. Vectis does not persist shares or plaintext.

### Masking Flow

Masking profiles are loaded from signed config. Each profile binds `name`,
`kid`, visible character counts, a single-character mask, and plaintext length
bounds. `/mask/{kid}` and `/mask/batch/{kid}` enforce the `mask` permission and
decrypt/verify lifecycle, then apply the display transformation in memory. The
operation does not derive keys, encrypt, tokenize, authenticate, persist data,
or log plaintext/masked values.

## Signed Config Flow

Runtime policy is stored in `config.json` and signed in `config_sign.json`.

The signed config contains:

- local final app routes;
- remote Vectis routes and peer public keys;
- API key permission clients.
- FPE field profiles.
- tokenization profiles.
- deterministic tokenization profiles.
- MAC profiles.
- masking profiles.
- commitment and sharing profiles.
- time-attestation configuration.

The signing flow uses canonical JSON. Vectis signs the canonical config hash in
a compact hybrid signature using init keys. `config_sign.json` wraps the four
base64url-without-padding segments as `{ "signature": "header.payload.eddsa.ml-dsa" }`.
ML-DSA and EdDSA authenticate the raw encoded `header.payload` before either
segment is parsed. The signature is not bound to the local filesystem path; a
`config.json` and `config_sign.json` pair can be moved together between host,
container, and Kubernetes-mounted paths.

Startup behavior:

- missing `config.json`: load empty config state;
- present `config.json`: require valid JSON, valid schema, and valid signature.

Reload behavior:

- missing `config.json`: reload to empty config state;
- invalid existing config or invalid signature: reject reload and keep previous
  runtime state.

Config reload is whole-file. There is no partial route, remote route, or
permissions reload.

`merge_and_validate_time_overrides` validates the complete merged time policy,
not only newly supplied fields; a valid edit must not preserve an invalid
hand-edited override. `ConfigLoader` captures invocation-scoped sources but
resolves and validates consumer settings lazily. File source restrictions remain
unconditional even when process values override the assignment. Synthetic sources
use native process-value encodings and deterministic host-independent defaults;
they perform no environment or filesystem reads. The pure `.env` parser owns
grammar, while the loader owns recognized names and permitted sources.

## Zeroizing And Memory

Vectis uses `zeroize` and `Zeroizing` for secret material that should be cleared
when dropped.

Important secret categories:

- unseal key;
- init symmetric key;
- HKDF-derived internal keys;
- operational private key material;
- shared secrets from XECDH and ML-KEM;
- AEAD message keys;
- decrypted plaintext buffers.

Loaded operational keys live in memory while the server needs them. They are
stored as `Arc<LoadedOpsKey>` to avoid deep clones of private material across
requests. When the last `Arc` is dropped, the key tree is zeroized.

`core::files` protects partial reads and invalid UTF-8 buffers as well as
successful reads. `decrypt_aes256_siv` places its output under zeroizing ownership
before authentication, so failed SIV authentication also cleans its output buffer.

Zeroization is a best-effort memory hygiene tool. It does not protect against:

- a hostile kernel or hypervisor;
- process memory dumps taken before zeroization;
- compiler/runtime copies outside Vectis control;
- secrets already written to logs, metrics, panics, swap, or external systems.

Therefore Vectis also avoids logging secrets and avoids putting secret values in
metric labels or public errors.

## Logging, Audit, And Metrics

Vectis separates three observability channels:

- operational logs;
- audit logs;
- metrics.

`VECTIS_LOG_TARGET=file` writes operational logs and a separate append-only
audit JSONL stream. `VECTIS_LOG_TARGET=stdout` emits the same audit stream to
stdout; collectors must retain both `version: "audit-chain-v1"` records and
`version: "audit-checkpoint-v1"` checkpoint lines.
The audit writer assembles each record and its trailing newline into one buffer
before writing to reduce avoidable interleaving. This does not provide universal
atomicity or durability across the operating system and collector; the
synchronized audit file remains the locally verifiable destination.

Operational logs are for running and debugging the service. They can include
request path, status, request ID, non-secret input summaries, and operational
errors.

Audit logs are for security-relevant events. A single writer assigns a local
sequence and hashes each canonical record with the prior record hash. They use
stable event names and logical identity fields such as:

- `actor`;
- `actor_fp`;
- `root`;
- `admin`;
- `kid`;
- `remote_kid`;
- `action`;
- `outcome`;
- `reason`.

Audit logs must not include plaintext, ciphertext bodies, API keys, unseal keys,
private keys, shared secrets, or full sensitive payloads.

`audit_chain::record` defers durability: callers must follow it with `confirm`
or a writer barrier. Callers outside a request use `record_standalone`, which
requests its own commit. The writer groups bounded batches, fsyncs the file at
durability boundaries, and only then acknowledges their barriers. Once a write
or sync fails, it stops appending permanently rather than risk reusing a sequence
against divergent file state. Shutdown drains commands already queued even after
the shutdown command, then writes the final checkpoint and confirms persistence.

Audit confirmation and shutdown have no dedicated deadline. Enqueuing a barrier,
waiting for its acknowledgement, or joining the writer can remain pending if
audit I/O stalls without returning an error. The HTTP graceful-shutdown period
does not bound the subsequent audit shutdown or total process exit time. A
timeout around an awaiting future would not cancel a native write or `fsync`,
and would not roll back effects already committed by the handler.

`audit_chain::verify_file` enforces strict record encoding by comparing canonical
bytes; `deny_unknown_fields` cannot provide this protection on flattened Serde
records. `validate_audit_jsonl_line_encoding` checks structural encoding only and
must not be used as evidence of authentic hashes or signatures. HTTP middleware
waits for audit confirmation only when the request emitted audit events: probes
and public key reads emit no audit events; authenticated `/metrics` does.
Operational logging always admits spans so request correlation survives
restrictive log levels.

The HTTP state and request audit context share the initialized audit runtime.
Readiness and audited-route admission consult its availability without disk I/O
or a barrier. Write, checkpoint and sync failures make it unavailable until
restart; writer exit, channel closure and panic also make it unavailable. A full
queue fails the affected audit record without permanently poisoning availability.
The writer emits an operational error when it first detects a write, checkpoint
or sync failure, including the stage and a sanitized diagnostic, even when no
request is waiting for confirmation. Readiness and admission do not log each
subsequent rejection. Emitting this diagnostic does not guarantee its persistence
if the operational logging destination also fails.
Readiness and new audited requests return a generic `503`; admission runs before
extractors and handlers, including for `/message` and `/metrics`. Public
`GET /keys`, `GET /pub/{kid}`, startup and liveness are not gated. The outer
request context still supplies request IDs and HTTP metrics to rejected requests.

Availability detects known failures and writer termination, not stalled I/O.
A live writer blocked without an error does not automatically make readiness
fail; the availability flag is not a progress watchdog. External supervision
must provide any required shutdown escalation policy. Forced termination can
leave queued records unpersisted and the final checkpoint unconfirmed; it is not
an orderly audit shutdown. See [HA/DR](HA_DR.md#stalled-audit-io).

Admission is not a transaction with the writer or storage. Already-admitted
requests continue, and post-handler confirmation still fails closed with `500`
if their audit cannot be persisted. Storage changes or external effects may
already have occurred, including consuming a one-time token without delivering
the plaintext. There is no result recovery or storage/audit atomic commit; an
error does not imply rollback and must not trigger blind retries.

Every HTTP response includes `X-Request-Id`. The same ID is present in request
and audit logs so a caller can report a failing request without exposing
payloads. The audit writer signs a checkpoint with init-key EdDSA + ML-DSA after
10,000 events and during orderly shutdown; an idle server emits no checkpoints.
`vectis audit verify --file <path>` loads local init public keys to validate
record hashes, chain continuity, and checkpoints without accessing private init
material. A local checkpoint does not protect against an attacker rewriting both
the file and public verification keys; preserve both in an independent collector.
Verification does not require the final record of every chain to be covered by a
checkpoint. Records after the latest verified checkpoint are an unsigned tail:
their canonical encoding and hash links are checked, but they are not
authenticated by EdDSA + ML-DSA signatures. A successful `valid` result means
that the chain structure and every checkpoint present are valid, not that every
record has signed coverage. Consumers that require stronger evidence must compare
the reported checkpoint coverage and preserve the latest verified checkpoint
outside the node.
If the public artifact is lost, `vectis init pub` reconstructs it from encrypted
init material using the normal unseal flow; audit verification never performs
that recovery automatically.

Metrics are Prometheus-compatible. Labels must stay low-cardinality. Allowed
labels are stable dimensions such as method, endpoint route template, status,
operation, outcome, reason, and result. Labels must not include KIDs, API keys, actors,
remote addresses, free-form errors, plaintext, or ciphertext.

Operational-key loading is resilient per row. Decrypt or validation failures and
blocking-task failures omit only the affected KID. Logs identify that KID and the
internal cause, while metrics aggregate bounded categories through
`vectis_key_load_failures_total{reason}` and expose the latest omission count in
`vectis_keys_load_skipped`. The bounded reasons are `decrypt_or_validate`,
`task_panic`, `task_cancelled`, and `task_join`; KIDs must never become metric
labels. Explicit partial reloads use `vectis_keys_reload_total{result="partial"}`
and the `key.reload.partial` audit event.

## Error Boundary

`error::ConfigOrigin` contains a static variable name and `ConfigSource`, never
the configured value. `ConfigLoader::origins` shares an immutable `Arc` index;
`AppConfig`, local configuration, logging and the CLI client retain this metadata
for delayed I/O and reload diagnostics without keeping an extra secret map.
Synthetic callers use pure default origins.

`ConfigOrigin::context` and `error::config_error` replace external details with a
static reason and require a closed `ConfigErrorCategory`: `Internal` or `Storage`.
The consumer decides the operational category; the cause supplies diagnostics
only. Even previously typed `VectisError` causes are converted to the selected
category. No function-valued fallback or category-preserving overload exists.
They never concatenate external `Display` output. Generic file helpers remain
independent of configuration; the consumer that knows the variable supplies
context. Cryptographic and policy failures are not reclassified as path errors.

The shared message builder searches at most eight errors, root included, for an
I/O cause and appends only its `ErrorKind`. A cyclic or deeper source chain does
not cause an unbounded walk. This is diagnostic traversal only: neither a direct
nor nested I/O cause can select a public `NotFound` or `Forbidden`. Storage
initialization selects `Storage`; errors without an I/O cause remain generic.

`ConfigOrigin::internal_context` delegates to the same adapter with `Internal`,
including when a file helper already classified the cause as `NotFound`,
`Forbidden` or `InvalidInput`. Server config/signature read boundaries use this
convenience method. Both operational categories reach the HTTP boundary as
generic `500` errors; internal logs and audit retain provenance.
The missing-config fallback is checked before this adaptation. Signature
verification and semantic policy failures remain separate from read failures.
Offline purge audit initialization uses the same adapter to explicitly identify
its pre-delete phase; failure there means no purge was executed. Post-commit
errors retain their distinct outcome and retry guidance.

`logging::LogFileName` owns a validated basename, preventing configured log and
audit names from becoming paths. This is lexical validation, not symlink
confinement. Operational logging remains nonblocking and best-effort; writer
failures are diagnosed on stderr with sanitized provenance. Audit retains its
existing durability and error propagation.

In file mode, `logging_config` also reserves the operational basename and its
dot-prefixed suffix namespace against audit names before any file creation.
Stdout skips this cross-field check. Comparisons are lexical, case-sensitive and
do not detect aliases on the underlying filesystem.

The common config file loader emits `signed config loaded` once, only after
signature verification and semantic validation succeed. An absent config emits
the existing defaults warning; failed loads never emit that success event. This
applies to startup and reload, including a valid signed empty config. HTTP state
initialization and the startup banner use neutral configuration-loaded wording
because they also run when defaults were selected.

The operational writer attempts one diagnostic per `io::ErrorKind` over its
lifetime, shared across writes and flushes, without resetting on recovery. It
marks the category before attempting a fallible diagnostic write and ignores
that diagnostic's result, avoiding its own panic/retry loop if stderr fails.
Original operational I/O errors still propagate to the nonblocking worker with
their kind and sanitized reason. This does not change `tracing-appender`'s own
shutdown flush diagnostic or guarantee that dependency code cannot panic.

`audit_chain::open_audit_log` is the shared audit-file opening boundary for server
startup and offline purge. It uses `O_NOFOLLOW | O_NONBLOCK` and checks the opened
descriptor's metadata before any audit record is written. It rejects final
symlinks and non-regular files, without a racy pre-open path check. Directory and
file errors use sanitized operational provenance. Parent directories remain
trusted and may contain symlinks; no full path confinement is claimed.

Offline purge passes a clone of its locked descriptor to
`initialize_prepared_file`, retaining the original through shutdown. The server
and prepared-file paths share the sink/writer startup implementation, preserving
hash chains, checkpoint signing and sync behavior. Replacing the path cannot
redirect the prepared writer, but unlink can still remove the local evidence;
external preservation remains necessary. Operational log opening is unchanged.

Vectis uses `VectisError` as its semantic error boundary.

Operations should return meaningful internal errors. HTTP handlers map those
errors to safe public responses.

General rules:

- validation failures are client errors;
- missing resources are not found;
- permission failures are forbidden;
- authentication failures are unauthorized;
- remote reachability errors are reported as reachability;
- unexpected internal failures are public 5xx responses with sanitized text.

Public errors should be useful but not revealing. Internal logs can keep more
detail, as long as they still avoid secrets.

`ops::json::parse_json_request` rejects reserved `$serde_json::private::*`
object keys before typed deserialization can collapse them into number or raw
value nodes. Tokenization checks raw metadata first for field/item-specific
diagnostics; the common parser remains the boundary guard. Canonical JSON also
checks these keys and bounds recursion for internally constructed values.
`invalid_json_input` preserves safe field, shape and location diagnostics but
never the caller's offending value. Stored subject corruption is an internal
error, not reflected storage content or a reason to try a legacy key.

## Internal Invariants

These invariants are part of the implementation contract:

- Do not decrypt a remote protected message before verifying sender signatures.
- Do not fetch peer public keys at runtime for message exchange.
- Do not accept request-supplied remote hosts for message sending.
- Do not log plaintext, ciphertext bodies, API keys, unseal keys, private keys,
  or shared secrets.
- Do not put KIDs, actors, remote addresses, free-form errors, or secrets in
  metric labels.
- Enforce lifecycle through centralized helpers.
- `retired` keys can decrypt/verify but must not be used for new operations or
  public key exposure.
- `compromised` and `destroyed` keys must not be usable for cryptographic
  production or recovery. Explicit token deletion permits any lifecycle state;
  subject deletion does not load the key or enforce lifecycle. These cleanup
  operations still require their independent grants.
- Lifecycle transitions must not restore retired, compromised, or destroyed
  keys to active service. Only destroyed has no outgoing transitions. Storage
  CAS rejects stale writes; cache publication is not monotonic under concurrency.
- Signed config is the source of runtime route, remote peer, and permission
  policy.
- Config reload and key reload are explicit.
- Storage may be shared, but runtime state is local.
- CPU-bound cryptographic work that can block Tokio workers should run through
  blocking-task isolation.
