# Vectis HTTP API

Vectis protects data throughout its lifecycle. The HTTP API exposes operations to create key material, validate keys, publish public keys, sign message hashes, exchange protected messages between Vectis instances, and encrypt/decrypt local data through the symmetric family.

For a consolidated inventory of request, field, batch, profile, storage, and
runtime bounds, see [Limits](Limits.md).

The `vectis` CLI uses HTTP for runtime operations. Bootstrap commands (`init`,
`serve`, `apikey create`) and config administration other than `config reload`
run locally. Remote-route edits can fetch peer public keys over HTTP; see
[CLI Mapping](#cli-mapping) for the command-specific behavior.

## Contents

[Conventions](#conventions) · [Protocol Versioning](#protocol-versioning) · [Authentication](#authentication) · [Supported Algorithms](#supported-algorithms) · [Health and Validation](#health-and-validation) · [Keys](#keys) · [Config](#config) · [Routes](#routes) · [API Key Permissions](#api-key-permissions) · [Public Keys](#public-keys) · [Hybrid Timestamp Protocol](#hybrid-timestamp-protocol) · [Protected Messages Between Instances](#protected-messages-between-instances) · [Symmetric Encryption](#symmetric-encryption) · [Format-Preserving Encryption](#format-preserving-encryption) · [Deterministic Tokenization](#deterministic-tokenization) · [Tokenization](#tokenization) · [MAC](#mac) · [Cryptographic Commitments](#cryptographic-commitments) · [Masking](#masking) · [Blind Index](#blind-index) · [Final App Delivery](#final-app-delivery) · [Secret Sharing](#secret-sharing) · [Configuration File (`config.json`)](#configuration-file-configjson) · [Related Configuration](#related-configuration) · [CLI Mapping](#cli-mapping) · [Config Signature](#config-signature)

## Conventions

- Default base URL: `http://127.0.0.1:3000`
- Requests with a body use `Content-Type: application/json`.
- Body endpoints reject a missing or non-JSON `Content-Type` with `415 Unsupported
  Media Type`. Parameters such as `application/json; charset=utf-8` are accepted.
- Request bodies are limited to 2 MiB (`2,097,152` bytes) by the internal
  `INTERNAL_HTTP_MAX_SIZE` policy. Larger bodies are rejected before
  authentication, authorization, storage, or cryptographic processing.
- Timestamps are encoded as Unix epoch seconds in a string.
- `kid` values are hex strings derived with Vectis' internal hash (`INTERNAL_KEYS_HASH`, currently `BLAKE2b(256)`), so they are normally 64 hex characters.
- Encoding is field-specific: symmetric `ctx`/`nonce` and exported public keys
  are hex; compact signatures and deterministic tokens use unpadded Base64URL
  segments. Random tokens, commitment openings and share envelopes also use
  Base64URL as described in their capability sections. AAD is not universally hex.
- Every HTTP response includes `X-Request-Id`, a 32-character hex request id also present in operational logs.

Creation operations select the operational KID in the path. Inverse and
verification operations carry the KID with the material being processed.
Requests select signed profiles; they never define cryptographic policy.

Success status codes follow the existing operation contracts:

- Operations returning a result use `200 OK`, including token encode and
  operational key creation (`POST /keys`).
- Subject creation returns `201 Created` when a new seed is persisted and
  `200 OK` when an idempotent retry reuses the existing subject without replacing
  its seed. Idempotency does not imply a fixed success status code.
- Subject deletion returns `204 No Content` with an empty body. Token deletion
  returns `200 OK` with the client `ref` and `deleted: true` after commit.

Public errors use this shape:

```json
{
  "error": "invalid request"
}
```

An oversized request body returns `413 Payload Too Large`:

```json
{
  "error": "request body exceeds maximum allowed size"
}
```

A body endpoint with a missing or non-JSON content type returns `415 Unsupported
Media Type`:

```json
{
  "error": "request content type must be application/json"
}
```

A correct content type with an empty or invalid JSON body returns `400 Bad
Request`.

If the audit writer has a known persistent failure, audited operations return
`503 Service Unavailable` with `{"error":"service unavailable"}` before body
extraction, authentication, or handler execution. This includes `/message` and
`/metrics`. Public `GET /keys`, `GET /pub/{kid}`, startup and liveness remain
available; readiness returns `503`. Investigate the audit failure before
restarting: availability does not recover automatically within the process.

This admission check does not cancel operations already admitted. Audit
confirmation follows handler execution, so an audit failure can produce a `500`
after storage changes or external delivery. A one-time token may already be
consumed without its plaintext being delivered. An error is not evidence of
rollback; do not retry blindly. There is no automatic result recovery or atomic
commit across storage and the audit destination.

Responses received from peers and the final application are limited to
2,097,152 bytes (2 MiB), inclusive, using the same `INTERNAL_HTTP_MAX_SIZE` as
incoming requests. Larger successful responses, previously accepted, are now
rejected during reading before JSON deserialization and follow the existing
delivery-error handling. The destination may already have processed the request;
rejection does not imply rollback and does not cause an automatic retry. This
does not impose a global limit on responses emitted by Vectis. The CLI separately
enforces the same inclusive 2 MiB limit on all received HTTP response bodies,
including errors; see [CLI](CLI.md#purpose).

Peer and final-application deliveries do not follow HTTP redirects, including
same-origin redirects. Configure the final destination directly; deployments
that previously relied on redirects must update their routes. Any `3xx` follows
the existing delivery-error handling, without forwarding the body to `Location`
or automatically retrying. The original destination may already have processed
the request; rejecting its redirect does not imply rollback.

## Protocol Versioning

Version identifiers belong to different formats; they are not interchangeable.
Unsupported versions are rejected explicitly, without silent downgrade.

- Signed `config.json` has one top-level `version: "v1"` in its signed content.
- Timestamp signatures (`POST /sign/{kid}`) and config signatures use four
  unpadded Base64URL segments: `header.payload.eddsa.ml-dsa`. The canonical
  header is `{"version":"vectis-signature-v1"}`; the canonical payload carries
  `version: "v1"`. Both signatures cover the exact ASCII bytes
  `header_b64.payload_b64`, not the raw payload JSON alone. Header and payload
  version identifiers are validated independently, not compared for equality.
- Protected messages retain a JSON envelope with `version: "v1"` and
  `payload.version: "v1"`. These two values must match. EdDSA and ML-DSA cover
  canonical JSON (sorted keys, compact, UTF-8) of that payload.

Deterministic token contexts, subject contexts and storage envelopes have their
own versioned encodings, documented in their respective sections. The compact
signature header version does not select an algorithm for those capabilities.

## Authentication

Protected endpoints require:

```http
X-API-Key: <VECTIS_APIKEY>
```

`VECTIS_APIKEY` is the client secret sent in the `X-API-Key` header. `vectis init` and `vectis apikey create` generate it from Botan's cryptographic random number generator. The server validates it against `VECTIS_APIKEY_HASH`, which is derived with the init API auth key.

`VECTIS_APIKEY` and `VECTIS_APIKEY_HASH` are the root API key pair. Root can access every protected endpoint. Additional clients can be authorized through the `permissions` section of the signed config; clients with `admin` can also access protected administrative endpoints, including `POST /config/reload`.

Endpoints requiring auth:

- `POST /keys`
- `GET /keys/properties`
- `GET /keys/properties/{kid}`
- `POST /keys/reload`
- `POST /lifecycle/{kid}`
- `POST /config/reload`
- `GET /routes`
- `GET /remote-routes`
- `GET /permissions`
- `GET /metrics`
- `GET /self-test/init`
- `GET /self-test/keys/{kid}`
- `POST /sign/{kid}`
- `POST /message/{sender_kid}`
- `POST /message/decrypt`
- `POST /symmetric/encrypt/{kid}`
- `POST /symmetric/encrypt/{kid}/subject/{subject}`
- `POST /symmetric/decrypt`
- `POST /fpe/encrypt/{kid}`
- `POST /fpe/encrypt/batch/{kid}`
- `POST /fpe/encrypt/{kid}/subject/{subject}`
- `POST /fpe/encrypt/batch/{kid}/subject/{subject}`
- `POST /fpe/decrypt`
- `POST /fpe/decrypt/batch`
- `POST /token/encode/{kid}`
- `POST /token/encode/batch/{kid}`
- `POST /token/encode/{kid}/subject/{subject}`
- `POST /token/encode/batch/{kid}/subject/{subject}`
- `POST /token/decode`
- `POST /token/decode/batch`
- `POST /token/delete`
- `POST /subject/{kid}`
- `DELETE /subject/{kid}/{subject}`
- `POST /token/deterministic/encode/{kid}`
- `POST /token/deterministic/encode/{kid}/subject/{subject}`
- `POST /token/deterministic/encode/batch/{kid}`
- `POST /token/deterministic/encode/batch/{kid}/subject/{subject}`
- `POST /token/deterministic/decode`
- `POST /token/deterministic/decode/batch`
- `POST /mac/{kid}`
- `POST /mac/batch/{kid}`
- `POST /mac/verify`
- `POST /mac/verify/batch`
- `POST /commit/{kid}`
- `POST /commit/batch/{kid}`
- `POST /commit/verify`
- `POST /commit/verify/batch`
- `POST /shares/split/{kid}`
- `POST /shares/combine`
- `POST /index/{kid}`
- `POST /index/batch/{kid}`
- `POST /index/verify`
- `POST /index/verify/batch`
- `POST /mask/{kid}`
- `POST /mask/batch/{kid}`
- `POST /time/attest`

Endpoints without auth:

- `GET /healthz/startup`
- `GET /healthz/live`
- `GET /healthz/ready`
- `GET /keys`
- `GET /pub/{kid}`
- `POST /sign/verification`
- `POST /message`

## Supported Algorithms

Hash:

- `BLAKE2b(160)`, `BLAKE2b(224)`, `BLAKE2b(256)`, `BLAKE2b(384)`, `BLAKE2b(512)`
- `SHA-224`, `SHA-256`, `SHA-384`, `SHA-512`, `SHA-512-256`
- `SHA-3(224)`, `SHA-3(256)`, `SHA-3(384)`, `SHA-3(512)`
- `Whirlpool`

Symmetric:

- `ChaCha20Poly1305`
- `AES-128/GCM`
- `AES-192/GCM`
- `AES-256/GCM`

EdDSA:

- `Ed25519`
- `Ed448`

XECDH:

- `X25519`
- `X448`

ML-DSA:

- `ML-DSA-44`
- `ML-DSA-65`
- `ML-DSA-87`

ML-KEM:

- `ML-KEM-512`
- `ML-KEM-768`
- `ML-KEM-1024`

## Health and Validation

### GET /healthz/startup

Startup probe. Reports when the HTTP service state was initialized.

Response:

```json
{
  "status": "started",
  "timestamp": "1782058090"
}
```

### GET /healthz/live

Liveness probe. Does not perform I/O.

Response:

```json
{
  "status": "ok"
}
```

### GET /healthz/ready

Readiness probe. Checks audit writer availability, then performs a lightweight
storage check and reports current in-memory state counts. A known audit failure
returns `503` with `{"error":"service unavailable"}`. It does not reload keys
or routes, enqueue an audit barrier, or perform a new audit disk check.

Response:

```json
{
  "status": "ready",
  "unsealed": true,
  "storage": "ok",
  "keys_loaded": 3,
  "routes_loaded": 1
}
```

### POST /time/attest

Requests a complete on-demand time attestation using authenticated NTS and a
verified Roughtime response. It requires the global `time-attest` permission
with `kid: "*"` and has no request body. It is not part of readiness.

Both sources must be available or the endpoint returns `502` without partial
results. A `200` with `server_clock.acceptable: false` means both measurements
were valid but did not meet the signed policy.

### GET /metrics

Prometheus metrics in the text exposition format (`text/plain; version=0.0.4`). Requires auth with root, `admin`, or the `metrics` permission. Enabled by `VECTIS_METRICS_ENABLED` (default `true`); returns `404` when disabled after auth succeeds. Labels are low cardinality and carry no sensitive data. Current labels are limited to stable dimensions such as `method`, `endpoint` route template, `status`, `outcome`, `operation`, `reason`, and `result`.

Exposed metrics:

- `http_requests_total{method,endpoint,status}`
- `http_request_duration_seconds{method,endpoint}` (histogram)
- `auth_total{outcome}` (`allow` or `deny`)
- `vectis_unsealed`
- `vectis_keys_loaded`
- `vectis_routes_loaded`
- `vectis_remote_routes_loaded`
- `vectis_permission_clients`
- `vectis_fpe_profiles_loaded`
- `vectis_tokenization_profiles_loaded`
- `vectis_deterministic_tokenization_profiles_loaded`
- `vectis_mac_profiles_loaded`
- `vectis_masking_profiles_loaded`
- `vectis_commitment_profiles_loaded`
- `vectis_sharing_profiles_loaded`
- `vectis_permission_total{result}` (`allow` or `deny`)
- `vectis_config_reload_total{result}` (`success`, `stale`, or `failed`)
- `vectis_config_last_reload_timestamp_seconds{result}` (`success`, `stale`, or `failed`)
- `vectis_keys_reload_total{result}` (`success`, `partial`, or `failed`)
- `vectis_key_load_failures_total{reason}` (`decrypt_or_validate`, `task_panic`, `task_cancelled`, or `task_join`)
- `vectis_keys_load_skipped` (keys omitted by the most recently completed key-set load attempt)
- `vectis_message_total{operation,result}` (`send`, `receive`, or `decrypt`; `success`, `denied`, or `failed`)
- `vectis_crypto_operation_total{operation,result}` (`sign`, `verify`, `encrypt`, `decrypt`, `fpe_encrypt`, `fpe_decrypt`, `fpe_encrypt_batch`, `fpe_decrypt_batch`, `token_encode`, `token_decode`, `token_encode_batch`, `token_decode_batch`, `token_delete`, `token_deterministic_encode`, `token_deterministic_decode`, `token_deterministic_encode_batch`, `token_deterministic_decode_batch`, `subject_create`, `subject_delete`, `mac_create`, `mac_verify`, `mac_create_batch`, `mac_verify_batch`, `commit_create`, `commit_verify`, `commit_create_batch`, `commit_verify_batch`, `share_split`, `share_combine`, `index_create`, `index_verify`, `index_create_batch`, `index_verify_batch`, `mask`, `mask_batch`, or `time_attest`)

Crypto operation results are normally `success` or `failed`. Time attestation
uses `acceptable` or `unacceptable` for completed measurements, `throttled` for
its rate limit, and `failed` for failures. Not every operation/result combination
is emitted.

### GET /self-test/init

Validates the key material generated by `vectis init`.

Requires auth.

Response:

```json
{
  "timestamp": "1782058090",
  "aad": "version=v1;hostname=localhost;type=init-keys;cipher=AES-256/GCM",
  "hash": {
    "variant": "BLAKE2b(256)",
    "value_hex": "..."
  },
  "symmetric": {
    "variant": "ChaCha20Poly1305",
    "valid": true
  },
  "eddsa": {
    "variant": "Ed25519",
    "valid": true
  },
  "xecdh": {
    "variant": "X25519",
    "valid": true
  },
  "ml-dsa": {
    "variant": "ML-DSA-44",
    "valid": true
  },
  "ml-kem": {
    "variant": "ML-KEM-512",
    "valid": true
  }
}
```

### GET /self-test/keys/{kid}

Validates a key loaded from storage into memory. It does not expose private keys.

Requires auth.

Response:

```json
{
  "timestamp": "1782058090",
  "aad": "...",
  "hash": {
    "variant": "SHA-256",
    "value_hex": "..."
  },
  "symmetric": {
    "variant": "AES-256/GCM",
    "valid": true
  },
  "eddsa": {
    "variant": "Ed25519",
    "valid": true
  },
  "xecdh": {
    "variant": "X25519",
    "valid": true
  },
  "ml-dsa": {
    "variant": "ML-DSA-44",
    "valid": true
  },
  "ml-kem": {
    "variant": "ML-KEM-512",
    "valid": true
  }
}
```

## Keys

### POST /keys

Creates an operational key set, encrypts it with the internal symmetric key created by `init`, stores it, and loads it into memory.

Requires auth.

Request:

```json
{
  "tag": "ACME Corp.",
  "profile": "hybrid-high-assurance-v1"
}
```

All fields are optional:

| Field | Type | Required | Description |
| --- | --- | --- | --- |
| `tag` | string | No | Human-readable label for the key. Must not contain `;` or `=` (the value is embedded in the key's `info`/AAD string, formatted as `version=v1;...;tag=<tag>;...`). If missing, Vectis uses a timestamp. |
| `profile` | string | No | Crypto profile used as the base algorithm policy. If missing, Vectis uses `VECTIS_DEFAULT_CRYPTO_PROFILE`. |
| `hash_algorithm` | string | No | Individual hash override. Accepted only when `VECTIS_CRYPTO_POLICY=allow-overrides`. |
| `symmetric_algorithm` | string | No | Individual symmetric algorithm override. Accepted only when `VECTIS_CRYPTO_POLICY=allow-overrides`. |
| `eddsa_algorithm` | string | No | Individual EdDSA override. Accepted only when `VECTIS_CRYPTO_POLICY=allow-overrides`. |
| `xecdh_algorithm` | string | No | Individual XECDH override. Accepted only when `VECTIS_CRYPTO_POLICY=allow-overrides`. |
| `ml_dsa_variant` | string | No | Individual ML-DSA override. Accepted only when `VECTIS_CRYPTO_POLICY=allow-overrides`. |
| `ml_kem_variant` | string | No | Individual ML-KEM override. Accepted only when `VECTIS_CRYPTO_POLICY=allow-overrides`. |

When `VECTIS_CRYPTO_POLICY=profile-only`, Vectis rejects all individual algorithm fields and accepts only `tag` and `profile`.

Supported profiles:

- `hybrid-performance-v1`: `BLAKE2b(256)`, `ChaCha20Poly1305`, `Ed25519`, `X25519`, `ML-DSA-44`, `ML-KEM-512`
- `hybrid-standard-v1`: `SHA-3(256)`, `AES-128/GCM`, `Ed25519`, `X25519`, `ML-DSA-44`, `ML-KEM-512`
- `hybrid-high-assurance-v1`: `SHA-3(384)`, `AES-192/GCM`, `Ed25519`, `X25519`, `ML-DSA-65`, `ML-KEM-768`
- `hybrid-long-term-v1`: `SHA-3(512)`, `AES-256/GCM`, `Ed448`, `X448`, `ML-DSA-87`, `ML-KEM-1024`

Response:

```json
{
  "kid": "f55f086e75b58ac4dfaffd3e75c90d25719281df90e87880145fb9f2e32f2eed"
}
```

### GET /keys

Lists keys currently loaded in memory. This endpoint does not require auth.

This public discovery endpoint intentionally omits decrypted lifecycle properties.

Response:

```json
{
  "keys": [
    {
      "kid": "f55f086e75b58ac4dfaffd3e75c90d25719281df90e87880145fb9f2e32f2eed",
      "info": "version=v1;hostname=localhost;type=ops-keys;cipher=AES-192/GCM;tag=ACME Corp.;profile=hybrid-high-assurance-v1;timestamp=1782058090"
    }
  ]
}
```

### POST /keys/reload

Administrative refresh operation. Reloads the local in-memory key state from storage, decrypting the keys and properties this node can load, then returns the refreshed state with properties.

The operation is intentionally resilient per key. A row that cannot be decrypted
or validated is omitted while other valid keys are installed, and the endpoint
still returns `200` with the keys that were loaded. Vectis logs the affected KID
and an internal cause, emits the `key.reload.partial` audit event, increments
`vectis_key_load_failures_total{reason}`, sets `vectis_keys_load_skipped`, and
records `vectis_keys_reload_total{result="partial"}`. Failure causes and KIDs are
not added to the response or metric labels.

This endpoint uses `POST` because it changes server memory state.

Requires auth.

Response:

```json
{
  "keys": [
    {
      "kid": "f55f086e75b58ac4dfaffd3e75c90d25719281df90e87880145fb9f2e32f2eed",
      "info": "version=v1;hostname=localhost;type=ops-keys;cipher=AES-192/GCM;tag=ACME Corp.;profile=hybrid-high-assurance-v1;timestamp=1782058090",
      "properties_info": "version=v1;hostname=localhost;type=ops-key-properties;cipher=AES-192/GCM;kid=f55f086e75b58ac4dfaffd3e75c90d25719281df90e87880145fb9f2e32f2eed;tag=ACME Corp.;profile=hybrid-high-assurance-v1;timestamp=1782058090",
      "properties": {
        "version": 1,
        "profile": "hybrid-high-assurance-v1",
        "tag": "ACME Corp.",
        "created_at": "1782058090",
        "lifecycle": {
          "status": "active",
          "reason": "initial creation",
          "changed_at": "1782058090"
        }
      }
    }
  ]
}
```

### GET /keys/properties

Lists keys currently loaded in memory with decrypted lifecycle properties.

Requires auth.

`GET /keys` remains public and does not expose properties.

`info` is the AAD used for the encrypted operational key material. `properties_info` is the AAD used for the encrypted properties payload.

Response:

```json
{
  "keys": [
    {
      "kid": "f55f086e75b58ac4dfaffd3e75c90d25719281df90e87880145fb9f2e32f2eed",
      "info": "version=v1;hostname=localhost;type=ops-keys;cipher=AES-192/GCM;tag=payments-prod;profile=hybrid-high-assurance-v1;timestamp=1782058090",
      "properties_info": "version=v1;hostname=localhost;type=ops-key-properties;cipher=AES-192/GCM;kid=f55f086e75b58ac4dfaffd3e75c90d25719281df90e87880145fb9f2e32f2eed;tag=payments-prod;profile=hybrid-high-assurance-v1;timestamp=1782058090",
      "properties": {
        "version": 1,
        "profile": "hybrid-high-assurance-v1",
        "tag": "payments-prod",
        "created_at": "1782058090",
        "lifecycle": {
          "status": "active",
          "reason": "initial creation",
          "changed_at": "1782058090"
        }
      }
    }
  ]
}
```

### GET /keys/properties/{kid}

Returns decrypted lifecycle properties for one key. If the key is not currently
loaded in memory, Vectis attempts to load and decrypt it from storage first.

Requires auth.

Response:

```json
{
  "kid": "f55f086e75b58ac4dfaffd3e75c90d25719281df90e87880145fb9f2e32f2eed",
  "info": "version=v1;hostname=localhost;type=ops-keys;cipher=AES-192/GCM;tag=payments-prod;profile=hybrid-high-assurance-v1;timestamp=1782058090",
  "properties_info": "version=v1;hostname=localhost;type=ops-key-properties;cipher=AES-192/GCM;kid=f55f086e75b58ac4dfaffd3e75c90d25719281df90e87880145fb9f2e32f2eed;tag=payments-prod;profile=hybrid-high-assurance-v1;timestamp=1782058090",
  "properties": {
    "version": 1,
    "profile": "hybrid-high-assurance-v1",
    "tag": "payments-prod",
    "created_at": "1782058090",
    "lifecycle": {
      "status": "active",
      "reason": "initial creation",
      "changed_at": "1782058090"
    }
  }
}
```

### POST /lifecycle/{kid}

Updates encrypted lifecycle metadata for an operational key. Lifecycle status is
enforced by cryptographic operations.

Requires auth.

Request:

```json
{
  "status": "disabled",
  "reason": "maintenance window"
}
```

Allowed `status` values:

- `active`
- `disabled`
- `retired`
- `compromised`
- `destroyed`

`reason` is required, must not contain control characters, and is limited to
128 characters.

Lifecycle behavior:

- `active`: normal use.
- `disabled`: blocked for all cryptographic operations.
- `retired`: allowed for decrypt, verification, and explicit token deletion; blocked for new
  encryption/signing/sending operations and `/pub`.
- `compromised`: blocked for cryptographic production and recovery; explicit
  `token-delete` is permitted with its independent grant.
- `destroyed`: logically destroyed; administrative metadata is retained, but
  cryptographic operations are blocked.

Allowed transitions:

- `active` -> `disabled`, `retired`, `compromised`, `destroyed`
- `disabled` -> `active`, `retired`, `compromised`, `destroyed`
- `retired` -> `compromised`, `destroyed`
- `compromised` -> `destroyed`
- `destroyed` -> no transitions

Transitions to the same status are rejected.

`retired` and `compromised` cannot return to service; only `destroyed` has no
outgoing transitions. Moving from `disabled` to `retired` deliberately restores
decrypt and verification, but not new cryptographic production or `/pub`.
No prior deletion of tokens or other dependent records is required.

Allowed transitions return `200`; prohibited transitions return `400` with
`invalid lifecycle transition: {current} -> {next}`. The `lifecycle` permission
remains scoped to the KID. Destruction is logical: encrypted key material remains
stored, and administrative cleanup requires its own permissions.

Lifecycle updates do not cancel in-flight work or invalidate external
verification. Other nodes require explicit key reload or restart. Local blocking
after a successful update applies to sequential operations; concurrent reloads
or updates can interleave with the local cache refresh.

Response:

```json
{
  "kid": "f55f086e75b58ac4dfaffd3e75c90d25719281df90e87880145fb9f2e32f2eed",
  "lifecycle": {
    "status": "disabled",
    "reason": "maintenance window",
    "changed_at": "1782059000"
  }
}
```

## Config

### POST /config/reload

Administrative refresh operation. Reloads the unified signed config into memory.

Requires auth with root or an admin client.

If `config.json` is missing, Vectis reloads to empty config sections. If the config exists but is invalid, unsigned, has an invalid signature, references an unloaded KID where a loaded KID is required, or contains invalid section data, the request fails and the previous in-memory config remains active. If `config.json` has changed but `config_sign.json` still signs older content, reload keeps the previous in-memory config and returns a warning.

Response:

```json
{
  "status": "reloaded",
  "warning": "config.json has changes not covered by config_sign.json — run 'vectis config sign' first",
  "routes_loaded": 1,
  "remote_routes_loaded": 1,
  "clients_loaded": 1,
  "fpe_profiles_loaded": 1,
  "tokenization_profiles_loaded": 1,
  "deterministic_tokenization_profiles_loaded": 1,
  "mac_profiles_loaded": 1,
  "commitment_profiles_loaded": 1,
  "sharing_profiles_loaded": 1,
  "masking_profiles_loaded": 1
}
```

`warning` is optional and appears only when the current `config.json` is not covered by the current `config_sign.json`.

## Routes

### GET /routes

Lists the final app routes currently loaded in memory. It does not read `config.json`.

Requires auth.

Response:

```json
{
  "routes": [
    {
      "kid": "f55f086e75b58ac4dfaffd3e75c90d25719281df90e87880145fb9f2e32f2eed",
      "name": "clinical-app-a",
      "final_app_addr": "127.0.0.1:3999",
      "final_app_path": "/message"
    }
  ]
}
```

### GET /remote-routes

Administrative endpoint. Lists authorized remote Vectis routes currently loaded in memory.

Requires auth.

Response:

```json
{
  "routes": [
    {
      "remote_kid": "b01cbe33187916f0f1367d07bc986d71bb0d91d7047ccd790c13fc9d85fe7259",
      "name": "site-b",
      "remote_addr": "vectis-b.example.com:443",
      "allowed_local_kids": ["*"],
      "status": "active"
    }
  ]
}
```

## API Key Permissions

Permissions are the `permissions` section of the unified signed config file:

```env
VECTIS_CONFIG_PATH=config.json
VECTIS_CONFIG_SIGN_PATH=config_sign.json
```

`vectis config sign` signs `VECTIS_CONFIG_PATH` locally with init keys and writes `VECTIS_CONFIG_SIGN_PATH`. The config file has `routes`, `remote_routes`, and `permissions` sections under a top-level `version`.

Recommended admin permission:

```json
{
  "kid": "*",
  "actions": ["admin"]
}
```

If any permission entry contains `admin`, Vectis treats the whole client as admin and ignores `kid` plus any other actions for that client.

Allowed actions:

- `admin`
- `keys`
- `lifecycle`
- `self-test`
- `sign`
- `message`
- `symmetric`
- `fpe-encrypt`
- `fpe-decrypt`
- `token-encode`
- `token-decode`
- `token-deterministic-encode`
- `token-deterministic-decode`
- `token-delete`
- `subject-create`
- `subject-delete`
- `mac-create`
- `mac-verify`
- `commit-create`
- `commit-verify`
- `share-split`
- `share-combine`
- `index-create`
- `index-verify`
- `mask`
- `metrics`
- `time-attest`

Permission mapping:

| Permission | Endpoints |
| --- | --- |
| `admin` | `POST /keys`, `POST /keys/reload`, `GET /keys/properties`, `POST /config/reload`, `GET /routes`, `GET /remote-routes`, `GET /permissions`, `GET /self-test/init`, `GET /metrics` |
| `keys` | `GET /keys/properties/{kid}` |
| `lifecycle` | `POST /lifecycle/{kid}` |
| `self-test` | `GET /self-test/keys/{kid}` |
| `sign` | `POST /sign/{kid}` |
| `message` | `POST /message/{sender_kid}`, `POST /message/decrypt` |
| `symmetric` | `POST /symmetric/encrypt/{kid}`, its `/subject/{subject}` variant, `POST /symmetric/decrypt` |
| `fpe-encrypt` | `POST /fpe/encrypt/{kid}`, `POST /fpe/encrypt/batch/{kid}`, and their `/subject/{subject}` variants |
| `fpe-decrypt` | `POST /fpe/decrypt`, `POST /fpe/decrypt/batch` |
| `token-encode` | `POST /token/encode/{kid}`, `POST /token/encode/batch/{kid}`, and their `/subject/{subject}` variants |
| `token-decode` | `POST /token/decode`, `POST /token/decode/batch` |
| `token-deterministic-encode` | All `/token/deterministic/encode` single/batch routes, subject controlled by signed profile |
| `token-deterministic-decode` | `POST /token/deterministic/decode`, `POST /token/deterministic/decode/batch` |
| `token-delete` | `POST /token/delete` |
| `subject-create` | `POST /subject/{kid}` |
| `subject-delete` | `DELETE /subject/{kid}/{subject}` |
| `mac-create` | `POST /mac/{kid}`, `POST /mac/batch/{kid}` |
| `mac-verify` | `POST /mac/verify`, `POST /mac/verify/batch` |
| `commit-create` | `POST /commit/{kid}`, `POST /commit/batch/{kid}` |
| `commit-verify` | `POST /commit/verify`, `POST /commit/verify/batch` |
| `share-split` | `POST /shares/split/{kid}` |
| `share-combine` | `POST /shares/combine` |
| `index-create` | `POST /index/{kid}`, `POST /index/batch/{kid}` |
| `index-verify` | `POST /index/verify`, `POST /index/verify/batch` |
| `mask` | `POST /mask/{kid}`, `POST /mask/batch/{kid}` |
| `metrics` | `GET /metrics` with `kid: "*"` |
| `time-attest` | `POST /time/attest` with `kid: "*"` |

`metrics` and `time-attest` are global actions: their grants must use `kid: "*"`, and neither endpoint accepts a KID. Root always passes permission checks. Routes operations require root or `admin`; there is no granular `routes` action. FPE, tokenization, MAC, blind-index, commitment, sharing, and masking actions require explicit KID-scoped grants; `kid: "*"` is rejected for those actions.

Example time-attestation grant:

```json
{
  "client": "clock-monitor",
  "apikey_hash": "<VECTIS_APIKEY_HASH>",
  "status": "active",
  "permissions": [
    { "kid": "*", "actions": ["time-attest"] }
  ]
}
```

Permissions in signed `config.json` (other sections omitted here):

```json
{
  "version": "v1",
  "permissions": [
    {
      "client": "client-a",
      "apikey_hash": "<VECTIS_APIKEY_HASH>",
      "status": "active",
      "permissions": [
        {
          "kid": "f55f086e75b58ac4dfaffd3e75c90d25719281df90e87880145fb9f2e32f2eed",
          "actions": ["sign", "message"]
        }
      ]
    }
  ]
}
```

### GET /permissions

Administrative endpoint. Lists the effective API key permissions currently loaded in memory. It does not read `config.json` directly and never returns `apikey_hash`.

Requires root or `admin`.

Response:

```json
{
  "clients": [
    {
      "client": "clinic-app",
      "admin": false,
      "permissions": [
        {
          "kid": "f55f086e75b58ac4dfaffd3e75c90d25719281df90e87880145fb9f2e32f2eed",
          "actions": ["message"]
        }
      ]
    },
    {
      "client": "ops-admin",
      "admin": true,
      "permissions": [
        {
          "kid": "*",
          "actions": ["admin"]
        }
      ]
    }
  ]
}
```

Admin clients are shown with the effective permission `kid: "*", actions: ["admin"]` because Vectis ignores kid-scoped grants once a client has `admin`.

Reload permissions by reloading the unified config with `POST /config/reload`.

## Public Keys

### GET /pub/{kid}

Returns public keys only. This endpoint does not require auth.

Lifecycle behavior:

- `active`: public keys are returned.
- `disabled`, `retired`, `compromised`, `destroyed`: request is rejected.

Response:

```json
{
  "info": "version=v1;hostname=localhost;type=ops-keys;cipher=AES-192/GCM;tag=ACME Corp.;profile=hybrid-high-assurance-v1;timestamp=1782058090",
  "keys": {
    "eddsa": {
      "alg": "Ed25519",
      "public_key_der_hex": "..."
    },
    "xecdh": {
      "alg": "X25519",
      "public_key_hex": "..."
    },
    "ml-dsa": {
      "alg": "ML-DSA-44",
      "public_key_der_hex": "..."
    },
    "ml-kem": {
      "alg": "ML-KEM-512",
      "public_key_der_hex": "..."
    }
  }
}
```

## Hybrid Timestamp Protocol

### POST /sign/{kid}

Signs a message hash with EdDSA and ML-DSA.

Requires auth.

Request:

```json
{
  "message_hash": {
    "alg": "BLAKE2b(256)",
    "hex": "..."
  }
}
```

`message_hash.hex` must have the correct length for `message_hash.alg`.

Response:

```json
{
  "kid": "f55f086e75b58ac4dfaffd3e75c90d25719281df90e87880145fb9f2e32f2eed",
  "signature": "<base64url(header)>.<base64url(payload)>.<base64url(eddsa)>.<base64url(ml-dsa)>"
}
```

The canonical compact header is `{ "version": "vectis-signature-v1" }`. Both
signatures cover the exact ASCII bytes `header_b64.payload_b64`.

### POST /sign/verification

Verifies a token emitted by `POST /sign/{kid}`. This endpoint does not require auth.

The signer key is resolved locally first; if the token's `kid` is not a local key, Vectis resolves the signer's public keys from a trusted peer in the signed config (an active `remote_routes` entry with `public_keys` for that `kid`), enabling cross-instance verification. If the `kid` is neither local nor a known peer, verification fails.

Request: the complete JSON returned by `POST /sign/{kid}`.

Valid response:

```json
{
  "status": {
    "eddsa": "ok",
    "ml-dsa": "ok"
  },
  "valid": "ok"
}
```

Response with invalid signatures:

```json
{
  "status": {
    "eddsa": "not_checked",
    "ml-dsa": "fail"
  },
  "valid": "fail"
}
```

Verification validates all four Base64URL segments, resolves the KID from the
request, then verifies ML-DSA before EdDSA. `eddsa: "not_checked"` means
ML-DSA failed, so EdDSA was deliberately not evaluated. The authenticated
payload KID must match the request KID.

## Protected Messages Between Instances

### POST /message/{sender_kid}

Sends a protected message from this Vectis instance to another Vectis instance.

Requires auth.

Request:

```json
{
  "recipient_kid": "b01cbe33187916f0f1367d07bc986d71bb0d91d7047ccd790c13fc9d85fe7259",
  "message": "hello vectis"
}
```

Flow:

1. Validate `sender_kid`, `recipient_kid`, and `message`.
2. Resolve `recipient_kid` through the signed config `remote_routes` section.
3. Load the recipient's public keys from the `public_keys` of the resolved `remote_routes` entry. The signed config is the only source of peer public keys; Vectis never fetches `/pub` at runtime.
4. Create a hybrid secret with XECDH + ML-KEM.
5. Derive `message_key` with HKDF.
6. Encrypt the message.
7. Sign the payload with EdDSA and ML-DSA.
8. Send the envelope to `POST /message` on the recipient.

Response:

```json
{
  "message": {
    "valid": true
  },
  "symmetric": {
    "variant": "AES-256/GCM",
    "valid": true
  },
  "eddsa": {
    "variant": "Ed25519",
    "valid": true
  },
  "xecdh": {
    "variant": "X25519",
    "valid": true
  },
  "ml-dsa": {
    "variant": "ML-DSA-44",
    "valid": true
  },
  "ml-kem": {
    "variant": "ML-KEM-512",
    "valid": true
  }
}
```

Relevant public errors:

```json
{
  "error": "recipient route has no registered public keys in the signed config"
}
```

```json
{
  "error": "internal server error final app can't be reached"
}
```

### POST /message

Receives a protected message from another Vectis instance. This endpoint does not require auth because authenticity is validated with EdDSA and ML-DSA signatures. The sender `kid` must match an active `remote_routes` entry with registered `public_keys` in the signed config; messages from unregistered senders are rejected with `403`.

Request:

```json
{
  "version": "v1",
  "payload": {
    "version": "v1",
    "type": "protected-message",
    "created_at": "1782058090",
    "sender": {
      "host": "127.0.0.1:3000",
      "kid": "..."
    },
    "recipient": {
      "kid": "..."
    },
    "kem": {
      "alg": "X25519+ML-KEM-512",
      "xecdh_ephemeral_public": "...",
      "ml_kem_ciphertext": "...",
      "ml_kem_salt": "...",
      "hkdf_salt": "..."
    },
    "cipher": {
      "alg": "AES-256/GCM",
      "nonce": "...",
      "aad": "...",
      "ct": "..."
    }
  },
  "signatures": {
    "eddsa": {
      "alg": "Ed25519",
      "sig": "..."
    },
    "ml-dsa": {
      "alg": "ML-DSA-44",
      "sig": "..."
    }
  }
}
```

Response:

```json
{
  "status": "ok",
  "sender_kid": "...",
  "recipient_kid": "...",
  "local_cipher": {
    "alg": "AES-256/GCM",
    "nonce": "...",
    "aad": "...",
    "ct": "..."
  }
}
```

After receiving a message, Vectis re-encrypts the plaintext with the local symmetric key for `recipient_kid` and delivers it to the configured final app.

### POST /message/decrypt

Decrypts a local message received by the final app.

Requires auth.

Request:

```json
{
  "sender_host": "127.0.0.1:3000",
  "sender_kid": "...",
  "timestamp": "1782058090",
  "message": {
    "ctx": "...",
    "nonce": "...",
    "aad": "version=v1;type=stored-protected-message;sender_kid=...;recipient_kid=...;source_created_at=1782058090;cipher_alg=AES-256/GCM",
    "variant": "AES-256/GCM"
  }
}
```

Response:

```json
{
  "plaintext": "hello vectis"
}
```

## Symmetric Encryption

### Existing Subject Keys

`POST /symmetric/encrypt/{kid}/subject/{subject}` accepts the same
`{"plaintext":"..."}` input and returns the complete envelope with an additional
top-level `subject`. `/symmetric/decrypt` accepts it unchanged. Absence selects
legacy; presence selects only subject keys. Null and incompatible AAD are rejected;
there is no fallback. No symmetric profile or ciphertext storage is added.

The same subject can protect tokens, FPE and symmetric data for its KID. Only the
`symmetric` grant is required; encrypt requires active, decrypt active or retired.
The seed's creator name is an untrusted hint resolved in the signed snapshot.
Its original stored tokenization profile and compatible wrapping keys must remain
available to authenticate the complete seed envelope before derivation.

HKDF-BLAKE2b-256 uses the operational symmetric key bytes as IKM and the opened
32-byte subject seed as salt. Its validated, single-line info is:

```text
purpose=subject-symmetric-encryption;kid=<kid>;cipher_alg=<algorithm>;version=v1
```

Output length and AEAD algorithm follow the KID; token/FPE keys are not reused.
Nonces remain random. Temporary seed/keys are zeroized without secret caches.
Subject AAD is constructed in this exact order:

```text
version=v1;type=subject-symmetric;kid=<kid>;subject=<subject>;timestamp=<timestamp>;cipher_alg=<algorithm>
```

Decrypt reconstructs and checks the AAD; the envelope cannot choose a different
algorithm from the KID. Missing subject returns `404`; invalid input/context
returns `400`; corrupt seed or missing/incompatible creator configuration returns
a sanitized internal error. AEAD failure returns `400` with
`message authentication failed`, never plaintext.

Deletion blocks future operations across all capabilities, but cannot delete
externally stored ciphertexts or cancel requests that already opened the seed.
Recreating the ID generates a new seed and old envelopes fail authentication.
Backups can restore access; an authenticated timestamp does not prevent replay.
Legacy AAD (`type=internal-message`), formats and limits remain unchanged.

These Data Protection endpoints encrypt and decrypt local data with the symmetric
key associated with a `kid`, without running the exchange flow between Vectis
instances. Both require the independent per-KID `symmetric` permission, not
`message`. The envelope and AAD retain `type=internal-message` and their existing
version. Audit event names are `symmetric.encrypt.*` and `symmetric.decrypt.*`; the
metrics are preserved and the audit action is `symmetric`.

### POST /symmetric/encrypt/{kid}

Requires `X-API-Key`, `symmetric` permission for the path KID and an `active` key.

`plaintext` is limited to `1,047,552` bytes when encoded as UTF-8. Exceeding
this functional limit returns `400`; exceeding the global 2 MiB HTTP request
body limit returns `413` before operation validation.

Request:

```json
{
  "plaintext": "hello vectis"
}
```

Response:

```json
{
  "timestamp": "1782058090",
  "kid": "f55f086e75b58ac4dfaffd3e75c90d25719281df90e87880145fb9f2e32f2eed",
  "message": {
    "ctx": "...",
    "nonce": "...",
    "aad": "version=v1;type=internal-message;kid=...;timestamp=1782058090;cipher_alg=AES-256/GCM",
    "variant": "AES-256/GCM"
  }
}
```

### POST /symmetric/decrypt

Requires `X-API-Key` and `symmetric` permission for the envelope KID. The key may
be `active` or `retired`. The complete envelope is required.

Request: the JSON returned by `POST /symmetric/encrypt/{kid}`.

Response:

```json
{
  "plaintext": "hello vectis"
}
```

## Format-Preserving Encryption

FPE is a local field operation. It preserves an alphabet and length range defined by a signed config profile. It is deterministic for the same key, profile, tweak AAD, and plaintext. Legacy profiles do not authenticate data; optional authenticated profiles transport a separate MAC tag. FPE does not replace AEAD message encryption.

FPE profiles live in `config.json` under `fpe_profiles`. Requests cannot provide
alphabet selectors, letter case, preserved characters, tweak, bounds or version;
those values come only from signed config. Exactly one of `alphabet` (literal
custom Unicode alphabet) or `alphabet_preset` is required. Presets are ASCII:

| Preset / case | Resolved alphabet order |
| --- | --- |
| `num` | `0123456789`; `letter_case` prohibited |
| `alpha / uppercase` | `ABCDEFGHIJKLMNOPQRSTUVWXYZ` |
| `alpha / lowercase` | `abcdefghijklmnopqrstuvwxyz` |
| `alpha / mixed` | Uppercase letters followed by lowercase letters |
| `alphanum` | `0123456789` followed by letters of the required case |

`letter_case` is required for alpha/alphanum and prohibited for custom/num.
Preset names belong in `alphabet_preset`, not in `alphabet`. The literal
`alphabet: "num"` contains only `n`, `u`, `m`; it can be valid with `min_len: 13`
because `3^13 = 1,594,323`. Literal `"alpha"` and `"alphanum"` contain duplicate
characters and are rejected. Duplicate-character or insufficient-profile-domain
errors for these exact literals include a preset hint, but valid custom alphabets
are never reserved or converted.
`preserve_characters` is optional and empty when absent: at most 32 distinct
Unicode characters, without controls or overlap with the alphabet. Spaces are
allowed. No trimming, case conversion or Unicode normalization is performed.
Declared fields never accept `null`; omitted fields remain omitted during
serialization, including legacy config signing. Explicit `""` remains explicit.

Lengths count the complete text in Unicode scalar values, including separators,
not bytes or graphemes. The variable characters are encrypted together in one
FF1 operation, then separators are restored at their original positions.
Separators may repeat or appear at either end; no grouping pattern is enforced.
The effective domain must satisfy `radix^variable_character_count >= 1,000,000`;
separators contribute nothing to that count. All-separator input is rejected.
For a numeric preset with `min_len: 6` and `preserve_characters: "-"`, `001-234`
is accepted: it has six encrypted symbols. `001-23` meets the total length of
six but has only five encrypted symbols, so it is rejected. The domain is
checked per value, not inferred solely from its configured minimum length.
Preserved formatting reveals structure; legacy profiles do not authenticate it.
Authenticated profiles cover it through the separate tag. Alphanum does
not preserve per-position letter/digit classes such as `LLDDDD`.

Example of a new signed profile:

```json
{
  "name": "patient-id-formatted-v1",
  "fpe_version": "fpe-ff1-2025",
  "alphabet_preset": "num",
  "preserve_characters": "-",
  "min_len": 6,
  "max_len": 32,
  "tweak_aad": "tenant=acme;field=patient_id;version=1",
  "kid": "f55f086e75b58ac4dfaffd3e75c90d25719281df90e87880145fb9f2e32f2eed"
}
```

Use a new profile when adopting another alphabet/order or preserved format.
Changing an existing profile may prevent recovery of earlier ciphertexts.

### FPE with Existing Subject Keys

Signed FPE profiles accept `subject_mode: none|stored`, default `none`. Null and
unknown modes are rejected; none is omitted during canonical serialization so
legacy signatures remain compatible. `authenticated` is independent.

Create a subject through the existing tokenization-backed `POST /subject/{kid}`
contract, then reuse its returned ID with any stored FPE profile for the same
KID. Do not create a separate subject for each FPE profile. These routes require
`fpe-encrypt` and an active key, not token permissions:

```text
POST /fpe/encrypt/{kid}/subject/{subject}
POST /fpe/encrypt/batch/{kid}/subject/{subject}
```

Encrypt bodies are unchanged; responses add `subject` (top level in batch).
Legacy encrypt routes require none profiles and subject routes require stored.
Decrypt routes remain `/fpe/decrypt` and `/fpe/decrypt/batch`. Their JSON requires
subject for stored and prohibits it for none; null is always invalid. Batch
uses one top-level subject for all items. Authenticated items retain separate tags.

```json
{"ref":"reg1","kid":"<kid>","profile":"patient-id-subject-v1","subject":"<64 lowercase hex characters>","ciphertext":"001-234","tag":"<tag returned by authenticated encrypt>"}
```

The seed envelope contains the creator's tokenization profile name in its AAD.
That name is only an untrusted lookup hint: the signed snapshot selects the
original profile, mode and cipher; the complete AAD and envelope are verified
before the seed is used. The original stored profile must belong to the same KID
and remain available with compatible configuration and wrapping keys. Requests
cannot specify an alternate creator profile. Missing subjects return `404`;
missing/incompatible creator configuration or corrupt seeds produce a sanitized
internal error. There is never fallback to the general FPE key.

Child keys use HKDF-BLAKE2b-256 with the opened seed as salt and 32-byte output:

```text
IKM = parent FF1 key
info = purpose=subject-fpe-encryption;kid=<kid>;profile=<fpe-profile>;fpe_version=<version>;version=v1

IKM = parent FPE MAC key, only when authenticated=true
info = purpose=subject-fpe-authentication;kid=<kid>;profile=<fpe-profile>;fpe_version=<version>;auth_version=v1;version=v1
```

All info strings are validated single-line contexts. FF1 remains AES-256 and MAC
remains HMAC-BLAKE2b-256. Token-derived keys are not reused. The HMAC material
described below is unchanged and does not include subject; the seed binds the derived key.
Seed is opened and keys/cipher prepared once per request or batch, without secret
caching or cloning full profiles. Temporary secrets are zeroized.

Deleting the shared subject affects both tokens and FPE. It purges existing token
rows but cannot delete externally stored FPE ciphertexts. Future seed lookups
fail; requests that already opened it may finish. Backups can restore access.
Recreation keeps the ID but creates a new seed: old authenticated tags fail;
unauthenticated FPE may produce a plausible but incorrect plaintext. No detection
or recovery guarantee applies without authentication. Adoption requires new
profiles; no automatic ciphertext migration occurs.

### Optional FPE Authentication

Set `authenticated: true` in a new signed profile to enable authentication.
The field accepts only JSON booleans, rejects `null` and defaults to false.
False is omitted from canonical config serialization, including explicit false;
legacy signatures and definitions remain unchanged. Requests cannot disable it.

Encrypt inputs are unchanged. Authenticated outputs include `tag` beside
`ciphertext`; legacy outputs omit it entirely. Decrypt requires `tag` for
authenticated profiles and prohibits it for legacy profiles. Tags are exactly
64 lowercase ASCII hex characters (32 bytes), without whitespace or padding.
In batch, the tag belongs to each item, not the top-level request:

```json
{"ref":"reg1","kid":"<kid>","profile":"patient-id-auth-v1","ciphertext":"839-201","tag":"<64 lowercase hex characters returned by encrypt>"}
```

The worker verifies HMAC before running FF1. Batch verifies every item first;
any authentication failure returns one error without plaintext or partial items.
An incorrect well-formed tag returns `400` with `fpe authentication failed`;
batch errors retain `batch item N failed: fpe authentication failed`. Malformed
inputs and authorization/lifecycle failures retain their existing classifications.

The independent MAC key uses HKDF-BLAKE2b-256 from the operational symmetric
key, salt `vectis:fpe:mac:v1`, output 32 bytes and this single validated info:

```text
purpose=fpe-auth;profile=<name>;kid=<kid>;fpe_version=<version>;auth_version=v1
```

HMAC-BLAKE2b-256 covers `canonical_json_v1` of the object with fields
`purpose: "fpe-auth"`, `auth_version: "v1"`, `kid`, `profile`, `fpe_version`,
`alphabet` (resolved), `preserve_characters` (exact configured order, empty if
absent), `tweak_aad` and the complete `ciphertext`, including separators. It
does not include `ref`, plaintext or preset selectors. FF1 derivation is unchanged.

Authentication binds content and context under a shared key; it does not prevent
replay, replace authorization or hide deterministic equality. Retain ciphertext
and tag together. Changing alphabet, preserved order or tweak invalidates tags.
No ciphertexts are migrated or retagged automatically. All existing budgets
remain; tags contribute to the global 2 MiB request limit.

All FPE requests include a client-defined `ref`. It is required, non-empty, at most 128 characters, and echoed in the response. Batch requests require every item `ref` to be unique within the request.

The FPE key is derived from the operational key's symmetric key:

```text
INTERNAL_KEYS_HKDF(
  input_key_material = ops_symmetric_key,
  salt = "vectis:fpe:ff1:v1",
  info = "profile=<profile_name>;kid=<kid>;fpe_version=<fpe_version>",
  length = 32
)
```

### POST /fpe/encrypt/{kid}

Requires auth and `fpe-encrypt` permission for the path `kid`. The key must be `active`.

Request:

```json
{
  "ref": "reg1",
  "profile": "patient-id-decimal-v1",
  "plaintext": "123456"
}
```

Response:

```json
{
  "ref": "reg1",
  "kid": "f55f086e75b58ac4dfaffd3e75c90d25719281df90e87880145fb9f2e32f2eed",
  "profile": "patient-id-decimal-v1",
  "ciphertext": "839201"
}
```

The response intentionally does not include `fpe_version`.

### POST /fpe/encrypt/batch/{kid}

Requires auth and `fpe-encrypt` permission for the path `kid`. The key must be `active`.

The batch uses one profile and is all-or-nothing. `items` must contain between `1` and `128` entries. Each item must include a unique `ref`. Response order matches request order. If any item is invalid, the whole request fails and no partial `items` are returned.

Request:

```json
{
  "profile": "patient-id-decimal-v1",
  "items": [
    { "ref": "reg1", "plaintext": "123456" },
    { "ref": "reg2", "plaintext": "654321" }
  ]
}
```

Response:

```json
{
  "kid": "f55f086e75b58ac4dfaffd3e75c90d25719281df90e87880145fb9f2e32f2eed",
  "profile": "patient-id-decimal-v1",
  "items": [
    { "ref": "reg1", "ciphertext": "839201" },
    { "ref": "reg2", "ciphertext": "102938" }
  ]
}
```

### POST /fpe/decrypt

Requires auth and `fpe-decrypt` permission for the request `kid`. The key may be `active` or `retired`.

Request:

```json
{
  "ref": "reg1",
  "kid": "f55f086e75b58ac4dfaffd3e75c90d25719281df90e87880145fb9f2e32f2eed",
  "profile": "patient-id-decimal-v1",
  "ciphertext": "839201"
}
```

Response:

```json
{
  "ref": "reg1",
  "plaintext": "123456"
}
```

### POST /fpe/decrypt/batch

Requires auth and `fpe-decrypt` permission for the request `kid`. The key may be `active` or `retired`.

The batch uses one profile and is all-or-nothing. `items` must contain between `1` and `128` entries. Each item must include a unique `ref`. Response order matches request order. If any item is invalid, the whole request fails and no partial `items` are returned.

Request:

```json
{
  "kid": "f55f086e75b58ac4dfaffd3e75c90d25719281df90e87880145fb9f2e32f2eed",
  "profile": "patient-id-decimal-v1",
  "items": [
    { "ref": "reg1", "ciphertext": "839201" },
    { "ref": "reg2", "ciphertext": "102938" }
  ]
}
```

Response:

```json
{
  "kid": "f55f086e75b58ac4dfaffd3e75c90d25719281df90e87880145fb9f2e32f2eed",
  "profile": "patient-id-decimal-v1",
  "items": [
    { "ref": "reg1", "plaintext": "123456" },
    { "ref": "reg2", "plaintext": "654321" }
  ]
}
```

## Deterministic Tokenization

Deterministic tokens use fixed AES-256-SIV without per-token storage. The same
plaintext, KID, signed profile/context and subject generation produce the same
token. This exposes equality and allows candidate testing by authorized callers;
it is not replay protection or a replacement for application authorization.

Configure `deterministic_tokenization_profiles`, sign and reload:

```json
{
  "deterministic_tokenization_profiles": [
    {
      "name": "customer-email-v1",
      "kid": "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
      "context": "tenant=acme;field=email;version=1",
      "min_plaintext_len": 1,
      "max_plaintext_len": 16384
    },
    {
      "name": "customer-email-subject-v1",
      "kid": "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
      "context": "tenant=acme;field=email;version=1",
      "min_plaintext_len": 1,
      "max_plaintext_len": 16384,
      "subject_mode": "stored"
    }
  ]
}
```

Context is mandatory, follows existing ordered `key=value` label rules and is
limited to 128 Unicode characters. Bounds count Unicode scalar values, not bytes:
`1 <= min <= max <= 16384`. No metadata, one_time, algorithm or
prefix is accepted. Use a new profile to rotate context; retain old configuration
while old tokens must remain decryptable.

The signed `subject_mode: none|stored` defaults to `none`. Null, wrong types and
unknown modes are rejected. `none` is omitted from canonical serialization;
`stored` is explicit and describes the stored seed, not storage of tokens.
Use separate profiles for unscoped and subject-bound operations.

| Route | Request | Permission |
|---|---|---|
| `POST /token/deterministic/encode/{kid}` | `{ref, profile, plaintext}` | `token-deterministic-encode` |
| `POST /token/deterministic/encode/{kid}/subject/{subject}` | Same encode input | `token-deterministic-encode` |
| `POST /token/deterministic/decode` | `{ref, kid, profile, token, subject?}` | `token-deterministic-decode` |
| `POST /token/deterministic/encode/batch/{kid}` | `{profile, items:[{ref, plaintext}]}` | `token-deterministic-encode` |
| `POST /token/deterministic/encode/batch/{kid}/subject/{subject}` | Same batch encode input | `token-deterministic-encode` |
| `POST /token/deterministic/decode/batch` | `{kid, profile, subject?, items:[{ref, token}]}` | `token-deterministic-decode` |

All routes require `X-API-Key` and JSON. Encode requires active; decode allows
active or retired. Random-token grants do not grant these actions. Single 200
responses contain `{ref,kid,profile,token}` or `{ref,kid,profile,plaintext}`, plus
subject only when used. Batch responds `{kid,profile,subject?,items}`; each item
contains ref and token/plaintext. At most 128 unique refs, in request order;
failures return one indexed error without partial items. Subject is never nullable.

Routes without subject require `none`; subject routes require `stored`. Decode
requires subject for `stored` and prohibits it for `none`, including the common
batch field. Policy violations return 400 with
`subject is required for stored deterministic token profiles` or
`subject is prohibited for none deterministic token profiles`, before seed lookup.
An authorized request with a required but missing stored seed returns 404.

Existing profiles without the field remain `none`. To retain previously issued
subject tokens, mark the same profile `stored`, sign and reload: keys, AAD and
tokens do not change. A profile previously used both ways cannot accept both
simultaneously; separate profiles require reissuing the relocated modality.
Private configurations are not converted automatically.

Tokens contain two canonical, unpadded Base64URL segments: `context.ciphertext`.
Context is canonical JSON with purpose `token-deterministic`, version `v1`, KID,
profile, signed context and optional subject; its exact bytes are authenticated
AAD. The second segment is the complete AES-SIV output. Context is public: do not
include personal data or secrets. Ref, timestamps and random nonces are excluded.
Tokens are capped at 131,072 ASCII characters; HTTP requests remain capped at 2 MiB.

Config reload reports `deterministic_tokenization_profiles_loaded`. Metrics include
the `vectis_deterministic_tokenization_profiles_loaded` gauge and crypto operation
labels `token_deterministic_encode`, `token_deterministic_decode`,
`token_deterministic_encode_batch` and `token_deterministic_decode_batch`.

Subject routes reuse an existing seed opened with its original creator profile;
that signed configuration and wrapping material must remain available. No fallback
to unscoped keys. Missing seeds return 404; bad input returns 400; authentication
failure returns 400 with `deterministic token authentication failed`, indexed in
batch. Corrupt stored seeds produce sanitized internal errors.

Deleting a subject prevents future opens across all capabilities sharing its seed,
but does not erase external tokens or cancel in-flight requests. Recreating the
same ID generates another seed that cannot unlock old tokens. Unscoped tokens
remain usable; backups may restore access. Individual deterministic tokens cannot
be deleted or consumed in Vectis. No plaintext or token ciphertext is persisted.

### Endpoint Examples and Errors

The KID and subject identifiers below are illustrative. Replace `<kid>`,
`<subject>` and `<apikey>` with actual values. Tokens such as
`<context-none>.<siv-one>` are schematic placeholders, not executable tokens;
use the complete token returned by encode when calling decode. The two profiles
above are separate: `customer-email-v1` is `none`, and
`customer-email-subject-v1` is `stored`. Subject examples require an existing
subject under the same KID, created through [Subject Keys](#subject-keys).

These common error statuses apply to all six endpoints:

| Status | Meaning |
| --- | --- |
| `400` | Invalid input, unknown profile, incompatible subject policy, invalid token/context or failed authentication |
| `401` | Missing or invalid API key |
| `403` | Missing operation permission, profile belongs to another KID, or lifecycle forbids the operation |
| `404` | Operational key not found, or required subject seed not found |
| `413` / `415` | HTTP body limit exceeded / JSON content type required |
| `429` | Service rate or concurrency limit reached; existing overload contract applies |
| `500` | Internal cryptographic/storage failure, including corrupt seed or unavailable/incompatible creator profile; sanitized error |

Errors use a JSON `error` field and never include partial plaintext or `items`.
Item-specific batch failures are prefixed with `batch item N failed`, where N
is zero-based; top-level policy and batch-shape errors are not item-indexed.

### POST /token/deterministic/encode/{kid}

Encode using a signed `none` profile. Requires `token-deterministic-encode`
for the KID and an `active` key. No subject, metadata or formatting options are
accepted in the body.

Request:

```http
POST /token/deterministic/encode/<kid>
X-API-Key: <apikey>
Content-Type: application/json
```

```json
{
  "ref": "encode-001",
  "profile": "customer-email-v1",
  "plaintext": "synthetic data"
}
```

Response `200 OK`:

```json
{
  "ref": "encode-001",
  "kid": "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
  "profile": "customer-email-v1",
  "token": "<context-none>.<siv-one>"
}
```

Repeating the same plaintext under the same profile/context produces the same
token, even with a different `ref`. A `stored` profile on this route returns
`400`:

```json
{"error":"subject is required for stored deterministic token profiles"}
```

### POST /token/deterministic/encode/{kid}/subject/{subject}

Encode using a signed `stored` profile and the existing subject seed. Requires
`token-deterministic-encode` and an `active` key; tokenization or subject-create
permissions are not required to use the seed through this endpoint.

Request (subject is supplied in the path, not the body):

```http
POST /token/deterministic/encode/<kid>/subject/<subject>
X-API-Key: <apikey>
Content-Type: application/json
```

```json
{
  "ref": "subject-encode-001",
  "profile": "customer-email-subject-v1",
  "plaintext": "synthetic data"
}
```

Response `200 OK`:

```json
{
  "ref": "subject-encode-001",
  "kid": "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
  "profile": "customer-email-subject-v1",
  "subject": "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",
  "token": "<context-subject>.<siv-subject-one>"
}
```

A `none` profile returns `400` before seed lookup:

```json
{"error":"subject is prohibited for none deterministic token profiles"}
```

A valid `stored` request whose subject does not exist returns `404` with
`{"error":"subject not found"}`. No unscoped fallback is attempted.

### POST /token/deterministic/decode

Decode requires `token-deterministic-decode` for the body KID and allows `active`
or `retired` keys. Supply the profile used to encode the token. For `none`, omit
subject entirely; for `stored`, supply the same subject ID in the body.

Request without subject:

```http
POST /token/deterministic/decode
X-API-Key: <apikey>
Content-Type: application/json
```

```json
{
  "ref": "decode-001",
  "kid": "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
  "profile": "customer-email-v1",
  "token": "<context-none>.<siv-one>"
}
```

Response `200 OK`:

```json
{
  "ref": "decode-001",
  "kid": "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
  "profile": "customer-email-v1",
  "plaintext": "synthetic data"
}
```

Request with subject (same HTTP method, path and headers):

```json
{
  "ref": "subject-decode-001",
  "kid": "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
  "profile": "customer-email-subject-v1",
  "subject": "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",
  "token": "<context-subject>.<siv-subject-one>"
}
```

Response `200 OK`:

```json
{
  "ref": "subject-decode-001",
  "kid": "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
  "profile": "customer-email-subject-v1",
  "subject": "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",
  "plaintext": "synthetic data"
}
```

Missing subject for `stored`, or any subject for `none`, returns the corresponding
policy error shown above. Null and malformed IDs return `400`; a required but
missing seed returns `404`. A well-formed token with the expected context but an
invalid SIV authentication result returns `400`, without plaintext:

```json
{"error":"deterministic token authentication failed"}
```

### POST /token/deterministic/encode/batch/{kid}

Encode up to 128 items under one `none` profile. Requires
`token-deterministic-encode` and an `active` key. Refs must be unique; output
items retain request order. The batch succeeds completely or returns one error.

Request:

```http
POST /token/deterministic/encode/batch/<kid>
X-API-Key: <apikey>
Content-Type: application/json
```

```json
{
  "profile": "customer-email-v1",
  "items": [
    {"ref":"batch-001","plaintext":"synthetic data"},
    {"ref":"batch-002","plaintext":"second value"}
  ]
}
```

Response `200 OK`:

```json
{
  "kid": "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
  "profile": "customer-email-v1",
  "items": [
    {"ref":"batch-001","token":"<context-none>.<siv-one>"},
    {"ref":"batch-002","token":"<context-none>.<siv-two>"}
  ]
}
```

An empty/oversized batch, duplicate refs or invalid item returns `400` without
`items`. Using a `stored` profile returns the subject-required policy error.

### POST /token/deterministic/encode/batch/{kid}/subject/{subject}

Encode up to 128 items using one `stored` profile and one existing subject for
the entire batch. Requires `token-deterministic-encode` and an `active` key.
The subject is not an item field; its seed is opened once for the batch.

Request:

```http
POST /token/deterministic/encode/batch/<kid>/subject/<subject>
X-API-Key: <apikey>
Content-Type: application/json
```

```json
{
  "profile": "customer-email-subject-v1",
  "items": [
    {"ref":"subject-batch-001","plaintext":"synthetic data"},
    {"ref":"subject-batch-002","plaintext":"second value"}
  ]
}
```

Response `200 OK`:

```json
{
  "kid": "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
  "profile": "customer-email-subject-v1",
  "subject": "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",
  "items": [
    {"ref":"subject-batch-001","token":"<context-subject>.<siv-subject-one>"},
    {"ref":"subject-batch-002","token":"<context-subject>.<siv-subject-two>"}
  ]
}
```

The same batch validation and ordering rules apply. A `none` profile returns
the subject-prohibited `400`; a missing required seed returns `404`. Neither
error includes partial `items`.

### POST /token/deterministic/decode/batch

Decode up to 128 items under one KID/profile. Requires
`token-deterministic-decode` and allows `active` or `retired` keys. Subject is
prohibited for `none` and required for `stored`, at the top level for all items.

Request without subject:

```http
POST /token/deterministic/decode/batch
X-API-Key: <apikey>
Content-Type: application/json
```

```json
{
  "kid": "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
  "profile": "customer-email-v1",
  "items": [
    {"ref":"batch-001","token":"<context-none>.<siv-one>"},
    {"ref":"batch-002","token":"<context-none>.<siv-two>"}
  ]
}
```

Response `200 OK`:

```json
{
  "kid": "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
  "profile": "customer-email-v1",
  "items": [
    {"ref":"batch-001","plaintext":"synthetic data"},
    {"ref":"batch-002","plaintext":"second value"}
  ]
}
```

Request with subject (same HTTP method, path and headers):

```json
{
  "kid": "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
  "profile": "customer-email-subject-v1",
  "subject": "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",
  "items": [
    {"ref":"subject-batch-001","token":"<context-subject>.<siv-subject-one>"},
    {"ref":"subject-batch-002","token":"<context-subject>.<siv-subject-two>"}
  ]
}
```

Response `200 OK`:

```json
{
  "kid": "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
  "profile": "customer-email-subject-v1",
  "subject": "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",
  "items": [
    {"ref":"subject-batch-001","plaintext":"synthetic data"},
    {"ref":"subject-batch-002","plaintext":"second value"}
  ]
}
```

A failure on the second token returns `400`, without any recovered items:

```json
{"error":"batch item 1 failed: deterministic token authentication failed"}
```

This example assumes the token is well formed and reaches authentication.
Encoding/context errors can have different diagnostics. Duplicate refs, empty
or oversized batches and incompatible subject policy also return `400`; a
required but absent seed returns `404`. No rejection contains partial results.

## Tokenization

Tokenization is a local reversible random-token operation. It returns a visible random token and stores the original plaintext plus optional metadata encrypted in storage. The database only sees `kid`, `hashid`, encrypted `data` and an optional opaque `subject` association; it never sees plaintext, metadata, profile name as a column, or the visible token.

Tokenization profiles live in `config.json` under `tokenization_profiles`. Requests cannot provide `token_prefix`, `token_len`, `max_plaintext_len`, `one_time`, or `subject_mode`; those values come only from signed config. Vectis uses the fixed internal tokenization scheme `token-random-v1`.

### Subject Keys

Subject keys provide independently generated, server-held seeds for
subject-scoped tokenization, FPE and symmetric encryption. They are not public/private key pairs or user
credentials. Seed and derived key material are never returned to clients.

The integration flow is:

1. Configure a new tokenization profile with `subject_mode: stored`, sign the
   configuration and reload it on each node that will serve the application.
2. Create a subject using that profile and an application-defined name.
3. Store the returned ID with the application's user, KID and profile association.
4. Supply that ID when encoding, decoding or deleting the subject's tokens.
5. Delete the subject to remove its seed and associated token rows atomically.

The subject domain is **KID + profile + exact subject name**. For example,
`synthetic-user` under two different profiles has two different subject IDs and
independent seeds. Deleting one does not delete the subject or tokens of the
other. A subject ID cannot be reused with another KID. Token operations remain
bound to the creator tokenization profile; FPE and symmetric can reuse its seed
under the same KID without changing that original identity or seed envelope.

The application maintains this association; Vectis has no subject get/list
endpoint. Permissions are scoped to KIDs, not individual subjects or end users.
An authorized caller can operate on another subject under the permitted KID and
matching profile if it supplies that subject's ID. Presenting the ID is not proof
of user identity: subject keys do not replace application authorization.

`subject_mode` is `none` (the default) or `stored`. Adopt `stored` through a new
signed profile; existing tokens are not migrated or re-encrypted. The existing
encode endpoints accept only `none` profiles.

| Signed mode | Encode single / batch | Decode single / batch and token delete |
| --- | --- | --- |
| `none` | `/token/encode/{kid}` or `/token/encode/batch/{kid}` | Omit `subject` from the JSON body |
| `stored` | `/token/encode/{kid}/subject/{subject}` or `/token/encode/batch/{kid}/subject/{subject}` | A valid `subject` is required in the JSON body |

Using a subject route with `none`, an ordinary encode route with `stored`, or an
incompatible body subject returns `400`. Vectis never infers a subject from the
profile or falls back to legacy decryption when a seed is absent.

The local profile editor accepts `--subject-mode none|stored`. Runtime CLI
commands are `vectis subject create <kid> --json '<json>'` and
`vectis subject delete <kid> <subject>`. Token encode and encode-batch select
subject routes with `--subject <subject>`; decode, decode-batch and delete
include `subject` in their JSON body. JSON input may also come from `--file`.

| Method / path | Permission | Result |
| --- | --- | --- |
| `POST /subject/{kid}` | `subject-create` | `201` if created, `200` if already present, with `{kid, profile, subject}` |
| `DELETE /subject/{kid}/{subject}` | `subject-delete` | `204`, or `404` if absent |
| `POST /token/encode/{kid}/subject/{subject}` | `token-encode` | Existing encode response plus `subject` |
| `POST /token/encode/batch/{kid}/subject/{subject}` | `token-encode` | Existing batch response plus one shared `subject` |

#### POST /subject/{kid}

Creates a new seed for a subject under a signed tokenization profile. Requires
`X-API-Key` and the independent per-KID `subject-create` grant (root/admin retain
their normal authorization). The operational KID must exist and be `active`.

First configure, sign and reload a new profile, for example this
`tokenization_profiles[]` entry:

```json
{
  "name": "patient-subject-v1",
  "kid": "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
  "token_prefix": "tok_patient",
  "token_len": 32,
  "max_plaintext_len": 128,
  "one_time": false,
  "subject_mode": "stored"
}
```

Request (the only accepted body fields are `profile` and `subject_name`):

```http
POST /subject/<kid>
X-API-Key: <apikey>
Content-Type: application/json
```

```json
{
  "profile": "patient-subject-v1",
  "subject_name": "synthetic-user"
}
```

Response `201 Created` after a new seed is persisted, or `200 OK` if the subject already exists:

```json
{
  "kid": "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
  "profile": "patient-subject-v1",
  "subject": "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"
}
```

These identifiers are illustrative; use the actual returned values. The subject
ID is deterministic for the same KID, profile and exact name, but the stored seed
is random. The name is not stored. Names are not trimmed or Unicode normalized.
Creation is idempotent: retrying returns the same ID and never replaces the
existing seed, including concurrent requests. A lost response can therefore be
recovered by submitting the same KID, profile and exact name again. Reuse does
not validate or repair an existing seed envelope.
Do not submit the name in place of the returned ID to token or deletion endpoints.

| Status | Meaning |
| --- | --- |
| `400` | Invalid KID/input, unknown profile, or profile not configured as `stored` |
| `401` | Missing or invalid API key |
| `403` | Missing `subject-create`, profile belongs to another KID, or key is not active |
| `404` | Operational key not found; existing key-loading error contract applies |
| `413` / `415` | Request-body limit or JSON content-type requirement violated |
| `500` | Internal cryptographic or storage failure; creation is not reported as successful |

#### DELETE /subject/{kid}/{subject}

Deletes the stored seed and all its associated token rows in one transaction. Requires `X-API-Key` and the
independent per-KID `subject-delete` grant. `subject-create`, `token-encode`,
`token-decode` and `token-delete` do not grant this operation.

The same seed may serve FPE and symmetric encryption. Deletion blocks their
future seed lookups too, but cannot erase ciphertexts held outside Vectis.
Requests already holding derived keys may finish; backups can restore access.

Request: use the identifier returned by create; **no request body or profile** is
required, and there is no JSON content-type requirement for this endpoint.

```http
DELETE /subject/<kid>/<subject>
X-API-Key: <apikey>
```

Response: `204 No Content`, with an empty body. There is no `deleted` JSON object.
The CLI correspondingly returns exit code zero with empty stdout.

| Status | Meaning |
| --- | --- |
| `400` | Invalid KID or subject identifier; subject must be 64 lowercase ASCII hex characters |
| `401` | Missing or invalid API key |
| `403` | Missing `subject-delete` permission |
| `404` | `{"error":"subject not found"}`; includes repeated deletion |
| `500` | Internal storage failure; deletion is not reported as successful |

Unlike token delete, subject delete does not resolve a profile, load an operational
key, enforce its lifecycle or decrypt the seed. Thus a stored seed can be deleted
even for a disabled, compromised, retired, destroyed or no-longer-loaded key, or
when the seed envelope is unreadable. Authorization and valid path identifiers
remain mandatory. There is no subject list/get endpoint.

#### Using the Subject with Tokens

The examples below use the KID and subject ID from the create response above.
In paths, `<kid>` and `<subject>` stand for those values. Tokens are illustrative,
not fixed outputs: each suffix encodes 32 bytes without Base64 padding, matching
the example profile. Use the tokens actually returned by encode.

The profile has `one_time: false`, so the decode examples do not consume tokens.
All requests below require `X-API-Key` and `Content-Type: application/json`.

##### Encode Single

Requires `token-encode` for the KID and an `active` operational key. The subject
is in the URL, not the body:

```http
POST /token/encode/<kid>/subject/<subject>
X-API-Key: <apikey>
Content-Type: application/json
```

```json
{
  "ref": "reg1",
  "profile": "patient-subject-v1",
  "plaintext": "123456",
  "metadata": { "record": "synthetic" }
}
```

Response `200 OK`:

```json
{
  "ref": "reg1",
  "kid": "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
  "profile": "patient-subject-v1",
  "token": "tok_patient_AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8",
  "subject": "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"
}
```

##### Decode Single

Requires `token-decode` for the KID and an `active` or `retired` operational key:

```http
POST /token/decode
X-API-Key: <apikey>
Content-Type: application/json
```

```json
{
  "ref": "reg1",
  "kid": "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
  "profile": "patient-subject-v1",
  "subject": "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",
  "token": "tok_patient_AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8"
}
```

Response `200 OK`:

```json
{
  "ref": "reg1",
  "plaintext": "123456",
  "metadata": { "record": "synthetic" }
}
```

Decode does not echo `subject`, KID or profile. `metadata` is omitted if absent
from the original encoded payload.

##### Encode Batch

Requires `token-encode` and an `active` operational key. One subject and one
profile apply to all items:

```http
POST /token/encode/batch/<kid>/subject/<subject>
X-API-Key: <apikey>
Content-Type: application/json
```

```json
{
  "profile": "patient-subject-v1",
  "items": [
    { "ref": "reg2", "plaintext": "654321", "metadata": { "record": "synthetic" } },
    { "ref": "reg3", "plaintext": "112233" }
  ]
}
```

Response `200 OK`:

```json
{
  "kid": "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
  "profile": "patient-subject-v1",
  "items": [
    { "ref": "reg2", "token": "tok_patient_ICEiIyQlJicoKSorLC0uLzAxMjM0NTY3ODk6Ozw9Pj8" },
    { "ref": "reg3", "token": "tok_patient_QEFCQ0RFRkdISUpLTE1OT1BRUlNUVVZXWFlaW1xdXl8" }
  ],
  "subject": "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"
}
```

`subject` appears once at the top level, not in each response item. Encode
single/batch bodies retain their normal shape and do not accept a `subject` field.

##### Decode Batch

Requires `token-decode` and an `active` or `retired` operational key:

```http
POST /token/decode/batch
X-API-Key: <apikey>
Content-Type: application/json
```

```json
{
  "kid": "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
  "profile": "patient-subject-v1",
  "subject": "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",
  "items": [
    { "ref": "reg2", "token": "tok_patient_ICEiIyQlJicoKSorLC0uLzAxMjM0NTY3ODk6Ozw9Pj8" },
    { "ref": "reg3", "token": "tok_patient_QEFCQ0RFRkdISUpLTE1OT1BRUlNUVVZXWFlaW1xdXl8" }
  ]
}
```

Response `200 OK`:

```json
{
  "kid": "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
  "profile": "patient-subject-v1",
  "items": [
    { "ref": "reg2", "plaintext": "654321", "metadata": { "record": "synthetic" } },
    { "ref": "reg3", "plaintext": "112233" }
  ]
}
```

The request's `subject` is beside `kid`, `profile` and `items`, not inside each
item. The response does not echo it. Single and batch decode preserve the
existing one-time consumption rules; batches preserve order and are
all-or-nothing, including the existing 128-item and encrypted-read budget limits.

##### Delete One Token

Requires the independent `token-delete` grant. Lifecycle does not restrict this
operation, but the operational key must be loadable and the signed profile must
be available and match the KID.

```http
POST /token/delete
X-API-Key: <apikey>
Content-Type: application/json
```

```json
{
  "ref": "delete-001",
  "kid": "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
  "profile": "patient-subject-v1",
  "subject": "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",
  "token": "tok_patient_AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8"
}
```

Response `200 OK` after commit:

```json
{ "ref": "delete-001", "deleted": true }
```

Token delete does not read or decrypt `tokens.data`. In `stored` mode it does
open the subject seed to derive the key that calculates the token lookup hash.
A missing seed returns `404`; an unreadable seed produces a sanitized internal
error and prevents token deletion.

By contrast, `DELETE /subject/{kid}/{subject}` needs neither a loadable key nor
a readable seed and deletes that seed and all associated token rows. It requires
`subject-delete`, not an additional `token-delete` grant. Neither operation has
a batch-delete endpoint.

#### Operational Limits

Names and profiles accept at most 128 Unicode characters, reject controls and
`;` / `=`, and cannot be whitespace-only. Names are neither trimmed nor Unicode
normalized. Subject identifiers are exactly 64 lowercase ASCII hex characters.
Unknown fields and client-supplied seeds, modes or algorithms are rejected. Seed
envelopes are capped at 2,048 ASCII characters; seeds contain 32 random bytes.
Existing plaintext, metadata, ref, token and 128-item batch limits remain.
See [Limits](Limits.md#subject-keys) for the consolidated bounds and source links.

#### Cryptographic Format

Each subject stores an authenticated envelope, not a plaintext seed. Its random
seed is opened and used as HKDF salt to derive distinct token lookup and data
keys, then released at the end of the operation. Token data inherits the profile
cipher and binds the subject in its v2 AAD and token HMAC. Legacy derivation and
v1 envelopes are unchanged. There is no secret cache or legacy fallback.

All contexts use validated, ordered `key=value` fields separated by `;`:

| Use | Parent / salt | Context order |
| --- | --- | --- |
| Subject identifier HMAC-BLAKE2b-256 | `profile.hash_key` | `purpose=subject-lookup;kid;profile;subject_name;version=v1` |
| Seed wrapping HKDF-BLAKE2b-256 | `profile.data_key` / `vectis/subjects/v1` | `purpose=subject-wrap;kid;profile;version=v1` |
| Subject token hash HKDF | `profile.hash_key` / decrypted seed | `purpose=subject-token-hash;kid;profile;version=v1` |
| Subject token data HKDF | `profile.data_key` / decrypted seed | `purpose=subject-token-data;kid;profile;version=v1` |

Hash keys are 32 bytes; data/wrapping keys use the profile cipher's key size.
The seed AAD order is `version=v1;type=subject-seed;kid;profile;subject;cipher`.
Its compact plaintext is `{"seed":"<64 hex characters>"}`, and its storage
format is `base64(ciphertext+tag).base64(nonce).base64(AAD)`. AEAD tags never enter
HKDF. Subject token HMAC input is `version=v2;profile;subject;token`; its data AAD
is `version=v2;type=token-data;kid;profile;tokenization_version=token-random-v1;hashid;subject;cipher`.
Bare names in this table denote the corresponding `name=value` field.

Using the decrypted subject seed as HKDF salt is deliberate: it changes the
extraction result for each independently generated seed, while `info` binds the
purpose, KID, profile and derivation version. Legacy profile derivation instead
uses a fixed namespace salt and context in `info`. HKDF permits secret salts
([RFC 5869, Section 3.1](https://www.rfc-editor.org/rfc/rfc5869.html#section-3.1)).
Moving the seed from salt to `info` would change the derived keys and require a
new derivation version with explicit compatibility handling for existing tokens.

Version fields identify different layers. `tokenization_version=token-random-v1`
identifies the tokenization scheme; `version=v2` in subject token AAD and HMAC
input identifies their subject-aware context format. `version=v1` in subject
lookup and key-derivation contexts identifies those contexts, and in seed AAD
identifies the seed envelope format. These versions evolve independently and
need not match. Renaming or changing fields in HKDF, HMAC or AAD changes the
cryptographic contract, not merely its presentation.

#### Deletion, Concurrency and Compatibility

Missing subjects return `404`; incompatible or invalid input returns `400`;
corrupt stored seed material returns a sanitized internal error. Deleting a
subject atomically deletes its seed and associated token rows. Recreating the
same name under the same KID and unchanged profile returns the same subject ID
with a fresh random seed. It does not recover deleted rows or unlock historical
ciphertexts encrypted with the previous seed. Requests that already opened the
seed may finish, subject to the encode generation checks below. Backups can
restore a deleted seed and tokens: this is not instant revocation or erasure
resistant to rollback.

Subject-bound encode single/batch checks the same seed generation inside its
storage transaction before inserting. If deletion wins, encode returns `404`
with `subject not found`; if the ID was recreated with a different seed, it
returns `409` with `subject changed during token operation`. Neither failure
inserts or returns tokens. If encode commits first, subsequent subject deletion
purges those tokens. Existing orphan rows from older versions are not cleaned up
automatically.

Before upgrading, apply the matching migration in
[`src/db/migrations`](../src/db/migrations). PostgreSQL runtime roles need
`SELECT, INSERT, DELETE` and `UPDATE(seed)` on `public.subjects`. The column-level
UPDATE privilege is required by PostgreSQL row locks, not seed replacement.
Upgrade every node before enabling
`stored` profiles. Vectis checks schemas at startup and never applies migrations.

Token encode, decode and token-delete requests include a client-defined `ref`; subject create/delete do not. It is required, non-empty, at most 128 characters, and echoed in the response. Batch requests require every item `ref` to be unique within the request. For `POST /token/decode/batch`, profiles with `one_time: true` also require each token to be unique; a duplicate fails before lookup or consumption with `batch item N failed: token batch contains duplicated token`. Profiles with `one_time: false` may decode the same token more than once in a batch when every item has a distinct `ref`.

`hash_key` and `data_key` are derived from the operational key's symmetric key with `INTERNAL_KEYS_HKDF` and are prepared when config is loaded. The derivation binds the profile name, KID, and fixed internal tokenization scheme `token-random-v1`. `tokens.data` AAD also binds that internal scheme. Tokens are random and are not deterministic for the same plaintext.

Visible tokens have the form `<token_prefix>_<base64url-no-pad random bytes>`. `token_len` is the number of random bytes before base64url encoding, and decode validates both the configured prefix and decoded byte length before looking up the token.

Encode `metadata` is optional, must be a JSON object when present, and its compact serialized JSON representation must be at most 128 characters. Object keys under the reserved `$serde_json::private::` namespace are rejected at any nesting depth.

Batch tokenization preserves item order and is all-or-nothing. If any item fails validation, lookup, encryption, decryption, or storage insert, the response is a single error and no partial `items` are returned. `POST /token/encode/batch/{kid}` writes all token rows in one storage transaction. When `one_time` is true, decode consumes all batch tokens in one storage transaction only after every item decrypts successfully. A token lost to a concurrent consume returns `batch item N failed: token not found`, using its original input position. The maximum batch size is `INTERNAL_TOKEN_BATCH` (`128`).

The random-token examples below assume `token_len: 32`. Their Base64URL suffixes
each decode to 32 bytes, but the values are illustrative, not live stored tokens.
Use the actual returned token when calling decode or delete.

### POST /token/encode/{kid}

Requires auth and `token-encode` permission for the path `kid`. The key must be `active`.

Request:

```json
{
  "ref": "reg1",
  "profile": "patient-id-token-v1",
  "plaintext": "123456",
  "metadata": { "tenant": "acme" }
}
```

Response:

```json
{
  "ref": "reg1",
  "kid": "f55f086e75b58ac4dfaffd3e75c90d25719281df90e87880145fb9f2e32f2eed",
  "profile": "patient-id-token-v1",
  "token": "tok_patient_AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8"
}
```

### POST /token/decode

Requires auth and `token-decode` permission for the request `kid`. The key may be `active` or `retired`.

Request:

```json
{
  "ref": "reg1",
  "kid": "f55f086e75b58ac4dfaffd3e75c90d25719281df90e87880145fb9f2e32f2eed",
  "profile": "patient-id-token-v1",
  "token": "tok_patient_AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8"
}
```

Response:

```json
{
  "ref": "reg1",
  "plaintext": "123456",
  "metadata": { "tenant": "acme" }
}
```

### POST /token/delete

Requires authentication and the independent `token-delete` permission for the
request KID. Root and admin remain authorized. The signed profile must belong
to that KID. Deletion is permitted in any lifecycle state, so token rows can be
purged even after the key is `disabled` or `destroyed`; allowing deletion does
not permit encode or decode with that key.

```json
{"ref":"delete-001","kid":"<operational-kid>","profile":"patient-id-token-v1","token":"<token>"}
```

After the storage transaction commits, the response is HTTP 200:

```json
{"ref":"delete-001","deleted":true}
```

Deletion computes the token hash and deletes the row without reading or
decrypting its envelope, including corrupt or oversized stored envelopes.
It works for reusable and one-time tokens. An absent, already deleted, or
consumed token returns HTTP 404 with `{"error":"token not found"}`.
Invalid input or token encoding returns 400; an invalid credential returns
401; insufficient permissions or a profile/KID mismatch returns 403. Storage
failures never return a successful deletion.

A reusable decode that already read the row may still complete. Deletion
does not erase older backups; restoring a backup can restore the token.
The CLI exposes this operation as `vectis token delete`; see
[CLI token commands](CLI.md#vectis-token). There is no batch delete endpoint or
command.

### POST /token/encode/batch/{kid}

Requires auth and `token-encode` permission for the path `kid`. The key must be `active`.

Request:

```json
{
  "profile": "patient-id-token-v1",
  "items": [
    { "ref": "reg1", "plaintext": "123456", "metadata": { "tenant": "acme" } },
    { "ref": "reg2", "plaintext": "654321" }
  ]
}
```

Response:

```json
{
  "kid": "f55f086e75b58ac4dfaffd3e75c90d25719281df90e87880145fb9f2e32f2eed",
  "profile": "patient-id-token-v1",
  "items": [
    { "ref": "reg1", "token": "tok_patient_AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8" },
    { "ref": "reg2", "token": "tok_patient_ICEiIyQlJicoKSorLC0uLzAxMjM0NTY3ODk6Ozw9Pj8" }
  ]
}
```

### POST /token/decode/batch

Requires auth and `token-decode` permission for the request `kid`. The key may be `active` or `retired`.

Stored envelopes are read incrementally under a fixed 5 MiB (`5,242,880` bytes) budget. Each requested occurrence counts, including repeated reusable tokens. Exactly the budget is accepted; exceeding it returns `413` with `{"error":"token decode batch exceeds maximum allowed envelope size"}`, without plaintext, partial items or one-time consumption. Accepted batches return their complete results without an additional response-size cap. This budget bounds retained encrypted material, not total process memory or serialized response bytes.

Request:

```json
{
  "kid": "f55f086e75b58ac4dfaffd3e75c90d25719281df90e87880145fb9f2e32f2eed",
  "profile": "patient-id-token-v1",
  "items": [
    { "ref": "reg1", "token": "tok_patient_AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8" },
    { "ref": "reg2", "token": "tok_patient_ICEiIyQlJicoKSorLC0uLzAxMjM0NTY3ODk6Ozw9Pj8" }
  ]
}
```

Response:

```json
{
  "kid": "f55f086e75b58ac4dfaffd3e75c90d25719281df90e87880145fb9f2e32f2eed",
  "profile": "patient-id-token-v1",
  "items": [
    { "ref": "reg1", "plaintext": "123456", "metadata": { "tenant": "acme" } },
    { "ref": "reg2", "plaintext": "654321" }
  ]
}
```

## MAC

MAC profiles live in signed config under `mac_profiles`. Requests select a
profile by name; `kid` and `context` come from signed config and must match the
request KID. Context uses `key=value;key=value` labels and is limited to 128
characters. MAC create requires an `active` key. MAC verify allows `active` or
`retired` keys.

All MAC requests include a client-defined `ref`. It is required, non-empty, at
most 128 characters, and echoed in the response.

If the operational key hash algorithm is `SHA-3(N)`, Vectis uses `KMAC-N` and
returns an `N`-bit digest; otherwise it uses HMAC with the operational key hash
algorithm. In both cases Vectis derives a MAC key from the operational
symmetric key and applies the signed context.

### POST /mac/{kid}

Requires auth and `mac-create` permission for the path KID.

Request:

```json
{
  "ref": "reg1",
  "profile": "pan-blind-index-v1",
  "plaintext": "4111111111111111"
}
```

Response:

```json
{
  "ref": "reg1",
  "kid": "f55f086e75b58ac4dfaffd3e75c90d25719281df90e87880145fb9f2e32f2eed",
  "profile": "pan-blind-index-v1",
  "algorithm": "KMAC-256",
  "digest": "hex..."
}
```

### POST /mac/verify

Requires auth and `mac-verify` permission for the request body KID.

Request:

```json
{
  "ref": "reg1",
  "kid": "f55f086e75b58ac4dfaffd3e75c90d25719281df90e87880145fb9f2e32f2eed",
  "profile": "pan-blind-index-v1",
  "plaintext": "4111111111111111",
  "digest": "hex..."
}
```

Response:

```json
{
  "ref": "reg1",
  "valid": true
}
```

### POST /mac/batch/{kid}

Requires auth and `mac-create` permission for the path KID.

The batch uses one profile and is all-or-nothing. `items` must contain between
`1` and `128` entries. Each item must include a unique `ref`. Response order
matches request order. If any item is invalid, the whole request fails and no
partial `items` are returned.

Request:

```json
{
  "profile": "pan-blind-index-v1",
  "items": [
    { "ref": "reg1", "plaintext": "4111111111111111" },
    { "ref": "reg2", "plaintext": "5555555555554444" }
  ]
}
```

Response:

```json
{
  "kid": "f55f086e75b58ac4dfaffd3e75c90d25719281df90e87880145fb9f2e32f2eed",
  "profile": "pan-blind-index-v1",
  "algorithm": "KMAC-256",
  "items": [
    { "ref": "reg1", "digest": "hex..." },
    { "ref": "reg2", "digest": "hex..." }
  ]
}
```

### POST /mac/verify/batch

Requires auth and `mac-verify` permission for the request body KID.

The batch uses one profile and is all-or-nothing for request validation and
execution errors. A digest mismatch is not an error; it returns `valid: false`
for that item.

Request:

```json
{
  "kid": "f55f086e75b58ac4dfaffd3e75c90d25719281df90e87880145fb9f2e32f2eed",
  "profile": "pan-blind-index-v1",
  "items": [
    { "ref": "reg1", "plaintext": "4111111111111111", "digest": "hex..." },
    { "ref": "reg2", "plaintext": "5555555555554444", "digest": "hex..." }
  ]
}
```

Response:

```json
{
  "kid": "f55f086e75b58ac4dfaffd3e75c90d25719281df90e87880145fb9f2e32f2eed",
  "profile": "pan-blind-index-v1",
  "items": [
    { "ref": "reg1", "valid": true },
    { "ref": "reg2", "valid": false }
  ]
}
```

## Cryptographic Commitments

Commitment profiles live in signed config under `commitment_profiles`. They use
the same MAC algorithm resolution as `mac_profiles`: SHA-3 operational keys use
KMAC with the corresponding output size, and other keys use HMAC with the
operational key hash algorithm. Commitments are keyed and verified by Vectis;
they are stateless and are not stored.

Unlike MAC or blind indexes, commitment create generates a random `opening`.
Two commitments for the same plaintext are expected to differ when their
openings differ. Verify recomputes the commitment from `plaintext`, `opening`,
profile, KID, and signed context.

### POST /commit/{kid}

Requires auth and `commit-create` permission for the path KID. Create requires
an `active` key.

Request:

```json
{
  "ref": "reg1",
  "profile": "pan-commitment-v1",
  "plaintext": "4111111111111111"
}
```

Response:

```json
{
  "ref": "reg1",
  "kid": "f55f086e75b58ac4dfaffd3e75c90d25719281df90e87880145fb9f2e32f2eed",
  "profile": "pan-commitment-v1",
  "algorithm": "KMAC-256",
  "commitment": "hex...",
  "opening": "base64url..."
}
```

### POST /commit/verify

Requires auth and `commit-verify` permission for the request body KID. Verify
allows `active` or `retired` keys. A well-formed but incorrect opening or
commitment returns `valid: false`; malformed opening or non-hex commitment
returns `400`.

Request:

```json
{
  "ref": "reg1",
  "kid": "f55f086e75b58ac4dfaffd3e75c90d25719281df90e87880145fb9f2e32f2eed",
  "profile": "pan-commitment-v1",
  "plaintext": "4111111111111111",
  "opening": "base64url...",
  "commitment": "hex..."
}
```

Response:

```json
{
  "ref": "reg1",
  "kid": "f55f086e75b58ac4dfaffd3e75c90d25719281df90e87880145fb9f2e32f2eed",
  "profile": "pan-commitment-v1",
  "valid": true
}
```

### POST /commit/batch/{kid}

Requires auth and `commit-create` permission for the path KID. The batch uses
one profile and is all-or-nothing. `items` must contain between `1` and `128`
entries, and every `ref` must be unique.

Request:

```json
{
  "profile": "pan-commitment-v1",
  "items": [
    { "ref": "row1", "plaintext": "4111111111111111" },
    { "ref": "row2", "plaintext": "5555555555554444" }
  ]
}
```

Response:

```json
{
  "kid": "f55f086e75b58ac4dfaffd3e75c90d25719281df90e87880145fb9f2e32f2eed",
  "profile": "pan-commitment-v1",
  "algorithm": "KMAC-256",
  "items": [
    { "ref": "row1", "commitment": "hex...", "opening": "base64url..." },
    { "ref": "row2", "commitment": "hex...", "opening": "base64url..." }
  ]
}
```

### POST /commit/verify/batch

Requires auth and `commit-verify` permission for the request body KID. Request
validation errors fail the whole batch; well-formed mismatches return
`valid: false` per item.

Request:

```json
{
  "kid": "f55f086e75b58ac4dfaffd3e75c90d25719281df90e87880145fb9f2e32f2eed",
  "profile": "pan-commitment-v1",
  "items": [
    { "ref": "row1", "plaintext": "4111111111111111", "opening": "base64url...", "commitment": "hex..." },
    { "ref": "row2", "plaintext": "5555555555554444", "opening": "base64url...", "commitment": "hex..." }
  ]
}
```

Response:

```json
{
  "kid": "f55f086e75b58ac4dfaffd3e75c90d25719281df90e87880145fb9f2e32f2eed",
  "profile": "pan-commitment-v1",
  "items": [
    { "ref": "row1", "valid": true },
    { "ref": "row2", "valid": false }
  ]
}
```

## Masking

Masking is a local display-only transform. It does not encrypt, tokenize,
persist, or derive keys. A signed `masking_profiles[]` entry controls how many
characters are visible at the start and end of the value, and which single
character masks the middle. The profile KID is used for permission and lifecycle
checks.

### POST /mask/{kid}

Requires auth and `mask` permission for the path KID. The key must be active or
retired.

Request:

```json
{ "ref": "row1", "profile": "pan-display-v1", "plaintext": "4111111111111111" }
```

Response:

```json
{ "ref": "row1", "kid": "...", "profile": "pan-display-v1", "masked": "************1111" }
```

### POST /mask/batch/{kid}

Uses one profile for every item. Each item requires a unique `ref`; the batch is
all-or-nothing and is limited to `INTERNAL_MASK_BATCH` (`128`).

Request:

```json
{
  "profile": "pan-display-v1",
  "items": [
    { "ref": "row1", "plaintext": "4111111111111111" }
  ]
}
```

Response:

```json
{
  "kid": "...",
  "profile": "pan-display-v1",
  "items": [
    { "ref": "row1", "masked": "************1111" }
  ]
}
```

## Blind Index

Blind indexes reuse signed `mac_profiles`. `/mac` computes a deterministic
digest; `/index` computes the same deterministic digest and stores or verifies
membership in the local `indexes` table. Storage keeps only `kid` and digest;
it never stores profile, plaintext, metadata, or client `ref`.

Use a MAC profile context with a clear indexing purpose, for example
`tenant=mx;field=pan;purpose=index;version=1`.

### POST /index/{kid}

Requires auth and `index-create` permission for the path KID. Create requires
an `active` key. Re-creating the same index is idempotent.

Request:

```json
{
  "ref": "reg1",
  "profile": "pan-index-v1",
  "plaintext": "4111111111111111"
}
```

Response:

```json
{
  "ref": "reg1",
  "kid": "f55f086e75b58ac4dfaffd3e75c90d25719281df90e87880145fb9f2e32f2eed",
  "profile": "pan-index-v1",
  "index": "hex..."
}
```

### POST /index/verify

Requires auth and `index-verify` permission for the request body KID. Verify allows
`active` or `retired` keys.

Request:

```json
{
  "ref": "reg1",
  "kid": "f55f086e75b58ac4dfaffd3e75c90d25719281df90e87880145fb9f2e32f2eed",
  "profile": "pan-index-v1",
  "plaintext": "4111111111111111"
}
```

Response:

```json
{
  "ref": "reg1",
  "kid": "f55f086e75b58ac4dfaffd3e75c90d25719281df90e87880145fb9f2e32f2eed",
  "profile": "pan-index-v1",
  "matched": true,
  "index": "hex..."
}
```

### POST /index/batch/{kid}

Requires auth and `index-create` permission for the path KID. The batch uses
one profile and is all-or-nothing. `items` must contain between `1` and `128`
entries, and every `ref` must be unique. The storage write is transactional.

Request:

```json
{
  "profile": "pan-index-v1",
  "items": [
    { "ref": "row1", "plaintext": "4111111111111111" },
    { "ref": "row2", "plaintext": "5555555555554444" }
  ]
}
```

Response:

```json
{
  "kid": "f55f086e75b58ac4dfaffd3e75c90d25719281df90e87880145fb9f2e32f2eed",
  "profile": "pan-index-v1",
  "items": [
    { "ref": "row1", "index": "hex..." },
    { "ref": "row2", "index": "hex..." }
  ]
}
```

### POST /index/verify/batch

Requires auth and `index-verify` permission for the request body KID. Request errors
fail the whole batch; a missing index returns `matched: false` for that item.

Request:

```json
{
  "kid": "f55f086e75b58ac4dfaffd3e75c90d25719281df90e87880145fb9f2e32f2eed",
  "profile": "pan-index-v1",
  "items": [
    { "ref": "row1", "plaintext": "4111111111111111" },
    { "ref": "row2", "plaintext": "5555555555554444" }
  ]
}
```

Response:

```json
{
  "kid": "f55f086e75b58ac4dfaffd3e75c90d25719281df90e87880145fb9f2e32f2eed",
  "profile": "pan-index-v1",
  "items": [
    { "ref": "row1", "matched": true, "index": "hex..." },
    { "ref": "row2", "matched": false, "index": "hex..." }
  ]
}
```

## Final App Delivery

When `POST /message` receives and validates a protected message, it delivers this JSON to the final app:

```json
{
  "sender_host": "127.0.0.1:3000",
  "sender_kid": "...",
  "timestamp": "1782058090",
  "message": {
    "ctx": "...",
    "nonce": "...",
    "aad": "...",
    "variant": "AES-256/GCM"
  }
}
```

The final app can call `POST /message/decrypt` to recover the plaintext.

## Secret Sharing

Secret sharing uses signed `sharing_profiles` and emits self-contained,
authenticated `vectis-sss-v1` envelopes. Vectis keeps no shares or plaintext in
storage. Each split creates a public random `set_id`; combine accepts any
threshold-sized subset from that set. Share tags bind the profile, KID,
threshold, total shares, set ID, index, and payload before interpolation.

`POST /shares/split/{kid}` requires `share-split` permission and an active KID:

```json
{"profile":"customer-secret-3of5-v1","plaintext":"secret-value"}
```

It returns `kid`, `profile`, `threshold`, `set_id`, and `shares`. `POST
/shares/combine` requires `share-combine` permission and accepts the KID in the
request body:

```json
{"kid":"<kid>","profile":"customer-secret-3of5-v1","shares":["vectis-sss-v1.<share>"]}
```

Combine permits active or retired KIDs. It rejects malformed, altered, mixed,
duplicate-index, or insufficient shares. There are no batch endpoints in v1.

## Configuration File (`config.json`)

Vectis loads a single signed config file (`config.json`) with `routes`, `remote_routes`, `permissions`, optional profile arrays, and an optional `time_attestation` singleton plus a top-level `version`. It is loaded when `vectis serve` starts and can be reloaded at runtime with `POST /config/reload`. Create/update its signature with `vectis config sign`; inspect it with `vectis config list`.

`time_attestation` is optional. `provider` is a configuration name (non-empty,
without control characters, maximum 128 characters); v1 supports only
`cloudflare`. Missing fields use compiled Cloudflare defaults.
It may override `provider`, `nts_server`, `roughtime_server`,
`roughtime_public_key`, `max_clock_skew_ms`, `max_round_trip_ms`, and
`max_roughtime_radius_ms`. The Roughtime public key is a signed trust anchor.

```json
{
  "time_attestation": {
    "provider": "cloudflare",
    "nts_server": "time.cloudflare.com",
    "roughtime_server": "roughtime.cloudflare.com:2003",
    "roughtime_public_key": "0GD7c3yP8xEc4Zl2zeuN2SlLvDVVocjsPSL8/Rl/7zg=",
    "max_clock_skew_ms": 1000,
    "max_round_trip_ms": 2000,
    "max_roughtime_radius_ms": 2000
  }
}
```

Default paths:

```env
VECTIS_CONFIG_PATH=config.json
VECTIS_CONFIG_SIGN_PATH=config_sign.json
```

Size limits:

- `config.json`: 8 MiB maximum.
- `config_sign.json`: 1 MiB maximum.

Vectis checks these limits before parsing, canonicalizing, signing, or verifying config material.

Expected file shape:

```json
{
  "version": "v1",
  "routes": [
    {
      "kid": "f55f086e75b58ac4dfaffd3e75c90d25719281df90e87880145fb9f2e32f2eed",
      "name": "clinical-app-a",
      "final_app_addr": "127.0.0.1:3999",
      "final_app_path": "/message"
    }
  ],
  "remote_routes": [
    {
      "remote_kid": "b01cbe33187916f0f1367d07bc986d71bb0d91d7047ccd790c13fc9d85fe7259",
      "name": "site-b",
      "remote_addr": "vectis-b.example.com:443",
      "allowed_local_kids": ["*"],
      "status": "active",
      "public_keys": {
        "eddsa":  { "alg": "Ed25519",    "public_key_der_hex": "3043..." },
        "xecdh":  { "alg": "X25519",     "public_key_hex": "a1b2..." },
        "ml-dsa": { "alg": "ML-DSA-44",  "public_key_der_hex": "3082..." },
        "ml-kem": { "alg": "ML-KEM-512", "public_key_der_hex": "3082..." }
      }
    }
  ],
  "permissions": [
    {
      "client": "clinic-app",
      "apikey_hash": "f80e3d53ecb4c086f6a4f76792df30fe70fcf383c8aaff09bce65340a9360e3e",
      "status": "active",
      "permissions": [{ "kid": "f55f086e...", "actions": ["message"] }]
    }
  ],
  "fpe_profiles": [
    {
      "name": "patient-id-decimal-v1",
      "fpe_version": "fpe-ff1-2025",
      "alphabet": "0123456789",
      "min_len": 6,
      "max_len": 32,
      "tweak_aad": "tenant=acme;field=patient_id;version=1",
      "kid": "f55f086e75b58ac4dfaffd3e75c90d25719281df90e87880145fb9f2e32f2eed"
    }
  ],
  "tokenization_profiles": [
    {
      "name": "patient-id-token-v1",
      "kid": "f55f086e75b58ac4dfaffd3e75c90d25719281df90e87880145fb9f2e32f2eed",
      "token_prefix": "tok_patient",
      "token_len": 32,
      "max_plaintext_len": 1024,
      "one_time": false
    }
  ],
  "mac_profiles": [
    {
      "name": "pan-blind-index-v1",
      "kid": "f55f086e75b58ac4dfaffd3e75c90d25719281df90e87880145fb9f2e32f2eed",
      "context": "tenant=mx;field=pan;purpose=blind-index;version=1"
    }
  ],
  "commitment_profiles": [
    {
      "name": "pan-commitment-v1",
      "kid": "f55f086e75b58ac4dfaffd3e75c90d25719281df90e87880145fb9f2e32f2eed",
      "context": "tenant=mx;field=pan;purpose=commitment;version=1",
      "max_plaintext_len": 128,
      "opening_len": 32
    }
  ],
  "sharing_profiles": [
    {
      "name": "customer-secret-3of5-v1",
      "kid": "f55f086e75b58ac4dfaffd3e75c90d25719281df90e87880145fb9f2e32f2eed",
      "threshold": 3,
      "shares": 5,
      "max_secret_len": 4096,
      "context": "tenant=acme;purpose=customer-secret-sharing;version=1"
    }
  ],
  "masking_profiles": [
    {
      "name": "pan-display-v1",
      "kid": "f55f086e75b58ac4dfaffd3e75c90d25719281df90e87880145fb9f2e32f2eed",
      "visible_first": 0,
      "visible_last": 4,
      "mask_char": "*",
      "min_len": 12,
      "max_len": 19
    }
  ]
}
```

Top level:

| Field | Required | Value | Meaning |
| --- | --- | --- | --- |
| `version` | yes | `"v1"` | Config schema version; unknown versions are rejected. |
| `routes` | no (defaults to `[]`) | array | Final app delivery routes per local `kid`. |
| `remote_routes` | no (defaults to `[]`) | array | Authorized remote Vectis peers. |
| `permissions` | no (defaults to `[]`) | array | Non-root API key clients and their allowed actions. |
| `fpe_profiles` | no (defaults to `[]`) | array | Signed local FPE field profiles. |
| `tokenization_profiles` | no (defaults to `[]`) | array | Signed local reversible tokenization profiles. |
| `deterministic_tokenization_profiles` | no (defaults to omitted) | array | Signed AES-256-SIV profiles; empty arrays are omitted during canonical serialization. See [Deterministic Tokenization](#deterministic-tokenization). |
| `mac_profiles` | no (defaults to `[]`) | array | Signed local MAC profiles. |
| `commitment_profiles` | no (defaults to `[]`) | array | Signed local keyed commitment profiles. |
| `sharing_profiles` | no (defaults to `[]`) | array | Signed local authenticated Shamir secret sharing profiles. |
| `masking_profiles` | no (defaults to `[]`) | array | Signed local display masking profiles. |
| `time_attestation` | no (compiled defaults when absent) | object | Signed NTS/Roughtime source and acceptance-policy overrides described above. |

`routes[]` entries:

| Field | Required | Value | Meaning |
| --- | --- | --- | --- |
| `kid` | yes | 64-hex kid, must be a loaded local key | Local operational key this route applies to. |
| `name` | yes | non-empty text | Human-readable route name. Metadata only. |
| `final_app_addr` | yes | `host:port` | Where to deliver decrypted messages for this `kid`. |
| `final_app_path` | yes | path starting with `/` | Delivery path (e.g. `/message`). |

`remote_routes[]` entries:

| Field | Required | Value | Meaning |
| --- | --- | --- | --- |
| `remote_kid` | yes | 64-hex kid (the remote peer's key) | Identifies the remote peer. |
| `name` | yes | text | Human label. |
| `remote_addr` | yes | `host:port` | Address of the remote Vectis instance. |
| `allowed_local_kids` | yes | non-empty array; `["*"]` or explicit loaded kids (no mixing) | Which local sender KIDs may use this route. |
| `status` | yes | `active` \| `disabled` | Disabled routes load but cannot send. |
| `public_keys` | no | object (see below) | Peer's trusted public keys. Required for `/message` send/receive with that peer and for cross-instance verification; entries without it are routing metadata only. |

`public_keys` object (optional; the `keys` object from the peer's `GET /pub/{kid}`): `eddsa`/`ml-dsa`/`ml-kem` each `{ "alg", "public_key_der_hex" }`, and `xecdh` `{ "alg", "public_key_hex" }`. When present, Vectis validates the material before loading it: DER public keys must be loadable by Botan, X25519/X448 raw public keys must be exactly 32/56 bytes, and ML-KEM public keys must be loadable and usable for encapsulation.

`permissions[]` entries:

| Field | Required | Value | Meaning |
| --- | --- | --- | --- |
| `client` | yes | text, unique | Client label. |
| `apikey_hash` | yes | 64 hex (32 bytes) | Server-side verifier for this client's `X-API-Key`. |
| `status` | yes | `active` \| `disabled` \| `revoked` | Only `active` clients are authorized. |
| `permissions` | yes | array of `{ "kid", "actions" }` | Per-kid grants. `actions` ⊆ `admin`, `keys`, `lifecycle`, `self-test`, `sign`, `message`, `symmetric`, `fpe-encrypt`, `fpe-decrypt`, `token-encode`, `token-decode`, `token-delete`, `token-deterministic-encode`, `token-deterministic-decode`, `subject-create`, `subject-delete`, `mac-create`, `mac-verify`, `commit-create`, `commit-verify`, `share-split`, `share-combine`, `index-create`, `index-verify`, `mask`, `metrics`, `time-attest`. `kid: "*"` is required for global actions `metrics` and `time-attest`; crypto profile actions require explicit KIDs. An `admin` action grants all endpoints and ignores kid-scoped grants; `kid: "*"` is recommended for clarity. |

`fpe_profiles[]` entries:

| Field | Required | Value | Meaning |
| --- | --- | --- | --- |
| `name` | yes | unique non-empty text | Profile selected by FPE requests. |
| `fpe_version` | yes | `fpe-ff1-2025` | FF1 profile version and HKDF binding value. |
| `alphabet` | exactly one selector | 2..65536 unique Unicode characters, no controls | Literal custom alphabet; alternative to `alphabet_preset`. |
| `alphabet_preset` | exactly one selector | `num`, `alpha`, `alphanum` | Fixed ASCII preset; alternative to `alphabet`. |
| `letter_case` | alpha/alphanum only | `uppercase`, `lowercase`, `mixed` | Required for letter presets; prohibited for num/custom. |
| `preserve_characters` | no | 0..32 distinct Unicode characters, no controls or alphabet overlap | Preserved positions; absent means empty, explicit empty remains serialized. |
| `authenticated` | no | boolean; default false, no null | True requires separate tags. False is omitted in canonical serialization. |
| `subject_mode` | no | `none` (default) or `stored`, no null | Reuse existing subject seeds; none is omitted in canonical serialization. |
| `min_len` | yes | integer >= 6 | Minimum accepted field length. |
| `max_len` | yes | integer >= `min_len` | Maximum accepted field length. |
| `tweak_aad` | yes | `key=value;key=value`, max 128 chars | Literal cryptographic tweak context from signed config. Keys must be unique and use `[A-Za-z0-9_.-]+`. |
| `kid` | yes | loaded local KID | Operational key whose symmetric key derives the FPE key. |

`tokenization_profiles[]` entries:

| Field | Required | Value | Meaning |
| --- | --- | --- | --- |
| `name` | yes | unique non-empty text | Profile selected by tokenization requests. |
| `kid` | yes | loaded local KID | Operational key whose symmetric key derives tokenization keys. |
| `token_prefix` | yes | non-empty visible token prefix, max 16 chars, no whitespace/control chars, no `;` or `=` | Prefix used in returned tokens. |
| `token_len` | yes | integer >= 32 | Random bytes generated before base64url-no-pad encoding; decode requires this exact decoded byte length. |
| `max_plaintext_len` | yes | integer 1..16384 | Maximum Unicode character count accepted by encode (single and batch). |
| `one_time` | yes | boolean | When true, a successful decode consumes the token. The signed profile currently loaded by Vectis controls this policy. |
| `subject_mode` | no | `none` (default) or `stored` | Optional per-subject seed-backed tokenization. Use a new profile to adopt `stored`; existing tokens are not migrated. |

`deterministic_tokenization_profiles[]` entries:

| Field | Required | Value | Meaning |
| --- | --- | --- | --- |
| `name` | yes | unique AAD-safe text | Signed profile selected by deterministic token requests. |
| `kid` | yes | loaded local KID | Parent operational key for profile derivation. |
| `context` | yes | ordered `key=value` labels, max 128 characters | Bound to HKDF and authenticated public token context. |
| `min_plaintext_len`, `max_plaintext_len` | yes | `1 <= min <= max <= 16384` | Unicode scalar counts. |
| `subject_mode` | no | `none` (default) or `stored`, no null | None prohibits subject; stored requires an existing seed. None is omitted from canonical serialization. |

`mac_profiles[]` entries:

| Field | Required | Value | Meaning |
| --- | --- | --- | --- |
| `name` | yes | unique AAD-safe text, max 128 chars | Profile selected by MAC requests. |
| `kid` | yes | loaded local KID | Operational key whose symmetric key derives the MAC key. |
| `context` | yes | `key=value;key=value`, max 128 chars | Signed MAC domain context. Keys must be unique and use `[A-Za-z0-9_.-]+`. |

`commitment_profiles[]` entries:

| Field | Required | Value | Meaning |
| --- | --- | --- | --- |
| `name` | yes | unique AAD-safe text, max 128 chars | Profile selected by commitment requests. |
| `kid` | yes | loaded local KID | Operational key whose symmetric key derives the commitment key. |
| `context` | yes | `key=value;key=value`, max 128 chars | Signed commitment domain context. Keys must be unique and use `[A-Za-z0-9_.-]+`. |
| `max_plaintext_len` | yes | integer 1..1024 | Maximum plaintext length accepted by commitment create/verify. |
| `opening_len` | yes | integer 32..64 | Random opening bytes generated before base64url-no-pad encoding. |

`sharing_profiles[]` entries:

| Field | Required | Value | Meaning |
| --- | --- | --- | --- |
| `name` | yes | unique AAD-safe text, max 128 chars | Profile selected by sharing requests. |
| `kid` | yes | loaded local KID | Operational key whose symmetric key derives share authentication material. |
| `threshold` | yes | integer 2..=`shares` | Minimum shares required for reconstruction. |
| `shares` | yes | integer `threshold`..32 | Total shares emitted by split. |
| `max_secret_len` | yes | integer 1..4096 | Maximum UTF-8 plaintext length in bytes. |
| `context` | yes | `key=value;key=value`, max 128 chars | Signed sharing domain context. |

`masking_profiles[]` entries:

| Field | Required | Value | Meaning |
| --- | --- | --- | --- |
| `name` | yes | unique AAD-safe text, max 128 chars | Profile selected by masking requests. |
| `kid` | yes | loaded local KID | Operational key used for permission and lifecycle checks. |
| `visible_first` | yes | integer >= 0 | Number of leading characters to show. |
| `visible_last` | yes | integer >= 0 | Number of trailing characters to show. |
| `mask_char` | yes | exactly one non-control character | Character used to mask the middle. |
| `min_len` | yes | integer >= 1 | Minimum plaintext length accepted. |
| `max_len` | yes | integer >= `min_len`, <= 1024 | Maximum plaintext length accepted. |

Routing behavior:

1. Resolve `recipient_kid` in the in-memory routes state.
2. If a route exists, deliver to that route's `final_app_addr` and `final_app_path`.
3. If no route exists for the `kid`, deliver to the default `VECTIS_FINAL_APP_ADDR` and `VECTIS_FINAL_APP_PATH`.
4. A manual route is loaded only if its `kid` exists in the keys currently loaded in memory.
5. During startup, a missing config starts with empty sections and uses the default final app fallback.
6. During startup, an existing invalid config, bad signature, or section referencing an unloaded `kid` is fatal.
7. During reload, a missing config reloads to empty sections; an invalid config, corrupt signature, or a section referencing an unloaded `kid` returns an error and keeps the previous in-memory config. If `config.json` changed but `config_sign.json` signs older content, reload returns `status: "reloaded"` with a warning and keeps the previous in-memory config.

The config file is operational configuration. Vectis does not create it automatically and `POST /keys` does not modify it.

`POST /message/{sender_kid}` never accepts a destination host from the request body; it resolves `recipient_kid` through the signed `remote_routes` section. A route can allow specific local sender KIDs, or `allowed_local_kids: ["*"]` for any loaded local KID. The wildcard cannot be mixed with explicit KIDs. Disabled routes are loaded and listed, but cannot be used to send messages.

Each `remote_routes` entry may carry an optional `public_keys` object — the full public key set of that peer, exactly as returned by the remote's `GET /pub/{kid}`. It is trusted because the operator signs the config, and it is the **only** source of peer public keys: Vectis never fetches keys from a remote `/pub` endpoint at runtime.

- `POST /message/{sender_kid}` requires the recipient route to carry `public_keys`; a route without them is routing-only and sending returns `403`.
- `POST /message` requires the sender `kid` to match an active `remote_routes` entry with `public_keys`; messages from unregistered senders return `403`.
- `POST /sign/verification` can verify timestamp tokens whose signer `kid` is not local, resolving the signer's public keys from the matching active `remote_routes` entry.
- Invalid or non-operational public key material rejects config load/reload. Startup fails if the config exists and is invalid; runtime reload keeps the previous in-memory config.

## Related Configuration

Main variables:

- `VECTIS_PUBLIC_ADDR`: public address used as `sender.host` in protected messages.
- `VECTIS_MODE`: central transport mode. `dev` uses HTTP everywhere; `prod` uses HTTPS for the local server, Vectis-to-Vectis requests, and final app delivery.
- `VECTIS_TLS_CERT_PATH`, `VECTIS_TLS_KEY_PATH`: PEM certificate and private key required when `VECTIS_MODE=prod`.
- `VECTIS_TLS_SKIP_VERIFY`: disables outbound HTTPS certificate verification.
- `VECTIS_FINAL_APP_ADDR`: final app host:port.
- `VECTIS_FINAL_APP_PATH`: final app delivery path.
- `VECTIS_CONFIG_PATH`: unified signed config file path (routes, remote routes, permissions), relative to the working directory unless absolute.
- `VECTIS_CONFIG_SIGN_PATH`: signature token for `VECTIS_CONFIG_PATH`, created by `vectis config sign`.
- `VECTIS_APIKEY`: client-side HTTP auth key sent as `X-API-Key`.
- `VECTIS_APIKEY_HASH`: server-side HMAC value used to verify `X-API-Key` without storing the API key in plaintext.
- `VECTIS_STORAGE`: storage backend, `sqlite` or `postgres`.
- `VECTIS_SQLITE_PATH`: SQLite storage path.
- `VECTIS_POSTGRES_DSN`: PostgreSQL connection string used when `VECTIS_STORAGE=postgres`.
- `VECTIS_DEFAULT_CRYPTO_PROFILE`: default crypto profile for `POST /keys`.
- `VECTIS_CRYPTO_POLICY`: controls whether `POST /keys` accepts request-level algorithm overrides.
- `VECTIS_HASH`, `VECTIS_SYMMETRIC`, `VECTIS_EDDSA`, `VECTIS_XECDH`, `VECTIS_ML_DSA_VARIANT`, `VECTIS_ML_KEM_VARIANT`: validated legacy/dev algorithm settings; profiles are the source of key-generation defaults.
- `VECTIS_LOG_LEVEL`, `VECTIS_LOG_DIR`, `VECTIS_LOG_FILE`: operational logging configuration.
- `VECTIS_AUDIT_LOG_FILE`: append-only local audit JSONL stream containing hash-chained security records and hybrid-signed checkpoints. Verify it with `vectis audit verify --file <path>` using `VECTIS_INIT_PUBLIC_KEYS_FILE`; preserve checkpoints and the public verification file outside the node to detect complete replacement or truncation.

Internal defaults for `init` key material:

- `INTERNAL_KEYS_HASH`: `BLAKE2b(256)`
- `INTERNAL_KEYS_HKDF`: `HKDF(BLAKE2b(256))`
- `INTERNAL_KEYS_HMAC`: `HMAC(BLAKE2b(256))`
- `INTERNAL_KEYS_EDDSA_ALGORITHM`: `Ed25519`
- `INTERNAL_KEYS_XECDH_ALGORITHM`: `X25519`
- `INTERNAL_KEYS_ML_DSA_VARIANT`: `ML-DSA-44`
- `INTERNAL_KEYS_ML_KEM_VARIANT`: `ML-KEM-512`

## CLI Mapping

The CLI maps runtime commands to HTTP operations and also provides local
bootstrap and signed-config administration commands:

CLI output defaults to YAML for readability. Add `--output json` to HTTP client commands and to `vectis apikey create` to print pretty JSON instead. This does not apply to `vectis init`.

| CLI command | HTTP operation | Auth |
| --- | --- | --- |
| `vectis apikey create` | Local API key generation | No HTTP |
| `vectis health startup` | `GET /healthz/startup` | No |
| `vectis health live` | `GET /healthz/live` | No |
| `vectis health ready` | `GET /healthz/ready` | No |
| `vectis test init` | `GET /self-test/init` | Yes |
| `vectis test <kid>` | `GET /self-test/keys/{kid}` | Yes |
| `vectis keys create` | `POST /keys` | Yes |
| `vectis keys list` | `GET /keys` | No |
| `vectis keys properties` | `GET /keys/properties` | Yes |
| `vectis keys properties <kid>` | `GET /keys/properties/{kid}` | Yes |
| `vectis keys reload` | `POST /keys/reload` | Yes |
| `vectis lifecycle <kid>` | `POST /lifecycle/{kid}` | Yes |
| `vectis routes list` | `GET /routes` | Yes |
| `vectis remote-routes list` | `GET /remote-routes` | Yes |
| `vectis permissions list` | `GET /permissions` | Yes |
| `vectis config init` | Creates an empty local `config.json` skeleton | No HTTP |
| `vectis config validate` | Validates local config against init, storage, and loaded keys | No HTTP |
| `vectis config sign` | Local `config_sign.json` update | No HTTP |
| `vectis config list` | Prints local `config.json` | No HTTP |
| `vectis config routes ...` | Lists or edits local `config.json` routes | No HTTP |
| `vectis config remote-routes ...` | Lists or edits local `config.json` remote routes; `add` and identity/address updates fetch peer public keys from `/pub/{kid}` | No HTTP for most local edits; remote `/pub` for key import |
| `vectis config permissions ...` | Lists or edits local `config.json` permissions | No HTTP |
| `vectis config fpe ...` | Lists or edits local `config.json` FPE profiles | No HTTP |
| `vectis config token ...` | Lists or edits local `config.json` tokenization profiles | No HTTP |
| `vectis config token-deterministic ...` | Lists or edits local `config.json` deterministic tokenization profiles | No HTTP |
| `vectis config mac ...` | Lists or edits local `config.json` MAC profiles | No HTTP |
| `vectis config masking ...` | Lists or edits local `config.json` masking profiles | No HTTP |
| `vectis config commitment ...` | Lists or edits local `config.json` commitment profiles | No HTTP |
| `vectis config sharing ...` | Lists or edits local `config.json` sharing profiles | No HTTP |
| `vectis config time ...` | Views or edits local signed time-attestation overrides | No HTTP |
| `vectis config reload` | `POST /config/reload` | Yes |
| `vectis pub <kid>` | `GET /pub/{kid}` | No |
| `vectis sign <kid>` | `POST /sign/{kid}` | Yes |
| `vectis sign verify` | `POST /sign/verification` | No |
| `vectis message send <sender_kid>` | `POST /message/{sender_kid}` | Yes |
| `vectis message receive` | `POST /message` | No |
| `vectis message decrypt` | `POST /message/decrypt` | Yes |
| `vectis symmetric encrypt <kid>` | `POST /symmetric/encrypt/{kid}` | Yes |
| `vectis symmetric encrypt <kid> --subject <subject>` | `POST /symmetric/encrypt/{kid}/subject/{subject}` | Yes |
| `vectis symmetric decrypt` | `POST /symmetric/decrypt` | Yes |
| `vectis fpe encrypt <kid>` | `POST /fpe/encrypt/{kid}` | Yes |
| `vectis fpe encrypt <kid> --subject <subject>` | `POST /fpe/encrypt/{kid}/subject/{subject}` | Yes |
| `vectis fpe decrypt` | `POST /fpe/decrypt` | Yes |
| `vectis token encode <kid>` | `POST /token/encode/{kid}` | Yes |
| `vectis token encode <kid> --subject <subject>` | `POST /token/encode/{kid}/subject/{subject}` | Yes |
| `vectis token decode` | `POST /token/decode` | Yes |
| `vectis token encode-batch <kid> [--subject <subject>]` | `POST /token/encode/batch/{kid}[/subject/{subject}]` | Yes |
| `vectis token decode-batch` | `POST /token/decode/batch` | Yes |
| `vectis token delete` | `POST /token/delete` | Yes |
| `vectis subject create <kid>` | `POST /subject/{kid}` | Yes |
| `vectis subject delete <kid> <subject>` | `DELETE /subject/{kid}/{subject}` | Yes |
| `vectis token deterministic encode <kid> [--subject <subject>]` | `POST /token/deterministic/encode/{kid}[/subject/{subject}]` | Yes |
| `vectis token deterministic decode` | `POST /token/deterministic/decode` | Yes |
| `vectis token deterministic encode-batch <kid> [--subject <subject>]` | `POST /token/deterministic/encode/batch/{kid}[/subject/{subject}]` | Yes |
| `vectis token deterministic decode-batch` | `POST /token/deterministic/decode/batch` | Yes |
| `vectis mac create <kid>` | `POST /mac/{kid}` | Yes |
| `vectis mac verify` | `POST /mac/verify` | Yes |
| `vectis index create <kid>` | `POST /index/{kid}` | Yes |
| `vectis index verify` | `POST /index/verify` | Yes |
| `vectis mask <kid>` | `POST /mask/{kid}` | Yes |
| `vectis commit create <kid>` | `POST /commit/{kid}` | Yes |
| `vectis commit verify` | `POST /commit/verify` | Yes |
| `vectis shares split <kid>` | `POST /shares/split/{kid}` | Yes |
| `vectis shares combine` | `POST /shares/combine` | Yes |
| `vectis time attest` | `POST /time/attest` | Yes |

Random and deterministic tokenization expose batch encode/decode through the
CLI as listed above. FPE, MAC, blind-index, masking and commitment batch routes
remain API-only; they do not have dedicated CLI batch commands.

Local commands:

- `vectis init`: creates encrypted `VECTIS_INIT_KEYS_FILE`, default `init.json`, prints `VECTIS_UNSEAL_KEY`, `VECTIS_APIKEY`, and `VECTIS_APIKEY_HASH`. It refuses to overwrite an existing init keys file; delete it manually before reinitializing.
- `vectis apikey create`: decrypts `VECTIS_INIT_KEYS_FILE`, derives the internal API auth key, prints a new `VECTIS_APIKEY` and matching `VECTIS_APIKEY_HASH`, and does not write files.
- `vectis serve`: validates `VECTIS_INIT_KEYS_FILE`, loads storage/config into memory, and starts the HTTP service. Unseal key resolution order is `VECTIS_UNSEAL_KEY`, `VECTIS_UNSEAL_KEY_FILE` with default `.unseal_key`, then hidden prompt.
- `vectis config init`: writes an empty `VECTIS_CONFIG_PATH` (default `config.json`) after checking its structure. It refuses to overwrite an existing config file; delete it manually before reinitializing. It does not sign, reload, or make any HTTP call.
- `vectis config validate`: opens the local init material (requiring unseal), connects to the configured storage and loads operational keys to validate `VECTIS_CONFIG_PATH` against the local node, including profile derivation and KID bindings. It does not require a running HTTP server and makes no HTTP call. Local editor validation before writing is a separate structural check using placeholder key material.
- `vectis config sign`: reads `VECTIS_CONFIG_PATH`, signs its canonical JSON with init EdDSA and init ML-DSA, and writes `VECTIS_CONFIG_SIGN_PATH`.
- `vectis config list`: prints `VECTIS_CONFIG_PATH` locally.

## Config Signature

When `config.json` exists, Vectis requires a matching config signature before loading it.

Default paths:

```env
VECTIS_CONFIG_PATH=config.json
VECTIS_CONFIG_SIGN_PATH=config_sign.json
```

Create or update the signature:

```bash
vectis config sign
```

`config_sign.json` stores a Vectis compact hybrid signature wrapper:

```json
{
  "signature": "base64url(header).base64url(payload).base64url(eddsa).base64url(ml-dsa)"
}
```

The canonical header is `{"version":"vectis-signature-v1"}`. The canonical
payload contains `version`, `type`, `created_at`, `info`, `kid`, `serial`, and
`message_hash`; it remains separate from the timestamp token format returned by
`POST /sign/{kid}`.

Validation rules:

- `payload.type` must be `vectis-config`.
- `payload.kid` must be `init-keys`.
- `payload.info` must be `version=v1;type=vectis-config`.
- `payload.message_hash` must match canonical `config.json` using `INTERNAL_KEYS_HASH`.
- ML-DSA and then EdDSA must verify over the exact encoded `header.payload`
  bytes with init public keys before Vectis parses the signed header or payload.
- The compact signature uses four non-empty base64url-without-padding segments
  and is limited to 64 KiB.
- The signature is not bound to the local filesystem path. Moving `config.json`
  and `config_sign.json` together is supported.
- Older JSON timestamp-token envelopes are not accepted; run `vectis config sign`
  after upgrading.
- Startup with missing `config.json` uses empty sections (default routing, only root authorized).
- Startup with invalid existing config or invalid config signature fails.
- A reload endpoint rejects invalid signatures and keeps the previous in-memory config.
