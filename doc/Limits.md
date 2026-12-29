# Vectis Limits

**Last verified:** 2026-09-30 at commit `0fdd99ce7be8`.

**Targeted update:** 2026-10-17, aligning deterministic decode and symmetric
plaintext bounds with the current source. Older source-line anchors may move.

This document is the consolidated inventory of externally observable and
operational limits in Vectis. The code is the source of truth. Source links and
line numbers are navigation aids; the linked symbol or validator is the stable
reference when lines move.

The tables use these kinds:

- **Explicit:** a constant or direct validation enforces the limit.
- **Profile-controlled:** a signed capability profile selects a value inside a
  global range.
- **Effective:** the limit follows from another bound or from an encoding.
- **No dedicated limit:** only an enclosing limit applies, or Vectis does not
  impose a separate bound.

`Characters` means Rust `char` values (Unicode scalar values), not UTF-8 bytes.
`Hex characters` count the textual encoding, so two characters represent one
byte. KiB and MiB are binary multiples.

## HTTP, CLI, And Runtime

| Area | Aspect | Current limit | Unit | Kind | Enforcement | Source |
|---|---|---:|---|---|---|---|
| HTTP | Request body | `2 * 1024 * 1024 = 2,097,152` (2 MiB) | bytes | Explicit | Axum rejects larger bodies before JSON parsing and application processing | [`INTERNAL_HTTP_MAX_SIZE`](../src/core/config.rs#L33), [`DefaultBodyLimit`](../src/io/http/mod.rs#L660) |
| HTTP | Emitted response body | No global maximum | bytes | No dedicated limit | Endpoint output and available resources are the only bounds | [`router`](../src/io/http/mod.rs#L595) |
| Runtime | Received peer and final-app response body | `2 * 1024 * 1024 = 2,097,152` (2 MiB) | bytes | Explicit | Uses the same `INTERNAL_HTTP_MAX_SIZE` as incoming requests; successful response bodies are read incrementally and rejected before deserialization if they exceed it, including chunked transfers without Content-Length | [`INTERNAL_HTTP_MAX_SIZE`](../src/core/config.rs), [`read_bounded_json`](../src/core/http_client.rs) |
| CLI | Received HTTP response body | `2 * 1024 * 1024 = 2,097,152` (2 MiB) | bytes | Explicit | All statuses use the same inclusive `INTERNAL_HTTP_MAX_SIZE`; incremental reads reject excess without partial output, including chunked transfers. Counts bytes before text decoding, not total heap or formatted output | [`read_response_text`](../src/io/cli/http.rs) |
| Runtime | HTTP graceful shutdown | `30` | seconds | Explicit | HTTP and HTTPS use the same bounded shutdown handle; this does not bound subsequent audit shutdown or total process exit time | [`INTERNAL_HTTP_GRACE_SEC`](../src/core/config.rs#L35), [`http_grace_period`](../src/io/http/app.rs#L265) |
| Audit | Persistence confirmation and shutdown | No dedicated deadline | time | No dedicated limit | Barrier enqueue, acknowledgement and writer join can wait indefinitely if audit I/O stalls; a bounded command channel does not bound waiting time | [`AuditRuntime::confirm` and `shutdown`](../src/core/audit_chain.rs) |
| Runtime | Remote peer and final-app request timeout | `30` | seconds | Explicit | The shared runtime `reqwest` client applies one deadline | [`INTERNAL_HTTP_TIMEOUT_SEC`](../src/core/config.rs#L36), [`runtime_http_timeout`](../src/core/http_client.rs#L68) |
| Runtime | Cryptographic admission | Execution: CPU cores minus one (minimum 1); queue: 128; wait: 1000 ms | jobs / milliseconds | Configurable, restart required | `VECTIS_MAX_CONCURRENT_CRYPTO` bounds admitted blocking jobs; `VECTIS_MAX_QUEUED_CRYPTO` bounds additional asynchronous waiters (`0` disables waiting); `VECTIS_CRYPTO_QUEUE_TIMEOUT_MS` accepts `1..30000`. Full/expired waits return `429` without dispatch; closure is an internal error. A dispatched job retains its permit until completion. Limits count helper invocations, not whole requests or bytes; reload remains unbounded. Without global limiter initialization, including CLI/test use, the helper deliberately bypasses Vectis crypto admission via `spawn_blocking_unbounded`; Tokio's blocking-pool limits still apply. The HTTP server initializes the limiter before accepting requests; see [Internal](Internal.md#http-request-flow). | [`AppConfig`](../src/core/config.rs), [`spawn_blocking_crypto`](../src/core/blocking.rs) |
| CLI | API request timeout | `30` by default; positive integer with a representable duration/deadline | seconds | Explicit | `VECTIS_TIMEOUT_SECONDS` overrides the default; no additional fixed ceiling | [`ConfigLoader`](../src/core/config_loader.rs), [`CliHttpClient::from_config`](../src/io/cli/http.rs) |
| CLI | JSON input file | `2,097,152` (2 MiB) | bytes | Explicit | `--file` uses the HTTP body limit before parsing JSON | [`parse_json_source`](../src/io/cli/http.rs#L1120) |
| CLI | Config-editor public-key fetch timeout | `30` | seconds | Explicit | A separate fixed client timeout is used by the local editor | [`DEFAULT_TIMEOUT_SECONDS`](../src/io/cli/config_editor.rs#L15), [`fetch_public_keys`](../src/io/cli/config_editor.rs#L1638) |
| Time | Complete time-attestation query | `5` | seconds | Explicit | One timeout encloses the concurrent NTS and Roughtime queries | [`INTERNAL_TIME_ATTEST_TIMEOUT_SEC`](../src/core/config.rs#L37), [`attest`](../src/io/http/time.rs#L73) |
| Time | Time-attestation rate | At most `1` request per `1,000,000` microseconds | requests | Explicit | A process-local admission slot returns `429` inside the interval | [`INTERNAL_TIME_ATTEST_MIN_INTERVAL_US`](../src/core/config.rs#L38), [`admit`](../src/io/http/time.rs#L15) |
| Time | Roughtime response buffer | `4,096` (4 KiB) | bytes | Explicit | UDP receive buffer is allocated at this size | [`INTERNAL_TIME_ATTEST_MAX_ROUGHTIME_RESPONSE_BYTES`](../src/core/config.rs#L39), [`exchange_roughtime`](../src/core/time_attestation.rs#L391) |
| Time | Clock skew, round trip, and Roughtime radius policy | `1..=60,000`; defaults are `1,000`, `2,000`, and `2,000` respectively | milliseconds | Explicit | Signed time configuration selects each threshold inside a directly validated range | [`DEFAULT_MAX_CLOCK_SKEW_MS`, `DEFAULT_MAX_ROUND_TRIP_MS`, `DEFAULT_MAX_ROUGHTIME_RADIUS_MS`](../src/core/time_attestation.rs#L13), [`validate_effective_config`](../src/core/time_attestation.rs#L109) |

## Configuration And Files

| Area | Aspect | Current limit | Unit | Kind | Enforcement | Source |
|---|---|---:|---|---|---|---|
| Config | Signed config content | `8 * 1024 * 1024 = 8,388,608` (8 MiB) | bytes | Explicit | Bounded read occurs before config parsing and validation | [`CONFIG_FILE_MAX_SIZE_BYTES`](../src/core/config.rs#L56), [`read_config_file`](../src/core/config_file.rs#L132) |
| Config | Config signature file | `1,048,576` (1 MiB) | bytes | Explicit | Bounded read occurs before signature parsing | [`CONFIG_SIGN_FILE_MAX_SIZE_BYTES`](../src/core/config.rs#L57), [`read_config_signature_file`](../src/core/config_file.rs#L136) |
| Init | Encrypted init file | `65,536` (64 KiB) | bytes | Explicit | Generation and reads reject a larger artifact | [`INIT_KEYS_FILE_MAX_SIZE_BYTES`](../src/core/config.rs#L58), [`validate_init_encrypted_artifact_encoding`](../src/ops/init.rs#L191) |
| Init | Init public-key file | `65,536` (64 KiB) | bytes | Explicit | Generation and reads reject a larger artifact | [`INIT_PUBLIC_KEYS_FILE_MAX_SIZE_BYTES`](../src/core/config.rs#L59), [`validate_init_public_artifact_encoding`](../src/ops/init.rs#L214) |
| Init | Unseal-key file | `1,024` (1 KiB) file; key content must be exactly `64` hex characters | bytes / hex characters | Explicit | File read is bounded, then a 32-byte symmetric key is required | [`UNSEAL_KEY_FILE_MAX_SIZE_BYTES`](../src/core/config.rs#L60), [`read_file_unseal_key`](../src/core/unseal.rs#L43) |
| Process config | `.env` file | `65,536` (64 KiB) | bytes | Explicit | Bounded UTF-8 read before strict, all-or-nothing parsing; an invalid file prevents logging initialization | [`ENV_FILE_MAX_SIZE_BYTES`](../src/core/config.rs), [`load_env_file`](../src/core/config.rs) |
| Process config | `.env` variable name | `128` | ASCII bytes | Explicit | Must match `^VECTIS_[A-Z][A-Z0-9_]*$`; duplicates rejected with both line numbers | [`ENV_NAME_MAX_SIZE_BYTES`](../src/core/config.rs), [`parse_env_content`](../src/core/config.rs) |
| Process config | Variable value | `4,096` (4 KiB) | UTF-8 bytes | Explicit | All file assignments are checked after stripping outer ASCII whitespace and quote delimiters; effective process values are checked when consumed. Inactive process settings are not interpreted. | [`ENV_VALUE_MAX_SIZE_BYTES`](../src/core/config.rs), [`ConfigLoader`](../src/core/config_loader.rs) |
| SLH-DSA | Encrypted private-key file | `65,536` (64 KiB) | bytes | Explicit | File content is checked before decoding | [`SLH_DSA_PRIVATE_FILE_MAX_SIZE_BYTES`](../src/core/config.rs#L62), [`validate_private_key_file_encoding`](../src/ops/slh_dsa.rs#L264) |
| SLH-DSA | Public-key file | `65,536` (64 KiB) | bytes | Explicit | File content is checked before decoding | [`SLH_DSA_PUBLIC_FILE_MAX_SIZE_BYTES`](../src/core/config.rs#L63), [`validate_public_key_file_encoding`](../src/ops/slh_dsa.rs#L286) |
| SLH-DSA | Signature file | `131,072` (128 KiB) | bytes | Explicit | Signature text is bounded before parsing | [`SLH_DSA_SIGNATURE_FILE_MAX_SIZE_BYTES`](../src/core/config.rs#L64), [`split_compact_signature`](../src/ops/slh_dsa.rs#L503) |
| Config | Routes, remote routes, permissions, and capability profiles | No element-count maximum; the 8 MiB config-file bound is the enclosing limit | items | Effective | The complete signed config is bounded, then each element is validated | [`CONFIG_FILE_MAX_SIZE_BYTES`](../src/core/config.rs#L56), [`validate_config_content`](../src/core/config_file.rs#L102) |

## Deterministic Tokens

| Aspect | Limit | Unit | Enforcement |
|---|---:|---|---|
| Profile plaintext bounds | `1 <= min <= max <= 16384` | Unicode scalar values | `.chars().count()` on encode; decode does not reapply the current profile min/max to authenticated historical plaintext |
| Signed context | 128 | Unicode scalar values | Existing MAC label validation |
| Subject policy | `none` or `stored` | enum | Signed profile prohibits or requires subject, respectively; no fallback |
| Token | 131072 | ASCII characters | Complete two-segment token bounded before decoding |
| Batch | 128, unique refs | items | Ordered all-or-nothing validation |
| Request | 2 MiB | bytes | Existing global HTTP body limit |

The token bound accommodates four-byte Unicode plaintexts and encoded context.
No storage envelope budget applies; ciphertexts are retained outside Vectis.
There is no additional response-size or exact heap bound. See
[implementation](../src/core/deterministic_tokenization.rs).
Lowering max or raising min restricts future encodes, not recovery of previously
issued tokens whose key/context remains compatible. Decode still validates the
token cap, canonical encoding/context, SIV authentication and UTF-8; a ciphertext
containing only the 16-byte SIV tag is rejected as empty plaintext.

## Common Fields

| Area | Aspect | Current limit | Unit | Kind | Enforcement | Source |
|---|---|---:|---|---|---|---|
| Identity | Operational KID | Exactly `64` | hex characters | Explicit | KIDs are `BLAKE2b(256)` outputs | [`INTERNAL_KEYS_HASH`](../src/core/config.rs#L12), [`KeyId::parse`](../src/ops/keys.rs#L279) |
| Authentication | API key and stored API-key hash | Exactly `64` | hex characters | Explicit | Both use the internal 256-bit hash representation | [`validate_hash_hex_field`](../src/core/validation.rs#L488), [`authorize_api_key`](../src/io/http/auth.rs#L46), [`app_config`](../src/core/config.rs#L127) |
| Correlation | `ref` | `1..=128` | characters | Explicit | Empty/control-character values are rejected before the character bound | [`INTERNAL_REF_MAX_CHARS`](../src/core/config.rs#L32), [`validate_ref`](../src/core/validation.rs#L393) |
| Config | Config, client, route, and profile names | `1..=128` | characters | Explicit | Common config-name validation is reused; AAD-bound names also reject `;` and `=` | [`CONFIG_NAME_MAX_CHARS`](../src/core/config.rs#L43), [`validate_config_name`](../src/core/validation.rs#L328), [`validate_aad_config_name`](../src/core/validation.rs#L340) |
| Lifecycle | Update reason | `1..=128` | characters | Explicit | Lifecycle input reuses the common bounded-text policy | [`INTERNAL_REF_MAX_CHARS`](../src/core/config.rs#L32), [`parse_update_lifecycle_input`](../src/ops/keys.rs#L743) |
| JSON | Canonical JSON traversal depth | `128` | nested traversal levels | Explicit | Values deeper than the bound are rejected before canonical serialization | [`MAX_JSON_DEPTH`](../src/core/validation.rs#L21), [`validate_canonical_json_value_at_depth`](../src/core/validation.rs#L27) |
| Errors | Untrusted diagnostic detail | `256` | characters | Explicit | Control characters are removed and the remaining detail is truncated | [`UNTRUSTED_ERROR_DETAIL_MAX_CHARS`](../src/error.rs#L6), [`sanitize_untrusted_error_detail`](../src/error.rs#L76) |
| HTTP errors | Public `error` value | `256` | characters | Explicit | HTTP error text is sanitized and truncated before serialization | [`MAX_ERROR_MESSAGE_CHARS`](../src/io/http/error.rs#L9), [`sanitize_error_message`](../src/io/http/error.rs#L24) |
| HTTP | `X-Request-Id` | Exactly `32` | hex characters | Explicit | An 8-byte process nonce and an 8-byte counter are hex encoded per request | [`next_request_id`](../src/io/http/middleware.rs#L79) |
| Labels | FPE tweak, MAC, commitment, and sharing context | `1..=128` | characters | Explicit | Structured `key=value` labels require unique keys | [`validate_labels`](../src/core/validation.rs#L345), [`FPE_TWEAK_AAD_MAX_CHARS`](../src/core/config.rs#L44), [`MAC_CONTEXT_MAX_CHARS`](../src/core/mac.rs#L12), [`COMMITMENT_CONTEXT_MAX_CHARS`](../src/core/commitments.rs#L14), [`SHARING_CONTEXT_MAX_CHARS`](../src/core/sharing.rs#L14) |
| AAD | Generic AAD key/value | No dedicated length maximum; the enclosing request, file, profile, or storage limit applies | characters | No dedicated limit | Values must be non-empty, contain no controls, `;`, or `=`; keys also have a restricted ASCII grammar | [`validate_aad_key`](../src/core/validation.rs#L92), [`validate_aad_value`](../src/core/validation.rs#L87) |
| Network config | TCP port | `1..=65,535` | integer | Explicit | Values parse as `u16` and zero is rejected | [`validate_host_port`](../src/core/validation.rs#L407) |

## Batches

All listed data-protection batches must contain at least one item. Batch `ref`
values must also be unique within the request.

| Area | Aspect | Current limit | Unit | Kind | Enforcement | Source |
|---|---|---:|---|---|---|---|
| FPE | Encrypt/decrypt batch | `1..=128` | items | Explicit | Common batch length and unique-ref validation | [`INTERNAL_FPE_BATCH`](../src/core/config.rs#L25), [`validate_len`](../src/ops/batch.rs#L15) |
| Tokenization | Encode/decode batch | `1..=128` | items | Explicit | Common batch length and unique-ref validation | [`INTERNAL_TOKEN_BATCH`](../src/core/config.rs#L26), [`validate_len`](../src/ops/batch.rs#L15) |
| MAC | Create/verify batch | `1..=128` | items | Explicit | Common batch length and unique-ref validation | [`INTERNAL_MAC_BATCH`](../src/core/config.rs#L27), [`validate_len`](../src/ops/batch.rs#L15) |
| Blind indexes | Create/verify batch | `1..=128` | items | Explicit | Common batch length and unique-ref validation | [`INTERNAL_INDEX_BATCH`](../src/core/config.rs#L28), [`validate_len`](../src/ops/batch.rs#L15) |
| Masking | Mask batch | `1..=128` | items | Explicit | Common batch length and unique-ref validation | [`INTERNAL_MASK_BATCH`](../src/core/config.rs#L29), [`validate_len`](../src/ops/batch.rs#L15) |
| Commitments | Create/verify batch | `1..=128` | items | Explicit | Common batch length and unique-ref validation | [`INTERNAL_COMMIT_BATCH`](../src/core/config.rs#L30), [`validate_len`](../src/ops/batch.rs#L15) |
| Secret sharing | Shares accepted by combine | `1..=32`, and at least the selected profile threshold | shares | Profile-controlled | Request count has a global cap; successful combine requires the profile threshold | [`INTERNAL_SHARE_MAX`](../src/core/config.rs#L31), [`validate_combine_input`](../src/ops/sharing.rs#L98), [`prepare_combine`](../src/ops/sharing.rs#L151) |

## Capability Limits

| Area | Aspect | Current limit | Unit | Kind | Enforcement | Source |
|---|---|---:|---|---|---|---|
| FPE | Plaintext/ciphertext length | Profile range inside `6..=1,024` | Unicode scalar values, including separators | Profile-controlled | Characters must belong to the resolved alphabet or preserved set and fit total signed bounds | [`FPE_VALUE_MIN_LEN`, `FPE_VALUE_MAX_LEN`](../src/core/fpe.rs#L13), [`parse_fpe_value_digits`](../src/core/fpe.rs) |
| FPE | Alphabet size | `2..=65,536`, with unique characters | characters | Explicit | Alphabet validation computes the radix | [`validate_fpe_alphabet`](../src/core/fpe.rs) |
| FPE | Preserved characters | `0..=32`, distinct, no controls or alphabet overlap | Unicode scalar values | Explicit | Empty default; spaces allowed, no normalization | [`FPE_PRESERVE_MAX_CHARS`](../src/core/fpe.rs) |
| FPE | Authentication tag | Exactly `64` lowercase hex characters / `32` bytes | hex characters / bytes | Profile-controlled | Required for authenticated decrypt, prohibited for legacy; never nullable. All batch tags verified before FF1; existing request limits include tags | [`validate_auth_tag`](../src/core/fpe.rs) |
| FPE | Subject mode and ID | `none` or `stored`; ID exactly 64 lowercase hex characters | mode / hex characters | Profile-controlled | Existing subject seed and original signed creator profile required; one context per batch, no cache or fallback. All FPE/HTTP limits remain | [`FpeContext`](../src/core/fpe.rs), [`validate_subject`](../src/core/subjects.rs) |
| FPE | Minimum domain size | At least `1,000,000` possible values | values | Effective | Checked for profile minimum and per input using only encrypted characters; separators do not contribute | [`validate_fpe_lengths`](../src/core/fpe.rs), [`fpe_domain_is_large_enough`](../src/core/fpe.rs) |
| Tokenization | Plaintext length | Profile maximum inside `1..=16,384` | Unicode characters | Profile-controlled | Single and batch encode check the selected profile before storage | [`TOKEN_PLAINTEXT_MAX_LEN`](../src/core/tokenization.rs#L17), [`prepare_encode`](../src/ops/tokenization.rs#L392) |
| Tokenization | Random token component | Minimum `32`; no explicit maximum | bytes | No dedicated limit | Signed profile validation enforces only the minimum | [`TOKEN_LEN_MIN_BYTES`](../src/core/tokenization.rs#L16), [`validate_token_lengths`](../src/core/tokenization.rs#L282) |
| Tokenization | Token prefix | `1..=16` | characters | Explicit | Whitespace, `;`, and `=` are also rejected | [`TOKEN_PREFIX_MAX_CHARS`](../src/core/tokenization.rs#L19), [`validate_token_prefix`](../src/core/tokenization.rs#L261) |
| Tokenization | Metadata | `128` | characters in compact serialized JSON | Explicit | Metadata is canonical-key validated, compact-serialized, then counted | [`TOKEN_METADATA_MAX_CHARS`](../src/core/tokenization.rs#L18), [`validate_metadata`](../src/ops/tokenization.rs#L639) |
| MAC | Context | `1..=128` | characters | Explicit | Signed profile uses structured labels | [`MAC_CONTEXT_MAX_CHARS`](../src/core/mac.rs#L12), [`validate_mac_profile_fields`](../src/core/mac.rs#L227) |
| MAC | Plaintext | No dedicated maximum; request-body limit applies over HTTP | UTF-8 content | No dedicated limit | Only common non-empty/control-character validation is applied | [`validate_create_input`](../src/ops/mac.rs#L233), [`INTERNAL_HTTP_MAX_SIZE`](../src/core/config.rs#L33) |
| Blind indexes | Plaintext | No dedicated maximum; request-body limit applies over HTTP | UTF-8 content | No dedicated limit | Only common non-empty/control-character validation is applied | [`validate_create_input`](../src/ops/indexes.rs#L235), [`INTERNAL_HTTP_MAX_SIZE`](../src/core/config.rs#L33) |
| Blind indexes | Stored digest | `40..=128`, depending on the operational key hash algorithm | hex characters | Effective | Hash outputs are 20 to 64 bytes; storage independently caps text at 128 characters | [`hash_output_size_bytes`](../src/core/crypto.rs#L45), [`validate_index_digest`](../src/core/storage/mod.rs#L323) |
| Masking | Plaintext length | Profile range inside `1..=1,024` | characters | Profile-controlled | The selected profile enforces minimum, maximum, and visible ranges | [`MASKING_PLAINTEXT_MAX_LEN`](../src/core/masking.rs#L6), [`validate_masking_lengths`](../src/core/masking.rs#L172), [`validate_plaintext_for_profile`](../src/core/masking.rs#L207) |
| Masking | Mask character | Exactly `1` | character | Explicit | Profile validation counts Unicode scalar values | [`validate_mask_char`](../src/core/masking.rs#L161) |
| Commitments | Plaintext length | Profile maximum inside `1..=1,024` | characters | Profile-controlled | Create and verify use the selected profile maximum | [`COMMITMENT_PLAINTEXT_MAX_CHARS`](../src/core/commitments.rs#L15), [`validate_plaintext_len`](../src/ops/commitments.rs#L526) |
| Commitments | Opening | Profile-selected `32..=64` | decoded bytes | Profile-controlled | URL-safe base64 opening must decode to the exact profile length | [`COMMITMENT_OPENING_MIN_BYTES`, `COMMITMENT_OPENING_MAX_BYTES`](../src/core/commitments.rs#L16), [`validate_opening`](../src/core/commitments.rs#L323) |
| Commitments | Context | `1..=128` | characters | Explicit | Signed profile uses structured labels | [`COMMITMENT_CONTEXT_MAX_CHARS`](../src/core/commitments.rs#L14), [`validate_commitment_profile_fields`](../src/core/commitments.rs#L244) |
| Secret sharing | Total shares and threshold | Shares `2..=32`; threshold `2..=shares` | shares | Profile-controlled | Signed profile defines both values inside global bounds | [`SHARING_MIN_THRESHOLD`](../src/core/sharing.rs#L15), [`INTERNAL_SHARE_MAX`](../src/core/config.rs#L31), [`validate_threshold`](../src/core/sharing.rs#L299) |
| Secret sharing | Secret length | Profile maximum inside `1..=4,096` | bytes | Profile-controlled | Split and reconstructed output are checked against the selected profile | [`SHARING_SECRET_MAX_BYTES`](../src/core/sharing.rs#L16), [`validate_max_secret_len`](../src/core/sharing.rs#L319), [`validate_secret`](../src/core/sharing.rs#L515) |
| Secret sharing | Encoded share envelope | `16 * 1024 = 16,384` (16 KiB) | ASCII characters | Explicit | Envelope text is bounded before base64 and JSON decoding | [`SHARE_ENVELOPE_MAX_CHARS`](../src/core/sharing.rs#L19), [`parse_share_envelope`](../src/core/sharing.rs#L496) |
| Secret sharing | Context | `1..=128` | characters | Explicit | Signed profile uses structured labels | [`SHARING_CONTEXT_MAX_CHARS`](../src/core/sharing.rs#L14), [`validate_sharing_profile_fields`](../src/core/sharing.rs#L281) |
| Protected messages | Plaintext | No dedicated maximum; the enclosing HTTP body applies | UTF-8 content | No dedicated limit | Send validation checks text shape but not length | [`validate_send_message_input`](../src/ops/message.rs#L662), [`INTERNAL_HTTP_MAX_SIZE`](../src/core/config.rs#L33) |
| Symmetric encryption | Encrypt plaintext | `(1024 * 1024) - 1024 = 1,047,552` | UTF-8 bytes | Explicit | Encrypt validation rejects plaintext above the inclusive functional limit | [`INTERNAL_MESSAGE_PLAINTEXT_MAX_SIZE`](../src/core/config.rs#L34), [`validate_internal_encrypt_message_input`](../src/ops/message.rs#L717) |
| Symmetric encryption | Encrypt/decrypt round trip | Up to `1,047,552` plaintext bytes | UTF-8 bytes | Effective | The explicit encrypt limit leaves room for hex expansion, AEAD overhead, nonce, AAD, and compact JSON under the 2 MiB decrypt request limit | [`INTERNAL_MESSAGE_PLAINTEXT_MAX_SIZE`](../src/core/config.rs#L34), [`InternalMessageCipher`](../src/ops/message.rs#L134), [`INTERNAL_HTTP_MAX_SIZE`](../src/core/config.rs#L33) |
| Hybrid signatures | Compact signature | `64 * 1024 = 65,536` (64 KiB) | characters | Explicit | Compact JWS-like input is bounded before segment parsing | [`COMPACT_SIGNATURE_MAX_CHARS`](../src/ops/sign.rs#L23), [`split_compact_signature`](../src/ops/sign.rs#L353) |
| Hybrid signatures | Message hash | `40`, `56`, `64`, `96`, or `128`, according to the declared hash | hex characters | Explicit | Hash encoding must exactly match the algorithm output size | [`hash_output_size_bytes`](../src/core/crypto.rs#L45), [`validate_hash_hex_field`](../src/core/validation.rs#L488) |

### Symmetric Encryption Round Trips

Subject-bound symmetric operations retain these limits. Subject IDs are exactly
64 lowercase ASCII hex characters, and seed size/validation remain those of the
existing subject envelope. The subject and AAD count toward HTTP body size;
no ciphertext storage or batch budget is introduced.

`/symmetric/encrypt` enforces an inclusive plaintext limit of
`1,047,552` UTF-8 bytes. Its output contains hex-encoded ciphertext and is
therefore approximately twice as large. The 1 KiB margin below 1 MiB leaves
room for the AEAD tag, nonce, AAD, and compact JSON so that the returned
artifact remains below the 2 MiB request limit when submitted to
`/symmetric/decrypt`, including with `ChaCha20Poly1305`.

### AES-GCM Usage per Key

**Known limitation.** Vectis symmetric message encryption uses random 96-bit
nonces with AES-GCM. For this construction, NIST limits authenticated encryption
to **2³² invocations per key**, summed across every instance and encryption
path that uses the same key. [NIST SP 800-38D, Section 8.3](https://tsapps.nist.gov/publication/get_pdf.cfm?pub_id=51288#page=29)

Vectis provides no per-key invocation counter, threshold alert, or enforced cap
for symmetric message encryption. `POST /symmetric/encrypt/{kid}` without a
subject and local re-encryption for `POST /message` share the same budget when
they use the same operational symmetric key. [`internal_key`](../src/ops/message.rs#L232) · [`encrypt_local_message`](../src/ops/message.rs#L1167)

Operators who select AES-GCM must track total encryptions across nodes and
rotate to fresh key material before reaching the limit. Local delivery can
still re-encrypt with a `retired` recipient key, so move that traffic to the new
key as part of rotation. [`prepare_receive_message`](../src/ops/message.rs#L454)

The default `hybrid-performance-v1` profile uses XChaCha20-Poly1305 with a
192-bit nonce. [`crypto_profile`](../src/ops/keys.rs#L1444) · [`symmetric_cipher`](../src/core/crypto.rs#L216)

## Storage

### Subject Keys

| Area | Aspect | Current limit | Unit | Kind | Enforcement | Source |
| --- | --- | --- | --- | --- | --- | --- |
| Subjects | Name | `1..=128`, not whitespace-only | Unicode characters | Explicit | Reject controls, `;` and `=`; no trimming or normalization | [`SUBJECT_NAME_MAX_CHARS`](../src/core/subjects.rs#L8), [`validate_subject_name`](../src/core/subjects.rs#L26) |
| Subjects | Identifier | Exactly `64` lowercase ASCII hex | characters | Explicit | HTTP, operations and storage validation | [`SUBJECT_ID_HEX_CHARS`](../src/core/subjects.rs#L9), [`validate_subject`](../src/core/subjects.rs#L36) |
| Subjects | Seed | Exactly `32` | bytes | Explicit | CSPRNG and authenticated payload validation; 64 hex characters in internal JSON | [`SUBJECT_SEED_BYTES`](../src/core/subjects.rs#L10), [`open_seed`](../src/core/subjects.rs#L137) |
| Subjects | Seed envelope | `2,048` ASCII characters, three standard Base64 segments | characters | Explicit | Bound before decoding; cipher-specific nonce, complete tag and exact AAD | [`SUBJECT_SEED_ENVELOPE_MAX_CHARS`](../src/core/subjects.rs#L11), [`validate_seed_envelope`](../src/core/subjects.rs#L50) |
| Tokenization | Subject mode | `none` or `stored` | enum | Profile-controlled | Signed policy; incompatible paths/bodies rejected, no fallback | [`SubjectMode`](../src/core/tokenization.rs#L24), [`validate_subject_mode`](../src/core/tokenization.rs#L177) |
| Storage | Subjects | No row-count maximum | rows | No dedicated limit | Database resources bound storage; no seed cache | [`StorageState`](../src/core/storage/mod.rs#L122) |

Profiles keep their existing 128-character AAD-safe bound. Token `subject` is
nullable only for legacy rows. Subject-aware requests retain all existing token
limits and the shared HTTP/batch limits. Subject deletion atomically purges the
seed and associated token rows. Subject-bound inserts verify the opened seed
generation under a database lock; stale writes are rejected, never downgraded
to legacy rows. Older orphan rows are not automatically cleaned up.

| Area | Aspect | Current limit | Unit | Kind | Enforcement | Source |
|---|---|---:|---|---|---|---|
| Storage | Encrypted key and properties envelopes | `32,768` | base64-envelope characters | Explicit | Every value is validated before write and after read | [`STORAGE_ENVELOPE_MAX_CHARS`](../src/core/config.rs#L40), [`validate_storage_envelope`](../src/core/storage/mod.rs#L333) |
| Storage | Encrypted token envelopes | `131,072` | base64-envelope characters | Explicit | Single and batch storage and token decrypt validate the complete envelope | [`STORAGE_TOKEN_ENVELOPE_MAX_CHARS`](../src/core/config.rs#L41), [`validate_storage_envelope`](../src/core/storage/mod.rs#L333) |
| Tokenization | Decode batch envelope budget | `5,242,880` (5 MiB) | stored UTF-8 bytes | Explicit | Incremental reads count every requested occurrence; excess returns `413` before decrypt or one-time consumption. Accepted results are complete; this is not a response-size or total-heap cap | [`TOKEN_DECODE_BATCH_MAX_ENVELOPE_BYTES`](../src/core/config.rs#L42), [`TokenBatchReadBudget`](../src/core/storage/mod.rs#L11) |
| Storage | KID and token hash ID | Exactly `64` | hex characters | Explicit | Storage validation requires the internal 256-bit hash encoding | [`validate_storage_kid`](../src/core/storage/mod.rs#L271), [`validate_token_hashid`](../src/core/storage/mod.rs#L295) |
| Storage | Index digest | At most `128` | hex characters | Explicit | Storage rejects non-hex or longer values | [`STORAGE_INDEX_DIGEST_MAX_CHARS`](../src/core/config.rs#L42), [`validate_index_digest`](../src/core/storage/mod.rs#L323) |
| Storage | Operational keys, tokens, and indexes | No row-count maximum | rows | No dedicated limit | Database capacity and operational resources are the bounds | [`StorageState`](../src/core/storage/mod.rs#L39) |
| Runtime | `keys reload` | No record-count or work-budget maximum; work is proportional to stored operational-key rows | rows / decryptions | No dedicated limit | Reload lists and validates/decrypts the complete key set | [`load_keys_db_state`](../src/ops/keys.rs#L769) |
| HTTP | List responses and stored collections | No pagination or global response-size maximum | items / bytes | No dedicated limit | Handlers serialize the complete selected collection | [`list_keys_from_state`](../src/ops/keys.rs#L375), [`list_endpoint`](../src/io/http/keys.rs#L132) |

Token profiles retain their configured maximum. To enable 16,384 characters,
set `max_plaintext_len` to `16384`, sign the configuration, and reload it.
The HTTP body limit of 2 MiB applies to the entire batch, not each item.

SQLite declarations use `VARCHAR(128)` and `VARCHAR(10240)`, but SQLite does
not enforce those declared lengths. Vectis' storage validators above are the
portable enforcement shared with PostgreSQL. See the
[SQLite schema](../src/db/sqlite_schema.sql) and
[PostgreSQL schema](../src/db/postgres_schema.sql).

## Audit

| Area | Aspect | Current limit | Unit | Kind | Enforcement | Source |
|---|---|---:|---|---|---|---|
| Audit | JSONL record or checkpoint | `16 * 1024 = 16,384` (16 KiB) | bytes | Explicit | Serialized records and verifier input are bounded | [`AUDIT_CHAIN_RECORD_MAX_BYTES`](../src/core/config.rs#L65), [`write_event`](../src/core/audit_chain.rs#L725), [`verify_file_with_verifier`](../src/core/audit_chain.rs#L304) |
| Audit | Event, outcome, actor, fingerprints, KIDs, action, reason, and request ID | `256` each | characters | Explicit | Audit fields are sanitized and truncated before canonicalization | [`AUDIT_CHAIN_REASON_MAX_CHARS`](../src/core/config.rs#L66), [`write_event`](../src/core/audit_chain.rs#L725) |
| Audit | Writer channel | `1,024` | commands | Explicit | The channel is bounded; record submission fails closed when unavailable or full, while barriers await capacity | [`AUDIT_CHAIN_CHANNEL_CAPACITY`](../src/core/config.rs#L67), [`AuditRuntime::start`](../src/core/audit_chain.rs#L439), [`AuditRuntime::record`](../src/core/audit_chain.rs#L485) |
| Audit | Normal group-commit drain | `256` | commands per group | Explicit | The writer stops non-shutdown draining at the bound | [`AUDIT_GROUP_COMMIT_MAX_COMMANDS`](../src/core/config.rs#L68), [`writer_loop_with_policy`](../src/core/audit_chain.rs#L624) |
| Audit | Signed checkpoint interval | `10,000` | event records | Explicit | A checkpoint becomes due at the event threshold and on orderly shutdown | [`AUDIT_CHECKPOINT_EVENT_COUNT`](../src/core/config.rs#L69), [`CheckpointPolicy::default`](../src/core/audit_chain.rs#L189) |

## Cryptographic Encoding Contracts

This section lists sizes that Vectis validates as interchange or storage
contracts. It intentionally omits primitive-internal parameters that callers do
not supply.

| Area | Aspect | Current limit | Unit | Kind | Enforcement | Source |
|---|---|---:|---|---|---|---|
| Keys | Operational KID, token hash ID, and API key | Exactly `32` encoded as `64` hex characters | bytes / hex characters | Explicit | Internal hash is `BLAKE2b(256)` | [`INTERNAL_KEYS_HASH`](../src/core/config.rs#L12), [`validate_hash_hex_field`](../src/core/validation.rs#L488) |
| Init | Unseal key | Exactly `32` encoded as `64` hex characters | bytes / hex characters | Explicit | Symmetric-key validator checks exact decoded size | [`validate_symmetric_key`](../src/core/validation.rs#L136), [`read_unseal_key`](../src/core/unseal.rs#L15) |
| Internal encrypted artifacts | AES-GCM nonce | Exactly `12` encoded as `24` hex characters in init artifacts | bytes / hex characters | Explicit | Init decoding validates the nonce against the internal cipher contract | [`INTERNAL_KEYS_NONCE_SIZE_BYTES`](../src/core/config.rs#L11), [`validate_init_encrypted_artifact_encoding`](../src/ops/init.rs#L191) |
| AEAD envelopes | Authentication tag contribution | At least `16` | ciphertext bytes | Explicit | Encrypted payloads shorter than a tag are rejected | [`validate_encrypted_payload`](../src/core/validation.rs#L154), [`decode_base64_standard_envelope`](../src/core/validation.rs#L250) |
| AEAD envelopes | Nonce | `12` for AES-GCM; `24` for ChaCha20Poly1305 | bytes | Explicit | Nonce length is selected by the declared cipher and checked exactly | [`symmetric_cipher`](../src/core/crypto.rs#L183), [`validate_encrypted_payload`](../src/core/validation.rs#L154) |
| Hashes, MACs, indexes, and commitments | Digest | `20`, `28`, `32`, `48`, or `64`, encoded as `40..=128` hex characters | bytes / hex characters | Explicit | Exact size follows the selected supported hash algorithm | [`hash_output_size_bytes`](../src/core/crypto.rs#L45), [`validate_hash_hex_field`](../src/core/validation.rs#L488) |
| Hybrid signatures | Payload serial | Exactly `32` encoded as `64` hex characters | bytes / hex characters | Explicit | Signing generates 32 random bytes and verification checks the expected hex length | [`PAYLOAD_SERIAL_RANDOM_BYTES`](../src/ops/sign.rs#L20), [`validate_signed_payload_fields`](../src/ops/sign.rs#L198) |
| Hybrid signatures | Compact sections | Exactly `4` non-empty base64url sections | sections | Explicit | Header, payload, EdDSA signature, and ML-DSA signature are parsed separately | [`COMPACT_SIGNATURE_SEGMENTS`](../src/ops/sign.rs#L22), [`split_compact_signature`](../src/ops/sign.rs#L353) |
| SLH-DSA signatures | Compact sections | Exactly `3` non-empty base64url sections | sections | Explicit | Header, payload, and SLH-DSA signature are parsed separately | [`split_compact_signature`](../src/ops/slh_dsa.rs#L503) |
| Commitments | Opening | Profile-selected `32..=64`, URL-safe base64 encoded | decoded bytes | Profile-controlled | Decoded opening must match the signed profile exactly | [`validate_commitment_opening_len`](../src/core/commitments.rs#L276), [`validate_opening`](../src/core/commitments.rs#L323) |
| Secret sharing | Set ID | Exactly `16`, URL-safe base64 encoded | decoded bytes | Explicit | Every share envelope validates the decoded set ID | [`SHARING_SET_ID_BYTES`](../src/core/sharing.rs#L17), [`validate_set_id`](../src/core/sharing.rs#L527) |
| Time attestation | Roughtime public key | Exactly `32`, standard-base64 encoded | decoded bytes | Explicit | Signed time configuration is decoded and checked before use | [`validate_effective_config`](../src/core/time_attestation.rs#L109) |
| HTTP | Request ID | Exactly `16` encoded as `32` hex characters | bytes / hex characters | Explicit | Middleware generates a fresh value | [`next_request_id`](../src/io/http/middleware.rs#L79) |

## Current Unbounded Surfaces

The following are current implementation facts, not vulnerability statements or
commitments to add limits:

- `token_len` has a minimum of 32 bytes but no explicit maximum.
- Emitted HTTP responses have no global size limit. Received peer/final-app
  successful response bodies and all CLI response bodies are capped at 2 MiB;
  this is not a total-heap cap, including transport buffers, decoded text and
  deserialized JSON, or a cap on formatted CLI output.
- Protected-message, MAC, and blind-index plaintext have no
  capability-specific maximum; their HTTP use is enclosed by the 2 MiB request
  limit.
- Local symmetric plaintext has the explicit `1,047,552` UTF-8 byte encode
  limit documented above, including subject-bound operations.
- Operational keys, tokens, indexes, routes, permissions, and profiles have no
  dedicated maximum element count.
- `keys reload` has no row or time budget and processes the stored operational
  key set with work proportional to its size.
- Generic AAD values have syntax validation but no independent character bound;
  their enclosing contract supplies the effective limit.
