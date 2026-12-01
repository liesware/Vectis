# CLI

## Contents

[Purpose](#purpose) · [Command Groups](#command-groups) · [Offline Key Purge](#offline-key-purge) · [Output](#output) · [SLH-DSA Artifact Signing](#slh-dsa-artifact-signing) · [Environment](#environment) · [Local Bootstrap Commands](#local-bootstrap-commands) · [Audit Verification](#audit-verification) · [HTTP Client Commands](#http-client-commands) · [Authentication](#authentication) · [Input Validation](#input-validation) · [Failure Model](#failure-model) · [What The CLI Does Not Do](#what-the-cli-does-not-do)

## Purpose

Configuration-derived failures use `VARIABLE (source): reason`, including
failures that occur after parsing. Sources are `process`, `env_file line N`, or
`default`. CLI transport errors identify `VECTIS_API_URL` without printing the
URL, userinfo or response-reader details; a required missing credential identifies
`VECTIS_APIKEY` and its source. Intentional successful path output and offline
purge confirmation destinations remain available. See [ENV](ENV.md#resolution-order).

The HTTP client does not follow redirects, including within the same origin.
Set `VECTIS_API_URL` to the final API destination; a `3xx` response is an error.

All HTTP response bodies, including error responses, have an inclusive 2 MiB
limit using `INTERNAL_HTTP_MAX_SIZE`. Oversized bodies previously accepted now
fail without partial output, including chunked responses. The limit counts
received body bytes before text decoding, not total heap or formatted output.
The server may already have executed the operation; this error does not imply
rollback and must not trigger blind retries.

Vectis is an API-first service. Applications integrate with Vectis through its
HTTP API. The CLI exists for local bootstrap and gives administrators a
first-party way to configure, inspect, validate, and exercise a Vectis node
without requiring hand-written `curl` requests or something like that . It is not the
primary integration interface for application data workflows.

The Vectis CLI has two jobs:

1. local bootstrap and offline maintenance outside the HTTP service;
2. HTTP client work against a running Vectis service.

It is not a daemon manager, database migrator, secret manager, Kubernetes
operator, or cluster coordinator.

The CLI keeps the same rule as the rest of Vectis: do one thing, expose plain
interfaces, and stay easy to inspect.

## Command Groups

### Local Bootstrap And Administration

- `vectis version`
- `vectis init`
- `vectis apikey create`
- `vectis audit verify`
- `vectis keys drop <kid>` (offline, destructive maintenance)
- `vectis slh-dsa create|sign|verify`
- `vectis config init|validate|sign|list`
- `vectis config routes|remote-routes|permissions`
- `vectis config fpe|token|token-deterministic|mac|masking|commitment|sharing|time`

Config edit commands modify the local signed-config source. They do not apply
changes to a running node until the config is signed and reloaded. Remote-route
editing may fetch peer public keys from the configured remote Vectis node.

### Offline Key Purge

The mandatory audit must be a regular file, not a symlink, FIFO or socket. An
unsafe or unavailable destination aborts before deletion. The command opens the
file once, acquires its lock after confirmation and gives the writer a duplicate
of that same descriptor; it does not reopen the path. The original descriptor
remains alive through audit shutdown. Renaming or replacing the directory entry
therefore cannot redirect writes to a different target. Trusted parent-directory
symlinks remain supported; this is not filesystem confinement or protection
against unlink. Existing audit symlinks must be replaced with regular files.

`vectis keys drop <kid> [--output yaml|json]` connects directly to the configured
SQLite or PostgreSQL database. It does not contact the HTTP API or require an API
key, signed configuration, profiles, or server TLS settings. It requires the
existing init/unseal material to authenticate the selected key and its properties.
The key must already be `destroyed`; that lifecycle state alone remains a logical
block and does not purge data.

Stop **every node** using the database before running the command. This is an
operator precondition, not a cluster-wide check performed by Vectis. Remove the
KID's references from signed configurations and sign them before restarting; the
command never edits or signs configuration automatically.

The database destination, KID, scope and confirmation prompt appear on stderr.
Both stdin and stderr must be terminals; stdout may be redirected for YAML/JSON.
`VECTIS_LOG_TARGET=file` is mandatory, and the audit file must be writable and
exclusively lockable. There is no `--yes`, `--force`, `--confirm` or piped-input
confirmation. Type exactly `delete` followed by Enter; spaces and capitalization
changes are rejected. The read is bounded to eight bytes including LF/CRLF.
Empty input, EOF or Ctrl-C during confirmation cancel with a nonzero exit status
and no database deletion. No transaction or lock is held while prompting.

After confirmation the transaction checks the originally authenticated key and
properties again and explicitly deletes that KID's tokens, subjects, indexes and
one key record. Success returns `kid` and `deleted` counts for `opskeys`, `tokens`,
`subjects` and `indexes`, using the existing output formats. A concurrent change
or an error before COMMIT prevents the purge; there are no automatic retries.

A communication error during COMMIT reports an **unknown outcome**: check the
database before retrying. If commit succeeds but audit persistence, the closing
checkpoint or result output fails, the command returns an error stating that the
purge **already committed**. Ctrl-C cancellation is guaranteed only at the prompt;
after confirmation the command states that interrupts are ignored until the purge
finishes. On PostgreSQL, the purge transaction waits at most 5 seconds for row
locks; a lock held by a node that is still running aborts it before COMMIT with
nothing deleted. Database and external audit log writes are not atomic together.

All purge audit events use actor `offline` (not an authenticated API actor):

- `key.drop.started` is persisted before any deletion and names the KID and
  database destination; if it cannot be persisted, nothing is deleted.
- `key.drop.failed` records the public error, including an unknown outcome
  after COMMIT.
- `key.drop.completed` records the deletion counts.

A `key.drop.started` without a matching `failed` or `completed` event means the
process stopped mid-purge: check the database before retrying.

This is removal from the active database, not secure physical erasure. Backups,
WAL, recoverable pages, exported files and memory in other processes remain.
There is no tombstone: after restart, the KID is absent rather than returning its
old lifecycle `403`. Restoring an earlier backup can restore the purged records.

### Runtime Commands

- `vectis health`
- `vectis test`
- `vectis keys`
- `vectis lifecycle`
- `vectis routes`
- `vectis remote-routes`
- `vectis permissions`
- `vectis config reload`
- `vectis pub`

These commands, together with the Data Protection and Messaging And Evidence
groups below, call the HTTP API: they require a running node and
`VECTIS_API_URL`. Some change live node state rather than only reading it —
`vectis keys create` / `keys reload`, `vectis lifecycle`, and `vectis config
reload` mutate keys, key lifecycle, or the loaded config.

### Data Protection

- `vectis symmetric`
- `vectis fpe`
- `vectis token`
- `vectis token deterministic`
- `vectis subject`
- `vectis mac`
- `vectis index`
- `vectis mask`
- `vectis commit`
- `vectis shares`

### Messaging And Evidence

- `vectis sign`
- `vectis message`
- `vectis time`

The CLI exposes single-operation workflows and random/deterministic token
encode/decode batches. FPE, MAC, index, masking and commitment batch operations
remain HTTP API-only; there are no symmetric or sharing batch endpoints.

Time attestation is a protected runtime command:

```sh
vectis time attest
vectis config time get
vectis config time set --max-clock-skew-ms 1000
vectis config time clear
```

`provider` is an operational provider name; v1 supports `cloudflare`. `time
attest` calls the live NTS and Roughtime sources and requires the global
`time-attest` permission. The config commands only edit signed overrides; sign
and reload them through the normal config workflow.

Use built-in help for exact syntax:

```sh
vectis help
vectis help keys
vectis help message
```

## Output

Most CLI commands return YAML by default.

Use JSON when another program needs stable JSON:

```sh
vectis keys list --output json
vectis health ready --output json
```

`vectis init` is the exception. It prints shell-style values because those values
are usually copied into files, environment, or secret managers.

### `vectis version`

Reports build metadata, protocol version, supported crypto profiles and the
implemented capability families, without contacting a server:

```sh
vectis version
vectis version --output json
```

The capability inventory includes `symmetric-encryption`,
`deterministic-tokenization`, `subject-keys` and `time-attestation`. It describes
the compiled implementation, not the current client's grants, configured
profiles, or availability of external time sources. `internal-encryption` is no
longer advertised; local encryption uses the `symmetric` command family.

## SLH-DSA Artifact Signing

`vectis slh-dsa` is a local, offline artifact-signing command. `create` and
`sign` require encrypted init material and unseal input; `verify` uses only the
public key file and never contacts the service. It uses fixed
`SLH-DSA-SHAKE-256s` with randomized signatures and signs a SHA-3(512) hash of
the input file incrementally.

`--input` accepts any regular file: JSON, CSV, PDF, an archive, or binary
content. Vectis does not parse or interpret the artifact; it computes
SHA-3(512) over its exact bytes and signs that hash. `settlement.json` below is
only an example filename, not a required schema or file type.

```sh
vectis slh-dsa create --out signing
vectis slh-dsa sign --key signing-slh-dsa.enc --input settlement.json --out settlement.json.sig
vectis slh-dsa verify --key signing-slh-dsa.pub --input settlement.json --signature settlement.json.sig
```

The public key file is the verification trust root. Preserve or distribute it
through an independent trusted channel; replacing an artifact, signature, and
public key together defeats local provenance checking.

## Environment

The CLI reads process environment variables first, then `.env`, then built-in
defaults.

Common HTTP client variables:

- `VECTIS_API_URL`: API base URL, default `http://127.0.0.1:3000`.
- `VECTIS_APIKEY`: client API key sent as `X-API-Key`.
- `VECTIS_TIMEOUT_SECONDS`: request timeout, default `30`.
- `VECTIS_TLS_SKIP_VERIFY`: disables outbound TLS verification for HTTPS
  clients.

Common local bootstrap variables:

- `VECTIS_INIT_KEYS_FILE`: encrypted init key material, default `init.json`.
- `VECTIS_INIT_PUBLIC_KEYS_FILE`: public init verification keys, default `init_pub.json`.
- `VECTIS_UNSEAL_KEY`: unseal key from process environment.
- `VECTIS_UNSEAL_KEY_FILE`: file containing the unseal key, default
  `.unseal_key`. The file must have `0600` permissions.
- `VECTIS_CONFIG_PATH`: signed config source file, default `config.json`.
- `VECTIS_CONFIG_SIGN_PATH`: signature file, default `config_sign.json`.

`VECTIS_UNSEAL_KEY` is intentionally not read from `.env`.

Current unseal providers are:

1. `env`: `VECTIS_UNSEAL_KEY`;
2. `file`: `VECTIS_UNSEAL_KEY_FILE`;
3. `prompt`: hidden terminal prompt.

There is no configurable unseal provider selector yet.

## Local Bootstrap Commands

## Audit Verification

Verify a local hash-chained audit JSONL export and its hybrid-signed checkpoints
without contacting the service:

```sh
vectis audit verify --file logs/audit.log
vectis audit verify --file logs/audit.log --output json
```

The verifier loads `init_pub.json` through `VECTIS_INIT_PUBLIC_KEYS_FILE`, then
checks JSON canonicalization, record hashes, sequence continuity, and every
hybrid-signed checkpoint. It does not load `init.json` or require an unseal key.
A result reports the latest verified checkpoint for each chain. Preserve the
public verification file and checkpoints in an independent collector to detect
complete log replacement or truncation beyond the latest checkpoint.

`valid` means that canonical records, hash-chain continuity, and every checkpoint
present verified successfully. It does not mean that every record is covered by
a checkpoint. Records after the latest checkpoint form an unsigned tail: their
structure is verified, but their authenticity is not established by the
checkpoint signatures. Review the reported checkpoint coverage when the audit
export is used as security evidence.

### `vectis init`

Creates encrypted init key material plus public init verification keys and prints:

- `VECTIS_INIT_KEYS_FILE`
- `VECTIS_INIT_PUBLIC_KEYS_FILE`
- `VECTIS_UNSEAL_KEY`
- `VECTIS_APIKEY`
- `VECTIS_APIKEY_HASH`

If either configured init key file already exists, `init` refuses to overwrite
them. There is no force flag. Delete both files manually if reinitialization is really
intended.

Example:

```sh
vectis init
```

Recover a missing public verification file without generating new keys:

```sh
vectis init pub
```

This command decrypts and validates `VECTIS_INIT_KEYS_FILE`, so it requires the
normal unseal flow. It writes only a missing `VECTIS_INIT_PUBLIC_KEYS_FILE` and
never overwrites an existing one.

### `vectis apikey create`

Creates another API key pair from existing init material. It prints:

- `VECTIS_APIKEY`
- `VECTIS_APIKEY_HASH`

It does not write `.env`, config files, init material, or storage.

Examples:

```sh
vectis apikey create
vectis apikey create --output json
```

### `vectis config init`

Creates the initial `VECTIS_CONFIG_PATH` skeleton.

It writes:

```json
{
  "version": "v1",
  "routes": [],
  "remote_routes": [],
  "permissions": [],
  "fpe_profiles": [],
  "tokenization_profiles": [],
  "mac_profiles": [],
  "masking_profiles": [],
  "commitment_profiles": [],
  "sharing_profiles": []
}
```

It refuses to overwrite an existing file. There is no force option. Delete the
file manually to start over.

Example:

```sh
vectis config init
```

The skeleton omits `deterministic_tokenization_profiles` and `time_attestation`.
Add deterministic profiles with their local editor; time attestation uses
compiled defaults unless signed overrides are configured.

### `vectis config validate`

Validates `VECTIS_CONFIG_PATH` against the local node. It opens encrypted init
material using the normal unseal resolution, connects to configured SQLite or
PostgreSQL storage, loads operational keys and checks profile derivations and
KID bindings. It does not require a running HTTP server or make an HTTP call.

```sh
vectis config validate
vectis config validate --output json
```

Unavailable storage, invalid init/unseal material, invalid profile fields or
references to unavailable operational keys cause a nonzero exit code. Validation
does not write a signature or reload the service. This is different from the
structural validation using placeholder keys performed by local editors before
writing an edit.

### `vectis config sign`

Signs `VECTIS_CONFIG_PATH` using the init keys and writes
`VECTIS_CONFIG_SIGN_PATH`.

The config file must already exist. Sign performs the same local-node validation
as `config validate`, requiring init/unseal material, storage and compatible
operational keys, before signing. The CLI does not render YAML to JSON here.

Example:

```sh
vectis config sign
```

### `vectis config list`

Reads and prints `VECTIS_CONFIG_PATH`.

Example:

```sh
vectis config list
```

### `vectis config routes`

Edits the local `routes` section in `VECTIS_CONFIG_PATH`. The lookup key is
`name`. Names must be unique.

```sh
vectis config routes list
vectis config routes add --name clinical-app-a --kid <kid> --final-app-addr 127.0.0.1:3999 --final-app-path /message
vectis config routes get clinical-app-a
vectis config routes update clinical-app-a --final-app-path /clinical/message
vectis config routes delete clinical-app-a
```

### `vectis config remote-routes`

Edits the local `remote_routes` section in `VECTIS_CONFIG_PATH`. The lookup key
is `name`. Names must be unique.

`add` fetches public keys from the peer:

```text
{scheme}://{remote_addr}/pub/{remote_kid}
```

The scheme comes from `VECTIS_MODE`: `dev` uses `http`, `prod` uses `https`.

```sh
vectis config remote-routes list
vectis config remote-routes add --name clinic-b --remote-kid <kid> --remote-addr vectis-b.example.com:443 --allowed-local-kid <local-kid> --status active
vectis config remote-routes add --name clinic-b --remote-kid <kid> --remote-addr vectis-b.example.com:443 --allowed-local-kid "*" --status active
vectis config remote-routes get clinic-b
vectis config remote-routes update clinic-b --status disabled
vectis config remote-routes delete clinic-b
```

Quote `"*"` when using wildcard `allowed_local_kids`; otherwise shells such as
`zsh` and `bash` may expand it to filenames in the current directory.

If `remote_kid` or `remote_addr` changes through `update`, the CLI re-fetches
`public_keys` from the peer. Updating `status` or `allowed_local_kids` does not
fetch keys.

### `vectis config permissions`

Edits the local `permissions` section in `VECTIS_CONFIG_PATH`. The lookup key is
`client`. Clients must be unique.

```sh
vectis config permissions list
vectis config permissions add --client clinic-app --apikey-hash <hex> --status active
vectis config permissions get clinic-app
vectis config permissions update clinic-app --status disabled
vectis config permissions grant clinic-app --kid <kid> --action message
vectis config permissions revoke clinic-app --kid <kid> --action message
vectis config permissions delete clinic-app
```

Permission editing is a two-step flow:

```sh
vectis config permissions add --client "Acme App" --apikey-hash <hex> --status active
vectis config permissions grant "Acme App" --kid "*" --action admin
```

Grant time attestation as a global action, then sign and reload the config:

```sh
vectis config permissions grant "clock-monitor" --kid "*" --action time-attest
vectis config sign
vectis config reload
vectis time attest
```

`add` and `update` manage the client record and `apikey_hash`. `grant` and
`revoke` only manage `kid`/`action` grants. Quote `"*"` when granting wildcard
permissions so the shell does not expand it.

### `vectis config fpe`

Edits the local `fpe_profiles` section in `VECTIS_CONFIG_PATH`. The lookup key
is `name`. Names must be unique.

`--subject-mode none|stored` selects general or per-subject keys. None is the
default and omitted in canonical serialization. For stored FPE, first create a
subject with a stored tokenization profile for the same KID, then reuse its ID.
The creator's original profile and compatible wrapping keys must remain in signed
config. Authentication is independent of subject mode.

```sh
vectis config fpe add --name patient-id-subject-v1 --kid <kid> --alphabet-preset num --preserve-characters '-' --authenticated true --subject-mode stored --min-len 6 --max-len 32 --tweak-aad 'tenant=acme;field=patient_id;version=1'
```

`--authenticated true|false` enables optional authentication in the signed
profile. Omission on update preserves the policy; invalid values fail before
writing. False is omitted in canonical serialization. Adopt true through a new
profile, then sign and reload; existing ciphertexts are not migrated.

```sh
vectis config fpe add --name patient-id-auth-v1 --kid <kid> --alphabet-preset num --preserve-characters '-' --authenticated true --min-len 6 --max-len 32 --tweak-aad 'tenant=acme;field=patient_id;version=1'
```

```sh
vectis config fpe list
vectis config fpe add --name patient-id-decimal-v1 --kid <kid> --alphabet 0123456789 --min-len 6 --max-len 32 --tweak-aad 'tenant=acme;field=patient_id;version=1'
vectis config fpe get patient-id-decimal-v1
vectis config fpe update patient-id-decimal-v1 --max-len 40
vectis config fpe delete patient-id-decimal-v1
vectis config fpe add --name patient-id-formatted-v1 --kid <kid> --alphabet-preset num --preserve-characters '-' --min-len 6 --max-len 32 --tweak-aad 'tenant=acme;field=patient_id;version=1'
vectis config fpe add --name label-formatted-v1 --kid <kid> --alphabet-preset alphanum --letter-case mixed --preserve-characters '- ' --min-len 6 --max-len 32 --tweak-aad 'tenant=acme;field=label;version=1'
```

Exactly one of `--alphabet` and `--alphabet-preset` is required on add. Presets
must use `--alphabet-preset`: `--alphabet num` literally selects `n`, `u`, `m`,
not digits. That custom alphabet is valid with `--min-len 13`; `--alphabet alpha`
and `--alphabet alphanum` contain duplicate characters and fail with a preset hint.
No keyword is reserved or converted in valid custom alphabets. Presets
are `num`, `alpha`, `alphanum`; alpha/alphanum require `--letter-case`
`uppercase|lowercase|mixed`, while num/custom prohibit it. On update, an explicit
selector replaces the previous selector. Compatible alpha/alphanum updates may
inherit case; custom/num remove inherited case but reject an explicit case flag.
`--preserve-characters ''` clears the policy while retaining the explicit field.
Up to 32 distinct Unicode characters are allowed, without controls or alphabet
overlap. Total length includes separators, but only variable characters count
toward the minimum million-value domain.
For num with minimum six and preserved `-`, `001-234` is accepted, while
`001-23` meets total length but fails the domain check: only five symbols are
encrypted. This validation is per value. Inputs and formatting are not normalized.
They are authenticated only when the signed profile enables `authenticated: true`;
legacy profiles do not authenticate them. Use a new profile to adopt another format; requests still
select only the profile. Invalid edits leave configuration unchanged.

`fpe_version` defaults to `fpe-ff1-2025`; that is the only accepted version in
this release. `min_len` must be at least `6`, and `max_len` must be greater than
or equal to `min_len`. `tweak_aad` must use `key=value;key=value` labels such as
`tenant=acme;field=patient_id;version=1` and is limited to 128 characters. The
CLI validates the KID shape but does not check whether
the KID is loaded in a running server. That check happens when Vectis loads the
signed config.

### `vectis config token`

Edits the local `tokenization_profiles` section in `VECTIS_CONFIG_PATH`. The
lookup key is `name`. Names must be unique.

```sh
vectis config token list
vectis config token add --name patient-id-token-v1 --kid <kid> --token-prefix tok_patient --token-len 32 --max-plaintext-len 1024 --one-time false
vectis config token get patient-id-token-v1
vectis config token update patient-id-token-v1 --max-plaintext-len 512
vectis config token delete patient-id-token-v1
```

Vectis uses the fixed internal tokenization scheme `token-random-v1`.
`max_plaintext_len` accepts 1 through 16,384 Unicode characters. Existing
profiles retain their maximum; sign and reload config after increasing it.
`token_len` is the number of random bytes before base64url encoding and must be
at least `32`. `token_prefix` is a visible prefix, is limited to 16 characters,
and cannot contain whitespace, control characters, `;`, or `=`. The CLI
requires `--one-time true|false`; when true, a successful token decode consumes
the token. This policy is evaluated from the currently loaded signed profile.
The CLI
validates field shape but does not check whether the KID is loaded in a running
server. That check happens when Vectis loads the signed config.

### `vectis config token-deterministic`

Edits `deterministic_tokenization_profiles` in `VECTIS_CONFIG_PATH`, using the
unique profile `name`. These profiles select fixed AES-256-SIV without storing
tokens. The signed `context` uses ordered `key=value` labels, with a maximum of
128 Unicode characters. Plaintext bounds count Unicode scalar values and must
satisfy `1 <= min <= max <= 16384`.

Configure separate profiles for operations without a subject and with a subject:

```sh
vectis config token-deterministic list
vectis config token-deterministic add --name customer-email-v1 --kid <kid> --context 'tenant=acme;field=email;version=1' --min-plaintext-len 1 --max-plaintext-len 16384
vectis config token-deterministic add --name customer-email-subject-v1 --kid <kid> --context 'tenant=acme;field=email;version=1' --min-plaintext-len 1 --max-plaintext-len 16384 --subject-mode stored
vectis config token-deterministic get customer-email-subject-v1
vectis config token-deterministic update customer-email-subject-v1 --max-plaintext-len 8192
vectis config sign
vectis config reload
```

Add requires `--name`, `--kid`, `--context`, `--min-plaintext-len` and
`--max-plaintext-len`. `--subject-mode none|stored` is optional: `none` is the
default and omitted from config, while `stored` requires an existing subject
seed for each runtime operation. Stored refers to the seed, not token storage.
None profiles prohibit subject; requests cannot override this policy.

Update preserves omitted fields. An explicit `--subject-mode none` removes
the field; `--subject-mode stored` writes it explicitly. Invalid modes, duplicate
flags and invalid edits fail before writing. The editor checks field constraints;
sign/validate also check the local node and real operational keys.

`vectis config token-deterministic delete <name>` removes the profile, not
individual tokens. Retain profiles while their tokens must remain recoverable.
Changing mode does not change HKDF or AAD, but a profile cannot accept both
modalities simultaneously. Existing profiles without the field remain `none`;
previously issued subject tokens require marking their same profile `stored`,
signing and reloading. No automatic conversion is performed.

See [runtime examples](#vectis-token-deterministic) for single/batch requests.

### `vectis config mac`

Edits the local `mac_profiles` section in `VECTIS_CONFIG_PATH`. The lookup key
is `name`. Names must be unique.

```sh
vectis config mac list
vectis config mac add --name pan-blind-index-v1 --kid <kid> --context 'tenant=mx;field=pan;purpose=blind-index;version=1'
vectis config mac get pan-blind-index-v1
vectis config mac update pan-blind-index-v1 --context 'tenant=mx;field=pan;purpose=blind-index;version=2'
vectis config mac delete pan-blind-index-v1
```

`context` must use `key=value;key=value` labels, is limited to 128 characters,
and comes only from signed config. The CLI validates field shape but does not
check whether the KID is loaded in a running server. That check happens when
Vectis loads the signed config.

### `vectis config commitment`

Edits the local `commitment_profiles` section in `VECTIS_CONFIG_PATH`. The
lookup key is `name`. Names must be unique.

```sh
vectis config commitment list
vectis config commitment add --name pan-commitment-v1 --kid <kid> --context 'tenant=mx;field=pan;purpose=commitment;version=1' --max-plaintext-len 128 --opening-len 32
vectis config commitment get pan-commitment-v1
vectis config commitment update pan-commitment-v1 --opening-len 64
vectis config commitment delete pan-commitment-v1
```

`context` must use `key=value;key=value` labels and is limited to 128
characters. `max_plaintext_len` must be between 1 and 1024, and `opening_len`
must be between 32 and 64 bytes. The CLI validates field shape but does not
check whether the KID is loaded in a running server. That check happens when
Vectis loads the signed config.

### `vectis config sharing`

Edits stateless Shamir `sharing_profiles` in `VECTIS_CONFIG_PATH`.

```sh
vectis config sharing add --name customer-secret-3of5-v1 --kid <kid> --threshold 3 --shares 5 --max-secret-len 4096 --context 'tenant=acme;purpose=customer-secret-sharing;version=1'
vectis config sharing list
```

Names and context are signed and AAD-safe. `threshold` must be at least 2 and
no greater than `shares`; `shares` is capped at 32.

### `vectis config masking`

Edits the local `masking_profiles` section in `VECTIS_CONFIG_PATH`. The lookup
key is `name`. Names must be unique.

```sh
vectis config masking list
vectis config masking add --name pan-display-v1 --kid <kid> --visible-first 0 --visible-last 4 --mask-char '*' --min-len 12 --max-len 19
vectis config masking get pan-display-v1
vectis config masking update pan-display-v1 --visible-first 6
vectis config masking delete pan-display-v1
```

`mask_char` must be exactly one non-control character. `visible_first` plus
`visible_last` must be less than `min_len`. Masking is display-only; it does not
encrypt, tokenize, or persist data.

Section `list` commands print only the local array from `config.json`. Runtime
commands such as `vectis routes list` read the server's loaded state instead.

Config edit commands write `config.json` only. They do not sign or reload. Run:

```sh
vectis config init
vectis config sign
vectis config reload
```

Use a single writer for each config/signature file pair, including CLI commands,
manual edits, and automation. Review the config diff before signing, and do not
edit while signing or publishing it. Atomic file replacement prevents partial
writes; it does not merge concurrent edits or detect lost updates. Complete
publication and reload of one revision before starting the next. See
[operational administration](HA_DR.md#operational-administration).

## HTTP Client Commands

These commands call a running Vectis server.

### `vectis serve`

Starts the HTTP service. Before serving, it decrypts and validates
`VECTIS_INIT_KEYS_FILE`.

Example:

```sh
vectis serve
```

### `vectis health`

Calls public health endpoints.

```sh
vectis health startup
vectis health live
vectis health ready
```

### `vectis test`

Calls protected self-test endpoints.

```sh
vectis test init
vectis test <kid>
```

### `vectis keys`

Creates, lists, inspects, or reloads operational keys through HTTP. The separate
`keys drop` subcommand performs [offline purge](#offline-key-purge).

```sh
vectis keys create --tag payments --profile hybrid-high-assurance-v1
vectis keys list
vectis keys properties
vectis keys properties <kid>
vectis keys reload
```

`keys list` is public and lists keys loaded in this node's memory.

`keys reload` is explicit. It reloads local key state from storage into the node.
It is not a cluster-wide operation.

Coordinate lifecycle changes and key reloads sequentially across operators and
automation; do not overlap them on the affected nodes. Storage CAS does not
guarantee monotonic cache publication. See
[operational administration](HA_DR.md#operational-administration).

Reload is resilient per key: valid keys remain available when another stored row
cannot be decrypted or validated. The command still succeeds and prints the keys
that were loaded. Operators must use the node logs, the `key.reload.partial`
audit event, and the `vectis_keys_load_skipped` and
`vectis_key_load_failures_total` metrics to detect and investigate omissions.

`keys create` only exposes `--tag` and `--profile`. It does not expose every
HTTP field on purpose. Profile selection is the supported CLI path.

### `vectis lifecycle`

Updates encrypted lifecycle metadata for an operational key.

```sh
vectis lifecycle <kid> --status disabled --reason maintenance
vectis lifecycle <kid> --status active --reason restored
```

Allowed statuses:

- `active`
- `disabled`
- `retired`
- `compromised`
- `destroyed`

`--reason` is required and limited to 128 characters.

### `vectis routes`

Lists final app routes currently loaded in memory.

```sh
vectis routes list
```

Use `vectis config reload` to reload the signed config for this node.

### `vectis remote-routes`

Lists remote Vectis routes currently loaded in memory.

```sh
vectis remote-routes list
```

Use `vectis config reload` to reload the signed config for this node.

### `vectis permissions`

Lists effective active API key permissions currently loaded in memory. It does
not print `apikey_hash`.

```sh
vectis permissions list
```

### `vectis config reload`

Calls `POST /config/reload` on the running server.

```sh
vectis config reload
```

Reload is per-node. It is not cluster-wide. If `config.json` has changes that are not covered by `config_sign.json`, the server keeps the previous signed config and returns a warning telling you to run `vectis config sign` first.

Do not overlap config reloads on the same node or publish another revision while
the current rollout is incomplete. Concurrent reloads have no newest-revision-wins
guarantee; operators must coordinate publication, signing, and reloads.

### `vectis pub`

Fetches public key material for a local operational key.

```sh
vectis pub <kid>
```

### `vectis sign`

Creates or verifies hybrid timestamp signatures.

```sh
vectis sign <kid> --file sign-request.json
vectis sign <kid> --json '{"message_hash":{"alg":"SHA-256","hex":"<64 hex chars>"}}'
vectis sign verify --file token.json
```

`vectis sign <kid>` returns `{ "kid": "...", "signature": "..." }`.
That same JSON can be passed unchanged to `vectis sign verify`; the compact
signature has four unpadded Base64URL segments.

### `vectis message`

Sends, receives, or decrypts protected messages.

```sh
vectis message send <sender_kid> --file send-message.json
vectis message receive --file envelope.json
vectis message decrypt --file encrypted-message.json
```

### `vectis symmetric`

Use `--subject <id>` only for encrypt to reuse an existing subject for the same
KID. Decrypt receives the complete envelope, including subject, in JSON/file:

```sh
vectis symmetric encrypt <kid> --subject <subject> --json '{"plaintext":"synthetic data"}'
vectis symmetric encrypt <kid> --subject <subject> --file plaintext.json
vectis symmetric decrypt --file subject-envelope.json
```

Only `symmetric` permission is required. The seed's original signed tokenization
profile must remain available. Deletion blocks future decrypt; recreation does
not recover old ciphertexts. No fallback, ciphertext storage or batch commands
are introduced. Calls without subject preserve legacy behavior.

Data Protection: encrypt or decrypt local data with the per-KID `symmetric`
permission. `message` does not grant these operations. Encrypt requires an active
key; decrypt permits active or retired keys. Both require `VECTIS_APIKEY`.

```sh
vectis symmetric encrypt <kid> --json '{"plaintext":"synthetic data"}'
vectis symmetric encrypt <kid> --file plaintext.json
vectis symmetric decrypt --file envelope.json
```

Small JSON inputs can be passed directly with `--json`, but files are easier to
read and audit.

### `vectis fpe`

Stored profiles use the existing subject ID for encrypt and include it in decrypt
JSON/file. None profiles prohibit subjects. No token permission is required;
FPE permissions and lifecycle are unchanged. Batch subject operations are HTTP
only; one top-level subject covers the complete batch.

```sh
vectis fpe encrypt <kid> --subject <subject> --json '{"ref":"reg1","profile":"patient-id-subject-v1","plaintext":"001-234"}'
vectis fpe decrypt --file subject-fpe-envelope.json
```

Decrypt JSON contains `kid`, `profile`, `subject`, `ciphertext`, `ref` and `tag`
when authenticated. There is no decrypt subject flag or fallback to general keys.
Deletion of the shared seed blocks future tokens and FPE; in-flight requests and
backups can retain access. Ciphertexts outside Vectis are not deleted. Recreating
the ID gives a new seed: authenticated recovery fails; unauthenticated recovery
may produce plausible incorrect data.

Authenticated encrypt returns a separate 64-character lowercase hex `tag`.
Include it in the existing decrypt JSON or file input; there is no tag flag.
Legacy outputs omit tag and legacy decrypt forbids supplying it. `ref` is not
authenticated and may change. No request can override the signed policy.

```sh
vectis fpe decrypt --json '{"ref":"reg1","kid":"<kid>","profile":"patient-id-auth-v1","ciphertext":"<ciphertext>","tag":"<tag returned by encrypt>"}'
```

Authentication failures return `400` with `fpe authentication failed` and no
plaintext. It does not prevent replay or hide deterministic equality. Tags count
toward existing HTTP size limits; no budgets are raised.

Calls local format-preserving encryption endpoints. FPE profiles are not
defined in the request; they are loaded from signed `config.json`.

```sh
vectis fpe encrypt <kid> --json '{"ref":"reg1","profile":"patient-id-decimal-v1","plaintext":"123456"}'
vectis fpe decrypt --json '{"ref":"reg1","kid":"<kid>","profile":"patient-id-decimal-v1","ciphertext":"839201"}'
```

`encrypt` requires `fpe-encrypt` permission for the KID and an `active` key.
`decrypt` requires `fpe-decrypt` permission and allows `active` or `retired`
keys. The CLI does not print or accept `fpe_version`; that value is part of the
signed profile. `ref` is a required client correlation value and is echoed in
the response.

### `vectis token deterministic`

Uses AES-256-SIV for deterministic authenticated tokens without per-token
storage. Configure the two signed profiles shown in
[the local editor section](#vectis-config-token-deterministic), sign and reload
before these examples. `customer-email-v1` uses `none`;
`customer-email-subject-v1` uses `stored`.

Encode requires `token-deterministic-encode` and an active KID. Decode requires
`token-deterministic-decode` and permits active or retired keys. Random token
grants do not grant these operations. Subjects must already exist under the same
KID; see [subject commands](#vectis-subject). Using a seed does not require token
or subject-create permissions in addition to the deterministic operation grant.

All commands accept exactly one of `--json` or `--file`, and support
`--output json|yaml`. Replace `<kid>`, `<subject>` and token placeholders with
actual values. The identifiers and token fragments below are illustrative,
not executable cryptographic vectors.

#### Single Without Subject

```sh
vectis token deterministic encode <kid> --json '{"ref":"e1","profile":"customer-email-v1","plaintext":"synthetic data"}' --output json
```

Successful output:

```json
{
  "ref": "e1",
  "kid": "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
  "profile": "customer-email-v1",
  "token": "<context-none>.<siv-one>"
}
```

Decode sends KID in JSON, not as a positional argument. Use the complete token
returned by encode:

```sh
vectis token deterministic decode --json '{"ref":"d1","kid":"<kid>","profile":"customer-email-v1","token":"<token-returned-by-encode>"}' --output json
```

The output contains `ref`, `kid`, `profile` and `plaintext: "synthetic data"`.
Neither request nor response contains subject for a `none` profile.

#### Single With Subject

`encode.json`:

```json
{
  "ref": "subject-e1",
  "profile": "customer-email-subject-v1",
  "plaintext": "synthetic data"
}
```

```sh
vectis token deterministic encode <kid> --subject <subject> --file encode.json --output json
```

Successful output:

```json
{
  "ref": "subject-e1",
  "kid": "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
  "profile": "customer-email-subject-v1",
  "subject": "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",
  "token": "<context-subject>.<siv-one>"
}
```

`decode.json`, using that returned token and subject:

```json
{
  "ref": "subject-d1",
  "kid": "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
  "profile": "customer-email-subject-v1",
  "subject": "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",
  "token": "<context-subject>.<siv-one>"
}
```

```sh
vectis token deterministic decode --file decode.json --output json
```

Decode returns `ref`, `kid`, `profile`, `subject` and the exact plaintext.
There is no decode `--subject` flag: subject belongs in JSON.

#### Batch With Subject

`batch.json`:

```json
{
  "profile": "customer-email-subject-v1",
  "items": [
    {"ref":"b1","plaintext":"synthetic data"},
    {"ref":"b2","plaintext":"second value"}
  ]
}
```

```sh
vectis token deterministic encode-batch <kid> --subject <subject> --file batch.json --output json
```

Successful output:

```json
{
  "kid": "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
  "profile": "customer-email-subject-v1",
  "subject": "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",
  "items": [
    {"ref":"b1","token":"<context-subject>.<siv-one>"},
    {"ref":"b2","token":"<context-subject>.<siv-two>"}
  ]
}
```

`decode-batch.json`, using the complete tokens from that response:

```json
{
  "kid": "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
  "profile": "customer-email-subject-v1",
  "subject": "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",
  "items": [
    {"ref":"b1","token":"<context-subject>.<siv-one>"},
    {"ref":"b2","token":"<context-subject>.<siv-two>"}
  ]
}
```

```sh
vectis token deterministic decode-batch --file decode-batch.json --output json
```

The result retains KID/profile/subject and ordered items with `ref` and
`plaintext`. To use batch without subject, select `customer-email-v1` in both
input files, omit `--subject` on encode-batch and omit subject from decode JSON;
use tokens returned by that unscoped encode, not the subject-bound examples.

#### Policy and Failures

Stored profiles require subject; none profiles prohibit it. The runtime CLI
selects the route and the server enforces the signed policy. Null or malformed
subjects, incompatible modes, malformed tokens and authentication failures cause
nonzero exit codes; a required but missing seed returns HTTP `404`. There is no
fallback to unscoped keys.

Batches contain 1..128 unique refs and return no partial items on failure.
There is no metadata, one-time consumption or deterministic token delete.
The same plaintext under the same KID/profile/context and subject generation
produces the same token regardless of `ref`, revealing equality. Deleting a
subject blocks subsequent seed opens across all dependent capabilities, but does
not erase external tokens or cancel operations already holding keys. See
[API](API.md#deterministic-tokenization) for limits, errors and compatibility.

### `vectis token`

Calls local reversible tokenization endpoints. Tokenization profiles are not
defined in the request; they are loaded from signed `config.json`.

```sh
vectis token encode <kid> --json '{"ref":"reg1","profile":"patient-id-token-v1","plaintext":"123456","metadata":{}}'
vectis token decode --json '{"ref":"reg1","kid":"<kid>","profile":"patient-id-token-v1","token":"tok_patient_..."}'
vectis token delete --file token-delete.json
vectis token encode-batch <kid> --file token-encode-batch.json
vectis token decode-batch --file token-decode-batch.json
```

`encode` requires `token-encode` permission for the KID and an `active` key.
`decode` requires `token-decode` permission and allows `active` or `retired`
keys. Metadata is optional, must be a JSON object when present, and its compact
serialized JSON representation must be at most 128 characters. `ref` is a
required client correlation value and is echoed in the response.

`delete` requires its independent `token-delete` permission and is not restricted
by lifecycle. The operational key must still be loadable and the signed profile
available and authorized for that KID. It returns `{ref, deleted: true}` only
after commit. An absent, consumed or already deleted token returns `404`.
It does not decrypt the token payload, but `subject_mode=stored` requires opening
a valid subject seed to derive the token lookup key. There is no batch delete
command.

For `subject_mode=stored`, use `--subject <subject>` on `encode` or
`encode-batch` to select the subject endpoint. Include `subject` in the JSON
body for `decode`, `decode-batch` and `delete`. The flag is not accepted for
those body-based commands. No subject is inferred from the signed profile.
All JSON commands accept exactly one of `--json` or `--file` and support
`--output json|yaml` without changing request bodies.

### `vectis subject`

Calls the stored subject-key endpoints using `VECTIS_APIKEY`:

```sh
vectis subject create <kid> --json '{"profile":"patient-subject-v1","subject_name":"synthetic-user"}' --output json
vectis token encode <kid> --subject <subject> --file token-encode.json
vectis token encode-batch <kid> --subject <subject> --file token-encode-batch.json
vectis subject delete <kid> <subject>
```

`create` requires `subject-create`, an active KID and a signed `stored` profile;
it displays the API's `201` response containing `kid`, `profile` and `subject`.
Creating the same subject again returns `200` with the same identifiers, without
replacing its seed. This allows recovery after a lost create response.
`delete` requires `subject-delete` but does not load the operational key, resolve
a profile or decrypt the seed, unlike subject-bound token delete. Success is
`204`, exit code zero and empty stdout, including with `--output json|yaml`;
a second deletion returns `404` and a nonzero exit code. Subject identifiers
must be exactly 64 lowercase ASCII hexadecimal characters. Deleting a subject
prevents subsequent
recovery of its tokens and physically deletes their rows in the same transaction.
It does not require an additional `token-delete` grant. Subject-bound encode
fails with `404` if deletion wins before storage insert, or `409` if the seed
generation changed during the operation; no tokens are inserted on failure.

### `vectis mac`

Calls local MAC create/verify endpoints. MAC profiles are not defined in the
request; they are loaded from signed `config.json`.

```sh
vectis mac create <kid> --json '{"ref":"reg1","profile":"pan-blind-index-v1","plaintext":"4111111111111111"}'
vectis mac verify --json '{"ref":"reg1","kid":"<kid>","profile":"pan-blind-index-v1","plaintext":"4111111111111111","digest":"<hex>"}'
```

`create` requires `mac-create` permission for the KID and an `active` key.
`verify` requires `mac-verify` permission for the body KID and allows `active` or `retired`
keys. The response reports the resolved MAC algorithm and digest.

### `vectis index`

Calls local blind index create/verify endpoints. Blind indexes reuse signed
`mac_profiles`; manage those profiles with `vectis config mac`.

```sh
vectis index create <kid> --json '{"ref":"reg1","profile":"pan-index-v1","plaintext":"4111111111111111"}'
vectis index verify --json '{"ref":"reg1","kid":"<kid>","profile":"pan-index-v1","plaintext":"4111111111111111"}'
```

`create` requires `index-create` permission for the KID and an `active` key.
`verify` requires `index-verify` permission for the body KID and allows
`active` or `retired` keys. `/mac` computes a deterministic digest; `/index`
computes the same style of digest and persists membership for later verify.

### `vectis commit`

Calls local cryptographic commitment create/verify endpoints. Commitment
profiles are loaded from signed `config.json`.

```sh
vectis commit create <kid> --json '{"ref":"reg1","profile":"pan-commitment-v1","plaintext":"4111111111111111"}'
vectis commit verify --json '{"ref":"reg1","kid":"<kid>","profile":"pan-commitment-v1","plaintext":"4111111111111111","opening":"<base64url>","commitment":"<hex>"}'
```

`create` requires `commit-create` permission for the KID and an `active` key.
`verify` requires `commit-verify` permission for the body KID and allows
`active` or `retired` keys. Create returns a random `opening`, so the same
plaintext can produce different commitments.

### `vectis shares`

Splits or combines authenticated stateless `vectis-sss-v1` shares.

```sh
vectis shares split <kid> --json '{"profile":"customer-secret-3of5-v1","plaintext":"secret-value"}'
vectis shares combine --json '{"kid":"<kid>","profile":"customer-secret-3of5-v1","shares":["vectis-sss-v1.<share>"]}'
```

Split requires `share-split` and an active KID. Combine requires
`share-combine`, accepts active or retired KIDs, and reconstructs only after
authenticating a compatible threshold-sized share set.

### `vectis mask`

Calls the local masking endpoint. Masking profiles are loaded from signed
`config.json`.

```sh
vectis mask <kid> --json '{"ref":"row1","profile":"pan-display-v1","plaintext":"4111111111111111"}'
```

Requires `mask` permission for the KID and allows `active` or `retired` keys.

## Authentication

Protected HTTP commands send:

```text
X-API-Key: <VECTIS_APIKEY>
```

The server verifies that value against `VECTIS_APIKEY_HASH` or against active
clients loaded from signed config permissions.

Do not put API keys in command history when avoidable. Prefer environment,
files with restricted permissions, or a secret manager.

## Input Validation

The CLI validates inputs before sending HTTP requests when it can:

- KIDs must be hex and match the internal KID length.
- `--profile` must be one of the supported crypto profiles.
- lifecycle status must be one of the supported lifecycle values.
- lifecycle `--reason` must be non-empty, free of control characters, and at
  most 128 characters.
- JSON input must be a JSON object.
- `--file` must point to a readable UTF-8 file.
- `VECTIS_API_URL` must be an HTTP or HTTPS URL.

The server validates again. CLI validation is convenience, not a trust boundary.

## Failure Model

Dispatcher commands resolve help and `--output` once before logging; offline
`keys drop` also validates its KID and argument count at that stage. Recognized
help takes priority over invalid output options, including for `keys drop`, and
never enters purge execution or requires a terminal. Help-like option values
and `--` retain their existing interpretation. Logging configuration is still
validated before showing help. Prepared syntax errors and purge terminal/logging
preconditions can fail before log files are created; bootstrap errors retain
their existing human/JSON formatting. Local root commands keep their own parsers.

Typical failures:

- missing or invalid `VECTIS_APIKEY`;
- server not running;
- wrong `VECTIS_API_URL`;
- TLS verification failure;
- invalid JSON input;
- denied permissions;
- key not loaded or not found;
- storage unavailable;
- invalid signed config.

HTTP errors are returned as sanitized public errors. Operational details belong
in server logs and audit logs.

A known audit writer failure causes audited HTTP commands to return `503` before
execution. Investigate the server audit destination before restarting it.
Requests already admitted may instead return `500` after producing effects;
one-time tokens can be consumed without returning their plaintext. Do not assume
rollback or retry blindly: the CLI does not recover lost results or make storage
and audit writes atomic. See [HA/DR](HA_DR.md#audit-writer-unavailable).

## What The CLI Does Not Do

The CLI does not:

- apply database migrations;
- create PostgreSQL tables;
- manage PostgreSQL HA;
- distribute config across cluster nodes;
- manage Kubernetes resources;
- rotate secrets automatically;
- replace `curl`, `jq`, shell scripts, or deployment tooling.

It is a bootstrap/offline maintenance tool and an HTTP client, not a cluster
coordinator.
