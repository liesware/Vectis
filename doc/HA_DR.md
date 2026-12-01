# High Availability And Disaster Recovery

## Contents

[Purpose](#purpose) · [Offline Retirement And Purge](#offline-retirement-and-purge) · [Critical Recovery Set](#critical-recovery-set) · [High Availability Model](#high-availability-model) · [Disaster Recovery Model](#disaster-recovery-model) · [Failure Scenarios](#failure-scenarios) · [RPO And RTO](#rpo-and-rto) · [Operational Checks](#operational-checks)

## Purpose

This document explains how to keep Vectis available when something fails, and
how to recover it after data loss, corruption, or operator error.

For a hands-on walkthrough that backs up a node, destroys it, and restores it for
both SQLite and PostgreSQL, see the
[Backup And Recovery tutorial](tutorials/BackupRecovery.md). This document is the
reference behind that lab.

It does not replace [doc/Clustering.md](Clustering.md). Clustering explains the
multi-node model:

> Storage is shared. Runtime state is local. Reload is explicit.

HA/DR builds on that rule. PostgreSQL helps Vectis run across nodes, but
PostgreSQL alone is not a full HA or DR plan. Recovery also depends on matching
cryptographic material, signed config, operational secrets, and logs.

## Offline Retirement And Purge

Marking an operational key `destroyed` blocks its cryptographic use but does not
erase its stored material. `vectis keys drop <kid>` is a separate, destructive
maintenance action against the active database, not an HTTP operation.

Stop all nodes sharing that database, preserve any evidence and recovery copies
required by policy, then use database maintenance credentials and the matching
init/unseal material. Vectis shows the credential-free destination and requires
terminal confirmation with exactly `delete`; no automatic confirmation is
available. A mandatory writable audit file records, with offline attribution,
the purge start before any deletion, then either its failure or the committed
counts. No transaction or lock remains open during the prompt.

Before restarting any node, remove references to the KID from its signed
configuration and sign it. The purge does not alter configuration or invalidate
other nodes' caches. After restart, the deleted KID is absent from the database
and key inventory; no tombstone or former lifecycle error is preserved.

Do not blindly retry a reported COMMIT communication failure: inspect database
state first. An error saying the purge already committed means deletion succeeded
but subsequent audit persistence/checkpoint or output failed. A
`key.drop.started` audit event without a matching `key.drop.failed` or
`key.drop.completed` means the process stopped mid-purge: inspect database state
before any retry. Database and file audit cannot be committed atomically by this
command.

Backups, replicas outside the selected active database, WAL, recoverable pages,
exports and existing process memory are not securely erased. Restoring a recovery
set taken before the purge can restore both the key and its related data. Apply
the organization's independent retention and backup-destruction policy; this
command is not complete crypto-shredding.

## Critical Recovery Set

A useful Vectis recovery set includes:

- `init.json`;
- the unseal key or unseal provider state;
- `config.json`;
- `config_sign.json`;
- PostgreSQL `opskeys`, `tokens`, `subjects`, and `indexes`;
- API key distribution material;
- TLS certificate and key material when running in `prod`;
- audit logs if they are required for investigation or compliance.

These items must match. Vectis stores operational keys encrypted. A database
backup that cannot be decrypted is not useful recovery data.

The `subjects.seed` envelopes are essential recovery material. Without them,
subject-bound random and deterministic tokens, and externally stored FPE or symmetric ciphertexts, cannot
be recovered, even with the matching operational keys and signed configuration.

> A PostgreSQL backup without the matching init material is not a Vectis recovery backup.

Do not treat `config.json` alone as the policy source. The signed pair is the
unit: `config.json` plus `config_sign.json`.

## High Availability Model

SQLite is single-node storage for local development, tests, and small lab use.
It is not a real HA backend for Vectis.

PostgreSQL is the shared storage backend for multi-node deployments. A highly
available Vectis deployment needs:

- two or more Vectis nodes;
- matching init material available to every node;
- a load balancer in front of the nodes;
- PostgreSQL deployed with its own HA design;
- readiness checks wired into traffic routing;
- logs and audit records collected outside the pod or process.

Each Vectis node keeps its own in-memory state:

- loaded operational keys in `KeysDbState`;
- signed config state for routes, remote routes, and permissions;
- signed config state for FPE, random and deterministic tokenization, MAC,
  commitment, sharing, masking, and time attestation;
- local HTTP runtime state.

If one node creates or updates a key, PostgreSQL stores the durable row. Other
nodes do not immediately receive that change. They observe it after:

- startup;
- `POST /keys/reload`;
- a missing-key lazy-load;
- restart.

If config changes, each node must receive the new signed files and run
`POST /config/reload`, or restart with those files present.

`/healthz/ready` must fail when storage is unavailable or the audit writer is
unavailable. A node without either capability should not receive normal traffic.

The Helm chart follows this model: PostgreSQL only, `Deployment`, logs to
stdout by default, no embedded PostgreSQL, and no automatic schema management.

```mermaid
flowchart TB
    LB["Load balancer"] -->|only to ready nodes| N1["Vectis node 1<br/>local KeysDbState and config snapshot"]
    LB -->|only to ready nodes| N2["Vectis node 2<br/>local KeysDbState and config snapshot"]
    N1 --> PG[("Shared PostgreSQL<br/>own HA design")]
    N2 --> PG
    OP["Operator"] -->|matching init material and signed config| N1
    OP --> N2
```

### Operational Administration

Administrative concurrency is an operational constraint, not a guarantee
enforced by a distributed lock or revision ordering:

- Use one writer for each config/signature file pair, including manual edits,
  CLI commands, and automation. Review the diff before signing; do not edit
  during signing or publication. Atomic replacement does not prevent lost
  updates between concurrent editors.
- Keep edit, review, signing, publication, and reload in one coordinated rollout.
  Do not overlap config reloads on the same node. Finish distributing and
  reloading one revision on the intended nodes before publishing the next;
  concurrent reloads do not guarantee that the newest revision remains loaded.
- Coordinate lifecycle updates and key reloads sequentially across operators and
  automation. Wait for the update to complete, then reload other affected nodes
  and verify their lifecycle state before resuming dependent work. Do not overlap
  reloads with lifecycle updates on those nodes.

Storage CAS rejects stale lifecycle writes, but does not make cache publication
monotonic. Post-update blocking is guaranteed only for local sequential
operations without concurrent updates or reloads; this procedure does not cancel
in-flight work or provide automatic cross-node propagation. See
[the lifecycle implementation limits](Internal.md#key-flow).

## Disaster Recovery Model

### Audit Writer Unavailable

A persistent audit failure makes readiness return `503`. New audited requests
are rejected with the same status before executing, even when sent directly to
the node; this includes `/message` and authenticated `/metrics`. Public key reads
and startup/liveness probes remain available. Inspect operational logs, restore
the audit destination and preserve its evidence before restarting; the poisoned
writer does not recover automatically. Queue saturation alone does not poison
the writer permanently.

An operation admitted before the failure can still commit and then return `500`
when audit confirmation fails. In particular, a one-time token may be consumed
without the client receiving its plaintext. Do not infer rollback or retry
blindly. Check the operation's durable state where possible; no result-recovery
facility or atomic storage/audit commit is provided.

### Stalled Audit I/O

If an audit write or `fsync` stalls without returning an error, requests waiting
for persistence and audit shutdown can remain pending indefinitely. A live,
blocked writer does not automatically fail readiness: audit availability detects
known failures, not progress. The 30-second HTTP graceful-shutdown period does
not include the subsequent audit shutdown or guarantee a total process exit time.

Configure any required termination budget and escalation policy in the external
supervisor, allowing for normal audit drain and checkpoint persistence. A forced
termination can leave queued records unpersisted and the final checkpoint
unconfirmed; it does not undo committed storage changes. Even forced termination
may be delayed by uninterruptible operating-system I/O. Preserve available audit
evidence and inspect checkpoint coverage after recovery; do not assume a clean
shutdown or retry operations blindly. Vectis has no internal audit deadline, and
abandoning an async wait would not cancel the underlying native I/O.

### Recovery Order

Recovery is not just restoring PostgreSQL. Recovery means restoring a coherent
set of data and cryptographic state.

Recommended restore order:

1. Restore PostgreSQL, including the data in `opskeys`, `tokens`, `subjects`, and
   `indexes`.
2. Restore `init.json` and the matching unseal method.
3. Restore `config.json` and `config_sign.json`.
4. Restore TLS material and runtime secrets if used.
5. Start Vectis nodes.
6. Check `/healthz/ready`.
7. Run explicit reloads if needed: `POST /keys/reload` and `POST /config/reload`.
8. Validate keys, routes, permissions, and one complete message flow.

```mermaid
flowchart TD
    S1["Restore PostgreSQL: opskeys, tokens, subjects, indexes"] --> S2["Restore init.json and matching unseal"]
    S2 --> S3["Restore config.json and config_sign.json"]
    S3 --> S4["Restore TLS and runtime secrets, if used"]
    S4 --> S5["Start Vectis nodes"]
    S5 --> S6["Check /healthz/ready"]
    S6 --> S7["Explicit reloads: keys/reload and config/reload"]
    S7 --> S8["Validate keys, routes, permissions, one message flow"]
```

### One-Time Tokens After Restore

- **One-time token consumption is not rollback-resistant.**
  Transactional deletion prevents normal and concurrent reuse, but restoring an
  older database snapshot or reinserting an authentic historical token row can
  make a consumed token available again. Deployments requiring consumption
  guarantees across restore events need an external non-rollbackable ledger.

After restore, assume node-local memory may be stale until reload or restart.
Do not rely on old pods carrying correct state.

## Failure Scenarios

### Node Down

Expected behavior: the load balancer or orchestrator removes the failed node
and routes traffic to other ready nodes.

Recovery:

- restart or replace the node;
- confirm it can unseal;
- confirm `/healthz/ready`;
- confirm it loaded expected keys and config.

### PostgreSQL Down

Expected behavior: readiness fails and storage-backed operations fail.

Recovery:

- recover PostgreSQL through its own HA system;
- confirm Vectis readiness;
- run a key lookup or `/keys/reload` smoke check.

### PostgreSQL Restored

Expected behavior: nodes may have stale memory compared with restored storage.

Recovery:

- restart Vectis nodes, or explicitly run `POST /keys/reload` on each node;
- validate lifecycle state for sensitive keys;
- validate token decode for any tokenized fields that must be recoverable;
- run message and signing smoke tests.

### Config Invalid Or Suspicious Rollback

Expected behavior: startup fails if present config is invalid, and config reload
fails while keeping previous runtime state.

Recovery:

- inspect `config.json` and `config_sign.json`;
- re-sign only after confirming the config is intended;
- run `vectis config sign`;
- run `vectis config reload` on each node that should use it.

Vectis does not currently enforce config freshness or anti-rollback counters.
Operators must control signed config distribution.

### Unseal Key Lost

Expected behavior: Vectis cannot decrypt init material and cannot derive the
internal storage keys.

Recovery:

- restore the unseal key or provider state from backup;
- if no backup exists, stored operational keys are not recoverable.

Do not regenerate init material and expect old storage rows to decrypt.

### Init Material Lost

Expected behavior: PostgreSQL rows remain encrypted but unusable.

Recovery:

- restore matching `init.json` from backup;
- restore matching unseal key or provider state;
- validate startup and key loading.

### Storage Corrupt Or Key Not Decryptable

Expected behavior: a stored operational-key row that cannot be decrypted or
validated is omitted while the remaining valid rows are loaded. Startup and an
explicit key reload preserve this partial availability. Vectis identifies the
affected KID and cause in internal logs, records aggregate failures in
`vectis_key_load_failures_total{reason}`, and publishes the most recent omission
count in `vectis_keys_load_skipped`. An explicit partial reload emits
`key.reload.partial` and still returns `200` with the loaded keys. A signed config
that references an omitted KID can still make subsequent config validation or
startup fail closed.

Recovery:

- inspect storage health;
- restore from a known-good database backup;
- verify matching init material;
- reload keys and validate affected `kid` values.

### Audit Logs Lost

Expected behavior: audit-chain persistence failures fail closed at the HTTP
boundary. File persistence and stdout collection are different guarantees:
stdout delivery does not acknowledge durable storage by an external collector.
Loss after emission must be detected and handled by that collection system.

Recovery:

- recover from the external log system if available;
- document the gap;
- confirm current logging target and collector behavior.

When `VECTIS_LOG_TARGET=stdout`, audit events are mixed with operational logs in
the container stream. Retain both JSON record types, identified by
`version: "audit-chain-v1"` and `version: "audit-checkpoint-v1"`. Checkpoints are
needed for offline verification; retaining only ordinary chain records loses
that evidence.

## RPO And RTO

Vectis does not promise built-in RPO or RTO values. Those come from the
operational environment.

Suggested expectations:

- dev/lab: manual recovery, best effort, no HA expectation;
- controlled pilot: tested PostgreSQL backups, documented restore steps, signed
  config backups, and secret recovery procedure;
- production future: PostgreSQL HA, external secret management, tested restore,
  centralized logs, and regular recovery drills.

Vectis does not implement:

- backup management;
- PostgreSQL replication;
- leader election;
- quorum;
- node membership;
- config freshness counters;
- automatic cluster-wide reload;
- automatic audit log archival.

## Operational Checks

After startup, failover, restore, or planned maintenance, check:

```sh
vectis health ready
vectis keys list
vectis routes list
vectis remote-routes list
vectis permissions list
```

If using HTTP directly:

```sh
curl -sS http://127.0.0.1:3000/healthz/ready
curl -sS -H "X-API-Key: $VECTIS_APIKEY" http://127.0.0.1:3000/metrics
```

For functional smoke tests, validate:

- `GET /pub/{kid}` for a known loaded key;
- `POST /sign/{kid}`;
- `POST /sign/verification`;
- `POST /symmetric/encrypt/{kid}`;
- `POST /symmetric/decrypt`;
- one remote message send through a configured `remote_routes` entry.

If the smoke test fails after restore, do not assume the database is the only
problem. Check init material, unseal state, signed config, lifecycle state,
remote routes, and final app reachability.
