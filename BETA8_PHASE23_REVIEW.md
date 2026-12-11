# Beta.8 Phase 2.3 — Emergency administrator and privileged recovery review

Base: deployed ac04925ce01b8712ac8f6730d24739ebe7751d34. Review branch only.
No live account, key, database or Railway operation is performed during development.

## Security boundary
- Keep existing one-time owner claim and browser moderator promotion semantics. No web endpoint grants administrator authority or resets another administrator's credentials.
- Operator-only interactive SSH command, restricted to UID/GID 10001, authorised private staging volume /data, storage preflight and explicit operator confirmation. The operator already has access to the database filesystem; this is a constrained and auditable maintenance path, not a protection against a compromised host.
- Requires a fresh independent standalone account snapshot under /data/recovery-privileged-* with strict metadata, SHA-256, SQLite integrity and comparison of protected account/authentication and content records under the same database write lock. Independently export and AES-256 encrypt the snapshot and test it first. Confirmation is an operator attestation, not remote verification of the local encrypted archive.
- Exactly two active administrators maximum for this workflow; existing owner and distinct active member candidate must prove their own current passwords. Before key provisioning only, both policy switches must be off and all MFA tables empty. After key provisioning, both accounts must already have enrolled MFA and supply fresh factors. Member enrolment would need its own approval in that case.
- Revoke both parties' sessions and pending proofs when authority or a password changes. Existing MFA enrolment is retained. Do not use either administrator as a routine shared account.
- Peer-assisted password recovery requires the peer's password and fresh MFA, plus the target's fresh MFA/recovery code. It does not remove MFA, grant email-only recovery, generate recovery codes or reset a password when the target has lost all factors. No operation consumes the final unused recovery code.
- No administrator demotion, suspension, removal, or web role modification is permitted, including suspended administrator records; existing self-service deletion remains blocked for privileged and suspended accounts. Administrative lifecycle beyond two accounts is not supported here.
- SQLite write transaction serialises mutation. Identity denials roll back the mutation and consumed factors before fixed audit event is recorded. A durable global five-denial/15-minute budget constrains this operator path. Success records actor, action, target and timestamp in the existing audit table; denied identity names are marked claimed. No passwords, MFA secrets, recovery codes, arbitrary reasons or exception details are recorded. Preflight refusals and throttled attempts are not written to the DB. Existing audit storage is not tamper-proof against a host/database operator.
- All existing MFA key, historical, retention and startup safeguards unchanged. No schema migration.

## Deployment and recovery gates
1. Review CI and actual diffs; do not deploy without explicit approval.
2. Rehearse in a disconnected synthetic environment, including loss-of-password with retained factor, invalid proofs, replay, and recovery with a mismatched key. Verify backup restoration separately without replacing live files.
3. Before any live operation, verify the staging account inventory, obtain separate explicit approval, create and externally verify a fresh backup of the current account DB, and verify both historical snapshots remain intact. Do not retire backups. Existing automatic regular backup retention is unchanged.
4. After a separately approved source deployment, create the candidate account using the normal UI only after separate approval; keep a unique password in a separate secure store. Confirm both identities and prepare a fresh independent snapshot. No plaintext credentials in command arguments, terminal history, chat or screenshots.
5. After separate approval, run the restricted command interactively using the verified backup path and hash. Reauthenticate both accounts, verify expected role count, audit, data preservation and independent encrypted backup. Do not set up a second administrator by directly modifying live SQL.
6. Provision the shared Fernet key separately, retain encrypted offline copies, enrol and test both administrators individually. Mandatory privileged MFA remains off until both are enrolled and recoverable, and member enrolment has been considered.
7. Recovery must be rehearsed with synthetic accounts first, not by deliberately losing the primary administrator password. If both passwords or all factors are lost, or the shared key is lost, stop: this workflow deliberately provides no MFA bypass. Restore matching database/key only under a separately approved disaster recovery procedure, recognising that database restoration may discard later data.

## Verification
Tests use synthetic accounts and ephemeral SQLite only. Full regression in both credential modes, Alpine runtime, dependency/container scan and ownership checks remain required. No claim of live acceptance or actual Railway image verification.
