# Agentum — Shared Responsibility Matrix

This document explains where Agentum's platform ends and your compliance
program begins, for five major frameworks: NIST 800-53, HIPAA §164.312,
PCI-DSS v4.0, SOC 2 Trust Services Criteria, and GDPR.

> The authoritative source is [`shared-responsibility-matrix.yaml`](./shared-responsibility-matrix.yaml).
> The tables below are a rendered view. If the two diverge, the YAML wins.
> Validate the YAML with:
>
> ```bash
> python3 -c "import json,yaml,jsonschema; \
>   jsonschema.validate( \
>     yaml.safe_load(open('docs/compliance/shared-responsibility-matrix.yaml')), \
>     json.load(open('docs/compliance/schema.json')) \
>   )"
> ```

## How to read this document

Every control row names one of three `responsible_party` values:

| Party      | Meaning |
|------------|---------|
| `agentum`  | Agentum's codebase/runtime fully satisfies the control. The customer does not need to configure anything. |
| `customer` | Agentum provides no technical capability for this control. The customer must satisfy it through their own program. |
| `shared`   | Agentum ships the technical substrate. The customer must configure it, operate it, and produce evidence. |

Most controls are `shared` — a mature platform offers primitives; compliance is a program the customer runs on top of them.

## Coverage summary

| Framework        | Controls documented | Mostly agentum | Mostly shared | Customer only |
|------------------|---------------------|----------------|---------------|---------------|
| NIST 800-53      | 24 (AU-*, AC-*, IA-*, SC-*) | 6 | 18 | 0 |
| HIPAA §164.312   | 11                          | 3 | 8  | 0 |
| PCI-DSS v4.0     | 15 (Req 3, 7, 8, 10, 12)    | 2 | 11 | 2 |
| SOC 2            | 12 (CC6, CC7, CC8)          | 0 | 10 | 2 |
| GDPR             | 12 (Art 5, 17, 25, 30, 32, 33, 35) | 0 | 9 | 3 |
| **Total**        | **74**                      | 11 | 56 | 7 |

---

## NIST 800-53 (24)

| Control | Description | Party |
|---------|-------------|-------|
| `NIST-AU-2`  | Audit Events | **shared** |
| `NIST-AU-3`  | Content of Audit Records | **agentum** |
| `NIST-AU-4`  | Audit Storage Capacity | **shared** |
| `NIST-AU-5`  | Response to Audit Logging Process Failures | **shared** |
| `NIST-AU-6`  | Audit Review, Analysis, and Reporting | **shared** |
| `NIST-AU-8`  | Time Stamps | **shared** |
| `NIST-AU-9`  | Protection of Audit Information | **shared** |
| `NIST-AU-10` | Non-Repudiation | **agentum** |
| `NIST-AU-11` | Audit Record Retention | **shared** |
| `NIST-AU-12` | Audit Generation | **agentum** |
| `NIST-AC-2`  | Account Management | **shared** |
| `NIST-AC-3`  | Access Enforcement | **agentum** |
| `NIST-AC-5`  | Separation of Duties | **shared** |
| `NIST-AC-6`  | Least Privilege | **shared** |
| `NIST-AC-7`  | Unsuccessful Logon Attempts | **shared** |
| `NIST-AC-12` | Session Termination | **agentum** |
| `NIST-IA-2`  | Identification and Authentication (Organizational Users) | **shared** |
| `NIST-IA-5`  | Authenticator Management | **shared** |
| `NIST-IA-8`  | Identification and Authentication (Non-Organizational Users) | **shared** |
| `NIST-SC-7`  | Boundary Protection | **shared** |
| `NIST-SC-8`  | Transmission Confidentiality and Integrity | **shared** |
| `NIST-SC-12` | Cryptographic Key Establishment and Management | **shared** |
| `NIST-SC-13` | Cryptographic Protection | **agentum** |
| `NIST-SC-28` | Protection of Information at Rest | **shared** |

## HIPAA §164.312 (11)

| Control | Description | Party |
|---------|-------------|-------|
| `HIPAA-164.312(a)(1)`     | Access Control | **shared** |
| `HIPAA-164.312(a)(2)(i)`  | Unique User Identification | **shared** |
| `HIPAA-164.312(a)(2)(iii)`| Automatic Logoff | **shared** |
| `HIPAA-164.312(a)(2)(iv)` | Encryption and Decryption | **shared** |
| `HIPAA-164.312(b)`        | Audit Controls | **shared** |
| `HIPAA-164.312(c)(1)`     | Integrity | **agentum** |
| `HIPAA-164.312(c)(2)`     | Mechanism to Authenticate ePHI | **agentum** |
| `HIPAA-164.312(d)`        | Person or Entity Authentication | **shared** |
| `HIPAA-164.312(e)(1)`     | Transmission Security | **shared** |
| `HIPAA-164.312(e)(2)(i)`  | Integrity Controls (Transmission) | **agentum** |
| `HIPAA-164.312(e)(2)(ii)` | Encryption (Transmission) | **shared** |

## PCI-DSS v4.0 (15)

| Control | Description | Party |
|---------|-------------|-------|
| `PCI-DSS-3.3`   | Sensitive Authentication Data is not stored after authorization | **shared** |
| `PCI-DSS-3.5`   | Primary Account Number (PAN) is secured wherever it is stored | **shared** |
| `PCI-DSS-3.6`   | Cryptographic keys used to protect stored account data are secured | **shared** |
| `PCI-DSS-3.7`   | Key-management processes and procedures | **shared** |
| `PCI-DSS-7.2`   | Access to system components and data is defined and assigned | **shared** |
| `PCI-DSS-7.3`   | Access is managed via an access control system | **agentum** |
| `PCI-DSS-8.2`   | User identification and related accounts are strictly managed | **shared** |
| `PCI-DSS-8.3`   | Strong authentication for users and administrators | **shared** |
| `PCI-DSS-8.4`   | Multi-factor authentication (MFA) is implemented | **customer** |
| `PCI-DSS-10.2`  | Audit logs support detection of anomalies and suspicious activity | **shared** |
| `PCI-DSS-10.3`  | Audit logs are protected from destruction and unauthorized modifications | **agentum** |
| `PCI-DSS-10.4`  | Audit logs are reviewed to identify anomalies | **shared** |
| `PCI-DSS-10.5`  | Audit log history is retained and available for analysis | **shared** |
| `PCI-DSS-10.7`  | Failures of critical security control systems are detected and responded to | **shared** |
| `PCI-DSS-12.10` | Suspected and confirmed security incidents are responded to | **customer** |

## SOC 2 TSC (12)

| Control | Description | Party |
|---------|-------------|-------|
| `SOC2-CC6.1` | Logical access security | **shared** |
| `SOC2-CC6.2` | New user registration and authorisation | **shared** |
| `SOC2-CC6.3` | Modification and removal of access | **shared** |
| `SOC2-CC6.6` | Protection from external threats | **shared** |
| `SOC2-CC6.7` | Restriction of information transmission | **shared** |
| `SOC2-CC6.8` | Prevention of unauthorized or malicious software | **shared** |
| `SOC2-CC7.1` | Detection of configuration changes / new vulnerabilities | **shared** |
| `SOC2-CC7.2` | Monitoring system components for anomalies | **shared** |
| `SOC2-CC7.3` | Evaluation of security events | **customer** |
| `SOC2-CC7.4` | Incident response | **shared** |
| `SOC2-CC7.5` | Recovery from security incidents | **customer** |
| `SOC2-CC8.1` | Change management | **shared** |

## GDPR (12)

| Control | Description | Party |
|---------|-------------|-------|
| `GDPR-Art5-1a` | Lawfulness, fairness, and transparency | **customer** |
| `GDPR-Art5-1b` | Purpose limitation | **shared** |
| `GDPR-Art5-1c` | Data minimisation | **shared** |
| `GDPR-Art5-1e` | Storage limitation | **shared** |
| `GDPR-Art5-1f` | Integrity and confidentiality | **shared** |
| `GDPR-Art5-2`  | Accountability | **shared** |
| `GDPR-Art17`   | Right to erasure | **shared** |
| `GDPR-Art25`   | Data protection by design and by default | **shared** |
| `GDPR-Art30`   | Records of processing activities | **shared** |
| `GDPR-Art32`   | Security of processing | **shared** |
| `GDPR-Art33`   | Notification of a personal data breach | **customer** |
| `GDPR-Art35`   | Data Protection Impact Assessment | **customer** |

---

## Customer responsibilities — consolidated

Every `shared` and `customer` control above surfaces one or more customer-side actions. The most common are:

- **Configure a compliance profile per tenant.** Set `compliance_profile` to `hipaa`, `pci_dss`, `gdpr`, `fedramp`, `standard`, or `minimal` via `PUT /admin/tenant-settings/:tenant_id`. The profile drives masking floors, retention floors, and required audit fields.
- **Select a tenant IdP and enforce MFA there.** Agentum re-verifies end-user JWTs against the tenant's JWKS but does not issue or manage MFA credentials.
- **Rotate credentials on schedule.** Admin keys via `POST /admin/api-keys/:id/rotate`; per-tenant audit DEK + HMAC salt via `POST /admin/tenant-audit-keys/:tenant_id/rotate`.
- **Deploy with TLS in front of the API port.** Agentum's rustls-backed MCP/MITM ports terminate TLS for agent-facing traffic, but operator + dashboard traffic on :7071 expects an external reverse proxy (Nginx/Caddy/ALB) for production TLS.
- **Use a KMS-backed root key.** The root AES-256-GCM encryptor is loaded from `agentum.yaml` or the configured vault backend (AWS Secrets Manager / HashiCorp Vault / Azure Key Vault). Never store it in plaintext git or `.env` in production.
- **Subscribe to audit events.** Either query `GET /api/v1/audit` directly or configure a tenant webhook (`POST /admin/webhooks`) pointing at the customer's SIEM.
- **Run the orphan access reviewer.** `agentum-lifecycle` identifies agents whose owners have been deprovisioned; schedule it and act on its output.
- **Tamper-check on schedule.** Call `GET /api/v1/audit/verify?from=&to=` daily (or more frequently for HIPAA/PCI tenants); alert on `valid: false`.
- **Run `require_policy_proposal` for dual-control tenants.** Forces every policy change through the proposal queue, enforcing two-operator review for separation-of-duties.

## Agentum's platform responsibilities — consolidated

The Agentum platform commits to providing:

- Default-deny Cedar authorisation on every agent action, with a declarative DSL that compiles to Cedar and forbid-first rule ordering.
- Canonical audit schema (`AuditEvent`) emitted from every admin route + gateway decision, with structural fields for user binding, resource, outcome, and rule ID.
- Three-stage audit pipeline (PII scan → per-tenant masking → integrity-chained store write) running on every event.
- Per-tenant HMAC salt + DEK hierarchy with rotation endpoint and monotonic `dek_version`.
- Append-only audit store with SHA-256 Merkle-root commitments; tamper detection via `GET /audit/verify` returning the exact break point.
- Multi-replica revocation fanout (PG `LISTEN/NOTIFY` primary, Redis pubsub fallback, 100 ms poller backstop) with sub-second propagation lag exposed via `agentum_revocation_lag_seconds`.
- Kill-switch + credential rotator + orphan reviewer + HITL approval gate + proposal/approval workflow as out-of-the-box operational safety primitives.

## Next steps

- **For regulated customers:** work through [`docs/sdk/onboarding-patterns.md`](../sdk/onboarding-patterns.md) to pick a deployment pattern; enable the matching `compliance_profile`; run the cross-walk above against your control framework's audit.
- **For auditors:** every `evidence_location` in [`shared-responsibility-matrix.yaml`](./shared-responsibility-matrix.yaml) points into the codebase. Clone the repo at the tag the tenant is running; each cited file will be present at that revision.
- **For the Agentum team:** when landing a new control-relevant capability, add or update the row in [`shared-responsibility-matrix.yaml`](./shared-responsibility-matrix.yaml), re-validate with the command at the top of this doc, and regenerate this table.

## Related documents

- [`docs/sdk/onboarding-patterns.md`](../sdk/onboarding-patterns.md) — deployment patterns + agent-vs-user-vs-resource guide.
- `SDK_AGENT_ONBOARDING_PLAN.md` §2.5 — detailed plan for the compliance & data-protection phase.
- `crates/agentum-compliance/src/profiles.rs` — canonical source of the compliance profile catalog.
- `crates/agentum-audit/src/pipeline.rs` — three-stage masking pipeline.
- `crates/agentum-audit/src/integrity.rs` — hash-chain + Merkle-root integrity engine.
