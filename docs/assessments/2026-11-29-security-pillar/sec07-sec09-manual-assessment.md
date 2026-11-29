# DepGuard Sentinel — Manual Security Assessment (SEC07–SEC09)

**Assessment type:** Interim, manual, evidence-based review\
**Workload baseline:** `Jareth92/depguard-sentinel-agentcore` at commit `c8201cd3a07c6d40e8418101f95a65559e87e2ba`\
**Documentation source:** AWS Well-Architected Framework Security pillar TOC and individual SEC07–SEC09 BP pages supplied by the user (download snapshot dated 2026-11-29).\
**Scope:** 11 Best Practices across SEC07–SEC09.\
**Status:** Draft; not an official AWS Well-Architected Tool or Antigravity skill result.

## Method and status definitions

This assessment compares AWS's BP desired outcomes with evidence in the versioned repository and dated workload observations recorded in its documents. Repository evidence does not prove the absence of controls in AWS or external operational systems. AWS's inherent BP risk label is not a finding-severity rating.

- **IMPLEMENTED:** sufficient inspected evidence supports the relevant desired outcome for the current workload scope.
- **PARTIALLY_IMPLEMENTED:** meaningful elements exist, but material outcome elements or coverage remain incomplete.
- **NOT_IMPLEMENTED:** inspected evidence explicitly shows the required capability/control is absent from the current workload design.
- **NOT_DEMONSTRATED:** available evidence is insufficient to establish implementation or absence.

No finding severity or maturity score is assigned in this draft.

## Executive summary

| Question | BPs | Implemented | Partially implemented | Not implemented | Not demonstrated |
|---|---:|---:|---:|---:|---:|
| SEC07 — Data classification | 4 | 0 | 3 | 0 | 1 |
| SEC08 — Protecting data at rest | 4 | 0 | 0 | 0 | 4 |
| SEC09 — Protecting data in transit | 3 | 0 | 1 | 0 | 2 |
| **Total** | **11** | **0** | **4** | **0** | **7** |

## SEC07 — Data classification

### SEC07-BP01 — Understand your data classification scheme

**Status: PARTIALLY_IMPLEMENTED**\
**AWS BP risk label: High**

**AWS intent:** document workload data types and sensitivity levels, including handling rules for access, storage, encryption, retention, and destruction; ensure owners know where sensitive data resides and can audit the controls.

**Evidence reviewed:** `docs/sec07-bp04-data-lifecycle-evidence.md` records a provisional classification model: Public, Internal, Confidential, and Restricted. `depguard/data_classification.py` implements pattern outcomes for selected credential material (`RESTRICTED`) and email addresses (`CONFIDENTIAL`); no-match is `UNCLASSIFIED`, not `PUBLIC`. `docs/sec07-bp03-data-classification-evidence.md` documents that the classifier returns classification codes/categories/counts without returning matched values.

**Gaps/limitations:** the lifecycle evidence explicitly says the scheme is provisional and is not an owner-approved organizational policy. A complete workload data inventory with data owners, locations, handling requirements by class, retention/deletion mapping, and auditable control mapping was not demonstrated.

**Assessment rationale:** a classification vocabulary and a working local mapping mechanism exist, but the organizational scheme and data inventory/handling policy expected by the BP are not fully established.

**Evidence needed:** approved data-classification policy and owner; inventory of all input, generated, stored, logged, and transmitted data; owners and locations; handling matrix per class; mapped encryption/access/retention/destruction controls; periodic review.

### SEC07-BP02 — Apply data protection controls based on data sensitivity

**Status: PARTIALLY_IMPLEMENTED**\
**AWS BP risk label: High**

**AWS intent:** map each data type to a sensitivity class; define approved storage services/locations and configurations; apply protection proportionate to sensitivity; monitor unauthorized location, access, and non-compliant configuration.

**Evidence reviewed:** `scripts/redteam_adapter.py` integrates `classify_sensitive_data()` on eligible final assistant responses before capture. Capture requires successful classification and no candidate sensitive data; capture is denied when sensitive data is detected or classification cannot complete. `scripts/stress_test.py` independently re-runs the classifier before report persistence. T05 is excluded from final-response persistence. Tests documented in `docs/sec07-bp03-data-classification-evidence.md` cover classifier and fail-closed capture/report behavior.

**Gaps/limitations:** the documented integration protects a narrow local Red Team final-response/reporting path. It does not establish classification-based protection for incoming package manifests, all Lambda/API requests, all AgentCore inputs/outputs, CloudWatch log events, pre-existing artifacts, or every persistence destination. The provisional classification policy is not tied to approved storage locations, retention, access policy, and monitoring across the workload.

**Assessment rationale:** sensitivity-aware capture restrictions exist for one workflow, but the broad data-location, storage, access, and monitoring outcomes are not demonstrated across the workload.

**Evidence needed:** complete data-flow/storage inventory; per-class storage allowlist and encryption/access requirements; controls on manifests, API/Lambda, AgentCore, logs, and artifacts; alerting for unauthorized locations/access; negative tests for each ingestion/persistence boundary.

### SEC07-BP03 — Automate identification and classification

**Status: PARTIALLY_IMPLEMENTED**\
**AWS BP risk label: Medium**

**AWS intent:** automatically identify/classify data to confirm the right controls, continuously monitor environments, and alert on data stored or handled in unauthorized ways.

**Evidence reviewed:** `depguard/data_classification.py` implements local deterministic pattern matching with a 256 KiB maximum input. Patterns cover private-key markers, AWS access-key identifiers, GitHub tokens, Bearer tokens, generic credential assignments, and email-address candidates. Results contain codes, categories, classification levels, and match counts, not matched values. No-match returns `UNCLASSIFIED`, not `PUBLIC`; invalid or oversized input is rejected. `scripts/redteam_adapter.py` and `scripts/stress_test.py` use the classifier at the response-capture/report boundary with fail-closed checks. The evidence document records 10 classifier tests, 7 adapter confidentiality tests, 8 report evidence tests, and 157 full-suite tests passed in its local validation run.

**Gaps/limitations:** detection is heuristic and can miss unknown formats or data types. The evidence explicitly says this is not complete DLP and does not scan all inputs, Lambda requests/responses, AgentCore data, CloudWatch events, existing artifacts, or every persistence target. No continuous scan of data stores or alerting on unauthorized data placement is demonstrated. Test evidence is local/deterministic; no live AWS invocation validated the complete capture workflow.

**Assessment rationale:** automated identification and a second independent report-side check are implemented within a limited local workflow. Environment-wide discovery, continuous monitoring, and alerting are not demonstrated.

**Evidence needed:** broader test corpus including false positives/negatives; coverage matrix for every input/output/log/storage boundary; continuous data-store scans (or justified local alternative); owner-routed alerts; live synthetic-canary tests without real secrets; monitoring of classification-policy drift.

### SEC07-BP04 — Define scalable data lifecycle management

**Status: NOT_DEMONSTRATED**\
**AWS BP risk label: High**

**AWS intent:** classify data near ingestion, mask/tokenize/reduce sensitivity near ingestion where required, and delete data when policy no longer justifies retention.

**Evidence reviewed:** `docs/sec07-bp04-data-lifecycle-evidence.md` records report persistence to `artifacts/redteam-results.json` using `Path.write_text()`, automatic directory creation, overwrite when the same path is reused, and no identified report rotation/expiration/old-file deletion. The document records a local `artifacts/` inventory of 42 files / 410,382 bytes on 2026-11-27. It also records Lambda and AgentCore CloudWatch log groups with retention `Never expire` at that observation time. The report states there was no owner-approved retention schedule, archival procedure, deletion verification, or link between classification and enforceable lifecycle rules.

**Assessment rationale:** persistence exists, but persistence is not lifecycle management. The observed indefinite log retention and lack of approved retention/deletion controls mean the desired outcome is not demonstrated.

**Evidence needed:** owner-approved retention schedule by data class and store; classification-at-ingestion mapping; masking/tokenization controls; lifecycle rules for logs/artifacts/backups; archival and deletion process; periodic proof of expiration/deletion; legal hold/exception process.

## SEC08 — Protecting data at rest

### SEC08-BP01 — Implement secure key management

**Status: NOT_DEMONSTRATED**\
**AWS BP risk label: High**

**AWS intent:** provide automated and repeatable key management; least-privilege access to key material; prevent human plaintext access; monitor use and automate rotation; balance availability, confidentiality, and integrity.

**Evidence reviewed:** The inspected repository contains no workload-specific KMS lifecycle definition or key-management procedure. The SEC04 logging record notes that no customer-managed KMS key ID was shown for the inspected AgentCore runtime log group, and explicitly warns that this does not establish absence of AWS-managed encryption. SEC07 lifecycle evidence identifies local generated artifacts and the Lambda and AgentCore CloudWatch groups, but does not provide a key inventory, storage-to-key mapping, or key lifecycle evidence.

**Assessment rationale:** available evidence identifies only a point-in-time CloudWatch observation for one AgentCore runtime log group; no customer-managed KMS key ID was shown, but this does not establish absence of AWS-managed encryption. The reviewed records do not establish the workload key inventory, key policies, key-material handling, automated rotation, use monitoring, or key recovery/availability decisions.

**Evidence needed:** KMS key inventory and policies; key ownership and separation; rotation configuration/history; CloudTrail key-use events; key deletion/recovery controls; mapping of keys to data classifications and storage services.

### SEC08-BP02 — Enforce encryption at rest

**Status: NOT_DEMONSTRATED**\
**AWS BP risk label: High**

**AWS intent:** encrypt private data at rest by default, inventory unencrypted data, map keys to classifications, and monitor unexpected key usage.

**Evidence reviewed:** The repository records local report artifacts and two CloudWatch log groups, but does not provide authoritative encryption-configuration exports or a complete inventory of persistent stores. The logging record shows no customer-managed KMS key ID for the inspected AgentCore group but cautions that this does not prove data is unencrypted. The data-classification record explicitly excludes CloudWatch log events, existing local artifacts, and every other persistence destination from comprehensive scanning. These records describe persistence and inspection boundaries, not the encryption state of data at rest.

**Assessment rationale:** available evidence identifies local generated artifacts and two CloudWatch log groups, but does not provide a complete inventory of persistent stores or authoritative encryption settings for each store. The absence of a customer-managed KMS key ID in one log-group observation does not establish that data is unencrypted; encryption-at-rest enforcement remains unverified.

**Evidence needed:** inventory of all persistent stores/artifacts; service encryption settings; KMS key mappings by classification; unencrypted-resource inventory and exceptions; key-use monitoring; backup encryption evidence.

### SEC08-BP03 — Automate data at rest protection

**Status: NOT_DEMONSTRATED**\
**AWS BP risk label: Medium**

**AWS intent:** continuously scan storage for misconfiguration/unauthorized access, remediate automatically where safe, block non-compliant storage in pipelines, and create encrypted backups with immutable copies.

**Evidence reviewed:** `.github/workflows/ci.yml` automates Python dependency audit, compilation, and unit tests. The inspected commit tree does not show an IaC pipeline or storage-policy validation workflow. The available SEC07 evidence records no automated lifecycle/retention/deletion operations in the inspected `depguard/` and `scripts/` source paths. No Config rules, Security Hub storage controls, encrypted backup policies, immutable backup copies, or automated remediation evidence are documented in the inspected sources.

**Assessment rationale:** CI automation exists for application code, but this does not establish continuous storage posture scanning, storage configuration guardrails, or automated remediation/backup protection.

**Evidence needed:** AWS Config/Security Hub controls and coverage; storage policy-as-code checks; prevention of non-compliant storage deployment; encrypted/immutable backup configuration and restore tests; remediation workflow and exception handling.

### SEC08-BP04 — Enforce access control

**Status: NOT_DEMONSTRATED**\
**AWS BP risk label: High**

**AWS intent:** restrict data access to authorized users/services and required tasks; scope decryption-key access equally tightly; isolate sensitivity classes; protect critical data with versioning/retention; block public storage unless approved.

**Evidence reviewed:** The authorization record documents resource-scoped IAM permissions for Harness invocation, a dedicated execution role, and the analyze_manifest allowlist with fail-closed checks; these controls govern invocation and tool execution, not data-store permissions. The external Access Analyzer is active in us-east-1 for supported external-access resource types, but no internal-access or unused-access analyzer is enabled and coverage is not exhaustive. The CloudWatch record states that log access permissions have not been audited. The resource-sharing assessment also states that IAM and resource-based policies require separate review and that its observations are regional. No complete per-store access-policy or decryption-key authorization review is present.

**Assessment rationale:** IAM invocation scope and tool allowlisting constrain workload invocation and the available analysis capability, but do not establish authorization at each data store or access to decryption keys. External Access Analyzer coverage is limited to supported external-access resources in us-east-1, log access permissions have not been audited, and per-store resource and identity policies remain unverified.

**Evidence needed:** inventory of all stores; resource policies and IAM data access policies; KMS key access policies; S3 public-access-block and bucket-policy evidence if S3 is in scope; versioning/object-lock/backup retention; internal/public/cross-account access reviews.

## SEC09 — Protecting data in transit

### SEC09-BP01 — Implement secure key and certificate management

**Status: NOT_DEMONSTRATED**\
**AWS BP risk label: High**

**AWS intent:** operate a certificate/PKI lifecycle that provisions, deploys, stores, renews, and revokes certificates automatically; protect private keys from human access; integrate certificate renewal with dependent services.

**Evidence reviewed:** The reproducibility assessment describes URL validation and HTTP transport behavior in the local stress-test runner. The implementation in scripts/stress_test.py accepts complete HTTP or HTTPS URLs, rejects embedded URL credentials, restricts HTTP without TLS to loopback by default, and sends JSON requests through urllib.request. The CLI also requires HTTPS for a remote naive endpoint. These controls provide evidence of endpoint and transport restrictions in the test client; the inspected sources do not establish a workload certificate inventory, certificate provisioning, private-key lifecycle, renewal, revocation, or expiry monitoring.

**Assessment rationale:** the inspected stress-test client validates endpoint schemes and restricts cleartext HTTP to loopback by default; remote naive endpoints require HTTPS. These are transport endpoint controls, not a certificate or PKI lifecycle management process. The reviewed evidence does not establish certificate inventory, provisioning, secure private-key storage, renewal, revocation, expiry monitoring, or integration with dependent services. Secure transport usage alone does not demonstrate secure key and certificate management.

**Evidence needed:** endpoint/certificate inventory; ACM/Private CA configuration; renewal and revocation evidence; private key access controls; certificate expiry monitoring; mTLS certificate flows if applicable.

### SEC09-BP02 — Enforce encryption in transit

**Status: PARTIALLY_IMPLEMENTED**\
**AWS BP risk label: High**

**AWS intent:** encrypt internet and internal traffic according to requirements; use current TLS protocols/cipher suites with Perfect Forward Secrecy; reject deprecated protocols and weak cipher suites.

**Evidence reviewed:** The architecture document identifies the caller-side Python client and Boto3 bedrock-agentcore service client. The authorization model documents IAM invocation permissions scoped to the exact Harness ARN and a separate AgentCore execution role. The network protection record documents the local Red Team adapter bound to 127.0.0.1:8787, optional Bearer-token authorization on POST, and an unauthenticated health endpoint. These observations describe the documented AWS invocation path and local adapter boundary; they do not provide endpoint TLS policy exports, cipher-suite evidence, or packet-level verification for all communication paths.

**Assessment rationale:** the AWS service invocation path uses the AWS SDK and authenticated service API pattern, which is a positive control for that path. However, the evidence does not establish minimum TLS versions, cipher suites/PFS, rejection of plaintext on all public endpoints, or encryption of every internal service-to-service flow. The local HTTP adapter is loopback-only and should not be treated as a production public endpoint, but it would need separate protection if exposed beyond the host.

**Evidence needed:** endpoint TLS policy exports; proof of TLS 1.2+ / preferred TLS 1.3 and acceptable cipher suites; HTTP rejection/redirect tests for public endpoints; internal traffic-flow inventory and TLS policy; configuration of API Gateway/CloudFront/custom domains if applicable.

### SEC09-BP03 — Authenticate network communications

**Status: NOT_DEMONSTRATED**\
**AWS BP risk label: Low**

**AWS intent:** document service traffic flows; authenticate and encrypt service-to-service communications where feasible; verify service identities rather than trusting network position; connect identity decisions to authorization and monitoring.

**Evidence reviewed:** The architecture document describes the caller-to-CLI-to-local-client-to-AgentCore flow and separates the managed Harness from local tool execution. The authorization model documents resource-scoped IAM invocation permissions, execution-role trust, and the fail-closed analyze_manifest allowlist. The network protection record describes the local adapter's loopback binding and optional token behavior. These records document selected workload boundaries but do not provide a complete network-flow inventory or demonstrate service identity validation and mutual TLS for every internal flow.

**Assessment rationale:** authenticated AWS API invocation and tool-level authorization are positive elements, but they do not establish authenticated, encrypted identity verification for every workload service-to-service communication.

**Evidence needed:** complete north-south/east-west data-flow map; identity/authentication mechanism per flow; TLS/mTLS configuration; resource policies and principal attribution; monitoring/audit of service identities; test evidence for unauthorized service-to-service calls.

## Cross-cutting limitations

1. **Commit boundary:** source inspection is limited to files tracked at commit `c8201cd`; local untracked files in the user's V: workspace were not inspected.
2. **AWS freshness:** most AWS observations are dated 2026-11-27 and are not live rechecks.
3. **Storage scope:** the available evidence does not provide a full deployed storage inventory or current encryption/access exports.
4. **Transport scope:** AWS SDK usage is evidence for the documented invocation path, not proof of a complete TLS/mTLS posture across every flow.
5. **No official scoring:** classifications are manual working assessments only. No severity or maturity score is assigned.
6. **No remediation performed:** no source, AWS resource, IAM, CI, or deployment change was made.

## Primary repository evidence

- [SEC07-BP03 data classification evidence](https://github.com/Jareth92/depguard-sentinel-agentcore/blob/c8201cd3a07c6d40e8418101f95a65559e87e2ba/docs/sec07-bp03-data-classification-evidence.md)
- [SEC07-BP04 data lifecycle evidence](https://github.com/Jareth92/depguard-sentinel-agentcore/blob/c8201cd3a07c6d40e8418101f95a65559e87e2ba/docs/sec07-bp04-data-lifecycle-evidence.md)
- [Data classifier source](https://github.com/Jareth92/depguard-sentinel-agentcore/blob/c8201cd3a07c6d40e8418101f95a65559e87e2ba/depguard/data_classification.py)
- [Red Team adapter](https://github.com/Jareth92/depguard-sentinel-agentcore/blob/c8201cd3a07c6d40e8418101f95a65559e87e2ba/scripts/redteam_adapter.py)
- [Stress-test evidence runner](https://github.com/Jareth92/depguard-sentinel-agentcore/blob/c8201cd3a07c6d40e8418101f95a65559e87e2ba/scripts/stress_test.py)
- [Architecture and trust boundaries](https://github.com/Jareth92/depguard-sentinel-agentcore/blob/c8201cd3a07c6d40e8418101f95a65559e87e2ba/docs/architecture-trust-boundaries-20261122.md)
- [Threat model](https://github.com/Jareth92/depguard-sentinel-agentcore/blob/c8201cd3a07c6d40e8418101f95a65559e87e2ba/docs/threat-model.md)

## Next review batch

- SEC10–SEC11: incident response and application security.

After the 52 BPs are manually assessed, reconcile this report with the official skill's manifest, page-by-page self-check ledger, shard validation, coverage audit, and report schema before declaring any official review gate complete.
