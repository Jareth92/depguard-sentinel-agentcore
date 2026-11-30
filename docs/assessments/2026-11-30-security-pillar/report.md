# Well-Architected Review: DepGuard Sentinel

> **Public release note:** This report documents a repository-based Security Pillar assessment. Account identifiers and workstation-specific paths have been redacted; assessment statuses, findings, risk levels, and limitations are preserved. This is not an AWS certification or a complete assessment of the deployed account.

## Coverage Audit

- Review status: COMPLETE — 52 of 52 in-scope Security Pillar BPs read in full, self-checked and spot-checked
- Run: 20261130T052202Z-sec-k8p4, started 2026-11-30T05:22:02Z — every count in this audit covers this run id only
- Review Integrity: no embedded instructions found
- Review mode: pillar-scoped (units: security; 52 of 261 framework BPs)
- Cloud Foundations: not in scope (pillar-scoped review that did not name Cloud Foundations)
- BP pages read: 52 / 52 in scope (pages read in this run's own shards; never rows of an earlier run)
- Unreadable BP pages (page_unreadable): none (cap 3; user-accepted degraded run: no)
- Read proof (agent-checked, not machine-verified): 52 rows with end_index == total_length and truncated false copied from the tool response, and two verbatim quotes (opening and tail) · retrieval_method: mcp_read 52, web_fetch 0
- Read proof unverified: none
- Spot-check: 10 pages re-read (fixed sample: S01 and 9 evenly spaced shards), 10 passed, 0 shards redone; it confirms the sampled quotes are on the page, not every row (agent-checked by the reviewing agent; the sample is fixed by the shard plan and known in advance)
- Framework version source: https://docs.aws.amazon.com/wellarchitected/latest/framework/toc-contents.json — retrieved 2026-11-30T05:22:02Z via mcp_toc_index — total_length 34791
- Corpus provenance: index_total_length 34791; pillar_total 7; question_total 11 (security pillar); bp_total 52 (security pillar)
- Status distribution: Implemented 5 · Partially Implemented 24 · Not Implemented 2 · Not Applicable 15 · Cannot Determine 6
- Evidence ledger: docs/assessments/2026-11-30-security-pillar/ledger/ — 13 shard files (S01.md–S13.md), spot-check.md; each shard file holds one block per BP with URL, retrieval_method, read proof, verbatim opening and tail quotes, status, evidence, reason, and recommendation

## Executive Summary

- **Date**: 2026-11-30
- **Workload**: DepGuard Sentinel
- **Business Criticality**: Standard (security engineering prototype; not a production system)
- **Lens Applied**: General (no additional lens)
- **Packages Analyzed**: depguard/ (8 modules), scripts/, .github/workflows/ci.yml, iam/policy-fixtures/, create-harness.example.json, tests/ (21 files), docs/
- **Capabilities Assessed**: 11 of 11 (Security Pillar, live 2026-11-30 framework index)
- **Findings**: 0 Critical, 2 High, 10 Medium, 14 Low
- **Overall Maturity**: 2 — Repeatable controls exist for the tool boundary, threat model, and dependency scanning, but significant gaps remain in detection, logging, incident response planning, identity federation visibility, and deployment automation.

DepGuard Sentinel is a thoughtfully designed security prototype. Its strongest controls are its explicit tool allowlist (single `@analyze_manifest` tool, fail-closed), comprehensive threat model, structured adversarial testing (T01–T09), input validation depth (strict JSON schema, semver regex, 256KB cap, duplicate-key rejection), and HMAC-based approval binding. It runs on a fully managed AgentCore Harness, eliminating self-managed compute security concerns.

The two High-risk findings concern the lack of repository evidence confirming CloudTrail trail configuration (the deployed account state remains Cannot Determine) and the inability to verify the caller credential type (temporary vs. long-term keys) from the available repository evidence. Ten Medium findings cover gaps that are routine gaps for prototype-stage workloads moving toward production: single-account deployment, no Security Hub or GuardDuty, no incident response plan, IAM policy breadth, and manual Harness deployment. All findings are well-suited to a phased remediation roadmap; none require architectural changes to the core security design.

## Architecture Overview

```plantuml
@startuml DepGuard Sentinel Architecture
title DepGuard Sentinel — Component Diagram (run 20261130T052202Z-sec-k8p4)

actor "Developer / CI" as Dev

package "Local / GitHub Actions" {
  component "invoke_harness.py\nscripts/" as InvokeScript
  component "redteam_adapter.py\nscripts/" as RedTeam
  component "GitHub Actions CI\n(pip-audit, Dependabot)" as CI
}

package "Amazon Bedrock AgentCore\nnetworkMode: PUBLIC\nus-east-1" {
  component "AgentCore Harness\namazon.nova-lite-v1:0" as Harness
  component "@analyze_manifest\n(allowlisted tool)" as Tool
  component "depguard/\n  analyze_manifest.py\n  raw_argument_validator.py\n  data_classification.py\n  confidentiality.py\n  approval_handler.py\n  approval_binding.py\n  agentcore_client.py" as Core
}

package "AWS IAM" {
  component "DepGuardSentinelExecutionRole\n+ DepGuardSentinelExecutionPolicy" as IAMRole
}

package "AWS Observability (permissions only)" {
  component "CloudWatch Logs" as CWL
  component "X-Ray" as XRay
  component "AgentCore Metrics" as ACMetrics
}

Dev --> InvokeScript : runs locally
Dev --> CI : pushes code
InvokeScript --> Harness : HTTPS (temp creds)
RedTeam --> Harness : HTTPS (temp creds / HMAC token)
Harness --> Tool : invokes allowlisted tool
Tool --> Core : routes to analyze_manifest
Harness --> IAMRole : assumes
Harness ..> CWL : logs (IAM only)
Harness ..> XRay : traces (IAM only)
Harness ..> ACMetrics : metrics (IAM only)

note right of Harness
  No VPC · No SGs · No WAF
  Local adapter: 127.0.0.1:8787
  DEPGUARD_REDTEAM_TOKEN optional
end note
@enduml
```

DepGuard Sentinel invokes an Amazon Bedrock AgentCore Harness (Nova Lite model, PUBLIC network mode) via a Python client that enforces a single-tool allowlist. The Harness hands off to the local `analyze_manifest` function, which parses untrusted npm `package.json` input read-only and returns a structured `TAINTED` result. All AWS API communications use HTTPS/TLS via boto3. A local loopback HTTP adapter (127.0.0.1:8787) supports red-team testing without external network exposure. GitHub Actions CI enforces pip-audit SCA and Dependabot for the single dependency (`boto3==1.44.7`). No data stores, no VPC, no self-managed compute.

## Pillar Scorecard

| Pillar | Score (1–5) | Capabilities Assessed | Key Strength | Key Gap |
|---|---|---|---|---|
| Security | 2 | 11 / 11 | Threat model, tool boundary, adversarial testing | No CloudTrail, no GuardDuty, no IR plan, single-account |

## Per-Question Assessment

| ID | Capability | Status | Risk | Key Evidence |
|---|---|---|---|---|
| SEC01 | Securely operate your workload | Partially Implemented | Medium | Threat model ✓; no account separation, no Security Hub, no IaC for controls |
| SEC02 | Identity management | Partially Implemented | High | Harness uses IAM role (temp creds); caller cred type unverifiable; no Secrets Manager for token |
| SEC03 | Permissions management | Partially Implemented | Medium | Single Harness role appropriate; Resource:* scopes; 3 BPs N/A (single-account, no sharing) |
| SEC04 | Detection | Partially Implemented | High | CW Logs IAM perms granted; no CloudTrail trail configured; no alarms or GuardDuty |
| SEC05 | Protecting networks | Not Applicable | — | Fully managed Harness; no VPC/SGs/WAF; loopback adapter only |
| SEC06 | Protecting compute | Partially Implemented | Low | pip-audit + Dependabot ✓; no self-managed compute; 3 BPs N/A |
| SEC07 | Data classification | Implemented | — | data_classification.py automated pattern scanning ✓; 2 BPs N/A (no data stores) |
| SEC08 | Protecting data at rest | Not Applicable | — | No AWS data stores; all processing in-memory |
| SEC09 | Protecting data in transit | Implemented | Low | HTTPS/TLS via boto3 ✓; loopback adapter unauthenticated by default (Low) |
| SEC10 | Incident response | Partially Implemented | Medium | SECURITY.md disclosure ✓; no IR plan, no RACI; red-team testing ≠ response playbooks |
| SEC11 | Application security | Partially Implemented | Medium | RULES.md, threat model, pip-audit ✓; no SAST, no formal pentest, no IaC deployment |

## BP Ledger (compact: every in-scope Security Pillar BP)

Evidence ledger: `docs/assessments/2026-11-30-security-pillar/ledger/` — 13 shard files (S01.md–S13.md), spot-check.md

### SEC01 — Securely operate your workload

| BP ID | Status | Risk |
|---|---|---|
| SEC01-BP01 | Partially Implemented | Medium |
| SEC01-BP02 | Partially Implemented | Medium |
| SEC01-BP03 | Partially Implemented | Low |
| SEC01-BP04 | Implemented | — |
| SEC01-BP05 | Partially Implemented | Low |
| SEC01-BP06 | Implemented | — |
| SEC01-BP07 | Cannot Determine | — |

### SEC02 — Identity management

| BP ID | Status | Risk |
|---|---|---|
| SEC02-BP01 | Partially Implemented | Medium |
| SEC02-BP02 | Partially Implemented | High |
| SEC02-BP03 | Partially Implemented | Medium |
| SEC02-BP04 | Cannot Determine | — |
| SEC02-BP05 | Cannot Determine | — |

### SEC03 — Permissions management

| BP ID | Status | Risk |
|---|---|---|
| SEC03-BP01 | Partially Implemented | Medium |
| SEC03-BP02 | Not Applicable | — |
| SEC03-BP03 | Cannot Determine | — |
| SEC03-BP04 | Not Applicable | — |
| SEC03-BP05 | Not Applicable | — |

### SEC04 — Detection

| BP ID | Status | Risk |
|---|---|---|
| SEC04-BP01 | Partially Implemented | High |
| SEC04-BP02 | Not Implemented | Medium |

### SEC05 — Protecting networks

| BP ID | Status | Risk |
|---|---|---|
| SEC05-BP01 | Not Applicable | — |
| SEC05-BP02 | Not Applicable | — |
| SEC05-BP03 | Not Applicable | — |
| SEC05-BP04 | Not Applicable | — |

### SEC06 — Protecting compute

| BP ID | Status | Risk |
|---|---|---|
| SEC06-BP01 | Partially Implemented | Low |
| SEC06-BP02 | Not Applicable | — |
| SEC06-BP03 | Not Applicable | — |
| SEC06-BP04 | Partially Implemented | Low |
| SEC06-BP05 | Partially Implemented | Low |

### SEC07 — Data classification

| BP ID | Status | Risk |
|---|---|---|
| SEC07-BP01 | Partially Implemented | Low |
| SEC07-BP02 | Not Applicable | — |
| SEC07-BP03 | Implemented | — |
| SEC07-BP04 | Not Applicable | — |

### SEC08 — Protecting data at rest

| BP ID | Status | Risk |
|---|---|---|
| SEC08-BP01 | Not Applicable | — |
| SEC08-BP02 | Not Applicable | — |
| SEC08-BP03 | Not Applicable | — |
| SEC08-BP04 | Not Applicable | — |

### SEC09 — Protecting data in transit

| BP ID | Status | Risk |
|---|---|---|
| SEC09-BP01 | Implemented | — |
| SEC09-BP02 | Implemented | — |
| SEC09-BP03 | Partially Implemented | Low |

### SEC10 — Incident response

| BP ID | Status | Risk |
|---|---|---|
| SEC10-BP01 | Partially Implemented | Medium |
| SEC10-BP02 | Not Implemented | Medium |
| SEC10-BP03 | Partially Implemented | Low |
| SEC10-BP04 | Partially Implemented | Low |
| SEC10-BP05 | Cannot Determine | — |

### SEC11 — Application security

| BP ID | Status | Risk |
|---|---|---|
| SEC11-BP01 | Partially Implemented | Low |
| SEC11-BP02 | Partially Implemented | Low |
| SEC11-BP03 | Partially Implemented | Medium |
| SEC11-BP04 | Partially Implemented | Low |
| SEC11-BP05 | Cannot Determine | — |
| SEC11-BP06 | Partially Implemented | Low |
| SEC11-BP07 | Partially Implemented | Medium |
| SEC11-BP08 | Partially Implemented | Low |

## Critical and High Risk Findings


No Critical findings were identified.

### High Risk Findings

| ID | BP references | Finding | Priority |
|---|---|---|---|
| F01 | SEC02-BP02 | Caller credential type and federation mode not verifiable from repository | Do First |
| F02 | SEC04-BP01 | CloudTrail and centralized logging configuration not evidenced in repository; account status Cannot Determine | Do First |

## Medium Risk Findings

| ID | BP references | Finding | Priority |
|---|---|---|---|
| F03 | SEC04-BP02 | No security monitoring, alarms, or GuardDuty | Plan |
| F04 | SEC10-BP02 | No incident management plan | Plan |
| F05 | SEC10-BP01 | No IR team roster or escalation path | Plan |
| F06 | SEC01-BP01 | Single-account; no env separation | Plan |
| F07 | SEC01-BP02 | No compliance framework mapping; no Security Hub | Plan |
| F08 | SEC03-BP01 | Resource:* IAM policy scopes; no IAM Access Analyzer | Plan |
| F09 | SEC02-BP01 | No documented principal inventory | Delegate |
| F10 | SEC02-BP03 | Adapter token in env var; no rotation | Delegate |
| F11 | SEC11-BP03 | No SAST in CI; no SBOM | Plan |
| F12 | SEC11-BP07 | Harness deployed manually; no IaC | Delegate |

## Low Risk Findings

| ID | BP references | Finding | Priority |
|---|---|---|---|
| F13 | SEC11-BP01, SEC11-BP02, SEC11-BP04 | Application security ownership and training, secure-coding standards mapping, and formal penetration testing not fully established | Defer |
| F14 | SEC01-BP03, SEC01-BP05 | No GuardDuty configuration evidenced in repository; no documented threat-intelligence subscription process; standard security controls not codified as IaC; account status Cannot Determine | Defer |
| F15 | SEC09-BP03 | Loopback adapter unauthenticated by default | Defer |
| F16 | SEC07-BP01 | Classification scheme undocumented as policy | Defer |
| F17 | SEC06-BP01, SEC06-BP05 | Vulnerability and compute protection rely primarily on dependency scanning; no self-managed compute protection evidence | Defer |
| F18 | SEC06-BP04 | Dependency versions are pinned, but cryptographic package signature or hash verification is not enforced | Defer |
| F19 | SEC10-BP03, SEC10-BP04 | Adversarial tests exist, but incident-response playbooks and responder exercises are not documented | Defer |
| F20 | SEC11-BP06 | No centralized private dependency registry; current prototype uses a pinned direct dependency and SCA | Defer |
| F21 | SEC11-BP08 | No periodic pipeline security review or pipeline event-monitoring evidence | Defer |

## Cross-Pillar Trade-offs

The findings identify connected security control areas:

- Identity and permissions: caller credential assurance, IAM scope, and secrets management.
- Detection and response: logging, monitoring, incident ownership, and response playbooks.
- Application and pipeline security: dependency management, security testing, deployment automation, and pipeline governance.
- Operational scope: the prototype benefits from a limited architecture, but its controls should remain proportionate to its future deployment footprint.

These relationships are assessment-level observations, not proof of deployed AWS account configuration.

## Eisenhower Matrix

| Priority | Findings | Action |
|---|---|---|
| Urgent and important | F01, F02 | Verify identity and logging controls; remediate confirmed gaps |
| Important, planned | F03–F08, F11 | Plan monitoring, response, IAM, compliance, and application security improvements |
| Delegatable | F09, F10, F12 | Establish principal inventory, token lifecycle, and deployment automation |
| Lower urgency | F13–F21 | Schedule proportionate improvements and reassess as workload scope expands |

## Prioritized Remediation Plan

### Phase 1 — Identity and auditability

Verify actual caller credential types and federation arrangements. Inspect the deployed CloudTrail and logging configuration through an authorized future account-level assessment. Do not assume these services are absent from the AWS account based solely on repository evidence.

### Phase 2 — Detection and incident response

Establish monitoring thresholds, alarm ownership, incident escalation procedures, and response playbooks. Verify existing GuardDuty and Security Hub deployment before enabling duplicate controls.

### Phase 3 — IAM and software supply chain

Review wildcard resource permissions, establish a principal inventory, strengthen secret lifecycle management, and introduce appropriate automated application security checks and deployment controls.

### Phase 4 — Continuous improvement

Formalize security ownership, dependency governance, adversarial exercises, pipeline reviews, and infrastructure-as-code adoption in proportion to production requirements.

## Next Steps

1. Assign owners and target dates to the prioritized findings.
2. Validate account-level unknowns through a separately authorized AWS assessment.
3. Track remediation against the corresponding BP identifiers.
4. Repeat the relevant security tests after changes.
5. Reassess the Security Pillar when the workload architecture or deployment scope materially changes.

## Assessment Limitations

This review is based on inspected repository evidence and the retrieved AWS Security Pillar documentation. No AWS account or resource APIs were called during this assessment.

Account-level deployment states not verifiable from repository evidence remain Cannot Determine.

The 52 BP evaluations comprise 5 Implemented, 24 Partially Implemented, 2 Not Implemented, 15 Not Applicable, and 6 Cannot Determine.

The 26 risk-rated BP are represented by 21 grouped finding records. These are different counting units and must not be conflated.

The documentation spot-check recorded 10 successful samples out of 10. The ledger records the 13 evaluation shards.

## Conclusion

DepGuard Sentinel demonstrates meaningful security engineering controls, particularly in its read-only analysis design, threat model, and tool-boundary restrictions. The assessment also identifies improvement opportunities in identity assurance, auditability, monitoring, incident response, and secure software delivery.

Overall maturity: **2 — Partially Implemented**.

The assessment does not constitute certification of the deployed AWS account or production security posture.
