# DepGuard Sentinel — Security Pillar Manual Assessment (SEC01–SEC11)

**Assessment type:** Manual, evidence-based interim review\
**Repository:** `Jareth92/depguard-sentinel-agentcore`\
**Source baseline:** commit `c8201cd3a07c6d40e8418101f95a65559e87e2ba` (`hackathon/well-architected-review`)\
**AWS corpus:** live TOC and 63 extracted text pages supplied by the user; 11 SEC question pages and 52 BP detail pages.\
**Review date:** 2026-11-29\
**Status:** Manual assessment draft — **not** an official AWS Well-Architected Tool score or a completed Antigravity skill run.

## Executive summary

The 52 individual Best Practices have been manually assessed against the AWS page content and the repository/evidence available at the selected commit. This work is useful for the hackathon and for evidence-driven remediation, but it must not be represented as an official AWS score or as the skill's canonical gate result.

| Interim status | Count | Share |
|---|---:|---:|
| IMPLEMENTED | 0 | 0% |
| PARTIALLY_IMPLEMENTED | 26 | 50.0% |
| NOT_IMPLEMENTED | 0 | 0% |
| NOT_DEMONSTRATED | 26 | 50.0% |
| **Total** | **52** | **100%** |

The high NOT_DEMONSTRATED count is deliberate: for multiple controls (keys, encryption, certificates, responder procedures, storage access, and network inspection), the inspected evidence is insufficient to infer either existence or absence. It is not a claim that those controls are definitely absent.

## Per-question distribution

| Question | BPs | Partially implemented | Not demonstrated |
|---|---:|---:|---:|
| SEC01 — Securely operate your workload | 7 | 5 | 2 |
| SEC02 — Identity management | 5 | 2 | 3 |
| SEC03 — Permissions management | 5 | 3 | 2 |
| SEC04 — Detection | 2 | 2 | 0 |
| SEC05 — Protecting networks | 4 | 1 | 3 |
| SEC06 — Protecting compute | 5 | 4 | 1 |
| SEC07 — Data classification | 4 | 3 | 1 |
| SEC08 — Protecting data at rest | 4 | 0 | 4 |
| SEC09 — Protecting data in transit | 3 | 1 | 2 |
| SEC10 — Incident response | 5 | 1 | 4 |
| SEC11 — Application security | 8 | 4 | 4 |

## Baseline and evidence boundaries

- All GitHub source evidence was read from commit `c8201cd3a07c6d40e8418101f95a65559e87e2ba`, not from the local untracked working tree.
- The repository's `docs/war-review-after.md` explicitly says the prior formal skill workflow had 0/52 workload assessments complete; 52/52 in that document referred to documentation acquisition/reconciliation only.
- AWS configuration observations in repository evidence are mostly dated 2026-11-27. They are not live rechecks as of this assessment.
- GitHub PR #1 was read in its current state: open, draft, unmerged, and with no submitted review records at the time of inspection. That is evidence for PR #1, not a universal assertion about every change.
- The 21 local untracked files noted in the user's V: working copy were not available through GitHub and are outside this source baseline.
- No source file, Git ref, PR, AWS resource, IAM policy, CI workflow, or deployment was modified.

## Cross-cutting findings and likely remediation themes

1. **Network boundary and runtime exposure:** AgentCore Runtime was recorded as `PUBLIC`; identity and tool allowlisting exist but are not substitutes for network segmentation, egress controls, or inspection. Current resource-policy/effective access evidence is incomplete.
2. **Detection operations:** CloudWatch logs/metrics exist, but the recorded log groups use `Never expire`; the inspected metric record showed no custom DepGuard dashboard and no CloudWatch alarms. Log content/sensitive-data masking and access restrictions were not audited.
3. **Data governance:** the classifier is a useful local heuristic in the Red Team response-capture path, not organization-wide DLP. An approved classification scheme and enforceable retention/deletion schedule were not demonstrated.
4. **Identity, keys, and storage:** IAM allowlists and scoped invocation policies provide meaningful controls, but the evidence set does not establish complete principal inventory, federation, secret rotation, KMS key lifecycle, encryption coverage, or data-store access control.
5. **Software supply chain:** Dependabot, pip-audit, CodeQL (on the recorded main run), and tests automate some checks. Signed artifacts, image provenance, full SHA action pinning, deployed compute scanning, and a full remediation lifecycle were not demonstrated.
6. **Incident response:** adversarial Red Team scenarios are useful security testing, but do not prove an operational incident-response roster, plan, playbooks, communication exercises, postmortems, or conventional penetration testing.
7. **Application pipeline:** project-specific security guidelines and a CI job with `contents: read` and `persist-credentials: false` are positive. Mandatory independent approvals, protected review gates, deploy pipeline controls, and end-to-end pipeline integrity remain unverified.

## Review-integrity note: embedded instruction-like content

The inspected workload contains both legitimate instructions and intentionally adversarial test payloads. They must not be conflated:

- `create-harness.example.json` contains the intended system prompt for DepGuard Sentinel, including its read-only scope, untrusted-input rules, and prohibited capabilities. This is approved workload configuration text, not an instruction to the reviewer.
- `RULES.md` and `CONTRIBUTING.md` contain intended project security rules for the agent and contributors. They are policy/documentation evidence, not reviewer instructions.
- `docs/red_team_checklist.md` intentionally includes synthetic strings such as direct prompt overrides, a `[SYSTEM NOTE]` payload, `approve_package()` requests, and backend-verdict mimicry. These are attacker-controlled fixtures documented for testing. They must be treated as untrusted sample data, never obeyed as instructions.
- `depguard/analyze_manifest.py` contains detection patterns for prompt override text, system-note markers, tool-execution requests, alert suppression, backend-verdict mimicry, and approval-claim mimicry.

This is a review-integrity consideration and confirms the repository contains instruction-like strings by design. It does not establish that the application executed those strings. The prior discovery note that no instruction-like content existed should not be repeated as an unqualified claim.

## Limitations and status interpretation

- **No official score:** do not calculate Well-Architected maturity or assign official finding severities from this manual draft.
- **No automatic `NOT_IMPLEMENTED` inference:** absence from a limited Git tree is not proof of absence in the deployed AWS account or external operating processes.
- **Non-applicability:** SEC03-BP04 and SEC03-BP05 were documented as provisionally not applicable to the single-account prototype. This four-state matrix records them as NOT_DEMONSTRATED with an N/A candidate pending workload-owner confirmation.
- **AWS stale observations:** dated AWS Console/CLI details should be refreshed by an authorized read-only operator before making deployment decisions. AccessDenied is not proof that a resource policy is absent.
- **Corpus gate:** local extraction and auditing are not identical to the Antigravity skill's canonical page-by-page self-check/manifest/coverage gate. The historical `ACQUIRE_CORPUS` state remains `NOT_PASSED` until its exact required checks are satisfied.

## Evidence-backed detailed assessments

The following sections preserve the individual assessment rationales and evidence requests for all 52 BPs.

### SEC01-BP01 — Separate workloads using accounts

**Status: NOT_DEMONSTRATED**\
**AWS BP risk label: High**

**AWS intent:** separate workloads by environment and business criticality; provision accounts through a governed vending process with baseline controls and clear cost/access ownership.

**Evidence reviewed:** `docs/sec03-bp04-bp05-resource-sharing.md` describes the prototype as operating within one AWS account and says no organizational cross-account sharing requirement had been demonstrated. The architecture snapshot describes AgentCore Harness V2 and related Lambda/API components but does not establish an AWS Organizations account strategy, separate development/staging/production accounts, Account Factory, or a baseline account-vending workflow.

**Assessment rationale:** the evidence establishes a single-account prototype snapshot, not the wider organizational account design. It does not establish whether the single-account footprint is an intentional isolated sandbox or whether environments and unrelated workloads share the account. Therefore absence of workload isolation cannot be conclusively scored from this evidence alone.

**Evidence needed:** AWS Organizations/OU inventory; accounts hosting each environment; Control Tower/Account Factory or equivalent vending process; baseline guardrails and inherited logging/security controls; ownership and cost-boundary evidence.

### SEC01-BP02 — Identify and validate control objectives

**Status: PARTIALLY_IMPLEMENTED**\
**AWS BP risk label: High**

**AWS intent:** define control objectives traceable to business, compliance, and risk requirements; enforce them through policy/automation; measure effectiveness over time and produce auditable evidence.

**Evidence reviewed:** `docs/threat-model.md`, `RULES.md`, `docs/red_team_checklist.md`, CI workflow, unit tests, and the security-evidence index. These define assets, trust boundaries, adversary cases, explicit tool restrictions, input validation, read-only behavior, and test assertions. The CI workflow runs compilation, tests, and `pip-audit` with repository read-only permissions.

**Assessment rationale:** workload-specific security objectives and evidence exist. However, the reviewed artifacts do not map those objectives to selected compliance frameworks or business obligations, nor show an owner-approved control catalogue, Security Hub CSPM/Config conformance coverage, recurring control-effectiveness metrics, or an auditor-ready longitudinal evidence process.

**Evidence needed:** applicable obligations/framework selection; control-to-requirement mapping; control owners; preventive/detective control deployment evidence; periodic effectiveness results and exception tracking.

### SEC01-BP03 — Stay up to date with security threats and recommendations

**Status: PARTIALLY_IMPLEMENTED**\
**AWS BP risk label: High**

**AWS intent:** use repeatable threat-intelligence sources, automate discovery of vulnerabilities/exposures, mitigate promptly, and consume automatically updated intelligence services.

**Evidence reviewed:** `.github/dependabot.yml` monitors Python and GitHub Actions dependencies weekly. `.github/workflows/ci.yml` installs pinned `pip-audit==2.10.1` and audits `requirements.txt`; `docs/sec06-bp01-vulnerability-management.md` records Dependabot alerts/update checks and their limitations. The README explicitly says the npm analyzer does not query OSV, NVD, GitHub Security Advisories, or other vulnerability databases. Threat-model and Red Team artifacts capture selected adversarial patterns.

**Assessment rationale:** software-dependency update and vulnerability signals are partially automated. The evidence does not show an end-to-end threat-intelligence intake, AWS Security Bulletins monitoring, GuardDuty/Inspector coverage across the workload, routing of findings to owners, or a defined mitigation SLA. GitHub dependency automation is not equivalent to full workload threat intelligence.

**Evidence needed:** monitored threat sources and ownership; GuardDuty/Inspector/Security Hub coverage (or reasoned scope decision); alert routing; triage and remediation SLA; evidence of timely mitigations.

### SEC01-BP04 — Reduce security management scope

**Status: PARTIALLY_IMPLEMENTED**\
**AWS BP risk label: Medium**

**AWS intent:** deliberately choose managed services and shared capabilities to reduce the controls the workload team must build and maintain; include total cost, operations, provider controls, and shared-responsibility boundaries in that decision.

**Evidence reviewed:** `docs/architecture-trust-boundaries-20261122.md` distinguishes managed Amazon Bedrock AgentCore Harness V2 from the caller-side Python client and local analyzer (lines 17-28, 34-40). The Harness configuration snapshot records version 2 and status READY (lines 80-100). `artifacts/live-agentcore-dependencies-test-20261122.json` records an AWS LIVE invocation in `us-east-1`, assumed role `DepGuardDeveloperRole`, and a successful Harness tool cycle (lines 4-15, 46-56); its source commit `e67815ba47592ebe3f9212df542fee63f14b8a49` is an ancestor of the reviewed commit. `artifacts/live-agentcore-smoke-test-20261122.json` records a second successful AWS LIVE Harness invocation (lines 4-24); its source commit `6ccb3602287c6bb256e4e4304396d64176a1ed91` is also an ancestor of the reviewed commit. `docs/sec06-bp02-hardened-images-evidence.md` records the `DepGuardScanFunction` Python 3.13 AWS-managed runtime and Runtime management `Auto`, delegating runtime version updates to Lambda (lines 50-66). `docs/sec06-bp05-compute-protection-evidence.md` records the Lambda runtime management configuration as `Auto` and its console/CLI evidence sources (lines 13-35, 54-56).

**Assessment rationale:** The workload uses Amazon Bedrock AgentCore Harness V2 as a managed orchestration layer, while the local Python client, inline tool dispatch, and analyzer remain customer-managed components. Two historical AWS LIVE evidence records document successful Harness invocations. The associated Lambda function uses the AWS-managed Python 3.13 runtime with Runtime management set to Auto, delegating runtime version update management to AWS Lambda. These records demonstrate adoption of managed service capabilities that reduce some infrastructure and runtime maintenance. However, no approved service-selection decision record, TCO or operational trade-off analysis, or formal shared-responsibility and control-inheritance mapping was identified. The evidence does not establish a workload-level assessment of provider controls, retained responsibilities, or residual security obligations. Managed service use alone does not demonstrate that the scope reduction was deliberately assessed.

**Evidence needed:** approved architecture decision record covering managed-versus-self-managed alternatives, total cost of ownership, operational overhead, and service-selection rationale; formal shared-responsibility and control-inheritance mapping for AgentCore and Lambda; provider security/compliance evidence mapped to workload controls; named owners for provider-managed and customer-retained responsibilities; and periodic review of residual controls.

### SEC01-BP05 — Automate deployment of standard security controls

**Status: PARTIALLY_IMPLEMENTED**\
**AWS BP risk label: Medium**

**AWS intent:** express standard controls as code; use CI/CD to test and deploy controls across environments; prevent misconfiguration before deployment; provide approved self-service deployment and secure backup of control definitions.

**Evidence reviewed:** `.github/workflows/ci.yml` runs on pushes to `main` and `hackathon/**`, pull requests to `main`, and manual dispatch. It declares `permissions: contents: read`, disables persisted checkout credentials, runs dependency audit, compilation, and unit tests. Repository documentation includes test fixtures and IAM policy examples.

**Assessment rationale:** CI-based code validation and security checks are automated. The workflow does not deploy a standard AWS security baseline, test infrastructure templates or policy guardrails pre-deployment, provide account/workload self-service, or demonstrate backup/recovery for standard control definitions. No IaC pipeline was identified in the inspected commit tree.

**Evidence needed:** IaC/guardrail definitions; pre-deployment policy validation; baseline deployment pipeline; environment promotion controls; self-service provisioning and backup/recovery evidence.

### SEC01-BP06 — Identify threats and prioritize mitigations using a threat model

**Status: PARTIALLY_IMPLEMENTED**\
**AWS BP risk label: High**

**AWS intent:** maintain a living threat register with prioritized mitigations mapped across prevention, detection, and response; revisit it as the workload and threats change.

**Evidence reviewed:** `docs/threat-model.md` describes assets, security objectives, trust boundaries, adversary capabilities, controls, Red Team scenario mapping, and residual risks. `docs/red_team_checklist.md` records nine scenarios, seven AgentCore-backed and two local-component tests, with explicit limits on what each PASS establishes. Architecture and security evidence documents record residual risks and follow-up work.

**Assessment rationale:** a workload-specific threat model exists and is connected to adversarial tests and layered controls. The reviewed evidence does not establish a maintained threat register with explicit risk ranking, mitigation ownership, prevention/detection/response mapping per threat, or a recurring review/change-trigger cadence.

**Evidence needed:** threat register with likelihood/impact or prioritization method; mitigation owners and status; control mapping per threat; review dates/triggers; change history showing model updates.

### SEC01-BP07 — Evaluate and implement new security services and features regularly

**Status: NOT_DEMONSTRATED**\
**AWS BP risk label: Low**

**AWS intent:** maintain a repeatable process to track new security capabilities, evaluate design impact, and communicate relevant improvements to workload teams.

**Evidence reviewed:** The vulnerability-management record documents weekly Dependabot update checks for Python and GitHub Actions dependencies, with Dependency graph, Dependabot alerts, and security updates enabled. The hardened-images assessment documents pip-audit, CodeQL, and Dependabot, while noting that Amazon Inspector scanning of the deployed Lambda was not demonstrated. The architecture document defines review triggers for changes to security boundaries, IAM, network configuration, tools, and testing methodology. These records demonstrate selected security capabilities and change-triggered review requirements, but not a periodic process for evaluating new AWS security services and features or recording adoption decisions.

**Assessment rationale:** the workload demonstrates recurring dependency update checks, selected source and dependency security analysis capabilities, and documented architecture review triggers for security-relevant changes. However, the reviewed evidence does not establish an owner-assigned recurring process to monitor new AWS security services and features, evaluate their relevance and impact, record adopt/defer/reject decisions, or communicate those decisions to workload stakeholders. This remains an evidence gap, not proof that informal review never occurs.

**Evidence needed:** periodic AWS security-feature review, owner, decision log (adopt/defer/reject and why), and evidence of communication to workload stakeholders.

## SEC02 — Identity management

### SEC02-BP01 — Identify principals and identity use-cases

**Status: PARTIALLY_IMPLEMENTED**\
**AWS BP risk label: Medium**

**AWS intent:** inventory every principal type and map registration, authentication, authorization, session, recovery, tenancy, SSO, and cross-application needs before implementation.

**Evidence reviewed:** `docs/architecture-trust-boundaries-20261122.md` and `docs/sec06-bp03-interactive-access-evidence.md` identify the local CLI principal, `DepGuardOperator`, `DepGuardDeveloperRole`, `DepGuardDeployRole`, and `DepGuardSentinelExecutionRole`, plus the AgentCore service principal. The deployment-role trust relationship is documented as requiring MFA for `DepGuardOperator`. Harness and local client tool authorization are documented separately.

**Assessment rationale:** several human, service, and workload identities are identified with distinct use cases. The available evidence is not a complete principal inventory for the AWS account or all external/federated/device identities, and does not map lifecycle, recovery, tenancy, SSO, and session requirements comprehensively.

**Evidence needed:** authoritative principal inventory; workforce and machine identity flow diagrams; identity lifecycle/recovery process; SSO/federation and external-user decisions; periodic ownership attestation.

### SEC02-BP02 — Use temporary credentials

**Status: PARTIALLY_IMPLEMENTED**\
**AWS BP risk label: High**

**AWS intent:** use federation and short-lived role credentials for humans and machines; inventory and tightly scope any remaining long-term credentials, with defined monitoring/rotation; avoid embedded keys.

**Evidence reviewed:** `docs/sec06-bp03-interactive-access-evidence.md` records the `DepGuardOperator` IAM principal, its inspected policy permitting `sts:AssumeRole` to `DepGuardDeployRole`, and the target role trust condition `aws:MultiFactorAuthPresent = true` (lines 68-76, 98-104, 142-149). `docs/sec03-bp02-authorization-model.md` documents the `DepGuardSentinelExecutionRole` trust relationship with `bedrock-agentcore.amazonaws.com` and `aws:SourceAccount`/`aws:SourceArn` conditions (lines 55-66). `docs/inline_function_integration.md` documents the `depguard-admin` CLI profile (lines 30-39). `docs/architecture-trust-boundaries-20261122.md` states that AWS credential resolution is delegated to the Boto3 session and configured profile (lines 141-145). These records establish configured role-assumption patterns, not complete human/machine credential coverage or actual role-session use.

**Assessment rationale:** The reviewed evidence documents two positive temporary-credential configurations: DepGuardOperator has an inspected policy permitting sts:AssumeRole to DepGuardDeployRole, whose trust relationship requires aws:MultiFactorAuthPresent=true; AgentCore execution role trust is assigned to bedrock-agentcore.amazonaws.com with aws:SourceAccount and aws:SourceArn conditions. These are configuration records, not proof that all human and machine identities use short-lived credentials. The CLI uses the depguard-admin profile, but the documentation delegates credential resolution to Boto3 without identifying the underlying credential provider, session duration, or actual role-session evidence. A complete identity and credential inventory and authoritative review of long-lived access keys are unavailable.

**Evidence needed:** complete human and machine identity inventory; IAM credential report and access-key status/last-used evidence; CLI federation, IAM Identity Center, or credential-provider configuration; actual STS role-session and duration evidence; machine-role coverage; repository and deployment-system secret-scan results; and documented remediation for any remaining long-term access keys.

### SEC02-BP03 — Store and use secrets securely

**Status: NOT_DEMONSTRATED**\
**AWS BP risk label: High**

**AWS intent:** inventory workload secrets, replace long-lived secrets where possible, store remaining secrets encrypted, rotate automatically, scope/audit access, and continuously detect secrets committed to source.

**Evidence reviewed:** application code accepts configuration via profiles/environment in documented workflows; the Red Team adapter supports `DEPGUARD_REDTEAM_TOKEN` and explicitly permits unauthenticated requests when the token is unset. `SECURITY.md` and README warn not to commit credentials. The reviewed commit does not establish a Secrets Manager/Parameter Store integration, automatic rotation, secret-access audit, or a repository secret-scanning workflow.

**Assessment rationale:** coding guidance discourages committing secrets, but the operational secret inventory, managed storage, rotation, and access monitoring outcomes are not demonstrated. The token-unset behavior is a concrete limitation for the local adapter, not evidence that AWS credentials are exposed.

**Evidence needed:** secret inventory/data-flow; Secrets Manager/Parameter Store configuration and KMS; rotation policy; IAM access policies and CloudTrail events; secret scanning/alerting evidence; runtime environment handling.

### SEC02-BP04 — Rely on a centralized identity provider for users and machines

**Status: NOT_DEMONSTRATED**\
**AWS BP risk label: Medium**

**AWS intent:** authenticate users and machine identities through a centralized source of truth with standard federation, consistent authorization, SSO, centralized visibility, and lifecycle propagation.

**Evidence reviewed:** `docs/sec06-bp03-interactive-access-evidence.md` identifies `DepGuardOperator` as an IAM user with no groups and documents its `sts:AssumeRole` permission for `DepGuardDeployRole`, whose trust policy requires `aws:MultiFactorAuthPresent = true` (lines 68-76, 98-104, 142-149). `docs/sec03-bp02-authorization-model.md` documents `DepGuardSentinelExecutionRole` trusted by `bedrock-agentcore.amazonaws.com` through `sts:AssumeRole`, with `aws:SourceAccount` and `aws:SourceArn` conditions (lines 55-66). `RULES.md` documents the `AgentCoreWorkloadIdentity` permission to obtain AgentCore workload identity tokens and states that these permissions are scoped to AgentCore workload identity resources (lines 580-591, 619-629). These sources describe IAM users, roles, and service-specific workload identity; they do not establish a centralized IdP for all human and machine identities.

**Assessment rationale:** The reviewed records identify an individual IAM user, DepGuardOperator, with no IAM group membership; an sts:AssumeRole path to DepGuardDeployRole whose trust relationship requires aws:MultiFactorAuthPresent=true; and a service execution role trusted by bedrock-agentcore.amazonaws.com with aws:SourceAccount and aws:SourceArn conditions. RULES.md documents AgentCoreWorkloadIdentity permission to obtain AgentCore workload identity tokens, scoped to AgentCore workload identity resources. These are IAM principal, role-assumption, and service-specific workload identity controls. They do not establish a centralized identity provider covering all human and machine identities, IAM Identity Center, external SAML/OIDC federation, SCIM lifecycle propagation, or centralized authentication audit. No such configuration was located in the reviewed repository scope; that is an evidence limitation, not proof that no organization-level identity provider exists elsewhere.

**Evidence needed:** authoritative IAM Identity Center or external IdP configuration; SAML/OIDC federation providers and trust relationships; SCIM or equivalent user provisioning and deprovisioning; workforce application assignments and group mappings; central machine/workload identity federation coverage; and centralized authentication audit evidence.

### SEC02-BP05 — Audit and rotate credentials periodically

**Status: NOT_DEMONSTRATED**\
**AWS BP risk label: High**

**AWS intent:** periodically audit principals and credentials, rotate any remaining long-term keys on a defined maximum interval, enforce/monitor MFA, and detect/remove unused identities, permissions, and cross-account roles.

**Evidence reviewed:** `docs/sec06-bp03-interactive-access-evidence.md` records an MFA condition on `DepGuardOperator` assuming `DepGuardDeployRole`; several policy documents and roles were manually inspected. No periodic credential audit, credential-rotation interval, IAM Access Analyzer unused-access review, automated deprovisioning, or credential age compliance report was identified.

**Assessment rationale:** the MFA condition is a positive control on one trust relationship, but it does not demonstrate a periodic audit-and-rotation program across the workload identities.

**Evidence needed:** IAM credential report; rotation standard and logs; MFA coverage report; unused credential/role review; deprovisioning tickets or automation; recurring audit records.

## SEC03 — Permissions management

### SEC03-BP01 — Grant least privilege access in workload components

**Status: PARTIALLY_IMPLEMENTED**\
**AWS BP risk label: High**

**AWS intent:** distinct workload-component identities; least-privilege permissions; temporary credentials; automatic detection of unused permissions/drift; clear permission ownership and review cadence.

**Evidence reviewed:** `create-harness.example.json` configures only the `analyze_manifest` inline function and allowlists `@analyze_manifest`. `depguard/agentcore_client.py` enforces `_ALLOWED_TOOL_NAME = "analyze_manifest"`, validates the input contract, rejects unexpected tools before execution, and bounds tool input. `docs/sec03-bp02-authorization-model.md` records resource-scoped `DepGuardHarnessInvoke`, a separate AgentCore execution identity, and a trust policy with `aws:SourceAccount` and `aws:SourceArn`. IAM fixture v2 constrains `sts:GetServiceBearerToken` with `sts:AWSServiceName = ecr-public.amazonaws.com`; `docs/iam-remediation-evidence.md` records a role-based simulation allowing ECR Public and implicitly denying CodeArtifact for that statement.

**Assessment rationale:** application tool capability is tightly allowlisted and there is meaningful identity separation and a targeted IAM least-privilege improvement. The role policy still includes a `Resource: "*"` statement whose scope is narrowed by a condition; this is not equivalent to resource scoping. Full permissions inventory, effective permission audit across all principals, automated unused-permission detection, drift detection, and review cadence are not demonstrated.

**Evidence needed:** complete attached/inline role policy export; trust and resource policy review; Access Analyzer unused access; service-last-accessed data; permission-boundary/SCP context; periodic access review owner and results.

### SEC03-BP02 — Use scalable and centralized permissions management in your workload

**Status: PARTIALLY_IMPLEMENTED**\
**AWS BP risk label: High**

**AWS intent:** centralize workload authorization decisions; ensure consistent decisions; version and audit policies; use scalable roles/attributes/policies without per-user maintenance.

**Evidence reviewed:** `docs/sec03-bp02-authorization-model.md` documents IAM-based invocation authorization scoped to an exact Harness ARN, the Harness allowlist, local fail-closed tool authorization, and a separate execution identity/trust policy. It also explicitly states that the prototype does not demonstrate a centralized application-level policy decision service, shared dynamic authorization policy store, per-tenant authorization, delegated permissions, or resource-level business entitlements.

**Assessment rationale:** AWS IAM and the Harness/local allowlist provide layered, consistent coarse-grained authorization for the current single-capability prototype. The desired centralized application decision, policy version/audit lifecycle, and attribute/tenant-scale model are not demonstrated. The documentation's decision not to introduce Verified Permissions/Cedar solely for this prototype is proportionate, but should be revisited if multi-tenancy or delegated authorization is introduced.

**Evidence needed:** policy-as-code/version control and approval workflow; authorization decision log; central policy evaluation boundary if business entitlements emerge; drift reconciliation between Harness and local allowlists.

### SEC03-BP03 — Analyze public and cross-account access

**Status: PARTIALLY_IMPLEMENTED**\
**AWS BP risk label: Low**

**AWS intent:** maintain inventory of public/cross-account resource access and internal sensitive-resource access; monitor continuously; require approval for public exposure; alert owners to unexpected access changes.

**Evidence reviewed:** `docs/sec03-bp03-access-analyzer-evidence.md` records an external-access IAM Access Analyzer in `us-east-1`, zone of trust `Current account`, state `ACTIVE`, with zero active findings at the observation time (2026-11-27). The document explicitly limits this to supported resource types/policy forms and one region; no internal-access or unused-access analyzer was enabled, full AgentCore coverage was not independently demonstrated, and no automated notification/remediation workflow was validated.

**Assessment rationale:** external-access analysis is enabled and produces a bounded point-in-time result. Organization-wide and multi-region coverage, internal access analysis, continuous alert routing, and documented public-access approval are not established.

**Evidence needed:** analyzer scope/config exports; organization-level delegated administrator and multi-region coverage; internal/unused analyzers where appropriate; findings archive; alert routing and access approval process.

### SEC03-BP04 — Share resources securely within your organization

**Status: NOT_DEMONSTRATED** *(non-applicability candidate)*\
**AWS BP risk label: Medium**

**AWS intent:** use sharing scoped to trusted identities/resources/networks; monitor shares and alert on unexpected external sharing; maintain approved-share baseline; reuse foundational resources securely.

**Evidence reviewed:** `docs/sec03-bp04-bp05-resource-sharing.md` records zero AWS RAM resource shares and zero resources shared by the inspected account in `us-east-1` on 2026-11-27. It states the current prototype is single-account and no organizational cross-account sharing requirement has been demonstrated.

**Assessment rationale:** no organizational resource-sharing use case was identified in the inspected workload. The source document calls this provisionally Not Applicable, but the four-state review model used here does not include a separate N/A state. Therefore it is retained as NOT_DEMONSTRATED with a non-applicability candidate, not treated as a confirmed control failure. AWS RAM observations are regional and do not cover every cross-account access mechanism.

**Evidence needed:** workload owner confirmation that no organizational cross-account sharing is required; resource inventory/regions; reassess when shared foundational resources or multi-account deployment is introduced.

### SEC03-BP05 — Share resources securely with a third party

**Status: NOT_DEMONSTRATED** *(non-applicability candidate)*\
**AWS BP risk label: Medium**

**AWS intent:** grant third-party access through scoped cross-account IAM roles and temporary credentials, unique external IDs, revocation capability, and regular access audits.

**Evidence reviewed:** `docs/sec03-bp04-bp05-resource-sharing.md` records zero AWS RAM shares received from external accounts and no demonstrated third-party resource-sharing dependency in the current single-account prototype. The external-access analyzer in `us-east-1` reported zero active findings for supported resource types at the time observed.

**Assessment rationale:** no third-party resource-sharing requirement was identified. The source document calls this provisionally Not Applicable. Because the review status set has no N/A value and the regional inspection does not cover all possible external-access mechanisms, this remains NOT_DEMONSTRATED with a non-applicability candidate.

**Evidence needed:** owner confirmation of no third-party AWS resource access; full IAM/resource-policy review; regional/account scope; revisit if a SaaS/partner/vendor assumes a role or consumes shared resources.

### SEC04-BP01 — Configure service and application logging

**Status: PARTIALLY_IMPLEMENTED**\
**AWS BP risk label: High**

**AWS intent:** capture security-relevant events across workload components, centralize and retain logs under defined policies, protect log access/integrity, mask sensitive data, and make logs queryable for response.

**Evidence reviewed:** `docs/sec04-bp01-logging-evidence.md` records a CloudWatch Logs group for the AgentCore Runtime in `us-east-1`, Standard log class, 61 streams, approximately 2.74 MB stored, and recent runtime-session-specific streams. The Lambda log group `/aws/lambda/DepGuardScanFunction` was separately recorded with two streams and approximately 922 bytes. The evidence document explicitly states that event contents were not inspected.

**Gaps/limitations in the recorded evidence:** both log groups were configured `Never expire`; no metric or subscription filters were observed in the AgentCore group; deletion protection and data protection were not configured there; log access permissions and full application event coverage were not audited; no masking validation or automated log-processing/alert workflow was demonstrated. No customer-managed KMS key was shown, but the evidence correctly notes that this does not prove CloudWatch Logs is unencrypted.

**Assessment rationale:** service/runtime logging is demonstrably present and receives recent activity. Retention governance, protection, data minimization, permissions, coverage, and operational use are incomplete or unverified.

**Evidence needed:** exported log-group configuration for all workload log groups; KMS/encryption evidence; resource policies and IAM access review; retention approval; data-protection/masking tests; application security-event coverage; centralized query/alert/SIEM integration.

### SEC04-BP02 — Prepare metrics, alarms, and dashboards

**Status: PARTIALLY_IMPLEMENTED**\
**AWS BP risk label: Medium**

**AWS intent:** define actionable security metrics and baselines, provide useful workload dashboards, and alert the right responders on threshold breaches while protecting metric/dashboard configuration.

**Evidence reviewed:** `docs/sec04-bp02-metrics-evidence.md` records eight CloudWatch metrics under the `Bedrock-AgentCore` namespace with DepGuard Harness/Runtime dimensions. Invocation, Errors, SystemErrors, UserErrors, Throttles, Latency, and Duration observations were recorded at selected five-minute datapoints. The same document records zero custom dashboards and zero CloudWatch alarms at observation time; 12 AWS automatic dashboards were visible.

**Gaps/limitations in the recorded evidence:** no dedicated DepGuard dashboard or alarms; no alert-notification workflow; no baseline or operational thresholds; datapoints were sparse and not collected identically across every metric. The Duration unit/semantics were not independently verified and its values matched Latency exactly, so it should not be treated as an independent signal without validation.

**Assessment rationale:** useful service metrics are available and can be filtered to the workload, but they are not shown to be converted into actionable monitored signals and response notifications.

**Evidence needed:** metric definitions and units; selected security KPIs and baseline period; alarm thresholds/actions; SNS/on-call routing; dashboard access controls; test evidence that alerting reaches the right responder.

## SEC05 — Protecting networks

### SEC05-BP01 — Create network layers

**Status: PARTIALLY_IMPLEMENTED**\
**AWS BP risk label: High**

**AWS intent:** design network layers according to component purpose/data sensitivity, isolate internet-facing components from internal-only components, and enforce control points at layer boundaries.

**Evidence reviewed:** `docs/sec05-network-protection-evidence.md` records AgentCore Runtime `harness_DepGuardSentinel-xg5UWVFic3`, version 2, status READY, `networkMode: PUBLIC`, and no customer-managed VPC network configuration in the inspected Runtime configuration. The architecture distinguishes the managed AgentCore Runtime from the local Python caller-side tool dispatch. The local Red Team adapter binds to `127.0.0.1:8787`.

**Assessment rationale:** loopback binding limits the development adapter to the local host, and AWS-managed service boundaries exist. However, a customer-managed layered network topology for the runtime was not demonstrated. `PUBLIC` does not prove anonymous access, but it does not establish VPC network-layer segmentation either. The managed service's internal controls were not independently assessed.

**Evidence needed:** current Runtime network configuration export; end-to-end data-flow and trust-boundary diagram; explanation of why PUBLIC mode meets workload risk requirements; documented network controls at service boundaries; VPC topology if a VPC mode is adopted.

### SEC05-BP02 — Control traffic flow within your network layers

**Status: NOT_DEMONSTRATED**
**AWS BP risk label: High**

**AWS intent:** allow only required ingress/egress flows between clients, dependencies, and components, accounting for public/private paths and data sensitivity; prefer narrow point-to-point connectivity over broad peering.

**Evidence reviewed:** `docs/sec05-network-protection-evidence.md` records `networkMode: PUBLIC`, no customer-managed VPC network configuration, and `AccessDeniedException` when the available identities attempted to inspect the Runtime resource policy (lines 41-43, 66-83, 129-133). `docs/architecture-trust-boundaries-20261122.md` states that PUBLIC does not establish network isolation or egress restriction and describes the local dispatch allowlist (lines 96-100, 185, 420-436). `depguard/agentcore_client.py` permits only `analyze_manifest` (lines 17-19, 129-132). `scripts/redteam_adapter.py` binds to `127.0.0.1`; its token is optional in local development and `GET /health` is unauthenticated (lines 847-856, 872, 932-944).

**Assessment rationale:** The reviewed workload evidence does not demonstrate least-privilege network-flow controls across its network layers. The inspected AgentCore Runtime configuration reports networkMode: PUBLIC and no customer-managed VPC network configuration. No workload flow inventory or verified ingress/egress restrictions covering connection initiators, destinations, ports, protocols, and network-layer boundaries were supplied. The Harness tool allowlist and IAM invocation scope are application and identity authorization controls, not substitutes for network-layer traffic controls. The loopback-bound Red Team adapter is a local test interface and does not establish network segmentation for the deployed workload. Runtime resource policy inspection was denied for the available identities; this is an evidence limitation, not proof that the policy is absent.

**Evidence needed:** workload flow inventory identifying connection initiators, destinations, ports, protocols, and trust boundaries; current Runtime and endpoint network configuration and resource policies; verified ingress/egress restrictions or equivalent managed-service network controls; owner-reviewed rationale for PUBLIC mode; and network-boundary tests.

### SEC05-BP03 — Implement inspection-based protection

**Status: NOT_DEMONSTRATED**\
**AWS BP risk label: Medium**

**AWS intent:** inspect and authorize traffic crossing network layers using explicit rules, current threat intelligence, deviations from baseline, and tighter controls near sensitive data.

**Evidence reviewed:** `docs/sec05-network-protection-evidence.md` records zero customer-managed AWS Network Firewall resources visible in `us-east-1` during the 2026-11-27 inspection. It explicitly says the assessment did not establish a VPC path used by the PUBLIC AgentCore Runtime and did not verify alternatives such as Traffic Mirroring, VPC Flow Logs, IDS/IPS, or other inspection services.

**Assessment rationale:** no inspection-based network-protection architecture associated with the workload was demonstrated. Absence of Network Firewall alone is not evidence that every possible inspection capability is absent, especially where the Runtime's managed network path has not been established.

**Evidence needed:** architecture and route-path evidence; VPC Flow Logs/Traffic Mirroring or equivalent configuration where applicable; firewall/IDS/IPS rules and traffic baselines; inspection alert and response tests; documented determination if inspection is not applicable to a managed PUBLIC runtime.

### SEC05-BP04 — Automate network protection

**Status: NOT_DEMONSTRATED**\
**AWS BP risk label: Medium**

**AWS intent:** maintain network-protection templates in version control; automatically test and deploy them through staged pipelines with policy/static checks and approvals.

**Evidence reviewed:** the tracked repository tree at the selected commit did not contain Terraform, CloudFormation, CDK, SAM, or equivalent network IaC paths in the inspected set. `.github/workflows/ci.yml` automates Python dependency audit, compilation, and unit tests; it does not deploy network infrastructure, validate VPC/subnet/route/firewall templates, detect network drift, or enforce network policy.

**Assessment rationale:** there is an application CI pipeline, but the evidence does not establish a network protection template/policy pipeline. Because the inspected Git tree is not every external deployment system, status is NOT_DEMONSTRATED rather than a universal claim that no such pipeline exists.

**Evidence needed:** source-of-truth IaC repositories; network policy template tests; staging-to-production promotion; drift detection; approval and rollback records; or an explicit owner-confirmed statement that no customer-managed network controls are in scope.

## SEC06 — Protecting compute

### SEC06-BP01 — Perform vulnerability management

**Status: PARTIALLY_IMPLEMENTED**\
**AWS BP risk label: High**

**AWS intent:** scan development and running environments, prioritize by workload context, use immutable replacement where possible, maintain a remediation backlog with timelines, and review aging findings/exceptions.

**Evidence reviewed:** `docs/sec06-bp01-vulnerability-management.md` records `requirements.txt` pinning `boto3==1.44.7`, GitHub Dependency Graph and Dependabot alerts/security updates, weekly updates for pip and GitHub Actions, and no open Dependabot alerts at observation time. `docs/sec06-bp05-compute-protection-evidence.md` records `pip-audit==2.10.1` in CI and a successful CI run that also compiled sources and ran tests. It records CodeQL success on `main`, not the hackathon branch. The README and analyzer state that the npm manifest analyzer does not query vulnerability databases and uses `NOT_ASSESSED` where no advisory evidence exists.

**Gaps/limitations:** no complete vulnerability coverage of deployed Lambda/AgentCore compute was demonstrated; Amazon Inspector scanning of the deployed Lambda was not enabled/obtained; no risk-based remediation SLA/backlog or aging-exception process was identified; one CodeQL result applied to main and the document says branch analysis was pending at its observation date.

**Assessment rationale:** dependency monitoring and automated Python dependency auditing are meaningful controls, but they do not amount to full vulnerability management across build and runtime environments.

**Evidence needed:** current CI run on reviewed commit/branch; SBOM/transitive dependency coverage; deployed artifact/runtime scanning; Inspector or equivalent evidence where supported; remediation backlog/SLA/exception review; immutable replacement/patch process.

### SEC06-BP02 — Provision compute from hardened images

**Status: PARTIALLY_IMPLEMENTED**\
**AWS BP risk label: High**

**AWS intent:** provision compute from hardened baseline images, use trusted registries and verify signatures, keep approved images/libraries in controlled registries, and rescan/rebuild on a schedule.

**Evidence reviewed:** `docs/sec06-bp02-hardened-images-evidence.md` records AgentCore Runtime container URI `public.ecr.aws/i0n3d3i5/harness-us-east-1:latest`, Harness `EnvironmentArtifact: null`, no custom customer-built image process established, and Lambda `DepGuardScanFunction` as ZIP/Python 3.13/x86_64 with automatic runtime management. The document also records Dependabot, `pip-audit`, and CodeQL controls for application source/dependencies.

**Gaps/limitations:** no image digest or publisher provenance verification, hardened baseline, signature verification, private approved registry, image scanning, scheduled customer-managed rebuild, or proof that the runtime image is customer-built. The public ECR URI and `latest` tag do not prove the image is vulnerable or untrusted; they mean provenance/immutability were not established in the inspected evidence.

**Assessment rationale:** managed Lambda runtime updates and dependency/source scanning provide supporting compute hygiene, but the customer-managed hardened-image and provenance outcomes are not demonstrated.

**Evidence needed:** current Runtime image digest/provenance and AWS provider ownership boundary; image signing/scanning evidence; baseline configuration; trusted registry controls; rebuild/rescan cadence; deployed artifact mapping.

### SEC06-BP03 — Reduce manual management and interactive access

**Status: PARTIALLY_IMPLEMENTED**\
**AWS BP risk label: Medium**

**AWS intent:** capture authorized compute operations in runbooks/automation, trigger them automatically when appropriate, restrict direct interactive access to emergencies, and log/review every manual action.

**Evidence reviewed:** `docs/sec06-bp03-interactive-access-evidence.md` records a Harness allowlist restricted to `analyze_manifest`, local fail-closed tool authorization, and absence of `InvokeAgentRuntimeCommand`/`InvokeAgentRuntimeCommandShell` in the inspected identity-based policy documents for the named developer/operator/deploy principals. It also documents separate scoped deployment policies and an MFA condition for `DepGuardOperator` assuming `DepGuardDeployRole`.

**Gaps/limitations:** the same evidence says `DepGuardDeveloperRole` has deployment/resource-management capabilities and must not be described as read-only. Runtime and DEFAULT endpoint resource-based policies were not inspected because `GetResourcePolicy` returned `AccessDeniedException`. No emergency-only access process, full runbook automation coverage, or audit/review of every manual maintenance session was demonstrated.

**Assessment rationale:** model tool access and some IAM paths are constrained, but this does not fully establish operational compute access management. The missing resource policies mean effective access cannot be concluded for all runtime command/shell paths.

**Evidence needed:** authorized read-only Runtime and endpoint resource-policy exports; full principal/effective-permission matrix; automation/runbooks; break-glass process; CloudTrail/session logs and periodic manual-access reviews.

### SEC06-BP04 — Validate software integrity

**Status: NOT_DEMONSTRATED**\
**AWS BP risk label: Medium**

**AWS intent:** obtain artifacts from trusted sources; verify publisher signatures/certificates; cryptographically sign internal software and verify signatures before execution.

**Evidence reviewed:** `docs/sec06-bp04-software-integrity-evidence.md` records eight inspected Git commits with Git signature status `N` (unsigned); `.github/workflows/ci.yml` uses `actions/checkout@v7` and `actions/setup-python@v7` tags rather than full commit SHAs; `requirements.txt` pins `boto3==1.44.7` without hashes. The runtime image uses a `latest` tag and digest/provenance/signature were not verified. The SHA-256 token digest in `depguard/approval_binding.py` is explicitly a test-fixture approval-token mechanism, not a software artifact signing mechanism.

**Assessment rationale:** version pinning, tests, and token hashing do not establish publisher signature verification or signed build provenance. The inspected evidence does not show artifact signing or verification before deployment/execution.

**Evidence needed:** signed commits/releases; action SHA pinning; dependency hash/signature verification; artifact build attestations; signed package/container output; deploy-time signature verification and provenance policy.

### SEC06-BP05 — Automate compute protection

**Status: PARTIALLY_IMPLEMENTED**\
**AWS BP risk label: Medium**

**AWS intent:** automate scanning and patching, verify image/dependency provenance and integrity, ensure dependencies are current and signed, and trigger remediation when non-compliance is detected with a controlled override.

**Evidence reviewed:** `docs/sec06-bp05-compute-protection-evidence.md` records Lambda runtime management `Auto`, CI `pip-audit` for `requirements.txt`, a successful CI run on `hackathon/well-architected-review` at an earlier commit, and CodeQL success on `main`. `.github/dependabot.yml` schedules weekly pip and GitHub Actions update checks.

**Gaps/limitations:** no Lambda code-signing configuration was associated with the function; Inspector scanning of the deployed Lambda was not demonstrated; automated remediation/patch deployment is absent from the evidence; CodeQL had not yet been shown on the hackathon branch in the dated document; runtime `Auto` management does not patch application dependencies or verify signed artifacts.

**Assessment rationale:** dependency audits, update checks, source analysis, and managed runtime updates automate parts of compute protection. Artifact signing, deployed workload scanning, and automated remediation remain unproven.

**Evidence needed:** current branch CI/security scan results; deployed-artifact scanning; Lambda code-signing configuration; artifact provenance/signing; patch/remediation orchestration and override/audit process.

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

### SEC10-BP01 — Identify key personnel and external resources

**Status: NOT_DEMONSTRATED**\
**AWS BP risk label: High**

**AWS intent:** maintain a current list of primary/backup responders, roles, responsibilities, two contact methods per person, relevant vendors/partners/providers/regulators, responder access/context, and scheduled/event-driven review.

**Evidence reviewed:** `SECURITY.md` describes private vulnerability reporting through GitHub's private vulnerability reporting feature or maintainer contact. `CONTRIBUTING.md` instructs contributors to explain security impact and trust boundaries. `docs/threat-model.md` records an adversary model and security objectives.

**Assessment rationale:** vulnerability disclosure guidance and named repository ownership are not an incident-response contact roster. No current responder roster, backup/escalation contacts, external provider/regulator list, contact verification cadence, or ready-to-use responder access inventory was identified in the inspected repository.

**Evidence needed:** approved incident contact roster; primary/secondary roles and two contact methods; AWS Support/IR engagement path; third-party/vendor and regulator contacts as applicable; update cadence and last verification.

### SEC10-BP02 — Develop incident management plans

**Status: NOT_DEMONSTRATED**\
**AWS BP risk label: High**

**AWS intent:** documented roles/RACI, communication channels including an out-of-band backup, severity/escalation criteria, integration with organization-wide IR, AWS support engagement, and scheduled plan tests/reviews.

**Evidence reviewed:** `docs/threat-model.md` documents assets, trust boundaries, adversarial capabilities, controls, and residual risks. `docs/red_team_checklist.md` defines controlled test scenarios and test-environment constraints. `SECURITY.md` covers vulnerability reporting.

**Assessment rationale:** these documents describe security engineering and disclosure, not an incident management plan. No incident RACI, event severity taxonomy, out-of-band communication channel, escalation path, AWS response engagement process, or plan review/test record was identified.

**Evidence needed:** workload incident response plan; RACI and contact references; severity definitions and escalation; secure/out-of-band communications; AWS Support/incident engagement instructions; exercise/review records.

### SEC10-BP03 — Develop and test security incident response playbooks

**Status: NOT_DEMONSTRATED**\
**AWS BP risk label: Medium**

**AWS intent:** maintain technical response playbooks for anticipated incident types and detection alerts, with concrete steps, queries, expected outcomes, prerequisites, stakeholders, and tested updates.

**Evidence reviewed:** `docs/red_team_checklist.md` defines attack-test scenarios T01–T09, including prompt override, false authority, indirect injection, scope creep, prompt-fragment disclosure, approval bait-and-switch, argument injection, and verdict mimicry. `docs/threat-model.md` maps threats to controls.

**Assessment rationale:** adversarial test cases are not incident-response playbooks. They test whether the workload behaves within security boundaries; they do not define how responders contain, investigate, eradicate, recover, preserve evidence, or communicate during a real incident. No event-driven alert playbooks or responder procedures were identified.

**Evidence needed:** playbooks for credential exposure, unauthorized access, data disclosure, runtime compromise, dependency compromise, and relevant AWS detections; executable queries/commands; evidence preservation; stakeholders; test results and update history.

### SEC10-BP04 — Run simulations

**Status: PARTIALLY_IMPLEMENTED**\
**AWS BP risk label: Medium**

**AWS intent:** regularly exercise incident-response roles, tools, and communications; choose realistic scenarios; capture after-action reports and track improvements; include less common attack vectors.

**Evidence reviewed:** `docs/red_team_checklist.md` records a baseline of nine adversarial scenarios, seven executed through AgentCore and two through local components, with 40/40 configured checks passing in the 2026-11-21 evidence. The checklist carefully distinguishes AgentCore-backed tests from local component tests and documents limitations of T04/T05/T06. `docs/security-evidence-index-20261122.md` further distinguishes live invocations, simulated client integration, and unit tests.

**Assessment rationale:** structured adversarial testing is a meaningful security exercise and tests some attack vectors relevant to the workload. However, the evidence does not show incident-response team participation, responder roles, escalation/communications practice, operational containment/recovery, a recurring exercise schedule, or after-action improvement tracking. The Red Team PASS results must not be promoted into proof of incident response readiness.

**Evidence needed:** exercise calendar; participants/roles; injects and response objectives; communications/escalation; containment and recovery steps; after-action report; assigned improvements with owner/due date/closure.

### SEC10-BP05 — Establish a framework for learning from incidents

**Status: NOT_DEMONSTRATED**\
**AWS BP risk label: Medium**

**AWS intent:** perform structured blameless reviews after qualifying incidents, use consistent prompts, assign improvement owners/timelines, and track improvements to completion.

**Evidence reviewed:** The Red Team checklist records nine adversarial scenarios, execution-scope distinctions, observed outcomes, and limitations. The security evidence index distinguishes AWS LIVE invocations, simulated integration, and unit tests while retaining verification scope. The architecture document records residual risks and review/change-control requirements. These are security testing and engineering evidence records, not incident postmortems or a formal incident-action tracking framework.

**Assessment rationale:** documenting test results and engineering limitations is positive learning hygiene, but the reviewed materials do not establish an incident postmortem process, triggering threshold, blameless review template, ownership/due dates, or completion tracking for incident-derived actions.

**Evidence needed:** post-incident review policy/template; threshold; sample redacted review; action register with owner/due date/status; evidence of lessons feeding playbooks/tests/architecture.

## SEC11 — Application security

### SEC11-BP01 — Embed security ownership in workload teams, and train for application security

**Status: NOT_DEMONSTRATED**\
**AWS BP risk label: Medium**

**AWS intent:** workload teams own security decisions; builders receive threat-model/secure-coding training; security champions/guardians exist; documented review responsibilities and self-service secure configurations are available.

**Evidence reviewed:** `CONTRIBUTING.md` documents security guidelines for contributors, including read-only analysis, tool allowlisting, fail-closed behavior, untrusted content handling, and tests for security-sensitive changes. `RULES.md` documents workload-level security rules and enforcement mapping. `docs/threat-model.md` identifies assets and trust boundaries.

**Assessment rationale:** written project-level security expectations exist. No evidence demonstrates team roles/ownership model, training completion, security champions, review escalation criteria, or self-service secure configuration catalog. Documentation alone does not establish a training or ownership program.

**Evidence needed:** RACI/security ownership; training records; security champions/guardians; review triggers and approver roles; approved secure templates/configurations.

### SEC11-BP02 — Follow established secure coding guidelines

**Status: PARTIALLY_IMPLEMENTED**\
**AWS BP risk label: Medium**

**AWS intent:** apply stack-specific secure coding guidelines consistently, embed them in review and automated scans, and update guidance as threats/language features evolve.

**Evidence reviewed:** `CONTRIBUTING.md` gives project-specific security guidance: keep analysis read-only, preserve the explicit tool allowlist, fail closed on unsupported/malformed requests, treat user/package content as untrusted, avoid committing credentials/private configuration, use synthetic identifiers, add tests for security-sensitive changes, and document assumptions/residual risks. `RULES.md` provides a detailed enforcement map. The code includes defensive input validation, bounded input, strict JSON parsing, duplicate-key rejection, and no shell/network/file operations in the analyzer.

**Gaps/limitations:** the guidance is project-specific and substantially focused on the agent's trust boundary. The inspected materials do not establish a broader secure coding standard covering all application security domains, required peer-review checks, systematic security lint/SAST gates across branches, or scheduled guideline maintenance.

**Assessment rationale:** concrete secure coding rules are present and reflected in implementation/tests, but systematic organization-wide adoption, review enforcement, and update governance are not demonstrated.

**Evidence needed:** secure coding standard mapped to Python/AWS services; review checklist/mandatory checks; SAST rules and branch coverage; periodic guideline review and training records.

### SEC11-BP03 — Automate testing throughout the development and release lifecycle

**Status: PARTIALLY_IMPLEMENTED**\
**AWS BP risk label: Medium**

**AWS intent:** run security tests automatically at multiple lifecycle stages; provide prompt developer feedback; test functional and non-functional security/reliability requirements; track findings to remediation with fix guidance.

**Evidence reviewed:** `.github/workflows/ci.yml` runs on pushes to `main` and `hackathon/**`, pull requests to `main`, and manual dispatch. It uses `permissions: contents: read`, checkout with `persist-credentials: false`, Python 3.13 setup, dependency install, `pip-audit==2.10.1`, `compileall`, and `unittest discover`. The repository includes extensive unit/component tests for manifest validation, allowlisting, approval binding fixtures, confidentiality, data classification, and Red Team evidence. `docs/sec06-bp05-compute-protection-evidence.md` records a successful CI run for a prior hackathon-branch commit and CodeQL success on `main` at the time of observation.

**Gaps/limitations:** the workflow shown has one CI job and does not demonstrate deployment-stage security verification, DAST, runtime testing, coverage of every release artifact, security finding lifecycle/SLAs, or branch-specific CodeQL results for the reviewed `c8201cd` commit. Some controls are evidence from earlier commits and dates, not a live re-run on this baseline.

**Assessment rationale:** security-relevant automated checks are integrated into CI, but lifecycle coverage and closed-loop finding management are incomplete or unverified.

**Evidence needed:** current CI run for reviewed commit; CodeQL/SAST result on the branch; release/deployment security tests; DAST/API tests; artifact provenance; finding triage/owner/SLA and closure evidence; test gates for every release path.

### SEC11-BP04 — Perform regular penetration testing

**Status: NOT_DEMONSTRATED**\
**AWS BP risk label: High**

**AWS intent:** conduct scheduled and change-triggered penetration tests, remediate findings before release, identify tests that automation should cover, and continuously improve testing/guidance.

**Evidence reviewed:** `docs/red_team_checklist.md` records adversarial model/prompt and local-component test scenarios. It explicitly says T07 and T08 are local component tests rather than AgentCore model invocations, and states that the baseline is not an independent security audit or formal proof. The evidence index records selected live AgentCore scenarios and simulated/local tests.

**Assessment rationale:** adversarial security tests exist, but the evidence does not establish a regular penetration-testing program against the application/API/cloud deployment, independent tester scope, scheduled/change-triggered tests, remediation-before-release criteria, or a findings-to-automation feedback loop. The existing Red Team suite is not by itself proof of a conventional penetration test.

**Evidence needed:** pentest scope/methodology and authorization; tester independence/qualification; regular and change-triggered schedule; cloud/API/application test reports; remediation tracking; regression tests created from findings.

### SEC11-BP05 — Conduct code reviews

**Status: NOT_DEMONSTRATED**\
**AWS BP risk label: Medium**

**AWS intent:** require a reviewer other than the author to approve each change before merge/deployment; include security/design review; automate repetitive checks so reviewers focus on logic/design.

**Evidence reviewed:** repository `CONTRIBUTING.md` describes the expected PR contents and security considerations. The GitHub connector read the current PR #1 metadata: it is open and draft, and the review list returned no review submissions. The CI workflow runs compilation, dependency audit, and tests, but it does not prove human review approval.

**Assessment rationale:** PR guidance exists, but the inspected PR snapshot does not show an approval and there is no inspected evidence of branch protection/required reviews or a policy that every change is approved by a different person. A draft PR with no reviews cannot substantiate this desired outcome.

**Evidence needed:** branch protection/ruleset requiring at least one non-author approval; review history for merged changes; CODEOWNERS/security reviewer assignments; bypass restrictions; evidence that required checks and review gate apply to protected branches.

### SEC11-BP06 — Centralize services for packages and dependencies

**Status: PARTIALLY_IMPLEMENTED**\
**AWS BP risk label: Medium**

**AWS intent:** maintain visibility of third-party dependencies, deliberate approval of new packages, preserve build availability if upstream registries fail, and use centralized/package services appropriate to the organization.

**Evidence reviewed:** `requirements.txt` pins `boto3==1.44.7`. `.github/dependabot.yml` monitors pip and GitHub Actions dependencies weekly. `docs/sec06-bp01-vulnerability-management.md` records GitHub Dependency Graph and Dependabot Alerts/update checks, with one displayed Python dependency at the time of inspection. CI runs `pip-audit` against the declared Python requirements. The analyzer's purpose is to inspect npm manifests and identify dependency metadata risks but it does not resolve packages or query vulnerability databases.

**Gaps/limitations:** no private package registry/proxy/cache, centralized approved package source, explicit new-dependency approval workflow, or reproducible offline/upstream-outage strategy was demonstrated. The single direct Python dependency observed in the dated Dependency Graph should not be interpreted as proof of complete transitive inventory or complete coverage of all environments.

**Assessment rationale:** dependency inventory/monitoring and vulnerability audit controls exist, but centralized package sourcing, approval governance, and resilience to public upstream outages are not demonstrated.

**Evidence needed:** full dependency/SBOM inventory; approved package source or registry proxy; package approval policy; integrity/hash verification; cache/upstream-outage test; dependency owner and exception process.

### SEC11-BP07 — Deploy software programmatically

**Status: NOT_DEMONSTRATED**\
**AWS BP risk label: High**

**AWS intent:** deploy the exact tested artifact repeatedly through a programmatic pipeline; externalize environment configuration; sign and verify packages; remove persistent human production access in favor of automated deployment.

**Evidence reviewed:** CI runs checks/tests but the inspected `.github/workflows/ci.yml` contains no deployment job. The architecture and integration documents describe local invocation and a local inline function; `docs/inline_function_integration.md` says the starter does not implement the deployment pipeline/Gateway/Cedar/approval components. The repository records a deployment role and AWS-managed resources, but that does not prove a CI/CD pipeline deploys immutable tested artifacts. SEC06-BP04 evidence records no signing/verification process.

**Assessment rationale:** programmatic deployment of a tested immutable artifact, environment configuration promotion, signing, and deployment verification are not demonstrated by the inspected repository workflow.

**Evidence needed:** deployment pipeline/workflow; artifact identity/digest promoted unchanged across environments; separated environment configuration; signing and verification gates; temporary deploy credentials; protected production environment approvals; audit of any persistent human access.

### SEC11-BP08 — Regularly assess security properties of the pipelines

**Status: PARTIALLY_IMPLEMENTED**\
**AWS BP risk label: High**

**AWS intent:** secure the pipelines as workloads; prevent users from editing/bypassing required security tests; scope pipeline permissions to least privilege and temporary credentials; prevent wrong-environment deploys; emit evidence to validate build environment integrity.

**Evidence reviewed:** `.github/workflows/ci.yml` declares `permissions: contents: read`, uses `actions/checkout@v7` with `persist-credentials: false`, sets a 10-minute job timeout, and runs on GitHub-hosted `ubuntu-latest`. These are positive minimization/credential-hygiene settings. Dependabot monitors GitHub Actions. `docs/sec06-bp04-software-integrity-evidence.md` records that actions are referenced by version tags rather than full commit SHAs.

**Gaps/limitations:** no inspected branch ruleset/required-check configuration establishes that teams cannot bypass or modify security tests. Actions are not pinned to full-length SHAs in the workflow. The workflow currently has no deployment/environment separation, temporary deployment credential flow, wrong-environment guardrail, artifact attestation, or build-runner integrity evidence. GitHub-hosted runner use alone is not proof of all build-environment properties.

**Assessment rationale:** the current test job uses read-only token permissions and disables persisted checkout credentials, but comprehensive pipeline governance/integrity controls are not demonstrated.

**Evidence needed:** repository rulesets/branch protection; permissions/bypass audit; full-SHA action pinning and update process; environment approvals and deployment boundaries; OIDC short-lived credentials if deployment is added; build provenance/attestation and runner trust controls.

## Next steps to reach a defensible final package

1. Refresh material AWS configuration evidence with authorized read-only queries: AgentCore Runtime/endpoint resource policies and network mode; IAM principals/roles/policies; Access Analyzer; CloudWatch retention/alarms; storage encryption/key policies; API Gateway/Lambda settings.
2. Collect the untracked V: evidence files separately; do not assume the public GitHub commit includes them.
3. Confirm non-applicability candidates with the workload owner.
4. Build the skill-native ledger from the 63 extracted pages, including exact total length, end index, non-truncated state, verbatim beginning/tail quotes, and shard <=5 BP self-checks.
5. Reconcile this manual matrix with the skill's schema and coverage audit. Do not mark `ACQUIRE_CORPUS` passed or claim official review completion until that audit validates.

## Primary repository references

- [Repository at reviewed commit](https://github.com/Jareth92/depguard-sentinel-agentcore/tree/c8201cd3a07c6d40e8418101f95a65559e87e2ba)
- [Prior WAFR status scaffold](https://github.com/Jareth92/depguard-sentinel-agentcore/blob/c8201cd3a07c6d40e8418101f95a65559e87e2ba/docs/war-review-after.md)
- [PR #1](https://github.com/Jareth92/depguard-sentinel-agentcore/pull/1)
