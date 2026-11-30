# DepGuard Sentinel — Manual Security Assessment (SEC01–SEC03)

**Assessment type:** Interim, manual, evidence-based review\
**Workload baseline:** `Jareth92/depguard-sentinel-agentcore` at commit `c8201cd3a07c6d40e8418101f95a65559e87e2ba`\
**Documentation source:** AWS Well-Architected Framework Security pillar TOC and individual SEC01–SEC03 BP pages supplied by the user (download snapshot dated 2026-11-29).\
**Scope:** 17 Best Practices across SEC01–SEC03.\
**Status:** Draft; not an official AWS Well-Architected Tool or Antigravity skill result.

## Method and status definitions

This assessment compares the AWS BP desired outcomes with evidence available in the versioned repository and the dated manual AWS observations recorded in its documentation. It does not imply that repository searches prove absence in AWS or in external operational systems.

- **IMPLEMENTED:** sufficient inspected evidence supports the relevant desired outcome for the current workload scope.
- **PARTIALLY_IMPLEMENTED:** one or more meaningful elements are implemented, but material outcome elements or coverage remain incomplete.
- **NOT_IMPLEMENTED:** inspected evidence explicitly shows the required capability/control is absent from the current workload design.
- **NOT_DEMONSTRATED:** the available evidence is insufficient to establish implementation or absence.

AWS's “Level of risk exposed if this best practice is not established” is the inherent BP risk label from its documentation. It is not a severity rating assigned to a DepGuard finding. No finding severity is assigned in this draft.

## Executive summary

| Question | BPs | Implemented | Partially implemented | Not implemented | Not demonstrated |
|---|---:|---:|---:|---:|---:|
| SEC01 — Securely operate your workload | 7 | 0 | 5 | 0 | 2 |
| SEC02 — Identity management | 5 | 0 | 2 | 0 | 3 |
| SEC03 — Permissions management | 5 | 0 | 3 | 0 | 2 |
| **Total** | **17** | **0** | **10** | **0** | **7** |

These are interim manual classifications. They are not the skill's canonical ledger and do not satisfy its corpus-read or coverage gates.

## SEC01 — Securely operate your workload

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

## Cross-cutting limitations

1. **Commit boundary:** source inspection is limited to files tracked at commit `c8201cd`. The 21 untracked files recorded in the local V: working copy were not inspected by this GitHub path.
2. **AWS freshness:** AWS console/CLI observations are dated mostly 2026-11-27. They are not live rechecks of current configuration.
3. **Permission gaps:** prior `AccessDenied` results for `GetResourcePolicy` and other IAM reads do not prove the resource policies or configurations are absent.
4. **Manual source records:** documents such as `docs/sec03-bp03-access-analyzer-evidence.md` and `docs/sec03-bp04-bp05-resource-sharing.md` are recorded observations; exports/screenshots were not consistently archived.
5. **No official scoring:** these classifications are manual working assessments. No maturity score, risk severity, or official AWS review finding is assigned.
6. **No remediation performed:** this assessment does not change source, AWS resources, IAM, CI, or deployments.

## Primary repository evidence

- [Architecture and trust boundaries](https://github.com/Jareth92/depguard-sentinel-agentcore/blob/c8201cd3a07c6d40e8418101f95a65559e87e2ba/docs/architecture-trust-boundaries-20261122.md)
- [Threat model](https://github.com/Jareth92/depguard-sentinel-agentcore/blob/c8201cd3a07c6d40e8418101f95a65559e87e2ba/docs/threat-model.md)
- [Security rules](https://github.com/Jareth92/depguard-sentinel-agentcore/blob/c8201cd3a07c6d40e8418101f95a65559e87e2ba/RULES.md)
- [SEC03 authorization model](https://github.com/Jareth92/depguard-sentinel-agentcore/blob/c8201cd3a07c6d40e8418101f95a65559e87e2ba/docs/sec03-bp02-authorization-model.md)
- [SEC03 Access Analyzer evidence](https://github.com/Jareth92/depguard-sentinel-agentcore/blob/c8201cd3a07c6d40e8418101f95a65559e87e2ba/docs/sec03-bp03-access-analyzer-evidence.md)
- [SEC03 resource sharing evidence](https://github.com/Jareth92/depguard-sentinel-agentcore/blob/c8201cd3a07c6d40e8418101f95a65559e87e2ba/docs/sec03-bp04-bp05-resource-sharing.md)
- [SEC05 network evidence](https://github.com/Jareth92/depguard-sentinel-agentcore/blob/c8201cd3a07c6d40e8418101f95a65559e87e2ba/docs/sec05-network-protection-evidence.md)
- [SEC06 software integrity evidence](https://github.com/Jareth92/depguard-sentinel-agentcore/blob/c8201cd3a07c6d40e8418101f95a65559e87e2ba/docs/sec06-bp04-software-integrity-evidence.md)
- [WAFR preparation status](https://github.com/Jareth92/depguard-sentinel-agentcore/blob/c8201cd3a07c6d40e8418101f95a65559e87e2ba/docs/war-review-after.md)

## Next review batches

- SEC04–SEC06: detection, network protection, compute protection.
- SEC07–SEC09: data classification, data at rest, data in transit.
- SEC10–SEC11: incident response and application security.

After all 52 BPs are manually assessed, reconcile the manual report with the official skill's required manifest, per-page self-check ledger, shard validation, coverage audit, and report schema. Until that reconciliation occurs, do not mark `ACQUIRE_CORPUS` as passed or represent this as an official skill run.
