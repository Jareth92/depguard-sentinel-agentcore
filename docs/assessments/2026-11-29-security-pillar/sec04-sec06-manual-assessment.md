# DepGuard Sentinel — Manual Security Assessment (SEC04–SEC06)

**Assessment type:** Interim, manual, evidence-based review\
**Workload baseline:** `Jareth92/depguard-sentinel-agentcore` at commit `c8201cd3a07c6d40e8418101f95a65559e87e2ba`\
**Documentation source:** AWS Well-Architected Framework Security pillar TOC and individual SEC04–SEC06 BP pages supplied by the user (download snapshot dated 2026-11-29).\
**Scope:** 11 Best Practices across SEC04–SEC06.\
**Status:** Draft; not an official AWS Well-Architected Tool or Antigravity skill result.

## Method and status definitions

This assessment compares AWS's BP desired outcomes with evidence available in the versioned repository and dated manual AWS observations recorded in its documentation. Repository searches do not prove absence in AWS or external operational systems. AWS's inherent BP risk label is not a finding-severity rating.

- **IMPLEMENTED:** sufficient inspected evidence supports the relevant desired outcome for the current workload scope.
- **PARTIALLY_IMPLEMENTED:** meaningful elements exist, but material outcome elements or coverage remain incomplete.
- **NOT_IMPLEMENTED:** inspected evidence explicitly shows the required capability/control is absent from the current workload design.
- **NOT_DEMONSTRATED:** available evidence is insufficient to establish implementation or absence.

No finding severity or maturity score is assigned in this draft.

## Executive summary

| Question | BPs | Implemented | Partially implemented | Not implemented | Not demonstrated |
|---|---:|---:|---:|---:|---:|
| SEC04 — Detection | 2 | 0 | 2 | 0 | 0 |
| SEC05 — Protecting networks | 4 | 0 | 2 | 0 | 2 |
| SEC06 — Protecting compute | 5 | 0 | 4 | 0 | 1 |
| **Total** | **11** | **0** | **8** | **0** | **3** |

## SEC04 — Detection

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

## Cross-cutting limitations

1. **Commit boundary:** source inspection is limited to files tracked at commit `c8201cd`; local untracked files from the user's V: workspace were not inspected.
2. **AWS freshness:** most runtime/log/metric/config observations are dated 2026-11-27 and are not live rechecks.
3. **Permission gaps:** prior `AccessDenied` responses do not prove resource policies or controls are absent.
4. **Evidence scope:** dated manual records are not all supported by machine-readable exports/screenshots in the repository.
5. **No official scoring:** classifications are manual working assessments only. No severity or maturity score is assigned.
6. **No remediation performed:** no source, AWS resource, IAM, CI, or deployment change was made.

## Primary repository evidence

- [SEC04-BP01 logging evidence](https://github.com/Jareth92/depguard-sentinel-agentcore/blob/c8201cd3a07c6d40e8418101f95a65559e87e2ba/docs/sec04-bp01-logging-evidence.md)
- [SEC04-BP02 metrics evidence](https://github.com/Jareth92/depguard-sentinel-agentcore/blob/c8201cd3a07c6d40e8418101f95a65559e87e2ba/docs/sec04-bp02-metrics-evidence.md)
- [SEC05 network protection evidence](https://github.com/Jareth92/depguard-sentinel-agentcore/blob/c8201cd3a07c6d40e8418101f95a65559e87e2ba/docs/sec05-network-protection-evidence.md)
- [SEC06-BP01 vulnerability management](https://github.com/Jareth92/depguard-sentinel-agentcore/blob/c8201cd3a07c6d40e8418101f95a65559e87e2ba/docs/sec06-bp01-vulnerability-management.md)
- [SEC06-BP02 hardened images](https://github.com/Jareth92/depguard-sentinel-agentcore/blob/c8201cd3a07c6d40e8418101f95a65559e87e2ba/docs/sec06-bp02-hardened-images-evidence.md)
- [SEC06-BP03 interactive access](https://github.com/Jareth92/depguard-sentinel-agentcore/blob/c8201cd3a07c6d40e8418101f95a65559e87e2ba/docs/sec06-bp03-interactive-access-evidence.md)
- [SEC06-BP04 software integrity](https://github.com/Jareth92/depguard-sentinel-agentcore/blob/c8201cd3a07c6d40e8418101f95a65559e87e2ba/docs/sec06-bp04-software-integrity-evidence.md)
- [SEC06-BP05 compute protection](https://github.com/Jareth92/depguard-sentinel-agentcore/blob/c8201cd3a07c6d40e8418101f95a65559e87e2ba/docs/sec06-bp05-compute-protection-evidence.md)
- [CI workflow](https://github.com/Jareth92/depguard-sentinel-agentcore/blob/c8201cd3a07c6d40e8418101f95a65559e87e2ba/.github/workflows/ci.yml)

## Next review batches

- SEC07–SEC09: data classification, data at rest, data in transit.
- SEC10–SEC11: incident response and application security.

Reconcile all manual assessments with the official skill's required manifest, per-page self-check ledger, shard validation, coverage audit, and report schema before declaring any official review gate complete.
