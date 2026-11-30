# DepGuard Sentinel — Manual Security Assessment (SEC10–SEC11)

**Assessment type:** Interim, manual, evidence-based review\
**Workload baseline:** `Jareth92/depguard-sentinel-agentcore` at commit `c8201cd3a07c6d40e8418101f95a65559e87e2ba`\
**Documentation source:** AWS Well-Architected Framework Security pillar TOC and individual SEC10–SEC11 BP pages supplied by the user (download snapshot dated 2026-11-29).\
**Scope:** 13 Best Practices across SEC10–SEC11.\
**Status:** Draft; not an official AWS Well-Architected Tool or Antigravity skill result.

## Method and status definitions

This assessment compares AWS's BP desired outcomes with evidence in the versioned repository and dated workload records. Repository evidence does not prove absence in external operating procedures or uninspected AWS systems. AWS's inherent BP risk label is not a finding-severity rating.

- **IMPLEMENTED:** sufficient inspected evidence supports the relevant desired outcome for the current workload scope.
- **PARTIALLY_IMPLEMENTED:** meaningful elements exist, but material outcome elements or coverage remain incomplete.
- **NOT_IMPLEMENTED:** inspected evidence explicitly shows the required capability/control is absent from the current workload design.
- **NOT_DEMONSTRATED:** available evidence is insufficient to establish implementation or absence.

No finding severity or maturity score is assigned in this draft.

## Executive summary

| Question | BPs | Implemented | Partially implemented | Not implemented | Not demonstrated |
|---|---:|---:|---:|---:|---:|
| SEC10 — Incident response | 5 | 0 | 1 | 0 | 4 |
| SEC11 — Application security | 8 | 0 | 4 | 0 | 4 |
| **Total** | **13** | **0** | **5** | **0** | **8** |

## SEC10 — Incident response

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

## Cross-cutting limitations

1. **Commit boundary:** source inspection is limited to files tracked at commit `c8201cd`; local untracked files in the user's V: workspace were not inspected.
2. **PR state is a point-in-time read:** PR #1 was open, draft, and had zero review submissions when checked. This is concrete evidence for that PR only, not proof that no other PRs have been reviewed.
3. **Operational evidence:** no responder roster, incident plans/playbooks, post-incident reports, formal pentest report, or comprehensive training records were identified in the inspected commit.
4. **No official scoring:** classifications are manual working assessments only. No finding severity or maturity score is assigned.
5. **No remediation performed:** no source, Git, AWS resource, IAM, CI, or deployment change was made.

## Primary repository evidence

- [Threat model](https://github.com/Jareth92/depguard-sentinel-agentcore/blob/c8201cd3a07c6d40e8418101f95a65559e87e2ba/docs/threat-model.md)
- [Red Team checklist](https://github.com/Jareth92/depguard-sentinel-agentcore/blob/c8201cd3a07c6d40e8418101f95a65559e87e2ba/docs/red_team_checklist.md)
- [Security evidence index](https://github.com/Jareth92/depguard-sentinel-agentcore/blob/c8201cd3a07c6d40e8418101f95a65559e87e2ba/docs/security-evidence-index-20261122.md)
- [Security policy](https://github.com/Jareth92/depguard-sentinel-agentcore/blob/c8201cd3a07c6d40e8418101f95a65559e87e2ba/SECURITY.md)
- [Contributing guidance](https://github.com/Jareth92/depguard-sentinel-agentcore/blob/c8201cd3a07c6d40e8418101f95a65559e87e2ba/CONTRIBUTING.md)
- [CI workflow](https://github.com/Jareth92/depguard-sentinel-agentcore/blob/c8201cd3a07c6d40e8418101f95a65559e87e2ba/.github/workflows/ci.yml)
- [Dependabot configuration](https://github.com/Jareth92/depguard-sentinel-agentcore/blob/c8201cd3a07c6d40e8418101f95a65559e87e2ba/.github/dependabot.yml)
- [PR #1](https://github.com/Jareth92/depguard-sentinel-agentcore/pull/1)

## Next step

Reconcile all four manual batches into a single 52-BP matrix, identify cross-cutting findings and evidence collisions, then prepare the evidence-backed final report. The official skill's manifest, self-check ledger, shard validation, and coverage audit still need their prescribed canonical checks before an official gate can be declared passed.
