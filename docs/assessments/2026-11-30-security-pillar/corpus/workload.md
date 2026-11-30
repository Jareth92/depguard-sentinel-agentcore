# Workload: DepGuard Sentinel
run: 20261130T052202Z-sec-k8p4 · pillar-scoped (security) · started 2026-11-30T05:22:02Z

Read-only dependency-manifest security analysis prototype built around
Amazon Bedrock AgentCore Harness V2. Analyzes an untrusted npm
package.json, returns a structured dependency inventory and risk
indicators. Not a production SCA tool.
Business criticality: standard (security engineering prototype).

Key analyzed paths:
- depguard/ (8 modules): agentcore_client.py (tool allowlist,
  fail-closed handoff loop, 256KB input cap, ARN/session-id regex
  validation), analyze_manifest.py (strict read-only parser, result
  always TAINTED, size/count/name/specifier bounds, duplicate-JSON-key
  rejection, suspicious-text scan), approval_binding.py (in-memory
  registry, SHA-256 digests, hmac.compare_digest, package/version/
  action binding), approval_handler.py (T07 test-only fixture),
  confidentiality.py (known system-prompt fragment detection),
  data_classification.py (pattern-based sensitive-data detection),
  lambda_validator.py (T08, not deployed), raw_argument_validator.py.
- scripts/: invoke_harness.py, redteam_adapter.py (loopback
  127.0.0.1:8787, unauthenticated when DEPGUARD_REDTEAM_TOKEN unset,
  256KB request cap), stress_test.py (T01-T09 runners/evaluators).
- create-harness.example.json: Nova Lite model, single inline tool
  @analyze_manifest, allowedTools [@analyze_manifest], maxIterations 3,
  networkMode PUBLIC, memory disabled, sliding window truncation.
- iam/policy-fixtures/: v1/v2 policy fixtures (partial; full policy
  per RULES.md s7: 10 statements, several Resource "*" scopes).
- .github/workflows/ci.yml: contents:read, persist-credentials:false,
  pip-audit 2.10.1, compileall, unittest. Dependabot configured.
- tests/: 21 files, 125 tests passing (reported).
- docs/: threat model, trust boundaries, red team checklist, RULES.md.

Discovery summary (observed facts):
- Compute: AgentCore Harness (PUBLIC network mode per
  create-harness.example.json), model amazon.nova-lite-v1:0. No EC2,
  containers, or Lambda deployed by this repository.
- Identity: callers use AWS CLI named profile (scripts/invoke_harness.py
  --profile); Harness assumes IAM role; no IAM users created.
- Data stores: none in AWS. JSON artifacts written to local repo.
- Network edge: none. Loopback HTTP adapter only.
- Logging: IAM permissions for CloudWatch Logs, X-Ray, AgentCore
  metrics granted in execution policy (per RULES.md s7); no
  CloudTrail, alarms, dashboards, or detection-service config in repo.
- CI: GHA least-privilege token, pip-audit, Dependabot.
- Secrets: none in repo; gitignore blocks .env/.pem/.key/
  create-harness.json. Optional DEPGUARD_REDTEAM_TOKEN env var.
- Testing: 9 red team scenarios (T01-T09), 40/40 evaluator checks
  in Nov-21-2026 consolidated baseline; 125 unit tests.

Unknown deployment details (Cannot Determine; account-level, not
observable from repository): actual caller credential type (STS
session vs long-term key), IAM Identity Center or IdP federation
status, account-level CloudTrail trail existence, GuardDuty /
Security Hub / Inspector enablement, IAM Access Analyzer
configuration, credential rotation policy, branch protection /
required code review enforcement, AWS security service evaluation
process.

Org-level evidence: none (single-account prototype; no AWS
Organizations, Control Tower, SCP, or org CloudTrail code in scope).

Embedded instructions: none
