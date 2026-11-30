Findings run 20261130T052202Z-sec-k8p4 pillar-scoped security
Risk-rated BP distribution: Critical 0 High 2 Medium 10 Low 14 Total 26
Finding records: Critical 0 High 2 Medium 10 Low 9 Total 21
Overall Maturity: 2 (Partially Implemented — significant gaps in detection, IR, identity, and pipeline security; strong threat model and tool-boundary controls)

F01 | High | Severe/Medium | SEC02-BP02 | Caller credential type and federation mode not verifiable from repository | Do First
F02 | High | Severe/Medium | SEC04-BP01 | CloudTrail and centralized logging configuration not evidenced in repository; account status Cannot Determine | Do First
F03 | Medium | Moderate/Medium | SEC04-BP02 | No security monitoring, alarms, or GuardDuty | Plan
F04 | Medium | Moderate/Medium | SEC10-BP02 | No incident management plan | Plan
F05 | Medium | Moderate/Medium | SEC10-BP01 | No IR team roster or escalation path | Plan
F06 | Medium | Moderate/Medium | SEC01-BP01 | Single-account; no env separation | Plan
F07 | Medium | Moderate/Medium | SEC01-BP02 | No compliance framework mapping; no Security Hub | Plan
F08 | Medium | Moderate/Medium | SEC03-BP01 | Resource:* IAM policy scopes; no IAM Access Analyzer | Plan
F09 | Medium | Moderate/Medium | SEC02-BP01 | No documented principal inventory | Delegate
F10 | Medium | Moderate/Medium | SEC02-BP03 | Adapter token in env var; no rotation | Delegate
F11 | Medium | Moderate/Medium | SEC11-BP03 | No SAST in CI; no SBOM | Plan
F12 | Medium | Moderate/Medium | SEC11-BP07 | Harness deployed manually; no IaC | Delegate
F13 | Low | Minor/Medium | SEC11-BP01, SEC11-BP02, SEC11-BP04 | Application security ownership and training, secure-coding standards mapping, and formal penetration testing not fully established | Defer
F14 | Low | Minor/Medium | SEC01-BP03, SEC01-BP05 | No GuardDuty configuration evidenced in repository; no documented threat-intelligence subscription process; standard security controls not codified as IaC; account status Cannot Determine | Defer
F15 | Low | Minor/Med | SEC09-BP03 | Loopback adapter unauthenticated by default | Defer
F16 | Low | Minor/Med | SEC07-BP01 | Classification scheme undocumented as policy | Defer
F17 | Low | Minor/Medium | SEC06-BP01, SEC06-BP05 | Vulnerability and compute protection rely primarily on dependency scanning; no self-managed compute protection evidence | Defer
F18 | Low | Minor/Medium | SEC06-BP04 | Dependency versions are pinned, but cryptographic package signature or hash verification is not enforced | Defer
F19 | Low | Minor/Low | SEC10-BP03, SEC10-BP04 | Adversarial tests exist, but incident-response playbooks and responder exercises are not documented | Defer
F20 | Low | Minor/Medium | SEC11-BP06 | No centralized private dependency registry; current prototype uses a pinned direct dependency and SCA | Defer
F21 | Low | Minor/Medium | SEC11-BP08 | No periodic pipeline security review or pipeline event-monitoring evidence | Defer
