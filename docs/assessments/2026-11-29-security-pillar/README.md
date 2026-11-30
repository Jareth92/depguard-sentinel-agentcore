# DepGuard Sentinel — AWS Well-Architected Security Review

**Assessment date:** 2026-11-29\
**Repository:** `Jareth92/depguard-sentinel-agentcore`\
**Reviewed branch:** `hackathon/well-architected-review`\
**Source baseline:** `c8201cd3a07c6d40e8418101f95a65559e87e2ba`\
**Assessment scope:** AWS Well-Architected Framework — Security Pillar (SEC01–SEC11)

## Executive summary

This package contains an evidence-based manual interim assessment of
DepGuard Sentinel against 52 Security Pillar Best Practices.

| Interim status | Controls | Share |
|---|---:|---:|
| PARTIALLY_IMPLEMENTED | 26 | 50.0% |
| NOT_DEMONSTRATED | 26 | 50.0% |
| IMPLEMENTED | 0 | 0% |
| NOT_IMPLEMENTED | 0 | 0% |
| **Total** | **52** | **100%** |

The assessment uses conservative evidence classifications. `NOT_DEMONSTRATED`
means that the reviewed evidence is insufficient to establish implementation;
it does not prove that a control is absent.

The source-reference register contains 116 references. The 52 detailed
assessment blocks, their statuses, the section reports, and the matrix were
cross-checked for consistency.

## Package contents

- `depguard-sentinel-security-manual-assessment.md` — consolidated assessment.
- `sec01-sec03-manual-assessment.md` — detailed SEC01–SEC03 findings.
- `sec04-sec06-manual-assessment.md` — detailed SEC04–SEC06 findings.
- `sec07-sec09-manual-assessment.md` — detailed SEC07–SEC09 findings.
- `sec10-sec11-manual-assessment.md` — detailed SEC10–SEC11 findings.
- `depguard-sentinel-security-bp-matrix.csv` — machine-readable assessment matrix.
- `depguard-sentinel-security-bp-matrix.json` — JSON representation of the matrix.
- `bp-section-traceability.csv` — mapping between Best Practices and reviewed evidence.
- `bp-source-reference-register.csv` — source-reference register.
- `artifact-evidence-inventory-20261129.csv` — evidence inventory.
- `baseline-unit-tests-20261129.txt` and its attestation — recorded baseline test evidence.
- `assessment-validation.txt` — final consistency validation summary.
- `SHA256SUMS.txt` — SHA-256 checksums for package files.

## Method

The review used the repository tree at the source baseline shown above,
together with the AWS Security Pillar question and Best Practice material
available for this assessment.

The review distinguishes repository evidence, recorded AWS observations,
test evidence, and evidence gaps. A reference to a configuration snapshot
must be interpreted with its observation date and scope; it is not a
claim of a live recheck.

SEC03-BP04 and SEC03-BP05 remain `NOT_DEMONSTRATED` with a provisional
non-applicability candidate. They have not been declared formally
not applicable; workload-owner confirmation is still required.

## Important limitations

This is a **manual, evidence-based interim assessment**. It is not:

- an official AWS Well-Architected Tool result or score;
- an AWS certification, compliance attestation, or external audit;
- proof that every AWS resource or organizational process was inspected;
- a completed Antigravity AWS Well-Architected Review skill execution.

The canonical `ACQUIRE_CORPUS` gate was not passed. Local corpus extraction
and manual review must not be represented as equivalent to that gate.

Most AWS configuration observations in the evidence set are dated
2026-11-27. They should be refreshed by an authorized read-only operator
before operational decisions. An access-denied response is an evidence
limitation, not proof that a resource policy or control does not exist.

No source file, Git ref, pull request, AWS resource, IAM policy, CI workflow,
or deployment was modified as part of the assessment.

## Reproducibility and integrity

The final consistency check confirmed:

- 52 of 52 assessment blocks match the four section reports.
- 52 of 52 statuses match the CSV assessment matrix.
- 4 of 4 executive-summary rows match the matrix.
- 11 of 11 per-question distribution rows match the matrix.
- 116 source-reference records are present.

See `assessment-validation.txt` and `SHA256SUMS.txt`.