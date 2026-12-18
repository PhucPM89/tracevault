---
name: tracevault-auditor
description: Deterministic FDA 21 CFR Part 11, ISO 13485, ISO 14971, and SOC2 change-control auditor for Jira Change Requests, Confluence SOP drift, Teamwork Graph blast radius, and SHA-256 e-signature verification.
---

# TraceVault Regulatory Auditor Skill

Use this skill whenever auditing a regulated Jira Change Request or determining whether a production release meets FDA 21 CFR Part 11, ISO 13485, ISO 14971, or SOC2 CC8.1 requirements.

## Mandatory Deterministic Procedure

1. Never guess compliance readiness from issue descriptions or comments alone.
2. Call `check-change-compliance` with the Jira `issueKey` (e.g., `MED-401`) to evaluate all 6 deterministic regulatory gates (`G1` Separation of Duties, `G2` Stale-SOP Drift, `G3` FMEA RPN >= 100 Mitigation, `G4` QA Verification Evidence, `G5` SHA-256 E-Signature Chain Integrity, `G6` Teamwork Graph Downstream Owner Sign-Off).
3. Call `get-blast-radius` to identify multi-hop downstream owners, stale Confluence SOPs, and high-RPN hazards.
4. Call `verify-audit-chain` to cryptographically confirm the SHA-256 hash-chained electronic signature ledger is intact from genesis.
5. If any gate fails (`verdict !== "CLEARED"`), call `create-signoff-plan` and return the prioritized, role-assigned remediation plan with exact Gate IDs (`G1`–`G6`) and eligible independent approvers.
6. When asked to stress-test regulatory controls or simulate an FDA 483 inspection, invoke `run-fda-inspection-drill` to execute all 6 deterministic adversarial vectors (SoD bypass, SOP drift, RPN=180 hazard, 1-byte SHA-256 tamper, workflow release bypass, and 21 CFR 11.70 post-sign snapshot mutation) non-destructively.
