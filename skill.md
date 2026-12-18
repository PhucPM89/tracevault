---
name: tracevault-regulatory-gate
description: Pre-flight FDA 21 CFR Part 11 / ISO 13485 / SOC2 change-control verification, Teamwork Graph blast-radius discovery, and SHA-256 electronic signature audit chain checks via Atlassian MCP (`rovo:mcp`).
version: 3.0.0
mcp_server: tracevault-mcp-server
app_tag: trcvault
---

# TraceVault Regulatory Change-Control Skill (`skill.md`)

Use this skill with any MCP-compatible AI coding or operations agent (Claude Code, Cursor, Antigravity, Rovo Studio) to run **deterministic pre-release regulatory compliance verification** against an Atlassian Cloud site running **TraceVault** before merging a PR or promoting a release.

## When to Activate
Activate automatically whenever a developer, QA engineer, or release manager asks:
- "Is `<ISSUE-KEY>` safe to release / merge?"
- "What Confluence SOPs, FMEA risks, or teams are impacted by `<ISSUE-KEY>`?"
- "Verify the 21 CFR Part 11 electronic signature audit trail."
- "What approvals are still blocking release?"

## Available Atlassian MCP Tools (`trcvault`)

1. **`check-change-compliance`** (`GET`, input: `issueKey`)
   - Evaluates **6 deterministic compliance gates** (zero LLM guessing):
     - `G1` **Separation of Duties (SoD):** Author cannot self-approve; Class III / Critical changes require distinct QA & Regulatory signers.
     - `G2` **Stale-SOP Drift:** Linked Confluence SOPs must be reviewed/updated *after* the latest engineering change timestamp.
     - `G3` **FMEA Risk Mitigation:** Any Failure Mode with `RPN = Severity × Occurrence × Detection >= 100` must have a verified mitigation control.
     - `G4` **QA Verification Evidence:** Linked test/verification artifacts must be marked `Verified` or `Done`.
     - `G5` **SHA-256 Audit Chain Integrity:** Every electronic signature block must cryptographically chain from genesis with zero tampering.
     - `G6` **Cross-Team Stakeholder Sign-Off:** Downstream owners discovered via the Atlassian Teamwork Graph must acknowledge impact.

2. **`get-blast-radius`** (`GET`, input: `issueKey`)
   - Traverses Jira issue links, Confluence SOP pages, FMEA controls, and Atlassian Teamwork Graph team/owner edges to compute exact downstream blast radius and uncover hidden approvers.

3. **`verify-audit-chain`** (`GET`, optional input: `issueKey`)
   - Recomputes SHA-256 hashes from genesis block `#0` through the latest signature block and reports `INTACT` or pinpoints the exact compromised block index.

4. **`create-signoff-plan`** (`GET`, input: `issueKey`)
   - Returns a prioritized, deterministic remediation checklist identifying exact stale SOPs, unmitigated high-RPN risks, and eligible independent signers.

5. **`run-fda-inspection-drill`** (`GET`, no required input)
   - Runs a non-destructive 6-vector FDA 483 / ISO 13485 adversarial attack simulation (author self-approval bypass, post-approval SOP drift, unmitigated RPN=180 hazard, 1-byte SHA-256 ledger tamper, unauthorized Jira workflow release bypass, and 21 CFR 11.70 post-sign snapshot mutation) and returns deterministic proof of enforcement.

## Recommended Pre-Merge Agent Workflow
1. Call `check-change-compliance({ issueKey })`.
2. If `verdict === "BLOCKED"` (or `verdict !== "CLEARED"`), call `get-blast-radius({ issueKey })` and `create-signoff-plan({ issueKey })`.
3. Present a structured release gate verdict citing exact failing Gate IDs (`G1`–`G6`), affected SOPs, and required independent signers. **Never recommend merging or releasing while any mandatory gate is `FAIL`.**
4. Before final release promotion, call `verify-audit-chain({})` and confirm `intact === true`.
