# TraceVault — Deterministic Regulatory Change-Control, Blast-Radius & SHA-256 E-Signature Engine

Built for **Atlassian Codegeist 2026** targeting **Apps for Specialized Industries** + **Atlassian MCP (`rovo:mcp`)**, **Rovo Agent (`rovo:agent`)**, and **Teamwork Graph**.

TraceVault turns Jira, Confluence, Teamwork Graph, and Rovo into an **audit-ready FDA 21 CFR Part 11 / ISO 13485 / ISO 14971 / SOC2 Change-Control Engine** for regulated engineering teams (MedTech, Pharma, Aerospace, FinTech) — with **zero external paid LLM API keys**, **zero shallow wrapper guesswork**, and **1-click judge testing**.

---

## Why TraceVault Exists

Regulated teams run engineering in Jira and SOPs in Confluence, yet still verify compliance manually in spreadsheets before every release. That causes 4 recurring audit failures:

1. **Stale-SOP Drift:** Firmware/code Jira tickets are updated after their linked Confluence SOP was last approved.
2. **Separation-of-Duties (SoD) Violations:** Ticket authors self-approve or skip independent multi-role sign-off required for Class III changes.
3. **Hidden Cross-Team Blast Radius:** Multi-hop stakeholders (Clinical Safety, Regulatory Affairs, Security) who own downstream SOPs are never notified before release.
4. **Mutable Audit Trails:** Standard Jira comments and statuses can be edited after the fact — failing FDA 21 CFR Part 11.70 tamper-evidence requirements.

---

## Architecture & Deterministic Engine

```mermaid
flowchart LR
    Jira["Jira Issue Panel & Global Command Center (@forge/react)"] --> Resolver["Forge Resolver (nodejs24.x)"]
    Rovo["Rovo Agent & Atlassian MCP (rovo:agent + rovo:mcp)"] --> Actions["4 Deterministic Forge Actions"]
    Trigger["Jira Issue Updated Trigger"] --> Storage["Forge KVS Storage"]
    Resolver --> Core["Deterministic Core Engine"]
    Actions --> Core
    Core --> G1G6["6 Regulatory Gates (G1-G6)"]
    Core --> Blast["Multi-Hop Blast-Radius Scorer"]
    Core --> Chain["SHA-256 Hash-Chained E-Signature Ledger"]
    Resolver --> Graph["Teamwork Graph + Jira/Confluence REST"]
    Actions --> Graph
    Core --> Storage
```

### 6 Deterministic Regulatory Gates (`src/core/compliance.ts`)

| Gate | Control | Regulatory Reference | Rule |
|---|---|---|---|
| **G1** | Separation of Duties & Independent Sign-Off | FDA 21 CFR 11.10(g) / SOC2 CC6.1 | Author cannot self-approve (`signerId !== authorId`). Class III requires ≥ 2 distinct independent roles (e.g., `QA_LEAD` + `REGULATORY_AFFAIRS`). |
| **G2** | Confluence SOP Freshness & Document Control | ISO 13485 §4.2.4 / 21 CFR 820.40 | Every linked Confluence SOP must have `lastReviewedAt >= change.lastModifiedAt`. |
| **G3** | FMEA Hazard & RPN Mitigation | ISO 14971 / IEC 62304 §7 | Every FMEA hazard with `RPN = S × O × D >= 100` must have a verified engineering mitigation control. |
| **G4** | QA Verification & Validation Evidence | FDA 21 CFR 820.30(f)-(g) | At least one linked QA verification artifact exists and all artifacts are `Verified` or `Done`. |
| **G5** | SHA-256 E-Signature Chain Integrity | FDA 21 CFR 11.50 & 11.70 | Recomputes canonical SHA-256 hashes from genesis across every signature block; detects any 1-byte mutation or reordering. |
| **G6** | Downstream Stakeholder Sign-Off | ISO 13485 §7.3.9 | Every Teamwork Graph multi-hop stakeholder marked `requiresAck` has acknowledged impact. |

---

## Judge 2-Minute Verification Flow (Zero Setup)

TraceVault auto-seeds a realistic **MedTech FDA 21 CFR Part 11** dataset on first load (and includes **Load MedTech Demo** / **Reset Demo** buttons):

- **`MED-401` (Class III — Insulin-Pump Firmware v4.2 Bolus Safety Limit):** Starts **`BLOCKED`** (0/6 gates, `CRITICAL` blast radius, stale `SOP-118`, unmitigated `RPN=180` hazard, pending QA regression, 2-hop Clinical Safety owner unacknowledged).
- **`MED-402` (Class II — BLE Telemetry AES-256-GCM Upgrade):** Starts **`IN_REVIEW`** (4/6 gates passed; ready for 1 independent Regulatory e-signature).
- **`MED-403` (Class III — Battery ADC Calibration v2.1):** Starts **`CLEARED`** (6/6 gates passed with 2 independent SHA-256 hash-chained signatures).

### Live Tests to Try
1. **Command Center (`Jira → Apps → TraceVault Command Center`):**
   - Click **Verify SHA-256 Chain** → confirms cryptographic integrity from genesis.
   - Click **Run Tamper Detection Test** → injects 1 unauthorized edit in memory and proves the verifier flags the exact tampered block immediately.
   - Click **Audit Packet** on any row → compiles an inspection-ready 21 CFR Part 11 Markdown evidence packet.
2. **Jira Issue Panel (`TraceVault — Change-Control & Blast Radius`):**
   - Open any Jira issue (or switch between `MED-401`, `MED-402`, `MED-403` right in the panel).
   - Click **Test Author Self-Approval (Should Block)** → deterministic SoD guard rejects self-signing immediately.
   - Remediate `MED-401` step-by-step (Mark SOP Reviewed → Verify Mitigation → Mark QA Verified → Acknowledge Owners → Capture 2 independent SHA-256 e-signatures) and watch it transition live from `BLOCKED` → `IN_REVIEW` → `CLEARED`.
3. **Rovo Agent & Atlassian MCP (`skill.md`):**
   - Ask **TraceVault Regulatory Auditor**: *"Is MED-401 safe to release to production?"* or *"Generate a sign-off remediation plan for MED-401"*.
   - Connect any MCP-compatible IDE/agent using [`skill.md`](./skill.md) to invoke `check-change-compliance`, `get-blast-radius`, `verify-audit-chain`, and `create-signoff-plan`.

---

## Local Development & Verification

```bash
npm install
npm run typecheck
npm test
forge lint
```

## Deploy to Atlassian Forge

```bash
forge login
forge register
forge deploy
forge install
```
