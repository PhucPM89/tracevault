# TraceVault — Deterministic Regulatory Change-Control, Blast-Radius & SHA-256 E-Signature Engine

Built for **Atlassian Codegeist 2026** targeting **Apps for Specialized Industries** + **Best Agents (Rovo)**, **Best Atlassian MCP (`rovo:mcp`)**, and **Best Teamwork Graph Integration** — **Runs on Atlassian** (zero external egress, zero paid LLM API keys).

- **Forge App ID:** `ari:cloud:ecosystem::app/2dd8e022-fde4-4c16-b7f6-6bb22e0d0dc1` (`v3.0` / Forge Production `2.13.0`, `Runs on Atlassian`, **10-Round Red-Team Hardened · 38/38 Adversarial Tests PASS**)
- **Public YouTube Demo (3m43s 1080p HD):** https://youtu.be/py5FRQyMKhk
- **1-Click Judge Install Link (Jira):** [Install TraceVault on your Atlassian Site](https://developer.atlassian.com/console/install/2dd8e022-fde4-4c16-b7f6-6bb22e0d0dc1?signature=AYABeHuQNgNOB%2FV6klmM4enGyjoAAAADAAdhd3Mta21zAEthcm46YXdzOmttczp1cy13ZXN0LTI6NzA5NTg3ODM1MjQzOmtleS83MDVlZDY3MC1mNTdjLTQxYjUtOWY5Yi1lM2YyZGNjMTQ2ZTcAuAECAQB4CxqLTo9l4lqXuFjNim1xJM%2Bp%2F3TVP9xHS2BrU5DRRucBZPhod9X8w0iTATCQZP1e4QAAAH4wfAYJKoZIhvcNAQcGoG8wbQIBADBoBgkqhkiG9w0BBwEwHgYJYIZIAWUDBAEuMBEEDBqBZL8CJXYQnxykCAIBEIA79PAdkzDSpciq0ffhAF24cAH1GP2FnDGi4WYWmSFZep7PYolFb%2Bca2yb4eE%2BT1D9GF3jc8aNph6GaLSEAB2F3cy1rbXMAS2Fybjphd3M6a21zOmV1LXdlc3QtMTo3MDk1ODc4MzUyNDM6a2V5LzQ2MzBjZTZiLTAwYzMtNGRlMi04NzdiLTYyN2UyMDYwZTVjYwC4AQICAHi9bVMAkme4qVQX1fQHo6ePw3H40A7cGfz7yrmSfBWMXgH8qB5k9tVax1G0XEaDPQZhAAAAfjB8BgkqhkiG9w0BBwagbzBtAgEAMGgGCSqGSIb3DQEHATAeBglghkgBZQMEAS4wEQQMemlltNZs6yMEYT5iAgEQgDv26aqk5ZdKZ%2FKLTzDwDRCiZ%2BcpSGnhMzJ6rLZLkIQVGoOxdFGtkZzd8rJuDH2v4CgQgxmkhXSwIl9dzQAHYXdzLWttcwBLYXJuOmF3czprbXM6dXMtZWFzdC0xOjcwOTU4NzgzNTI0MzprZXkvNmMxMjBiYTAtNGNkNS00OTg1LWI4MmUtNDBhMDQ5NTJjYzU3ALgBAgIAeDYASx0XCjkny4iLV6vz%2BKtEGSGT6kdt0QRpkn6D%2FlVEARmw6HjOewEr0T2WWL30t8YAAAB%2BMHwGCSqGSIb3DQEHBqBvMG0CAQAwaAYJKoZIhvcNAQcBMB4GCWCGSAFlAwQBLjARBAyJPZtZS%2FvqjUsImiECARCAO4H5AnYeNMiSH2zXF6y6PPGWUAWquv17DKnwdmsVmVXGPIH5ahxhghjG6qidfFiKmP%2Bu38m4ufzm2nsAAgAAAAAMAAAQAAAAAAAAAAAAAAAAAE66d34WrzU7pdLGEALuyt7%2F%2F%2F%2F%2FAAAAAQAAAAAAAAAAAAAAAQAAADInB4kSzyzgQL6kWfEKiP3iRpdLMoBtHnN8pjUABjb7KVRkmoeTbgBQD8%2BRiZlZlgverzE5FZdx40RvgRsM9Jgin5Q%3D&product=jira)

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
    Validator["Jira Workflow Validator (Hard Release Lock)"] --> Core["Deterministic Core Engine"]
    Rovo["Rovo Agent & Atlassian MCP (rovo:agent + rovo:mcp)"] --> Actions["5 Deterministic Forge Actions"]
    Trigger["Jira Issue Updated Trigger (Live SOP Drift)"] --> Storage["Forge KVS Storage"]
    Resolver --> Core
    Actions --> Core
    Core --> G1G6["6 Regulatory Gates (G1-G6) + 6-Vector FDA 483 Drill"]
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

### Live Tests to Try (`v3.0` — Forge Production `2.13.0`, `Runs on Atlassian`, `38/38` Tests PASS, 10-Round Red-Team Hardened)
1. **4-Tab Executive Command Center (`Jira → Apps → TraceVault Command Center`):**
   - **Tab 1 (`Release Readiness Matrix`):** Switch across **MedTech (FDA)**, **Aerospace (DO-178C)**, and **FinTech (SOX/PCI)** regulation packs or click **Provision Live Jira Tickets** → creates **3 real Jira issues** wired to live `avi:jira:updated:issue` Stale-SOP & 21 CFR 11.70 Snapshot Drift detection; inspect per-ticket `ProgressBar`, click **Test Lock** or **Audit Packet**.
   - **Tab 2 (`FDA 483 Stress Lab`):** Click **Execute 6-Vector Drill Now** → executes 6 non-destructive adversarial regulatory attacks live in memory (SoD self-approval, post-approval SOP drift, unmitigated RPN=180 hazard, 1-byte SHA-256 tamper, unauthorized Jira workflow release bypass, and 21 CFR 11.70 post-sign snapshot mutation) and proves **6/6 BLOCKED**.
   - **Tab 3 (`SHA-256 E-Signature Ledger`):** Inspect genesis-to-head cryptographic chaining with live `VALID` vs `REVOKED (Drift)` snapshot-binding indicators, click **Recompute Full SHA-256 Chain** or **Inject 1-Byte Tamper Test**.
   - **Tab 4 (`Atlassian MCP & skill.md Inspector`):** Invoke all **5 live `rovo:mcp` tools** (`check-change-compliance`, `get-blast-radius`, `verify-audit-chain`, `create-signoff-plan`, `run-fda-inspection-drill`) against any Jira issue key and inspect deterministic JSON payloads (`verdict`, `intact`) + `skill.md` agent descriptor!
2. **Jira Issue Panel (`TraceVault — Change-Control & Blast Radius`):**
   - Open any Jira issue (including newly created or provisioned live tickets).
   - **Live Custom Authoring (Zero Hardcoded Demo Path):** Link a real **Confluence SOP URL** (activates immediate Gate `G2` Stale-SOP Drift) or log a new **ISO 14971 FMEA Hazard (`S×O×D`)** (e.g., `8×5×4 = RPN 160 >= 100`) — immediately recalculates the 21 CFR 11.70 snapshot hash, revokes stale signatures, and re-locks the Jira workflow!
   - Click **Test Release Lock (Workflow Validator)** & **Test Author Self-Approval (Should Block)** → watch deterministic SoD & release lock enforcement live!
3. **Rovo Agent & Atlassian MCP (`skill.md`):**
   - Ask **TraceVault Change Assistant**: *"Summarize the checklist and gate status for MED-401"* or *"Run the 6-vector self-test drill and show results"*.
   - Connect any MCP-compatible IDE/agent (Claude Code, Cursor, Rovo Studio) using [`skill.md`](./skill.md) (`verdict === "BLOCKED"`, `intact === true`).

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
