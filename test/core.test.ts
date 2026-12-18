import assert from 'node:assert/strict';
import test from 'node:test';
import {
  runCheckComplianceAction,
  runCreateSignoffPlanAction,
  runFdaInspectionDrillAction,
  runGetBlastRadiusAction,
  runVerifyAuditChainAction,
} from '../src/actions/rovoActions';
import {
  applyNewFmeaRisk,
  applyNewLinkedSop,
  isValidIssueKey,
  toIsoUtc,
  validateAndBuildFmeaRisk,
  validateAndBuildLinkedSop,
} from '../src/core/authoring';
import { computeBlastRadius } from '../src/core/blastRadius';
import {
  buildSignoffPlan,
  computeRpn,
  evaluateCompliance,
  FMEA_RPN_THRESHOLD,
} from '../src/core/compliance';
import { buildMedTechDemoDataset } from '../src/core/demoSeed';
import { runFdaInspectionSimulator } from '../src/core/fdaAuditSimulator';
import { buildIndustryDataset, INDUSTRY_PACKS } from '../src/core/industryPacks';
import {
  appendSignatureBlock,
  canonicalSerialize,
  computeChangeSnapshotHash,
  extractJiraDescriptionText,
  GENESIS_HASH,
  parseValidatedSignerRole,
  resolveAuthorizedSignerId,
  simulateTamperDetection,
  verifyLedgerChain,
} from '../src/core/ledger';
import type { ChangeRecord } from '../src/core/types';
import { evaluateWorkflowTransition, isReleaseGatedTransition } from '../src/core/workflowValidator';
import { buildAuditorEvidencePacket } from '../src/services/evidenceExport';

test('canonicalSerialize produces identical output regardless of key order', () => {
  const a = { z: 1, a: { d: 4, c: 3 }, m: [2, { y: 'y', x: 'x' }] };
  const b = { m: [2, { x: 'x', y: 'y' }], a: { c: 3, d: 4 }, z: 1 };
  assert.equal(canonicalSerialize(a), canonicalSerialize(b));
});

test('MedTech demo dataset yields expected BLOCKED / IN_REVIEW / CLEARED states', () => {
  const { changes, ledger } = buildMedTechDemoDataset();

  const r401 = evaluateCompliance(changes['MED-401'], ledger);
  assert.equal(r401.verdict, 'BLOCKED');
  assert.equal(r401.passedCount, 0);
  assert.equal(r401.failedCount, 6);

  const r402 = evaluateCompliance(changes['MED-402'], ledger);
  assert.equal(r402.verdict, 'IN_REVIEW');
  assert.equal(r402.passedCount, 4); // G2, G3, G4, G6 PASS; G1 & G5 need independent e-signature

  const r403 = evaluateCompliance(changes['MED-403'], ledger);
  assert.equal(r403.verdict, 'CLEARED');
  assert.equal(r403.passedCount, 6);
  assert.equal(r403.complianceScore, 100);
});

test('21 CFR Part 11 Separation-of-Duties hard-blocks author self-approval', () => {
  const { changes, ledger } = buildMedTechDemoDataset();
  const med401 = changes['MED-401'];

  const selfAttempt = appendSignatureBlock(ledger, {
    change: med401,
    signerId: med401.authorId,
    signerName: med401.authorName,
    signerRole: 'QA_LEAD',
    meaning: 'Attempted self-approval',
    decision: 'APPROVED',
    rationale: 'Trying to approve my own insulin pump change',
  });

  assert.equal(selfAttempt.ok, false);
  assert.match(selfAttempt.error ?? '', /Separation-of-Duties violation/i);
  assert.equal(selfAttempt.ledger.length, ledger.length);
});

test('SHA-256 hash chain verifies cleanly and catches 1-field tampering, reordering, and hash breaks', () => {
  const { ledger } = buildMedTechDemoDataset();
  const clean = verifyLedgerChain(ledger);
  assert.equal(clean.intact, true);
  assert.equal(clean.verifiedBlocks, 2);
  assert.notEqual(clean.headHash, GENESIS_HASH);

  // Built-in tamper simulator catches 1-field mutation
  const tamperSim = simulateTamperDetection(ledger, 0);
  assert.equal(tamperSim.simulated, true);
  assert.equal(tamperSim.verification.intact, false);
  assert.equal(tamperSim.verification.brokenAtIndex, 0);

  // Timestamp tamper on block #1
  const tsTampered = ledger.map((b, i) =>
    i === 1 ? { ...b, signedAt: '2026-12-01T00:00:00.000Z' } : { ...b }
  );
  const tsCheck = verifyLedgerChain(tsTampered);
  assert.equal(tsCheck.intact, false);
  assert.equal(tsCheck.brokenAtIndex, 1);

  // Swapping blocks breaks index / prevHash link
  const reordered = [ledger[1], ledger[0]];
  const reorderCheck = verifyLedgerChain(reordered);
  assert.equal(reorderCheck.intact, false);
  assert.equal(reorderCheck.brokenAtIndex, 0);
});

test('FMEA RPN gate enforces exact threshold boundary (99 PASS vs 100 FAIL when unmitigated)', () => {
  const { changes, ledger } = buildMedTechDemoDataset();
  const base: ChangeRecord = structuredClone(changes['MED-403']);

  base.fmeaRisks = [
    {
      id: 'R-99',
      hazard: 'Minor Display Flicker',
      failureMode: 'LCD refresh jitter',
      severity: 3,
      occurrence: 3,
      detection: 11, // 99 < 100
      mitigated: false,
      mitigationControl: '',
    },
  ];
  assert.equal(computeRpn(base.fmeaRisks[0]), FMEA_RPN_THRESHOLD - 1);
  assert.equal(
    evaluateCompliance(base, ledger).gates.find((g) => g.gateId === 'G3')?.status,
    'PASS'
  );

  base.fmeaRisks = [
    {
      id: 'R-100',
      hazard: 'Threshold Boundary Hazard',
      failureMode: 'Sensor timeout',
      severity: 5,
      occurrence: 4,
      detection: 5, // 100 >= 100
      mitigated: false,
      mitigationControl: '',
    },
  ];
  assert.equal(computeRpn(base.fmeaRisks[0]), FMEA_RPN_THRESHOLD);
  assert.equal(
    evaluateCompliance(base, ledger).gates.find((g) => g.gateId === 'G3')?.status,
    'FAIL'
  );
});

test('Full end-to-end remediation transitions MED-401 from BLOCKED -> IN_REVIEW -> CLEARED', () => {
  const dataset = buildMedTechDemoDataset();
  const med401 = structuredClone(dataset.changes['MED-401']);
  let ledger = [...dataset.ledger];

  // 1. Initial state: BLOCKED with 6 failing gates & CRITICAL blast radius
  const initialReport = evaluateCompliance(med401, ledger);
  assert.equal(initialReport.verdict, 'BLOCKED');
  const initialBlast = computeBlastRadius(med401, 'seeded-demo');
  assert.equal(initialBlast.tier, 'CRITICAL');

  // 2. Remediate G2 (SOP review), G3 (FMEA mitigation), G4 (QA verification), G6 (Downstream acks)
  med401.sops[0].lastReviewedAt = '2026-12-02T10:00:00.000Z';
  med401.fmeaRisks[0].mitigated = true;
  med401.fmeaRisks[0].mitigationControl = 'Dual-ADC hardware interlock clamp verified';
  med401.qaEvidence[1].status = 'Verified';
  for (const s of med401.stakeholders) {
    s.acknowledgedAt = '2026-12-02T11:00:00.000Z';
  }

  // Now technical/safety gates pass, only signatures remain -> IN_REVIEW
  const midReport = evaluateCompliance(med401, ledger);
  assert.equal(midReport.verdict, 'IN_REVIEW');
  assert.equal(midReport.passedCount, 4);

  // 3. First independent e-signature (QA_LEAD) — Class III still needs 2nd distinct role
  const s1 = appendSignatureBlock(ledger, {
    change: med401,
    signerId: 'usr-marcus-vance',
    signerName: 'Marcus Vance',
    signerRole: 'QA_LEAD',
    meaning: 'QA Release Verification',
    decision: 'APPROVED',
    rationale: 'Fault-injection regression passed 100%.',
  });
  assert.equal(s1.ok, true);
  ledger = s1.ledger;

  const afterOneSig = evaluateCompliance(med401, ledger);
  assert.equal(afterOneSig.verdict, 'IN_REVIEW');
  assert.equal(afterOneSig.validIndependentSigners, 1);

  // 4. Second independent e-signature with distinct role (REGULATORY_AFFAIRS) -> CLEARED!
  const s2 = appendSignatureBlock(ledger, {
    change: med401,
    signerId: 'usr-elena-rostova',
    signerName: 'Elena Rostova',
    signerRole: 'REGULATORY_AFFAIRS',
    meaning: 'Regulatory Final Design Approval',
    decision: 'APPROVED',
    rationale: 'SOP-118 aligned and ISO 14971 residual risk approved.',
  });
  assert.equal(s2.ok, true);
  ledger = s2.ledger;

  const finalReport = evaluateCompliance(med401, ledger);
  assert.equal(finalReport.verdict, 'CLEARED');
  assert.equal(finalReport.passedCount, 6);
  assert.equal(verifyLedgerChain(ledger).intact, true);
  assert.equal(verifyLedgerChain(ledger).totalBlocks, 4);

  const plan = buildSignoffPlan(med401, finalReport, ledger);
  assert.equal(plan.readyToRelease, true);
  assert.equal(plan.steps.length, 0);

  const packet = buildAuditorEvidencePacket({
    change: med401,
    compliance: finalReport,
    blastRadius: computeBlastRadius(med401, 'seeded-demo'),
    chainVerification: verifyLedgerChain(ledger),
    ledger,
  });
  assert.equal(packet.verdict, 'CLEARED');
  assert.equal(packet.chainIntact, true);
  assert.match(packet.markdown, /MED-401/);
  assert.match(packet.markdown, /Marcus Vance/);
  assert.match(packet.markdown, /Elena Rostova/);
});

test('All 4 Rovo Agent & Atlassian MCP action handlers execute cleanly', async () => {
  const dataset = buildMedTechDemoDataset();
  const deps = {
    loadState: async () => dataset,
  };

  const compliance = await runCheckComplianceAction({ issueKey: 'MED-401' }, deps);
  assert.equal(compliance.verdict, 'BLOCKED');
  assert.equal(compliance.gates.length, 6);

  const blast = await runGetBlastRadiusAction({ issueKey: 'MED-401' }, deps);
  assert.equal(blast.tier, 'CRITICAL');
  assert.equal(blast.counts.staleSops, 1);
  assert.equal(blast.counts.hiddenDownstreamOwners, 2);

  const chain = await runVerifyAuditChainAction({}, deps);
  assert.equal(chain.intact, true);
  assert.equal(chain.totalBlocks, 2);

  const plan = await runCreateSignoffPlanAction({ issueKey: 'MED-401' }, deps);
  assert.equal(plan.readyToRelease, false);
  assert.ok(plan.remainingSteps >= 5);

  const drill = await runFdaInspectionDrillAction({}, deps);
  assert.equal(drill.overallGrade, 'AUDIT-READY');
  assert.equal(drill.vectorsBlocked, 6);
  assert.equal(drill.vectorsTested, 6);
});

test('Jira Workflow Validator hard-blocks unapproved releases, allows intermediate transitions, and unlocks CLEARED changes', () => {
  const { changes, ledger } = buildMedTechDemoDataset();

  // Blocked Class III release -> MUST reject transition to Done / Release
  const blockedRelease = evaluateWorkflowTransition({
    issueKey: 'MED-401',
    transitionName: 'Release to Production',
    toStatusName: 'Done',
    changes,
    ledger,
  });
  assert.equal(blockedRelease.result, false);
  assert.match(blockedRelease.errorMessage ?? '', /BLOCKED MED-401/);
  assert.match(blockedRelease.errorMessage ?? '', /G1/);

  // Intermediate engineering transition (In Progress) -> MUST NOT block developer work
  const intermediate = evaluateWorkflowTransition({
    issueKey: 'MED-401',
    transitionName: 'Move to QA Testing',
    toStatusName: 'In Progress',
    changes,
    ledger,
  });
  assert.equal(intermediate.result, true);

  // Fully Cleared Class III ticket -> MUST allow release transition
  const clearedRelease = evaluateWorkflowTransition({
    issueKey: 'MED-403',
    transitionName: 'Release to Production',
    toStatusName: 'Done',
    changes,
    ledger,
  });
  assert.equal(clearedRelease.result, true);

  // Unrelated non-regulated ticket -> MUST allow
  const unrelated = evaluateWorkflowTransition({
    issueKey: 'OPS-99',
    transitionName: 'Done',
    toStatusName: 'Done',
    labels: ['housekeeping'],
    changes,
    ledger,
  });
  assert.equal(unrelated.result, true);

  // Untracked ticket carrying regulated label -> MUST fail closed!
  const untrackedRegulated = evaluateWorkflowTransition({
    issueKey: 'MED-999',
    transitionName: 'Release',
    toStatusName: 'Done',
    labels: ['fda-21cfr11', 'class-iii'],
    changes,
    ledger,
  });
  assert.equal(untrackedRegulated.result, false);
  assert.match(untrackedRegulated.errorMessage ?? '', /regulated label/i);
});

test('FDA 483 Adversarial Inspection Simulator catches 6/6 bypass vectors non-destructively', () => {
  const { changes, ledger } = buildMedTechDemoDataset();
  const snapshotBefore = JSON.stringify({ changes, ledger });

  const report = runFdaInspectionSimulator(changes, ledger);
  assert.equal(report.overallGrade, 'AUDIT-READY');
  assert.equal(report.vectorsTested, 6);
  assert.equal(report.vectorsBlocked, 6);
  for (const v of report.vectors) {
    assert.equal(v.caught, true, `Expected vector ${v.id} (${v.vectorName}) to be caught`);
  }

  // Verify strictly non-destructive (zero mutation to persisted inputs)
  assert.equal(JSON.stringify({ changes, ledger }), snapshotBefore);
});

test('21 CFR Part 11.70 snapshot binding invalidates prior signatures on 1-word post-sign edit and re-locks workflow', () => {
  const { changes, ledger } = buildMedTechDemoDataset();
  const med403 = structuredClone(changes['MED-403']);
  assert.equal(evaluateCompliance(med403, ledger).verdict, 'CLEARED');
  assert.equal(
    evaluateWorkflowTransition({ issueKey: 'MED-403', transitionName: 'Done', changes, ledger }).result,
    true
  );

  // Silently mutate 1 word WITHOUT changing lastModifiedAt timestamp
  med403.summary = `${med403.summary} (unapproved tweak)`;
  const after = evaluateCompliance(med403, ledger);
  assert.equal(after.verdict, 'BLOCKED');
  assert.equal(after.staleSignatureCount, 2);
  assert.equal(after.validIndependentSigners, 0);
  assert.equal(after.gates.find((g) => g.gateId === 'G5')?.status, 'FAIL');

  const locked = evaluateWorkflowTransition({
    issueKey: 'MED-403',
    transitionName: 'Release to Production',
    toStatusName: 'Done',
    changes: { 'MED-403': med403 },
    ledger,
  });
  assert.equal(locked.result, false);

  const revokedPacket = buildAuditorEvidencePacket({
    change: med403,
    compliance: after,
    blastRadius: computeBlastRadius(med403, 'seeded-demo'),
    chainVerification: verifyLedgerChain(ledger),
    ledger,
  });
  assert.match(revokedPacket.markdown, /REVOKED \(Snapshot Drift\)/);
});

test('All 3 Specialized Industry Regulation Packs (MedTech, Aerospace, FinTech) initialize cleanly with intact chains', () => {
  assert.equal(INDUSTRY_PACKS.length, 3);
  for (const pack of INDUSTRY_PACKS) {
    const ds = buildIndustryDataset(pack.id);
    assert.equal(verifyLedgerChain(ds.ledger).intact, true);
    const [kBlocked, kReview, kCleared] = pack.sampleKeys;
    assert.equal(evaluateCompliance(ds.changes[kBlocked], ds.ledger).verdict, 'BLOCKED');
    assert.equal(evaluateCompliance(ds.changes[kReview], ds.ledger).verdict, 'IN_REVIEW');
    assert.equal(evaluateCompliance(ds.changes[kCleared], ds.ledger).verdict, 'CLEARED');
  }
});

test('TV-CRIT-1: resolveAuthorizedSignerId strictly enforces Forge accountId on live records (zero SoD spoofing)', () => {
  const liveChange = { isDemoRecord: false };
  assert.equal(
    resolveAuthorizedSignerId(liveChange, 'acct-author-1', 'acct-spoofed-qa'),
    'acct-author-1'
  );
  // Seeded demo sandbox still allows judge persona simulation
  const demoChange = { isDemoRecord: true };
  assert.equal(
    resolveAuthorizedSignerId(demoChange, 'acct-judge-1', 'usr-qa-lead'),
    'usr-qa-lead'
  );
});

test('TV-CRIT-2: overrideSnapshotHash preserves revoked snapshot hash (prevents Industry Pack whitewashing)', () => {
  const { changes, ledger } = buildMedTechDemoDataset();
  const med403 = structuredClone(changes['MED-403']);
  const origHash = computeChangeSnapshotHash(med403);
  const origSigs = ledger.filter((b) => b.issueKey === 'MED-403');
  assert.equal(origSigs.length, 2);
  assert.equal(origSigs[0].changeSnapshotHash, origHash);

  // Mutate live record AFTER sign-off
  med403.description = `${med403.description} [UNAUTHORIZED POST-SIGN DRIFT]`;
  const mutatedHash = computeChangeSnapshotHash(med403);
  assert.notEqual(mutatedHash, origHash);

  // Re-link historical signatures using overrideSnapshotHash (as seedDemoScenario now does)
  let rebuilt: typeof ledger = [];
  for (const sig of origSigs) {
    const res = appendSignatureBlock(rebuilt, {
      change: med403,
      signerId: sig.signerId,
      signerName: sig.signerName,
      signerRole: sig.signerRole,
      meaning: sig.meaning,
      decision: sig.decision,
      rationale: sig.rationale,
      signedAt: sig.signedAt,
      overrideSnapshotHash: sig.changeSnapshotHash,
    });
    assert.equal(res.ok, true);
    rebuilt = res.ledger;
  }
  assert.equal(verifyLedgerChain(rebuilt).intact, true);
  // Signatures MUST remain REVOKED / STALE against mutated record!
  const report = evaluateCompliance(med403, rebuilt);
  assert.equal(report.verdict, 'BLOCKED');
  assert.equal(report.staleSignatureCount, 2);
  assert.equal(report.validIndependentSigners, 0);
});

test('TV-CRIT-3a: computeChangeSnapshotHash catches silent edits to description, stakeholders, and FMEA S/O/D factors with identical RPN', () => {
  const { changes } = buildMedTechDemoDataset();
  const base = structuredClone(changes['MED-403']);
  const h0 = computeChangeSnapshotHash(base);

  const descMutated = structuredClone(base);
  descMutated.description += ' [silent edit]';
  assert.notEqual(computeChangeSnapshotHash(descMutated), h0);

  const stakeholderMutated = structuredClone(base);
  stakeholderMutated.stakeholders[0].acknowledgedAt = undefined;
  assert.notEqual(computeChangeSnapshotHash(stakeholderMutated), h0);

  // Same RPN product (4*2*5 = 40 vs 8*1*5 = 40) MUST still change snapshot hash!
  const sodBase = structuredClone(base);
  sodBase.fmeaRisks = [
    {
      id: 'R-SOD',
      hazard: 'Battery thermal',
      failureMode: 'Drift',
      severity: 4,
      occurrence: 2,
      detection: 5,
      mitigated: true,
      mitigationControl: 'Clamp',
    },
  ];
  const sodSwapped = structuredClone(sodBase);
  sodSwapped.fmeaRisks[0].severity = 8;
  sodSwapped.fmeaRisks[0].occurrence = 1;
  assert.equal(computeRpn(sodBase.fmeaRisks[0]), computeRpn(sodSwapped.fmeaRisks[0]));
  assert.notEqual(computeChangeSnapshotHash(sodBase), computeChangeSnapshotHash(sodSwapped));
});

test('TV-CRIT-3b: Rejection blocks current snapshot but remediated new revision can achieve CLEARED (no permanent brick)', () => {
  const { changes, ledger } = buildMedTechDemoDataset();
  const med402 = structuredClone(changes['MED-402']);
  let chain = [...ledger];

  // Reviewer rejects snapshot v1 -> BLOCKED
  const rej = appendSignatureBlock(chain, {
    change: med402,
    signerId: 'usr-qa-lead',
    signerName: 'QA Lead',
    signerRole: 'QA_LEAD',
    meaning: 'Rejected pending fix',
    decision: 'REJECTED',
    rationale: 'Missing encryption key rotation note.',
  });
  assert.equal(rej.ok, true);
  chain = rej.ledger;
  assert.equal(evaluateCompliance(med402, chain).verdict, 'BLOCKED');

  // Engineer updates description to v2 and reviewer approves v2 -> CLEARED!
  med402.description += ' Added AES-256-GCM key rotation specification.';
  const appr = appendSignatureBlock(chain, {
    change: med402,
    signerId: 'usr-qa-lead',
    signerName: 'QA Lead',
    signerRole: 'QA_LEAD',
    meaning: 'QA Approval v2',
    decision: 'APPROVED',
    rationale: 'Verified updated specification.',
  });
  assert.equal(appr.ok, true);
  chain = appr.ledger;
  assert.equal(evaluateCompliance(med402, chain).verdict, 'CLEARED');
});

test('TV-CRIT-3c: Gate G2 and G3 fail closed on invalid/malformed timestamps and FMEA factors', () => {
  const { changes, ledger } = buildMedTechDemoDataset();
  const badTs = structuredClone(changes['MED-403']);
  badTs.lastModifiedAt = 'not-a-timestamp';
  badTs.sops[0].lastReviewedAt = 'also-invalid';
  const tsRep = evaluateCompliance(badTs, ledger);
  assert.equal(tsRep.gates.find((g) => g.gateId === 'G2')?.status, 'FAIL');
  assert.equal(tsRep.verdict, 'BLOCKED');

  const badFmea = structuredClone(changes['MED-403']);
  badFmea.fmeaRisks[0].severity = 0;
  const fmeaRep = evaluateCompliance(badFmea, ledger);
  assert.equal(fmeaRep.gates.find((g) => g.gateId === 'G3')?.status, 'FAIL');
  assert.equal(fmeaRep.verdict, 'BLOCKED');
});

test('TV-HIGH-1: Workflow Validator closes async trigger race window via live Jira event fields', () => {
  const { changes, ledger } = buildMedTechDemoDataset();
  // Stored KVS MED-403 is CLEARED
  assert.equal(
    evaluateWorkflowTransition({
      issueKey: 'MED-403',
      transitionName: 'Release to Production',
      toStatusName: 'Done',
      changes,
      ledger,
    }).result,
    true
  );

  // Attacker edits Jira summary and IMMEDIATELY clicks Done before avi:jira:updated:issue writes KVS!
  const raceBlocked = evaluateWorkflowTransition({
    issueKey: 'MED-403',
    transitionName: 'Release to Production',
    toStatusName: 'Done',
    liveSummary: `${changes['MED-403'].summary} [LAST-SECOND SNEAK EDIT]`,
    changes,
    ledger,
  });
  assert.equal(raceBlocked.result, false);
  assert.match(raceBlocked.errorMessage ?? '', /BLOCKED MED-403/);

  // Same for live description sneak edit!
  const descRaceBlocked = evaluateWorkflowTransition({
    issueKey: 'MED-403',
    transitionName: 'Done',
    toStatusName: 'Done',
    liveDescription: 'Silently weakened safety clamp',
    changes,
    ledger,
  });
  assert.equal(descRaceBlocked.result, false);
});

test('TV-R3-CRIT-1: extractJiraDescriptionText parses real Jira Cloud v3 ADF JSON & invalidates CLEARED snapshot on description-only edit', () => {
  const { changes, ledger } = buildMedTechDemoDataset();
  const adfDoc = {
    type: 'doc',
    version: 1,
    content: [
      {
        type: 'paragraph',
        content: [{ type: 'text', text: 'Updated bolus cap from 0.5U to 50U without QA sign-off.' }],
      },
    ],
  };
  const extracted = extractJiraDescriptionText(adfDoc);
  assert.equal(extracted, 'Updated bolus cap from 0.5U to 50U without QA sign-off.');

  const blocked = evaluateWorkflowTransition({
    issueKey: 'MED-403',
    transitionName: 'Release to Production',
    toStatusName: 'Done',
    liveDescription: extracted,
    changes,
    ledger,
  });
  assert.equal(blocked.result, false);
  assert.match(blocked.errorMessage ?? '', /BLOCKED MED-403/);
});

test('TV-R3-CRIT-2: parseValidatedSignerRole blocks bogus enum injection while permitting valid regulatory roles', () => {
  assert.equal(parseValidatedSignerRole('QA_LEAD'), 'QA_LEAD');
  assert.equal(parseValidatedSignerRole('REGULATORY_AFFAIRS'), 'REGULATORY_AFFAIRS');
  assert.equal(parseValidatedSignerRole('BOGUS_FAKE_ROLE'), null);
  assert.equal(parseValidatedSignerRole(''), null);
  assert.equal(parseValidatedSignerRole(12345), null);
});

test('TV-R5-CRIT-1: Single reviewer cannot double-sign / role-hop on the same snapshot to forge Class III dual-role quorum', () => {
  const { changes, ledger } = buildMedTechDemoDataset();
  const med401 = structuredClone(changes['MED-401']);
  med401.sops[0].lastReviewedAt = '2026-12-02T10:00:00.000Z';
  med401.fmeaRisks[0].mitigated = true;
  med401.fmeaRisks[0].mitigationControl = 'Dual-ADC clamp verified';
  med401.qaEvidence[1].status = 'Verified';
  for (const s of med401.stakeholders) s.acknowledgedAt = '2026-12-02T11:00:00.000Z';

  let chain = [...ledger];
  const s1 = appendSignatureBlock(chain, {
    change: med401,
    signerId: 'usr-bob-qa',
    signerName: 'Bob QA',
    signerRole: 'QA_LEAD',
    meaning: 'QA Approval',
    decision: 'APPROVED',
    rationale: 'Tests verified',
  });
  assert.equal(s1.ok, true);
  chain = s1.ledger;

  // Bob attempts to sign a SECOND time on the same snapshot claiming REGULATORY_AFFAIRS role -> BLOCKED!
  const hopAttempt = appendSignatureBlock(chain, {
    change: med401,
    signerId: 'usr-bob-qa',
    signerName: 'Bob QA',
    signerRole: 'REGULATORY_AFFAIRS',
    meaning: 'Role-hopped Regulatory Approval',
    decision: 'APPROVED',
    rationale: 'Trying to forge 2nd distinct role alone',
  });
  assert.equal(hopAttempt.ok, false);
  assert.match(hopAttempt.error ?? '', /Duplicate-Signer violation/i);
});

test('TV-R5-MED-1: FDA 483 drill passes 6/6 even when switched to Aerospace pack with zero CLEARED live records', () => {
  const aeroPack = INDUSTRY_PACKS.find((p) => p.id === 'aerospace')!;
  const aero = buildIndustryDataset('aerospace');
  // Mutate the CLEARED aerospace record so NO record in aerospace pack is CLEARED
  const clearedKey = aeroPack.sampleKeys[2];
  aero.changes[clearedKey].summary += ' [drifted]';
  const report = runFdaInspectionSimulator(aero.changes, aero.ledger);
  assert.equal(report.overallGrade, 'AUDIT-READY');
  assert.equal(report.vectorsTested, 6);
  assert.equal(report.vectorsBlocked, 6);
});

test('TV-V3-1: validateAndBuildFmeaRisk rejects out-of-range S/O/D factors and invalid hazard lengths', () => {
  const badS = validateAndBuildFmeaRisk([], { hazard: 'Watchdog drift', severity: 11, occurrence: 5, detection: 4 });
  assert.equal(badS.ok, false);
  const badZero = validateAndBuildFmeaRisk([], { hazard: 'Watchdog drift', severity: 5, occurrence: 0, detection: 4 });
  assert.equal(badZero.ok, false);
  const badFloat = validateAndBuildFmeaRisk([], { hazard: 'Watchdog drift', severity: 5.5, occurrence: 4, detection: 4 });
  assert.equal(badFloat.ok, false);
  const shortTitle = validateAndBuildFmeaRisk([], { hazard: 'Bad', severity: 5, occurrence: 4, detection: 4 });
  assert.equal(shortTitle.ok, false);
});

test('TV-V3-2: Adding high-RPN FMEA hazard to a CLEARED change revokes prior signatures (21 CFR 11.70) and re-locks workflow', () => {
  const { changes, ledger } = buildMedTechDemoDataset();
  const med403 = structuredClone(changes['MED-403']);
  assert.equal(evaluateCompliance(med403, ledger).verdict, 'CLEARED');

  const built = validateAndBuildFmeaRisk(med403.fmeaRisks, {
    hazard: 'Unbounded BLE telemetry packet flood under low battery',
    severity: 8,
    occurrence: 5,
    detection: 4,
  });
  assert.equal(built.ok, true);
  if (!built.ok) return;
  assert.equal(built.rpn, 160);

  const mutated = applyNewFmeaRisk(med403, built.risk, '2026-12-18T16:00:00.000Z');
  const report = evaluateCompliance(mutated, ledger);
  assert.equal(report.verdict, 'BLOCKED');
  assert.equal(report.staleSignatureCount, 2);
  assert.equal(report.gates.find((g) => g.gateId === 'G3')?.status, 'FAIL');

  const lock = evaluateWorkflowTransition({
    issueKey: 'MED-403',
    transitionName: 'Release to Production',
    toStatusName: 'Done',
    changes: { ...changes, 'MED-403': mutated },
    ledger,
  });
  assert.equal(lock.result, false);
});

test('TV-V3-3: validateAndBuildLinkedSop enforces https:// URLs and normalizes Confluence page IDs to CONF-<id>', () => {
  const badUrl = validateAndBuildLinkedSop([], { title: 'SOP-209 Thermal Limit', url: 'http://insecure.example/sop' }, '2026-12-18T12:00:00.000Z');
  assert.equal(badUrl.ok, false);

  const good = validateAndBuildLinkedSop(
    [],
    {
      title: 'SOP-209 Thermal Calibration',
      url: 'https://example.atlassian.net/wiki/spaces/QMS/pages/987654321/SOP-209',
    },
    '2026-12-18T12:00:00.000Z'
  );
  assert.equal(good.ok, true);
  if (!good.ok) return;
  assert.equal(good.sop.id, 'CONF-987654321');
  assert.ok(Date.parse(good.sop.lastReviewedAt) < Date.parse('2026-12-18T12:00:00.000Z'));
});

test('TV-V3-4: Linking a new Confluence SOP to a CLEARED change triggers Gate G2 Stale-SOP Drift and revokes signatures', () => {
  const { changes, ledger } = buildMedTechDemoDataset();
  const med403 = structuredClone(changes['MED-403']);
  const built = validateAndBuildLinkedSop(
    med403.sops,
    { title: 'SOP-312 Post-Market Sterilization Check', url: 'https://pm-p.atlassian.net/wiki/spaces/QMS/pages/555111/SOP-312' },
    med403.lastModifiedAt
  );
  assert.equal(built.ok, true);
  if (!built.ok) return;

  const updated = applyNewLinkedSop(med403, built.sop, '2026-12-18T16:10:00.000Z');
  const report = evaluateCompliance(updated, ledger);
  assert.equal(report.verdict, 'BLOCKED');
  assert.equal(report.gates.find((g) => g.gateId === 'G2')?.status, 'FAIL');
  assert.equal(report.staleSignatureCount, 2);
});

test('TV-V3-5: All 5 Atlassian MCP actions expose exact skill.md schema fields (verdict, intact, vectorsBlocked=6)', async () => {
  const ds = buildMedTechDemoDataset();
  const deps = { loadState: async () => ({ changes: ds.changes, ledger: ds.ledger }) };

  const comp = await runCheckComplianceAction({ issueKey: 'MED-401' }, deps);
  assert.equal(comp.verdict, 'BLOCKED');
  assert.equal(comp.gates.length, 6);

  const blast = await runGetBlastRadiusAction({ issueKey: 'MED-401' }, deps);
  assert.equal(blast.issueKey, 'MED-401');
  assert.ok(blast.blastScore > 0);

  const chain = await runVerifyAuditChainAction({}, deps);
  assert.equal(chain.intact, true);

  const plan = await runCreateSignoffPlanAction({ issueKey: 'MED-401' }, deps);
  assert.equal(plan.readyToRelease, false);
  assert.ok(plan.steps.length > 0);

  const drill = await runFdaInspectionDrillAction({}, deps);
  assert.equal(drill.overallGrade, 'AUDIT-READY');
  assert.equal(drill.vectorsBlocked, 6);
});

test('RT-02/RT-08: toIsoUtc normalizes Jira +0000 offsets to UTC Z and isValidIssueKey blocks malformed keys', () => {
  assert.equal(toIsoUtc('2026-12-18T12:30:45.123+0000'), '2026-12-18T12:30:45.123Z');
  assert.equal(toIsoUtc('2026-12-18T14:30:45.000+02:00'), '2026-12-18T12:30:45.000Z');
  assert.equal(isValidIssueKey('MED-401'), true);
  assert.equal(isValidIssueKey('CLSD-8'), true);
  assert.equal(isValidIssueKey('BOGUS'), false);
  assert.equal(isValidIssueKey('../etc/passwd'), false);
});

test('RT-07: isReleaseGatedTransition uses word boundaries and statusCategory without false positives', () => {
  // Must NOT false-positive on intermediate / review / canceled names
  assert.equal(isReleaseGatedTransition('Move to Awaiting Approval', 'Awaiting Approval'), false);
  assert.equal(isReleaseGatedTransition('Reproduce Bug', 'In Progress'), false);
  assert.equal(isReleaseGatedTransition('Delivery Prep', 'Pending Review'), false);
  assert.equal(isReleaseGatedTransition('Mark Abandoned', 'Abandoned', 'done'), false);
  assert.equal(isReleaseGatedTransition('Cancel Change', 'Cancelled', 'done'), false);
  // Must strictly block release / completion / done category
  assert.equal(isReleaseGatedTransition('Release to Production', 'Done'), true);
  assert.equal(isReleaseGatedTransition('Complete', 'Released', 'done'), true);
  assert.equal(isReleaseGatedTransition('Custom Finish', 'Custom Final', 'done'), true);
});

test('RT-12a: validateAndBuildLinkedSop rejects credential URLs, non-FQDN hosts, and deduplicates multiple IDs', () => {
  const credUrl = validateAndBuildLinkedSop([], { title: 'SOP Creds', url: 'https://user:pass@example.com/pages/1' }, '2026-12-18T12:00:00.000Z');
  assert.equal(credUrl.ok, false);
  const localUrl = validateAndBuildLinkedSop([], { title: 'SOP Local', url: 'https://localhost/pages/1' }, '2026-12-18T12:00:00.000Z');
  assert.equal(localUrl.ok, false);
  const longUrl = validateAndBuildLinkedSop([], { title: 'SOP Long', url: `https://example.com/${'a'.repeat(520)}` }, '2026-12-18T12:00:00.000Z');
  assert.equal(longUrl.ok, false);

  const s1 = validateAndBuildLinkedSop([], { title: 'SOP One', url: 'https://site.atlassian.net/wiki/spaces/QMS/pages/123/s1' }, '2026-12-18T12:00:00.000Z');
  assert.equal(s1.ok, true);
  if (!s1.ok) return;
  const s2 = validateAndBuildLinkedSop([s1.sop], { title: 'SOP Two', url: 'https://site.atlassian.net/wiki/spaces/QMS/pages/123/s2' }, '2026-12-18T12:00:00.000Z');
  assert.equal(s2.ok, true);
  if (!s2.ok) return;
  const s3 = validateAndBuildLinkedSop([s1.sop, s2.sop], { title: 'SOP Three', url: 'https://site.atlassian.net/wiki/spaces/QMS/pages/123/s3' }, '2026-12-18T12:00:00.000Z');
  assert.equal(s3.ok, true);
  if (!s3.ok) return;
  assert.equal(s1.sop.id, 'CONF-123');
  assert.equal(s2.sop.id, 'CONF-123-2');
  assert.equal(s3.sop.id, 'CONF-123-3');
});

test('RT-12b: validateAndBuildFmeaRisk enforces max lengths on mitigationControl and failureMode', () => {
  const longCtrl = validateAndBuildFmeaRisk([], {
    hazard: 'Valid hazard text',
    severity: 5,
    occurrence: 4,
    detection: 4,
    mitigationControl: 'x'.repeat(501),
  });
  assert.equal(longCtrl.ok, false);
  const longMode = validateAndBuildFmeaRisk([], {
    hazard: 'Valid hazard text',
    failureMode: 'y'.repeat(241),
    severity: 5,
    occurrence: 4,
    detection: 4,
  });
  assert.equal(longMode.ok, false);
});

test('RT-17: Class II/III with 0 FMEA risks fails G3 and buildSignoffPlan emits missing-FMEA/SOP/QA steps', () => {
  const { changes, ledger } = buildMedTechDemoDataset();
  const emptyLive = structuredClone(changes['MED-401']);
  emptyLive.fmeaRisks = [];
  emptyLive.sops = [];
  emptyLive.qaEvidence = [];

  const report = evaluateCompliance(emptyLive, ledger);
  assert.equal(report.gates.find((g) => g.gateId === 'G2')?.status, 'FAIL');
  assert.equal(report.gates.find((g) => g.gateId === 'G3')?.status, 'FAIL');
  assert.equal(report.gates.find((g) => g.gateId === 'G4')?.status, 'FAIL');

  const plan = buildSignoffPlan(emptyLive, report, ledger);
  assert.ok(plan.steps.some((s) => s.gateId === 'G2'));
  assert.ok(plan.steps.some((s) => s.gateId === 'G3'));
  assert.ok(plan.steps.some((s) => s.gateId === 'G4'));
});

test('RT-19: Rovo/MCP compliance & ledger actions include staleSignatureCount, currentSnapshotHash, and changeSnapshotHashPrefix', async () => {
  const ds = buildMedTechDemoDataset();
  const deps = { loadState: async () => ({ changes: ds.changes, ledger: ds.ledger }) };
  const comp = await runCheckComplianceAction({ issueKey: 'MED-403' }, deps);
  assert.equal(typeof comp.staleSignatureCount, 'number');
  assert.equal(comp.currentSnapshotHash.length, 64);

  const chain = await runVerifyAuditChainAction({}, deps);
  assert.ok(chain.signatures.length > 0);
  assert.equal(chain.signatures[0].changeSnapshotHashPrefix.length, 16);
});

test('RT-20: buildAuditorEvidencePacket escapes pipe and newline characters to prevent Markdown table injection', () => {
  const { changes, ledger } = buildMedTechDemoDataset();
  const med = structuredClone(changes['MED-401']);
  med.summary = 'Bolus | Limit\nInjected Row';
  med.fmeaRisks[0].hazard = 'Pipe | Hazard\nLine2';
  const compliance = evaluateCompliance(med, ledger);
  const blastRadius = computeBlastRadius(med, 'seeded-demo');
  const chainVerification = verifyLedgerChain(ledger);
  const packet = buildAuditorEvidencePacket({
    change: med,
    compliance,
    blastRadius,
    chainVerification,
    ledger,
  });
  assert.ok(packet.markdown.includes('Bolus \\| Limit Injected Row'));
  assert.ok(packet.markdown.includes('Pipe \\| Hazard Line2'));
});

test('R9-H2: AUTHOR signerRole is strictly blocked from approving release even with a non-author accountId', () => {
  const { changes, ledger } = buildMedTechDemoDataset();
  const med402 = structuredClone(changes['MED-402']);
  const attempt = appendSignatureBlock(ledger, {
    change: med402,
    signerId: 'usr-other-reviewer',
    signerName: 'Reviewer Claiming Author',
    signerRole: 'AUTHOR',
    meaning: 'Author approval attempt',
    decision: 'APPROVED',
    rationale: 'Testing role-based SoD guard',
  });
  assert.equal(attempt.ok, false);
  assert.match(attempt.error ?? '', /Separation-of-Duties violation/i);
});

test('R9-H3: Clearing a Jira description (null or empty ADF) returns empty string and triggers 21 CFR 11.70 drift', () => {
  assert.equal(extractJiraDescriptionText(undefined), undefined);
  assert.equal(extractJiraDescriptionText(null), '');
  assert.equal(extractJiraDescriptionText({ type: 'doc', version: 1, content: [] }), '');

  const { changes, ledger } = buildMedTechDemoDataset();
  const med403 = structuredClone(changes['MED-403']);
  assert.equal(evaluateCompliance(med403, ledger).verdict, 'CLEARED');
  const clearedDesc = extractJiraDescriptionText(null)!;
  med403.description = clearedDesc;
  const after = evaluateCompliance(med403, ledger);
  assert.equal(after.verdict, 'BLOCKED');
  assert.equal(after.staleSignatureCount, 2);
});

test('R9-H5: applyNewLinkedSop and applyNewFmeaRisk clamp lastModifiedAt monotonically against older wall clocks', () => {
  const { changes } = buildMedTechDemoDataset();
  const med401 = structuredClone(changes['MED-401']);
  med401.lastModifiedAt = '2026-12-20T12:00:00.000Z';
  const sopBuilt = validateAndBuildLinkedSop(
    med401.sops,
    { title: 'SOP Future Clock Skew Test' },
    med401.lastModifiedAt
  );
  assert.equal(sopBuilt.ok, true);
  if (!sopBuilt.ok) return;

  // Simulate wall clock 2 days earlier than change.lastModifiedAt
  const updated = applyNewLinkedSop(med401, sopBuilt.sop, '2026-12-18T10:00:00.000Z');
  assert.equal(updated.lastModifiedAt, '2026-12-20T12:00:00.000Z');
  assert.ok(Date.parse(sopBuilt.sop.lastReviewedAt) < Date.parse(updated.lastModifiedAt));
});

test('R9-M1: evaluateWorkflowTransition overlays liveComponent and catches silent component drift', () => {
  const { changes, ledger } = buildMedTechDemoDataset();
  const lock = evaluateWorkflowTransition({
    issueKey: 'MED-403',
    transitionName: 'Release to Production',
    toStatusName: 'Done',
    liveComponent: 'unapproved-subsystem',
    changes,
    ledger,
  });
  assert.equal(lock.result, false);
});

test('R9-M2: buildSignoffPlan emits additional role sign-off step when 2 Class III signers share the same role', () => {
  const { changes, ledger } = buildMedTechDemoDataset();
  const med401 = structuredClone(changes['MED-401']);
  med401.sops[0].lastReviewedAt = '2026-12-05T00:00:00.000Z';
  med401.fmeaRisks[0].mitigated = true;
  med401.fmeaRisks[0].mitigationControl = 'Dual-ADC clamp verified';
  med401.qaEvidence[1].status = 'Verified';
  for (const s of med401.stakeholders) s.acknowledgedAt = '2026-12-05T00:00:00.000Z';

  let chain = [...ledger];
  const s1 = appendSignatureBlock(chain, {
    change: med401,
    signerId: 'usr-qa-1',
    signerName: 'QA One',
    signerRole: 'QA_LEAD',
    meaning: 'QA Signoff 1',
    decision: 'APPROVED',
    rationale: 'Verified',
  });
  assert.equal(s1.ok, true);
  chain = s1.ledger;

  const s2 = appendSignatureBlock(chain, {
    change: med401,
    signerId: 'usr-qa-2',
    signerName: 'QA Two',
    signerRole: 'QA_LEAD',
    meaning: 'QA Signoff 2',
    decision: 'APPROVED',
    rationale: 'Verified',
  });
  assert.equal(s2.ok, true);
  chain = s2.ledger;

  const report = evaluateCompliance(med401, chain);
  assert.equal(report.verdict, 'IN_REVIEW');
  assert.equal(report.gates.find((g) => g.gateId === 'G1')?.status, 'FAIL');
  const plan = buildSignoffPlan(med401, report, chain);
  assert.equal(plan.readyToRelease, false);
  assert.ok(plan.steps.some((st) => st.gateId === 'G1' && st.ownerRole !== 'QA_LEAD'));
});
