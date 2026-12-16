import assert from 'node:assert/strict';
import test from 'node:test';
import {
  runCheckComplianceAction,
  runCreateSignoffPlanAction,
  runFdaInspectionDrillAction,
  runGetBlastRadiusAction,
  runVerifyAuditChainAction,
} from '../src/actions/rovoActions';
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
  GENESIS_HASH,
  simulateTamperDetection,
  verifyLedgerChain,
} from '../src/core/ledger';
import type { ChangeRecord } from '../src/core/types';
import { evaluateWorkflowTransition } from '../src/core/workflowValidator';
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
