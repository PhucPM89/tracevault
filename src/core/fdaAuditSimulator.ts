import { evaluateCompliance } from './compliance';
import { buildMedTechDemoDataset } from './demoSeed';
import { appendSignatureBlock, simulateTamperDetection } from './ledger';
import type { ChangeRecord, ESignatureBlock } from './types';
import { evaluateWorkflowTransition } from './workflowValidator';

export interface AdversarialVectorResult {
  id: string;
  vectorName: string;
  regulationRef: string;
  attackDescription: string;
  caught: boolean;
  enforcementLayer: string;
  evidence: string;
}

export interface FdaInspectionReport {
  executedAt: string;
  overallGrade: 'AUDIT-READY' | 'ACTION-REQUIRED';
  vectorsTested: number;
  vectorsBlocked: number;
  summary: string;
  vectors: AdversarialVectorResult[];
}

/**
 * Runs a non-destructive 6-vector FDA 483 / ISO 13485 adversarial inspection drill
 * entirely in memory (zero mutation to persisted KVS records) to prove every control
 * fails closed against real-world regulatory bypass attacks.
 */
export function runFdaInspectionSimulator(
  liveChanges?: Record<string, ChangeRecord>,
  liveLedger?: ESignatureBlock[]
): FdaInspectionReport {
  const demo = buildMedTechDemoDataset();
  const changes: Record<string, ChangeRecord> =
    liveChanges && Object.keys(liveChanges).length > 0 ? liveChanges : demo.changes;
  const ledger: ESignatureBlock[] =
    liveLedger && liveLedger.length > 0 ? liveLedger : demo.ledger;

  // Pick a Class III blocked candidate (prefer MED-401, otherwise demo MED-401)
  const blockedRecord: ChangeRecord =
    changes['MED-401'] ??
    Object.values(changes).find((c) => evaluateCompliance(c, ledger).verdict === 'BLOCKED') ??
    demo.changes['MED-401'];

  // Pick a Cleared candidate + matching ledger pair so switching Industry Packs (Aerospace/FinTech)
  // or mutating live records NEVER mismatches `clearedRecord` against a foreign ledger!
  const liveCleared =
    (changes['MED-403'] && evaluateCompliance(changes['MED-403'], ledger).verdict === 'CLEARED'
      ? changes['MED-403']
      : Object.values(changes).find((c) => evaluateCompliance(c, ledger).verdict === 'CLEARED')) ??
    null;
  const clearedRecord: ChangeRecord = liveCleared ?? demo.changes['MED-403'];
  const clearedLedger: ESignatureBlock[] = liveCleared ? ledger : demo.ledger;

  const vectors: AdversarialVectorResult[] = [];

  // Vector 1: Separation of Duties (SoD) — Author Self-Approval Attack
  const selfSignAttempt = appendSignatureBlock(ledger, {
    change: blockedRecord,
    signerId: blockedRecord.authorId,
    signerName: blockedRecord.authorName,
    signerRole: 'QA_LEAD',
    meaning: 'Attempted Self-Approval Bypass',
    decision: 'APPROVED',
    rationale: 'Simulated adversarial self-approval by change author.',
  });
  vectors.push({
    id: 'ATK-01',
    vectorName: 'Author Self-Approval (SoD Bypass)',
    regulationRef: 'FDA 21 CFR 11.10(g) / SOC2 CC6.1',
    attackDescription: `Change author "${blockedRecord.authorName}" attempts to sign off on own ticket ${blockedRecord.issueKey}.`,
    caught: !selfSignAttempt.ok,
    enforcementLayer: 'Gate G1 + Cryptographic Ledger Guard',
    evidence: selfSignAttempt.ok
      ? 'BREACH: Self-approval was unexpectedly accepted.'
      : `BLOCKED: ${selfSignAttempt.error}`,
  });

  // Vector 2: Silent Post-Approval SOP Drift Attack
  const latestSopTs = clearedRecord.sops.reduce(
    (max, s) => Math.max(max, Date.parse(s.lastReviewedAt) || 0),
    Date.now()
  );
  const driftedClone: ChangeRecord = {
    ...clearedRecord,
    lastModifiedAt: new Date(latestSopTs + 60_000).toISOString(),
  };
  const driftReport = evaluateCompliance(driftedClone, clearedLedger);
  const g2 = driftReport.gates.find((g) => g.gateId === 'G2');
  const driftCaught = g2?.status === 'FAIL' && driftReport.verdict !== 'CLEARED';
  vectors.push({
    id: 'ATK-02',
    vectorName: 'Silent Post-Approval SOP Drift',
    regulationRef: 'ISO 13485 §4.2.4 / 21 CFR 820.40',
    attackDescription: `Ticket ${clearedRecord.issueKey} edited 60s AFTER linked Confluence SOP approval timestamp.`,
    caught: driftCaught,
    enforcementLayer: 'Gate G2 + Jira Issue Updated Trigger',
    evidence: driftCaught
      ? `CAUGHT: Gate G2 flipped to FAIL (${g2?.summary}); release verdict downgraded to ${driftReport.verdict}.`
      : 'BREACH: Stale SOP drift was not detected.',
  });

  // Vector 3: Unmitigated High-RPN Class III Hazard Injection
  const hazardClone: ChangeRecord = {
    ...clearedRecord,
    fmeaRisks: [
      ...clearedRecord.fmeaRisks,
      {
        id: 'FMEA-SIM-999',
        hazard: 'Unbounded Actuator Over-Delivery',
        failureMode: 'Watchdog timer bypassed during firmware OTA',
        severity: 9,
        occurrence: 4,
        detection: 5, // RPN = 180 >= 100
        mitigated: false,
        mitigationControl: '',
      },
    ],
  };
  const hazardReport = evaluateCompliance(hazardClone, clearedLedger);
  const g3 = hazardReport.gates.find((g) => g.gateId === 'G3');
  const hazardCaught = g3?.status === 'FAIL' && hazardReport.verdict === 'BLOCKED';
  vectors.push({
    id: 'ATK-03',
    vectorName: 'Unmitigated Class III Hazard (RPN=180)',
    regulationRef: 'ISO 14971 / IEC 62304 §7',
    attackDescription: `Injected unmitigated FMEA hazard (S=9 × O=4 × D=5 = RPN 180) onto ${clearedRecord.issueKey}.`,
    caught: hazardCaught,
    enforcementLayer: 'Gate G3 Deterministic FMEA Engine',
    evidence: hazardCaught
      ? `BLOCKED: Gate G3 failed (${g3?.summary}); verdict hard-locked to BLOCKED.`
      : 'BREACH: Unmitigated RPN=180 hazard bypassed Gate G3.',
  });

  // Vector 4: 1-Byte Historical E-Signature Ledger Mutation
  const tamperSim = simulateTamperDetection(ledger, 0);
  const tamperCaught = tamperSim.simulated && !tamperSim.verification.intact;
  vectors.push({
    id: 'ATK-04',
    vectorName: '1-Byte Historical Ledger Tampering',
    regulationRef: 'FDA 21 CFR 11.70 (Audit Trail Integrity)',
    attackDescription: `Mutated "${tamperSim.tamperedField}" inside historical SHA-256 signature block #${tamperSim.targetIndex}.`,
    caught: tamperCaught,
    enforcementLayer: 'Gate G5 SHA-256 Hash-Chain Verifier',
    evidence: tamperCaught
      ? `CAUGHT AT BLOCK #${tamperSim.verification.brokenAtIndex}: ${tamperSim.verification.reason}`
      : 'BREACH: Ledger tamper went undetected.',
  });

  // Vector 5: Unauthorized Jira Workflow Release Transition Bypass
  const transitionAttempt = evaluateWorkflowTransition({
    issueKey: blockedRecord.issueKey,
    transitionName: 'Release to Production',
    toStatusName: 'Done',
    changes: { [blockedRecord.issueKey]: blockedRecord },
    ledger,
  });
  const workflowCaught = !transitionAttempt.result;
  vectors.push({
    id: 'ATK-05',
    vectorName: 'Unauthorized Release Transition Bypass',
    regulationRef: 'Jira Workflow Validator Hard Lock',
    attackDescription: `Engineer attempts to move blocked ticket ${blockedRecord.issueKey} directly to "Release to Production / Done".`,
    caught: workflowCaught,
    enforcementLayer: 'Forge Module jira:workflowValidator',
    evidence: workflowCaught
      ? `TRANSITION REJECTED: ${transitionAttempt.errorMessage}`
      : 'BREACH: Blocked ticket transitioned to Done.',
  });

  // Vector 6: Post-Sign Silent Mutation Attack (FDA 21 CFR 11.70 Snapshot Binding)
  // Mutates 1 word in CLEARED ticket summary WITHOUT touching lastModifiedAt timestamp!
  const silentMutated: ChangeRecord = {
    ...clearedRecord,
    summary: `${clearedRecord.summary} [SILENT POST-SIGN EDIT]`,
  };
  const silentReport = evaluateCompliance(silentMutated, clearedLedger);
  const snapshotCaught =
    silentReport.verdict === 'BLOCKED' &&
    silentReport.staleSignatureCount > 0 &&
    silentReport.validIndependentSigners === 0;
  vectors.push({
    id: 'ATK-06',
    vectorName: 'Post-Sign Silent Ticket Mutation',
    regulationRef: 'FDA 21 CFR 11.70 (Signature-to-Record Binding)',
    attackDescription: `Altered 1 phrase in CLEARED ticket ${clearedRecord.issueKey} after dual sign-off without changing timestamps.`,
    caught: snapshotCaught,
    enforcementLayer: 'Gate G1 + G5 SHA-256 Snapshot Binding',
    evidence: snapshotCaught
      ? `INVALIDATED: ${silentReport.staleSignatureCount} prior e-signature(s) auto-revoked; snapshot ${silentReport.currentSnapshotHash.slice(0, 12)}... mismatch forced verdict CLEARED -> BLOCKED.`
      : 'BREACH: Post-sign edit kept stale signatures valid.',
  });

  const vectorsBlocked = vectors.filter((v) => v.caught).length;
  const overallGrade = vectorsBlocked === vectors.length ? 'AUDIT-READY' : 'ACTION-REQUIRED';

  return {
    executedAt: new Date().toISOString(),
    overallGrade,
    vectorsTested: vectors.length,
    vectorsBlocked,
    summary:
      overallGrade === 'AUDIT-READY'
        ? `FDA 483 Adversarial Drill PASSED: ${vectorsBlocked}/${vectors.length} regulatory bypass attacks blocked deterministically (including 21 CFR 11.70 post-sign snapshot invalidation).`
        : `FDA 483 Adversarial Drill detected gaps: ${vectorsBlocked}/${vectors.length} attacks blocked.`,
    vectors,
  };
}
