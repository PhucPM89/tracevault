import { computeChangeSnapshotHash, verifyLedgerChain } from './ledger';
import type {
  ChangeRecord,
  ComplianceReport,
  ESignatureBlock,
  FmeaRisk,
  GateResult,
  ReleaseVerdict,
  SignerRole,
  SignoffActionItem,
  SignoffPlan,
} from './types';

export const FMEA_RPN_THRESHOLD = 100;

export function computeRpn(risk: FmeaRisk): number {
  return risk.severity * risk.occurrence * risk.detection;
}

export function requiredSignersForRiskClass(riskClass: ChangeRecord['riskClass']): number {
  switch (riskClass) {
    case 'Class III':
      return 2; // Dual independent sign-off (e.g. QA Lead + Regulatory Affairs)
    case 'Class II':
      return 1;
    case 'Class I':
      return 1;
  }
}

function parseTimestamp(iso: string): number {
  const parsed = Date.parse(iso);
  return Number.isNaN(parsed) ? 0 : parsed;
}

/**
 * Runs all 6 deterministic regulatory gates (G1-G6) against a Jira Change Record
 * and the SHA-256 Electronic Signature Ledger. Zero LLM guesswork.
 */
export function evaluateCompliance(
  change: ChangeRecord,
  ledger: ESignatureBlock[],
  evaluatedAt = new Date().toISOString()
): ComplianceReport {
  const currentSnapshotHash = computeChangeSnapshotHash(change);
  const issueSignatures = ledger.filter((b) => b.issueKey === change.issueKey);
  const approvedSigs = issueSignatures.filter((b) => b.decision === 'APPROVED');
  const freshApprovedSigs = approvedSigs.filter((s) => s.changeSnapshotHash === currentSnapshotHash);
  const staleApprovedSigs = approvedSigs.filter((s) => s.changeSnapshotHash !== currentSnapshotHash);
  // Scope active rejections to the CURRENT revision snapshot so remediating a change to a new
  // revision snapshot allows re-review instead of permanently bricking the ticket.
  const rejectedSigs = issueSignatures.filter(
    (b) => b.decision === 'REJECTED' && b.changeSnapshotHash === currentSnapshotHash
  );

  // --- G1: Separation of Duties & Cryptographic Snapshot-Bound Sign-Off (21 CFR 11.10(g) / 11.70) ---
  const selfApprovals = approvedSigs.filter(
    (s) => s.signerId === change.authorId || s.signerRole === 'AUTHOR'
  );
  const distinctIndependentSigners = new Map<string, ESignatureBlock>();
  for (const sig of freshApprovedSigs) {
    if (
      sig.signerId !== change.authorId &&
      sig.signerRole !== 'AUTHOR' &&
      !distinctIndependentSigners.has(sig.signerId)
    ) {
      distinctIndependentSigners.set(sig.signerId, sig);
    }
  }
  // Compute distinct roles strictly from unique independent signers (1 signer -> max 1 role)
  const distinctIndependentRoles = new Set<SignerRole>(
    Array.from(distinctIndependentSigners.values()).map((s) => s.signerRole)
  );
  const requiredSigners = requiredSignersForRiskClass(change.riskClass);
  const g1Findings: string[] = [];
  if (selfApprovals.length > 0) {
    g1Findings.push(
      `Self-approval violation detected: author ${change.authorName} (${change.authorId}) signed their own change.`
    );
  }
  if (rejectedSigs.length > 0) {
    const latestRejection = rejectedSigs[rejectedSigs.length - 1];
    g1Findings.push(
      `Active rejection on record by ${latestRejection.signerName} (${latestRejection.signerRole}): "${latestRejection.rationale}".`
    );
  }
  if (staleApprovedSigs.length > 0 && freshApprovedSigs.length < requiredSigners) {
    g1Findings.push(
      `21 CFR 11.70 Signature Invalidation: ${staleApprovedSigs.length} prior e-signature(s) bound to an older snapshot hash were invalidated when ${change.issueKey} was modified. Re-signing required.`
    );
  }
  if (distinctIndependentSigners.size < requiredSigners) {
    g1Findings.push(
      `${change.riskClass} change requires ${requiredSigners} fresh independent signer(s); found ${distinctIndependentSigners.size}.`
    );
  }
  if (change.riskClass === 'Class III' && distinctIndependentRoles.size < 2) {
    g1Findings.push(
      `Class III change requires >= 2 distinct independent roles (e.g., QA_LEAD + REGULATORY_AFFAIRS); found ${distinctIndependentRoles.size}.`
    );
  }
  const g1: GateResult = {
    gateId: 'G1',
    name: 'Separation of Duties & Independent Sign-Off',
    regulationRef: 'FDA 21 CFR 11.10(g) / SOC2 CC6.1',
    status: g1Findings.length === 0 ? 'PASS' : 'FAIL',
    summary:
      g1Findings.length === 0
        ? `Verified ${distinctIndependentSigners.size}/${requiredSigners} independent approver(s) across ${distinctIndependentRoles.size} role(s).`
        : g1Findings[0],
    findings: g1Findings,
  };

  // --- G2: Stale-SOP Drift Detection (ISO 13485 §4.2.4 / Document Control) ---
  const changeTs = parseTimestamp(change.lastModifiedAt);
  const g2Findings: string[] = [];
  if (changeTs <= 0) {
    g2Findings.push(`Invalid or missing change lastModifiedAt timestamp ("${change.lastModifiedAt}").`);
  }
  if (change.sops.length === 0) {
    g2Findings.push('No controlled Confluence SOP linked to this regulated change.');
  }
  for (const sop of change.sops) {
    const sopTs = parseTimestamp(sop.lastReviewedAt);
    if (sopTs <= 0) {
      g2Findings.push(
        `Invalid SOP review timestamp on "${sop.title}" (v${sop.version}): "${sop.lastReviewedAt}".`
      );
    } else if (changeTs > 0 && sopTs < changeTs) {
      g2Findings.push(
        `Stale SOP "${sop.title}" (v${sop.version}): last reviewed ${sop.lastReviewedAt} predates change update ${change.lastModifiedAt}.`
      );
    }
  }
  const g2: GateResult = {
    gateId: 'G2',
    name: 'Confluence SOP Freshness & Document Control',
    regulationRef: 'ISO 13485 §4.2.4 / 21 CFR 820.40',
    status: g2Findings.length === 0 ? 'PASS' : 'FAIL',
    summary:
      g2Findings.length === 0
        ? `All ${change.sops.length} linked Confluence SOP(s) reviewed on or after latest change revision.`
        : g2Findings[0],
    findings: g2Findings,
  };

  // --- G3: FMEA Risk Priority Number (RPN) Mitigation (ISO 14971) ---
  const g3Findings: string[] = [];
  if (change.riskClass !== 'Class I' && change.fmeaRisks.length === 0) {
    g3Findings.push(
      `No ISO 14971 FMEA risk assessment recorded for ${change.riskClass} change ${change.issueKey}.`
    );
  }
  for (const risk of change.fmeaRisks) {
    const validFactors =
      Number.isFinite(risk.severity) &&
      Number.isFinite(risk.occurrence) &&
      Number.isFinite(risk.detection) &&
      risk.severity >= 1 &&
      risk.occurrence >= 1 &&
      risk.detection >= 1;
    if (!validFactors) {
      g3Findings.push(
        `Malformed FMEA factors on ${risk.id} "${risk.hazard}" (S=${risk.severity}, O=${risk.occurrence}, D=${risk.detection}).`
      );
      continue;
    }
    const rpn = computeRpn(risk);
    if (rpn >= FMEA_RPN_THRESHOLD) {
      if (!risk.mitigated || !risk.mitigationControl.trim()) {
        g3Findings.push(
          `Unmitigated FMEA hazard ${risk.id} "${risk.hazard}" has RPN=${rpn} (S=${risk.severity}×O=${risk.occurrence}×D=${risk.detection} >= ${FMEA_RPN_THRESHOLD}).`
        );
      }
    }
  }
  const g3: GateResult = {
    gateId: 'G3',
    name: 'FMEA Hazard & RPN Mitigation Gate',
    regulationRef: 'ISO 14971 / IEC 62304 §7',
    status: g3Findings.length === 0 ? 'PASS' : 'FAIL',
    summary:
      g3Findings.length === 0
        ? `All ${change.fmeaRisks.length} FMEA risk item(s) either below RPN ${FMEA_RPN_THRESHOLD} or verified mitigated.`
        : g3Findings[0],
    findings: g3Findings,
  };

  // --- G4: QA Verification & Validation Evidence (21 CFR 820.30(f)-(g)) ---
  const g4Findings: string[] = [];
  if (change.qaEvidence.length === 0) {
    g4Findings.push('Missing linked QA Verification / Validation test evidence.');
  }
  for (const ev of change.qaEvidence) {
    if (ev.status !== 'Verified' && ev.status !== 'Done') {
      g4Findings.push(
        `QA artifact ${ev.id} "${ev.title}" (${ev.artifactType}) is "${ev.status}" (requires Verified or Done).`
      );
    }
  }
  const g4: GateResult = {
    gateId: 'G4',
    name: 'QA Verification & Validation Evidence',
    regulationRef: 'FDA 21 CFR 820.30(f)-(g)',
    status: g4Findings.length === 0 ? 'PASS' : 'FAIL',
    summary:
      g4Findings.length === 0
        ? `All ${change.qaEvidence.length} QA verification artifact(s) are Verified/Done.`
        : g4Findings[0],
    findings: g4Findings,
  };

  // --- G5: SHA-256 Electronic Signature Chain & Snapshot Binding (21 CFR 11.70) ---
  const chainCheck = verifyLedgerChain(ledger);
  const g5Findings: string[] = [];
  if (!chainCheck.intact) {
    g5Findings.push(`Audit chain integrity breach: ${chainCheck.reason}`);
  }
  if (staleApprovedSigs.length > 0 && freshApprovedSigs.length === 0) {
    g5Findings.push(
      `Snapshot hash drift detected: ${staleApprovedSigs.length} prior signature(s) bound to ${staleApprovedSigs[0].changeSnapshotHash.slice(0, 12)}... do not match current revision ${currentSnapshotHash.slice(0, 12)}...`
    );
  } else if (freshApprovedSigs.length === 0) {
    g5Findings.push(`No cryptographic electronic signature block recorded for current revision of ${change.issueKey}.`);
  }
  const g5: GateResult = {
    gateId: 'G5',
    name: 'SHA-256 Electronic Signature Chain & Snapshot Binding',
    regulationRef: 'FDA 21 CFR Part 11.50 & 11.70',
    status: g5Findings.length === 0 ? 'PASS' : 'FAIL',
    summary:
      g5Findings.length === 0
        ? `Chain intact (${chainCheck.verifiedBlocks}/${chainCheck.totalBlocks} blocks) & ${freshApprovedSigs.length} signature(s) bound to snapshot ${currentSnapshotHash.slice(0, 10)}...`
        : g5Findings[0],
    findings: g5Findings,
  };

  // --- G6: Teamwork Graph Downstream Stakeholder Sign-Off ---
  const g6Findings: string[] = [];
  const requiredStakeholders = change.stakeholders.filter((s) => s.requiresAck);
  for (const owner of requiredStakeholders) {
    if (!owner.acknowledgedAt) {
      g6Findings.push(
        `Downstream owner ${owner.displayName} (${owner.team}, ${owner.role}, ${owner.hopDistance}-hop ${owner.relationship}) has not acknowledged impact.`
      );
    }
  }
  const g6: GateResult = {
    gateId: 'G6',
    name: 'Teamwork Graph Downstream Owner Sign-Off',
    regulationRef: 'ISO 13485 §7.3.9 Cross-Functional Review',
    status: g6Findings.length === 0 ? 'PASS' : 'FAIL',
    summary:
      g6Findings.length === 0
        ? `All ${requiredStakeholders.length} required downstream stakeholder(s) acknowledged change impact.`
        : g6Findings[0],
    findings: g6Findings,
  };

  const gates: GateResult[] = [g1, g2, g3, g4, g5, g6];
  const passedCount = gates.filter((g) => g.status === 'PASS').length;
  const failedCount = gates.length - passedCount;
  const complianceScore = Math.round((passedCount / gates.length) * 100);
  const blockers = gates.flatMap((g) => (g.status === 'FAIL' ? g.findings.map((f) => `[${g.gateId}] ${f}`) : []));

  // Verdict logic:
  // CLEARED: all 6 gates pass
  // BLOCKED: any hard safety/integrity failure (G2 stale SOP, G3 high-RPN hazard, G4 failed/missing QA, G5 tampered chain, or self-approval/rejection)
  // IN_REVIEW: technical/safety gates (G2, G3, G4) and chain integrity pass, only awaiting final independent signature(s) or owner ack.
  let verdict: ReleaseVerdict;
  if (failedCount === 0) {
    verdict = 'CLEARED';
  } else {
    const hasHardBlocker =
      g2.status === 'FAIL' ||
      g3.status === 'FAIL' ||
      g4.status === 'FAIL' ||
      !chainCheck.intact ||
      (staleApprovedSigs.length > 0 && freshApprovedSigs.length === 0) ||
      selfApprovals.length > 0 ||
      rejectedSigs.length > 0;
    verdict = hasHardBlocker ? 'BLOCKED' : 'IN_REVIEW';
  }

  return {
    issueKey: change.issueKey,
    evaluatedAt,
    verdict,
    passedCount,
    failedCount,
    complianceScore,
    requiredIndependentSigners: requiredSigners,
    validIndependentSigners: distinctIndependentSigners.size,
    staleSignatureCount: staleApprovedSigs.length,
    currentSnapshotHash,
    gates,
    blockers,
  };
}

/**
 * Deterministic remediation planner for both Rovo Agent and UI Kit Action Lists.
 */
export function buildSignoffPlan(
  change: ChangeRecord,
  report: ComplianceReport,
  ledger: ESignatureBlock[]
): SignoffPlan {
  const steps: SignoffActionItem[] = [];
  let priority = 1;

  // 1. Mitigate high-RPN FMEA risks first (patient/system safety)
  if (change.riskClass !== 'Class I' && change.fmeaRisks.length === 0) {
    steps.push({
      priority: priority++,
      gateId: 'G3',
      action: `Log at least one ISO 14971 FMEA hazard assessment for ${change.riskClass} change ${change.issueKey}.`,
      ownerRole: 'CLINICAL_SAFETY',
      target: change.issueKey,
    });
  }
  for (const risk of change.fmeaRisks) {
    const rpn = computeRpn(risk);
    if (rpn >= FMEA_RPN_THRESHOLD && (!risk.mitigated || !risk.mitigationControl.trim())) {
      steps.push({
        priority: priority++,
        gateId: 'G3',
        action: `Implement and verify engineering mitigation for ${risk.id} "${risk.hazard}" (RPN=${rpn}).`,
        ownerRole: 'CLINICAL_SAFETY',
        target: risk.id,
      });
    }
  }

  // 2. Refresh stale Confluence SOPs (or link one if missing)
  if (change.sops.length === 0) {
    steps.push({
      priority: priority++,
      gateId: 'G2',
      action: `Link and review at least one controlled Confluence SOP for ${change.issueKey}.`,
      ownerRole: 'REGULATORY_AFFAIRS',
      target: change.issueKey,
    });
  }
  const changeTs = parseTimestamp(change.lastModifiedAt);
  for (const sop of change.sops) {
    if (parseTimestamp(sop.lastReviewedAt) < changeTs) {
      steps.push({
        priority: priority++,
        gateId: 'G2',
        action: `Review and re-approve Confluence SOP "${sop.title}" (v${sop.version}) so review timestamp >= ${change.lastModifiedAt}.`,
        ownerRole: 'REGULATORY_AFFAIRS',
        target: sop.id,
      });
    }
  }

  // 3. Complete pending QA evidence (or attach one if missing)
  if (change.qaEvidence.length === 0) {
    steps.push({
      priority: priority++,
      gateId: 'G4',
      action: `Link a Verified QA verification/validation test artifact to ${change.issueKey}.`,
      ownerRole: 'QA_LEAD',
      target: change.issueKey,
    });
  }
  for (const ev of change.qaEvidence) {
    if (ev.status !== 'Verified' && ev.status !== 'Done') {
      steps.push({
        priority: priority++,
        gateId: 'G4',
        action: `Complete QA verification artifact "${ev.title}" (${ev.id}) and mark Verified.`,
        ownerRole: 'QA_LEAD',
        target: ev.id,
      });
    }
  }

  // 4. Obtain downstream owner acknowledgments
  for (const owner of change.stakeholders) {
    if (owner.requiresAck && !owner.acknowledgedAt) {
      steps.push({
        priority: priority++,
        gateId: 'G6',
        action: `Obtain cross-team impact acknowledgment from ${owner.displayName} (${owner.team}).`,
        ownerRole: owner.role,
        target: owner.accountId,
      });
    }
  }

  // 5. Route independent cryptographic e-signatures (only count signatures bound to current snapshot)
  const currentSnapshotHash = computeChangeSnapshotHash(change);
  const signedRoles = new Set(
    ledger
      .filter(
        (b) =>
          b.issueKey === change.issueKey &&
          b.decision === 'APPROVED' &&
          b.signerId !== change.authorId &&
          b.changeSnapshotHash === currentSnapshotHash
      )
      .map((b) => b.signerRole)
  );

  const eligibleNextSigners: Array<{ role: SignerRole; reason: string }> = [];
  const candidateRoles: Array<{ role: SignerRole; reason: string }> = [
    { role: 'QA_LEAD', reason: 'Independent Quality Assurance release verification' },
    { role: 'REGULATORY_AFFAIRS', reason: 'Independent Regulatory & 21 CFR Part 11 conformance review' },
    { role: 'CLINICAL_SAFETY', reason: 'Clinical hazard & ISO 14971 residual risk sign-off' },
  ];

  for (const candidate of candidateRoles) {
    if (!signedRoles.has(candidate.role)) {
      eligibleNextSigners.push(candidate);
    }
  }

  const distinctRolesNeeded =
    change.riskClass === 'Class III' ? Math.max(0, 2 - signedRoles.size) : 0;
  const remainingSigners = Math.max(
    0,
    report.requiredIndependentSigners - report.validIndependentSigners,
    distinctRolesNeeded
  );
  for (let i = 0; i < remainingSigners; i++) {
    const nextRole = eligibleNextSigners[i]?.role ?? 'REGULATORY_AFFAIRS';
    steps.push({
      priority: priority++,
      gateId: 'G1',
      action: `Capture independent 21 CFR Part 11 SHA-256 e-signature from ${nextRole} (must not be author ${change.authorName}).`,
      ownerRole: nextRole,
      target: change.issueKey,
    });
  }

  return {
    issueKey: change.issueKey,
    currentVerdict: report.verdict,
    readyToRelease: report.verdict === 'CLEARED',
    steps,
    eligibleNextSigners,
  };
}
