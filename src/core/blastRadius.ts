import { computeRpn, FMEA_RPN_THRESHOLD } from './compliance';
import type { BlastRadiusReport, BlastTier, ChangeRecord } from './types';

function parseTs(iso: string): number {
  const t = Date.parse(iso);
  return Number.isNaN(t) ? 0 : t;
}

function classifyBlastTier(score: number): BlastTier {
  if (score >= 75) return 'CRITICAL';
  if (score >= 50) return 'HIGH';
  if (score >= 25) return 'MODERATE';
  return 'LOW';
}

/**
 * Deterministic multi-hop regulatory blast-radius calculator.
 * Combines Teamwork Graph stakeholders, Confluence SOP staleness, and FMEA hazard RPNs.
 */
export function computeBlastRadius(
  change: ChangeRecord,
  graphSource: BlastRadiusReport['graphSource'] = 'seeded-demo'
): BlastRadiusReport {
  const changeTs = parseTs(change.lastModifiedAt);

  const isSopStale = (iso: string) => {
    const t = parseTs(iso);
    return changeTs <= 0 || t <= 0 || t < changeTs;
  };

  const staleSops = change.sops.filter((s) => isSopStale(s.lastReviewedAt));
  const highRpnRisks = change.fmeaRisks.filter((r) => computeRpn(r) >= FMEA_RPN_THRESHOLD);
  const unmitigatedHighRpn = highRpnRisks.filter((r) => !r.mitigated || !r.mitigationControl.trim());
  const hiddenDownstreamOwners = change.stakeholders.filter((s) => s.hopDistance >= 2);
  const unacknowledgedOwners = change.stakeholders.filter((s) => s.requiresAck && !s.acknowledgedAt);

  // Weighted deterministic score (0..100)
  let score = 0;
  if (change.riskClass === 'Class III') score += 25;
  else if (change.riskClass === 'Class II') score += 15;
  else score += 5;

  score += Math.min(20, change.sops.length * 4 + staleSops.length * 8);
  score += Math.min(30, highRpnRisks.length * 8 + unmitigatedHighRpn.length * 14);
  score += Math.min(25, hiddenDownstreamOwners.length * 6 + unacknowledgedOwners.length * 7);
  score = Math.min(100, Math.max(0, score));

  const tier = classifyBlastTier(score);

  const nodes: BlastRadiusReport['nodes'] = [
    {
      id: change.issueKey,
      label: `${change.issueKey} (${change.riskClass})`,
      kind: 'ISSUE',
      hopDistance: 0,
      status: unmitigatedHighRpn.length > 0 || staleSops.length > 0 ? 'BLOCKER' : 'OK',
    },
  ];

  for (const sop of change.sops) {
    const isStale = isSopStale(sop.lastReviewedAt);
    nodes.push({
      id: sop.id,
      label: `${sop.title} (v${sop.version})`,
      kind: 'SOP',
      hopDistance: 1,
      status: isStale ? 'BLOCKER' : 'OK',
    });
  }

  for (const risk of change.fmeaRisks) {
    const rpn = computeRpn(risk);
    const isBlocker = rpn >= FMEA_RPN_THRESHOLD && (!risk.mitigated || !risk.mitigationControl.trim());
    nodes.push({
      id: risk.id,
      label: `${risk.id}: ${risk.hazard} (RPN ${rpn})`,
      kind: 'RISK',
      hopDistance: 1,
      status: isBlocker ? 'BLOCKER' : rpn >= FMEA_RPN_THRESHOLD ? 'ATTENTION' : 'OK',
    });
  }

  for (const owner of change.stakeholders) {
    nodes.push({
      id: owner.accountId,
      label: `${owner.displayName} — ${owner.team} (${owner.hopDistance}-hop)`,
      kind: 'OWNER',
      hopDistance: owner.hopDistance,
      status: owner.requiresAck && !owner.acknowledgedAt ? 'BLOCKER' : 'OK',
    });
  }

  const impactSummary =
    `${change.issueKey} has ${tier} blast radius (${score}/100): ` +
    `${change.sops.length} SOP(s) (${staleSops.length} stale), ` +
    `${highRpnRisks.length} high-RPN hazard(s) (${unmitigatedHighRpn.length} unmitigated), ` +
    `${hiddenDownstreamOwners.length} hidden multi-hop owner(s) (${unacknowledgedOwners.length} awaiting ack).`;

  return {
    issueKey: change.issueKey,
    blastScore: score,
    tier,
    affectedSops: change.sops.length,
    staleSops: staleSops.length,
    highRpnHazards: highRpnRisks.length,
    hiddenDownstreamOwners: hiddenDownstreamOwners.length,
    unacknowledgedOwners: unacknowledgedOwners.length,
    graphSource,
    impactSummary,
    nodes,
  };
}
