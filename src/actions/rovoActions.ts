import { computeBlastRadius } from '../core/blastRadius';
import { buildSignoffPlan, evaluateCompliance } from '../core/compliance';
import { runFdaInspectionSimulator } from '../core/fdaAuditSimulator';
import { verifyLedgerChain } from '../core/ledger';
import type { ChangeRecord, ESignatureBlock } from '../core/types';
import { ensureInitialized, saveChange } from '../services/storage';
import { hydrateChangeFromAtlassian } from '../services/teamworkGraph';

export interface RovoActionDeps {
  loadState: () => Promise<{ changes: Record<string, ChangeRecord>; ledger: ESignatureBlock[] }>;
  hydrateLive?: typeof hydrateChangeFromAtlassian;
  persistChange?: (change: ChangeRecord) => Promise<ChangeRecord>;
}

const defaultDeps: RovoActionDeps = {
  loadState: async () => {
    const state = await ensureInitialized();
    return { changes: state.changes, ledger: state.ledger };
  },
  hydrateLive: hydrateChangeFromAtlassian,
  persistChange: saveChange,
};

function extractIssueKey(payload: Record<string, unknown> | undefined): string {
  const raw =
    (typeof payload?.issueKey === 'string' && payload.issueKey) ||
    (typeof (payload?.context as Record<string, unknown> | undefined)?.jira === 'object' &&
      ((payload?.context as { jira?: { issueKey?: string } }).jira?.issueKey ?? '')) ||
    'MED-401';
  return raw.trim().toUpperCase();
}

function extractCloudId(payload: Record<string, unknown> | undefined): string | undefined {
  const ctx = payload?.context as { cloudId?: string } | undefined;
  return typeof ctx?.cloudId === 'string' ? ctx.cloudId : undefined;
}

async function resolveChange(
  issueKey: string,
  cloudId: string | undefined,
  deps: RovoActionDeps
): Promise<{
  change: ChangeRecord;
  ledger: ESignatureBlock[];
  graphSource: 'teamwork-graph-live' | 'hybrid-graph-kvs' | 'seeded-demo';
}> {
  const { changes, ledger } = await deps.loadState();
  const existing = changes[issueKey] ?? null;

  if (deps.hydrateLive) {
    const enriched = await deps.hydrateLive(issueKey, existing, cloudId);
    if (enriched.notFound || !enriched.change) {
      throw new Error(`Change record ${issueKey} not found in TraceVault or Jira.`);
    }
    if (!existing && enriched.liveJiraFound && deps.persistChange) {
      await deps.persistChange(enriched.change);
    }
    return {
      change: enriched.change,
      ledger,
      graphSource: enriched.graphSource,
    };
  }

  if (existing) {
    return {
      change: existing,
      ledger,
      graphSource: existing.isDemoRecord ? 'seeded-demo' : 'hybrid-graph-kvs',
    };
  }

  throw new Error(`Change record ${issueKey} not found.`);
}

export async function runCheckComplianceAction(
  payload: Record<string, unknown> = {},
  deps: RovoActionDeps = defaultDeps
) {
  const issueKey = extractIssueKey(payload);
  const { change, ledger } = await resolveChange(issueKey, extractCloudId(payload), deps);
  const compliance = evaluateCompliance(change, ledger);
  return {
    issueKey: change.issueKey,
    summary: change.summary,
    riskClass: change.riskClass,
    regulationPack: change.regulationPack,
    verdict: compliance.verdict,
    complianceScore: compliance.complianceScore,
    passedGates: `${compliance.passedCount}/${compliance.gates.length}`,
    requiredIndependentSigners: compliance.requiredIndependentSigners,
    validIndependentSigners: compliance.validIndependentSigners,
    staleSignatureCount: compliance.staleSignatureCount,
    currentSnapshotHash: compliance.currentSnapshotHash,
    blockers: compliance.blockers,
    gates: compliance.gates.map((g) => ({
      gateId: g.gateId,
      name: g.name,
      regulationRef: g.regulationRef,
      status: g.status,
      summary: g.summary,
    })),
  };
}

export async function runGetBlastRadiusAction(
  payload: Record<string, unknown> = {},
  deps: RovoActionDeps = defaultDeps
) {
  const issueKey = extractIssueKey(payload);
  const { change, graphSource } = await resolveChange(issueKey, extractCloudId(payload), deps);
  const report = computeBlastRadius(change, graphSource);
  return {
    issueKey: report.issueKey,
    blastScore: report.blastScore,
    tier: report.tier,
    graphSource: report.graphSource,
    impactSummary: report.impactSummary,
    counts: {
      affectedSops: report.affectedSops,
      staleSops: report.staleSops,
      highRpnHazards: report.highRpnHazards,
      hiddenDownstreamOwners: report.hiddenDownstreamOwners,
      unacknowledgedOwners: report.unacknowledgedOwners,
    },
    nodes: report.nodes,
  };
}

export async function runVerifyAuditChainAction(
  payload: Record<string, unknown> = {},
  deps: RovoActionDeps = defaultDeps
) {
  const { ledger } = await deps.loadState();
  const verification = verifyLedgerChain(ledger);
  const filterKey =
    typeof payload?.issueKey === 'string' && payload.issueKey.trim().length > 0
      ? payload.issueKey.trim().toUpperCase()
      : null;

  const filteredBlocks = filterKey
    ? ledger.filter((b) => b.issueKey === filterKey)
    : ledger;

  return {
    intact: verification.intact,
    totalBlocks: verification.totalBlocks,
    verifiedBlocks: verification.verifiedBlocks,
    brokenAtIndex: verification.brokenAtIndex,
    reason: verification.reason,
    headHash: verification.headHash,
    filteredIssueKey: filterKey,
    signatures: filteredBlocks.map((b) => ({
      index: b.index,
      issueKey: b.issueKey,
      signerName: b.signerName,
      signerRole: b.signerRole,
      meaning: b.meaning,
      decision: b.decision,
      signedAt: b.signedAt,
      changeSnapshotHashPrefix: b.changeSnapshotHash.slice(0, 16),
      blockHashPrefix: b.blockHash.slice(0, 16),
    })),
  };
}

export async function runCreateSignoffPlanAction(
  payload: Record<string, unknown> = {},
  deps: RovoActionDeps = defaultDeps
) {
  const issueKey = extractIssueKey(payload);
  const { change, ledger } = await resolveChange(issueKey, extractCloudId(payload), deps);
  const compliance = evaluateCompliance(change, ledger);
  const plan = buildSignoffPlan(change, compliance, ledger);
  return {
    issueKey: plan.issueKey,
    currentVerdict: plan.currentVerdict,
    readyToRelease: plan.readyToRelease,
    remainingSteps: plan.steps.length,
    steps: plan.steps,
    eligibleNextSigners: plan.eligibleNextSigners,
  };
}

export async function runFdaInspectionDrillAction(
  _payload: Record<string, unknown> = {},
  deps: RovoActionDeps = defaultDeps
) {
  const { changes, ledger } = await deps.loadState();
  return runFdaInspectionSimulator(changes, ledger);
}
