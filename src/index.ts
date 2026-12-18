import api, { route } from '@forge/api';
import Resolver from '@forge/resolver';
import {
  runCheckComplianceAction,
  runCreateSignoffPlanAction,
  runFdaInspectionDrillAction as runFdaDrillRovoAction,
  runGetBlastRadiusAction,
  runVerifyAuditChainAction,
} from './actions/rovoActions';
import { validateAndBuildFmeaRisk, validateAndBuildLinkedSop } from './core/authoring';
import { computeBlastRadius } from './core/blastRadius';
import { buildSignoffPlan, evaluateCompliance } from './core/compliance';
import { runFdaInspectionSimulator } from './core/fdaAuditSimulator';
import { INDUSTRY_PACKS, type IndustryPackId } from './core/industryPacks';
import {
  extractJiraDescriptionText,
  parseValidatedSignerRole,
  resolveAuthorizedSignerId,
  simulateTamperDetection,
  verifyLedgerChain,
} from './core/ledger';
import type { SignerRole } from './core/types';
import { evaluateWorkflowTransition } from './core/workflowValidator';
import { buildAuditorEvidencePacket } from './services/evidenceExport';
import { provisionLiveJiraDemoIssues } from './services/jiraProvisioner';
import {
  acknowledgeStakeholder,
  addFmeaRiskToChange,
  addLinkedSopToChange,
  ensureInitialized,
  getChange,
  getLedger,
  markSopReviewed,
  recordSignature,
  saveChange,
  seedDemoScenario,
  verifyFmeaMitigation,
  verifyQaArtifact,
} from './services/storage';
import { hydrateChangeFromAtlassian } from './services/teamworkGraph';

const resolver = new Resolver();

function extractContextIssueKey(req: {
  payload?: Record<string, unknown>;
  context?: Record<string, unknown>;
}): string {
  const payloadKey = req.payload?.issueKey;
  if (typeof payloadKey === 'string' && payloadKey.trim()) {
    return payloadKey.trim().toUpperCase();
  }
  const ext = req.context?.extension as { issue?: { key?: string } } | undefined;
  if (ext?.issue?.key) {
    return ext.issue.key.toUpperCase();
  }
  return 'MED-401';
}

function extractContextUser(req: { context?: Record<string, unknown> }) {
  const accountId =
    typeof req.context?.accountId === 'string' && req.context.accountId
      ? req.context.accountId
      : 'usr-qa-reviewer';
  return { accountId };
}

resolver.define('getDashboard', async () => {
  const { changes, ledger, meta } = await ensureInitialized();
  const chainVerification = verifyLedgerChain(ledger);

  const items = Object.values(changes)
    .sort((a, b) => a.issueKey.localeCompare(b.issueKey))
    .map((change) => {
      const compliance = evaluateCompliance(change, ledger);
      const blast = computeBlastRadius(
        change,
        change.isDemoRecord ? 'seeded-demo' : 'hybrid-graph-kvs'
      );
      return {
        issueKey: change.issueKey,
        summary: change.summary,
        riskClass: change.riskClass,
        authorName: change.authorName,
        component: change.component,
        verdict: compliance.verdict,
        complianceScore: compliance.complianceScore,
        passedCount: compliance.passedCount,
        totalGates: compliance.gates.length,
        blastScore: blast.blastScore,
        blastTier: blast.tier,
        staleSops: blast.staleSops,
        blockerCount: compliance.blockers.length,
        currentSnapshotHash: compliance.currentSnapshotHash,
        isDemoRecord: Boolean(change.isDemoRecord),
      };
    });

  return {
    meta,
    industryPacks: INDUSTRY_PACKS,
    summary: {
      totalChanges: items.length,
      cleared: items.filter((i) => i.verdict === 'CLEARED').length,
      inReview: items.filter((i) => i.verdict === 'IN_REVIEW').length,
      blocked: items.filter((i) => i.verdict === 'BLOCKED').length,
      ledgerBlocks: ledger.length,
      chainIntact: chainVerification.intact,
    },
    chainVerification,
    ledger,
    items,
  };
});

resolver.define('getIssueCompliance', async (req) => {
  const { changes, ledger } = await ensureInitialized();
  const issueKey = extractContextIssueKey(req);
  const existing = changes[issueKey] ?? null;
  const cloudId = typeof req.context?.cloudId === 'string' ? req.context.cloudId : undefined;

  const hydrated = await hydrateChangeFromAtlassian(issueKey, existing, cloudId);
  if (
    !existing ||
    (hydrated.liveJiraFound &&
      (hydrated.change.summary !== existing.summary ||
        hydrated.change.description !== existing.description ||
        hydrated.change.lastModifiedAt !== existing.lastModifiedAt ||
        hydrated.change.jiraStatus !== existing.jiraStatus ||
        hydrated.change.sops.length !== existing.sops.length ||
        hydrated.change.stakeholders.length !== existing.stakeholders.length))
  ) {
    await saveChange(hydrated.change);
  }

  const change = hydrated.change;
  const compliance = evaluateCompliance(change, ledger);
  const blastRadius = computeBlastRadius(change, hydrated.graphSource);
  const signoffPlan = buildSignoffPlan(change, compliance, ledger);
  const chainVerification = verifyLedgerChain(ledger);
  const issueSignatures = ledger.filter((b) => b.issueKey === change.issueKey);

  const trackedKeys = Object.keys(changes).sort((a, b) => a.localeCompare(b));
  const availableKeys = trackedKeys.includes(change.issueKey)
    ? trackedKeys
    : [change.issueKey, ...trackedKeys];

  return {
    change,
    compliance,
    blastRadius,
    signoffPlan,
    chainVerification,
    issueSignatures,
    availableDemoKeys: availableKeys.slice(0, 6),
    currentUserAccountId: extractContextUser(req).accountId,
  };
});

resolver.define('seedDemo', async (req) => {
  const resetAll = Boolean(req.payload?.resetAll);
  const rawPack = String(req.payload?.industryPack ?? 'medtech').toLowerCase();
  const industryPack: IndustryPackId =
    rawPack === 'aerospace' || rawPack === 'fintech' ? rawPack : 'medtech';
  const result = await seedDemoScenario(resetAll, industryPack);
  return { ok: true, ...result };
});

resolver.define('markSopReviewed', async (req) => {
  const issueKey = extractContextIssueKey(req);
  const ctxUser = extractContextUser(req);
  const existing = await getChange(issueKey);
  if (!existing) {
    return { ok: false, error: `Change record ${issueKey} not found.`, issueKey, sopId: '' };
  }
  // Enforce Separation of Duties on live Jira tickets: author cannot self-review SOPs.
  if (!existing.isDemoRecord && ctxUser.accountId === existing.authorId) {
    return {
      ok: false,
      error: `21 CFR Part 11 Separation-of-Duties violation: author (${ctxUser.accountId}) cannot self-review controlled SOPs on live ticket ${issueKey}.`,
      issueKey,
      sopId: String(req.payload?.sopId ?? ''),
    };
  }
  const sopId = String(req.payload?.sopId ?? '');
  const reviewerName = existing.isDemoRecord
    ? String(req.payload?.reviewerName ?? 'Elena Rostova (Regulatory Affairs)')
    : `Atlassian User (${ctxUser.accountId})`;
  const updated = await markSopReviewed(issueKey, sopId, reviewerName);
  return { ok: Boolean(updated), issueKey, sopId };
});

resolver.define('mitigateRisk', async (req) => {
  const issueKey = extractContextIssueKey(req);
  const ctxUser = extractContextUser(req);
  const existing = await getChange(issueKey);
  if (!existing) {
    return { ok: false, error: `Change record ${issueKey} not found.`, issueKey, riskId: '' };
  }
  const riskId = String(req.payload?.riskId ?? '');
  const rawControl =
    typeof req.payload?.mitigationControl === 'string' ? req.payload.mitigationControl.trim() : '';
  // On live non-demo Jira tickets, NEVER fabricate fake MedTech mitigation text when none was supplied!
  if (!existing.isDemoRecord && rawControl.length < 8) {
    return {
      ok: false,
      error:
        'ISO 14971 Mitigation Control Required: live regulated changes require an explicit engineering control description (>= 8 chars).',
      issueKey,
      riskId,
    };
  }
  const mitigationControl =
    rawControl ||
    'Independent dual-ADC hardware clamp + software watchdog verified via regression suite';
  const updated = await verifyFmeaMitigation(issueKey, riskId, mitigationControl);
  return { ok: Boolean(updated), issueKey, riskId };
});

resolver.define('verifyQa', async (req) => {
  const issueKey = extractContextIssueKey(req);
  const ctxUser = extractContextUser(req);
  const existing = await getChange(issueKey);
  if (!existing) {
    return { ok: false, error: `Change record ${issueKey} not found.`, issueKey, qaId: '' };
  }
  // Enforce Separation of Duties on live Jira tickets: author cannot self-verify QA evidence.
  if (!existing.isDemoRecord && ctxUser.accountId === existing.authorId) {
    return {
      ok: false,
      error: `21 CFR Part 11 Separation-of-Duties violation: author (${ctxUser.accountId}) cannot self-verify QA evidence on live ticket ${issueKey}.`,
      issueKey,
      qaId: String(req.payload?.qaId ?? ''),
    };
  }
  const qaId = String(req.payload?.qaId ?? '');
  const updated = await verifyQaArtifact(issueKey, qaId);
  return { ok: Boolean(updated), issueKey, qaId };
});

resolver.define('acknowledgeOwner', async (req) => {
  const issueKey = extractContextIssueKey(req);
  const ctxUser = extractContextUser(req);
  const existing = await getChange(issueKey);
  if (!existing) {
    return { ok: false, error: `Change record ${issueKey} not found.`, issueKey, accountId: '' };
  }
  const requestedAccountId = String(req.payload?.accountId ?? '').trim();
  // On live regulated Jira records, users can ONLY acknowledge on behalf of their own Forge accountId.
  const accountId = existing.isDemoRecord
    ? requestedAccountId || ctxUser.accountId
    : ctxUser.accountId;
  if (!existing.isDemoRecord && requestedAccountId && requestedAccountId !== ctxUser.accountId) {
    return {
      ok: false,
      error: `21 CFR Part 11 Identity Violation: cannot forge acknowledgment for ${requestedAccountId} as ${ctxUser.accountId}.`,
      issueKey,
      accountId: requestedAccountId,
    };
  }
  const updated = await acknowledgeStakeholder(issueKey, accountId);
  return { ok: Boolean(updated), issueKey, accountId };
});

resolver.define('signChange', async (req) => {
  const issueKey = extractContextIssueKey(req);
  const ctxUser = extractContextUser(req);
  const existing = await getChange(issueKey);
  if (!existing) {
    return {
      ok: false as const,
      error: `Change record ${issueKey} not found in TraceVault.`,
    };
  }
  const requestedSignerId =
    typeof req.payload?.signerId === 'string' && req.payload.signerId.trim()
      ? req.payload.signerId.trim()
      : undefined;
  // Strictly enforce Atlassian Forge authenticated accountId on live non-demo records (zero SoD spoofing!).
  const signerId = resolveAuthorizedSignerId(existing, ctxUser.accountId, requestedSignerId);
  if (!existing.isDemoRecord && requestedSignerId && requestedSignerId !== ctxUser.accountId) {
    return {
      ok: false as const,
      error: `21 CFR Part 11 Identity Violation: cannot spoof signerId "${requestedSignerId}" on live ticket ${issueKey} (authenticated as ${ctxUser.accountId}).`,
    };
  }
  const signerName =
    typeof req.payload?.signerName === 'string' && req.payload.signerName.trim()
      ? req.payload.signerName.trim()
      : 'Independent Reviewer';
  const validatedRole = parseValidatedSignerRole(req.payload?.signerRole ?? 'QA_LEAD');
  if (!validatedRole) {
    return {
      ok: false as const,
      error: `Invalid signerRole "${String(req.payload?.signerRole)}": must be one of AUTHOR, QA_LEAD, REGULATORY_AFFAIRS, CLINICAL_SAFETY, SECURITY_OFFICER, RELEASE_MANAGER.`,
    };
  }
  const signerRole: SignerRole = validatedRole;
  const meaning =
    typeof req.payload?.meaning === 'string' && req.payload.meaning.trim()
      ? req.payload.meaning.trim()
      : `${signerRole} Release Approval (21 CFR Part 11.50)`;
  const decision = req.payload?.decision === 'REJECTED' ? 'REJECTED' : 'APPROVED';
  const rationale =
    typeof req.payload?.rationale === 'string' && req.payload.rationale.trim()
      ? req.payload.rationale.trim()
      : 'Reviewed regulatory gates, SOP freshness, FMEA mitigations, and verification artifacts.';

  return recordSignature({
    issueKey,
    signerId,
    signerName,
    signerRole,
    meaning,
    decision,
    rationale,
  });
});

resolver.define('verifyChain', async () => {
  const ledger = await getLedger();
  return verifyLedgerChain(ledger);
});

resolver.define('simulateTamper', async (req) => {
  const ledger = await getLedger();
  const targetIndex = typeof req.payload?.targetIndex === 'number' ? req.payload.targetIndex : 0;
  return simulateTamperDetection(ledger, targetIndex);
});

resolver.define('runFdaDrill', async () => {
  const { changes, ledger } = await ensureInitialized();
  return runFdaInspectionSimulator(changes, ledger);
});

resolver.define('testWorkflowLock', async (req) => {
  const { changes, ledger } = await ensureInitialized();
  const issueKey = extractContextIssueKey(req);
  const transitionName =
    typeof req.payload?.transitionName === 'string' && req.payload.transitionName.trim()
      ? req.payload.transitionName.trim()
      : 'Release to Production';
  const toStatusName =
    typeof req.payload?.toStatusName === 'string' && req.payload.toStatusName.trim()
      ? req.payload.toStatusName.trim()
      : 'Done';
  return {
    issueKey,
    transitionName,
    toStatusName,
    ...evaluateWorkflowTransition({
      issueKey,
      transitionName,
      toStatusName,
      changes,
      ledger,
    }),
  };
});

resolver.define('provisionLiveJira', async (req) => {
  const projectKey =
    typeof req.payload?.projectKey === 'string' && req.payload.projectKey.trim()
      ? req.payload.projectKey.trim()
      : undefined;
  const rawPack = String(req.payload?.industryPack ?? 'medtech').toLowerCase();
  const industryPack: IndustryPackId =
    rawPack === 'aerospace' || rawPack === 'fintech' ? rawPack : 'medtech';
  const ctxUser = extractContextUser(req);
  return provisionLiveJiraDemoIssues(projectKey, ctxUser.accountId, industryPack);
});

resolver.define('exportEvidencePacket', async (req) => {
  const { changes, ledger } = await ensureInitialized();
  const issueKey = extractContextIssueKey(req);
  const change = changes[issueKey];
  if (!change) {
    return { ok: false, error: `Change record ${issueKey} not found.` };
  }
  const compliance = evaluateCompliance(change, ledger);
  const blastRadius = computeBlastRadius(
    change,
    change.isDemoRecord ? 'seeded-demo' : 'hybrid-graph-kvs'
  );
  const chainVerification = verifyLedgerChain(ledger);
  const packet = buildAuditorEvidencePacket({
    change,
    compliance,
    blastRadius,
    chainVerification,
    ledger,
  });
  return { ok: true, packet };
});

resolver.define('addFmeaHazard', async (req) => {
  const issueKey = extractContextIssueKey(req);
  const existing = await getChange(issueKey);
  if (!existing) {
    return { ok: false, error: `Change record ${issueKey} not found.` };
  }
  const built = validateAndBuildFmeaRisk(existing.fmeaRisks, {
    hazard: String(req.payload?.hazard ?? ''),
    severity: Number(req.payload?.severity),
    occurrence: Number(req.payload?.occurrence),
    detection: Number(req.payload?.detection),
    mitigationControl:
      typeof req.payload?.mitigationControl === 'string' ? req.payload.mitigationControl : '',
  });
  if (!built.ok) {
    return { ok: false, error: built.error };
  }
  await addFmeaRiskToChange(issueKey, built.risk);
  return { ok: true, issueKey, risk: built.risk, rpn: built.rpn };
});

resolver.define('linkConfluenceSop', async (req) => {
  const issueKey = extractContextIssueKey(req);
  const existing = await getChange(issueKey);
  if (!existing) {
    return { ok: false, error: `Change record ${issueKey} not found.` };
  }
  const built = validateAndBuildLinkedSop(
    existing.sops,
    {
      title: String(req.payload?.title ?? ''),
      url: typeof req.payload?.url === 'string' ? req.payload.url : '',
      spaceKey: typeof req.payload?.spaceKey === 'string' ? req.payload.spaceKey : 'QMS',
    },
    existing.lastModifiedAt
  );
  if (!built.ok) {
    return { ok: false, error: built.error };
  }
  await addLinkedSopToChange(issueKey, built.sop);
  return { ok: true, issueKey, sop: built.sop };
});

resolver.define('runMcpToolPreview', async (req) => {
  const toolName = String(req.payload?.toolName ?? 'check-change-compliance');
  const issueKey = extractContextIssueKey(req);
  const cloudId = typeof req.context?.cloudId === 'string' ? req.context.cloudId : undefined;
  const payload = { issueKey, context: { cloudId } };
  const t0 = Date.now();

  let output: unknown;
  switch (toolName) {
    case 'check-change-compliance':
      output = await runCheckComplianceAction(payload);
      break;
    case 'get-blast-radius':
      output = await runGetBlastRadiusAction(payload);
      break;
    case 'verify-audit-chain':
      output = await runVerifyAuditChainAction({
        issueKey: req.payload?.filterByIssue ? issueKey : undefined,
      });
      break;
    case 'create-signoff-plan':
      output = await runCreateSignoffPlanAction(payload);
      break;
    case 'run-fda-inspection-drill':
      output = await runFdaDrillRovoAction({});
      break;
    default:
      return {
        ok: false,
        error: `Unknown MCP tool "${toolName}". Valid tools: check-change-compliance, get-blast-radius, verify-audit-chain, create-signoff-plan, run-fda-inspection-drill.`,
      };
  }

  return {
    ok: true,
    toolName,
    mcpServer: 'tracevault-mcp-server',
    appTag: 'trcvault',
    actionVerb: 'GET',
    issueKey,
    latencyMs: Math.max(1, Date.now() - t0),
    output,
  };
});

export const handler = resolver.getDefinitions();

// Rovo Agent & Atlassian MCP (`rovo:mcp`) Action Exports
export const checkComplianceAction = async (payload: Record<string, unknown>) =>
  runCheckComplianceAction(payload);

export const getBlastRadiusAction = async (payload: Record<string, unknown>) =>
  runGetBlastRadiusAction(payload);

export const verifyAuditChainAction = async (payload: Record<string, unknown>) =>
  runVerifyAuditChainAction(payload);

export const createSignoffPlanAction = async (payload: Record<string, unknown>) =>
  runCreateSignoffPlanAction(payload);

export const runFdaInspectionDrillAction = async (payload: Record<string, unknown>) =>
  runFdaDrillRovoAction(payload);

// Jira Workflow Validator (`jira:workflowValidator`): hard release lock on Done / Released transitions
export const validateReleaseTransition = async (event: {
  issue?: {
    key?: string;
    fields?: {
      labels?: string[];
      summary?: string;
      description?: unknown;
      updated?: string;
    };
  };
  transition?: { name?: string; to?: { name?: string } };
}) => {
  const issueKey = event?.issue?.key?.toUpperCase();
  if (!issueKey) {
    return { result: true };
  }
  const { changes, ledger } = await ensureInitialized();
  return evaluateWorkflowTransition({
    issueKey,
    transitionName: event?.transition?.name,
    toStatusName: event?.transition?.to?.name,
    labels: event?.issue?.fields?.labels ?? [],
    liveSummary: event?.issue?.fields?.summary,
    liveDescription: extractJiraDescriptionText(event?.issue?.fields?.description),
    liveUpdatedAt: event?.issue?.fields?.updated,
    changes,
    ledger,
  });
};

// Live Compliance Sentinel (`avi:jira:updated:issue`):
// Detects real-time edits on regulated Jira tickets, invalidates snapshot-bound e-signatures,
// syncs Jira Issue Property (`tracevault.compliance`), and posts a 21 CFR Part 11 alert comment.
export const onIssueUpdated = async (event: {
  issue?: { key?: string; fields?: { updated?: string; summary?: string; description?: unknown } };
}) => {
  const key = event?.issue?.key?.toUpperCase();
  if (!key) return;
  const existing = await getChange(key);
  if (!existing) return;

  const ledger = await getLedger();
  const beforeReport = evaluateCompliance(existing, ledger);

  const updated = await saveChange({
    ...existing,
    summary: event.issue?.fields?.summary ?? existing.summary,
    description:
      extractJiraDescriptionText(event.issue?.fields?.description) ?? existing.description,
    lastModifiedAt: event.issue?.fields?.updated ?? new Date().toISOString(),
  });
  const afterReport = evaluateCompliance(updated, ledger);

  // 1. Sync Jira Issue Property so JQL & workflows reflect real-time compliance status
  try {
    await api
      .asApp()
      .requestJira(route`/rest/api/3/issue/${key}/properties/tracevault.compliance`, {
        method: 'PUT',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          verdict: afterReport.verdict,
          complianceScore: afterReport.complianceScore,
          passedCount: afterReport.passedCount,
          totalGates: afterReport.gates.length,
          staleSignatureCount: afterReport.staleSignatureCount,
          snapshotHash: afterReport.currentSnapshotHash.slice(0, 16),
          evaluatedAt: afterReport.evaluatedAt,
        }),
      });
  } catch {
    // Non-fatal in unit tests or restricted projects
  }

  // 2. Post automated 21 CFR Part 11 Sentinel Alert Comment when CLEARED regresses or signatures invalidate
  const regressedFromCleared = beforeReport.verdict === 'CLEARED' && afterReport.verdict !== 'CLEARED';
  const newlyInvalidatedSigs =
    afterReport.staleSignatureCount > beforeReport.staleSignatureCount;

  if (regressedFromCleared || newlyInvalidatedSigs) {
    const alertText =
      `[TraceVault 21 CFR Part 11 Live Sentinel] Change ${key} was modified after approval. ` +
      `Verdict locked: ${beforeReport.verdict} -> ${afterReport.verdict} (${afterReport.passedCount}/${afterReport.gates.length} gates). ` +
      (afterReport.staleSignatureCount > 0
        ? `${afterReport.staleSignatureCount} prior SHA-256 e-signature(s) automatically invalidated due to snapshot hash drift (${afterReport.currentSnapshotHash.slice(0, 12)}...). `
        : '') +
      `Blockers: ${afterReport.blockers.slice(0, 2).join(' | ')}`;

    try {
      await api.asApp().requestJira(route`/rest/api/3/issue/${key}/comment`, {
        method: 'POST',
        headers: {
          Accept: 'application/json',
          'Content-Type': 'application/json',
        },
        body: JSON.stringify({
          body: {
            type: 'doc',
            version: 1,
            content: [
              {
                type: 'paragraph',
                content: [{ type: 'text', text: alertText }],
              },
            ],
          },
        }),
      });
    } catch {
      // Non-fatal if comments restricted
    }
  }
};
