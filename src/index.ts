import api, { route } from '@forge/api';
import Resolver from '@forge/resolver';
import {
  runCheckComplianceAction,
  runCreateSignoffPlanAction,
  runFdaInspectionDrillAction as runFdaDrillRovoAction,
  runGetBlastRadiusAction,
  runVerifyAuditChainAction,
} from './actions/rovoActions';
import {
  isValidIssueKey,
  toIsoUtc,
  validateAndBuildFmeaRisk,
  validateAndBuildLinkedSop,
} from './core/authoring';
import { computeBlastRadius } from './core/blastRadius';
import { buildSignoffPlan, evaluateCompliance } from './core/compliance';
import { runFdaInspectionSimulator } from './core/fdaAuditSimulator';
import { INDUSTRY_PACKS, type IndustryPackId } from './core/industryPacks';
import {
  computeChangeSnapshotHash,
  extractJiraDescriptionText,
  parseValidatedSignerRole,
  resolveAuthorizedSignerId,
  simulateTamperDetection,
  verifyLedgerChain,
} from './core/ledger';
import type { ChangeRecord, ESignatureBlock, SignerRole } from './core/types';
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

function extractContextUser(req: { context?: Record<string, unknown> }): {
  accountId: string | null;
} {
  const accountId =
    typeof req.context?.accountId === 'string' && req.context.accountId.trim()
      ? req.context.accountId.trim()
      : null;
  return { accountId };
}

async function resolveAuthoritativeJiraDisplayName(fallbackAccountId: string): Promise<string> {
  try {
    const res = await api.asUser().requestJira(route`/rest/api/3/myself`);
    if (res.ok) {
      const me = (await res.json()) as { displayName?: string };
      if (typeof me?.displayName === 'string' && me.displayName.trim()) {
        return me.displayName.trim().slice(0, 120);
      }
    }
  } catch {
    // Non-fatal fallback
  }
  return `Atlassian User (${fallbackAccountId})`;
}

async function syncJiraComplianceProperty(
  change: ChangeRecord,
  ledger: ESignatureBlock[]
): Promise<void> {
  if (change.isDemoRecord) return;
  try {
    const report = evaluateCompliance(change, ledger);
    await api
      .asApp()
      .requestJira(route`/rest/api/3/issue/${change.issueKey}/properties/tracevault.compliance`, {
        method: 'PUT',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          verdict: report.verdict,
          complianceScore: report.complianceScore,
          passedCount: report.passedCount,
          totalGates: report.gates.length,
          staleSignatureCount: report.staleSignatureCount,
          snapshotHash: report.currentSnapshotHash.slice(0, 16),
          evaluatedAt: report.evaluatedAt,
        }),
      });
  } catch {
    // Non-fatal in unit tests or restricted projects
  }
}

function sortTrackedKeys(changes: Record<string, ChangeRecord>, priorityKey?: string): string[] {
  const entries = Object.values(changes);
  entries.sort((a, b) => {
    if (priorityKey && a.issueKey === priorityKey) return -1;
    if (priorityKey && b.issueKey === priorityKey) return 1;
    const aLive = a.isDemoRecord ? 1 : 0;
    const bLive = b.isDemoRecord ? 1 : 0;
    if (aLive !== bLive) return aLive - bLive;
    return a.issueKey.localeCompare(b.issueKey);
  });
  return entries.map((e) => e.issueKey);
}

resolver.define('getDashboard', async () => {
  const { changes, ledger, meta } = await ensureInitialized();
  const chainVerification = verifyLedgerChain(ledger);

  const orderedKeys = sortTrackedKeys(changes);
  const items = orderedKeys.map((key) => {
    const change = changes[key];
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
  if (hydrated.notFound || !hydrated.change) {
    throw new Error(`Change record ${issueKey} was not found in TraceVault or Jira.`);
  }

  // Persist to KVS whenever real Jira/Confluence hydration changed the canonical snapshot hash or status.
  if (
    hydrated.liveJiraFound &&
    (!existing ||
      computeChangeSnapshotHash(hydrated.change) !== computeChangeSnapshotHash(existing) ||
      hydrated.change.jiraStatus !== existing.jiraStatus)
  ) {
    await saveChange(hydrated.change);
  }

  const change = hydrated.change;
  const compliance = evaluateCompliance(change, ledger);
  const blastRadius = computeBlastRadius(change, hydrated.graphSource);
  const signoffPlan = buildSignoffPlan(change, compliance, ledger);
  const chainVerification = verifyLedgerChain(ledger);
  const issueSignatures = ledger.filter((b) => b.issueKey === change.issueKey);

  const availableKeys = sortTrackedKeys(
    { ...changes, [change.issueKey]: change },
    change.issueKey
  );

  return {
    change,
    compliance,
    blastRadius,
    signoffPlan,
    chainVerification,
    issueSignatures,
    availableDemoKeys: availableKeys,
    currentUserAccountId: extractContextUser(req).accountId ?? '',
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
  if (!existing.isDemoRecord) {
    if (!ctxUser.accountId) {
      return {
        ok: false,
        error: '21 CFR Part 11 Authentication Required: missing Forge user context.',
        issueKey,
        sopId: String(req.payload?.sopId ?? ''),
      };
    }
    if (ctxUser.accountId === existing.authorId) {
      return {
        ok: false,
        error: `21 CFR Part 11 Separation-of-Duties violation: author (${ctxUser.accountId}) cannot self-review controlled SOPs on live ticket ${issueKey}.`,
        issueKey,
        sopId: String(req.payload?.sopId ?? ''),
      };
    }
  }
  const sopId = String(req.payload?.sopId ?? '').trim();
  const reviewerName = existing.isDemoRecord
    ? String(req.payload?.reviewerName ?? 'Elena Rostova (Regulatory Affairs)').slice(0, 120)
    : await resolveAuthoritativeJiraDisplayName(ctxUser.accountId!);
  const updated = await markSopReviewed(issueKey, sopId, reviewerName);
  if (updated) {
    await syncJiraComplianceProperty(updated, await getLedger());
  }
  return { ok: Boolean(updated), issueKey, sopId };
});

resolver.define('mitigateRisk', async (req) => {
  const issueKey = extractContextIssueKey(req);
  const ctxUser = extractContextUser(req);
  const existing = await getChange(issueKey);
  if (!existing) {
    return { ok: false, error: `Change record ${issueKey} not found.`, issueKey, riskId: '' };
  }
  const riskId = String(req.payload?.riskId ?? '').trim();
  if (!existing.isDemoRecord) {
    if (!ctxUser.accountId) {
      return {
        ok: false,
        error: '21 CFR Part 11 Authentication Required: missing Forge user context.',
        issueKey,
        riskId,
      };
    }
    if (ctxUser.accountId === existing.authorId) {
      return {
        ok: false,
        error: `21 CFR Part 11 Separation-of-Duties violation: author (${ctxUser.accountId}) cannot self-verify ISO 14971 FMEA mitigations on live ticket ${issueKey}.`,
        issueKey,
        riskId,
      };
    }
  }
  const rawControl =
    typeof req.payload?.mitigationControl === 'string' ? req.payload.mitigationControl.trim() : '';
  if (rawControl.length > 500) {
    return {
      ok: false,
      error: 'Mitigation control description must be <= 500 characters.',
      issueKey,
      riskId,
    };
  }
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
  if (updated) {
    await syncJiraComplianceProperty(updated, await getLedger());
  }
  return { ok: Boolean(updated), issueKey, riskId };
});

resolver.define('verifyQa', async (req) => {
  const issueKey = extractContextIssueKey(req);
  const ctxUser = extractContextUser(req);
  const existing = await getChange(issueKey);
  if (!existing) {
    return { ok: false, error: `Change record ${issueKey} not found.`, issueKey, qaId: '' };
  }
  if (!existing.isDemoRecord) {
    if (!ctxUser.accountId) {
      return {
        ok: false,
        error: '21 CFR Part 11 Authentication Required: missing Forge user context.',
        issueKey,
        qaId: String(req.payload?.qaId ?? ''),
      };
    }
    if (ctxUser.accountId === existing.authorId) {
      return {
        ok: false,
        error: `21 CFR Part 11 Separation-of-Duties violation: author (${ctxUser.accountId}) cannot self-verify QA evidence on live ticket ${issueKey}.`,
        issueKey,
        qaId: String(req.payload?.qaId ?? ''),
      };
    }
  }
  const qaId = String(req.payload?.qaId ?? '').trim();
  const updated = await verifyQaArtifact(issueKey, qaId);
  if (updated) {
    await syncJiraComplianceProperty(updated, await getLedger());
  }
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
  if (!existing.isDemoRecord && !ctxUser.accountId) {
    return {
      ok: false,
      error: '21 CFR Part 11 Authentication Required: missing Forge user context.',
      issueKey,
      accountId: requestedAccountId,
    };
  }
  const accountId = existing.isDemoRecord
    ? requestedAccountId || ctxUser.accountId || 'usr-stakeholder-demo'
    : ctxUser.accountId!;
  if (!existing.isDemoRecord && requestedAccountId && requestedAccountId !== ctxUser.accountId) {
    return {
      ok: false,
      error: `21 CFR Part 11 Identity Violation: cannot forge acknowledgment for ${requestedAccountId} as ${ctxUser.accountId}.`,
      issueKey,
      accountId: requestedAccountId,
    };
  }
  const updated = await acknowledgeStakeholder(issueKey, accountId);
  if (updated) {
    await syncJiraComplianceProperty(updated, await getLedger());
  }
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
  if (!existing.isDemoRecord && !ctxUser.accountId) {
    return {
      ok: false as const,
      error: '21 CFR Part 11 Authentication Required: missing Forge user context.',
    };
  }
  const requestedSignerId =
    typeof req.payload?.signerId === 'string' && req.payload.signerId.trim()
      ? req.payload.signerId.trim()
      : undefined;
  const effectiveCtxId = ctxUser.accountId ?? 'usr-demo-reviewer';
  const signerId = resolveAuthorizedSignerId(existing, effectiveCtxId, requestedSignerId);
  if (!existing.isDemoRecord && requestedSignerId && requestedSignerId !== ctxUser.accountId) {
    return {
      ok: false as const,
      error: `21 CFR Part 11 Identity Violation: cannot spoof signerId "${requestedSignerId}" on live ticket ${issueKey} (authenticated as ${ctxUser.accountId}).`,
    };
  }

  const rawSignerName =
    typeof req.payload?.signerName === 'string' ? req.payload.signerName.trim() : '';
  if (rawSignerName.length > 120) {
    return { ok: false as const, error: 'Signer name must be <= 120 characters.' };
  }
  const signerName = existing.isDemoRecord
    ? rawSignerName || 'Independent Reviewer'
    : await resolveAuthoritativeJiraDisplayName(ctxUser.accountId!);

  const validatedRole = parseValidatedSignerRole(req.payload?.signerRole ?? 'QA_LEAD');
  if (!validatedRole) {
    return {
      ok: false as const,
      error: `Invalid signerRole "${String(req.payload?.signerRole)}": must be one of AUTHOR, QA_LEAD, REGULATORY_AFFAIRS, CLINICAL_SAFETY, SECURITY_OFFICER, RELEASE_MANAGER.`,
    };
  }
  const signerRole: SignerRole = validatedRole;

  const rawMeaning =
    typeof req.payload?.meaning === 'string' ? req.payload.meaning.trim() : '';
  if (rawMeaning.length > 200) {
    return { ok: false as const, error: '21 CFR 11.50 meaning must be <= 200 characters.' };
  }
  const meaning = rawMeaning || `${signerRole} Release Approval (21 CFR Part 11.50)`;

  const decision = req.payload?.decision === 'REJECTED' ? 'REJECTED' : 'APPROVED';

  const rawRationale =
    typeof req.payload?.rationale === 'string' ? req.payload.rationale.trim() : '';
  if (rawRationale.length > 1000) {
    return { ok: false as const, error: 'Signature rationale must be <= 1000 characters.' };
  }
  const rationale =
    rawRationale ||
    'Reviewed regulatory gates, SOP freshness, FMEA mitigations, and verification artifacts.';

  const result = await recordSignature({
    issueKey,
    signerId,
    signerName,
    signerRole,
    meaning,
    decision,
    rationale,
  });
  if (result.ok) {
    await syncJiraComplianceProperty(existing, result.ledger);
  }
  return result;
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
  return provisionLiveJiraDemoIssues(projectKey, ctxUser.accountId ?? undefined, industryPack);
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
  const ctxUser = extractContextUser(req);
  const existing = await getChange(issueKey);
  if (!existing) {
    return { ok: false, error: `Change record ${issueKey} not found.` };
  }
  if (!existing.isDemoRecord && !ctxUser.accountId) {
    return { ok: false, error: '21 CFR Part 11 Authentication Required: missing Forge user context.' };
  }
  const suppliedControl =
    typeof req.payload?.mitigationControl === 'string' ? req.payload.mitigationControl.trim() : '';
  // Enforce Separation of Duties: authors cannot self-mitigate FMEA hazards on creation!
  if (!existing.isDemoRecord && ctxUser.accountId === existing.authorId && suppliedControl.length > 0) {
    return {
      ok: false,
      error: `21 CFR Part 11 Separation-of-Duties violation: author (${ctxUser.accountId}) cannot pre-mitigate FMEA hazards on live ticket ${issueKey}. Log the hazard unmitigated for independent QA/Safety verification.`,
    };
  }
  const built = validateAndBuildFmeaRisk(existing.fmeaRisks, {
    hazard: String(req.payload?.hazard ?? ''),
    failureMode: typeof req.payload?.failureMode === 'string' ? req.payload.failureMode : '',
    severity: Number(req.payload?.severity),
    occurrence: Number(req.payload?.occurrence),
    detection: Number(req.payload?.detection),
    mitigationControl:
      !existing.isDemoRecord && ctxUser.accountId === existing.authorId ? '' : suppliedControl,
  });
  if (!built.ok) {
    return { ok: false, error: built.error };
  }
  const updated = await addFmeaRiskToChange(issueKey, built.risk);
  if (updated) {
    await syncJiraComplianceProperty(updated, await getLedger());
  }
  return { ok: true, issueKey, risk: built.risk, rpn: built.rpn };
});

resolver.define('linkConfluenceSop', async (req) => {
  const issueKey = extractContextIssueKey(req);
  const ctxUser = extractContextUser(req);
  const existing = await getChange(issueKey);
  if (!existing) {
    return { ok: false, error: `Change record ${issueKey} not found.` };
  }
  if (!existing.isDemoRecord && !ctxUser.accountId) {
    return { ok: false, error: '21 CFR Part 11 Authentication Required: missing Forge user context.' };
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
  const updated = await addLinkedSopToChange(issueKey, built.sop);
  if (updated) {
    await syncJiraComplianceProperty(updated, await getLedger());
  }
  return { ok: true, issueKey, sop: built.sop };
});

resolver.define('runMcpToolPreview', async (req) => {
  const toolName = String(req.payload?.toolName ?? 'check-change-compliance');
  const issueKey = extractContextIssueKey(req);
  const cloudId = typeof req.context?.cloudId === 'string' ? req.context.cloudId : undefined;
  const payload = { issueKey, context: { cloudId } };
  const t0 = Date.now();
  const isGlobalTool =
    toolName === 'run-fda-inspection-drill' ||
    (toolName === 'verify-audit-chain' && !req.payload?.filterByIssue);

  try {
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
      issueKey: isGlobalTool ? undefined : issueKey,
      latencyMs: Math.max(1, Date.now() - t0),
      output,
    };
  } catch (err) {
    return {
      ok: false,
      error: err instanceof Error ? err.message : String(err),
    };
  }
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
      components?: Array<{ name?: string }>;
      updated?: string;
    };
  };
  transition?: { name?: string; to?: { id?: string; name?: string; statusCategory?: { key?: string } } };
}) => {
  const issueKey = event?.issue?.key?.trim().toUpperCase();
  if (!issueKey || !isValidIssueKey(issueKey)) {
    return { result: true };
  }

  let labels = event?.issue?.fields?.labels ?? [];
  let liveSummary = event?.issue?.fields?.summary;
  let liveDescription = extractJiraDescriptionText(event?.issue?.fields?.description);
  let liveComponent = event?.issue?.fields?.components?.[0]?.name;
  let liveUpdatedAt = event?.issue?.fields?.updated;
  let toStatusName = event?.transition?.to?.name;
  let toStatusCategoryKey = event?.transition?.to?.statusCategory?.key;

  // In real Jira Cloud, workflowValidator events omit issue.fields or send partial fields.
  // Fetch authoritative live fields via app context whenever any regulated field is missing!
  const missingLiveFields =
    !event?.issue?.fields ||
    event.issue.fields.labels === undefined ||
    event.issue.fields.summary === undefined ||
    event.issue.fields.description === undefined ||
    event.issue.fields.components === undefined;

  if (missingLiveFields) {
    try {
      const res = await api
        .asApp()
        .requestJira(route`/rest/api/3/issue/${issueKey}?fields=labels,summary,description,components,updated`);
      if (res.ok) {
        const body = (await res.json()) as {
          fields?: {
            labels?: string[];
            summary?: string;
            description?: unknown;
            components?: Array<{ name?: string }>;
            updated?: string;
          };
        };
        labels = body.fields?.labels ?? labels;
        liveSummary = body.fields?.summary ?? liveSummary;
        const fetchedDesc = extractJiraDescriptionText(body.fields?.description);
        if (fetchedDesc !== undefined) liveDescription = fetchedDesc;
        liveComponent = body.fields?.components?.[0]?.name ?? liveComponent;
        liveUpdatedAt = body.fields?.updated ?? liveUpdatedAt;
      }
    } catch {
      // Non-fatal in unit tests
    }
  }

  if (!toStatusName && event?.transition?.to?.id) {
    try {
      const statusRes = await api
        .asApp()
        .requestJira(route`/rest/api/3/status/${event.transition.to.id}`);
      if (statusRes.ok) {
        const st = (await statusRes.json()) as {
          name?: string;
          statusCategory?: { key?: string };
        };
        toStatusName = st.name;
        toStatusCategoryKey = st.statusCategory?.key ?? toStatusCategoryKey;
      }
    } catch {
      // Non-fatal in unit tests
    }
  }

  const { changes, ledger } = await ensureInitialized();
  const stored = changes[issueKey];
  // Only pass liveUpdatedAt if substantive content changed so non-substantive Jira updates
  // (comments/links) never falsely revoke a valid CLEARED signature during release transition.
  const substantiveDrift =
    stored &&
    ((typeof liveSummary === 'string' && liveSummary.trim() !== '' && liveSummary !== stored.summary) ||
      (typeof liveDescription === 'string' && liveDescription !== stored.description) ||
      (typeof liveComponent === 'string' && liveComponent.trim() !== '' && liveComponent !== stored.component));

  return evaluateWorkflowTransition({
    issueKey,
    transitionName: event?.transition?.name,
    toStatusName,
    toStatusCategoryKey,
    labels,
    liveSummary,
    liveDescription,
    liveComponent,
    liveUpdatedAt: substantiveDrift ? liveUpdatedAt : undefined,
    changes,
    ledger,
  });
};

// Live Compliance Sentinel (`avi:jira:updated:issue`):
// Detects real-time substantive edits on regulated Jira tickets, invalidates snapshot-bound
// e-signatures, syncs `tracevault.compliance`, and posts a 21 CFR Part 11 alert comment.
// Pure status transitions (e.g. moving CLEARED -> Done) or comments update jiraStatus WITHOUT
// falsely revoking valid signatures!
export const onIssueUpdated = async (event: {
  issue?: {
    key?: string;
    fields?: {
      updated?: string;
      summary?: string;
      description?: unknown;
      status?: { name?: string };
      components?: Array<{ name?: string }>;
    };
  };
}) => {
  const key = event?.issue?.key?.trim().toUpperCase();
  if (!key) return;
  const existing = await getChange(key);
  if (!existing) return;

  const ledger = await getLedger();
  const beforeReport = evaluateCompliance(existing, ledger);

  const nextSummary = event.issue?.fields?.summary ?? existing.summary;
  const extractedDesc = extractJiraDescriptionText(event.issue?.fields?.description);
  const nextDescription = extractedDesc !== undefined ? extractedDesc : existing.description;
  const nextComponent = event.issue?.fields?.components?.[0]?.name ?? existing.component;
  const nextStatus = event.issue?.fields?.status?.name ?? existing.jiraStatus;

  const substantiveChanged =
    nextSummary !== existing.summary ||
    nextDescription !== existing.description ||
    nextComponent !== existing.component;

  const updated = await saveChange({
    ...existing,
    summary: nextSummary,
    description: nextDescription,
    component: nextComponent,
    jiraStatus: nextStatus,
    lastModifiedAt: substantiveChanged
      ? toIsoUtc(event.issue?.fields?.updated)
      : toIsoUtc(existing.lastModifiedAt),
  });
  const afterReport = evaluateCompliance(updated, ledger);

  await syncJiraComplianceProperty(updated, ledger);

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
