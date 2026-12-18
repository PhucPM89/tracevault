import { evaluateCompliance } from './compliance';
import type { ChangeRecord, ESignatureBlock } from './types';

export interface WorkflowValidatorResult {
  result: boolean;
  errorMessage?: string;
}

const RELEASE_TRANSITION_KEYWORDS = [
  'done',
  'release',
  'released',
  'deploy',
  'deployed',
  'prod',
  'production',
  'close',
  'closed',
  'approve',
  'ship',
  'complete',
  'resolved',
  'finish',
  'live',
  'publish',
  'merge',
];

export function isReleaseGatedTransition(
  transitionName?: string,
  toStatusName?: string
): boolean {
  const combined = `${transitionName ?? ''} ${toStatusName ?? ''}`.trim().toLowerCase();
  if (!combined) {
    // If Jira does not pass a transition/status name in validator context, enforce strictly.
    return true;
  }
  return RELEASE_TRANSITION_KEYWORDS.some((kw) => combined.includes(kw));
}

/**
 * Deterministic Jira Workflow Validator (`jira:workflowValidator`) enforcement logic.
 * Physically blocks Jira issue transitions to release/completion statuses unless ALL
 * 6 FDA 21 CFR Part 11 / ISO 13485 gates and SHA-256 e-signature requirements pass.
 */
export function evaluateWorkflowTransition(params: {
  issueKey: string;
  transitionName?: string;
  toStatusName?: string;
  labels?: string[];
  liveSummary?: string;
  liveDescription?: string;
  liveUpdatedAt?: string;
  changes: Record<string, ChangeRecord>;
  ledger: ESignatureBlock[];
}): WorkflowValidatorResult {
  const key = params.issueKey.trim().toUpperCase();
  const labelsLower = (params.labels ?? []).map((l) => l.toLowerCase());
  const isTaggedRegulated = labelsLower.some(
    (l) =>
      l.includes('regulated') ||
      l.includes('fda') ||
      l.includes('21cfr11') ||
      l.includes('class-iii') ||
      l.includes('class-ii') ||
      l.includes('iso-13485')
  );

  const record = params.changes[key];

  // Do not block unrelated non-regulated tickets that are neither tracked nor labeled.
  if (!record && !isTaggedRegulated) {
    return { result: true };
  }

  // Only block release/completion transitions; allow intermediate engineering transitions.
  if (!isReleaseGatedTransition(params.transitionName, params.toStatusName)) {
    return { result: true };
  }

  if (!record && isTaggedRegulated) {
    return {
      result: false,
      errorMessage: `TraceVault Release Lock BLOCKED ${key}: issue carries a regulated label but has no TraceVault change-control evaluation yet. Open the TraceVault panel on ${key} to complete G1-G6 gates and independent SHA-256 sign-off.`,
    };
  }

  // Close async avi:jira:updated:issue race window: overlay live Jira event fields directly
  // onto the stored KVS record so a post-approval edit followed immediately by "Done" ALWAYS
  // triggers 21 CFR 11.70 snapshot drift invalidation!
  const normalizedLiveUpdated = (() => {
    if (!params.liveUpdatedAt) return undefined;
    const parsed = Date.parse(params.liveUpdatedAt);
    return Number.isNaN(parsed) ? params.liveUpdatedAt : new Date(parsed).toISOString();
  })();
  const effectiveRecord: ChangeRecord = {
    ...record,
    summary:
      typeof params.liveSummary === 'string' && params.liveSummary.trim()
        ? params.liveSummary
        : record.summary,
    description:
      typeof params.liveDescription === 'string' ? params.liveDescription : record.description,
    lastModifiedAt:
      normalizedLiveUpdated &&
      (Date.parse(normalizedLiveUpdated) || 0) > (Date.parse(record.lastModifiedAt) || 0)
        ? normalizedLiveUpdated
        : record.lastModifiedAt,
  };

  const report = evaluateCompliance(effectiveRecord, params.ledger);
  if (report.verdict === 'CLEARED') {
    return { result: true };
  }

  const failedIds = report.gates
    .filter((g) => g.status === 'FAIL')
    .map((g) => `${g.gateId}(${g.name})`)
    .join(', ');

  const topBlockers = report.blockers.slice(0, 3).join(' | ');
  return {
    result: false,
    errorMessage: `TraceVault 21 CFR Part 11 Release Lock BLOCKED ${key} [${report.verdict} — ${report.passedCount}/${report.gates.length} gates passed]. Failing gates: ${failedIds}. ${topBlockers}`,
  };
}
