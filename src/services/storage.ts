import { kvs } from '@forge/kvs';
import { applyNewFmeaRisk, applyNewLinkedSop } from '../core/authoring';
import { buildIndustryDataset, type IndustryPackId } from '../core/industryPacks';
import { appendSignatureBlock } from '../core/ledger';
import type {
  ChangeRecord,
  ESignatureBlock,
  FmeaRisk,
  LinkedSop,
  SignerRole,
} from '../core/types';

const CHANGES_INDEX_KEY = 'tracevault:changes:v1';
const LEDGER_KEY = 'tracevault:ledger:v1';
const META_KEY = 'tracevault:meta:v1';

export interface StoreMeta {
  demoSeeded: boolean;
  activeIndustryPack?: IndustryPackId;
  seededAt?: string;
  lastUpdatedAt: string;
}

export async function getAllChanges(): Promise<Record<string, ChangeRecord>> {
  const stored = await kvs.get<Record<string, ChangeRecord>>(CHANGES_INDEX_KEY);
  return stored ?? {};
}

export async function getChange(issueKey: string): Promise<ChangeRecord | null> {
  const all = await getAllChanges();
  return all[issueKey.toUpperCase()] ?? null;
}

export async function saveChange(change: ChangeRecord): Promise<ChangeRecord> {
  const normalizedKey = change.issueKey.toUpperCase();
  const normalized: ChangeRecord = { ...change, issueKey: normalizedKey };
  const all = await getAllChanges();
  all[normalizedKey] = normalized;
  await kvs.set(CHANGES_INDEX_KEY, all);
  await touchMeta();
  return normalized;
}

export async function getLedger(): Promise<ESignatureBlock[]> {
  const stored = await kvs.get<ESignatureBlock[]>(LEDGER_KEY);
  return Array.isArray(stored) ? stored : [];
}

export async function saveLedger(ledger: ESignatureBlock[]): Promise<void> {
  await kvs.set(LEDGER_KEY, ledger);
  await touchMeta();
}

export async function getMeta(): Promise<StoreMeta> {
  const meta = await kvs.get<StoreMeta>(META_KEY);
  return (
    meta ?? {
      demoSeeded: false,
      lastUpdatedAt: new Date().toISOString(),
    }
  );
}

async function touchMeta(patch?: Partial<StoreMeta>): Promise<void> {
  const current = await getMeta();
  await kvs.set(META_KEY, {
    ...current,
    ...patch,
    lastUpdatedAt: new Date().toISOString(),
  });
}

/**
 * Loads the deterministic FDA 21 CFR Part 11 MedTech demo scenario into Forge KVS.
 * Preserves any non-demo live Jira issues already tracked unless reset=true.
 */
export async function seedDemoScenario(
  resetAll = false,
  industryPack: IndustryPackId = 'medtech'
): Promise<{
  changesCount: number;
  ledgerBlocks: number;
  industryPack: IndustryPackId;
}> {
  const demo = buildIndustryDataset(industryPack);
  const existing = await getAllChanges();
  // FDA 21 CFR Part 11.10(e) Immutable Audit Retention: NEVER wipe live non-demo Jira records
  // or live e-signatures, even when resetting demo sandbox scenarios (`resetAll = true`).
  const preservedLiveChanges: Record<string, ChangeRecord> = {};
  for (const [k, rec] of Object.entries(existing)) {
    if (!rec.isDemoRecord) {
      preservedLiveChanges[k] = rec;
    } else if (!resetAll) {
      preservedLiveChanges[k] = rec;
    }
  }
  const merged: Record<string, ChangeRecord> = {
    ...preservedLiveChanges,
    ...demo.changes,
  };

  // Preserve live non-demo signatures with their EXACT original `changeSnapshotHash` so an
  // invalidated/revoked live signature can NEVER be re-forged onto a mutated revision!
  const existingLedger = await getLedger();
  const liveSigs = existingLedger.filter(
    (b) => preservedLiveChanges[b.issueKey] && !preservedLiveChanges[b.issueKey].isDemoRecord
  );
  let rebuilt: ESignatureBlock[] = [...demo.ledger];
  for (const sig of liveSigs) {
    const liveRec = merged[sig.issueKey];
    if (!liveRec) continue;
    const res = appendSignatureBlock(rebuilt, {
      change: liveRec,
      signerId: sig.signerId,
      signerName: sig.signerName,
      signerRole: sig.signerRole,
      meaning: sig.meaning,
      decision: sig.decision,
      rationale: sig.rationale,
      signedAt: sig.signedAt,
      overrideSnapshotHash: sig.changeSnapshotHash,
    });
    if (res.ok) {
      rebuilt = res.ledger;
    }
  }
  const nextLedger = rebuilt;

  await kvs.set(CHANGES_INDEX_KEY, merged);
  await kvs.set(LEDGER_KEY, nextLedger);
  await touchMeta({
    demoSeeded: true,
    activeIndustryPack: industryPack,
    seededAt: new Date().toISOString(),
  });
  return {
    changesCount: Object.keys(merged).length,
    ledgerBlocks: nextLedger.length,
    industryPack,
  };
}

/**
 * Ensures demo data is available on first open so judges immediately see real
 * FDA 21 CFR Part 11 scenarios without manual setup.
 */
export async function ensureInitialized(): Promise<{
  changes: Record<string, ChangeRecord>;
  ledger: ESignatureBlock[];
  meta: StoreMeta;
}> {
  const existingChanges = await getAllChanges();
  const meta = await getMeta();
  if (Object.keys(existingChanges).length === 0 && !meta.demoSeeded) {
    await seedDemoScenario(true);
  }
  const [changes, ledger, updatedMeta] = await Promise.all([
    getAllChanges(),
    getLedger(),
    getMeta(),
  ]);
  return { changes, ledger, meta: updatedMeta };
}

export async function recordSignature(params: {
  issueKey: string;
  signerId: string;
  signerName: string;
  signerRole: SignerRole;
  meaning: string;
  decision: 'APPROVED' | 'REJECTED';
  rationale: string;
}) {
  const change = await getChange(params.issueKey);
  if (!change) {
    return {
      ok: false as const,
      error: `Change record ${params.issueKey} not found in TraceVault.`,
    };
  }
  const ledger = await getLedger();
  const outcome = appendSignatureBlock(ledger, {
    change,
    signerId: params.signerId,
    signerName: params.signerName,
    signerRole: params.signerRole,
    meaning: params.meaning,
    decision: params.decision,
    rationale: params.rationale,
  });

  if (!outcome.ok) {
    return {
      ok: false as const,
      error: outcome.error ?? 'Failed to append signature.',
    };
  }

  await saveLedger(outcome.ledger);
  return {
    ok: true as const,
    block: outcome.block!,
    ledger: outcome.ledger,
  };
}

export async function markSopReviewed(issueKey: string, sopId: string, reviewerName: string) {
  const change = await getChange(issueKey);
  if (!change) return null;
  const now = new Date().toISOString();
  const updated: ChangeRecord = {
    ...change,
    sops: change.sops.map((s) =>
      s.id === sopId
        ? { ...s, lastReviewedAt: now, reviewedBy: reviewerName, version: s.version + 1 }
        : s
    ),
  };
  return saveChange(updated);
}

export async function verifyFmeaMitigation(
  issueKey: string,
  riskId: string,
  mitigationControl: string
) {
  const change = await getChange(issueKey);
  if (!change) return null;
  const updated: ChangeRecord = {
    ...change,
    fmeaRisks: change.fmeaRisks.map((r) =>
      r.id === riskId
        ? {
            ...r,
            mitigated: true,
            mitigationControl:
              mitigationControl.trim() ||
              'Verified dual-channel hardware watchdog clamp + regression test passed',
          }
        : r
    ),
  };
  return saveChange(updated);
}

export async function verifyQaArtifact(issueKey: string, qaId: string) {
  const change = await getChange(issueKey);
  if (!change) return null;
  const now = new Date().toISOString();
  const updated: ChangeRecord = {
    ...change,
    qaEvidence: change.qaEvidence.map((q) =>
      q.id === qaId ? { ...q, status: 'Verified', executedAt: now } : q
    ),
  };
  return saveChange(updated);
}

export async function acknowledgeStakeholder(issueKey: string, accountId: string) {
  const change = await getChange(issueKey);
  if (!change) return null;
  const now = new Date().toISOString();
  const updated: ChangeRecord = {
    ...change,
    stakeholders: change.stakeholders.map((s) =>
      s.accountId === accountId ? { ...s, acknowledgedAt: now } : s
    ),
  };
  return saveChange(updated);
}

export async function addFmeaRiskToChange(issueKey: string, risk: FmeaRisk) {
  const change = await getChange(issueKey);
  if (!change) return null;
  return saveChange(applyNewFmeaRisk(change, risk));
}

export async function addLinkedSopToChange(issueKey: string, sop: LinkedSop) {
  const change = await getChange(issueKey);
  if (!change) return null;
  return saveChange(applyNewLinkedSop(change, sop));
}
