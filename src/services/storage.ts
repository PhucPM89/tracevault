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

// Legacy v1 single-key storage keys (migrated transparently into sharded v2 storage)
const LEGACY_CHANGES_KEY = 'tracevault:changes:v1';
const LEGACY_LEDGER_KEY = 'tracevault:ledger:v1';

// Sharded v2 KVS keys (prevents Forge 240 KiB single-value limit bricking)
const CHANGE_KEYS_INDEX = 'tracevault:change-keys:v2';
const changeItemKey = (issueKey: string) => `tracevault:change:v2:${issueKey.toUpperCase()}`;

const LEDGER_META_KEY = 'tracevault:ledger-meta:v2';
const ledgerChunkKey = (chunkIdx: number) => `tracevault:ledger-chunk:v2:${chunkIdx}`;
const LEDGER_CHUNK_SIZE = 40;

const META_KEY = 'tracevault:meta:v1';
export const CURRENT_SNAPSHOT_SCHEMA_VERSION = 2;

export interface StoreMeta {
  demoSeeded: boolean;
  activeIndustryPack?: IndustryPackId;
  snapshotSchemaVersion?: number;
  seededAt?: string;
  lastUpdatedAt: string;
}

interface LedgerMeta {
  totalBlocks: number;
  chunkCount: number;
  headHash: string;
}

async function getChangeKeyIndex(): Promise<string[] | null> {
  const keys = await kvs.get<string[]>(CHANGE_KEYS_INDEX);
  return Array.isArray(keys) ? keys : null;
}

async function migrateLegacyChangesIfNeeded(): Promise<string[]> {
  const existingIndex = await getChangeKeyIndex();
  if (existingIndex !== null) {
    return existingIndex;
  }
  const legacy = await kvs.get<Record<string, ChangeRecord>>(LEGACY_CHANGES_KEY);
  if (!legacy || Object.keys(legacy).length === 0) {
    await kvs.set(CHANGE_KEYS_INDEX, []);
    return [];
  }
  const keys: string[] = [];
  for (const [k, rec] of Object.entries(legacy)) {
    const norm = k.toUpperCase();
    keys.push(norm);
    await kvs.set(changeItemKey(norm), { ...rec, issueKey: norm });
  }
  await kvs.set(CHANGE_KEYS_INDEX, keys);
  return keys;
}

export async function getAllChanges(): Promise<Record<string, ChangeRecord>> {
  const keys = await migrateLegacyChangesIfNeeded();
  if (keys.length === 0) return {};
  const records = await Promise.all(keys.map((k) => kvs.get<ChangeRecord>(changeItemKey(k))));
  const out: Record<string, ChangeRecord> = {};
  for (let i = 0; i < keys.length; i++) {
    const rec = records[i];
    if (rec) {
      out[keys[i]] = rec;
    }
  }
  return out;
}

export async function getChange(issueKey: string): Promise<ChangeRecord | null> {
  const norm = issueKey.trim().toUpperCase();
  await migrateLegacyChangesIfNeeded();
  const rec = await kvs.get<ChangeRecord>(changeItemKey(norm));
  return rec ?? null;
}

export async function saveChange(change: ChangeRecord): Promise<ChangeRecord> {
  const normalizedKey = change.issueKey.trim().toUpperCase();
  const normalized: ChangeRecord = { ...change, issueKey: normalizedKey };
  const keys = await migrateLegacyChangesIfNeeded();
  await kvs.set(changeItemKey(normalizedKey), normalized);
  if (!keys.includes(normalizedKey)) {
    await kvs.set(CHANGE_KEYS_INDEX, [...keys, normalizedKey]);
  }
  await touchMeta();
  return normalized;
}

async function saveAllChangesSharded(changes: Record<string, ChangeRecord>): Promise<void> {
  const prevKeys = await migrateLegacyChangesIfNeeded();
  const nextKeys = Object.keys(changes).map((k) => k.toUpperCase());
  const nextSet = new Set(nextKeys);

  // Write all active records
  await Promise.all(
    nextKeys.map((k) => kvs.set(changeItemKey(k), { ...changes[k], issueKey: k }))
  );
  // Delete removed demo-only keys so KVS stays clean
  const removedKeys = prevKeys.filter((k) => !nextSet.has(k));
  await Promise.all(removedKeys.map((k) => kvs.delete(changeItemKey(k))));
  await kvs.set(CHANGE_KEYS_INDEX, nextKeys);
}

export async function getLedger(): Promise<ESignatureBlock[]> {
  const meta = await kvs.get<LedgerMeta>(LEDGER_META_KEY);
  if (meta && typeof meta.chunkCount === 'number') {
    if (meta.chunkCount === 0) return [];
    const chunks = await Promise.all(
      Array.from({ length: meta.chunkCount }, (_, idx) =>
        kvs.get<ESignatureBlock[]>(ledgerChunkKey(idx))
      )
    );
    const flat: ESignatureBlock[] = [];
    for (const chunk of chunks) {
      if (Array.isArray(chunk)) flat.push(...chunk);
    }
    return flat;
  }

  // Transparent migration from legacy v1 ledger key
  const legacy = await kvs.get<ESignatureBlock[]>(LEGACY_LEDGER_KEY);
  if (Array.isArray(legacy) && legacy.length > 0) {
    await saveLedger(legacy);
    return legacy;
  }
  return [];
}

export async function saveLedger(ledger: ESignatureBlock[]): Promise<void> {
  const prevMeta = await kvs.get<LedgerMeta>(LEDGER_META_KEY);
  const chunkCount = Math.ceil(ledger.length / LEDGER_CHUNK_SIZE);

  await Promise.all(
    Array.from({ length: chunkCount }, (_, idx) =>
      kvs.set(
        ledgerChunkKey(idx),
        ledger.slice(idx * LEDGER_CHUNK_SIZE, (idx + 1) * LEDGER_CHUNK_SIZE)
      )
    )
  );
  if (prevMeta && prevMeta.chunkCount > chunkCount) {
    await Promise.all(
      Array.from({ length: prevMeta.chunkCount - chunkCount }, (_, offset) =>
        kvs.delete(ledgerChunkKey(chunkCount + offset))
      )
    );
  }
  await kvs.set(LEDGER_META_KEY, {
    totalBlocks: ledger.length,
    chunkCount,
    headHash: ledger.length > 0 ? ledger[ledger.length - 1].blockHash : '',
  } satisfies LedgerMeta);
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
 * Loads the deterministic FDA 21 CFR Part 11 / Aerospace / FinTech demo scenario into Forge KVS.
 * Preserves ALL live non-demo Jira records & live e-signatures (with original snapshot hashes)
 * even when `resetAll = true`.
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
  const preservedChanges: Record<string, ChangeRecord> = {};
  for (const [k, rec] of Object.entries(existing)) {
    if (!rec.isDemoRecord) {
      preservedChanges[k] = rec;
    } else if (!resetAll && !demo.changes[k]) {
      preservedChanges[k] = rec;
    }
  }
  const merged: Record<string, ChangeRecord> = {
    ...preservedChanges,
    ...demo.changes,
  };

  // Preserve signatures for all kept records not overwritten by `demo.changes` with their
  // EXACT original `changeSnapshotHash` so revoked signatures can NEVER be whitewashed!
  const existingLedger = await getLedger();
  const keptSigs = existingLedger.filter(
    (b) => Boolean(preservedChanges[b.issueKey]) && !demo.changes[b.issueKey]
  );
  let rebuilt: ESignatureBlock[] = [...demo.ledger];
  for (const sig of keptSigs) {
    const rec = merged[sig.issueKey];
    if (!rec) continue;
    const res = appendSignatureBlock(rebuilt, {
      change: rec,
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

  await saveAllChangesSharded(merged);
  await saveLedger(rebuilt);
  await touchMeta({
    demoSeeded: true,
    activeIndustryPack: industryPack,
    snapshotSchemaVersion: CURRENT_SNAPSHOT_SCHEMA_VERSION,
    seededAt: new Date().toISOString(),
  });
  return {
    changesCount: Object.keys(merged).length,
    ledgerBlocks: rebuilt.length,
    industryPack,
  };
}

/**
 * Ensures demo data is available on first open AND transparently migrates pre-v3.0
 * demo snapshot hashes so upgraded sites never show false REVOKED drift on demo records.
 */
export async function ensureInitialized(): Promise<{
  changes: Record<string, ChangeRecord>;
  ledger: ESignatureBlock[];
  meta: StoreMeta;
}> {
  const existingChanges = await getAllChanges();
  const meta = await getMeta();

  if (Object.keys(existingChanges).length === 0 && !meta.demoSeeded) {
    await seedDemoScenario(true, 'medtech');
  } else if (
    meta.demoSeeded &&
    (meta.snapshotSchemaVersion ?? 1) < CURRENT_SNAPSHOT_SCHEMA_VERSION
  ) {
    // Re-hash demo records onto the v2 canonical snapshot schema while strictly preserving
    // all live non-demo Jira issues and live signatures.
    await seedDemoScenario(true, meta.activeIndustryPack ?? 'medtech');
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

  // Optimistic head-hash verification with bounded retry to defend against concurrent signers.
  for (let attempt = 0; attempt < 3; attempt++) {
    const ledger = await getLedger();
    const expectedPrevLength = ledger.length;
    const expectedPrevHead = expectedPrevLength > 0 ? ledger[expectedPrevLength - 1].blockHash : '';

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

    const latestMeta = await kvs.get<LedgerMeta>(LEDGER_META_KEY);
    const metaMatches =
      !latestMeta ||
      (latestMeta.totalBlocks === expectedPrevLength &&
        latestMeta.headHash === expectedPrevHead);

    if (!metaMatches) {
      if (attempt < 2) {
        continue;
      }
      return {
        ok: false as const,
        error: 'Concurrent signature write conflict detected. Please retry signing.',
      };
    }

    await saveLedger(outcome.ledger);
    return {
      ok: true as const,
      block: outcome.block!,
      ledger: outcome.ledger,
    };
  }

  return {
    ok: false as const,
    error: 'Concurrent signature write conflict detected. Please retry signing.',
  };
}

export async function markSopReviewed(issueKey: string, sopId: string, reviewerName: string) {
  const change = await getChange(issueKey);
  if (!change) return null;
  const changeTs = Date.parse(change.lastModifiedAt) || 0;
  // Monotonic timestamp clamp: ensures SOP review is >= change.lastModifiedAt even under clock skew
  // or future-dated demo datasets.
  const now = new Date(Math.max(Date.now(), changeTs + 1_000)).toISOString();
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
