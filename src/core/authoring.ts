import type { ChangeRecord, FmeaRisk, LinkedSop } from './types';

export interface NewFmeaInput {
  hazard: string;
  failureMode?: string;
  severity: number;
  occurrence: number;
  detection: number;
  mitigationControl?: string;
}

export interface NewSopInput {
  title: string;
  url?: string;
  spaceKey?: string;
}

export const ISSUE_KEY_REGEX = /^[A-Z][A-Z0-9_]{0,19}-\d{1,7}$/;

export function isValidIssueKey(key: string): boolean {
  return ISSUE_KEY_REGEX.test(key.trim().toUpperCase());
}

export function toIsoUtc(raw?: string, fallback?: string): string {
  if (raw) {
    const parsed = Date.parse(raw);
    if (!Number.isNaN(parsed)) {
      return new Date(parsed).toISOString();
    }
  }
  if (fallback) {
    const parsedFallback = Date.parse(fallback);
    if (!Number.isNaN(parsedFallback)) {
      return new Date(parsedFallback).toISOString();
    }
  }
  return new Date().toISOString();
}

function parseFactor(val: unknown, label: string): { ok: true; value: number } | { ok: false; error: string } {
  const n = typeof val === 'number' ? val : Number(String(val ?? '').trim());
  if (!Number.isInteger(n) || n < 1 || n > 10) {
    return { ok: false, error: `${label} must be an integer between 1 and 10.` };
  }
  return { ok: true, value: n };
}

export function validateAndBuildFmeaRisk(
  existingRisks: FmeaRisk[],
  input: NewFmeaInput
): { ok: true; risk: FmeaRisk; rpn: number } | { ok: false; error: string } {
  const hazard = typeof input.hazard === 'string' ? input.hazard.trim() : '';
  if (hazard.length < 4 || hazard.length > 240) {
    return { ok: false, error: 'Hazard description must be between 4 and 240 characters.' };
  }
  const s = parseFactor(input.severity, 'Severity (S)');
  if (!s.ok) return s;
  const o = parseFactor(input.occurrence, 'Occurrence (O)');
  if (!o.ok) return o;
  const d = parseFactor(input.detection, 'Detection (D)');
  if (!d.ok) return d;

  const rawFailureMode = typeof input.failureMode === 'string' ? input.failureMode.trim() : '';
  if (rawFailureMode.length > 240) {
    return { ok: false, error: 'Failure mode description must be <= 240 characters.' };
  }

  const control = typeof input.mitigationControl === 'string' ? input.mitigationControl.trim() : '';
  if (control.length > 500) {
    return { ok: false, error: 'Mitigation control description must be <= 500 characters.' };
  }
  const mitigated = control.length >= 8;

  let nextNum = existingRisks.length + 1;
  let id = `FMEA-${String(nextNum).padStart(3, '0')}`;
  while (existingRisks.some((r) => r.id === id)) {
    nextNum += 1;
    id = `FMEA-${String(nextNum).padStart(3, '0')}`;
  }
  const rpn = s.value * o.value * d.value;

  return {
    ok: true,
    rpn,
    risk: {
      id,
      hazard,
      failureMode: rawFailureMode || 'Unmitigated operational failure mode',
      severity: s.value,
      occurrence: o.value,
      detection: d.value,
      mitigated,
      mitigationControl: mitigated ? control : '',
    },
  };
}

export function validateAndBuildLinkedSop(
  existingSops: LinkedSop[],
  input: NewSopInput,
  changeLastModifiedAt: string
): { ok: true; sop: LinkedSop } | { ok: false; error: string } {
  const title = typeof input.title === 'string' ? input.title.trim() : '';
  if (title.length < 3 || title.length > 180) {
    return { ok: false, error: 'Confluence SOP title must be between 3 and 180 characters.' };
  }
  const rawUrl = typeof input.url === 'string' ? input.url.trim() : '';
  if (rawUrl.length > 512) {
    return { ok: false, error: 'Confluence SOP URL must be <= 512 characters.' };
  }
  if (rawUrl) {
    let parsed: URL;
    try {
      parsed = new URL(rawUrl);
    } catch {
      return { ok: false, error: 'Confluence SOP URL is not a valid https:// URL.' };
    }
    if (
      parsed.protocol !== 'https:' ||
      !parsed.hostname.includes('.') ||
      parsed.username ||
      parsed.password
    ) {
      return {
        ok: false,
        error: 'Confluence SOP URL must use https:// with a valid hostname and no embedded credentials.',
      };
    }
  }

  const pageMatch = rawUrl.match(/\/pages\/(\d+)/);
  const baseId = pageMatch
    ? `CONF-${pageMatch[1]}`
    : `SOP-${String(existingSops.length + 201)}`;
  let id = baseId;
  let suffix = 2;
  while (existingSops.some((s) => s.id === id)) {
    id = `${baseId}-${suffix}`;
    suffix += 1;
  }

  const spaceKey =
    typeof input.spaceKey === 'string' && input.spaceKey.trim()
      ? input.spaceKey.trim().toUpperCase().slice(0, 16)
      : 'QMS';

  // Mark newly linked unreviewed SOP 60s older than latest change revision so Gate G2
  // deterministically enforces an independent review before release.
  const baseTs = Date.parse(changeLastModifiedAt);
  const staleIso = Number.isNaN(baseTs)
    ? '2026-01-01T00:00:00.000Z'
    : new Date(baseTs - 60_000).toISOString();

  return {
    ok: true,
    sop: {
      id,
      title,
      spaceKey,
      version: 1,
      url: rawUrl,
      lastReviewedAt: staleIso,
      reviewedBy: 'Pending Review',
      source: 'confluence-live',
    },
  };
}

export function applyNewFmeaRisk(change: ChangeRecord, risk: FmeaRisk, nowIso = new Date().toISOString()): ChangeRecord {
  const prevTs = Date.parse(change.lastModifiedAt) || 0;
  const candidateTs = Date.parse(toIsoUtc(nowIso)) || Date.now();
  return {
    ...change,
    lastModifiedAt: new Date(Math.max(candidateTs, prevTs)).toISOString(),
    fmeaRisks: [...change.fmeaRisks, risk],
  };
}

export function applyNewLinkedSop(change: ChangeRecord, sop: LinkedSop, nowIso = new Date().toISOString()): ChangeRecord {
  const prevTs = Date.parse(change.lastModifiedAt) || 0;
  const candidateTs = Date.parse(toIsoUtc(nowIso)) || Date.now();
  return {
    ...change,
    lastModifiedAt: new Date(Math.max(candidateTs, prevTs)).toISOString(),
    sops: [...change.sops, sop],
  };
}
