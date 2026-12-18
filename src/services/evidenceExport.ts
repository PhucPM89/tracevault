import { computeRpn } from '../core/compliance';
import type {
  BlastRadiusReport,
  ChainVerificationResult,
  ChangeRecord,
  ComplianceReport,
  ESignatureBlock,
} from '../core/types';

export interface AuditorEvidencePacket {
  packetId: string;
  generatedAt: string;
  issueKey: string;
  verdict: ComplianceReport['verdict'];
  chainIntact: boolean;
  markdown: string;
}

/**
 * Generates an inspection-ready FDA 21 CFR Part 11 / ISO 13485 Auditor Evidence Packet
 * directly from deterministic gate verdicts, FMEA RPNs, SOP timestamps, and SHA-256 chain hashes.
 */
function escCell(value: unknown): string {
  return String(value ?? '')
    .replace(/\|/g, '\\|')
    .replace(/\r?\n/g, ' ')
    .trim();
}

export function buildAuditorEvidencePacket(params: {
  change: ChangeRecord;
  compliance: ComplianceReport;
  blastRadius: BlastRadiusReport;
  chainVerification: ChainVerificationResult;
  ledger: ESignatureBlock[];
}): AuditorEvidencePacket {
  const { change, compliance, blastRadius, chainVerification, ledger } = params;
  const issueBlocks = ledger.filter((b) => b.issueKey === change.issueKey);
  const generatedAt = new Date().toISOString();
  const packetId = `TV-AUDIT-${change.issueKey}-${generatedAt.slice(0, 10)}`;

  const lines: string[] = [
    `# TraceVault Regulatory Evidence Packet — ${change.issueKey}`,
    '',
    `- **Packet ID:** ${packetId}`,
    `- **Generated At (UTC):** ${generatedAt}`,
    `- **Change Summary:** ${escCell(change.summary)}`,
    `- **Risk Classification:** ${escCell(change.riskClass)} (${escCell(change.regulationPack.join(', '))})`,
    `- **Author:** ${escCell(change.authorName)} (${escCell(change.authorId)})`,
    `- **Release Verdict:** **${compliance.verdict}** (${compliance.passedCount}/${compliance.gates.length} gates passed, ${compliance.complianceScore}%)`,
    `- **Current Revision Snapshot Hash:** \`${compliance.currentSnapshotHash}\``,
    `- **Stale / Revoked Prior Signatures:** ${compliance.staleSignatureCount}`,
    `- **Blast Radius:** ${blastRadius.tier} (${blastRadius.blastScore}/100) via \`${blastRadius.graphSource}\``,
    `- **SHA-256 Ledger Integrity:** ${chainVerification.intact ? 'INTACT' : 'BREACH DETECTED'} (${chainVerification.verifiedBlocks}/${chainVerification.totalBlocks} blocks verified; head \`${chainVerification.headHash.slice(0, 16)}...\`)`,
    '',
    '## 1. Deterministic Regulatory Gate Results (G1–G6)',
    '',
    '| Gate | Control | Standard | Status | Summary |',
    '|---|---|---|---|---|',
    ...compliance.gates.map(
      (g) => `| ${g.gateId} | ${escCell(g.name)} | ${escCell(g.regulationRef)} | **${g.status}** | ${escCell(g.summary)} |`
    ),
    '',
    '## 2. Controlled Confluence SOP Traceability',
    '',
    '| SOP ID | Title | Version | Last Reviewed (UTC) | Status vs Change |',
    '|---|---|---|---|---|',
    ...(change.sops.length > 0
      ? change.sops.map((s) => {
          const sopTs = Date.parse(s.lastReviewedAt);
          const chTs = Date.parse(change.lastModifiedAt);
          const fresh = !Number.isNaN(sopTs) && !Number.isNaN(chTs) && sopTs >= chTs;
          return `| ${escCell(s.id)} | ${escCell(s.title)} | v${s.version} | ${escCell(s.lastReviewedAt)} | ${fresh ? 'CURRENT' : 'STALE DRIFT'} |`;
        })
      : ['| — | No Confluence SOP linked | — | — | BLOCKER |']),
    '',
    '## 3. ISO 14971 FMEA Hazard Analysis',
    '',
    '| Risk ID | Hazard | S×O×D (RPN) | Mitigated | Engineering Control |',
    '|---|---|---|---|---|',
    ...(change.fmeaRisks.length > 0
      ? change.fmeaRisks.map(
          (r) =>
            `| ${escCell(r.id)} | ${escCell(r.hazard)} | ${r.severity}×${r.occurrence}×${r.detection} = **${computeRpn(r)}** | ${r.mitigated ? 'YES' : 'NO'} | ${escCell(r.mitigationControl || 'NONE')} |`
        )
      : ['| — | No FMEA hazard recorded | — | — | — |']),
    '',
    '## 4. 21 CFR Part 11 SHA-256 Electronic Signatures',
    '',
  ];

  if (issueBlocks.length === 0) {
    lines.push('_No electronic signatures recorded yet for this Change Request._');
  } else {
    lines.push('| Block # | Signer | Role | Meaning | Signed At (UTC) | Snapshot Binding | SHA-256 Block Hash |');
    lines.push('|---|---|---|---|---|---|---|');
    for (const b of issueBlocks) {
      const binding =
        b.decision === 'REJECTED'
          ? b.changeSnapshotHash === compliance.currentSnapshotHash
            ? '**REJECTED**'
            : '**REJECTED (Prior Rev)**'
          : b.changeSnapshotHash === compliance.currentSnapshotHash
            ? '**VALID (Bound)**'
            : '**REVOKED (Snapshot Drift)**';
      lines.push(
        `| #${b.index} | ${escCell(b.signerName)} | ${escCell(b.signerRole)} | ${escCell(b.meaning)} | ${escCell(b.signedAt)} | ${binding} | \`${b.blockHash.slice(0, 16)}...\` |`
      );
    }
  }

  return {
    packetId,
    generatedAt,
    issueKey: change.issueKey,
    verdict: compliance.verdict,
    chainIntact: chainVerification.intact,
    markdown: lines.join('\n'),
  };
}
