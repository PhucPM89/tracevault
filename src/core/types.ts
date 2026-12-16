export type RiskClass = 'Class I' | 'Class II' | 'Class III';

export type SignerRole =
  | 'AUTHOR'
  | 'QA_LEAD'
  | 'REGULATORY_AFFAIRS'
  | 'CLINICAL_SAFETY'
  | 'SECURITY_OFFICER'
  | 'RELEASE_MANAGER';

export type GateId = 'G1' | 'G2' | 'G3' | 'G4' | 'G5' | 'G6';

export type GateStatus = 'PASS' | 'FAIL';

export type ReleaseVerdict = 'CLEARED' | 'IN_REVIEW' | 'BLOCKED';

export interface LinkedSop {
  id: string;
  title: string;
  spaceKey: string;
  version: number;
  url: string;
  lastReviewedAt: string; // ISO-8601 UTC
  reviewedBy: string;
  source: 'confluence-live' | 'seeded-demo';
}

export interface FmeaRisk {
  id: string;
  hazard: string;
  failureMode: string;
  severity: number; // 1-10
  occurrence: number; // 1-10
  detection: number; // 1-10
  mitigated: boolean;
  mitigationControl: string;
}

export interface QaEvidence {
  id: string;
  title: string;
  artifactType: 'VERIFICATION_TEST' | 'PEN_TEST' | 'CLINICAL_EVAL' | 'BENCH_TEST';
  status: 'Verified' | 'Done' | 'Pending' | 'Failed';
  executedAt?: string;
  url?: string;
}

export interface StakeholderNode {
  accountId: string;
  displayName: string;
  team: string;
  role: SignerRole;
  relationship: string;
  hopDistance: 1 | 2 | 3;
  requiresAck: boolean;
  acknowledgedAt?: string;
  source: 'teamwork-graph' | 'jira-link' | 'seeded-demo';
}

export interface ChangeRecord {
  issueKey: string;
  summary: string;
  description: string;
  riskClass: RiskClass;
  regulationPack: string[]; // e.g. ["FDA 21 CFR Part 11", "ISO 13485", "IEC 62304"]
  authorId: string;
  authorName: string;
  component: string;
  jiraStatus: string;
  lastModifiedAt: string; // ISO-8601 UTC
  sops: LinkedSop[];
  fmeaRisks: FmeaRisk[];
  qaEvidence: QaEvidence[];
  stakeholders: StakeholderNode[];
  isDemoRecord?: boolean;
}

export interface ESignaturePayload {
  index: number;
  issueKey: string;
  signerId: string;
  signerName: string;
  signerRole: SignerRole;
  meaning: string; // 21 CFR 11.50 printed meaning, e.g. "QA Release Approval"
  decision: 'APPROVED' | 'REJECTED';
  rationale: string;
  signedAt: string; // ISO-8601 UTC
  changeSnapshotHash: string; // SHA-256 of canonicalized ChangeRecord state at signing time
  prevHash: string;
}

export interface ESignatureBlock extends ESignaturePayload {
  blockHash: string;
}

export interface ChainVerificationResult {
  intact: boolean;
  totalBlocks: number;
  verifiedBlocks: number;
  brokenAtIndex: number | null;
  reason: string;
  headHash: string;
}

export interface GateResult {
  gateId: GateId;
  name: string;
  regulationRef: string;
  status: GateStatus;
  summary: string;
  findings: string[];
}

export interface ComplianceReport {
  issueKey: string;
  evaluatedAt: string;
  verdict: ReleaseVerdict;
  passedCount: number;
  failedCount: number;
  complianceScore: number; // 0-100
  requiredIndependentSigners: number;
  validIndependentSigners: number;
  staleSignatureCount: number;
  currentSnapshotHash: string;
  gates: GateResult[];
  blockers: string[];
}

export type BlastTier = 'LOW' | 'MODERATE' | 'HIGH' | 'CRITICAL';

export interface BlastRadiusReport {
  issueKey: string;
  blastScore: number; // 0-100
  tier: BlastTier;
  affectedSops: number;
  staleSops: number;
  highRpnHazards: number;
  hiddenDownstreamOwners: number;
  unacknowledgedOwners: number;
  graphSource: 'teamwork-graph-live' | 'hybrid-graph-kvs' | 'seeded-demo';
  impactSummary: string;
  nodes: Array<{
    id: string;
    label: string;
    kind: 'ISSUE' | 'SOP' | 'RISK' | 'OWNER';
    hopDistance: number;
    status: 'OK' | 'ATTENTION' | 'BLOCKER';
  }>;
}

export interface SignoffActionItem {
  priority: number;
  gateId: GateId;
  action: string;
  ownerRole: SignerRole;
  target: string;
}

export interface SignoffPlan {
  issueKey: string;
  currentVerdict: ReleaseVerdict;
  readyToRelease: boolean;
  steps: SignoffActionItem[];
  eligibleNextSigners: Array<{
    role: SignerRole;
    reason: string;
  }>;
}
