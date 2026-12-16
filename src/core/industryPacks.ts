import { buildMedTechDemoDataset, type DemoDataset } from './demoSeed';
import { appendSignatureBlock } from './ledger';
import type { ChangeRecord, ESignatureBlock } from './types';

export type IndustryPackId = 'medtech' | 'aerospace' | 'fintech';

export interface IndustryPackInfo {
  id: IndustryPackId;
  label: string;
  standards: string;
  sampleKeys: [string, string, string];
}

export const INDUSTRY_PACKS: IndustryPackInfo[] = [
  {
    id: 'medtech',
    label: 'MedTech (FDA 21 CFR Part 11 / ISO 13485)',
    standards: 'FDA 21 CFR Part 11 · ISO 13485 · ISO 14971 · IEC 62304',
    sampleKeys: ['MED-401', 'MED-402', 'MED-403'],
  },
  {
    id: 'aerospace',
    label: 'Aerospace (DO-178C DAL-A / AS9100D)',
    standards: 'DO-178C DAL-A · AS9100D · ARP4761 · FAA AC 20-115D',
    sampleKeys: ['AERO-701', 'AERO-702', 'AERO-703'],
  },
  {
    id: 'fintech',
    label: 'FinTech (SOX 404 / PCI-DSS 4.0 / DORA)',
    standards: 'SOX §404 · PCI-DSS 4.0 · EU DORA · SOC2 CC8.1',
    sampleKeys: ['FIN-901', 'FIN-902', 'FIN-903'],
  },
];

function buildAerospaceDataset(): DemoDataset {
  const aero701: ChangeRecord = {
    issueKey: 'AERO-701',
    summary: 'Fly-By-Wire Pitch Envelope Limiter v3.8: High-AoA Stall Recovery Gain',
    description:
      'Adjusts primary flight control computer (PFCC) pitch authority clamp during high angle-of-attack recovery under dual air-data sensor disagreement.',
    riskClass: 'Class III',
    regulationPack: ['DO-178C DAL-A', 'AS9100D', 'ARP4761'],
    authorId: 'usr-capt-hayes',
    authorName: 'Jordan Hayes (Flight Control Eng)',
    component: 'pfcc-pitch-law',
    jiraStatus: 'In Review',
    lastModifiedAt: '2026-12-03T11:20:00.000Z',
    isDemoRecord: true,
    sops: [
      {
        id: 'CONF-AS-301',
        title: 'AS-301: Flight Control Law Verification & MC/DC Coverage SOP',
        spaceKey: 'AVIONICS',
        version: 9,
        url: 'https://example.atlassian.net/wiki/spaces/AVIONICS/pages/301',
        lastReviewedAt: '2026-11-20T08:00:00.000Z', // STALE
        reviewedBy: 'Rachel Lindqvist (DER Certification)',
        source: 'seeded-demo',
      },
      {
        id: 'CONF-AS-412',
        title: 'AS-412: Hardware-in-the-Loop Iron Bird Regression Spec',
        spaceKey: 'AVIONICS',
        version: 5,
        url: 'https://example.atlassian.net/wiki/spaces/AVIONICS/pages/412',
        lastReviewedAt: '2026-12-03T14:00:00.000Z',
        reviewedBy: 'Kenji Sato (Avionics QA)',
        source: 'seeded-demo',
      },
    ],
    fmeaRisks: [
      {
        id: 'FHA-701-01',
        hazard: 'Uncommanded Pitch-Down Excursion',
        failureMode: 'Dual AoA vane freeze triggers oscillatory gain loop',
        severity: 10,
        occurrence: 3,
        detection: 6, // RPN = 180 >= 100
        mitigated: false,
        mitigationControl: '',
      },
    ],
    qaEvidence: [
      {
        id: 'QA-701-A',
        title: 'MC/DC Structural Coverage Report (DO-178C Table A-7)',
        artifactType: 'VERIFICATION_TEST',
        status: 'Pending',
      },
    ],
    stakeholders: [
      {
        accountId: 'usr-kenji-sato',
        displayName: 'Kenji Sato',
        team: 'Avionics Verification',
        role: 'QA_LEAD',
        relationship: 'Owns Iron Bird HIL Regression Spec',
        hopDistance: 1,
        requiresAck: true,
        acknowledgedAt: '2026-12-03T15:00:00.000Z',
        source: 'seeded-demo',
      },
      {
        accountId: 'usr-rachel-lindqvist',
        displayName: 'Rachel Lindqvist (FAA DER)',
        team: 'Airworthiness & Certification',
        role: 'REGULATORY_AFFAIRS',
        relationship: '2-hop owner of AS-301 Flight Control Certification Plan',
        hopDistance: 2,
        requiresAck: true,
        source: 'seeded-demo',
      },
    ],
  };

  const aero702: ChangeRecord = {
    issueKey: 'AERO-702',
    summary: 'ADS-B Transponder ARINC 429 Bus Checksum Hardening',
    description: 'Adds strict parity verification on secondary transponder altitude words.',
    riskClass: 'Class II',
    regulationPack: ['DO-178C DAL-B', 'AS9100D'],
    authorId: 'usr-capt-hayes',
    authorName: 'Jordan Hayes (Flight Control Eng)',
    component: 'adsb-bus-bridge',
    jiraStatus: 'Ready for Sign-Off',
    lastModifiedAt: '2026-12-02T10:00:00.000Z',
    isDemoRecord: true,
    sops: [
      {
        id: 'CONF-AS-508',
        title: 'AS-508: ARINC 429 Avionics Bus Integrity Standard',
        spaceKey: 'AVIONICS',
        version: 3,
        url: 'https://example.atlassian.net/wiki/spaces/AVIONICS/pages/508',
        lastReviewedAt: '2026-12-02T14:00:00.000Z',
        reviewedBy: 'Kenji Sato (Avionics QA)',
        source: 'seeded-demo',
      },
    ],
    fmeaRisks: [
      {
        id: 'FHA-702-01',
        hazard: 'Dropped Secondary Altitude Telemetry',
        failureMode: 'Parity reject without fallback channel switch',
        severity: 6,
        occurrence: 3,
        detection: 4, // RPN = 72 < 100
        mitigated: true,
        mitigationControl: 'Automatic 20ms failover to redundant ARINC channel B',
      },
    ],
    qaEvidence: [
      {
        id: 'QA-702-A',
        title: 'Bench ARINC 429 Fault-Injection Suite',
        artifactType: 'BENCH_TEST',
        status: 'Verified',
        executedAt: '2026-12-02T15:30:00.000Z',
      },
    ],
    stakeholders: [
      {
        accountId: 'usr-kenji-sato',
        displayName: 'Kenji Sato',
        team: 'Avionics Verification',
        role: 'QA_LEAD',
        relationship: 'Direct Avionics Bus Verification Owner',
        hopDistance: 1,
        requiresAck: true,
        acknowledgedAt: '2026-12-02T16:00:00.000Z',
        source: 'seeded-demo',
      },
    ],
  };

  const aero703: ChangeRecord = {
    issueKey: 'AERO-703',
    summary: 'Cabin Pressure Relief Valve Sensor Calibration v2.4',
    description: 'Updates barometric temperature-compensation lookup table for altitude sensors.',
    riskClass: 'Class III',
    regulationPack: ['DO-178C DAL-A', 'AS9100D'],
    authorId: 'usr-capt-hayes',
    authorName: 'Jordan Hayes (Flight Control Eng)',
    component: 'ecs-cabin-pressure',
    jiraStatus: 'Cleared for Release',
    lastModifiedAt: '2026-11-29T09:00:00.000Z',
    isDemoRecord: true,
    sops: [
      {
        id: 'CONF-AS-610',
        title: 'AS-610: Environmental Control Calibration & Safety Limits',
        spaceKey: 'AVIONICS',
        version: 4,
        url: 'https://example.atlassian.net/wiki/spaces/AVIONICS/pages/610',
        lastReviewedAt: '2026-11-30T10:00:00.000Z',
        reviewedBy: 'Rachel Lindqvist (FAA DER)',
        source: 'seeded-demo',
      },
    ],
    fmeaRisks: [
      {
        id: 'FHA-703-01',
        hazard: 'False Cabin Altitude Warning',
        failureMode: 'Thermal drift beyond -40C envelope',
        severity: 8,
        occurrence: 3,
        detection: 5, // RPN = 120
        mitigated: true,
        mitigationControl: 'Triple-modular voting across independent pressure transducers',
      },
    ],
    qaEvidence: [
      {
        id: 'QA-703-A',
        title: 'Thermal Chamber Calibration Verification (-55C to +85C)',
        artifactType: 'VERIFICATION_TEST',
        status: 'Verified',
        executedAt: '2026-11-30T11:30:00.000Z',
      },
    ],
    stakeholders: [
      {
        accountId: 'usr-kenji-sato',
        displayName: 'Kenji Sato',
        team: 'Avionics Verification',
        role: 'QA_LEAD',
        relationship: 'Lead Verification Engineer',
        hopDistance: 1,
        requiresAck: true,
        acknowledgedAt: '2026-11-30T12:00:00.000Z',
        source: 'seeded-demo',
      },
    ],
  };

  let ledger: ESignatureBlock[] = [];
  const s1 = appendSignatureBlock(ledger, {
    change: aero703,
    signerId: 'usr-kenji-sato',
    signerName: 'Kenji Sato',
    signerRole: 'QA_LEAD',
    meaning: 'DO-178C Verification Approval',
    decision: 'APPROVED',
    rationale: 'Thermal chamber regression and triple-voting test suite passed 100%.',
    signedAt: '2026-11-30T13:00:00.000Z',
  });
  ledger = s1.ledger;

  const s2 = appendSignatureBlock(ledger, {
    change: aero703,
    signerId: 'usr-rachel-lindqvist',
    signerName: 'Rachel Lindqvist (FAA DER)',
    signerRole: 'REGULATORY_AFFAIRS',
    meaning: 'Airworthiness Final Conformity Sign-Off',
    decision: 'APPROVED',
    rationale: 'AS-610 aligned and residual risk accepted per ARP4761.',
    signedAt: '2026-11-30T14:15:00.000Z',
  });
  ledger = s2.ledger;

  return {
    changes: {
      'AERO-701': aero701,
      'AERO-702': aero702,
      'AERO-703': aero703,
    },
    ledger,
  };
}

function buildFinTechDataset(): DemoDataset {
  const fin901: ChangeRecord = {
    issueKey: 'FIN-901',
    summary: 'Core Fedwire Settlement Cutoff & Dual-Control Limit Engine v5.1',
    description:
      'Raises institutional automated wire batch ceiling from $25M to $50M and modifies real-time OFAC sanctions hold timeout behavior.',
    riskClass: 'Class III',
    regulationPack: ['SOX 404 ITGC', 'PCI-DSS 4.0', 'EU DORA'],
    authorId: 'usr-devon-park',
    authorName: 'Devon Park (Core Ledger Eng)',
    component: 'settlement-cutoff-engine',
    jiraStatus: 'In Review',
    lastModifiedAt: '2026-12-04T16:15:00.000Z',
    isDemoRecord: true,
    sops: [
      {
        id: 'CONF-FIN-104',
        title: 'SOP-FIN-104: SOX 404 Wire Settlement & Sanctions Hold Controls',
        spaceKey: 'RISK',
        version: 11,
        url: 'https://example.atlassian.net/wiki/spaces/RISK/pages/104',
        lastReviewedAt: '2026-11-15T10:00:00.000Z', // STALE
        reviewedBy: 'Nadia Al-Mansoor (Chief Compliance Officer)',
        source: 'seeded-demo',
      },
    ],
    fmeaRisks: [
      {
        id: 'RISK-901-01',
        hazard: 'Unscreened High-Value Wire Release on Timeout',
        failureMode: 'OFAC screening timeout defaults to fail-open instead of fail-closed',
        severity: 9,
        occurrence: 4,
        detection: 5, // RPN = 180 >= 100
        mitigated: false,
        mitigationControl: '',
      },
    ],
    qaEvidence: [
      {
        id: 'QA-901-A',
        title: 'SOX 404 Fail-Closed Sanctions Chaos Penetration Test',
        artifactType: 'PEN_TEST',
        status: 'Pending',
      },
    ],
    stakeholders: [
      {
        accountId: 'usr-nadia-cco',
        displayName: 'Nadia Al-Mansoor',
        team: 'Financial Crime & Regulatory Compliance',
        role: 'REGULATORY_AFFAIRS',
        relationship: '2-hop owner of SOP-FIN-104 SOX Control Matrix',
        hopDistance: 2,
        requiresAck: true,
        source: 'seeded-demo',
      },
      {
        accountId: 'usr-samir-sec',
        displayName: 'Samir Patel',
        team: 'Payment Security (CISO Office)',
        role: 'SECURITY_OFFICER',
        relationship: '3-hop PCI-DSS 4.0 HSM & Settlement Control Owner',
        hopDistance: 3,
        requiresAck: true,
        source: 'seeded-demo',
      },
    ],
  };

  const fin902: ChangeRecord = {
    issueKey: 'FIN-902',
    summary: 'HSM FIPS 140-3 Automated Master Key Rotation Schedule',
    description: 'Switches quarterly PCI-DSS HSM key rotation to zero-downtime dual-key envelope.',
    riskClass: 'Class II',
    regulationPack: ['PCI-DSS 4.0', 'SOC2 CC6.1'],
    authorId: 'usr-devon-park',
    authorName: 'Devon Park (Core Ledger Eng)',
    component: 'hsm-key-vault',
    jiraStatus: 'Ready for Sign-Off',
    lastModifiedAt: '2026-12-02T09:00:00.000Z',
    isDemoRecord: true,
    sops: [
      {
        id: 'CONF-FIN-208',
        title: 'SOP-FIN-208: PCI-DSS 4.0 Cryptographic Key Management Policy',
        spaceKey: 'RISK',
        version: 6,
        url: 'https://example.atlassian.net/wiki/spaces/RISK/pages/208',
        lastReviewedAt: '2026-12-02T12:00:00.000Z',
        reviewedBy: 'Samir Patel (Security Officer)',
        source: 'seeded-demo',
      },
    ],
    fmeaRisks: [
      {
        id: 'RISK-902-01',
        hazard: 'Transient Decryption Latency During Key Cutover',
        failureMode: 'Dual-key cache warm-up delay > 500ms',
        severity: 5,
        occurrence: 3,
        detection: 4, // RPN = 60 < 100
        mitigated: true,
        mitigationControl: 'Pre-warmed dual-envelope read path verified under 5k TPS load',
      },
    ],
    qaEvidence: [
      {
        id: 'QA-902-A',
        title: 'PCI-DSS HSM Key-Cutover Zero-Drop Load Test',
        artifactType: 'VERIFICATION_TEST',
        status: 'Verified',
        executedAt: '2026-12-02T13:00:00.000Z',
      },
    ],
    stakeholders: [
      {
        accountId: 'usr-samir-sec',
        displayName: 'Samir Patel',
        team: 'Payment Security (CISO Office)',
        role: 'SECURITY_OFFICER',
        relationship: 'HSM Policy Owner',
        hopDistance: 1,
        requiresAck: true,
        acknowledgedAt: '2026-12-02T13:30:00.000Z',
        source: 'seeded-demo',
      },
    ],
  };

  const fin903: ChangeRecord = {
    issueKey: 'FIN-903',
    summary: 'End-of-Day Nostro Ledger Zero-Discrepancy Reconciler v3.0',
    description: 'Adds deterministic penny-exact reconciliation assertions before GL close.',
    riskClass: 'Class III',
    regulationPack: ['SOX 404 ITGC', 'SOC2 CC8.1'],
    authorId: 'usr-devon-park',
    authorName: 'Devon Park (Core Ledger Eng)',
    component: 'gl-reconciliation',
    jiraStatus: 'Cleared for Release',
    lastModifiedAt: '2026-11-28T08:00:00.000Z',
    isDemoRecord: true,
    sops: [
      {
        id: 'CONF-FIN-312',
        title: 'SOP-FIN-312: General Ledger Close & SOX Reconciliation Standard',
        spaceKey: 'RISK',
        version: 7,
        url: 'https://example.atlassian.net/wiki/spaces/RISK/pages/312',
        lastReviewedAt: '2026-11-29T09:00:00.000Z',
        reviewedBy: 'Nadia Al-Mansoor (Chief Compliance Officer)',
        source: 'seeded-demo',
      },
    ],
    fmeaRisks: [
      {
        id: 'RISK-903-01',
        hazard: 'Silent Rounding Variance Across FX Sub-Ledgers',
        failureMode: 'Floating-point arithmetic drift on multi-currency batch',
        severity: 8,
        occurrence: 3,
        detection: 5, // RPN = 120
        mitigated: true,
        mitigationControl: '100% integer minor-unit BigInt accounting verified across 1M shadow rows',
      },
    ],
    qaEvidence: [
      {
        id: 'QA-903-A',
        title: '1M-Row Parallel Shadow Ledger Parity Audit',
        artifactType: 'VERIFICATION_TEST',
        status: 'Verified',
        executedAt: '2026-11-29T10:00:00.000Z',
      },
    ],
    stakeholders: [
      {
        accountId: 'usr-nadia-cco',
        displayName: 'Nadia Al-Mansoor',
        team: 'Financial Crime & Regulatory Compliance',
        role: 'REGULATORY_AFFAIRS',
        relationship: 'SOX 404 Control Owner',
        hopDistance: 1,
        requiresAck: true,
        acknowledgedAt: '2026-11-29T11:00:00.000Z',
        source: 'seeded-demo',
      },
    ],
  };

  let ledger: ESignatureBlock[] = [];
  const s1 = appendSignatureBlock(ledger, {
    change: fin903,
    signerId: 'usr-samir-sec',
    signerName: 'Samir Patel',
    signerRole: 'SECURITY_OFFICER',
    meaning: 'SOX 404 Security & Integrity Sign-Off',
    decision: 'APPROVED',
    rationale: 'Zero-discrepancy BigInt shadow audit verified across 1M ledger rows.',
    signedAt: '2026-11-29T12:00:00.000Z',
  });
  ledger = s1.ledger;

  const s2 = appendSignatureBlock(ledger, {
    change: fin903,
    signerId: 'usr-nadia-cco',
    signerName: 'Nadia Al-Mansoor',
    signerRole: 'REGULATORY_AFFAIRS',
    meaning: 'Chief Compliance Final Release Approval',
    decision: 'APPROVED',
    rationale: 'SOP-FIN-312 aligned and independent separation-of-duties verified.',
    signedAt: '2026-11-29T13:15:00.000Z',
  });
  ledger = s2.ledger;

  return {
    changes: {
      'FIN-901': fin901,
      'FIN-902': fin902,
      'FIN-903': fin903,
    },
    ledger,
  };
}

export function buildIndustryDataset(pack: IndustryPackId = 'medtech'): DemoDataset {
  switch (pack) {
    case 'aerospace':
      return buildAerospaceDataset();
    case 'fintech':
      return buildFinTechDataset();
    case 'medtech':
    default:
      return buildMedTechDemoDataset();
  }
}
