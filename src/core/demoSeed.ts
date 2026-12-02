import { appendSignatureBlock } from './ledger.ts';
import type { ChangeRecord, ESignatureBlock } from './types.ts';

export interface DemoDataset {
  changes: Record<string, ChangeRecord>;
  ledger: ESignatureBlock[];
}

/**
 * Deterministic FDA 21 CFR Part 11 / ISO 13485 MedTech Demo Dataset.
 * Gives judges 3 distinct, immediately testable states:
 *   - MED-401 (Class III): BLOCKED (stale SOP + RPN 180 unmitigated hazard + pending QA + unacked 2-hop Clinical Safety owner + 0 valid independent sigs)
 *   - MED-402 (Class II):  IN_REVIEW (all technical/SOP/FMEA/QA gates PASS; awaiting 1 independent Regulatory e-signature)
 *   - MED-403 (Class III): CLEARED (all 6 gates PASS; 2 independent QA + Regulatory SHA-256 hash-chained signatures)
 */
export function buildMedTechDemoDataset(): DemoDataset {
  const med401: ChangeRecord = {
    issueKey: 'MED-401',
    summary: 'Insulin-Pump Firmware v4.2: Increase Max Bolus Delivery Safety Limit',
    description:
      'Updates closed-loop insulin pump bolus ceiling from 15U to 22U and revises occlusion-backpressure alarm window in embedded dosing controller.',
    riskClass: 'Class III',
    regulationPack: ['FDA 21 CFR Part 11', 'ISO 13485', 'ISO 14971', 'IEC 62304 Class C'],
    authorId: 'usr-alex-chen',
    authorName: 'Dr. Alex Chen',
    component: 'firmware-bolus-controller',
    jiraStatus: 'In Review',
    lastModifiedAt: '2026-12-01T14:30:00.000Z',
    isDemoRecord: true,
    sops: [
      {
        id: 'CONF-SOP-118',
        title: 'SOP-118: Closed-Loop Bolus Dosing Safety Limits',
        spaceKey: 'QMS',
        version: 6,
        url: 'https://example.atlassian.net/wiki/spaces/QMS/pages/118',
        lastReviewedAt: '2026-11-18T09:00:00.000Z', // STALE: predates 2026-12-01 change update
        reviewedBy: 'Elena Rostova (Regulatory Affairs)',
        source: 'seeded-demo',
      },
      {
        id: 'CONF-SOP-204',
        title: 'SOP-204: Firmware Verification & Traceability Matrix',
        spaceKey: 'QMS',
        version: 4,
        url: 'https://example.atlassian.net/wiki/spaces/QMS/pages/204',
        lastReviewedAt: '2026-12-01T16:00:00.000Z', // Fresh
        reviewedBy: 'Marcus Vance (QA Lead)',
        source: 'seeded-demo',
      },
    ],
    fmeaRisks: [
      {
        id: 'FMEA-01',
        hazard: 'Unintended Over-Bolus Hypoglycemia',
        failureMode: 'Stale ADC pressure sample bypasses software dose clamp during rapid bolus',
        severity: 9,
        occurrence: 4,
        detection: 5, // RPN = 180 >= 100
        mitigated: false,
        mitigationControl: '',
      },
      {
        id: 'FMEA-02',
        hazard: 'Delayed Occlusion Alarm Notification',
        failureMode: 'BLE packet retry queue delays audible alarm > 45s',
        severity: 6,
        occurrence: 3,
        detection: 4, // RPN = 72 < 100
        mitigated: true,
        mitigationControl: 'Hardware watchdog buzzer triggers independently at 30s threshold',
      },
    ],
    qaEvidence: [
      {
        id: 'QA-401-A',
        title: 'Bench Dosing Accuracy Protocol (IEC 60601-2-24)',
        artifactType: 'BENCH_TEST',
        status: 'Verified',
        executedAt: '2026-12-01T18:00:00.000Z',
      },
      {
        id: 'QA-401-B',
        title: 'Fault-Injection Over-Bolus Clamp Regression Suite',
        artifactType: 'VERIFICATION_TEST',
        status: 'Pending',
      },
    ],
    stakeholders: [
      {
        accountId: 'usr-marcus-vance',
        displayName: 'Marcus Vance',
        team: 'Quality Assurance',
        role: 'QA_LEAD',
        relationship: 'Owns SOP-204 & QA Verification',
        hopDistance: 1,
        requiresAck: true,
        acknowledgedAt: '2026-12-01T17:15:00.000Z',
        source: 'seeded-demo',
      },
      {
        accountId: 'usr-priya-nair',
        displayName: 'Dr. Priya Nair',
        team: 'Clinical Safety & Post-Market Surveillance',
        role: 'CLINICAL_SAFETY',
        relationship: '2-hop owner of SOP-118 Clinical Hazard File via Teamwork Graph',
        hopDistance: 2,
        requiresAck: true,
        source: 'seeded-demo',
      },
      {
        accountId: 'usr-elena-rostova',
        displayName: 'Elena Rostova',
        team: 'Regulatory Affairs',
        role: 'REGULATORY_AFFAIRS',
        relationship: '3-hop FDA 510(k) Submission Owner via Teamwork Graph',
        hopDistance: 3,
        requiresAck: true,
        source: 'seeded-demo',
      },
    ],
  };

  const med402: ChangeRecord = {
    issueKey: 'MED-402',
    summary: 'BLE Telemetry Stack: Upgrade Pairing Cipher to AES-256-GCM',
    description:
      'Replaces legacy AES-128-CCM telemetry frame encryption with AES-256-GCM and enforces ECDH P-256 key rotation every 24 hours.',
    riskClass: 'Class II',
    regulationPack: ['FDA 21 CFR Part 11', 'FDA Premarket Cybersecurity', 'SOC2 Type II'],
    authorId: 'usr-samir-patel',
    authorName: 'Samir Patel',
    component: 'ble-telemetry-crypto',
    jiraStatus: 'Awaiting Regulatory Sign-Off',
    lastModifiedAt: '2026-11-30T10:00:00.000Z',
    isDemoRecord: true,
    sops: [
      {
        id: 'CONF-SOP-312',
        title: 'SOP-312: Medical Device Wireless Cryptography Controls',
        spaceKey: 'SEC',
        version: 3,
        url: 'https://example.atlassian.net/wiki/spaces/SEC/pages/312',
        lastReviewedAt: '2026-12-01T11:00:00.000Z',
        reviewedBy: 'Hannah Kim (Security Officer)',
        source: 'seeded-demo',
      },
    ],
    fmeaRisks: [
      {
        id: 'FMEA-11',
        hazard: 'Telemetry Replay / Spoofing Attack',
        failureMode: 'Nonce reuse during rapid reconnect cycle',
        severity: 8,
        occurrence: 3,
        detection: 5, // RPN = 120 >= 100 (mitigated!)
        mitigated: true,
        mitigationControl: 'Monotonic 64-bit hardware counter persisted in secure flash + session rekey',
      },
    ],
    qaEvidence: [
      {
        id: 'QA-402-A',
        title: 'External BLE Penetration Test & Fuzzing Report',
        artifactType: 'PEN_TEST',
        status: 'Verified',
        executedAt: '2026-12-01T12:00:00.000Z',
      },
    ],
    stakeholders: [
      {
        accountId: 'usr-hannah-kim',
        displayName: 'Hannah Kim',
        team: 'Product Security',
        role: 'SECURITY_OFFICER',
        relationship: '2-hop owner of SOP-312 Cryptography Standard',
        hopDistance: 2,
        requiresAck: true,
        acknowledgedAt: '2026-12-01T12:30:00.000Z',
        source: 'seeded-demo',
      },
    ],
  };

  const med403: ChangeRecord = {
    issueKey: 'MED-403',
    summary: 'Battery Voltage ADC Calibration Table v2.1 (Low-Temp Drift Fix)',
    description:
      'Refines lithium cell discharge compensation curve between 0°C and 10°C to eliminate premature low-battery false alerts.',
    riskClass: 'Class III',
    regulationPack: ['FDA 21 CFR Part 11', 'ISO 13485', 'ISO 14971'],
    authorId: 'usr-alex-chen',
    authorName: 'Dr. Alex Chen',
    component: 'power-management-adc',
    jiraStatus: 'Ready for Production',
    lastModifiedAt: '2026-11-28T08:00:00.000Z',
    isDemoRecord: true,
    sops: [
      {
        id: 'CONF-SOP-089',
        title: 'SOP-089: Power Subsystem Calibration & Environmental Qualification',
        spaceKey: 'QMS',
        version: 5,
        url: 'https://example.atlassian.net/wiki/spaces/QMS/pages/89',
        lastReviewedAt: '2026-11-29T15:00:00.000Z',
        reviewedBy: 'Marcus Vance (QA Lead)',
        source: 'seeded-demo',
      },
    ],
    fmeaRisks: [
      {
        id: 'FMEA-21',
        hazard: 'Unannounced Power Loss During Infusion',
        failureMode: 'Overestimated remaining capacity at 2°C ambient temperature',
        severity: 8,
        occurrence: 3,
        detection: 5, // RPN = 120, mitigated
        mitigated: true,
        mitigationControl: 'Dual-slope thermal lookup table + independent hardware brownout comparator',
      },
    ],
    qaEvidence: [
      {
        id: 'QA-403-A',
        title: 'Environmental Chamber Thermal Discharge Verification (-5°C to 45°C)',
        artifactType: 'VERIFICATION_TEST',
        status: 'Verified',
        executedAt: '2026-11-29T18:00:00.000Z',
      },
    ],
    stakeholders: [
      {
        accountId: 'usr-marcus-vance',
        displayName: 'Marcus Vance',
        team: 'Quality Assurance',
        role: 'QA_LEAD',
        relationship: '1-hop QA Lead',
        hopDistance: 1,
        requiresAck: true,
        acknowledgedAt: '2026-11-29T19:00:00.000Z',
        source: 'seeded-demo',
      },
      {
        accountId: 'usr-elena-rostova',
        displayName: 'Elena Rostova',
        team: 'Regulatory Affairs',
        role: 'REGULATORY_AFFAIRS',
        relationship: '2-hop Regulatory Submission Owner',
        hopDistance: 2,
        requiresAck: true,
        acknowledgedAt: '2026-11-30T09:00:00.000Z',
        source: 'seeded-demo',
      },
    ],
  };

  let ledger: ESignatureBlock[] = [];
  const sig1 = appendSignatureBlock(ledger, {
    change: med403,
    signerId: 'usr-marcus-vance',
    signerName: 'Marcus Vance',
    signerRole: 'QA_LEAD',
    meaning: 'Quality Assurance Release Verification (21 CFR 11.50)',
    decision: 'APPROVED',
    rationale: 'Verified thermal chamber ADC accuracy within ±0.8% across 500 cycles.',
    signedAt: '2026-11-30T10:15:00.000Z',
  });
  if (sig1.ok) ledger = sig1.ledger;

  const sig2 = appendSignatureBlock(ledger, {
    change: med403,
    signerId: 'usr-elena-rostova',
    signerName: 'Elena Rostova',
    signerRole: 'REGULATORY_AFFAIRS',
    meaning: 'Regulatory Affairs Final Design-History Approval (21 CFR 11.50)',
    decision: 'APPROVED',
    rationale: 'SOP-089 v5 updated and FMEA-21 residual risk acceptable per ISO 14971.',
    signedAt: '2026-11-30T14:40:00.000Z',
  });
  if (sig2.ok) ledger = sig2.ledger;

  return {
    changes: {
      [med401.issueKey]: med401,
      [med402.issueKey]: med402,
      [med403.issueKey]: med403,
    },
    ledger,
  };
}
