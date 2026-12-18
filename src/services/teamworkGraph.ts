import api, { route } from '@forge/api';
import { isValidIssueKey, toIsoUtc } from '../core/authoring';
import { extractJiraDescriptionText } from '../core/ledger';
import type {
  BlastRadiusReport,
  ChangeRecord,
  LinkedSop,
  StakeholderNode,
} from '../core/types';

const TEAMWORK_GRAPH_ISSUE_NEIGHBORS_QUERY = `
  query TraceVaultIssueBlastRadius($issueAri: ID!) {
    graphStore {
      jiraIssueHasLinkedConfluencePage(id: $issueAri, first: 10) {
        edges {
          node {
            id
            title
            webUrl
            lastUpdatedAt
            owner {
              accountId
              name
            }
          }
        }
      }
      jiraIssueHasRelatedUsers(id: $issueAri, first: 15) {
        edges {
          node {
            accountId
            name
          }
        }
      }
    }
  }
`;

export interface LiveEnrichmentResult {
  change: ChangeRecord | null;
  graphSource: BlastRadiusReport['graphSource'];
  liveJiraFound: boolean;
  liveGraphEdgesFound: number;
  notFound?: boolean;
}

interface JiraIssueResponse {
  id?: string;
  key?: string;
  fields?: {
    summary?: string;
    description?: unknown;
    updated?: string;
    status?: { name?: string };
    priority?: { name?: string };
    creator?: { accountId?: string; displayName?: string };
    reporter?: { accountId?: string; displayName?: string };
    assignee?: { accountId?: string; displayName?: string } | null;
    components?: Array<{ name?: string }>;
    labels?: string[];
    issuelinks?: Array<{
      type?: { name?: string };
      inwardIssue?: { key?: string; fields?: { summary?: string; status?: { name?: string } } };
      outwardIssue?: { key?: string; fields?: { summary?: string; status?: { name?: string } } };
    }>;
  };
}

interface JiraRemoteLink {
  id?: number;
  object?: {
    url?: string;
    title?: string;
  };
}

function inferRiskClass(labels: string[] = [], priority = ''): ChangeRecord['riskClass'] {
  const joined = `${labels.join(' ')} ${priority}`.toLowerCase();
  if (joined.includes('class-iii') || joined.includes('class3') || joined.includes('highest') || joined.includes('critical')) {
    return 'Class III';
  }
  if (joined.includes('class-ii') || joined.includes('class2') || joined.includes('high')) {
    return 'Class II';
  }
  return 'Class II';
}

function extractConfluencePageId(url: string): string | null {
  const match = url.match(/\/pages\/(\d+)/);
  return match ? match[1] : null;
}

/**
 * Queries Atlassian Teamwork Graph via `api.asUser().requestTeamworkGraph(...)`
 * when available in the current Forge runtime, with graceful degradation if the
 * tenant has not populated graph edges yet or runs in an app-triggered context.
 */
async function queryTeamworkGraph(issueAri: string): Promise<{
  sops: LinkedSop[];
  stakeholders: StakeholderNode[];
  edgeCount: number;
}> {
  const sops: LinkedSop[] = [];
  const stakeholders: StakeholderNode[] = [];
  let edgeCount = 0;

  try {
    const userApi = api.asUser() as unknown as {
      requestTeamworkGraph?: (
        query: string,
        variables?: Record<string, unknown>
      ) => Promise<{ ok: boolean; json: () => Promise<Record<string, unknown>> }>;
    };

    if (typeof userApi.requestTeamworkGraph !== 'function') {
      return { sops, stakeholders, edgeCount };
    }

    const res = await userApi.requestTeamworkGraph(TEAMWORK_GRAPH_ISSUE_NEIGHBORS_QUERY, {
      issueAri,
    });
    if (!res || !res.ok) {
      return { sops, stakeholders, edgeCount };
    }

    const body = (await res.json()) as {
      errors?: unknown[];
      data?: {
        graphStore?: {
          jiraIssueHasLinkedConfluencePage?: {
            edges?: Array<{
              node?: {
                id?: string;
                title?: string;
                webUrl?: string;
                lastUpdatedAt?: string;
                owner?: { accountId?: string; name?: string };
              };
            }>;
          };
          jiraIssueHasRelatedUsers?: {
            edges?: Array<{
              node?: { accountId?: string; name?: string };
            }>;
          };
        };
      };
    };

    if (Array.isArray(body?.errors) && body.errors.length > 0 && !body.data?.graphStore) {
      return { sops, stakeholders, edgeCount };
    }

    const pageEdges = body?.data?.graphStore?.jiraIssueHasLinkedConfluencePage?.edges ?? [];
    for (const edge of pageEdges) {
      const node = edge.node;
      if (!node?.id) continue;
      edgeCount++;
      const normalizedSopId = node.id.startsWith('CONF-') ? node.id : `CONF-${node.id}`;
      sops.push({
        id: normalizedSopId,
        title: node.title ?? `Confluence SOP ${node.id}`,
        spaceKey: 'QMS',
        version: 1,
        url: node.webUrl ?? '',
        lastReviewedAt: node.lastUpdatedAt ?? '2026-01-01T00:00:00.000Z',
        reviewedBy: node.owner?.name ?? 'Confluence Page Owner',
        source: 'confluence-live',
      });
      if (node.owner?.accountId) {
        edgeCount++;
        stakeholders.push({
          accountId: node.owner.accountId,
          displayName: node.owner.name ?? 'SOP Owner',
          team: 'Document Control (Teamwork Graph)',
          role: 'REGULATORY_AFFAIRS',
          relationship: `2-hop owner of linked SOP "${node.title ?? node.id}" via Teamwork Graph`,
          hopDistance: 2,
          requiresAck: true,
          source: 'teamwork-graph',
        });
      }
    }

    const userEdges = body?.data?.graphStore?.jiraIssueHasRelatedUsers?.edges ?? [];
    for (const edge of userEdges) {
      const u = edge.node;
      if (!u?.accountId) continue;
      edgeCount++;
      if (!stakeholders.some((s) => s.accountId === u.accountId)) {
        stakeholders.push({
          accountId: u.accountId,
          displayName: u.name ?? u.accountId,
          team: 'Cross-Functional Team (Teamwork Graph)',
          role: 'QA_LEAD',
          relationship: 'Related contributor discovered via Teamwork Graph',
          hopDistance: 2,
          requiresAck: false,
          source: 'teamwork-graph',
        });
      }
    }
  } catch {
    // Graceful fallback when running outside user context or when graph preview edges are empty.
  }

  return { sops, stakeholders, edgeCount };
}

/**
 * Fetches live Jira issue metadata + Confluence remote links + Teamwork Graph neighbors,
 * merging them deterministically with any existing KVS record or building a fresh regulated record.
 */
export async function hydrateChangeFromAtlassian(
  issueKey: string,
  existingRecord: ChangeRecord | null,
  cloudId?: string
): Promise<LiveEnrichmentResult> {
  const key = issueKey.trim().toUpperCase();
  if (!isValidIssueKey(key) && !existingRecord) {
    return {
      change: null,
      graphSource: 'seeded-demo',
      liveJiraFound: false,
      liveGraphEdgesFound: 0,
      notFound: true,
    };
  }

  let liveJira: JiraIssueResponse | null = null;
  let remoteLinks: JiraRemoteLink[] = [];

  const fetchJiraWithFallback = async (
    targetRoute: ReturnType<typeof route>
  ): Promise<{ ok: boolean; status: number; json: () => Promise<unknown> } | null> => {
    try {
      const userRes = await api.asUser().requestJira(targetRoute);
      if (userRes.ok) return userRes;
      if (userRes.status !== 401 && userRes.status !== 403) return userRes;
    } catch {
      // Fallback to asApp() in background / non-user Rovo/MCP contexts
    }
    try {
      return await api.asApp().requestJira(targetRoute);
    } catch {
      return null;
    }
  };

  try {
    const issueRes = await fetchJiraWithFallback(
      route`/rest/api/3/issue/${key}?fields=summary,description,updated,status,priority,creator,reporter,assignee,components,labels,issuelinks`
    );
    if (issueRes?.ok) {
      liveJira = (await issueRes.json()) as JiraIssueResponse;
    }

    if (liveJira) {
      const linksRes = await fetchJiraWithFallback(
        route`/rest/api/3/issue/${key}/remotelink`
      );
      if (linksRes?.ok) {
        remoteLinks = (await linksRes.json()) as JiraRemoteLink[];
      }
    }
  } catch {
    // Demo keys (MED-401..403) or offline unit tests won't exist on every Jira site.
  }

  const fetchConfluenceWithFallback = async (
    targetRoute: ReturnType<typeof route>
  ): Promise<{ ok: boolean; status: number; json: () => Promise<unknown> } | null> => {
    try {
      const userRes = await api.asUser().requestConfluence(targetRoute);
      if (userRes.ok) return userRes;
      if (userRes.status !== 401 && userRes.status !== 403) return userRes;
    } catch {
      // Fallback to asApp() in background / non-user Rovo/MCP contexts
    }
    try {
      return await api.asApp().requestConfluence(targetRoute);
    } catch {
      return null;
    }
  };

  // Enrich Confluence pages linked via Jira Remote Links
  const liveSops: LinkedSop[] = [];
  for (const link of remoteLinks) {
    const url = link.object?.url ?? '';
    const pageId = extractConfluencePageId(url);
    if (!pageId) continue;
    try {
      const pageRes = await fetchConfluenceWithFallback(route`/wiki/api/v2/pages/${pageId}`);
      if (pageRes?.ok) {
        const page = (await pageRes.json()) as {
          id?: string;
          title?: string;
          version?: { number?: number; createdAt?: string; authorId?: string };
        };
        liveSops.push({
          id: `CONF-${page.id ?? pageId}`,
          title: page.title ?? link.object?.title ?? `Confluence SOP ${pageId}`,
          spaceKey: 'CONFLUENCE',
          version: page.version?.number ?? 1,
          url,
          lastReviewedAt: page.version?.createdAt ?? new Date(0).toISOString(),
          reviewedBy: page.version?.authorId ?? 'Confluence Author',
          source: 'confluence-live',
        });
      }
    } catch {
      // Ignore inaccessible Confluence links
    }
  }

  // Query Teamwork Graph if we have a real Jira issue ID + cloudId
  let graphEdges = 0;
  let graphSops: LinkedSop[] = [];
  let graphStakeholders: StakeholderNode[] = [];
  if (liveJira?.id && cloudId) {
    const issueAri = `ari:cloud:jira:${cloudId}:issue/${liveJira.id}`;
    const graphResult = await queryTeamworkGraph(issueAri);
    graphEdges = graphResult.edgeCount;
    graphSops = graphResult.sops;
    graphStakeholders = graphResult.stakeholders;
  }

  if (!liveJira && existingRecord) {
    return {
      change: existingRecord,
      graphSource: existingRecord.isDemoRecord ? 'seeded-demo' : 'hybrid-graph-kvs',
      liveJiraFound: false,
      liveGraphEdgesFound: 0,
    };
  }

  if (!liveJira && !existingRecord) {
    return {
      change: null,
      graphSource: 'seeded-demo',
      liveJiraFound: false,
      liveGraphEdgesFound: 0,
      notFound: true,
    };
  }

  const fields = liveJira?.fields;
  const authorId =
    existingRecord?.authorId ??
    fields?.creator?.accountId ??
    fields?.reporter?.accountId ??
    'unknown-author';
  const authorName =
    existingRecord?.authorName ??
    fields?.creator?.displayName ??
    fields?.reporter?.displayName ??
    'Jira Issue Author';

  const mergedSops = dedupeById([
    ...(existingRecord?.sops ?? []),
    ...liveSops,
    ...graphSops,
  ]);

  const mergedStakeholders = dedupeStakeholders([
    ...(existingRecord?.stakeholders ?? []),
    ...graphStakeholders,
  ]);

  // Also synthesize QA evidence from linked Jira issues when none stored yet
  const linkedQa = (fields?.issuelinks ?? [])
    .map((l) => l.outwardIssue ?? l.inwardIssue)
    .filter((i): i is NonNullable<typeof i> => Boolean(i?.key))
    .map((linked) => ({
      id: linked.key!,
      title: linked.fields?.summary ?? `Linked Verification ${linked.key}`,
      artifactType: 'VERIFICATION_TEST' as const,
      status:
        linked.fields?.status?.name === 'Done' || linked.fields?.status?.name === 'Verified'
          ? ('Verified' as const)
          : ('Pending' as const),
    }));

  const mergedQa =
    existingRecord?.qaEvidence && existingRecord.qaEvidence.length > 0
      ? existingRecord.qaEvidence
      : linkedQa;

  const nextSummary = fields?.summary ?? existingRecord?.summary ?? `Regulated Change ${key}`;
  const extractedDesc = extractJiraDescriptionText(fields?.description);
  const nextDescription =
    extractedDesc !== undefined
      ? extractedDesc
      : existingRecord?.description ?? 'Tracked via TraceVault Regulatory Change-Control.';
  const nextComponent =
    fields?.components?.[0]?.name ?? existingRecord?.component ?? 'regulated-core';

  // Only advance lastModifiedAt on an already-tracked live record when substantive regulated
  // content (summary, description, component) actually changed — pure status transitions
  // (e.g. moving CLEARED -> Done) or comments must NOT revoke valid approval signatures!
  const substantiveChanged =
    !existingRecord ||
    nextSummary !== existingRecord.summary ||
    nextDescription !== existingRecord.description ||
    nextComponent !== existingRecord.component;

  const baseRecord: ChangeRecord = {
    issueKey: key,
    summary: nextSummary,
    description: nextDescription,
    riskClass:
      existingRecord?.riskClass ??
      inferRiskClass(fields?.labels, fields?.priority?.name),
    regulationPack: existingRecord?.regulationPack ?? [
      'FDA 21 CFR Part 11',
      'ISO 13485',
      'SOC2 CC8.1',
    ],
    authorId,
    authorName,
    component: nextComponent,
    jiraStatus: fields?.status?.name ?? existingRecord?.jiraStatus ?? 'In Review',
    lastModifiedAt: substantiveChanged
      ? toIsoUtc(fields?.updated, existingRecord?.lastModifiedAt)
      : toIsoUtc(existingRecord.lastModifiedAt),
    sops: mergedSops,
    fmeaRisks: existingRecord?.fmeaRisks ?? [
      {
        id: `FMEA-${key}-01`,
        hazard: 'Unverified Production Configuration Drift',
        failureMode: 'Change promoted without documented risk & SOP review',
        severity: 7,
        occurrence: 4,
        detection: 4, // RPN = 112 >= 100
        mitigated: false,
        mitigationControl: '',
      },
    ],
    qaEvidence: mergedQa,
    stakeholders: mergedStakeholders,
    isDemoRecord: existingRecord?.isDemoRecord ?? false,
  };

  const graphSource: BlastRadiusReport['graphSource'] =
    graphEdges > 0
      ? 'teamwork-graph-live'
      : liveJira
        ? 'hybrid-graph-kvs'
        : 'seeded-demo';

  return {
    change: baseRecord,
    graphSource,
    liveJiraFound: Boolean(liveJira),
    liveGraphEdgesFound: graphEdges,
  };
}

function dedupeById(items: LinkedSop[]): LinkedSop[] {
  const map = new Map<string, LinkedSop>();
  for (const item of items) {
    const prev = map.get(item.id);
    if (!prev) {
      map.set(item.id, item);
      continue;
    }
    const prevTs = Date.parse(prev.lastReviewedAt) || 0;
    const nextTs = Date.parse(item.lastReviewedAt) || 0;
    map.set(item.id, {
      ...prev,
      ...item,
      version: Math.max(prev.version, item.version),
      lastReviewedAt: prevTs >= nextTs ? prev.lastReviewedAt : item.lastReviewedAt,
      reviewedBy: prevTs >= nextTs ? prev.reviewedBy : item.reviewedBy,
    });
  }
  return Array.from(map.values());
}

function dedupeStakeholders(items: StakeholderNode[]): StakeholderNode[] {
  const map = new Map<string, StakeholderNode>();
  for (const item of items) {
    const prev = map.get(item.accountId);
    if (!prev) {
      map.set(item.accountId, item);
      continue;
    }
    // Never wipe an existing acknowledgment timestamp when Teamwork Graph re-hydrates the same owner.
    map.set(item.accountId, {
      ...prev,
      ...item,
      requiresAck: prev.requiresAck || item.requiresAck,
      acknowledgedAt: prev.acknowledgedAt ?? item.acknowledgedAt,
    });
  }
  return Array.from(map.values());
}
