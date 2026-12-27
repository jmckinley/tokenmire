import { fetchWithRetry } from './http-retry.ts';
import type { RetryOptions } from './http-retry.ts';
import type {
  AgentAction,
  AlertFormat,
  AlertSeverity,
  AttackerSessionSummary,
  ClientFingerprint,
  DecoyCategory,
  TarpitConfig,
  TarpitEvent,
} from './types.ts';

interface InternalSession {
  ip: string;
  clusterKey: string;
  firstSeen: string;
  lastSeen: string;
  hitCount: number;
  labyrinthHits: number;
  credentialAttempts: number;
  canaryReplays: number;
  maxAiAgentScore: number;
  categories: Set<DecoyCategory>;
  totalBytesServed: number;
  totalTokensBurned: number;
  totalTimeTrappedMs: number;
  indicators: Set<string>;
  fingerprint?: ClientFingerprint;
  lastAlertAtMs: number;
  lastAlertSeverityRank: number;
}

const SEVERITY_RANK: Record<AlertSeverity, number> = {
  medium: 1,
  high: 2,
  critical: 3,
};

export function resolveAlertFormat(config: TarpitConfig): Exclude<AlertFormat, 'auto'> {
  if (config.alertFormat !== 'auto') return config.alertFormat;
  const url = (config.alertWebhookUrl ?? '').toLowerCase();
  if (url.includes('hooks.slack.com')) return 'slack';
  if (url.includes('discord.com/api/webhooks') || url.includes('discordapp.com/api/webhooks')) return 'discord';
  if (url.includes('events.pagerduty.com')) return 'pagerduty';
  return 'generic';
}

/** Agent actions that are critical on their own. A foreign-key probe is deliberately absent (high only). */
const AGENT_ACTION_REASONS: Partial<Record<AgentAction, string>> = {
  mcp_tool_call: 'mcp_tool_invoked_in_tarpit',
  llm_inference: 'llmjacking_inference_attempt',
  graphql_mutation: 'graphql_mutation_in_tarpit',
  oidc_token_request: 'credential_submission_in_tarpit',
};

/** Actions whose own trigger reason outranks the generic canary-replay reason. */
const CANARY_GATED_ACTIONS: ReadonlySet<AgentAction> = new Set<AgentAction>(['mcp_tool_call', 'llm_inference']);

export function classifySeverity(params: {
  category: DecoyCategory;
  artexIndicators: string[];
  isCredentialAttempt: boolean;
  canaryReplayCount: number;
  burstCount2s: number;
  sessionHitCount: number;
  sessionLabyrinthHits: number;
  agentAction?: AgentAction;
}): { severity: AlertSeverity; triggerReason: string } {
  const actionReason = params.agentAction ? AGENT_ACTION_REASONS[params.agentAction] : undefined;
  if (params.canaryReplayCount > 0) {
    // A tool call or inference attempt is only reachable with a canary credential, so the generic replay
    // reason would always shadow it. Name the action; the replay stays visible in the canary indicators.
    const specific = params.agentAction && CANARY_GATED_ACTIONS.has(params.agentAction) ? actionReason : undefined;
    return { severity: 'critical', triggerReason: specific ?? 'canary_asset_replayed_by_agent' };
  }
  if (actionReason) {
    return { severity: 'critical', triggerReason: actionReason };
  }
  if (params.isCredentialAttempt) {
    return { severity: 'critical', triggerReason: 'credential_submission_in_tarpit' };
  }
  if (params.artexIndicators.some((i) => !i.startsWith('behavior:'))) {
    return { severity: 'critical', triggerReason: 'known_aof_indicator_in_tarpit' };
  }
  // Key-checker farms probe LLM endpoints with other people's keys all day: high, never critical,
  // however many times the same client comes back
  if (params.agentAction === 'llm_foreign_key_probe') {
    return { severity: 'high', triggerReason: 'llm_foreign_key_probe' };
  }
  if (params.sessionHitCount >= 3 || params.sessionLabyrinthHits >= 2 || params.burstCount2s >= 3) {
    return { severity: 'critical', triggerReason: 'sustained_autonomous_agent_loop' };
  }
  if (params.category === 'labyrinth_hop') {
    return { severity: 'high', triggerReason: 'labyrinth_breadcrumb_followed' };
  }
  return { severity: 'medium', triggerReason: 'initial_decoy_hit' };
}

function sanitizeMarkdownInline(val: string): string {
  return val
    .replace(/[`\x00-\x1f\x7f]/g, ' ')
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .slice(0, 200);
}

export function formatAlertPayload(
  config: TarpitConfig,
  event: TarpitEvent,
): Record<string, unknown> {
  const format = resolveAlertFormat(config);
  const sevUpper = event.severity.toUpperCase();
  const safeIp = sanitizeMarkdownInline(event.ip);
  const safePath = sanitizeMarkdownInline(event.path);
  const headline = `[${sevUpper}] Attacker Trapped in TokenMire (${event.triggerReason})`;
  const indicatorsText = event.artexIndicators.length > 0 ? sanitizeMarkdownInline(event.artexIndicators.join(', ')) : 'none (decoy-path hit)';

  if (format === 'slack') {
    const emoji = event.severity === 'critical' ? ':rotating_light:' : event.severity === 'high' ? ':warning:' : ':shield:';
    return {
      text: `${emoji} ${headline} — IP ${safeIp} hit ${event.method} ${safePath}`,
      blocks: [
        {
          type: 'header',
          text: { type: 'plain_text', text: `${emoji} ${headline}`.slice(0, 150) },
        },
        {
          type: 'section',
          fields: [
            { type: 'mrkdwn', text: `*Attacker IP:*\n\`${safeIp}\`` },
            { type: 'mrkdwn', text: `*Category:*\n\`${event.category}\`` },
            { type: 'mrkdwn', text: `*Request:*\n\`${event.method} ${safePath}\`` },
            { type: 'mrkdwn', text: `*Session Hits / Hops:*\n${event.session.hitCount} hits (${event.session.labyrinthHits} labyrinth hops)` },
            { type: 'mrkdwn', text: `*Tokens / Time Burned:*\n~${event.session.totalTokensBurned} tokens / ~${Math.round(event.session.totalTimeTrappedMs / 1000)}s` },
            { type: 'mrkdwn', text: `*Indicators:*\n${indicatorsText}` },
          ],
        },
        {
          type: 'context',
          elements: [
            {
              type: 'mrkdwn',
              text: `High-signal decoy trap • Recommended action: inspect/block \`${safeIp}\` at your WAF or let it keep burning tokens.`,
            },
          ],
        },
      ],
    };
  }

  if (format === 'discord') {
    const color = event.severity === 'critical' ? 0xdc2626 : event.severity === 'high' ? 0xf59e0b : 0x2563eb;
    return {
      content: headline.slice(0, 2000),
      allowed_mentions: { parse: [] },
      embeds: [
        {
          title: headline,
          color,
          timestamp: event.timestamp,
          fields: [
            { name: 'Attacker IP', value: `\`${safeIp}\``, inline: true },
            { name: 'Category', value: `\`${event.category}\``, inline: true },
            { name: 'Request', value: `\`${event.method} ${safePath}\``, inline: false },
            { name: 'Session Depth', value: `${event.session.hitCount} hits / ${event.session.labyrinthHits} hops`, inline: true },
            { name: 'Burned', value: `~${event.session.totalTokensBurned} tokens / ~${Math.round(event.session.totalTimeTrappedMs / 1000)}s`, inline: true },
            { name: 'Indicators', value: indicatorsText, inline: false },
          ],
        },
      ],
    };
  }

  if (format === 'pagerduty') {
    return {
      routing_key: config.pagerDutyRoutingKey ?? '',
      event_action: 'trigger',
      dedup_key: `tokenmire:${event.ip}:${event.windowId}`,
      payload: {
        summary: `${headline}: ${event.ip} -> ${event.method} ${event.path}`.slice(0, 1024),
        severity: event.severity === 'critical' ? 'critical' : event.severity === 'high' ? 'error' : 'warning',
        source: 'tokenmire',
        timestamp: event.timestamp,
        custom_details: {
          ip: event.ip,
          path: event.path,
          category: event.category,
          indicators: event.artexIndicators,
          session: event.session,
        },
      },
    };
  }

  // Generic / SIEM JSON format
  return {
    schema: 'tokenmire.alert.v2',
    headline,
    severity: event.severity,
    triggerReason: event.triggerReason,
    event,
  };
}

/**
 * Bounded LRU session tracker + escalating alert dispatcher.
 * Prevents memory leaks on long-running Node servers and allows severity escalations
 * (medium -> high -> critical) to bypass cooldowns immediately.
 */
export class SessionAndAlertManager {
  private readonly sessions = new Map<string, InternalSession>();
  private readonly maxSessions: number;
  private readonly fetchFn: typeof fetch;
  private readonly retry: RetryOptions | undefined;
  private readonly maxAlertsPerMinute: number;
  private alertWindowMinute = 0;
  private alertsThisMinute = 0;

  constructor(options?: { maxSessions?: number; fetchFn?: typeof fetch; maxAlertsPerMinute?: number; retry?: RetryOptions }) {
    this.retry = options?.retry;
    this.maxSessions = options?.maxSessions ?? 2000;
    this.fetchFn = options?.fetchFn ?? fetch;
    this.maxAlertsPerMinute = options?.maxAlertsPerMinute ?? 30;
  }

  recordHit(params: {
    ip: string;
    nowIso: string;
    category: DecoyCategory;
    artexIndicators: string[];
    isCredentialAttempt: boolean;
    canaryReplayCount: number;
    aiAgentScore: number;
    burstCount2s: number;
    fingerprint?: ClientFingerprint;
    bytesServed: number;
    tokensBurned: number;
    dripMs: number;
    agentAction?: AgentAction;
    /** Fixed classification for hits that are unambiguous on their own (e.g. a planted canary firing). */
    classification?: { severity: AlertSeverity; triggerReason: string };
    /**
     * Treat `classification` as a floor rather than a pin: classifySeverity still runs, and wins when it is
     * strictly more severe (bursty / known-agent traffic on a job lure still escalates to critical).
     */
    classificationIsFloor?: boolean;
    /**
     * Passive traffic the client was told to repeat (async job polls): recorded, but never counted toward the
     * session hit count that drives the repeat-hit score bonus and the sustained-loop escalation.
     */
    passive?: boolean;
  }): { session: AttackerSessionSummary; severity: AlertSeverity; triggerReason: string } {
    const clusterKey = params.fingerprint?.ja4
      ? `ja4:${params.fingerprint.ja4}`
      : params.fingerprint?.asn
        ? `asn:${params.fingerprint.asn}`
        : `ip:${params.ip}`;

    let s = this.sessions.get(params.ip);
    if (!s) {
      if (this.sessions.size >= this.maxSessions) {
        const oldestKey = this.sessions.keys().next().value;
        if (oldestKey) this.sessions.delete(oldestKey);
      }
      s = {
        ip: params.ip,
        clusterKey,
        firstSeen: params.nowIso,
        lastSeen: params.nowIso,
        hitCount: 0,
        labyrinthHits: 0,
        credentialAttempts: 0,
        canaryReplays: 0,
        maxAiAgentScore: 0,
        categories: new Set(),
        totalBytesServed: 0,
        totalTokensBurned: 0,
        totalTimeTrappedMs: 0,
        indicators: new Set(),
        fingerprint: params.fingerprint,
        lastAlertAtMs: 0,
        lastAlertSeverityRank: 0,
      };
    } else {
      // Refresh LRU position
      this.sessions.delete(params.ip);
    }

    s.lastSeen = params.nowIso;
    // A brand-new session still counts its first (even passive) hit, so hitCount is never 0
    if (!params.passive || s.hitCount === 0) s.hitCount += 1;
    if (params.category === 'labyrinth_hop') s.labyrinthHits += 1;
    if (params.isCredentialAttempt) s.credentialAttempts += 1;
    s.canaryReplays += params.canaryReplayCount;
    s.maxAiAgentScore = Math.max(s.maxAiAgentScore, params.aiAgentScore);
    if (params.fingerprint) {
      const merged: ClientFingerprint = { ...(s.fingerprint ?? {}) };
      if (params.fingerprint.ja4) merged.ja4 = params.fingerprint.ja4;
      if (params.fingerprint.ja3) merged.ja3 = params.fingerprint.ja3;
      if (params.fingerprint.asn !== undefined) merged.asn = params.fingerprint.asn;
      if (params.fingerprint.asOrg) merged.asOrg = params.fingerprint.asOrg;
      if (params.fingerprint.country) merged.country = params.fingerprint.country;
      s.fingerprint = merged;
      // Preserve highest-specificity cluster key: ja4 > asn > ip
      if (merged.ja4) {
        s.clusterKey = `ja4:${merged.ja4}`;
      } else if (merged.asn !== undefined && !s.clusterKey.startsWith('ja4:')) {
        s.clusterKey = `asn:${merged.asn}`;
      }
    }
    s.categories.add(params.category);
    s.totalBytesServed += params.bytesServed;
    s.totalTokensBurned += params.tokensBurned;
    s.totalTimeTrappedMs += params.dripMs;
    for (const ind of params.artexIndicators) s.indicators.add(ind);

    this.sessions.set(params.ip, s);

    const pinned = params.classification && !params.classificationIsFloor ? params.classification : undefined;
    const floor = params.classificationIsFloor ? params.classification : undefined;
    const computed = pinned ?? classifySeverity({
      category: params.category,
      // Under a floor, the lure's own self-describing indicator (lure:*) is what the floor already encodes:
      // only real agent signals (UA / header indicators, replays, burst, sustained loop) may escalate past it
      artexIndicators: floor ? params.artexIndicators.filter((i) => !i.startsWith('lure:')) : params.artexIndicators,
      isCredentialAttempt: params.isCredentialAttempt,
      canaryReplayCount: params.canaryReplayCount,
      burstCount2s: params.burstCount2s,
      sessionHitCount: s.hitCount,
      sessionLabyrinthHits: s.labyrinthHits,
      agentAction: params.agentAction,
    });
    const { severity, triggerReason } =
      floor && SEVERITY_RANK[floor.severity] >= SEVERITY_RANK[computed.severity] ? floor : computed;

    const summary: AttackerSessionSummary = {
      ip: s.ip,
      clusterKey: s.clusterKey,
      firstSeen: s.firstSeen,
      lastSeen: s.lastSeen,
      hitCount: s.hitCount,
      labyrinthHits: s.labyrinthHits,
      credentialAttempts: s.credentialAttempts,
      canaryReplays: s.canaryReplays,
      maxAiAgentScore: s.maxAiAgentScore,
      categoriesVisited: [...s.categories],
      totalBytesServed: s.totalBytesServed,
      totalTokensBurned: s.totalTokensBurned,
      totalTimeTrappedMs: s.totalTimeTrappedMs,
      indicators: [...s.indicators],
      fingerprint: s.fingerprint,
    };

    return { session: summary, severity, triggerReason };
  }

  listSessions(): AttackerSessionSummary[] {
    const out: AttackerSessionSummary[] = [];
    for (const s of this.sessions.values()) {
      out.push({
        ip: s.ip,
        clusterKey: s.clusterKey,
        firstSeen: s.firstSeen,
        lastSeen: s.lastSeen,
        hitCount: s.hitCount,
        labyrinthHits: s.labyrinthHits,
        credentialAttempts: s.credentialAttempts,
        canaryReplays: s.canaryReplays,
        maxAiAgentScore: s.maxAiAgentScore,
        categoriesVisited: [...s.categories],
        totalBytesServed: s.totalBytesServed,
        totalTokensBurned: s.totalTokensBurned,
        totalTimeTrappedMs: s.totalTimeTrappedMs,
        indicators: [...s.indicators],
        fingerprint: s.fingerprint,
      });
    }
    return out.reverse(); // most recently active first
  }

  shouldDispatchAlert(config: TarpitConfig, event: TarpitEvent, nowMs = Date.now()): boolean {
    if (!config.alertWebhookUrl) return false;
    const s = this.sessions.get(event.ip);
    if (!s) return true;

    const newRank = SEVERITY_RANK[event.severity];
    const cooldownMs = Math.max(0, config.alertCooldownSec) * 1000;

    // Always allow immediate escalation to a higher severity (e.g. medium -> high -> critical)
    if (newRank > s.lastAlertSeverityRank) {
      return true;
    }

    return nowMs - s.lastAlertAtMs >= cooldownMs;
  }

  getNextHitCount(ip: string): number {
    return (this.sessions.get(ip)?.hitCount ?? 0) + 1;
  }

  async dispatchAlert(config: TarpitConfig, event: TarpitEvent, nowMs = Date.now()): Promise<boolean> {
    if (!this.shouldDispatchAlert(config, event, nowMs)) {
      return false;
    }

    const s = this.sessions.get(event.ip);
    // Global outbound webhook rate limit (prevents distributed-IP alert storms)
    const currentMin = Math.floor(nowMs / 60_000);
    if (currentMin !== this.alertWindowMinute) {
      this.alertWindowMinute = currentMin;
      this.alertsThisMinute = 0;
    }
    if (this.alertsThisMinute >= this.maxAlertsPerMinute) {
      return false;
    }
    this.alertsThisMinute += 1;

    const prevAlertAtMs = s?.lastAlertAtMs ?? 0;
    const prevAlertSeverityRank = s?.lastAlertSeverityRank ?? 0;
    const nextRank = Math.max(prevAlertSeverityRank, SEVERITY_RANK[event.severity]);
    if (s) {
      s.lastAlertAtMs = nowMs;
      s.lastAlertSeverityRank = nextRank;
    }

    const rollbackIfUnchanged = () => {
      if (s && s.lastAlertAtMs === nowMs && s.lastAlertSeverityRank === nextRank) {
        s.lastAlertAtMs = prevAlertAtMs;
        s.lastAlertSeverityRank = prevAlertSeverityRank;
      }
    };

    // One alert = one slot in the per-minute budget however many attempts it takes; the cooldown is rolled
    // back only after the final failure. Retries make delivery at-least-once (see http-retry.ts).
    const body = JSON.stringify(formatAlertPayload(config, event));
    const { ok } = await fetchWithRetry(
      this.fetchFn,
      config.alertWebhookUrl!,
      (signal) => ({ method: 'POST', headers: { 'Content-Type': 'application/json' }, signal, body }),
      this.retry,
    );
    if (!ok) rollbackIfUnchanged();
    return ok;
  }
}
