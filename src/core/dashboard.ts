import {
  formatCanaryFeed,
  formatCefFeed,
  formatCrowdSecDecisions,
  formatEcsNdjson,
  formatIocBlocklist,
  parseIocQuery,
  formatNdjson,
  formatOcsfNdjson,
  formatStixBundle,
} from './siem.ts';
import type { KvHealthSnapshot } from './kv-canary-store.ts';
import type { AlertSeverity, AttackerSessionSummary, CanaryArtifact, TarpitConfig, TarpitEvent } from './types.ts';

/**
 * Read-only telemetry the admin/SIEM handlers render from. TelemetryStore (this isolate) satisfies it
 * structurally; state-sync.ts builds one over a global TARPIT_DO snapshot.
 */
export interface TelemetryView {
  getTotals(): {
    totalHits: number;
    totalTokensBurned: number;
    totalTimeTrappedMs: number;
    totalCritical: number;
    bufferedEvents: number;
  };
  getEvents(sinceIso?: string, limit?: number): TarpitEvent[];
  getMaxSeverityMap(): ReadonlyMap<string, AlertSeverity>;
}

/**
 * Constant-time token equality (fixed-length padded comparison so length doesn't short-circuit).
 */
function safeTokenEqual(a: string, b: string): boolean {
  const maxLen = Math.max(a.length, b.length, 32);
  let diff = a.length ^ b.length;
  for (let i = 0; i < maxLen; i++) {
    const ca = i < a.length ? a.charCodeAt(i) : 0;
    const cb = i < b.length ? b.charCodeAt(i) : 0;
    diff |= ca ^ cb;
  }
  return diff === 0;
}

export function normalizeAdminPrefix(rawPrefix?: string): string {
  const trimmed = (rawPrefix ?? '').trim().replace(/\/+$/, '');
  if (!trimmed || trimmed === '/') return '/_tarpit';
  return trimmed.startsWith('/') ? trimmed : `/${trimmed}`;
}

function escapeHtmlAttr(s: string): string {
  return s.replace(/[&<>"']/g, (c) => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]!));
}

function extractCookieToken(request: Request): string {
  const cookie = request.headers.get('cookie') ?? '';
  const match = cookie.match(/(?:^|;\s*)tm_auth=([^;]+)/);
  if (!match) return '';
  try {
    return decodeURIComponent(match[1]!.trim());
  } catch {
    return '';
  }
}

/**
 * Whether the dashboard token is accepted as `?token=`. An explicit dashboardAllowQueryToken wins; undefined
 * (programmatic configs) resolves by the same rule as the env default: off under strict, on under permissive.
 */
export function resolveDashboardAllowQueryToken(config: Pick<TarpitConfig, 'dashboardAllowQueryToken' | 'authGateMode'>): boolean {
  return config.dashboardAllowQueryToken ?? (config.authGateMode ?? 'permissive') !== 'strict';
}

function extractBearerToken(request: Request): string {
  const bearerMatch = (request.headers.get('authorization') ?? '').match(/^Bearer\s+(.+)$/i);
  return bearerMatch ? bearerMatch[1]!.trim() : '';
}

function isAuthorized(request: Request, url: URL, expectedToken: string | undefined, allowQueryToken: boolean): boolean {
  if (!expectedToken || expectedToken.length === 0) return false;
  const bearer = extractBearerToken(request);
  if (bearer && safeTokenEqual(bearer, expectedToken)) return true;

  const cookieToken = extractCookieToken(request);
  if (cookieToken && safeTokenEqual(cookieToken, expectedToken)) return true;

  // With query tokens off the parameter is never read or compared: ?token=<correct> is exactly as
  // unauthenticated as ?token=guess (no timing oracle, no cookie, no Durable Object round trip).
  if (allowQueryToken) {
    const queryToken = url.searchParams.get('token') ?? '';
    if (queryToken && safeTokenEqual(queryToken, expectedToken)) return true;
  }

  return false;
}

function authCookie(token: string, prefix: string, url: URL): string {
  const secureFlag = url.protocol === 'https:' ? '; Secure' : '';
  return `tm_auth=${encodeURIComponent(token)}; Path=${prefix}; HttpOnly; SameSite=Strict; Max-Age=28800${secureFlag}`;
}

function generateNonce(): string {
  const buf = new Uint8Array(16);
  crypto.getRandomValues(buf);
  return Array.from(buf, (b) => b.toString(16).padStart(2, '0')).join('');
}

function renderDashboardHtml(prefix: string, tokenQuery: string, nonce: string): string {
  const safePrefix = escapeHtmlAttr(prefix);
  const qs = tokenQuery ? `?token=${encodeURIComponent(tokenQuery)}` : '';
  const statsJson = JSON.stringify(`${prefix}/api/stats${qs}`).replace(/</g, '\\u003c');
  return `<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8" />
  <meta name="viewport" content="width=device-width,initial-scale=1" />
  <title>TokenMire — Live Telemetry & SIEM Feed</title>
  <style>
    :root { --bg:#0b1120; --card:#111827; --border:#1f2937; --text:#f3f4f6; --muted:#9ca3af; --blue:#3b82f6; --amber:#f59e0b; --red:#ef4444; --green:#10b981; }
    * { box-sizing: border-box; }
    body { margin:0; font-family: ui-sans-serif, system-ui, -apple-system, sans-serif; background:var(--bg); color:var(--text); padding:24px; }
    .wrap { max-width:1200px; margin:0 auto; }
    header { display:flex; justify-content:space-between; align-items:center; margin-bottom:20px; flex-wrap:wrap; gap:12px; }
    h1 { margin:0; font-size:1.4rem; display:flex; align-items:center; gap:10px; }
    .dot { width:10px; height:10px; border-radius:50%; background:var(--green); display:inline-block; box-shadow:0 0 8px var(--green); }
    .grid { display:grid; grid-template-columns:repeat(auto-fit, minmax(190px, 1fr)); gap:14px; margin-bottom:20px; }
    .card { background:var(--card); border:1px solid var(--border); border-radius:10px; padding:16px; }
    .kpi-label { color:var(--muted); font-size:0.8rem; text-transform:uppercase; letter-spacing:.05em; }
    .kpi-val { font-size:1.8rem; font-weight:700; margin-top:6px; }
    .feeds { display:flex; flex-wrap:wrap; gap:8px; margin-bottom:20px; }
    .feed-link { background:#1e293b; color:#93c5fd; text-decoration:none; padding:6px 12px; border-radius:6px; font-size:0.82rem; font-family:monospace; border:1px solid #334155; }
    .feed-link:hover { background:#334155; }
    h2 { font-size:1rem; margin:0 0 12px; color:#e5e7eb; }
    table { width:100%; border-collapse:collapse; font-size:0.85rem; }
    th, td { text-align:left; padding:10px 8px; border-bottom:1px solid var(--border); }
    th { color:var(--muted); font-weight:600; font-size:0.75rem; text-transform:uppercase; }
    code { font-family:ui-monospace, SFMono-Regular, monospace; font-size:0.82rem; color:#93c5fd; }
    .badge { padding:2px 8px; border-radius:999px; font-size:0.72rem; font-weight:700; text-transform:uppercase; }
    .sev-critical { background:rgba(239,68,68,.2); color:#fca5a5; border:1px solid rgba(239,68,68,.4); }
    .sev-high { background:rgba(245,158,11,.2); color:#fcd34d; border:1px solid rgba(245,158,11,.4); }
    .sev-medium { background:rgba(59,130,246,.2); color:#93c5fd; border:1px solid rgba(59,130,246,.4); }
    .section { margin-bottom:20px; overflow-x:auto; }
  </style>
</head>
<body>
  <div class="wrap">
    <header>
      <h1><span class="dot"></span> TokenMire — Live Telemetry</h1>
      <span id="status" style="color:var(--muted);font-size:0.85rem;">Polling every 3s...</span>
    </header>

    <div class="grid">
      <div class="card"><div class="kpi-label">Trapped Hits</div><div class="kpi-val" id="k-hits">0</div></div>
      <div class="card"><div class="kpi-label">Unique Attacker IPs</div><div class="kpi-val" id="k-ips">0</div></div>
      <div class="card"><div class="kpi-label">Critical Escalations</div><div class="kpi-val" id="k-crit" style="color:var(--red)">0</div></div>
      <div class="card"><div class="kpi-label">Est. Tokens Burned</div><div class="kpi-val" id="k-tok" style="color:var(--amber)">0</div></div>
      <div class="card"><div class="kpi-label">Est. Time Trapped</div><div class="kpi-val" id="k-time" style="color:var(--green)">0s</div></div>
    </div>

    <div class="card section">
      <h2>SIEM, Threat Intel &amp; WAF Pull Feeds</h2>
      <div class="feeds">
        <a class="feed-link" href="${safePrefix}/siem/ndjson${qs}" target="_blank" rel="noopener noreferrer">NDJSON Feed</a>
        <a class="feed-link" href="${safePrefix}/siem/cef${qs}" target="_blank" rel="noopener noreferrer">ArcSight CEF</a>
        <a class="feed-link" href="${safePrefix}/siem/ecs${qs}" target="_blank" rel="noopener noreferrer">Elastic ECS</a>
        <a class="feed-link" href="${safePrefix}/siem/ocsf${qs}" target="_blank" rel="noopener noreferrer">OCSF (AWS Security Lake)</a>
        <a class="feed-link" href="${safePrefix}/siem/stix${qs}" target="_blank" rel="noopener noreferrer">STIX 2.1 Bundle</a>
        <a class="feed-link" href="${safePrefix}/siem/canaries${qs}" target="_blank" rel="noopener noreferrer">Canary Watchlists</a>
        <a class="feed-link" href="${safePrefix}/siem/ioc${qs}" target="_blank" rel="noopener noreferrer">WAF IP Blocklist (All)</a>
        <a class="feed-link" href="${safePrefix}/siem/ioc${qs ? qs + '&' : '?'}min_severity=high" target="_blank" rel="noopener noreferrer">WAF IP Blocklist (High/Crit)</a>
      </div>
    </div>

    <div class="card section">
      <h2>Active Trapped Sessions</h2>
      <table>
        <thead>
          <tr><th>IP / Cluster</th><th>AI Score</th><th>Hits / Hops</th><th>Canary Replays</th><th>Tokens Burned</th><th>Indicators</th><th>Last Seen</th></tr>
        </thead>
        <tbody id="sessions-body"><tr><td colspan="7" style="color:var(--muted)">No trapped attackers yet.</td></tr></tbody>
      </table>
    </div>

    <div class="card section">
      <h2>Live Trap Event Stream</h2>
      <table>
        <thead>
          <tr><th>Time</th><th>Severity</th><th>IP</th><th>Request</th><th>Category</th><th>Trigger</th><th>Tokens</th></tr>
        </thead>
        <tbody id="events-body"><tr><td colspan="7" style="color:var(--muted)">Waiting for events...</td></tr></tbody>
      </table>
    </div>
  </div>
  <script nonce="${nonce}">
    const statsUrl = ${statsJson};
    function esc(s) { return String(s ?? '').replace(/[&<>"']/g, c => ({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c])); }
    async function refresh() {
      try {
        const res = await fetch(statsUrl);
        if (!res.ok) return;
        const data = await res.json();
        document.getElementById('k-hits').textContent = data.totals.totalHits.toLocaleString();
        document.getElementById('k-ips').textContent = data.sessions.length.toLocaleString();
        document.getElementById('k-crit').textContent = data.totals.totalCritical.toLocaleString();
        document.getElementById('k-tok').textContent = '~' + data.totals.totalTokensBurned.toLocaleString();
        document.getElementById('k-time').textContent = Math.round(data.totals.totalTimeTrappedMs / 1000) + 's';
        document.getElementById('status').textContent = 'Updated ' + new Date().toLocaleTimeString();

        const sb = document.getElementById('sessions-body');
        sb.innerHTML = data.sessions.length
          ? data.sessions.map(s => '<tr>'
              + '<td><code>' + esc(s.ip) + '</code><br><span style="color:var(--muted);font-size:0.74rem">' + esc(s.clusterKey) + '</span></td>'
              + '<td><strong>' + s.maxAiAgentScore + '/100</strong></td>'
              + '<td>' + s.hitCount + ' / ' + s.labyrinthHits + '</td>'
              + '<td style="color:' + (s.canaryReplays > 0 ? 'var(--red)' : 'inherit') + '">' + s.canaryReplays + '</td>'
              + '<td>~' + s.totalTokensBurned + '</td>'
              + '<td><code>' + esc(s.indicators.join(', ') || 'decoy-only') + '</code></td>'
              + '<td>' + esc(s.lastSeen) + '</td>'
              + '</tr>').join('')
          : '<tr><td colspan="7" style="color:var(--muted)">No trapped attackers yet.</td></tr>';

        const eb = document.getElementById('events-body');
        const recent = [...data.recentEvents].reverse().slice(0, 50);
        eb.innerHTML = recent.length
          ? recent.map(e => '<tr>'
              + '<td>' + esc(e.timestamp.slice(11, 19)) + '</td>'
              + '<td><span class="badge sev-' + esc(e.severity) + '">' + esc(e.severity) + '</span></td>'
              + '<td><code>' + esc(e.ip) + '</code></td>'
              + '<td><code>' + esc(e.method + ' ' + e.path) + '</code></td>'
              + '<td>' + esc(e.category + (e.agentProtocol ? ' ' + e.agentProtocol.kind + ':' + (e.agentProtocol.method || e.agentProtocol.operation || '-') : '')) + '</td>'
              + '<td>' + esc(e.triggerReason) + '</td>'
              + '<td>~' + e.estimatedTokensBurned + '</td>'
              + '</tr>').join('')
          : '<tr><td colspan="7" style="color:var(--muted)">Waiting for events...</td></tr>';
      } catch {}
    }
    refresh();
    setInterval(refresh, 3000);
  </script>
</body>
</html>`;
}

/** Admin sub-path (prefix stripped, trailing slashes collapsed), or null when outside the admin prefix. */
function adminSubpath(url: URL, prefix: string): string | null {
  if (!url.pathname.startsWith(`${prefix}/`) && url.pathname !== prefix) return null;
  const rawSub = url.pathname.slice(prefix.length) || '/';
  return rawSub.length > 1 ? rawSub.replace(/\/+$/, '') : rawSub;
}

/** Feeds rendered from aggregated sessions/events, so they can be served from global (TARPIT_DO) state. */
const GLOBAL_STATE_SUBPATHS: ReadonlySet<string> = new Set([
  '/api/stats',
  '/siem/ndjson',
  '/siem/cef',
  '/siem/ecs',
  '/siem/ocsf',
  '/siem/stix',
  '/siem/ioc',
  '/siem/crowdsec',
]);

/**
 * True only for an AUTHENTICATED GET to a feed that can be served from global state. Callers must check this
 * before touching TARPIT_DO, so unauthenticated probes never cause (or time) a Durable Object round trip.
 */
export function isAuthorizedGlobalStateRequest(request: Request, url: URL, config: TarpitConfig): boolean {
  if (request.method.toUpperCase() !== 'GET' || !config.dashboardToken) return false;
  const sub = adminSubpath(url, normalizeAdminPrefix(config.adminPathPrefix));
  if (sub === null || !GLOBAL_STATE_SUBPATHS.has(sub)) return false;
  return isAuthorized(request, url, config.dashboardToken, resolveDashboardAllowQueryToken(config));
}

/** Largest login body read (a token plus form or JSON framing); anything longer is treated as a miss. */
const MAX_LOGIN_BODY_BYTES = 4096;

/**
 * True for the browser login request: POST to `<prefix>/dashboard` (or the bare prefix) while the dashboard is
 * enabled and query tokens are off. Body-free, so adapters can use it as a pre-check.
 */
export function isDashboardLoginRequest(method: string, url: URL, config: TarpitConfig): boolean {
  if (method.toUpperCase() !== 'POST' || !config.dashboardToken || resolveDashboardAllowQueryToken(config)) return false;
  const sub = adminSubpath(url, normalizeAdminPrefix(config.adminPathPrefix));
  return sub === '/' || sub === '/dashboard';
}

/** Reads at most `maxBytes` of a body as UTF-8 text; null when it is longer or unreadable. */
async function readBoundedText(request: Request, maxBytes: number): Promise<string | null> {
  const body = request.body;
  if (!body) return '';
  const reader = body.getReader();
  const chunks: Uint8Array[] = [];
  let total = 0;
  try {
    for (;;) {
      const { done, value } = await reader.read();
      if (done) break;
      total += value.byteLength;
      if (total > maxBytes) {
        await reader.cancel().catch(() => undefined);
        return null;
      }
      chunks.push(value);
    }
  } catch {
    return null;
  }
  const merged = new Uint8Array(total);
  let offset = 0;
  for (const c of chunks) {
    merged.set(c, offset);
    offset += c.byteLength;
  }
  return new TextDecoder().decode(merged);
}

/**
 * Browser login for deployments with query tokens off: a POST carrying the dashboard token (Authorization:
 * Bearer, a form field `token`, or a JSON body `{"token": "..."}`) sets the HttpOnly tm_auth cookie. A form
 * post answers 303 to the dashboard, anything else 200. A wrong, missing or oversized token returns null so
 * the caller serves its ordinary miss (stealth 404): there is no login form and nothing to discover. The body
 * is read from a clone, leaving the request intact for whatever handles the miss.
 */
export async function handleDashboardLogin(request: Request, url: URL, config: TarpitConfig): Promise<Response | null> {
  const expected = config.dashboardToken;
  if (!expected || !isDashboardLoginRequest(request.method, url, config)) return null;
  const prefix = normalizeAdminPrefix(config.adminPathPrefix);
  const contentType = (request.headers.get('content-type') ?? '').toLowerCase();
  const isForm = contentType.startsWith('application/x-www-form-urlencoded');

  let presented = extractBearerToken(request);
  if (!presented) {
    const declared = Number(request.headers.get('content-length') ?? '0');
    if (Number.isFinite(declared) && declared > MAX_LOGIN_BODY_BYTES) return null;
    let text: string | null = null;
    try {
      text = await readBoundedText(request.clone(), MAX_LOGIN_BODY_BYTES);
    } catch {
      text = null;
    }
    if (!text) return null;
    if (isForm) {
      presented = new URLSearchParams(text).get('token')?.trim() ?? '';
    } else {
      try {
        const parsed = JSON.parse(text) as unknown;
        const tok = parsed && typeof parsed === 'object' ? (parsed as { token?: unknown }).token : undefined;
        presented = typeof tok === 'string' ? tok.trim() : '';
      } catch {
        presented = '';
      }
    }
  }
  if (!presented || !safeTokenEqual(presented, expected)) return null;

  const headers: Record<string, string> = {
    'Cache-Control': 'no-store',
    'Referrer-Policy': 'no-referrer',
    'X-Content-Type-Options': 'nosniff',
    'X-Frame-Options': 'DENY',
    'Set-Cookie': authCookie(expected, prefix, url),
  };
  if (isForm) {
    return new Response(null, { status: 303, headers: { ...headers, Location: `${prefix}/dashboard` } });
  }
  return new Response(JSON.stringify({ ok: true, dashboard: `${prefix}/dashboard` }), {
    status: 200,
    headers: { ...headers, 'Content-Type': 'application/json; charset=utf-8' },
  });
}

/**
 * Handles stealth-authenticated live Dashboard and SIEM pull feed endpoints.
 * Returns null (404 stealth) if disabled, unauthenticated, or path doesn't match,
 * so ARTEX cannot even probe or discover the admin/SIEM routes.
 */
export function handleAdminAndSiemRequest(
  request: Request,
  url: URL,
  config: TarpitConfig,
  telemetry: TelemetryView,
  sessionsOrGetter: readonly AttackerSessionSummary[] | (() => readonly AttackerSessionSummary[]),
  canariesOrGetter: readonly CanaryArtifact[] | (() => readonly CanaryArtifact[]) = [],
  epoch = 0,
  /** Clock for time-relative feed filters (?ttl_sec=); defaults to Date.now(). */
  nowMs = Date.now(),
  /** Optional KV canary store health (included in /api/stats when TARPIT_KV is bound). */
  kvHealth?: KvHealthSnapshot,
): Response | null {
  const prefix = normalizeAdminPrefix(config.adminPathPrefix);
  const sub = adminSubpath(url, prefix);
  if (sub === null) {
    return null;
  }

  // Stealth: require configured token; unauthenticated requests get 404 (null) rather than 401/403
  const allowQueryToken = resolveDashboardAllowQueryToken(config);
  if (!isAuthorized(request, url, config.dashboardToken, allowQueryToken)) {
    return null;
  }

  const since = url.searchParams.get('since') ?? undefined;
  const limit = Number.parseInt(url.searchParams.get('limit') ?? '200', 10) || 200;

  const baseHeaders = {
    'Cache-Control': 'no-store',
    'Referrer-Policy': 'no-referrer',
    'X-Content-Type-Options': 'nosniff',
    'X-Frame-Options': 'DENY',
  };

  if (sub === '/' || sub === '/dashboard') {
    const queryToken = allowQueryToken ? (url.searchParams.get('token') ?? '') : '';
    const nonce = generateNonce();
    const dashHeaders: Record<string, string> = {
      ...baseHeaders,
      'Content-Type': 'text/html; charset=utf-8',
      'Content-Security-Policy': `default-src 'self'; script-src 'nonce-${nonce}'; style-src 'unsafe-inline'; frame-ancestors 'none'`,
    };
    // Swap query token into an HttpOnly SameSite=Strict cookie so feed links & polls don't need raw tokens in URLs
    if (queryToken && config.dashboardToken && safeTokenEqual(queryToken, config.dashboardToken)) {
      dashHeaders['Set-Cookie'] = authCookie(queryToken, prefix, url);
    }
    return new Response(renderDashboardHtml(prefix, '', nonce), {
      status: 200,
      headers: dashHeaders,
    });
  }

  const resolveSessions = () => (typeof sessionsOrGetter === 'function' ? sessionsOrGetter() : sessionsOrGetter);
  const resolveCanaries = () => (typeof canariesOrGetter === 'function' ? canariesOrGetter() : canariesOrGetter);

  if (sub === '/api/stats') {
    return new Response(
      JSON.stringify({
        epoch,
        totals: telemetry.getTotals(),
        sessions: resolveSessions(),
        recentEvents: telemetry.getEvents(since, limit),
        ...(kvHealth ? { kvHealth } : {}),
      }),
      {
        status: 200,
        headers: {
          ...baseHeaders,
          'Content-Type': 'application/json; charset=utf-8',
        },
      },
    );
  }

  if (sub === '/siem/ndjson') {
    return new Response(formatNdjson(telemetry.getEvents(since, limit)), {
      status: 200,
      headers: {
        ...baseHeaders,
        'Content-Type': 'application/x-ndjson; charset=utf-8',
      },
    });
  }

  if (sub === '/siem/cef') {
    return new Response(formatCefFeed(telemetry.getEvents(since, limit)), {
      status: 200,
      headers: {
        ...baseHeaders,
        'Content-Type': 'text/plain; charset=utf-8',
      },
    });
  }

  if (sub === '/siem/ecs') {
    return new Response(formatEcsNdjson(telemetry.getEvents(since, limit)), {
      status: 200,
      headers: {
        ...baseHeaders,
        'Content-Type': 'application/x-ndjson; charset=utf-8',
      },
    });
  }

  if (sub === '/siem/ocsf') {
    return new Response(formatOcsfNdjson(telemetry.getEvents(since, limit)), {
      status: 200,
      headers: {
        ...baseHeaders,
        'Content-Type': 'application/x-ndjson; charset=utf-8',
      },
    });
  }

  if (sub === '/siem/stix') {
    return new Response(JSON.stringify(formatStixBundle(resolveSessions(), undefined, telemetry.getEvents(undefined, 1000)), null, 2), {
      status: 200,
      headers: {
        ...baseHeaders,
        'Content-Type': 'application/stix+json; version=2.1',
      },
    });
  }

  if (sub === '/siem/canaries') {
    return new Response(JSON.stringify(formatCanaryFeed(resolveCanaries()), null, 2), {
      status: 200,
      headers: {
        ...baseHeaders,
        'Content-Type': 'application/json; charset=utf-8',
      },
    });
  }

  if (sub === '/siem/ioc') {
    const parsed = parseIocQuery(url.searchParams);
    if (!parsed.ok) {
      return new Response(JSON.stringify({ error: parsed.error, message: parsed.message }), {
        status: 400,
        headers: {
          ...baseHeaders,
          'Content-Type': 'application/json; charset=utf-8',
        },
      });
    }
    const { minSeverity, filters } = parsed;
    return new Response(formatIocBlocklist(resolveSessions(), minSeverity, telemetry.getMaxSeverityMap(), { ...filters, nowMs }), {
      status: 200,
      headers: {
        ...baseHeaders,
        'Content-Type': 'text/plain; charset=utf-8',
      },
    });
  }

  if (sub === '/siem/crowdsec') {
    const parsed = parseIocQuery(url.searchParams);
    if (!parsed.ok) {
      return new Response(JSON.stringify({ error: parsed.error, message: parsed.message }), {
        status: 400,
        headers: {
          ...baseHeaders,
          'Content-Type': 'application/json; charset=utf-8',
        },
      });
    }
    const { minSeverity, filters } = parsed;
    return new Response(
      JSON.stringify(formatCrowdSecDecisions(resolveSessions(), minSeverity, telemetry.getMaxSeverityMap(), { ...filters, nowMs }), null, 2),
      {
        status: 200,
        headers: {
          ...baseHeaders,
          'Content-Type': 'application/json; charset=utf-8',
        },
      },
    );
  }

  return null;
}
