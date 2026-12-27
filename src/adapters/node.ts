import http from 'node:http';
import { Readable } from 'node:stream';
import type { ReadableStream as WebReadableStream } from 'node:stream/web';
import { TarpitEngine } from '../core/tarpit-engine.ts';
import type { TarpitConfig, TarpitEvent } from '../core/types.ts';

/**
 * Upper bound forwarded to the engine. The engine re-caps per category: 16 KB for the protocol lures
 * (GraphQL, MCP, LLM gateway, OIDC), 4 KB for everything else.
 */
const MAX_CAPTURED_BODY_BYTES = 16_384;

const SAFE_HOST_RE = /^(?:[a-zA-Z0-9.-]+|\[[0-9a-fA-F:]+\])(?::\d{1,5})?$/;

function safeParseNodeUrl(req: http.IncomingMessage, trustForwardedProto = false): URL {
  // A backslash in the path is percent-encoded first: the URL parser treats '\' as '/', so "/\host/x" would
  // otherwise parse as "//host/x" (another host, and path "/x") and alias a decoy the real router never sees
  const target = req.url ?? '/';
  const queryAt = target.indexOf('?');
  const pathPart = (queryAt < 0 ? target : target.slice(0, queryAt)).replace(/\\/g, '%5C');
  const rawPath = '/' + (pathPart + (queryAt < 0 ? '' : target.slice(queryAt))).replace(/^\/+/, '');
  const rawHost = (req.headers.host ?? '').trim();
  const safeHost = SAFE_HOST_RE.test(rawHost) ? rawHost : 'localhost';
  // Behind a trusted TLS terminator the client used https: emitted URLs (OIDC issuer, gateway base URL)
  // must say so too, or discovery issuer validation fails
  const forwarded = trustForwardedProto ? String(req.headers['x-forwarded-proto'] ?? '').split(',')[0]!.trim().toLowerCase() : '';
  const scheme = forwarded === 'https' ? 'https' : 'http';
  try {
    return new URL(rawPath, `${scheme}://${safeHost}`);
  } catch {
    return new URL(rawPath, 'http://localhost');
  }
}

async function readLimitedNodeBody(req: http.IncomingMessage, maxBytes: number): Promise<Buffer> {
  const chunks: Buffer[] = [];
  let total = 0;
  for await (const chunk of req) {
    const buf = Buffer.isBuffer(chunk) ? chunk : Buffer.from(chunk);
    const remaining = maxBytes - total;
    if (remaining <= 0) break;
    chunks.push(buf.length <= remaining ? buf : buf.subarray(0, remaining));
    total += Math.min(buf.length, remaining);
    if (total >= maxBytes) break;
  }
  return chunks.length > 0 ? Buffer.concat(chunks) : Buffer.alloc(0);
}

/**
 * True when the failure is just the client going away mid-request (TCP reset / abort while its body was still
 * being read). Expected on a tarpit, and attacker-triggerable at will, so it is never logged as an error.
 */
function isClientAbort(req: http.IncomingMessage, err: unknown): boolean {
  if (req.destroyed && !req.complete) return true;
  const code = (err as { code?: unknown } | null)?.code;
  return code === 'ECONNRESET' || code === 'ERR_STREAM_PREMATURE_CLOSE';
}

const FORBIDDEN_FETCH_METHODS = new Set(['TRACE', 'TRACK', 'CONNECT']);

function nodeHeadersToWebHeaders(req: http.IncomingMessage): Headers {
  const headers = new Headers();
  for (const [k, v] of Object.entries(req.headers)) {
    if (Array.isArray(v)) {
      for (const item of v) headers.append(k, item);
    } else if (v !== undefined) {
      headers.set(k, v);
    }
  }
  return headers;
}

function applyMirrorHeadersNode(res: http.ServerResponse, mirrorHeaders?: Record<string, string>): void {
  if (!mirrorHeaders) return;
  for (const [k, v] of Object.entries(mirrorHeaders)) {
    res.setHeader(k.toLowerCase(), v);
  }
}

function hasCandidateReplayCarrier(req: http.IncomingMessage, url: URL): boolean {
  return Boolean(
    url.search ||
      req.headers.authorization ||
      req.headers.cookie ||
      req.headers['x-api-key'] ||
      req.headers['x-auth-token'] ||
      req.headers['x-api-token'] ||
      req.headers['x-vault-token'] ||
      req.headers['api-key'] ||
      req.headers['x-goog-api-key'],
  );
}

async function nodeReqToWebRequest(
  req: http.IncomingMessage,
  url: URL,
  signal: AbortSignal,
): Promise<Request> {
  const method = (req.method ?? 'GET').toUpperCase();
  const headers = nodeHeadersToWebHeaders(req);

  let body: Uint8Array<ArrayBuffer> | undefined;
  if (method !== 'GET' && method !== 'HEAD') {
    // +1 byte so the engine can tell a body of exactly the cap from one that exceeded it
    const limited = await readLimitedNodeBody(req, MAX_CAPTURED_BODY_BYTES + 1);
    if (limited.length > 0) {
      body = new Uint8Array(limited);
    }
  }

  return new Request(url.toString(), { method, headers, body, signal });
}

async function sendWebResponse(res: http.ServerResponse, webRes: Response): Promise<void> {
  if (res.destroyed || res.writableEnded) {
    void webRes.body?.cancel();
    return;
  }

  res.statusCode = webRes.status;
  const setCookies = typeof webRes.headers.getSetCookie === 'function' ? webRes.headers.getSetCookie() : [];
  webRes.headers.forEach((value, key) => {
    if (key.toLowerCase() === 'set-cookie' && setCookies.length > 0) return;
    res.setHeader(key, value);
  });
  if (setCookies.length > 0) {
    res.setHeader('set-cookie', setCookies);
  }

  if (!webRes.body) {
    res.end();
    return;
  }

  const nodeStream = Readable.fromWeb(webRes.body as unknown as WebReadableStream);
  await new Promise<void>((resolve, reject) => {
    const cleanup = () => {
      res.off('close', onClose);
      res.off('error', onClose);
    };
    const onClose = () => {
      cleanup();
      nodeStream.destroy();
      resolve();
    };
    res.once('close', onClose);
    res.once('error', onClose);
    nodeStream.once('error', (err) => {
      cleanup();
      reject(err);
    });
    nodeStream.once('end', () => {
      cleanup();
      resolve();
    });
    nodeStream.pipe(res);
  });
}

/**
 * Drop-in Connect/Express-compatible middleware.
 * Pre-checks URL before reading req body so legitimate POST/PUT routes pass through untouched.
 */
export function createTarpitMiddleware(
  config: TarpitConfig,
  options?: {
    onEvent?: (event: TarpitEvent) => void;
    fetchFn?: typeof fetch;
    /** Nothing else serves this host (see TarpitEngine). Leave unset when mounted in front of real routes. */
    standalone?: boolean;
  },
) {
  const engine = new TarpitEngine(config, options);

  return async (
    req: http.IncomingMessage,
    res: http.ServerResponse,
    next?: () => void,
  ): Promise<void> => {
    const url = safeParseNodeUrl(req, config.trustedProxy !== 'none');
    const method = (req.method ?? 'GET').toUpperCase();
    // Captured before anything is awaited: once the bounded body read stops early (a body over the cap) Node
    // tears the request stream down and socket.remoteAddress reads back undefined, which would file the hit
    // under ip "unknown" and let an oversized POST dodge attribution, the IOC feed and the per-IP limits
    const remoteAddress = req.socket?.remoteAddress;

    // Reject Fetch-forbidden methods cleanly before constructing a Web Request
    if (FORBIDDEN_FETCH_METHODS.has(method)) {
      res.statusCode = 405;
      res.setHeader('content-type', 'text/plain; charset=utf-8');
      res.setHeader('allow', 'GET, HEAD, POST, OPTIONS');
      res.setHeader('x-content-type-options', 'nosniff');
      applyMirrorHeadersNode(res, config.mirrorHeaders);
      res.end('Method Not Allowed');
      return;
    }

    // Fast body-free pre-check: never consume req stream for non-decoy routes! A /_c/-shaped path is only a
    // candidate once its HMAC tag verifies, so a forged planted path never has its body drained.
    let candidate = engine.isDecoyCandidate(url, method);
    if (candidate && engine.isPlantedShape(url)) {
      try {
        candidate = await engine.isVerifiedPlantedCandidate(url);
      } catch {
        candidate = false;
      }
    }
    if (!candidate) {
      // Still detect canary replays in headers/cookies/query on real routes without reading req body
      if (hasCandidateReplayCarrier(req, url)) {
        try {
          const probeReq = new Request(url.toString(), { method: 'GET', headers: nodeHeadersToWebHeaders(req) });
          await engine.inspectRealRouteReplay(probeReq, url, method, {
            remoteAddress,
          });
        } catch {
          // Never interfere with a real route if probe fails
        }
      }
      if (next) {
        next();
        return;
      }
      res.statusCode = 404;
      res.setHeader('content-type', 'text/plain; charset=utf-8');
      res.setHeader('x-content-type-options', 'nosniff');
      applyMirrorHeadersNode(res, config.mirrorHeaders);
      res.end('Not Found');
      return;
    }

    const ac = new AbortController();
    // Use res 'close' (not req 'close', which fires as soon as POST body finishes reading in Node 16+)
    const onResClose = () => {
      if (!res.writableFinished) ac.abort();
    };
    res.once('close', onResClose);

    try {
      const webReq = await nodeReqToWebRequest(req, url, ac.signal);
      const result = await engine.handle(webReq, {
        remoteAddress,
      });

      if (result.matched && result.response) {
        await sendWebResponse(res, result.response);
        return;
      }

      if (next) {
        next();
        return;
      }

      res.statusCode = 404;
      res.setHeader('content-type', 'text/plain; charset=utf-8');
      res.setHeader('x-content-type-options', 'nosniff');
      applyMirrorHeadersNode(res, config.mirrorHeaders);
      res.end('Not Found');
    } catch (err) {
      // A client that reset the connection mid-body has nobody left to answer and nothing worth logging
      if (isClientAbort(req, err)) {
        if (!res.destroyed && !res.writableEnded) res.destroy();
        return;
      }
      // Never leak an unhandled promise rejection into Express/Connect middleware hosts
      if (!res.headersSent) {
        if (next) {
          next();
        } else {
          res.statusCode = 404;
          res.setHeader('Content-Type', 'text/plain; charset=utf-8');
          applyMirrorHeadersNode(res, config.mirrorHeaders);
          res.end('Not Found');
        }
      } else if (!res.writableEnded) {
        res.end();
      }
      console.error('[tokenmire] middleware error:', err);
    } finally {
      res.off('close', onResClose);
    }
  };
}

export function createTarpitServer(
  config: TarpitConfig,
  options?: { onEvent?: (event: TarpitEvent) => void; fetchFn?: typeof fetch },
): http.Server {
  // A standalone server has no origin behind it, so ROOT_LURES=auto may claim the fixed lure paths
  const middleware = createTarpitMiddleware(config, { ...options, standalone: true });
  const server = http.createServer((req, res) => {
    void middleware(req, res).catch((err) => {
      if (!res.headersSent) {
        res.statusCode = 500;
        res.end('Internal Error');
      } else if (!res.writableEnded) {
        res.end();
      }
      console.error('[tokenmire] error:', err);
    });
  });
  server.headersTimeout = 15_000;
  server.requestTimeout = 30_000;
  server.keepAliveTimeout = 10_000;
  return server;
}
