/**
 * Zero-dependency container HEALTHCHECK probe.
 * Probes http://127.0.0.1:${PORT}/ with a 2 s timeout and exits 0 on any HTTP response
 * (including 404), so ENABLE_ROBOTS_LURE=false never marks a healthy container unhealthy
 * and non-decoy loopback probes create zero decoy telemetry.
 */
const parsedPort = Number(process.env.PORT);
const port = Number.isFinite(parsedPort) && parsedPort > 0 && parsedPort <= 65535 ? Math.floor(parsedPort) : 8787;

try {
  const res = await fetch(`http://127.0.0.1:${port}/`, {
    method: 'HEAD',
    redirect: 'manual',
    signal: AbortSignal.timeout(2000),
  });
  await res.body?.cancel();
  process.exit(res.status >= 100 && res.status < 600 ? 0 : 1);
} catch {
  process.exit(1);
}
