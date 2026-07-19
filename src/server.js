import http from 'node:http';
import { timingSafeEqual } from 'node:crypto';
import { createWriteStream } from 'node:fs';
import { mkdir } from 'node:fs/promises';
import { join } from 'node:path';
import { ensureCerts, createConnectHandler } from './mitm.js';
import { patchAccountUuid } from './account-uuid-rewrite.js';
import { parseRequestModel, parseAdvisorModel, isFableModel } from './account-manager.js';
import { TopLevelFieldFinder } from './model.js';
import { BodyWriter } from './request-log.js';
import { upstreamFetch } from './upstream-fetch.js';


export const HOP_BY_HOP_HEADERS = new Set([
  'host', 'connection', 'keep-alive', 'transfer-encoding',
  'te', 'trailer', 'upgrade', 'proxy-authorization', 'proxy-authenticate',
]);
const INLINE_RETRY_AFTER_MAX_SECONDS = 15;
// Transient upstream statuses that warrant a bounded account failover + pool
// backoff rather than a straight pass-through: 529 "overloaded" plus the gateway
// family. Deterministic upstream errors (500/501/505) are surfaced verbatim so a
// request-specific fault is not amplified across the whole pool.
const TRANSIENT_UPSTREAM_STATUSES = new Set([502, 503, 504, 529]);
// Sleep for `ms`, resolving early with true if `isAborted()` reports the client
// went away (immediate client-disconnect cancellation for the pool backoff wait).
// Resolves false when the full delay elapses without an abort.
// Read a request body into a Buffer with a hard byte ceiling (pre-buffer
// admission bound). Every path that buffers a whole body — the main listener and
// both credential-bound relays — funnels through here so none can grow memory
// without limit. Returns { tooLarge: true } (stopping the buffering, but NOT
// destroying the socket — the caller must 413-then-drain) the instant the
// accumulated size exceeds `limit`; onChunk lets the caller peek at each frame
// (e.g. the incremental model finder). A non-finite limit means OFF.
async function readBodyBounded(req, limit, onChunk) {
  const chunks = [];
  let bytes = 0;
  const cap = Number.isFinite(limit) && limit > 0 ? limit : Infinity;
  for await (const chunk of req) {
    bytes += chunk.length;
    // Stop BUFFERING at the cap (memory stays bounded), but do NOT destroy the
    // socket here — the caller must first deliver a 413, then drain. Destroying
    // before the response resets the connection and the client sees ECONNRESET
    // instead of the 413.
    if (bytes > cap) return { tooLarge: true, body: null, bytes };
    chunks.push(chunk);
    if (onChunk) onChunk(chunk);
  }
  return { tooLarge: false, body: Buffer.concat(chunks), bytes };
}

function tooLargeResponse(req, res) {
  if (!res.headersSent && !res.destroyed) {
    // Send 413 FIRST (Connection: close so the socket tears down after it), then
    // drain the remaining inbound bytes with resume() — which DISCARDS them
    // rather than buffering, so memory stays bounded — letting the response flush
    // cleanly instead of resetting the connection.
    res.writeHead(413, { 'Content-Type': 'application/json', 'Connection': 'close' });
    res.end(JSON.stringify({ type: 'error', error: { type: 'invalid_request_error', code: 'request_too_large', message: 'Request body exceeds the configured maximum size.' } }));
  }
  req?.on?.('error', () => {});
  try { req?.resume?.(); } catch { /* already closed */ }
}

function delayOrAbort(ms, isAborted) {
  return new Promise(resolve => {
    if (ms <= 0) { resolve(false); return; }
    const start = Date.now();
    const tick = () => {
      if (isAborted?.()) { clearInterval(timer); resolve(true); return; }
      if (Date.now() - start >= ms) { clearInterval(timer); resolve(false); }
    };
    const timer = setInterval(tick, Math.min(50, ms));
    timer.unref?.();
  });
}
// How long the proxy will absorb a rate-limit 429's retry-after inline when no
// alternate account is currently requestable. With an alternate, only the
// affected request fails over; the paused account remains the admission target
// for other requests so one transient response cannot stampede the whole fleet.
const RATE_LIMIT_ABSORB_MAX_SECONDS =
  Number(process.env.TEAMCLAUDE_RATE_LIMIT_ABSORB_MAX_SECONDS) || 60;

// Response header names that are connection-specific and thus illegal on an
// HTTP/2 response (Node's Http2ServerResponse.writeHead rejects them). Also
// hop-by-hop on h1, so stripping them is correct on both paths.
const CONNECTION_SPECIFIC_HEADERS = new Set([
  'connection', 'keep-alive', 'transfer-encoding', 'upgrade',
  'proxy-connection', 'te', 'trailer',
]);

// Constant-time proxy-API-key comparison (both the HTTP gate and the CONNECT
// gate use it). Returns false on any type/length mismatch without leaking timing.
export function safeKeyEqual(a, b) {
  if (typeof a !== 'string' || typeof b !== 'string') return false;
  const ba = Buffer.from(a);
  const bb = Buffer.from(b);
  if (ba.length !== bb.length) return false;
  return timingSafeEqual(ba, bb);
}

// True if a socket's remote address is loopback — the proxy-key gate exempts
// localhost on both the HTTP and CONNECT paths.
export function isLoopbackAddr(addr) {
  return addr === '127.0.0.1' || addr === '::1' || addr === '::ffff:127.0.0.1';
}

export function createProxyServer(accountManager, config, hooks = {}, sx = null) {
  const upstream = config.upstream || 'https://api.anthropic.com';
  const proxyApiKey = config.proxy?.apiKey;
  const logDir = config.logDir || null;

  if (logDir) {
    mkdir(logDir, { recursive: true }).catch(() => {});
  }

  const requestHandler = async (req, res) => {
    try {
      // Auth check — skip for localhost connections.
      const clientKey = req.headers['x-api-key'];
      const isLocal = isLoopbackAddr(req.socket.remoteAddress);
      if (proxyApiKey && !safeKeyEqual(clientKey, proxyApiKey) && !isLocal) {
        res.writeHead(401, { 'Content-Type': 'application/json' });
        res.end(JSON.stringify({
          type: 'error',
          error: { type: 'authentication_error', message: 'Invalid proxy API key' },
        }));
        return;
      }

      // Status endpoint
      if (req.method === 'GET' && req.url === '/teamclaude/status') {
        const status = accountManager.getStatus();
        const extra = hooks.getStatusExtra?.() || {};
        res.writeHead(200, { 'Content-Type': 'application/json' });
        res.end(JSON.stringify({ ...extra, ...status }, null, 2));
        return;
      }

      // Reload endpoint — re-sync accounts from config without a restart. This
      // is the headless equivalent of pressing 'R' in the TUI. Local control
      // only (no upstream calls); the auth gate above already applies.
      if (req.method === 'POST' && req.url === '/teamclaude/reload') {
        if (!hooks.reload) {
          res.writeHead(501, { 'Content-Type': 'application/json' });
          res.end(JSON.stringify({ ok: false, error: 'reload not supported' }));
          return;
        }
        try {
          const rawIndex = req.headers['x-teamclaude-revalidate-index'];
          const parsedIndex = typeof rawIndex === 'string' && /^\d+$/.test(rawIndex)
            ? Number(rawIndex) : null;
          const revalidateIndex = parsedIndex != null
            && Number.isSafeInteger(parsedIndex) && parsedIndex >= 0 && parsedIndex < 10_000
            ? parsedIndex : null;
          const result = await hooks.reload(revalidateIndex);
          const payload = typeof result === 'number'
            ? { added: result }
            : (result && typeof result === 'object' ? result : { added: 0 });
          res.writeHead(200, { 'Content-Type': 'application/json' });
          res.end(JSON.stringify({ ok: true, ...payload, added: payload.added || 0 }));
        } catch (err) {
          res.writeHead(500, { 'Content-Type': 'application/json' });
          res.end(JSON.stringify({ ok: false, error: err.message }));
        }
        return;
      }

      // Forced whole-fleet quota re-measure — renews tokens then reads each
      // account's zero-spend usage inside THIS running process, so it never opens
      // a second process that could race the server's refresh-token writes. Local
      // control only (the auth gate above applies); the response is an honest M/N
      // with per-account status keyed by index — never a name or credential.
      if (req.method === 'POST' && req.url === '/teamclaude/remeasure') {
        if (!hooks.remeasure) {
          res.writeHead(501, { 'Content-Type': 'application/json' });
          res.end(JSON.stringify({ ok: false, error: 'remeasure not supported' }));
          return;
        }
        try {
          const result = await hooks.remeasure();
          res.writeHead(200, { 'Content-Type': 'application/json' });
          res.end(JSON.stringify({ ok: true, ...(result || { measured: 0, total: 0, accounts: [] }) }));
        } catch (err) {
          res.writeHead(500, { 'Content-Type': 'application/json' });
          res.end(JSON.stringify({ ok: false, error: err.message }));
        }
        return;
      }

      return forward(req, res);
    } catch (err) {
      console.error('[TeamClaude] Unhandled error:', err);
    }
  };

  const forward = createProxyRequestListener({ accountManager, upstream, logDir, hooks, sx });
  const server = http.createServer(requestHandler);

  // Forward-proxy support (always on, so multiple claude instances can use
  // either ANTHROPIC_BASE_URL or HTTPS_PROXY against the same server). A CONNECT
  // to the upstream host is a transparent MITM relay (rewrite only auth); the
  // test host is answered locally; anything else is blind-tunneled. Certs are
  // minted lazily on the first intercepted CONNECT.
  const mitmHost = (() => { try { return new URL(upstream).hostname; } catch { return 'api.anthropic.com'; } })();
  let certsPromise = null;
  const ensureLeaf = async () => {
    // Reset the memo on failure so a transient cert error doesn't wedge the MITM
    // path permanently (a cached rejected promise would re-throw on every CONNECT).
    certsPromise ||= ensureCerts(mitmHost).catch((err) => { certsPromise = null; throw err; });
    const c = await certsPromise;
    return { key: c.leafKeyPem, cert: c.leafCertPem };
  };
  server.on('connect', createConnectHandler({ config, accountManager, ensureLeaf, logDir, hooks, log: console.error, sx }));

  return server;
}

// Resolve an account-pin token (from a `/tc-acct/<token>` URL) to an account
// index, or null if it matches nothing. Matches by exact account name first,
// then by numeric index. Exported for tests.
export function resolveAccountPin(accountManager, token) {
  const byName = accountManager.accounts.findIndex(a => a.name === token);
  if (byName >= 0) return byName;
  if (/^\d+$/.test(token)) {
    const i = Number(token);
    if (i >= 0 && i < accountManager.accounts.length) return i;
  }
  return null;
}

// Paths that must reach upstream with the client's own credential (never a
// rotated account token): the Remote Control channel and attachment transfers.
const CLIENT_CREDENTIAL_PATHS = ['/v1/code/', '/api/oauth/files/', '/api/oauth/file_upload'];

/**
 * Build the core proxy request listener — buffer the body, then forward with
 * account selection + retry (forwardRequest). Shared by the base HTTP server and
 * the MITM's terminating h2/h1 server, so both get identical buffering, model-
 * aware routing, and retry-on-quota behavior. Control endpoints (status/reload)
 * and the proxy-API-key gate live in the base server's wrapper, not here.
 */
export function createProxyRequestListener({ accountManager, upstream, logDir = null, hooks = {}, sx = null }) {
  let counter = 0;
  return async (req, res) => {
    try {
      // Client token refresh: pass through untouched (the proxy manages its own
      // tokens via ensureTokenFresh; rewriting client refreshes would conflict).
      if (req.method === 'POST' && req.url === '/v1/oauth/token') { await relayRaw(req, res, upstream, sx, accountManager.maxRelayBodyBytes); return; }
      // Remote Control (/v1/code/*) is bound to the session's paired claude.ai
      // identity — forward with the client's OWN credential (streamed), never a
      // rotated account token, which would 403 the worker event stream.
      // Attachment transfers (/api/oauth/files/*, /api/oauth/file_upload) are
      // likewise account-bound: files uploaded from claude.ai belong to the
      // paired identity, so fetching them with a rotated token 403s and Claude
      // Code silently drops the image from the message.
      if (CLIENT_CREDENTIAL_PATHS.some((p) => (req.url || '').startsWith(p))) { await relayStream(req, res, upstream, sx, accountManager.maxRelayBodyBytes); return; }

      // Account pin: a request to `/tc-acct/<name-or-index>/...` (e.g. via
      // ANTHROPIC_BASE_URL=http://host:port/tc-acct/deepseek) is forced onto that
      // one account, bypassing rotation. Used by the keep-warm scheduler and for
      // manual per-account testing. The prefix is stripped before forwarding.
      let pinnedIndex = null;
      const pin = (req.url || '').match(/^\/tc-acct\/([^/]+)(\/.*)$/);
      if (pin) {
        const token = decodeURIComponent(pin[1]);
        pinnedIndex = resolveAccountPin(accountManager, token);
        if (pinnedIndex == null) {
          res.writeHead(404, { 'Content-Type': 'application/json' });
          res.end(JSON.stringify({ type: 'error', error: { type: 'not_found_error', message: `Unknown account pin "${token}"` } }));
          return;
        }
        req.url = pin[2];
      }

      const reqId = ++counter;
      hooks.onRequestStart?.(reqId, { method: req.method, path: req.url });

      // Buffer request body (needed to resend on a different account after a 429).
      // Peek the top-level `model` field incrementally as chunks arrive so the
      // TUI can show it the instant it appears in the stream — usually the first
      // frame — rather than waiting for the whole body and the request to finish.
      const modelFinder = new TopLevelFieldFinder('model');
      // Pre-buffer admission bound: reject an oversize body before it can grow
      // memory without limit, while still peeking the model incrementally.
      const read = await readBodyBounded(req, accountManager.maxRequestBodyBytes, chunk => {
        if (!modelFinder.done) {
          const found = modelFinder.push(chunk);
          if (found) hooks.onRequestModel?.(reqId, { model: found });
        }
      });
      if (read.tooLarge) { tooLargeResponse(req, res); return; }
      const body = read.body;

      const model = modelFinder.done ? modelFinder.value : parseRequestModel(body);
      // An advisor request (Claude Code's advisor tool) carries a SECOND model
      // nested in tools[]; the advisor sub-inference runs on the selected
      // account, so selection must be eligible for it too (issue #98).
      const advisorModel = parseAdvisorModel(body);
      const ctx = { account: null, status: null, tried: new Set(), model, advisorModel, pinnedIndex };
      try {
        await forwardRequest(req, res, body, accountManager, upstream, 0, hooks, reqId, ctx, logDir, sx);
      } catch (err) {
        ctx.status = ctx.status || 502;
        console.error('[TeamClaude] Unhandled error:', err);
        if (!res.headersSent) {
          res.writeHead(502, { 'Content-Type': 'application/json' });
          res.end(JSON.stringify({ type: 'error', error: { type: 'proxy_error', message: 'Internal proxy error' } }));
        }
      } finally {
        hooks.onRequestEnd?.(reqId, { method: req.method, path: req.url, account: ctx.account, status: ctx.status, model: ctx.model });
      }
    } catch (err) {
      console.error('[TeamClaude] Unhandled error:', err);
    }
  };
}

/**
 * Stream a request through to upstream with the client's OWN headers intact
 * (including its authorization) and stream the response back — used for Remote
 * Control (/v1/code/*), whose event stream must keep the paired credential and
 * cannot be buffered.
 */
async function relayStream(req, res, upstream, sx, maxBodyBytes = Infinity) {
  const read = await readBodyBounded(req, maxBodyBytes);
  if (read.tooLarge) { tooLargeResponse(req, res); return; }
  const body = read.body;

  const headers = {};
  for (const [key, value] of Object.entries(req.headers)) {
    const lk = key.toLowerCase();
    if (lk.startsWith(':') || HOP_BY_HOP_HEADERS.has(lk) || lk === 'accept-encoding') continue;
    headers[key] = value;
  }

  try {
    const upstreamRes = await upstreamFetch(`${upstream}${req.url}`, {
      method: req.method, headers,
      body: ['GET', 'HEAD'].includes(req.method) ? undefined : (body.length ? body : undefined),
      redirect: 'manual',
    }, sx, sx?.useByDefault());

    const responseHeaders = {};
    for (const [key, value] of upstreamRes.headers.entries()) {
      if (CONNECTION_SPECIFIC_HEADERS.has(key) || key === 'content-encoding' || key === 'content-length') continue;
      responseHeaders[key] = value;
    }
    res.writeHead(upstreamRes.status, responseHeaders);
    if (upstreamRes.body) { for await (const chunk of upstreamRes.body) res.write(chunk); }
    res.end();
  } catch (err) {
    console.error('[TeamClaude] Remote Control relay error:', err.message);
    if (!res.headersSent) {
      res.writeHead(502, { 'Content-Type': 'application/json' });
      res.end(JSON.stringify({ type: 'error', error: { type: 'proxy_error', message: 'Upstream unreachable' } }));
    }
  }
}

/**
 * Relay a request to upstream with no header rewriting — pure passthrough.
 */
async function relayRaw(req, res, upstream, sx, maxBodyBytes = Infinity) {
  const read = await readBodyBounded(req, maxBodyBytes);
  if (read.tooLarge) { tooLargeResponse(req, res); return; }
  const body = read.body;

  try {
    const upstreamRes = await upstreamFetch(`${upstream}${req.url}`, {
      method: req.method,
      headers: {
        'content-type': req.headers['content-type'] || 'application/json',
        'accept': req.headers['accept'] || 'application/json',
        'user-agent': req.headers['user-agent'] || 'node',
      },
      body: body.length > 0 ? body : undefined,
    }, sx, sx?.useByDefault());

    const responseBody = await upstreamRes.text();
    const responseHeaders = {};
    for (const [key, value] of upstreamRes.headers.entries()) {
      // `.text()` already decompressed the body, so drop content-encoding and
      // the now-stale content-length (both refer to the compressed bytes) — else
      // a gzip'd upstream response reaches the client mis-framed / truncated.
      if (key === 'transfer-encoding' || key === 'connection' ||
          key === 'content-encoding' || key === 'content-length') continue;
      responseHeaders[key] = value;
    }
    res.writeHead(upstreamRes.status, responseHeaders);
    res.end(responseBody);
  } catch (err) {
    console.error('[TeamClaude] Raw relay error:', err.message);
    if (!res.headersSent) {
      res.writeHead(502, { 'Content-Type': 'application/json' });
      res.end(JSON.stringify({ type: 'error', error: { type: 'proxy_error', message: 'Upstream unreachable' } }));
    }
  }
}


function logTimestamp() {
  const d = new Date();
  const pad = (n, w = 2) => String(n).padStart(w, '0');
  return `${d.getFullYear()}${pad(d.getMonth() + 1)}${pad(d.getDate())}_${pad(d.getHours())}${pad(d.getMinutes())}${pad(d.getSeconds())}.${pad(d.getMilliseconds(), 3)}`;
}

// A per-request log that streams to disk as the request/response flow, instead
// of buffering the whole body in memory and writing once at the end. The file
// is opened on first write; header sections are written verbatim and bodies are
// streamed through BodyWriter (JSON pretty-printed on the fly, SSE/other raw),
// so even a ~1M-token response costs only the current chunk.
function openRequestLog(logDir, reqId) {
  const filename = `${logTimestamp()}_${String(reqId).padStart(5, '0')}.log`;
  const ws = createWriteStream(join(logDir, filename), { flags: 'a' });
  ws.on('error', (err) => console.error(`[TeamClaude] Failed to write log: ${err.message}`));
  let ended = false;
  const write = (s) => { if (!ended && s) ws.write(Buffer.from(String(s), 'latin1')); };
  return {
    write,
    // Stream a complete body buffer under a section header.
    body(label, buf, contentType) {
      if (!buf || !buf.length) { write(`\n\n=== ${label} ===\n(empty)`); return; }
      new BodyWriter(write, label, contentType || '').chunk(buf);
    },
    // A BodyWriter to append chunks incrementally (e.g. an SSE response).
    bodyWriter(label, contentType) { return new BodyWriter(write, label, contentType || ''); },
    end() { if (!ended) { ended = true; ws.end('\n'); } },
  };
}

function formatHeaders(headers) {
  if (headers.entries) {
    return [...headers.entries()].map(([k, v]) => `  ${k}: ${v}`).join('\n');
  }
  return Object.entries(headers).map(([k, v]) => `  ${k}: ${v}`).join('\n');
}

export async function forwardRequest(req, res, body, accountManager, upstream, retryCount, hooks, reqId, ctx, logDir, sx, useSx) {
  const maxRetries = accountManager.accounts.length;
  // Whether THIS attempt dials via sx.org. Undefined on the first call → derive
  // from the default policy ('always' routes; 'off'/'429' start direct).
  const route = useSx === undefined ? !!(sx?.useByDefault()) : useSx;

  // Select account, skipping any already tried (and failed) this request.
  // The model scopes availability so a Fable-exhausted account is skipped only
  // for Fable requests (it still serves other models).
  // A pinned request (via /tc-acct/<name>) forces one exact account and never
  // rotates or fails over: once that account has been tried, `account` is null
  // and the caller gets the exhausted response rather than leaking to another.
  const account = ctx.pinnedIndex != null
    ? (ctx.tried.has(ctx.pinnedIndex) ? null : accountManager.accounts[ctx.pinnedIndex])
    : accountManager.getActiveAccount(ctx.tried, ctx.model, ctx.advisorModel);
  if (!account) {
    // A pinned request concerns exactly one account: don't compute a fleet-wide
    // retry-after or sleep on other accounts' windows — return immediately.
    if (ctx.pinnedIndex != null) {
      ctx.status = 429;
      ctx.account = '(pinned account unavailable)';
      if (!res.headersSent) {
        res.writeHead(429, { 'Content-Type': 'application/json', 'retry-after': '5' });
        res.end(JSON.stringify({
          type: 'error',
          error: { type: 'rate_limit_error', message: 'Pinned account is unavailable (rate-limited, errored, or already tried). Retry shortly.' },
        }));
      }
      return;
    }
    ctx.status = 429;
    ctx.account = '(none available)';
    const status = accountManager.getStatus();
    const retryAfter = computeRetryAfter(status.accounts);
    const availability = accountManager.getAvailabilitySummary(ctx.tried, ctx.model, ctx.advisorModel);
    const counts = availability.counts;
    const quotaOnly = counts.quota > 0
      && counts.authentication === 0 && counts.temporary === 0 && counts.excluded === 0;
    const temporaryOnly = counts.temporary > 0
      && counts.authentication === 0 && counts.quota === 0 && counts.excluded === 0;
    const exhaustedRetries = ctx.exhaustedRetries || 0;
    if ((quotaOnly || temporaryOnly)
        && exhaustedRetries < 1 && retryAfter <= INLINE_RETRY_AFTER_MAX_SECONDS) {
      ctx.exhaustedRetries = exhaustedRetries + 1;
      console.log(`[TeamClaude] Pool unavailable (${quotaOnly ? 'quota' : 'temporary'}) — waiting ${retryAfter}s before retry`);
      await new Promise(resolve => setTimeout(resolve, retryAfter * 1000));
      if (res.destroyed) return;
      return forwardRequest(req, res, body, accountManager, upstream, retryCount, hooks, reqId, ctx, logDir, sx, route);
    }
    const responseStatus = quotaOnly || temporaryOnly ? 429 : 503;
    const code = quotaOnly ? 'all_quota_exhausted'
      : temporaryOnly ? 'temporary_rate_limited' : 'mixed_pool_unavailable';
    const message = quotaOnly
      ? `All ${counts.quota} eligible accounts are at usage limits. Retry in ${retryAfter}s.`
      : temporaryOnly
        ? `All ${counts.temporary} eligible accounts are temporarily rate limited. Retry in ${retryAfter}s.`
        : `TeamClaude pool unavailable: ${counts.authentication} authentication-invalid, ${counts.quota} quota-limited, ${counts.temporary} temporarily-limited, ${counts.excluded} failed-this-request.`;
    ctx.status = responseStatus;
    res.writeHead(responseStatus, {
      'Content-Type': 'application/json',
      'retry-after': String(retryAfter),
    });
    res.end(JSON.stringify({
      type: 'error',
      error: {
        type: responseStatus === 429 ? 'rate_limit_error' : 'service_unavailable_error',
        code,
        message,
      },
    }));
    return;
  }

  // Track which account handles this request
  ctx.account = account.name;
  hooks.onRequestRouted?.(reqId, { account: account.name });

  // Bounded self-heal: a Fable request routed to an account whose Fable weekly
  // measurement is unknown fires ONE zero-spend backfill probe in the background
  // (cooldown-guarded in healAccount, so it can never loop and never blocks this
  // request), so Fable routing self-corrects even with the periodic probe off.
  if (hooks.heal && ctx.model && isFableModel(ctx.model)
      && account.quota?.unified7dFableReset == null) {
    Promise.resolve(hooks.heal(account.index)).catch(() => {});
  }

  // Refresh OAuth token if needed
  await accountManager.ensureTokenFresh(account.index);
  if (account.status === 'error' && retryCount < maxRetries) {
    ctx.tried.add(account.index);
    return forwardRequest(req, res, body, accountManager, upstream, retryCount + 1, hooks, reqId, ctx, logDir, sx, route);
  }

  // Build upstream request headers
  const isOAuth = account.type === 'oauth';
  const headers = {};
  for (const [key, value] of Object.entries(req.headers)) {
    const lk = key.toLowerCase();
    // HTTP/2 pseudo-headers (:method, :path, :authority, :scheme) live in
    // req.headers on the h2 server path; fetch rejects `:`-prefixed names.
    if (lk.startsWith(':')) continue;
    if (HOP_BY_HOP_HEADERS.has(lk)) continue;
    if (lk === 'x-api-key') continue;
    // Strip accept-encoding: Node fetch auto-decompresses, which would
    // mismatch the Content-Encoding header we forward to the client
    if (lk === 'accept-encoding') continue;
    headers[key] = value;
  }

  if (isOAuth) {
    headers['authorization'] = `Bearer ${account.credential}`;
  } else {
    headers['x-api-key'] = account.credential;
  }

  const upstreamUrl = `${account.upstream || upstream}${req.url}`;
  const method = req.method;

  // Align the body's account_uuid (in metadata.user_id) with the account whose
  // token we're injecting (same-length patch; no-op if absent).
  let sendBody = account.accountUuid ? patchAccountUuid(body, account.accountUuid) : body;
  // Rewrite the model name for accounts that target a different upstream (e.g.
  // GLM), which uses different model identifiers than Anthropic.
  if (account.modelMap) sendBody = rewriteModel(sendBody, account.modelMap);
  // If the body changed length (model name rewrite), update Content-Length so the
  // upstream doesn't receive a mismatched framing and truncate or stall.
  if (sendBody !== body) headers['content-length'] = String(sendBody.length);

  // Streaming request log, opened lazily on the first terminal outcome (a
  // pure-429-then-retry attempt writes no file, matching prior behavior). The
  // request head+body are written once, just before the response is logged.
  let log = null;
  let reqLogged = false;
  const getLog = () => (logDir ? (log ||= openRequestLog(logDir, reqId)) : null);
  const logRequestHead = () => {
    const l = getLog();
    if (!l || reqLogged) return;
    reqLogged = true;
    const safeHeaders = { ...headers };
    if (safeHeaders['x-api-key']) safeHeaders['x-api-key'] = safeHeaders['x-api-key'].slice(0, 15) + '...';
    if (safeHeaders['authorization']) safeHeaders['authorization'] = safeHeaders['authorization'].slice(0, 20) + '...';
    l.write(`=== REQUEST (account: ${account.name}, retry: ${retryCount}) ===\n${method} ${upstreamUrl}\n${formatHeaders(safeHeaders)}`);
    if (body.length > 0) l.body('REQUEST BODY', body, req.headers['content-type']);
  };

  // Cap-spill affinity yield: if a HARD per-account concurrency cap is configured
  // and this account is already at it, prefer failing this request over to an
  // eligible alternative rather than queueing behind the cap — affinity is kept
  // for the common under-cap case and yielded only on spill. No hard cap → this
  // is inert (overCapacity is always false) and official pacing is unchanged.
  if (accountManager.overCapacityAccount(account) && ctx.pinnedIndex == null
      && retryCount < maxRetries) {
    const spillTried = new Set(ctx.tried);
    spillTried.add(account.index);
    const alt = accountManager.getAvailabilitySummary(spillTried, ctx.model, ctx.advisorModel);
    if (alt.counts.available > 0) {
      ctx.tried.add(account.index);
      if (res.destroyed) return;
      return forwardRequest(req, res, body, accountManager, upstream, retryCount + 1, hooks, reqId, ctx, logDir, sx, route);
    }
  }

  try {
    // Storm control: pace requests onto a freshly-switched account so a failover
    // burst doesn't slam it all at once and cascade (issue #84). The slot is held
    // only until the response headers arrive — long enough to stagger the burst,
    // then released so streaming bodies don't tie up concurrency. Fail-open: a
    // client that disconnects while waiting just drops out.
    if (!await accountManager.admitAccount(account, () => res.destroyed)) {
      // admit returned false: either the client went away, or (only with a hard
      // cap) the bounded overflow queue is full and this request spilled. A gone
      // client is dropped; a live client fails over to an eligible alternative,
      // or receives a bounded capacity error when the whole eligible pool is at
      // its cap. Never queue unboundedly on one account.
      if (res.destroyed) return;
      const spillTried = new Set(ctx.tried);
      spillTried.add(account.index);
      const alt = accountManager.getAvailabilitySummary(spillTried, ctx.model, ctx.advisorModel);
      if (ctx.pinnedIndex == null && retryCount < maxRetries && alt.counts.available > 0) {
        ctx.tried.add(account.index);
        return forwardRequest(req, res, body, accountManager, upstream, retryCount + 1, hooks, reqId, ctx, logDir, sx, route);
      }
      if (!res.headersSent && !res.destroyed) {
        ctx.status = 503;
        res.writeHead(503, { 'Content-Type': 'application/json', 'retry-after': '1' });
        res.end(JSON.stringify({
          type: 'error',
          error: {
            type: 'service_unavailable_error',
            code: 'account_capacity',
            message: 'All eligible accounts are at their concurrency cap. Retry shortly.',
          },
        }));
      }
      return;
    }
    // Release by identity, not index: a reload that re-indexed accounts between
    // admit and release must not decrement the wrong account's slot.
    const admitted = account;
    let upstreamRes;
    try {
      upstreamRes = await upstreamFetch(upstreamUrl, {
        method,
        headers,
        body: ['GET', 'HEAD'].includes(method) ? undefined : sendBody,
        redirect: 'manual',
      }, sx, route);
    } finally {
      accountManager.releaseAccount(admitted);
    }

    // Extract rate limit headers
    const rateLimitHeaders = {};
    for (const [key, value] of upstreamRes.headers.entries()) {
      if (key.startsWith('anthropic-ratelimit-')) {
        rateLimitHeaders[key] = value;
      }
    }
    accountManager.updateQuota(account.index, rateLimitHeaders);

    // Any non-429 response is live proof a rate-limit hold no longer binds —
    // this is what lets a revalidation probe (a throttled account selected by
    // _selectProbe) clear its own hold and return the fleet to service.
    if (upstreamRes.status !== 429) accountManager.clearRateLimited(account.index);

    // A live 401 is account-local authentication evidence, never a fleet-wide
    // quota state. OAuth gets one forced refresh per account per request; a
    // second 401 after refreshed credentials (or an API-key 401) quarantines
    // only that account and fails over within the existing bounded retry walk.
    if (upstreamRes.status === 401) {
      await upstreamRes.body?.cancel();
      ctx.authRefreshTried ||= new Set();
      let validation = null;
      if (account.type === 'oauth' && account.refreshToken
          && !ctx.authRefreshTried.has(account.index)) {
        ctx.authRefreshTried.add(account.index);
        validation = await accountManager.ensureTokenFresh(account.index, true);
        if (validation?.ok && retryCount < maxRetries) {
          console.log(`[TeamClaude] Authentication rejected for "${account.name}" — retrying once with refreshed credentials`);
          if (res.destroyed) return;
          return forwardRequest(req, res, body, accountManager, upstream, retryCount, hooks, reqId, ctx, logDir, sx, route);
        }
      }

      // A transient refresh transport failure is not proof the refresh token is
      // bad. Exclude the account only for this request; all definitive cases are
      // quarantined until a credential update or explicit re-enable revalidates.
      if (validation?.classification !== 'transient') {
        accountManager.markAuthenticationFailed(account.index);
      }
      ctx.tried.add(account.index);
      if (retryCount < maxRetries) {
        if (res.destroyed) return;
        return forwardRequest(req, res, body, accountManager, upstream, retryCount + 1, hooks, reqId, ctx, logDir, sx, route);
      }
    }

    // Two kinds of 429 are handled differently below: a quota rejection rotates
    // immediately; a transient throttle pauses the affected account and fails
    // over only this request when another account is already eligible.
    if (upstreamRes.status === 429) {
      // Clamp Retry-After to a sane window: missing/invalid falls back to 60s,
      // and out-of-range values are bounded to [1, 300]. A negative value would
      // otherwise bypass the wait cap — setTimeout returns immediately and a
      // pause/hold would be armed in the past.
      let retryAfter = parseInt(upstreamRes.headers.get('retry-after'), 10);
      if (Number.isNaN(retryAfter)) retryAfter = 60;
      // Discard the 429 response body
      await upstreamRes.body?.cancel();

      // Durable quota exhaustion vs. a transient rate limit. A "rejected" unified
      // status means a quota bucket is spent, so waiting and retrying the SAME
      // account is futile — switch to another account now (updateQuota above
      // already recorded the spent bucket's utilization from the headers).
      const rl = rateLimitHeaders;
      const generalRejected = rl['anthropic-ratelimit-unified-5h-status'] === 'rejected'
        || rl['anthropic-ratelimit-unified-7d-status'] === 'rejected';
      const fableRejected = rl['anthropic-ratelimit-unified-7d_oi-status'] === 'rejected' && !generalRejected;
      if ((generalRejected || fableRejected) && retryCount < maxRetries) {
        // A Fable-only rejection leaves the account fine for other models, so we
        // do NOT throttle it globally — the recorded Fable utilization makes
        // selection skip it for Fable requests only. A general rejection spends a
        // shared bucket, so hold the whole account for its reset window.
        if (fableRejected) {
          console.log(`[TeamClaude] Fable weekly exhausted on "${account.name}" — switching account for this Fable request`);
        } else {
          const hold = Math.min(Math.max(retryAfter, 1), 3600);
          console.log(`[TeamClaude] Quota rejection (429) on "${account.name}" — throttling ${hold}s and switching account`);
          accountManager.markRateLimited(account.index, hold);
        }
        ctx.tried.add(account.index);
        if (res.destroyed) return;
        return forwardRequest(req, res, body, accountManager, upstream, retryCount + 1, hooks, reqId, ctx, logDir, sx, route);
      }

      retryAfter = Math.min(Math.max(retryAfter, 1), 300);

      // sx.org failover: 429s are IP-based, so retry via the proxy's egress IP.
      // 'always' is already on sx; '429' switches direct→sx now and skips the
      // wait (a fresh IP isn't throttled). Also arm the sticky window for MITM.
      const nextUseSx = !!(sx?.useOn429());
      const switchingToSx = nextUseSx && !route;
      sx?.noteRateLimited(retryAfter);

      // This is a rate-limit 429 (per-minute throttle), NOT quota exhaustion.
      // Pause this account so concurrent requests wait in admit() instead of
      // cascading across the fleet. A bounded per-request failover below may use
      // an already-eligible alternative; otherwise the same-account wait remains.
      accountManager.pauseAccount(account.index, Math.min(retryAfter, RATE_LIMIT_ABSORB_MAX_SECONDS));

      // sx fresh-IP retry (still the same account) takes precedence over waiting.
      // Bounded by retryCount like the inline-wait path below, so a persistently
      // 429ing upstream can't loop forever through sx.
      if (switchingToSx && retryCount < maxRetries) {
        console.log(`[TeamClaude] 429 on "${account.name}" — retrying via sx.org (fresh egress IP)`);
        if (res.destroyed) return;
        return forwardRequest(req, res, body, accountManager, upstream, retryCount + 1, hooks, reqId, ctx, logDir, sx, nextUseSx);
      }

      // Fail over only this request when another account is already eligible.
      // The current account remains paused-but-selectable for other requests,
      // preserving the anti-herd admission gate while avoiding a needless 429
      // for a request that the existing pool can serve.
      if (ctx.pinnedIndex == null && retryCount < maxRetries) {
        const nextTried = new Set(ctx.tried);
        nextTried.add(account.index);
        const alternatives = accountManager.getAvailabilitySummary(
          nextTried, ctx.model, ctx.advisorModel,
        );
        if (alternatives.counts.available > 0) {
          ctx.tried.add(account.index);
          console.log(`[TeamClaude] Transient 429 on "${account.name}" — failing over this request to an available account`);
          if (res.destroyed) return;
          return forwardRequest(req, res, body, accountManager, upstream, retryCount + 1, hooks, reqId, ctx, logDir, sx, nextUseSx);
        }
      }

      // Absorb short waits inline on the same account — the client never sees the
      // 429. Bounded by retryCount (maxRetries = account count) so a persistently
      // rate-limited account can't loop forever tying up the connection.
      if (retryAfter <= RATE_LIMIT_ABSORB_MAX_SECONDS && retryCount < maxRetries) {
        console.log(`[TeamClaude] Rate-limit 429 on "${account.name}" — waiting ${retryAfter}s, retrying same account (no switch)`);
        await new Promise(resolve => setTimeout(resolve, retryAfter * 1000));
        if (res.destroyed) return;
        return forwardRequest(req, res, body, accountManager, upstream, retryCount + 1, hooks, reqId, ctx, logDir, sx, nextUseSx);
      }

      // Longer retry-after (or retries exhausted): don't hold the connection and
      // don't rotate — surface the 429 with retry-after so the client backs off.
      // The pause above keeps other requests off this account meanwhile.
      console.log(`[TeamClaude] Rate-limit 429 on "${account.name}" — retry-after ${retryAfter}s over inline cap; returning 429 to client (no switch)`);
      ctx.status = 429;
      if (!res.headersSent && !res.destroyed) {
        res.writeHead(429, { 'Content-Type': 'application/json', 'retry-after': String(retryAfter) });
        res.end(JSON.stringify({ type: 'error', error: { type: 'rate_limit_error', message: `Rate limited; retry in ${retryAfter}s.` } }));
      }
      return;
    }

    // Bounded transient-upstream (502/503/504/529) failover + whole-pool backoff.
    // A 529 "overloaded" or a gateway 5xx is not account-specific credential
    // evidence — it is a transient upstream condition, so fail this request over
    // to another eligible account (like a transport error), and when EVERY
    // eligible account has hit it this request, apply a bounded, disconnect-
    // cancellable pool backoff before re-walking. serverErrorRetries caps the
    // total attempts and 0 disables the whole path (surface the status verbatim).
    if (TRANSIENT_UPSTREAM_STATUSES.has(upstreamRes.status)) {
      const budget = accountManager.serverErrorRetries;
      const attempts = ctx.serverErrorAttempts || 0;
      if (budget > 0 && attempts < budget && !res.destroyed) {
        // We are failing over: drop this account's body so the socket is freed.
        // (When we instead surface the status below, the body is left intact so
        // the real upstream error payload streams through to the client.)
        await upstreamRes.body?.cancel();
        ctx.serverErrorAttempts = attempts + 1;
        ctx.tried5xx ||= new Set();
        ctx.tried.add(account.index);
        ctx.tried5xx.add(account.index);
        const alt = accountManager.getAvailabilitySummary(ctx.tried, ctx.model, ctx.advisorModel);
        if (alt.counts.available === 0) {
          // Whole eligible pool returned a transient upstream error this request:
          // back off (bounded, cancelled immediately if the client disconnects),
          // then re-open only the 5xx-excluded accounts for one more walk. The
          // auth/transport exclusions in ctx.tried stay excluded.
          const round = ctx.poolBackoffRounds = (ctx.poolBackoffRounds || 0) + 1;
          const wait = Math.min(accountManager.poolBackoff.baseMs * 2 ** (round - 1), accountManager.poolBackoff.maxMs);
          console.log(`[TeamClaude] Whole pool returned ${upstreamRes.status} — backing off ${wait}ms (round ${round}) before re-walk`);
          const cancelled = await delayOrAbort(wait, () => res.destroyed);
          if (cancelled || res.destroyed) return;
          for (const i of ctx.tried5xx) ctx.tried.delete(i);
          ctx.tried5xx.clear();
        } else {
          console.log(`[TeamClaude] Upstream ${upstreamRes.status} on "${account.name}" — failing over to an eligible account`);
        }
        return forwardRequest(req, res, body, accountManager, upstream, retryCount + 1, hooks, reqId, ctx, logDir, sx, route);
      }
      // budget 0 / attempts exhausted / client gone → surface the upstream status
      // to the client below (no infinite retry; retries=0 disables backoff).
    }

    // Log the request head (once) followed by the response headers, streaming
    // to disk from here on.
    logRequestHead();
    getLog()?.write(`\n\n=== RESPONSE ${upstreamRes.status} ===\n${formatHeaders(upstreamRes.headers)}`);

    ctx.status = upstreamRes.status;

    // Build response headers (skip hop-by-hop and encoding headers). The
    // connection-specific names are also illegal on an HTTP/2 response — when
    // this runs behind the MITM's h2 server, writeHead would otherwise throw.
    const responseHeaders = {};
    for (const [key, value] of upstreamRes.headers.entries()) {
      if (CONNECTION_SPECIFIC_HEADERS.has(key)) continue;
      // Strip content-encoding/content-length since fetch may auto-decompress
      if (key === 'content-encoding' || key === 'content-length') continue;
      responseHeaders[key] = value;
    }

    res.writeHead(upstreamRes.status, responseHeaders);

    if (!upstreamRes.body) {
      const l = getLog();
      if (l) { l.write('\n\n=== RESPONSE BODY ===\n(empty)'); l.end(); }
      res.end();
      return;
    }

    const contentType = upstreamRes.headers.get('content-type') || '';
    const isStreaming = contentType.includes('text/event-stream');

    if (isStreaming) {
      // Stream each chunk straight to the log as it is relayed — never hold the
      // whole (potentially ~1M-token) SSE body in memory.
      const l = getLog();
      const bw = l ? l.bodyWriter('RESPONSE BODY (streamed)', contentType) : null;
      await streamResponse(upstreamRes.body, res, account.index, accountManager, bw);
      l?.end();
    } else {
      const buf = Buffer.from(await upstreamRes.arrayBuffer());
      extractUsageFromBody(buf, account.index, accountManager);
      const l = getLog();
      if (l) { l.body('RESPONSE BODY', buf, contentType); l.end(); }
      res.end(buf);
    }
  } catch (err) {
    console.error(`[TeamClaude] Upstream error (account "${account.name}"):`, err.message);

    logRequestHead();
    const l = getLog();
    if (l) { l.write(`\n\n=== ERROR ===\n${err.stack || err.message}`); l.end(); }

    const isTransient = err instanceof Error &&
      (err.code === 'TEAMCLAUDE_HEADERS_TIMEOUT' || err.code === 'TEAMCLAUDE_BODY_TIMEOUT' ||
        err.name === 'TimeoutError' || err.name === 'AbortError' ||
        err.message.includes('fetch failed') ||
        err.code === 'ECONNRESET' || err.code === 'ECONNREFUSED' ||
        err.code === 'ETIMEDOUT' || err.code === 'UND_ERR_CONNECT_TIMEOUT' ||
        err.code === 'UND_ERR_HEADERS_TIMEOUT' || err.code === 'UND_ERR_BODY_TIMEOUT');

    // Transient network errors (including a stale-socket headers/body timeout):
    // close the connection and let the client retry. Failing over to another
    // account would not help (the poisoned fetch pool is process-wide), but the
    // fast failure lets Node evict the dead socket so the retry reconnects
    // cleanly. If headers were already sent (a mid-stream body timeout), destroy
    // is the only option — the client sees a broken response and retries.
    if (isTransient) {
      res.destroy();
      return;
    }

    // Any other thrown error is a transport/stream failure, NOT proof the
    // account's credentials are bad — a bad credential comes back as a 401
    // *response*, never a throw. So don't sideline the account (that would drop
    // a healthy account from rotation until a credential change). Instead skip
    // it for the rest of THIS request only and fail over to another account.
    if (retryCount < maxRetries && !res.headersSent) {
      ctx.tried.add(account.index);
      return forwardRequest(req, res, body, accountManager, upstream, retryCount + 1, hooks, reqId, ctx, logDir, sx, route);
    }
    ctx.status = 502;

    if (!res.headersSent) {
      res.writeHead(502, { 'Content-Type': 'application/json' });
      res.end(JSON.stringify({
        type: 'error',
        error: { type: 'proxy_error', message: `Upstream error: ${err.message}` },
      }));
    } else if (!res.writableEnded) {
      // Error after headers were already sent (mid-stream) and it wasn't
      // classified transient: we can't send a status or fail over, and
      // streamResponse deliberately skipped res.end(). Destroy so the client
      // sees a broken response and retries instead of hanging on an open socket.
      res.destroy();
    }
  }
}

// Idle deadline for the RESPONSE BODY, complementing the headers timeout in
// upstream-fetch.js. The headers guard only covers time-to-first-byte; once
// headers arrive it is disarmed, so a network drop AFTER the stream starts would
// otherwise hang the read forever (the SSE completion just goes silent mid-way).
// This watchdog resets on every chunk, so a long but healthy stream is never
// cut — it fires only when the socket produces nothing for the whole window,
// converting a mid-stream hang into a fast failure that evicts the dead socket
// (reader.cancel destroys the underlying connection on both the direct-fetch and
// the sx-tunnel path, since both hand back a web ReadableStream). Override with
// TEAMCLAUDE_UPSTREAM_BODY_TIMEOUT_MS.
const DEFAULT_BODY_IDLE_TIMEOUT_MS = 120_000;

function resolveBodyIdleTimeout() {
  const env = Number(process.env.TEAMCLAUDE_UPSTREAM_BODY_TIMEOUT_MS);
  return env > 0 ? env : DEFAULT_BODY_IDLE_TIMEOUT_MS;
}

// Race a single reader.read() against an inactivity deadline. Resolves to the
// read result, or rejects with a transient TEAMCLAUDE_BODY_TIMEOUT if no chunk
// arrives within `ms`. The pending read is abandoned on timeout; the caller
// cancels the reader (evicting the socket) in its finally block.
export function readWithIdleTimeout(reader, ms) {
  let timer;
  const timeout = new Promise((_, reject) => {
    timer = setTimeout(() => {
      const err = new Error(`upstream stream idle for ${ms}ms`);
      err.code = 'TEAMCLAUDE_BODY_TIMEOUT';
      reject(err);
    }, ms);
    timer.unref?.();
  });
  const read = reader.read();
  // If the timeout wins the race, `read` is abandoned; swallow any later
  // rejection so it can't surface as an unhandledRejection.
  read.catch(() => {});
  return Promise.race([read, timeout]).finally(() => clearTimeout(timer));
}

/**
 * Stream an SSE response to the client, parsing usage data along the way.
 */
async function streamResponse(webStream, res, accountIndex, accountManager, bodyWriter) {
  const reader = webStream.getReader();
  const idleMs = resolveBodyIdleTimeout();
  const decoder = new TextDecoder();
  let sseBuffer = '';
  let errored = false;

  try {
    while (true) {
      const { done, value } = await readWithIdleTimeout(reader, idleMs);
      if (done) break;

      // Client disconnected — stop reading from upstream
      if (res.destroyed) break;

      // Forward chunk immediately
      const ok = res.write(value);

      // Append to the log as it streams (no whole-body buffering)
      if (bodyWriter) bodyWriter.chunk(Buffer.from(value));

      const text = decoder.decode(value, { stream: true });

      // Parse SSE events for usage tracking
      sseBuffer += text;
      const events = sseBuffer.split('\n\n');
      sseBuffer = events.pop(); // keep incomplete event

      for (const event of events) {
        parseSSEUsage(event, accountIndex, accountManager);
      }

      // Handle backpressure — also bail out if client disconnects,
      // because 'drain' will never fire on a destroyed socket
      if (!ok) {
        await new Promise(resolve => {
          // Remove BOTH listeners when either fires: otherwise the un-fired one
          // (usually 'close') stays attached and accumulates one leaked listener
          // per backpressure cycle over a long SSE stream to a slow client.
          const done = () => { res.off('drain', done); res.off('close', done); resolve(); };
          res.once('drain', done);
          res.once('close', done);
        });
        if (res.destroyed) break;
      }
    }

    // Parse any remaining buffer
    if (sseBuffer.trim()) {
      parseSSEUsage(sseBuffer, accountIndex, accountManager);
    }
  } catch (err) {
    // A mid-stream idle timeout (or any read error) means the upstream went
    // silent after headers. Rethrow to the caller's transient handler, which
    // destroys the client connection so the truncated stream is NOT ended
    // cleanly (a clean res.end() would look like a complete response and
    // suppress the client's retry). reader.cancel() in finally evicts the socket.
    errored = true;
    throw err;
  } finally {
    // Cancel upstream reader to stop consuming data nobody needs (and, on the
    // timeout path, to destroy the dead socket so the pool drops it).
    reader.cancel().catch(() => {});
    if (!errored && !res.writableEnded) res.end();
  }
}

function parseSSEUsage(event, accountIndex, accountManager) {
  const dataLine = event.split('\n').find(l => l.startsWith('data: '));
  if (!dataLine) return;

  try {
    const data = JSON.parse(dataLine.slice(6));
    if (data.type === 'message_start' && data.message?.usage) {
      accountManager.updateUsage(accountIndex, data.message.usage.input_tokens, 0);
    } else if (data.type === 'message_delta' && data.usage) {
      accountManager.updateUsage(accountIndex, 0, data.usage.output_tokens);
    }
  } catch {
    // not valid JSON, skip
  }
}

function extractUsageFromBody(buffer, accountIndex, accountManager) {
  try {
    const json = JSON.parse(buffer.toString());
    if (json.usage) {
      accountManager.updateUsage(accountIndex, json.usage.input_tokens, json.usage.output_tokens);
    }
  } catch {
    // not JSON or no usage
  }
}

// Rewrite the `model` field in a JSON request body using a per-account map.
// Returns the original buffer unchanged if the model isn't in the map or the
// body isn't valid JSON, so non-messages endpoints pass through safely.
// Exported for tests.
export function rewriteModel(body, modelMap) {
  try {
    const obj = JSON.parse(body.toString('utf8'));
    if (obj.model && modelMap[obj.model]) {
      obj.model = modelMap[obj.model];
      return Buffer.from(JSON.stringify(obj), 'utf8');
    }
  } catch { /* not JSON — pass through unchanged */ }
  return body;
}

function computeRetryAfter(accounts) {
  let soonest = Infinity;
  for (const acct of accounts) {
    const reset = acct.rateLimitedUntil || acct.quota.resetsAt;
    if (reset) {
      const ms = new Date(reset).getTime() - Date.now();
      if (ms < soonest) soonest = ms;
    }
  }
  return soonest === Infinity ? 60 : Math.max(1, Math.ceil(soonest / 1000));
}
