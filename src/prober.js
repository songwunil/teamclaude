// Opt-in background quota probe.
//
// DISABLED BY DEFAULT. When enabled (config.quotaProbeSeconds > 0), periodically
// reads an OAuth account's quota zero-spend /api/oauth/usage endpoint so idle
// accounts' utilization/reset stay fresh without waiting to rotate onto them.
// A sanctioned active-upstream feature (the other is the opt-in keep-warm
// scheduler, warmer.js); the proxy is otherwise passive. Unlike keep-warm, this
// probe reads a zero-spend endpoint and never consumes message quota.

import { fetchUsage } from './oauth.js';

export class Prober {
  constructor(accountManager, { intervalMs = 0, probeFn = fetchUsage, timeoutMs = 10_000, log = console.log } = {}) {
    this.am = accountManager;
    this.intervalMs = intervalMs;
    this.probeFn = probeFn;
    this.timeoutMs = timeoutMs;
    this.log = log;
    this.timer = null;
    this._running = false;
    this.lastRunStartedAt = null;
    this.lastRunFinishedAt = null;
    this.nextRunAt = intervalMs > 0 ? Date.now() + intervalMs : null;
    this.accountStatus = new Map();
  }

  start() {
    if (this.intervalMs > 0) this.reschedule(this.intervalMs);
  }

  /** Change interval at runtime (0 = off). Probes once immediately when on. */
  reschedule(intervalMs) {
    const wasOn = this.intervalMs > 0 && this.timer;
    this.intervalMs = intervalMs;
    if (this.timer) { clearInterval(this.timer); this.timer = null; }

    if (intervalMs > 0) {
      this.nextRunAt = Date.now() + intervalMs;
      // Immediate probe only on an off→on transition — not on every interval
      // change (mirrors warmer.js; avoids an extra burst when the interval is edited).
      if (!wasOn) this.probeAll().catch(() => {});
      this.timer = setInterval(() => this.probeAll().catch(() => {}), intervalMs);
      this.timer.unref?.();
      this.log(`[TeamClaude] Quota probe enabled (every ${Math.round(intervalMs / 1000)}s)`);
    } else if (wasOn) {
      this.nextRunAt = null;
      this.log('[TeamClaude] Quota probe disabled');
    }
  }

  stop() {
    if (this.timer) { clearInterval(this.timer); this.timer = null; }
    this.nextRunAt = null;
  }

  /** Probe every OAuth account once. Overlapping cycles are skipped. */
  async probeAll() {
    if (this._running) return;
    this._running = true;
    this.lastRunStartedAt = Date.now();
    this.nextRunAt = this.intervalMs > 0 ? this.lastRunStartedAt + this.intervalMs : null;
    try {
      const accounts = this.am.accounts.filter(account => account.type === 'oauth' && account.credential);
      await Promise.all(accounts.map(account => this.probeAccount(account)));
    } finally {
      this.lastRunFinishedAt = Date.now();
      this._running = false;
    }
  }

  async probeAccount(account) {
    const startedAt = Date.now();
    this._recordAccount(account, { status: 'running', startedAt });
    try {
      await this.am.ensureTokenFresh(account.index);
      let usage = await this._withTimeout(this.probeFn(account.credential));
      if (usage?.status === 401) {
        // Token rejected: force refresh and retry once.
        const refresh = await this.am.ensureTokenFresh(account.index, true);
        if (!refresh?.ok && refresh?.classification === 'authentication') {
          const finishedAt = Date.now();
          this._recordAccount(account, {
            status: 'error',
            error: 'authentication rejected',
            startedAt,
            finishedAt,
            durationMs: finishedAt - startedAt,
          });
          return { ok: false, classification: 'authentication' };
        }
        usage = await this._withTimeout(this.probeFn(account.credential));
      }

      if (!usage || usage.error) {
        const finishedAt = Date.now();
        const classification = usage?.status === 401 ? 'authentication' : 'transient';
        if (classification === 'authentication') {
          this.am.markAuthenticationFailed(account.index);
        }
        this._recordAccount(account, {
          status: usage?.error ? 'error' : 'timeout',
          error: usage?.error || 'probe timed out',
          startedAt,
          finishedAt,
          durationMs: finishedAt - startedAt,
        });
        return { ok: false, classification };
      }

      this.am.applyUsageData(account.index, usage);
      const finishedAt = Date.now();
      this._recordAccount(account, {
        status: 'ok',
        error: null,
        startedAt,
        finishedAt,
        durationMs: finishedAt - startedAt,
      });
      return { ok: true, classification: 'active' };
    } catch (err) {
      const finishedAt = Date.now();
      this._recordAccount(account, {
        status: 'error',
        error: err?.message || String(err),
        startedAt,
        finishedAt,
        durationMs: finishedAt - startedAt,
      });
      return { ok: false, classification: 'transient' };
    }
  }

  /**
   * Forced whole-fleet quota re-measure with explicit token renewal. Renews each
   * OAuth account's token (bounded single-flight) then reads its zero-spend usage,
   * so a stale persisted quota is replaced by live provider truth across the pool.
   * Runs inside the live server (via the remeasure control hook) so it never opens
   * a second process that could race the server's refresh-token writes. Returns an
   * HONEST M/N count with per-account status keyed by INDEX only — never a name,
   * email, token, or any credential. Sequential + account-bounded (no unbounded
   * fan-out); self-healing of a missing measurement rides on the same probe.
   */
  async forceRemeasureAll() {
    const accounts = this.am.accounts.filter(account => account.type === 'oauth' && account.credential);
    const results = [];
    for (const account of accounts) {
      // Explicit renewal before measuring; coalesces with any in-flight refresh.
      const refresh = await this.am.ensureTokenFresh(account.index, true);
      if (refresh && refresh.ok === false && refresh.classification === 'authentication') {
        this.am.markAuthenticationFailed(account.index);
        results.push({ index: account.index, status: 'authentication' });
        continue;
      }
      const probe = await this.probeAccount(account);
      results.push({
        index: account.index,
        status: probe?.ok ? 'measured' : (probe?.classification || 'error'),
      });
    }
    const measured = results.filter(r => r.status === 'measured').length;
    return { measured, total: results.length, accounts: results };
  }

  /**
   * Bounded self-heal of a single account whose GOVERNING weekly or Fable-weekly
   * measurement is missing (unknown reset). One zero-spend probe backfills it, so
   * routing decisions that depend on the Fable/weekly bucket self-correct even
   * when the periodic probe is disabled. Guarded by a per-account cooldown so it
   * can never loop; returns null when nothing needed healing or the cooldown is
   * still active. Compatible with official zero-spend probing (reuses probeAccount).
   */
  async healAccount(account, { now = Date.now(), cooldownMs = 60_000 } = {}) {
    if (!account || account.type !== 'oauth' || !account.credential) return null;
    if (account.disabled || account.status === 'error') return null;
    const q = account.quota || {};
    const missing = q.unified7dReset == null || q.unified7dFableReset == null;
    if (!missing) return null;
    const last = this._healAt?.get(account.name) || 0;
    if (now - last < cooldownMs) return null;
    (this._healAt ||= new Map()).set(account.name, now);
    return this.probeAccount(account);
  }

  getStatus() {
    return {
      enabled: this.intervalMs > 0,
      intervalSeconds: Math.round(this.intervalMs / 1000),
      running: this._running,
      lastRunStartedAt: iso(this.lastRunStartedAt),
      lastRunFinishedAt: iso(this.lastRunFinishedAt),
      nextRunAt: iso(this.nextRunAt),
      accounts: this.am.accounts.map(account => {
        const status = this.accountStatus.get(account.name);
        return {
          name: account.name,
          status: account.type === 'oauth' ? (status?.status || 'never') : 'not-applicable',
          lastProbedAt: iso(status?.finishedAt),
          startedAt: iso(status?.startedAt),
          durationMs: status?.durationMs ?? null,
          error: status?.error || null,
        };
      }),
    };
  }

  _recordAccount(account, status) {
    this.accountStatus.set(account.name, {
      ...(this.accountStatus.get(account.name) || {}),
      ...status,
    });
  }

  _withTimeout(promise) {
    return Promise.race([
      promise,
      new Promise(resolve => {
        const t = setTimeout(() => resolve(null), this.timeoutMs);
        t.unref?.();
      }),
    ]);
  }
}

function iso(ts) {
  return ts ? new Date(ts).toISOString() : null;
}
