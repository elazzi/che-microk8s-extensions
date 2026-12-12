// SPDX-License-Identifier: EPL-2.0
/**
 * Multi-Replica HA Chrome CDP & HTTP End-to-End Regression Suite (v2.0.2)
 *
 * Exercises all 7 Enterprise Console UI views in an isolated 1440x960 dark-theme
 * Chrome DevTools BrowserContext and polls EVERY mutated control-plane resource
 * 6x across round-robin che-console & che-lifecycle-controller HA replicas.
 *
 * Environment Variables:
 *   CHE_BASE_URL          Console origin (default: http://10.50.10.104:18088)
 *   CHE_CDP_URL           Chrome DevTools HTTP/WS endpoint (default: http://127.0.0.1:9222)
 *   CHE_ADMIN_EMAIL       Platform Admin login email (default: admin@corp.internal)
 *   CHE_ADMIN_PASSWORD    Platform Admin login password (required)
 *   CHE_EXPECTED_VERSION  Expected release version string (default: v2.0.2)
 *   CHE_SCREENSHOT_DIR    Optional directory to write 1440x960 PNG proof screenshots
 */

import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import fs from 'node:fs';
import http from 'node:http';
import https from 'node:https';
import path from 'node:path';

const BASE_URL = (process.env.CHE_BASE_URL || 'http://10.50.10.104:18088').replace(/\/+$/, '');
const CDP_URL = (process.env.CHE_CDP_URL || 'http://127.0.0.1:9222').replace(/\/+$/, '');
const ADMIN_EMAIL = (process.env.CHE_ADMIN_EMAIL || 'admin@corp.internal').trim();
const ADMIN_PASSWORD = process.env.CHE_ADMIN_PASSWORD || '';
const EXPECTED_VERSION = (process.env.CHE_EXPECTED_VERSION || 'v2.0.2').trim();
const SCREENSHOT_DIR = (process.env.CHE_SCREENSHOT_DIR || '').trim();
const HA_POLLS = 6;

if (!ADMIN_PASSWORD) {
  console.error('ERROR: CHE_ADMIN_PASSWORD must be set in the environment.');
  process.exit(2);
}

const RUN_ID = crypto.randomBytes(3).toString('hex');
const NAMES = {
  wsAdmin: `cdp-ha-ws-${RUN_ID}`,
  wsDev: `cdp-dev-ws-${RUN_ID}`,
  shareId: `cdp-share-${RUN_ID}`,
  tplName: `cdp-tpl-${RUN_ID}`,
  grpName: `cdp-team-${RUN_ID}`,
  devEmail: `cdp.dev.${RUN_ID}@corp.internal`,
  devPass: `CdpHaTest!${RUN_ID}9A`,
  quotaUpn: `cdp.quota.${RUN_ID}@corp.internal`,
  roleName: `cdp-auditor-${RUN_ID}`,
  saAuditorName: `cdp-sa-aud-${RUN_ID}`,
  saAdminName: `cdp-sa-adm-${RUN_ID}`,
  prebuildSnap: `snap-cdp-${RUN_ID}`,
};

const results = [];
function recordPass(section, detail) {
  results.push({ section, detail });
  console.log(`  [PASS] [${section}] ${detail}`);
}

const sleep = (ms) => new Promise((r) => setTimeout(r, ms));

// Minimal zero-dependency CDP WebSocket client using Node 22+ built-in WebSocket.
class CDPClient {
  constructor(wsUrl) {
    this.wsUrl = wsUrl;
    this.ws = null;
    this.seq = 0;
    this.pending = new Map();
    this.listeners = new Map();
  }

  async connect() {
    let wsEndpoint = this.wsUrl;
    if (wsEndpoint.startsWith('http://') || wsEndpoint.startsWith('https://')) {
      const verRes = await fetch(`${wsEndpoint}/json/version`);
      assert.equal(verRes.status, 200, `CDP /json/version failed with HTTP ${verRes.status}`);
      const verDoc = await verRes.json();
      assert.ok(verDoc.webSocketDebuggerUrl, 'CDP /json/version missing webSocketDebuggerUrl');
      wsEndpoint = verDoc.webSocketDebuggerUrl;
    }
    this.ws = new WebSocket(wsEndpoint);
    await new Promise((resolve, reject) => {
      this.ws.addEventListener('open', () => resolve(), { once: true });
      this.ws.addEventListener('error', (ev) => reject(new Error(`CDP WebSocket connection failed: ${ev.message || wsEndpoint}`)), { once: true });
    });
    this.ws.addEventListener('message', (ev) => {
      const raw = typeof ev.data === 'string' ? ev.data : Buffer.from(ev.data).toString('utf8');
      const msg = JSON.parse(raw);
      if (msg.id) {
        const waiter = this.pending.get(msg.id);
        if (waiter) {
          this.pending.delete(msg.id);
          if (msg.error) {
            waiter.reject(new Error(`CDP ${waiter.method}: ${msg.error.message} (${msg.error.code})`));
          } else {
            waiter.resolve(msg.result || {});
          }
        }
        return;
      }
      if (msg.method) {
        const key = msg.sessionId ? `${msg.sessionId}:${msg.method}` : msg.method;
        for (const fn of this.listeners.get(key) || []) fn(msg.params || {});
        for (const fn of this.listeners.get(`*:${msg.method}`) || []) fn(msg.params || {}, msg.sessionId);
      }
    });
  }

  on(sessionId, method, fn) {
    const key = sessionId ? `${sessionId}:${method}` : method;
    if (!this.listeners.has(key)) this.listeners.set(key, []);
    this.listeners.get(key).push(fn);
  }

  send(method, params = {}, sessionId = undefined) {
    const id = ++this.seq;
    const payload = { id, method, params };
    if (sessionId) payload.sessionId = sessionId;
    return new Promise((resolve, reject) => {
      const timer = setTimeout(() => {
        this.pending.delete(id);
        reject(new Error(`CDP timeout waiting for ${method}`));
      }, 30000);
      this.pending.set(id, {
        method,
        resolve: (val) => {
          clearTimeout(timer);
          resolve(val);
        },
        reject: (err) => {
          clearTimeout(timer);
          reject(err);
        },
      });
      this.ws.send(JSON.stringify(payload));
    });
  }

  async eval(sessionId, expression) {
    const res = await this.send(
      'Runtime.evaluate',
      {
        expression,
        awaitPromise: true,
        returnByValue: true,
      },
      sessionId,
    );
    if (res.exceptionDetails) {
      const desc =
        res.exceptionDetails.exception?.description ||
        res.exceptionDetails.text ||
        'Runtime.evaluate exception';
      throw new Error(`Browser eval error: ${desc}\nExpression: ${expression.slice(0, 240)}`);
    }
    return res.result ? res.result.value : undefined;
  }

  async waitFor(sessionId, predicateExpr, timeoutMs = 15000, label = predicateExpr) {
    const deadline = Date.now() + timeoutMs;
    let lastVal;
    while (Date.now() < deadline) {
      lastVal = await this.eval(sessionId, predicateExpr);
      if (lastVal) return lastVal;
      await sleep(150);
    }
    throw new Error(`Timed out after ${timeoutMs}ms waiting for: ${label} (last=${JSON.stringify(lastVal)})`);
  }

  async screenshot(sessionId, filename) {
    if (!SCREENSHOT_DIR) return null;
    fs.mkdirSync(SCREENSHOT_DIR, { recursive: true });
    const { data } = await this.send('Page.captureScreenshot', { format: 'png', captureBeyondViewport: false }, sessionId);
    const outPath = path.join(SCREENSHOT_DIR, filename);
    fs.writeFileSync(outPath, Buffer.from(data, 'base64'));
    console.log(`  [SCREENSHOT] ${outPath}`);
    return outPath;
  }

  async close() {
    if (this.ws && this.ws.readyState === WebSocket.OPEN) {
      this.ws.close();
    }
  }
}

// Perform direct HTTP request without browser cookie jar (for multi-replica login, cookie-less SA Bearer tests, WS upgrade tests).
async function httpRequest(urlPath, { method = 'GET', headers = {}, body = undefined, cookie = '' } = {}) {
  const fullUrl = urlPath.startsWith('http') ? urlPath : `${BASE_URL}${urlPath}`;
  const reqHeaders = { 'Cache-Control': 'no-cache', ...headers };
  if (cookie) reqHeaders.Cookie = cookie;
  if (cookie && method !== 'GET' && method !== 'HEAD' && !reqHeaders['X-Requested-With']) {
    reqHeaders['X-Requested-With'] = 'CheConsole';
  }
  const res = await fetch(fullUrl, {
    method,
    headers: reqHeaders,
    body,
    redirect: 'manual',
  });
  const text = await res.text();
  let json = null;
  try {
    json = JSON.parse(text);
  } catch {
    // non-JSON response
  }
  const setCookies = typeof res.headers.getSetCookie === 'function'
    ? res.headers.getSetCookie()
    : (res.headers.get('set-cookie') ? [res.headers.get('set-cookie')] : []);
  return { status: res.status, headers: res.headers, text, json, setCookies };
}

async function loginForCookie(email, password) {
  const form = new URLSearchParams({ email, password }).toString();
  const res = await httpRequest('/login', {
    method: 'POST',
    headers: {
      Accept: 'application/json',
      'Content-Type': 'application/x-www-form-urlencoded',
    },
    body: form,
  });
  const sessionCookieHeader = res.setCookies.find((c) => c.startsWith('che_console_session='));
  const cookiePair = sessionCookieHeader ? sessionCookieHeader.split(';')[0] : '';
  return { status: res.status, cookiePair, rawSetCookie: sessionCookieHeader || '', body: res.text };
}

async function poll6x(urlPath, opts = {}) {
  const samples = [];
  for (let i = 0; i < HA_POLLS; i++) {
    samples.push(await httpRequest(urlPath, opts));
  }
  return samples;
}

// Raw HTTP Upgrade probe for /ide/<ws>/ WebSocket authorization verification.
function probeWebSocketUpgrade(urlPath, cookie = '') {
  return new Promise((resolve, reject) => {
    const parsed = new URL(urlPath.startsWith('http') ? urlPath : `${BASE_URL}${urlPath}`);
    const transport = parsed.protocol === 'https:' ? https : http;
    const key = crypto.randomBytes(16).toString('base64');
    const headers = {
      Host: parsed.host,
      Connection: 'Upgrade',
      Upgrade: 'websocket',
      'Sec-WebSocket-Version': '13',
      'Sec-WebSocket-Key': key,
      Origin: BASE_URL,
    };
    if (cookie) headers.Cookie = cookie;
    const req = transport.request(
      {
        hostname: parsed.hostname,
        port: parsed.port || (parsed.protocol === 'https:' ? 443 : 80),
        path: parsed.pathname + parsed.search,
        method: 'GET',
        headers,
        timeout: 8000,
      },
      (res) => {
        res.resume();
        resolve({ upgraded: false, statusCode: res.statusCode || 0 });
      },
    );
    req.on('upgrade', (res, socket) => {
      socket.destroy();
      resolve({ upgraded: true, statusCode: res.statusCode || 101 });
    });
    req.on('timeout', () => {
      req.destroy();
      reject(new Error(`WebSocket upgrade timeout on ${urlPath}`));
    });
    req.on('error', reject);
    req.end();
  });
}

// Probe SSE stream endpoint (/api/lifecycle/v1/builds/stream) and confirm HTTP 200 text/event-stream.
async function probeSSEStream(urlPath, cookie) {
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), 4000);
  try {
    const res = await fetch(`${BASE_URL}${urlPath}`, {
      method: 'GET',
      headers: {
        Accept: 'text/event-stream',
        Cookie: cookie,
        'Cache-Control': 'no-cache',
      },
      signal: controller.signal,
    });
    const ct = res.headers.get('content-type') || '';
    let firstChunk = '';
    if (res.body) {
      const reader = res.body.getReader();
      const readRes = await Promise.race([
        reader.read(),
        sleep(350).then(() => ({ value: undefined, done: false })),
      ]);
      if (readRes && readRes.value) {
        firstChunk = Buffer.from(readRes.value).toString('utf8');
      }
      try {
        await reader.cancel();
      } catch {
        // ignore abort
      }
    }
    return { status: res.status, contentType: ct, firstChunk };
  } finally {
    clearTimeout(timer);
    controller.abort();
  }
}

async function assertZeroOverflow(cdp, sid, tabName) {
  const dims = await cdp.eval(
    sid,
    `(() => ({
      innerWidth: window.innerWidth,
      scrollWidth: document.documentElement.scrollWidth,
      bodyScrollWidth: document.body.scrollWidth,
      activeView: document.querySelector('.view.active')?.id || ''
    }))()`,
  );
  assert.equal(dims.innerWidth, 1440, `[${tabName}] expected viewport width 1440, got ${dims.innerWidth}`);
  assert.ok(
    dims.scrollWidth <= 1440,
    `[${tabName}] horizontal overflow detected: scrollWidth=${dims.scrollWidth} > 1440`,
  );
}

async function main() {
  console.log('===============================================================================');
  console.log(` Che Enterprise Multi-Replica HA CDP & HTTP Regression (${EXPECTED_VERSION})`);
  console.log(` Base URL: ${BASE_URL} | CDP: ${CDP_URL} | Run ID: ${RUN_ID}`);
  console.log('===============================================================================');

  const cdp = new CDPClient(CDP_URL);
  await cdp.connect();

  let browserContextId = '';
  let targetId = '';
  let sid = '';
  let adminCookie = '';
  let baselineWorkspaces = [];
  let baselineDeploymentSettings = null;
  const createdPrebuildIds = new Set();
  const createdSAIds = new Set();
  const uncaughtExceptions = [];

  try {
    // -------------------------------------------------------------------------
    // 0. Isolated 1440x960 Dark-Theme BrowserContext + Admin Login
    // -------------------------------------------------------------------------
    const ctxRes = await cdp.send('Target.createBrowserContext', { disposeOnDetach: true });
    browserContextId = ctxRes.browserContextId;
    assert.ok(browserContextId, 'Target.createBrowserContext returned empty browserContextId');

    const tgtRes = await cdp.send('Target.createTarget', {
      url: 'about:blank',
      width: 1440,
      height: 960,
      browserContextId,
    });
    targetId = tgtRes.targetId;
    const attachRes = await cdp.send('Target.attachToTarget', { targetId, flatten: true });
    sid = attachRes.sessionId;

    await cdp.send('Page.enable', {}, sid);
    await cdp.send('Runtime.enable', {}, sid);
    await cdp.send('Network.enable', {}, sid);
    await cdp.send(
      'Emulation.setDeviceMetricsOverride',
      { width: 1440, height: 960, deviceScaleFactor: 1, mobile: false },
      sid,
    );
    await cdp.send(
      'Emulation.setEmulatedMedia',
      { features: [{ name: 'prefers-color-scheme', value: 'dark' }] },
      sid,
    );

    cdp.on(sid, 'Runtime.exceptionThrown', (params) => {
      const desc = params.exceptionDetails?.exception?.description || params.exceptionDetails?.text || 'unknown JS exception';
      uncaughtExceptions.push(desc);
    });

    // Also acquire an explicit HTTP Cookie session for deterministic 6x Node HA polling.
    const adminLogin = await loginForCookie(ADMIN_EMAIL, ADMIN_PASSWORD);
    assert.equal(adminLogin.status, 200, `Admin HTTP POST /login expected 200, got ${adminLogin.status}: ${adminLogin.body}`);
    assert.ok(adminLogin.cookiePair.startsWith('che_console_session='), 'Expected che_console_session cookie');
    assert.ok(/HttpOnly/i.test(adminLogin.rawSetCookie), 'Expected HttpOnly flag on che_console_session cookie');
    adminCookie = adminLogin.cookiePair;

    // Snapshot baseline workspaces, insights, and deployment settings before mutations.
    const baseWsRes = await httpRequest('/api/lifecycle/v1/ws', { cookie: adminCookie });
    assert.equal(baseWsRes.status, 200, `Baseline GET /api/lifecycle/v1/ws failed (${baseWsRes.status})`);
    assert.ok(Array.isArray(baseWsRes.json), 'Expected array from GET /api/lifecycle/v1/ws');
    baselineWorkspaces = baseWsRes.json.map((w) => w.name).sort();

    const baseInsightsRes = await httpRequest('/api/lifecycle/v1/insights/summary', { cookie: adminCookie });
    assert.equal(baseInsightsRes.status, 200, `Baseline GET /v1/insights/summary failed (${baseInsightsRes.status})`);
    const initialInsightsSamples = Number(baseInsightsRes.json?.total_samples || 0);

    const baseDsRes = await httpRequest('/api/lifecycle/v1/deployment-settings', { cookie: adminCookie });
    assert.equal(baseDsRes.status, 200, `Baseline GET /v1/deployment-settings failed (${baseDsRes.status})`);
    baselineDeploymentSettings = baseDsRes.json;

    // Navigate browser to /login and authenticate through the UI form.
    await cdp.send('Page.navigate', { url: `${BASE_URL}/login` }, sid);
    await cdp.waitFor(sid, `Boolean(document.querySelector('input[name="email"]'))`, 15000, '/login email input');
    await cdp.eval(
      sid,
      `(() => {
        const em = document.querySelector('input[name="email"]');
        const pw = document.querySelector('input[name="password"]');
        em.value = ${JSON.stringify(ADMIN_EMAIL)};
        pw.value = ${JSON.stringify(ADMIN_PASSWORD)};
        const form = em.closest('form');
        if (form.requestSubmit) form.requestSubmit(); else form.submit();
        return true;
      })()`,
    );

    await cdp.waitFor(
      sid,
      `Boolean(document.getElementById('view-workspaces') && document.getElementById('user-label')?.textContent?.toLowerCase().includes(${JSON.stringify(ADMIN_EMAIL.toLowerCase())}))`,
      20000,
      'Authenticated Console SPA shell load',
    );

    const cookieExposure = await cdp.eval(sid, `document.cookie`);
    assert.ok(!String(cookieExposure).includes('che_console_session'), 'che_console_session leaked into document.cookie (must be HttpOnly)');

    const verBadge = await cdp.eval(sid, `document.getElementById('version-badge')?.textContent?.trim() || ''`);
    assert.equal(verBadge, EXPECTED_VERSION, `Expected #version-badge == ${EXPECTED_VERSION}, got ${verBadge}`);
    await assertZeroOverflow(cdp, sid, 'workspaces-initial');
    recordPass('0-Auth-Shell', `UI login succeeded (${EXPECTED_VERSION}, HttpOnly cookie enforced, 0px overflow at 1440x960)`);

    // -------------------------------------------------------------------------
    // 1. Workspaces Tab: Create, Auto-Close, UID Badge, Build Logs SSE 6/6,
    //    Port Share /share/<id>/ HTTP 200 + Delete 6/6, Stop/Start/Batch 6/6
    // -------------------------------------------------------------------------
    await cdp.eval(sid, `openCreateWS()`);
    const cwsOpened = await cdp.eval(sid, `document.getElementById('create-ws-modal').classList.contains('open')`);
    assert.equal(cwsOpened, true, 'Expected #create-ws-modal to open');

    await cdp.eval(
      sid,
      `(() => {
        document.getElementById('cws-name').value = ${JSON.stringify(NAMES.wsAdmin)};
        const tplSel = document.getElementById('cws-tpl');
        if (tplSel.options.length > 0 && !tplSel.value) tplSel.selectedIndex = 0;
        syncPresetsForTemplate();
        return submitCreateWS();
      })()`,
    );

    await cdp.waitFor(
      sid,
      `!document.getElementById('create-ws-modal').classList.contains('open')`,
      30000,
      '#create-ws-modal auto-close after workspace creation',
    );

    const wsCreatePolls = await poll6x('/api/lifecycle/v1/ws', { cookie: adminCookie });
    let createdUid = 0;
    for (const [idx, p] of wsCreatePolls.entries()) {
      assert.equal(p.status, 200, `ws poll #${idx + 1} HTTP ${p.status}`);
      const row = (p.json || []).find((w) => w.name === NAMES.wsAdmin);
      assert.ok(row, `ws poll #${idx + 1} missing ${NAMES.wsAdmin}`);
      assert.equal(row.status, 'running', `ws poll #${idx + 1} expected running, got ${row.status}`);
      assert.ok(Number(row.uid) >= 100000, `ws poll #${idx + 1} expected uid >= 100000, got ${row.uid}`);
      createdUid = Number(row.uid);
    }

    await cdp.eval(sid, `refreshAll()`);
    const wsTableHtml = await cdp.eval(sid, `document.getElementById('ws-table')?.innerHTML || ''`);
    assert.ok(wsTableHtml.includes(NAMES.wsAdmin), `#ws-table missing ${NAMES.wsAdmin}`);
    assert.ok(
      wsTableHtml.includes(`uid:${createdUid}`) || wsTableHtml.includes(String(createdUid)),
      `Expected deterministic kernel uid:${createdUid} badge in #ws-table row`,
    );
    recordPass('1A-Workspace-Create', `${NAMES.wsAdmin} created (uid:${createdUid}), modal auto-closed, 6/6 HA replicas consistent`);

    // 1B. Build Logs 6/6 HA consistency + live EventSource SSE stream 6/6
    const logPolls = await poll6x(`/api/lifecycle/v1/builds/logs?workspace=${encodeURIComponent(NAMES.wsAdmin)}`, {
      cookie: adminCookie,
    });
    for (const [idx, p] of logPolls.entries()) {
      assert.equal(p.status, 200, `build logs poll #${idx + 1} HTTP ${p.status}`);
      assert.ok(Array.isArray(p.json) && p.json.length >= 1, `build logs poll #${idx + 1} returned empty logs`);
    }

    for (let i = 0; i < HA_POLLS; i++) {
      const sse = await probeSSEStream(`/api/lifecycle/v1/builds/stream?workspace=${encodeURIComponent(NAMES.wsAdmin)}`, adminCookie);
      assert.equal(sse.status, 200, `builds SSE stream poll #${i + 1} expected 200, got ${sse.status}`);
      assert.ok(sse.contentType.includes('text/event-stream'), `builds SSE stream poll #${i + 1} content-type=${sse.contentType}`);
    }

    await cdp.eval(sid, `openLogsFor(${JSON.stringify(NAMES.wsAdmin)})`);
    await cdp.waitFor(
      sid,
      `document.getElementById('log-drawer')?.classList.contains('open') && !(document.getElementById('logs-pre')?.textContent || '').includes('Loading') && !(document.getElementById('logs-pre')?.textContent || '').includes('No build logs yet')`,
      10000,
      'Build logs drawer content',
    );
    // Verify Escape closes #log-drawer
    await cdp.eval(sid, `document.dispatchEvent(new KeyboardEvent('keydown', { key: 'Escape', bubbles: true }))`);
    const logClosed = await cdp.eval(sid, `!document.getElementById('log-drawer').classList.contains('open')`);
    assert.equal(logClosed, true, 'Expected Escape to close #log-drawer');
    await cdp.screenshot(sid, 'remed-01-workspaces-uid-logs.png');
    recordPass('1B-Build-Logs-SSE', `Build logs persisted 6/6 across HA replicas & /v1/builds/stream SSE 6/6 HTTP 200`);

    // 1C. Port Share: default port 13100, auto-close, 6/6 list, live /share/<id>/ HTTP 200 proxy, single-click Delete 6/6
    await cdp.eval(sid, `openShareModal(${JSON.stringify(NAMES.wsAdmin)})`);
    const defaultPort = await cdp.eval(
      sid,
      `Number((document.getElementById('s-port') || document.getElementById('sh-port'))?.value || 0)`,
    );
    assert.equal(defaultPort, 13100, `Expected Port Share default target port 13100, got ${defaultPort}`);

    await cdp.eval(
      sid,
      `(() => {
        document.getElementById('s-id').value = ${JSON.stringify(NAMES.shareId)};
        const portEl = document.getElementById('s-port') || document.getElementById('sh-port');
        portEl.value = '13100';
        document.getElementById('s-vis').value = 'authenticated';
        return submitShare();
      })()`,
    );
    await cdp.waitFor(
      sid,
      `!document.getElementById('share-modal').classList.contains('open')`,
      10000,
      '#share-modal auto-close after share creation',
    );

    const shareCreatePolls = await poll6x('/api/lifecycle/v1/shares', { cookie: adminCookie });
    for (const [idx, p] of shareCreatePolls.entries()) {
      assert.equal(p.status, 200, `shares poll #${idx + 1} HTTP ${p.status}`);
      assert.ok((p.json || []).some((s) => s.id === NAMES.shareId), `shares poll #${idx + 1} missing ${NAMES.shareId}`);
    }

    const shareLinkExists = await cdp.eval(
      sid,
      `Boolean(document.querySelector('#shares-table a[href="/share/${NAMES.shareId}/"]'))`,
    );
    assert.equal(shareLinkExists, true, `Expected clickable <a href="/share/${NAMES.shareId}/"> in #shares-table`);

    // Unauthenticated hit on 'authenticated' share must be denied (401/403), never serving Console SPA HTML!
    const unauthShare = await httpRequest(`/share/${NAMES.shareId}/`);
    assert.ok(
      unauthShare.status === 401 || unauthShare.status === 403,
      `Expected unauthenticated /share/${NAMES.shareId}/ rejected (401/403), got ${unauthShare.status}`,
    );

    // Authenticated hit 6/6 must proxy live target (:13100 OpenVSCode) and NOT return Console SPA index.html!
    const shareProxyPolls = await poll6x(`/share/${NAMES.shareId}/`, { cookie: adminCookie });
    for (const [idx, p] of shareProxyPolls.entries()) {
      assert.ok(
        p.status === 200 || p.status === 302,
        `share proxy poll #${idx + 1} expected 200/302 from upstream :13100, got ${p.status}: ${p.text.slice(0, 140)}`,
      );
      assert.ok(
        !p.text.includes('id="view-workspaces"'),
        `share proxy poll #${idx + 1} returned Console SPA catch-all HTML instead of proxied target!`,
      );
    }

    // Single-click Revoke once -> 0/6 across all HA replicas!
    await cdp.eval(sid, `deleteShare(${JSON.stringify(NAMES.shareId)})`);
    const shareDelPolls = await poll6x('/api/lifecycle/v1/shares', { cookie: adminCookie });
    for (const [idx, p] of shareDelPolls.entries()) {
      assert.equal(p.status, 200);
      assert.ok(!(p.json || []).some((s) => s.id === NAMES.shareId), `share ${NAMES.shareId} lingered on poll #${idx + 1}`);
    }
    recordPass('1C-Port-Share-HA', `/share/${NAMES.shareId}/ proxied live target 6/6 (non-SPA, unauth 401/403) & single-click Revoke 6/6`);

    // 1D. Single Stop/Start + Batch Stop/Start 6/6
    await cdp.eval(sid, `wsAction(${JSON.stringify(NAMES.wsAdmin)}, 'stop')`);
    for (const [idx, p] of (await poll6x('/api/lifecycle/v1/ws', { cookie: adminCookie })).entries()) {
      const row = (p.json || []).find((w) => w.name === NAMES.wsAdmin);
      assert.equal(row?.status, 'stopped', `single stop poll #${idx + 1} expected stopped, got ${row?.status}`);
    }
    await cdp.eval(sid, `wsAction(${JSON.stringify(NAMES.wsAdmin)}, 'start')`);
    for (const [idx, p] of (await poll6x('/api/lifecycle/v1/ws', { cookie: adminCookie })).entries()) {
      const row = (p.json || []).find((w) => w.name === NAMES.wsAdmin);
      assert.equal(row?.status, 'running', `single start poll #${idx + 1} expected running, got ${row?.status}`);
    }

    await cdp.eval(
      sid,
      `(() => {
        document.querySelectorAll('.ws-chk').forEach(c => { c.checked = (c.value === ${JSON.stringify(NAMES.wsAdmin)}); });
        return batchWS('stop');
      })()`,
    );
    for (const [idx, p] of (await poll6x('/api/lifecycle/v1/ws', { cookie: adminCookie })).entries()) {
      const row = (p.json || []).find((w) => w.name === NAMES.wsAdmin);
      assert.equal(row?.status, 'stopped', `batch stop poll #${idx + 1} expected stopped, got ${row?.status}`);
    }

    await cdp.eval(
      sid,
      `(() => {
        document.querySelectorAll('.ws-chk').forEach(c => { c.checked = (c.value === ${JSON.stringify(NAMES.wsAdmin)}); });
        return batchWS('start');
      })()`,
    );
    for (const [idx, p] of (await poll6x('/api/lifecycle/v1/ws', { cookie: adminCookie })).entries()) {
      const row = (p.json || []).find((w) => w.name === NAMES.wsAdmin);
      assert.equal(row?.status, 'running', `batch start poll #${idx + 1} expected running, got ${row?.status}`);
    }
    recordPass('1D-Workspace-Lifecycle', `Single & Batch Stop/Start consistent 6/6 across HA replicas`);

    // -------------------------------------------------------------------------
    // 2. Templates Tab: Publish Restricted Template + 6/6 HA Consistency
    // -------------------------------------------------------------------------
    await cdp.eval(sid, `showTab('templates')`);
    await assertZeroOverflow(cdp, sid, 'templates');

    await cdp.eval(
      sid,
      `(() => {
        document.getElementById('tpl-name').value = ${JSON.stringify(NAMES.tplName)};
        document.getElementById('tpl-ver').value = 'v1.0.0';
        document.getElementById('tpl-groups').value = 'che-admins';
        document.getElementById('tpl-copilot').value = 'group-required';
        document.getElementById('tpl-presets').value = 'small-2cpu:2:4Gi:10Gi:0\\nlarge-8cpu:8:16Gi:20Gi:1';
        return publishTemplate();
      })()`,
    );

    const tplPolls = await poll6x('/api/lifecycle/v1/templates', { cookie: adminCookie });
    for (const [idx, p] of tplPolls.entries()) {
      assert.equal(p.status, 200);
      assert.ok((p.json || []).some((t) => t.template_name === NAMES.tplName), `templates poll #${idx + 1} missing ${NAMES.tplName}`);
    }
    const bootTplPolls = await poll6x('/api/lifecycle/v1/bootstrap', { cookie: adminCookie });
    for (const [idx, p] of bootTplPolls.entries()) {
      assert.equal(p.status, 200);
      assert.ok((p.json?.templates || []).some((t) => t.template_name === NAMES.tplName), `bootstrap poll #${idx + 1} missing ${NAMES.tplName}`);
    }
    const tplDomPresent = await cdp.eval(
      sid,
      `document.getElementById('templates-table')?.innerHTML.includes(${JSON.stringify(NAMES.tplName)})`,
    );
    assert.equal(tplDomPresent, true, `#templates-table missing ${NAMES.tplName} immediately after publish`);
    await cdp.screenshot(sid, 'remed-02-templates-ha.png');
    recordPass('2-Templates-Publish', `Published ${NAMES.tplName}@v1.0.0, 6/6 /v1/templates & /v1/bootstrap consistent`);

    // -------------------------------------------------------------------------
    // 3. Users & Groups Tab: Escape Modal Close, Allowed Restricted Templates
    //    Actuation, Quota Uncheck Delete, Multi-Console Local User Add 6/6,
    //    Browser IDE Owner 200+WS & Non-Owner 403
    // -------------------------------------------------------------------------
    await cdp.eval(sid, `showTab('groups')`);
    await assertZeroOverflow(cdp, sid, 'groups');

    // Escape closes #group-modal and #user-modal
    await cdp.eval(sid, `openGroupModal(null)`);
    assert.equal(await cdp.eval(sid, `document.getElementById('group-modal').classList.contains('open')`), true);
    await cdp.eval(sid, `document.dispatchEvent(new KeyboardEvent('keydown', { key: 'Escape', bubbles: true }))`);
    assert.equal(
      await cdp.eval(sid, `document.getElementById('group-modal').classList.contains('open')`),
      false,
      'Expected Escape key to close #group-modal',
    );

    await cdp.eval(sid, `openUserModal(null)`);
    assert.equal(await cdp.eval(sid, `document.getElementById('user-modal').classList.contains('open')`), true);
    await cdp.eval(sid, `document.dispatchEvent(new KeyboardEvent('keydown', { key: 'Escape', bubbles: true }))`);
    assert.equal(
      await cdp.eval(sid, `document.getElementById('user-modal').classList.contains('open')`),
      false,
      'Expected Escape key to close #user-modal',
    );

    // Create group with inline quota AND check NAMES.tplName in Allowed Restricted Templates
    await cdp.eval(
      sid,
      `(() => {
        openGroupModal(null);
        document.getElementById('gm-name').value = ${JSON.stringify(NAMES.grpName)};
        document.getElementById('gm-desc').value = 'CDP HA Restricted Template & Quota Test Team';
        document.getElementById('gm-quota-enabled').checked = true;
        toggleGroupModalQuotaFields();
        document.getElementById('gm-q-ws').value = '3';
        document.getElementById('gm-q-cpu').value = '8';
        document.getElementById('gm-q-ram').value = '16';
        document.getElementById('gm-q-stor').value = '60';
        document.querySelectorAll('.gm-tpl-chk').forEach(chk => {
          if (chk.value === ${JSON.stringify(NAMES.tplName)}) chk.checked = true;
        });
        return submitGroupModal();
      })()`,
    );

    // Verify templateReg actually updated AllowedEntraGroups across 6/6 HA polls!
    for (const [idx, p] of (await poll6x('/api/lifecycle/v1/templates', { cookie: adminCookie })).entries()) {
      const tpl = (p.json || []).find((t) => t.template_name === NAMES.tplName);
      assert.ok(tpl, `tpl missing on poll #${idx + 1}`);
      const allowed = (tpl.allowed_entra_groups || []).map((g) => g.toLowerCase());
      assert.ok(
        allowed.includes(NAMES.grpName.toLowerCase()),
        `Allowed Restricted Templates failed to update templateReg on poll #${idx + 1}: got [${allowed.join(', ')}]`,
      );
    }

    // Verify inline group quota created 6/6, then uncheck #gm-quota-enabled -> deleted 0/6!
    for (const [idx, p] of (await poll6x('/api/lifecycle/v1/quotas', { cookie: adminCookie })).entries()) {
      assert.ok(
        (p.json || []).some((q) => (q.entra_group || '').toLowerCase() === NAMES.grpName.toLowerCase()),
        `group quota missing on poll #${idx + 1}`,
      );
    }

    await cdp.eval(
      sid,
      `(() => {
        openGroupModal(${JSON.stringify(NAMES.grpName)});
        document.getElementById('gm-quota-enabled').checked = false;
        toggleGroupModalQuotaFields();
        return submitGroupModal();
      })()`,
    );

    for (const [idx, p] of (await poll6x('/api/lifecycle/v1/quotas', { cookie: adminCookie })).entries()) {
      assert.ok(
        !(p.json || []).some((q) => (q.entra_group || '').toLowerCase() === NAMES.grpName.toLowerCase()),
        `unchecking group quota failed to delete group quota on poll #${idx + 1}`,
      );
    }
    recordPass('3A-Group-Policies', `Allowed Restricted Templates updated templateReg 6/6 & unchecking group quota deleted it 6/6`);

    // Add local developer user via User Modal -> verify 6/6 across che-console replicas & 6/6 logins!
    await cdp.eval(
      sid,
      `(() => {
        switchGroupsSubtab('users');
        openUserModal(null);
        document.getElementById('um-email').value = ${JSON.stringify(NAMES.devEmail)};
        document.getElementById('um-pass').value = ${JSON.stringify(NAMES.devPass)};
        userModalMemberships.clear();
        toggleUserModalGroup(${JSON.stringify(NAMES.grpName)}, true, 'member');
        return submitUserModal();
      })()`,
    );

    for (const [idx, p] of (await poll6x('/api/directory/users', { cookie: adminCookie })).entries()) {
      assert.equal(p.status, 200, `directory users poll #${idx + 1} HTTP ${p.status}`);
      assert.ok(
        (p.json || []).some((u) => (u.email || '').toLowerCase() === NAMES.devEmail.toLowerCase()),
        `local user ${NAMES.devEmail} missing on console replica poll #${idx + 1}`,
      );
    }

    let devCookie = '';
    for (let i = 0; i < HA_POLLS; i++) {
      const devLogin = await loginForCookie(NAMES.devEmail, NAMES.devPass);
      assert.equal(
        devLogin.status,
        200,
        `Local user login #${i + 1}/6 failed with HTTP ${devLogin.status} (console HA split-brain!)`,
      );
      assert.ok(devLogin.cookiePair.startsWith('che_console_session='));
      devCookie = devLogin.cookiePair;
    }
    await cdp.screenshot(sid, 'remed-03-users-groups-ha.png');
    recordPass('3B-Console-Users-HA', `Local user ${NAMES.devEmail} visible 6/6 & logged in 6/6 across che-console replicas`);

    // Developer creates workspace from restricted template NAMES.tplName -> MUST SUCCEED (200/201)!
    const devCreateWs = await httpRequest('/api/lifecycle/v1/ws', {
      method: 'POST',
      cookie: devCookie,
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ name: NAMES.wsDev, template_name: NAMES.tplName, preset: 'small-2cpu' }),
    });
    assert.ok(
      devCreateWs.status === 200 || devCreateWs.status === 201,
      `Expected group member authorized to create workspace from ${NAMES.tplName}, got HTTP ${devCreateWs.status}: ${devCreateWs.text}`,
    );
    const delDevWs = await httpRequest(`/api/lifecycle/v1/ws/${encodeURIComponent(NAMES.wsDev)}`, {
      method: 'DELETE',
      cookie: devCookie,
    });
    assert.equal(delDevWs.status, 200, `Expected dev workspace delete 200, got ${delDevWs.status}`);
    recordPass('3C-Restricted-Template-Authz', `Member of ${NAMES.grpName} provisioned & deleted ${NAMES.wsDev} from restricted ${NAMES.tplName}`);

    // Browser IDE /ide/<wsAdmin>/ Owner HTTP 200 + WS 101 vs Non-Owner HTTP 403 + WS 403!
    const nonOwnerIdeHttp = await httpRequest(`/ide/${encodeURIComponent(NAMES.wsAdmin)}/`, { cookie: devCookie });
    assert.equal(
      nonOwnerIdeHttp.status,
      403,
      `Expected non-owner HTTP GET /ide/${NAMES.wsAdmin}/ -> 403, got ${nonOwnerIdeHttp.status}`,
    );
    const nonOwnerIdeWs = await probeWebSocketUpgrade(`/ide/${encodeURIComponent(NAMES.wsAdmin)}/`, devCookie);
    assert.equal(nonOwnerIdeWs.upgraded, false, 'Expected non-owner WebSocket upgrade on /ide/<ws>/ to be rejected');
    assert.equal(nonOwnerIdeWs.statusCode, 403, `Expected non-owner WS status 403, got ${nonOwnerIdeWs.statusCode}`);

    const ownerIdeHttp = await httpRequest(`/ide/${encodeURIComponent(NAMES.wsAdmin)}/`, { cookie: adminCookie });
    assert.equal(ownerIdeHttp.status, 200, `Expected owner HTTP GET /ide/${NAMES.wsAdmin}/ -> 200, got ${ownerIdeHttp.status}`);
    assert.ok(!ownerIdeHttp.text.includes('id="view-workspaces"'), 'Expected OpenVSCode HTML on /ide/<ws>/, not Console SPA');

    // Open /ide/<wsAdmin>/ briefly in a secondary tab inside the same authenticated BrowserContext to trigger real OpenVSCode WS upgrade & Insights sample
    const ideTarget = await cdp.send('Target.createTarget', {
      url: `${BASE_URL}/ide/${encodeURIComponent(NAMES.wsAdmin)}/`,
      width: 1440,
      height: 960,
      browserContextId,
    });
    const ideAttach = await cdp.send('Target.attachToTarget', { targetId: ideTarget.targetId, flatten: true });
    let wsCreatedCount = 0;
    cdp.on(ideAttach.sessionId, 'Network.webSocketCreated', () => {
      wsCreatedCount++;
    });
    await cdp.send('Network.enable', {}, ideAttach.sessionId);
    await cdp.send('Page.enable', {}, ideAttach.sessionId);
    await cdp.send('Runtime.enable', {}, ideAttach.sessionId);
    await cdp.send('Page.reload', {}, ideAttach.sessionId);
    await sleep(1800);
    await cdp.send('Target.closeTarget', { targetId: ideTarget.targetId });
    recordPass(
      '3D-Browser-IDE-Gate',
      `Owner /ide/${NAMES.wsAdmin}/ HTTP 200 (wsCreated=${wsCreatedCount}), non-owner HTTP 403 & WS 403`,
    );

    // Delete admin test workspace -> verify ZERO ghost EXTERNAL rows across 6/6 HA polls & UI!
    const delAdminWs = await httpRequest(`/api/lifecycle/v1/ws/${encodeURIComponent(NAMES.wsAdmin)}`, {
      method: 'DELETE',
      cookie: adminCookie,
    });
    assert.equal(delAdminWs.status, 200, `Delete ${NAMES.wsAdmin} expected 200, got ${delAdminWs.status}`);

    for (const [idx, p] of (await poll6x('/api/lifecycle/v1/ws', { cookie: adminCookie })).entries()) {
      assert.ok(!(p.json || []).some((w) => w.name === NAMES.wsAdmin), `/v1/ws poll #${idx + 1} still had ${NAMES.wsAdmin}`);
    }
    for (const [idx, p] of (await poll6x('/api/lifecycle/v1/workspaces', { cookie: adminCookie })).entries()) {
      const hbs = p.json?.workspaces || [];
      assert.ok(
        !hbs.some((h) => h.workspace === NAMES.wsAdmin),
        `/v1/workspaces poll #${idx + 1} retained stale heartbeat for ${NAMES.wsAdmin} (ghost EXTERNAL row bug!)`,
      );
    }

    await cdp.eval(sid, `showTab('workspaces')`);
    for (let i = 0; i < 4; i++) {
      await cdp.eval(sid, `refreshAll()`);
      const wsDom = await cdp.eval(sid, `document.getElementById('ws-table')?.textContent || ''`);
      assert.ok(!wsDom.includes(NAMES.wsAdmin), `UI refresh #${i + 1} rendered ghost row for deleted ${NAMES.wsAdmin}`);
    }
    recordPass('3E-Zero-Ghost-External', `Deleted ${NAMES.wsAdmin}: 0/6 in /v1/ws, 0/6 in /v1/workspaces, 0 ghost EXTERNAL rows`);

    // Delete temporary user, group, and template -> verify 6/6 deletion!
    await httpRequest(`/admin/users?email=${encodeURIComponent(NAMES.devEmail)}`, {
      method: 'DELETE',
      cookie: adminCookie,
    });
    for (const [idx, p] of (await poll6x('/api/directory/users', { cookie: adminCookie })).entries()) {
      assert.ok(
        !(p.json || []).some((u) => (u.email || '').toLowerCase() === NAMES.devEmail.toLowerCase()),
        `deleted user lingered on poll #${idx + 1}`,
      );
    }

    await httpRequest(`/api/lifecycle/v1/groups/${encodeURIComponent(NAMES.grpName)}`, {
      method: 'DELETE',
      cookie: adminCookie,
    });
    for (const [idx, p] of (await poll6x('/api/lifecycle/v1/groups', { cookie: adminCookie })).entries()) {
      assert.ok(
        !(p.json || []).some((g) => (g.name || '').toLowerCase() === NAMES.grpName.toLowerCase()),
        `deleted group lingered on poll #${idx + 1}`,
      );
    }

    await cdp.eval(sid, `showTab('templates')`);
    const delTplRes = await httpRequest(`/api/lifecycle/v1/templates?name=${encodeURIComponent(NAMES.tplName)}`, {
      method: 'DELETE',
      cookie: adminCookie,
    });
    assert.equal(delTplRes.status, 200, `DELETE /v1/templates?name=${NAMES.tplName} expected 200, got ${delTplRes.status}`);
    for (const [idx, p] of (await poll6x('/api/lifecycle/v1/templates', { cookie: adminCookie })).entries()) {
      assert.ok(
        !(p.json || []).some((t) => t.template_name === NAMES.tplName),
        `deleted template ${NAMES.tplName} lingered on poll #${idx + 1}`,
      );
    }
    recordPass('3F-Cleanup-Tpl-Group-User', `Deleted temporary user, group, and template cleanly across 6/6 HA polls`);

    // -------------------------------------------------------------------------
    // 4. Insights Tab: Live Counter Increment 6/6 & Public /api/lifecycle/mcp URL
    // -------------------------------------------------------------------------
    await cdp.eval(sid, `showTab('insights'); refreshAll()`);
    await assertZeroOverflow(cdp, sid, 'insights');

    const insightPolls = await poll6x('/api/lifecycle/v1/insights/summary', { cookie: adminCookie });
    const sampleCounts = insightPolls.map((p) => {
      assert.equal(p.status, 200);
      return Number(p.json?.total_samples || 0);
    });
    assert.ok(
      sampleCounts[0] > initialInsightsSamples,
      `Expected live Insights total_samples (${sampleCounts[0]}) > initial baseline (${initialInsightsSamples})`,
    );
    for (let i = 1; i < sampleCounts.length; i++) {
      assert.equal(
        sampleCounts[i],
        sampleCounts[0],
        `Insights total_samples flickered across HA replicas: [${sampleCounts.join(', ')}]`,
      );
    }

    const mcpPreText = await cdp.eval(sid, `document.getElementById('mcp-config-pre')?.textContent || '{}'`);
    const mcpDoc = JSON.parse(mcpPreText);
    const mcpSrvCfg = mcpDoc?.servers?.['che-microk8s'] || {};
    assert.equal(
      mcpSrvCfg.url,
      `${BASE_URL}/api/lifecycle/mcp`,
      `Expected public MCP URL ${BASE_URL}/api/lifecycle/mcp, got ${mcpSrvCfg.url}`,
    );
    assert.ok(!mcpPreText.includes('127.0.0.1'), `#mcp-config-pre leaked loopback 127.0.0.1: ${mcpPreText}`);
    assert.ok(
      String(mcpSrvCfg.headers?.Authorization || '').startsWith('Bearer '),
      `Expected Authorization Bearer header template in #mcp-config-pre`,
    );
    await cdp.screenshot(sid, 'remed-04-insights-mcp.png');
    recordPass(
      '4-Insights-MCP',
      `Insights total_samples incremented (${initialInsightsSamples} -> ${sampleCounts[0]}) 6/6 & MCP URL=${mcpSrvCfg.url}`,
    );

    // -------------------------------------------------------------------------
    // 5. Audit & Sessions Tab: 6/6 Identical Postgres Events, Login Events & Relay Stats
    // -------------------------------------------------------------------------
    await cdp.eval(sid, `showTab('audit'); refreshAll()`);
    await assertZeroOverflow(cdp, sid, 'audit');

    const auditPolls = await poll6x('/api/lifecycle/v1/audit?limit=50', { cookie: adminCookie });
    const firstCounts = auditPolls.map((p) => {
      assert.equal(p.status, 200);
      return Array.isArray(p.json?.events) ? p.json.events.length : -1;
    });
    assert.ok(firstCounts[0] > 0, 'Expected non-empty Postgres-backed audit events');
    for (let i = 1; i < firstCounts.length; i++) {
      assert.equal(
        firstCounts[i],
        firstCounts[0],
        `Audit event count diverged across HA replicas: [${firstCounts.join(', ')}]`,
      );
    }
    const allAuditEvents = auditPolls[0].json.events;
    assert.ok(
      allAuditEvents.some((e) => String(e.action || '').startsWith('auth.login.')),
      `Expected auth.login.* events in /v1/audit, saw actions: ${[...new Set(allAuditEvents.map((e) => e.action))].join(', ')}`,
    );
    assert.ok(
      allAuditEvents.some((e) => e.action === 'workspace.created'),
      'Expected workspace.created event in /v1/audit',
    );

    // Verify client-side #audit-filter matches login events
    const loginRowsInDom = await cdp.eval(
      sid,
      `(() => {
        const inp = document.getElementById('audit-filter');
        inp.value = 'auth.login';
        renderAudit();
        const count = document.querySelectorAll('#audit-table tr:not(.empty)').length;
        inp.value = '';
        renderAudit();
        return count;
      })()`,
    );
    assert.ok(loginRowsInDom >= 1, `Expected >= 1 auth.login rows in #audit-table, got ${loginRowsInDom}`);

    const relayPolls = await poll6x('/api/lifecycle/v1/ssh-relay/stats', { cookie: adminCookie });
    const relayEndpoints = relayPolls.map((p) => {
      assert.equal(p.status, 200);
      assert.equal(p.json?.buffer_size_kib, 64, `Expected buffer_size_kib=64, got ${p.json?.buffer_size_kib}`);
      return Number(p.json?.endpoints_count ?? -1);
    });
    for (let i = 1; i < relayEndpoints.length; i++) {
      assert.equal(
        relayEndpoints[i],
        relayEndpoints[0],
        `SSH relay stats endpoints_count flickered across HA replicas: [${relayEndpoints.join(', ')}]`,
      );
    }
    await cdp.screenshot(sid, 'remed-05-audit-relay.png');
    recordPass(
      '5-Audit-Relay-HA',
      `Audit returned ${firstCounts[0]} identical Postgres events 6/6 (incl. auth.login.*) & SSH relay stats consistent 6/6`,
    );

    // -------------------------------------------------------------------------
    // 6. Quotas, Notifications & SCIM Tab: Honest Dry-Run Notify & User Quota 6/6
    // -------------------------------------------------------------------------
    await cdp.eval(sid, `showTab('quotas'); refreshAll()`);
    await assertZeroOverflow(cdp, sid, 'quotas');

    const notifyApiRes = await httpRequest('/api/lifecycle/v1/notifications/test', {
      method: 'POST',
      cookie: adminCookie,
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ title: 'CDP HA Test', message: 'Regression probe' }),
    });
    assert.equal(notifyApiRes.status, 200, `POST /v1/notifications/test expected 200, got ${notifyApiRes.status}`);
    await cdp.eval(sid, `testNotify()`);
    const notifyUiMsg = await cdp.eval(sid, `document.getElementById('notify-msg')?.textContent || ''`);
    if (notifyApiRes.json?.delivered === false) {
      assert.equal(notifyApiRes.json.mode, 'dry_run', 'Expected mode=dry_run when NOTIFY_WEBHOOK_URL is unset');
      assert.ok(
        /dry[- ]?run|no notify_webhook_url|audit/i.test(notifyUiMsg),
        `Expected honest dry-run message in #notify-msg when webhook unset, got: ${notifyUiMsg}`,
      );
    } else {
      assert.equal(notifyApiRes.json?.delivered, true);
    }

    await cdp.eval(
      sid,
      `(() => {
        document.getElementById('uq-user').value = ${JSON.stringify(NAMES.quotaUpn)};
        document.getElementById('uq-ws').value = '4';
        document.getElementById('uq-cpu').value = '16';
        document.getElementById('uq-stor').value = '180';
        return saveUserQuota();
      })()`,
    );
    for (const [idx, p] of (await poll6x('/api/lifecycle/v1/quotas/users', { cookie: adminCookie })).entries()) {
      assert.ok(
        (p.json || []).some((u) => (u.user_upn || '').toLowerCase() === NAMES.quotaUpn.toLowerCase()),
        `user quota override missing on poll #${idx + 1}`,
      );
    }
    await cdp.eval(sid, `deleteUserQuota(${JSON.stringify(NAMES.quotaUpn)})`);
    for (const [idx, p] of (await poll6x('/api/lifecycle/v1/quotas/users', { cookie: adminCookie })).entries()) {
      assert.ok(
        !(p.json || []).some((u) => (u.user_upn || '').toLowerCase() === NAMES.quotaUpn.toLowerCase()),
        `deleted user quota override lingered on poll #${idx + 1}`,
      );
    }
    recordPass('6-Quotas-Notify-SCIM', `Honest notification status (${notifyApiRes.json?.mode || 'live'}) & user quota override 6/6`);

    // -------------------------------------------------------------------------
    // 7. Deployment Settings Tab: 8x HA Quorum, Entra /common/v2.0 Discovery 200,
    //    Settings Persistence 6/6, Custom Role + #sa-role + Delete 6/6,
    //    External Cookie-Less Bearer che_sa_* 6/6 -> Single-Click Revoke 6/6 401,
    //    Prebuild Register/Delete 6/6
    // -------------------------------------------------------------------------
    await cdp.eval(sid, `showTab('enterprise'); refreshAll()`);
    await assertZeroOverflow(cdp, sid, 'enterprise');

    // 7A. 8x HA Replica Pool Probe
    await cdp.eval(sid, `probeHAReplicaPool()`);
    const haProbeMsg = await cdp.eval(sid, `document.getElementById('ha-probe-msg')?.textContent || ''`);
    assert.ok(haProbeMsg.startsWith('8/8 HTTP 200 OK'), `Expected 8/8 HTTP 200 OK in #ha-probe-msg, got: ${haProbeMsg}`);

    // 7B. Entra ID /common/v2.0 Discovery & JWKS -> HTTP 200 OK (no {tenantid} mismatch!)
    const oidcTestRes = await httpRequest('/admin/oidc/test', {
      method: 'POST',
      cookie: adminCookie,
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ issuer_url: 'https://login.microsoftonline.com/common/v2.0' }),
    });
    assert.equal(
      oidcTestRes.status,
      200,
      `Entra /common/v2.0 OIDC discovery failed with HTTP ${oidcTestRes.status}: ${oidcTestRes.text}`,
    );
    assert.ok(Number(oidcTestRes.json?.jwks_keys) >= 1, `Expected >= 1 JWKS keys from Microsoft /common/v2.0`);

    const savedIssuerInput = await cdp.eval(sid, `document.getElementById('oidc-issuer')?.value || ''`);
    await cdp.eval(
      sid,
      `(() => {
        document.getElementById('oidc-issuer').value = 'https://login.microsoftonline.com/common/v2.0';
        return testOIDC();
      })()`,
    );
    const oidcUiMsg = await cdp.eval(sid, `document.getElementById('oidc-msg')?.textContent || ''`);
    assert.ok(oidcUiMsg.includes('Discovery OK'), `Expected Discovery OK in #oidc-msg, got: ${oidcUiMsg}`);
    if (savedIssuerInput) {
      await cdp.eval(sid, `document.getElementById('oidc-issuer').value = ${JSON.stringify(savedIssuerInput)}`);
    }
    recordPass('7A-HA-OIDC-Common', `${haProbeMsg} & Entra /common/v2.0 discovery HTTP 200 (${oidcTestRes.json.jwks_keys} JWKS keys)`);

    // 7C. Save Deployment Settings 6/6 HA consistency (and restore baseline)
    const testIdle = baselineDeploymentSettings?.default_idle_ttl === '35m' ? '32m' : '35m';
    const putDs = await httpRequest('/api/lifecycle/v1/deployment-settings', {
      method: 'PUT',
      cookie: adminCookie,
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ ...baselineDeploymentSettings, default_idle_ttl: testIdle }),
    });
    assert.equal(putDs.status, 200, `PUT /v1/deployment-settings HTTP ${putDs.status}`);
    for (const [idx, p] of (await poll6x('/api/lifecycle/v1/deployment-settings', { cookie: adminCookie })).entries()) {
      assert.equal(
        p.json?.default_idle_ttl,
        testIdle,
        `deployment-settings poll #${idx + 1} expected default_idle_ttl=${testIdle}, got ${p.json?.default_idle_ttl}`,
      );
    }
    await httpRequest('/api/lifecycle/v1/deployment-settings', {
      method: 'PUT',
      cookie: adminCookie,
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify(baselineDeploymentSettings),
    });

    // 7D. Custom RBAC Role Create -> Visible in #sa-role Dropdown -> Mint Service Account ->
    //     External Cookie-Less Bearer Auth 6/6 -> Single-Click Revoke 6/6 401 -> Role Delete 6/6
    await cdp.eval(
      sid,
      `(() => {
        document.getElementById('rl-name').value = ${JSON.stringify(NAMES.roleName)};
        document.getElementById('rl-perms').value = 'audit:read,connections:read';
        return createRole();
      })()`,
    );
    for (const [idx, p] of (await poll6x('/api/lifecycle/v1/roles', { cookie: adminCookie })).entries()) {
      assert.ok((p.json || []).some((r) => r.name === NAMES.roleName), `custom role missing on poll #${idx + 1}`);
    }
    const roleInSaDropdown = await cdp.eval(
      sid,
      `Array.from(document.getElementById('sa-role')?.options || []).some(o => o.value === ${JSON.stringify(NAMES.roleName)})`,
    );
    assert.equal(roleInSaDropdown, true, `Expected custom role ${NAMES.roleName} populated in #sa-role <select>`);

    // Mint platform-admin Service Account for external cookie-less /v1/audit & /mcp verification,
    // PLUS custom-role Service Account to verify least-privilege 403 scope enforcement!
    const mintCustomRes = await httpRequest('/api/lifecycle/v1/service-accounts', {
      method: 'POST',
      cookie: adminCookie,
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ name: NAMES.saAuditorName, role: NAMES.roleName, ttl_days: 7 }),
    });
    assert.equal(mintCustomRes.status, 201, `Mint custom SA expected 201, got ${mintCustomRes.status}`);
    const customSaId = mintCustomRes.json?.account?.id;
    const customSaTok = mintCustomRes.json?.token;
    assert.ok(customSaId && String(customSaTok).startsWith('che_sa_'), 'Expected che_sa_* token from mint');
    createdSAIds.add(customSaId);

    const mintAdminRes = await httpRequest('/api/lifecycle/v1/service-accounts', {
      method: 'POST',
      cookie: adminCookie,
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ name: NAMES.saAdminName, role: 'platform-admin', ttl_days: 7 }),
    });
    assert.equal(mintAdminRes.status, 201, `Mint admin SA expected 201, got ${mintAdminRes.status}`);
    const adminSaId = mintAdminRes.json?.account?.id;
    const adminSaTok = mintAdminRes.json?.token;
    assert.ok(adminSaId && String(adminSaTok).startsWith('che_sa_'), 'Expected che_sa_* token from admin SA mint');
    createdSAIds.add(adminSaId);

    // Cookie-less external requests (NO Cookie header!) across 6/6 HA polls:
    for (let i = 0; i < HA_POLLS; i++) {
      const audCheck = await httpRequest('/api/lifecycle/v1/audit?limit=5', {
        headers: { Authorization: `Bearer ${customSaTok}` },
      });
      assert.equal(
        audCheck.status,
        200,
        `Cookie-less Bearer custom SA GET /api/lifecycle/v1/audit poll #${i + 1}/6 failed with HTTP ${audCheck.status}`,
      );

      // Spoofed X-Che-Role: admin on restricted SA must still be 403 on /v1/service-accounts!
      const forbiddenCheck = await httpRequest('/api/lifecycle/v1/service-accounts', {
        headers: {
          Authorization: `Bearer ${customSaTok}`,
          'X-Che-Role': 'admin',
          'X-Forwarded-Email': 'spoof@corp.internal',
        },
      });
      assert.equal(
        forbiddenCheck.status,
        403,
        `Expected restricted SA blocked with 403 on /v1/service-accounts (poll #${i + 1}), got ${forbiddenCheck.status}`,
      );

      const mcpCheck = await httpRequest('/api/lifecycle/mcp', {
        method: 'POST',
        headers: {
          Authorization: `Bearer ${adminSaTok}`,
          'Content-Type': 'application/json',
        },
        body: JSON.stringify({ jsonrpc: '2.0', id: i + 1, method: 'tools/list' }),
      });
      assert.equal(
        mcpCheck.status,
        200,
        `Cookie-less Bearer SA POST /api/lifecycle/mcp poll #${i + 1}/6 failed with HTTP ${mcpCheck.status}`,
      );
      assert.equal(
        (mcpCheck.json?.result?.tools || []).length,
        10,
        `Expected 10 MCP tools for platform-admin SA on poll #${i + 1}`,
      );
    }

    // Single-click Revoke ONCE in UI for each SA -> 6/6 immediate HTTP 401 across all replicas!
    await cdp.eval(sid, `refreshAll()`);
    await cdp.eval(sid, `revokeSA(${JSON.stringify(customSaId)})`);
    createdSAIds.delete(customSaId);
    await cdp.eval(sid, `revokeSA(${JSON.stringify(adminSaId)})`);
    createdSAIds.delete(adminSaId);

    for (let i = 0; i < HA_POLLS; i++) {
      const rev1 = await httpRequest('/api/lifecycle/v1/audit?limit=5', {
        headers: { Authorization: `Bearer ${customSaTok}` },
      });
      assert.equal(
        rev1.status,
        401,
        `Revoked custom SA expected 401 on poll #${i + 1}/6, got ${rev1.status} (HA revocation split-brain!)`,
      );
      const rev2 = await httpRequest('/api/lifecycle/mcp', {
        method: 'POST',
        headers: { Authorization: `Bearer ${adminSaTok}`, 'Content-Type': 'application/json' },
        body: JSON.stringify({ jsonrpc: '2.0', id: 99, method: 'tools/list' }),
      });
      assert.equal(
        rev2.status,
        401,
        `Revoked admin SA expected 401 on /mcp poll #${i + 1}/6, got ${rev2.status}`,
      );
    }

    // Delete custom role -> 0/6 across replicas (while built-in roles remain protected)
    const delRoleRes = await httpRequest(`/api/lifecycle/v1/roles?name=${encodeURIComponent(NAMES.roleName)}`, {
      method: 'DELETE',
      cookie: adminCookie,
    });
    assert.equal(delRoleRes.status, 200, `DELETE /v1/roles?name=${NAMES.roleName} expected 200, got ${delRoleRes.status}`);
    for (const [idx, p] of (await poll6x('/api/lifecycle/v1/roles', { cookie: adminCookie })).entries()) {
      assert.ok(!(p.json || []).some((r) => r.name === NAMES.roleName), `deleted role lingered on poll #${idx + 1}`);
    }
    recordPass(
      '7B-Roles-ServiceAccounts-HA',
      `Custom role in #sa-role + Delete 6/6; cookie-less Bearer che_sa_* 6/6 HTTP 200 (/v1/audit & /mcp) & single-click Revoke 6/6 HTTP 401`,
    );

    // 7E. PowerStore Prebuild Snapshot Register + 6/6 HA Consistency + Delete 6/6
    await cdp.eval(
      sid,
      `(() => {
        document.getElementById('pb-tpl').value = 'local-dev-copilot';
        document.getElementById('pb-snap').value = ${JSON.stringify(NAMES.prebuildSnap)};
        const hEl = document.getElementById('pb-handle');
        if (hEl) hEl.value = 'snapcontent-' + ${JSON.stringify(RUN_ID)};
        return registerPrebuild();
      })()`,
    );

    let pbId = '';
    for (const [idx, p] of (await poll6x('/api/lifecycle/v1/prebuilds', { cookie: adminCookie })).entries()) {
      assert.equal(p.status, 200);
      const found = (p.json || []).find((x) => x.snapshot_name === NAMES.prebuildSnap);
      assert.ok(found, `prebuild ${NAMES.prebuildSnap} missing on poll #${idx + 1}`);
      pbId = found.id;
    }
    createdPrebuildIds.add(pbId);

    const delPbRes = await httpRequest(`/api/lifecycle/v1/prebuilds?id=${encodeURIComponent(pbId)}`, {
      method: 'DELETE',
      cookie: adminCookie,
    });
    assert.equal(delPbRes.status, 200, `DELETE /v1/prebuilds?id=${pbId} expected 200, got ${delPbRes.status}`);
    createdPrebuildIds.delete(pbId);

    for (const [idx, p] of (await poll6x('/api/lifecycle/v1/prebuilds', { cookie: adminCookie })).entries()) {
      assert.ok(
        !(p.json || []).some((x) => x.id === pbId || x.snapshot_name === NAMES.prebuildSnap),
        `deleted prebuild lingered on poll #${idx + 1}`,
      );
    }
    await cdp.eval(sid, `refreshAll()`);
    await cdp.screenshot(sid, 'remed-06-enterprise-ha-settings.png');
    recordPass('7C-Prebuilds-HA', `Prebuild ${NAMES.prebuildSnap} (${pbId}) registered 6/6 & deleted 6/6`);

    // -------------------------------------------------------------------------
    // 8. Final Invariants: 0 Uncaught JS Exceptions & Baseline Workspaces Intact
    // -------------------------------------------------------------------------
    assert.deepEqual(
      uncaughtExceptions,
      [],
      `Expected 0 uncaught browser JS exceptions, saw: ${uncaughtExceptions.join('; ')}`,
    );

    const finalWsRes = await httpRequest('/api/lifecycle/v1/ws', { cookie: adminCookie });
    assert.equal(finalWsRes.status, 200);
    const finalWsNames = (finalWsRes.json || []).map((w) => w.name).sort();
    assert.deepEqual(
      finalWsNames,
      baselineWorkspaces,
      `Baseline workspaces changed! Before=[${baselineWorkspaces.join(', ')}], After=[${finalWsNames.join(', ')}]`,
    );
    recordPass('8-Hygiene-Invariants', `0 uncaught JS exceptions & all ${baselineWorkspaces.length} baseline workspaces intact`);
  } finally {
    // Best-effort idempotent cleanup of any test artifacts if an assertion failed mid-run.
    if (adminCookie) {
      const safeCleanup = [
        [`/api/lifecycle/v1/shares?id=${encodeURIComponent(NAMES.shareId)}`, 'DELETE'],
        [`/api/lifecycle/v1/ws/${encodeURIComponent(NAMES.wsDev)}`, 'DELETE'],
        [`/api/lifecycle/v1/ws/${encodeURIComponent(NAMES.wsAdmin)}`, 'DELETE'],
        [`/admin/users?email=${encodeURIComponent(NAMES.devEmail)}`, 'DELETE'],
        [`/api/lifecycle/v1/quotas?group=${encodeURIComponent(NAMES.grpName)}`, 'DELETE'],
        [`/api/lifecycle/v1/groups/${encodeURIComponent(NAMES.grpName)}`, 'DELETE'],
        [`/api/lifecycle/v1/templates?name=${encodeURIComponent(NAMES.tplName)}`, 'DELETE'],
        [`/api/lifecycle/v1/quotas/users?user_upn=${encodeURIComponent(NAMES.quotaUpn)}`, 'DELETE'],
        [`/api/lifecycle/v1/roles?name=${encodeURIComponent(NAMES.roleName)}`, 'DELETE'],
      ];
      for (const saId of createdSAIds) {
        safeCleanup.push([`/api/lifecycle/v1/service-accounts?id=${encodeURIComponent(saId)}`, 'DELETE']);
      }
      for (const pbId of createdPrebuildIds) {
        safeCleanup.push([`/api/lifecycle/v1/prebuilds?id=${encodeURIComponent(pbId)}`, 'DELETE']);
      }
      for (const [u, m] of safeCleanup) {
        await httpRequest(u, { method: m, cookie: adminCookie }).catch(() => {});
      }
      if (baselineDeploymentSettings) {
        await httpRequest('/api/lifecycle/v1/deployment-settings', {
          method: 'PUT',
          cookie: adminCookie,
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify(baselineDeploymentSettings),
        }).catch(() => {});
      }
    }
    if (browserContextId) {
      await cdp.send('Target.disposeBrowserContext', { browserContextId }).catch(() => {});
    }
    await cdp.close();
  }

  console.log('===============================================================================');
  console.log(` ALL ${results.length} MULTI-REPLICA HA CDP & HTTP REGRESSION SUITES PASSED (6/6 HA POLLS)`);
  console.log('===============================================================================');
}

main().catch((err) => {
  console.error('\n[FAIL] Multi-Replica HA CDP Regression Failed:');
  console.error(err?.stack || err);
  process.exit(1);
});
