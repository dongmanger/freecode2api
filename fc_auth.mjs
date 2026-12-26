// freecode 云端鉴权模块（零依赖，Node >= 20）
//  - 凭证：读/写 %USERPROFILE%\.freecode\native\desktop\session.json（DPAPI + Chromium v10 AES-GCM，交给 decrypt_credential.py）
//  - DPoP：ES256 / P-256，header{typ,alg,jwk} + payload{htm,htu,iat,jti,ath}
//  - 令牌：POST {AUTH}/api/auth/oauth2/token (grant_type=refresh_token, client_id=freecode-cli)，轮换后回写
//  - 设备：x-freecode-machine-identity + 首次/403 时用 /api/auth/get-session 注册设备
//  - 业务：POST {API}/api/workspace/inference/v1/messages 等

import { execFileSync } from 'node:child_process';
import crypto from 'node:crypto';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const HERE = path.dirname(fileURLToPath(import.meta.url));

export const PYTHON = process.env.RELAY_PYTHON || 'python';
export const DECRYPT_SCRIPT = path.join(HERE, 'decrypt_credential.py');
export const DEFAULT_SESSION = process.env.RELAY_SESSION ||
  path.join(os.homedir(), '.freecode', 'native', 'desktop', 'session.json');
export const DEFAULT_LOCAL_STATE = process.env.RELAY_LOCAL_STATE ||
  path.join(process.env.APPDATA || '', 'freecode-desktop', 'Local State');

export const AUTH_ORIGIN = (process.env.FREECODE_AUTH_URL || 'https://auth.freecode.sh').replace(/\/$/, '');
export const API_ORIGIN = (process.env.FREECODE_API_URL || 'https://api.freecode.sh').replace(/\/$/, '');

const CLIENT_ID = 'freecode-cli';
const PREFIX = 'fcv3:';
const REFRESH_SKEW_MS = 60_000;

export const PATHS = {
  token: '/api/auth/oauth2/token',
  session: '/api/auth/get-session',
  serverTime: '/api/auth/freecode/time',
  inference: '/api/workspace/inference/v1/messages',
  resume: '/api/workspace/inference/v1/resume',
  fundedModels: '/api/workspace/funded-models',
  turn: '/api/workspace/account-slots/turn',
};

const b64url = (buf) => Buffer.from(buf).toString('base64url');

// ---------------------------------------------------------------- 凭证读写

export function readCredential(session = DEFAULT_SESSION, localState = DEFAULT_LOCAL_STATE) {
  const raw = execFileSync(PYTHON, [DECRYPT_SCRIPT, '--raw', '--session', session, '--local-state', localState],
    { encoding: 'utf8', maxBuffer: 1 << 20 }).trim();
  if (!raw.startsWith(PREFIX)) throw new Error('credential prefix mismatch');
  return { token: raw, cred: JSON.parse(raw.slice(PREFIX.length)) };
}

export function writeCredential(token, session = DEFAULT_SESSION, localState = DEFAULT_LOCAL_STATE) {
  const plain = token.startsWith(PREFIX) ? token : PREFIX + token;
  execFileSync(PYTHON, [DECRYPT_SCRIPT, '--protect', '-', '--session', session, '--local-state', localState],
    { input: plain, encoding: 'utf8', maxBuffer: 1 << 20 });
}

// ---------------------------------------------------------------- DPoP

export function createDpopProof({ privateJwk, method, url, accessToken, now = Date.now() }) {
  const key = crypto.createPrivateKey({
    key: { kty: privateJwk.kty, crv: privateJwk.crv, x: privateJwk.x, y: privateJwk.y, d: privateJwk.d },
    format: 'jwk',
  });
  const u = new URL(url);
  const htu = `${u.origin}${u.pathname}`;
  const header = { typ: 'dpop+jwt', alg: 'ES256', jwk: { kty: privateJwk.kty, crv: privateJwk.crv, x: privateJwk.x, y: privateJwk.y } };
  const payload = { htm: String(method || 'GET').toUpperCase(), htu, iat: Math.floor(now / 1000), jti: crypto.randomUUID() };
  if (accessToken) payload.ath = b64url(crypto.createHash('sha256').update(accessToken).digest());
  const signingInput = `${b64url(JSON.stringify(header))}.${b64url(JSON.stringify(payload))}`;
  const sig = crypto.sign('sha256', Buffer.from(signingInput), { key, dsaEncoding: 'ieee-p1363' });
  return `${signingInput}.${b64url(sig)}`;
}

// ---------------------------------------------------------------- 客户端标识头

function deviceLabel(platform) {
  if (platform === 'darwin') return 'Free Code on macOS';
  if (platform === 'win32') return 'Free Code on Windows';
  if (platform === 'linux') return 'Free Code on Linux';
  return 'Free Code';
}

export function clientHeaders({ version = process.env.FREECODE_RELEASE_VERSION || '0.1.0' } = {}) {
  const headers = { 'user-agent': `FreeCode/${version}`, 'x-freecode-version': version };
  headers['x-freecode-platform'] = process.platform;
  headers['x-freecode-architecture'] = process.arch;
  headers['x-freecode-device-label'] = deviceLabel(process.platform);
  try {
    const tz = Intl.DateTimeFormat().resolvedOptions().timeZone;
    if (tz && tz.length <= 64) headers['x-freecode-timezone'] = tz;
  } catch { /* ignore */ }
  try {
    const file = path.join(process.env.APPDATA || '', 'freecode', 'installation.json');
    const id = JSON.parse(fs.readFileSync(file, 'utf8')).installationId;
    if (typeof id === 'string' && /^h1_[0-9a-f]{64}$/.test(id)) headers['x-freecode-installation'] = id;
  } catch { /* optional */ }
  return headers;
}

// ---------------------------------------------------------------- 鉴权客户端

export class FreecodeAuth {
  /**
   * @param {object} opts
   * @param {string|(() => Promise<string>)} [opts.machineIdentity] 设备指纹头（字符串或异步函数）
   */
  constructor({ session = DEFAULT_SESSION, localState = DEFAULT_LOCAL_STATE, writeBack = true,
    fetchImpl = fetch, log = () => {}, machineIdentity = null } = {}) {
    this.session = session;
    this.localState = localState;
    this.writeBack = writeBack;
    this.fetch = fetchImpl;
    this.log = log;
    this.cached = null;          // { accessToken, expiresAtMs, dpopPrivateJwk }
    this.clockOffsetMs = 0;      // 本地时钟 - 服务器时钟
    this.machineIdentity = machineIdentity;
    this.identityPromise = null;
    this.registered = false;
    this.inFlight = null;
  }

  now() { return Date.now() - this.clockOffsetMs; }

  async identityHeader() {
    const source = this.machineIdentity;
    if (!source) return null;
    if (typeof source === 'function') {
      this.identityPromise ??= Promise.resolve(source()).then((v) => v || null);
      return this.identityPromise;
    }
    return source;
  }

  async headers(extra = {}) {
    const h = { ...clientHeaders(), ...extra };
    const identity = await this.identityHeader();
    if (identity) h['x-freecode-machine-identity'] = identity;
    return h;
  }

  async credential() { return readCredential(this.session, this.localState); }

  async accessToken() {
    const c = this.cached;
    if (c && c.expiresAtMs - REFRESH_SKEW_MS > this.now()) return c;
    if (!this.inFlight) {
      this.inFlight = this.refresh().finally(() => { this.inFlight = null; });
    }
    return this.inFlight;
  }

  invalidate(accessToken) {
    if (!accessToken || this.cached?.accessToken === accessToken) this.cached = null;
  }

  async syncClock() {
    const res = await this.fetch(`${AUTH_ORIGIN}${PATHS.serverTime}`, { headers: await this.headers(), redirect: 'error' });
    const header = res.headers.get('x-freecode-server-time');
    const body = await res.text();
    const server = Number(header ?? (() => { try { return JSON.parse(body).time; } catch { return NaN; } })());
    if (Number.isFinite(server)) {
      const serverMs = server > 1e12 ? server : server * 1000;
      this.clockOffsetMs = Date.now() - serverMs;
      this.log({ event: 'dpop_clock_synced', offset_ms: this.clockOffsetMs });
    }
  }

  async refresh() {
    const { cred } = await this.credential();
    const url = `${AUTH_ORIGIN}${PATHS.token}`;
    const body = new URLSearchParams({
      grant_type: 'refresh_token',
      refresh_token: cred.refreshToken,
      client_id: CLIENT_ID,
    }).toString();

    const attempt = async () => {
      const headers = await this.headers({
        accept: 'application/json',
        'content-type': 'application/x-www-form-urlencoded',
        dpop: createDpopProof({ privateJwk: cred.dpopPrivateJwk, method: 'POST', url, now: this.now() }),
      });
      const res = await this.fetch(url, { method: 'POST', headers, body, redirect: 'error' });
      const text = await res.text();
      let json; try { json = JSON.parse(text); } catch { json = undefined; }
      return { res, json, text };
    };

    let { res, json, text } = await attempt();
    if (res.status === 400 && json?.error === 'invalid_dpop_proof' && json?.dpop_reason === 'clock_skew') {
      await this.syncClock();
      ({ res, json, text } = await attempt());
    }
    if (!res.ok) {
      const error = new Error(`token refresh failed: ${res.status} ${json?.error ?? text.slice(0, 200)}`);
      error.status = res.status;
      error.body = json ?? text;
      throw error;
    }

    const accessToken = json?.access_token;
    const expiresIn = Number(json?.expires_in);
    if (typeof accessToken !== 'string' || !accessToken || !Number.isFinite(expiresIn)) {
      throw new Error('invalid token response');
    }
    const rotated = typeof json?.refresh_token === 'string' && json.refresh_token.trim() ? json.refresh_token : null;
    if (rotated && rotated !== cred.refreshToken) {
      if (this.writeBack) {
        // 轮换了就必须落盘，否则桌面端下次刷新会 invalid_grant（等于把用户踢下线）
        writeCredential(PREFIX + JSON.stringify({ refreshToken: rotated, dpopPrivateJwk: cred.dpopPrivateJwk }),
          this.session, this.localState);
        this.log({ event: 'refresh_token_rotated', written: this.session });
      } else {
        this.log({ event: 'refresh_token_rotated', written: false, warning: 'session.json 现在是旧令牌' });
      }
    }
    this.cached = {
      accessToken,
      expiresAtMs: this.now() + expiresIn * 1000,
      dpopPrivateJwk: cred.dpopPrivateJwk,
      refreshToken: rotated ?? cred.refreshToken,
    };
    return this.cached;
  }

  /** 带设备指纹调 get-session —— 服务端据此登记设备（推理端点是 device-gated） */
  async registerDevice() {
    const token = await this.accessToken();
    const url = `${API_ORIGIN}${PATHS.session}`;
    const res = await this.fetch(url, {
      headers: await this.headers({
        accept: 'application/json',
        authorization: `DPoP ${token.accessToken}`,
        dpop: createDpopProof({ privateJwk: token.dpopPrivateJwk, method: 'GET', url, accessToken: token.accessToken, now: this.now() }),
      }),
      redirect: 'error',
    });
    const body = await res.json().catch(() => undefined);
    if (res.ok) {
      this.registered = true;
      this.log({ event: 'device_registered', user: body?.user?.id });
    } else {
      this.log({ event: 'device_registration_failed', status: res.status, body });
    }
    return { status: res.status, body };
  }

  /** 已认证请求；401 刷新重试一次；403 device_verification_required 注册设备后重试一次 */
  async request(path, { method = 'POST', body, rawBody, headers = {}, signal, retry = true, register = true } = {}) {
    const token = await this.accessToken();
    const url = `${API_ORIGIN}${path}`;
    const finalHeaders = await this.headers({
      accept: 'application/json',
      ...(body !== undefined || rawBody !== undefined ? { 'content-type': 'application/json' } : {}),
      authorization: `DPoP ${token.accessToken}`,
      dpop: createDpopProof({ privateJwk: token.dpopPrivateJwk, method, url, accessToken: token.accessToken, now: this.now() }),
      ...headers,
    });
    const init = { method, headers: finalHeaders, redirect: 'error', signal };
    if (rawBody !== undefined) init.body = rawBody;
    else if (body !== undefined) init.body = JSON.stringify(body);

    const res = await this.fetch(url, init);
    if (res.status === 401 && retry) {
      this.invalidate(token.accessToken);
      await this.accessToken();
      return this.request(path, { method, body, rawBody, headers, signal, retry: false, register });
    }
    if (res.status === 403 && register) {
      const cloned = res.clone();
      const error = await cloned.json().catch(() => undefined);
      const code = error?.error?.code ?? error?.code ?? error?.error;
      if (code === 'device_verification_required') {
        await this.registerDevice();
        return this.request(path, { method, body, rawBody, headers, signal, retry, register: false });
      }
    }
    return res;
  }

  async session_() { return this.registerDevice(); }

  async fundedModels() {
    const res = await this.request(PATHS.fundedModels, { method: 'GET' });
    if (!res.ok) throw new Error(`funded-models ${res.status}`);
    return res.json();
  }
}
