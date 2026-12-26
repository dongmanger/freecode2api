#!/usr/bin/env node
// freecode → OpenAI 兼容中继
//
//   其它 agent（任何 OpenAI 客户端）  ──►  http://127.0.0.1:8787/v1/chat/completions
//                                            │  原始请求原样翻译成 Anthropic Messages
//                                            ▼
//                              https://api.freecode.sh/api/workspace/inference/v1/messages
//
// 不注入任何 system prompt / 工具 / 指令；只在必要处补 Anthropic 必填的 max_tokens。
// 鉴权：DPoP + OAuth2 refresh（读桌面端 session.json，轮换后回写）+ 设备指纹注册。
//
// 用法：
//   node relay.mjs [--port 8787] [--host 127.0.0.1] [--api-key change-me]
//                  [--default-model free] [--model-map '{"gpt-4o":"free"}']
//                  [--identity-file identity.header] [--node-version v24.22.0]
//                  [--no-writeback] [--no-surface] [--cors]

import http from 'node:http';
import { FreecodeAuth, API_ORIGIN, PATHS } from './fc_auth.mjs';
import { resolveMachineIdentity } from './identity_source.mjs';
import {
  toAnthropicRequest, anthropicToOpenaiResponse, createStreamConverter, parseSse,
} from './openai_convert.mjs';

const argv = process.argv.slice(2);
const flag = (name) => argv.includes(`--${name}`);
const opt = (name, fallback) => {
  const i = argv.indexOf(`--${name}`);
  return i >= 0 && argv[i + 1] !== undefined ? argv[i + 1] : fallback;
};

const PORT = Number(opt('port', process.env.RELAY_PORT || 8787));
const HOST = opt('host', process.env.RELAY_HOST || '127.0.0.1');
const API_KEY = opt('api-key', process.env.RELAY_API_KEY || '');
const DEFAULT_MODEL = opt('default-model', process.env.RELAY_DEFAULT_MODEL || 'free');
const MAX_TOKENS = Number(opt('max-tokens', process.env.RELAY_MAX_TOKENS || 4096));
const IDENTITY_FILE = opt('identity-file', process.env.RELAY_IDENTITY_FILE || 'identity.header');
const NODE_VERSION = opt('node-version', process.env.RELAY_NODE_VERSION || undefined);
const WRITE_BACK = !flag('no-writeback') && process.env.RELAY_NO_WRITEBACK !== '1';
const SEND_SURFACE = !flag('no-surface');
const CORS = flag('cors') || process.env.RELAY_CORS === '1';

let MODEL_MAP = {};
try { MODEL_MAP = JSON.parse(opt('model-map', process.env.RELAY_MODEL_MAP || '{}')); } catch { MODEL_MAP = {}; }

const log = (...args) => console.error('[relay]', ...args);
const auth = new FreecodeAuth({
  writeBack: WRITE_BACK,
  log: (event) => log(JSON.stringify(event)),
  machineIdentity: () => resolveMachineIdentity({ file: IDENTITY_FILE, nodeVersion: NODE_VERSION }),
});

let catalog = { models: [{ id: DEFAULT_MODEL, label: DEFAULT_MODEL }], at: 0 };

async function refreshCatalog() {
  try {
    const body = await auth.fundedModels();
    if (Array.isArray(body?.models) && body.models.length) {
      catalog = { models: body.models, at: Date.now(), raw: body };
      log(`模型目录：${body.models.map((m) => `${m.id}(${m.label})`).join(', ')}`);
    }
  } catch (error) {
    log('读取模型目录失败：', error.message);
  }
}

// ---------------------------------------------------------------- HTTP 工具

function sendJson(res, status, payload) {
  const body = JSON.stringify(payload);
  res.writeHead(status, {
    'content-type': 'application/json; charset=utf-8',
    'content-length': Buffer.byteLength(body),
    ...(CORS ? corsHeaders() : {}),
  });
  res.end(body);
}

function corsHeaders() {
  return {
    'access-control-allow-origin': '*',
    'access-control-allow-headers': 'authorization,content-type',
    'access-control-allow-methods': 'GET,POST,OPTIONS',
  };
}

function openaiError(res, status, message, type = 'api_error', code) {
  sendJson(res, status, { error: { message, type, ...(code ? { code } : {}) } });
}

async function readBody(req, limit = 32 * 1024 * 1024) {
  const chunks = [];
  let size = 0;
  for await (const chunk of req) {
    size += chunk.length;
    if (size > limit) throw Object.assign(new Error('request too large'), { status: 413 });
    chunks.push(chunk);
  }
  return Buffer.concat(chunks).toString('utf8');
}

function authorized(req) {
  if (!API_KEY) return true;
  const header = req.headers.authorization || '';
  return header === `Bearer ${API_KEY}` || req.headers['x-api-key'] === API_KEY;
}

// ---------------------------------------------------------------- 上游调用

async function callCloud(anthropicBody, signal) {
  const headers = SEND_SURFACE ? { 'x-freecode-surface': 'desktop' } : {};
  const res = await auth.request(PATHS.inference, { method: 'POST', body: anthropicBody, headers, signal });
  return res;
}

async function cloudError(res) {
  const text = await res.text();
  let json; try { json = JSON.parse(text); } catch { json = undefined; }
  const err = json?.error ?? json ?? {};
  return {
    status: res.status,
    message: err.message ?? text.slice(0, 500) ?? `upstream ${res.status}`,
    type: err.type ?? 'api_error',
    code: err.code ?? err.freecode_error,
    raw: json ?? text,
  };
}

function mapModel(model) {
  if (!model) return `freecode/${DEFAULT_MODEL}`;
  const mapped = MODEL_MAP[model] ?? model;
  const id = String(mapped).replace(/^freecode\//, '');
  return `freecode/${id}`;
}

// ---------------------------------------------------------------- 路由

async function handleModels(req, res) {
  if (Date.now() - catalog.at > 60_000) await refreshCatalog();
  const seen = new Set();
  const data = [];
  const push = (id, label) => {
    if (seen.has(id)) return;
    seen.add(id);
    data.push({ id, object: 'model', created: Math.floor(catalog.at / 1000) || 0, owned_by: 'freecode', label });
  };
  for (const model of catalog.models) push(model.id, model.label ?? model.id);
  for (const [alias, target] of Object.entries(MODEL_MAP)) push(alias, `${target} (alias)`);
  sendJson(res, 200, { object: 'list', data });
}

async function handleChat(req, res, bodyOverride) {
  let body = bodyOverride;
  if (!body) {
    const raw = await readBody(req);
    try { body = JSON.parse(raw || '{}'); } catch { return openaiError(res, 400, 'invalid JSON body', 'invalid_request_error'); }
  }

  const requestedModel = body.model ?? DEFAULT_MODEL;
  const anthropicBody = toAnthropicRequest(
    { ...body, model: mapModel(requestedModel) },
    { defaultModel: `freecode/${DEFAULT_MODEL}`, defaultMaxTokens: MAX_TOKENS },
  );
  const clientModel = requestedModel;

  const controller = new AbortController();
  res.on('close', () => { if (!res.writableEnded) controller.abort(); });

  let upstream;
  try {
    upstream = await callCloud(anthropicBody, controller.signal);
  } catch (error) {
    const status = error.status || 502;
    return openaiError(res, status, error.message || 'upstream request failed', 'api_error', error.code);
  }

  if (!upstream.ok) {
    const error = await cloudError(upstream);
    return openaiError(res, error.status, error.message, error.type, error.code);
  }

  const contentType = upstream.headers.get('content-type') || '';
  const wantsStream = body.stream === true;

  if (!wantsStream) {
    const json = await upstream.json().catch(async () => JSON.parse(await upstream.text()));
    return sendJson(res, 200, anthropicToOpenaiResponse(json, { model: clientModel }));
  }

  if (!/text\/event-stream/i.test(contentType)) {
    const json = await upstream.json().catch(async () => JSON.parse(await upstream.text()));
    return sendJson(res, 200, anthropicToOpenaiResponse(json, { model: clientModel }));
  }

  res.writeHead(200, {
    'content-type': 'text/event-stream; charset=utf-8',
    'cache-control': 'no-cache',
    connection: 'keep-alive',
    ...(CORS ? corsHeaders() : {}),
  });

  const converter = createStreamConverter({
    model: clientModel,
    includeUsage: body.stream_options?.include_usage === true,
  });
  const write = (payload) => res.write(`data: ${JSON.stringify(payload)}\n\n`);
  try {
    for await (const event of parseSse(upstream.body)) {
      if (event.type === 'error') {
        write({ error: { message: event.error?.message ?? 'upstream stream error', type: event.error?.type ?? 'api_error', code: event.error?.code } });
        break;
      }
      for (const chunk of converter.push(event)) write(chunk);
    }
    for (const chunk of converter.finish()) write(chunk);
  } catch (error) {
    if (!res.writableEnded) write({ error: { message: error.message || 'stream failed', type: 'api_error' } });
  } finally {
    if (!res.writableEnded) { res.write('data: [DONE]\n\n'); res.end(); }
  }
}

async function handleCompletions(req, res) {
  // 旧式 /v1/completions：把 prompt 折成一条 user 消息后走 chat 逻辑
  const raw = await readBody(req);
  let body;
  try { body = JSON.parse(raw || '{}'); } catch { return openaiError(res, 400, 'invalid JSON body', 'invalid_request_error'); }
  const prompt = Array.isArray(body.prompt) ? body.prompt.join('\n') : String(body.prompt ?? '');
  const chatBody = { ...body, messages: [{ role: 'user', content: prompt }] };
  delete chatBody.prompt;
  return handleChat(req, res, chatBody);
}

const server = http.createServer(async (req, res) => {
  const url = new URL(req.url, `http://${req.headers.host || 'localhost'}`);
  try {
    if (CORS && req.method === 'OPTIONS') { res.writeHead(204, corsHeaders()); return res.end(); }
    if (url.pathname === '/healthz') return sendJson(res, 200, { ok: true, upstream: API_ORIGIN, default_model: DEFAULT_MODEL });
    if (!authorized(req)) return openaiError(res, 401, 'invalid api key', 'invalid_request_error', 'invalid_api_key');
    if (req.method === 'GET' && url.pathname === '/v1/models') return await handleModels(req, res);
    if (req.method === 'POST' && url.pathname === '/v1/chat/completions') return await handleChat(req, res);
    if (req.method === 'POST' && url.pathname === '/v1/completions') return await handleCompletions(req, res);
    return openaiError(res, 404, `unknown route ${req.method} ${url.pathname}`, 'invalid_request_error');
  } catch (error) {
    if (res.headersSent) { if (!res.writableEnded) res.end(); return; }
    return openaiError(res, error.status || 500, error.message || 'internal error', 'api_error');
  }
});

// ---------------------------------------------------------------- 启动

async function main() {
  const identity = await auth.identityHeader();
  log(`设备指纹头 ${identity ? `${identity.length} 字符` : '未启用'}`);
  await auth.accessToken();
  log('令牌刷新成功');
  await auth.registerDevice();
  await refreshCatalog();
  server.listen(PORT, HOST, () => {
    log(`监听 http://${HOST}:${PORT}  →  ${API_ORIGIN}${PATHS.inference}`);
    log(`默认模型 freecode/${DEFAULT_MODEL}；OpenAI 端点：/v1/chat/completions、/v1/models${API_KEY ? '（需要 Bearer）' : ''}`);
  });
}

main().catch((error) => {
  console.error('[relay] 启动失败：', error);
  process.exitCode = 1;
});
