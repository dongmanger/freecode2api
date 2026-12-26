# freecode2api

把 **freecode 桌面客户端**的云端推理能力（`https://api.freecode.sh/api/workspace/inference/v1/messages`，
Anthropic Messages 协议）包装成一个**标准 OpenAI 端点**，让任何 agent / OpenAI SDK 直接接入。

客户端发来的请求**原样翻译**成 Anthropic Messages，不追加任何 system prompt、工具或指令。

```
其它 agent ──POST /v1/chat/completions──► relay(本机) ──Anthropic Messages──► api.freecode.sh
        ◄────── OpenAI chat.completion / chunk ──────┘◄──── Anthropic JSON / SSE ────┘
```

## 前置条件

- Windows，已安装并**登录** freecode 桌面端（凭证在 `%USERPROFILE%\.freecode\native\desktop\session.json`）
- Node.js ≥ 20（用到内置 `fetch` / `crypto` JWK）
- Python ≥ 3.8（只用标准库 + ctypes；`RELAY_PYTHON` 可指定解释器路径）

## 快速开始

```powershell
# 可选：指定 python
$env:RELAY_PYTHON = "python"

node relay.mjs --port 8787 --host 127.0.0.1 --api-key change-me --default-model free
```

```bash
curl http://127.0.0.1:8787/v1/chat/completions \
  -H "Authorization: Bearer change-me" -H "Content-Type: application/json" \
  -d '{"model":"free","messages":[{"role":"user","content":"hi"}],"stream":true}'
```

任何 OpenAI 兼容客户端把 `base_url` 指到 `http://127.0.0.1:8787/v1`、`api_key` 填 `change-me` 即可。

## 端点

| 方法 | 路径 | 说明 |
|---|---|---|
| `POST` | `/v1/chat/completions` | 非流式 / 流式（`stream:true`）、工具调用、`stream_options.include_usage` |
| `POST` | `/v1/completions` | 旧式接口，`prompt` 折成一条 user 消息 |
| `GET` | `/v1/models` | 直接列云端 `/api/workspace/funded-models` |
| `GET` | `/healthz` | 健康检查 |

## 参数

| 参数 | 默认 | 说明 |
|---|---|---|
| `--port` / `--host` | `8787` / `127.0.0.1` | 监听地址 |
| `--api-key` | 空（不校验） | 本地 Bearer / `x-api-key` |
| `--default-model` | `free` | 客户端不传 `model` 时用哪个 freecode 模型 |
| `--model-map` | `{}` | 别名映射，如 `{"gpt-4o":"free"}` |
| `--max-tokens` | `4096` | 客户端没给 `max_tokens` 时的兜底（Anthropic 必填） |
| `--identity-file` | `identity.header` | 设备指纹缓存文件（自动生成，已 gitignore） |
| `--node-version` | 自动探测 | 复算指纹时用的 `process.version`（必须是 Electron 内置 Node） |
| `--no-writeback` | 关 | 不把轮换后的 refresh token 写回 `session.json`（**不建议**） |
| `--no-surface` | 关 | 不发 `x-freecode-surface: desktop` |
| `--cors` | 关 | 允许浏览器跨域 |

环境变量同名可用：`RELAY_PORT` / `RELAY_HOST` / `RELAY_API_KEY` / `RELAY_DEFAULT_MODEL` /
`RELAY_MODEL_MAP` / `RELAY_MAX_TOKENS` / `RELAY_IDENTITY_FILE` / `RELAY_NODE_VERSION` /
`RELAY_PYTHON` / `RELAY_SESSION` / `RELAY_LOCAL_STATE` / `FREECODE_AUTH_URL` / `FREECODE_API_URL`。

## 工作原理

### 1. 凭证解密（`decrypt_credential.py`）

`session.json` 的 `protectedSessionToken` 不是裸 DPAPI，而是 Chromium OSCrypt 的 `v10` 格式：

```
base64( "v10" || IV(12) || AES-256-GCM(ciphertext || tag16) )
AES key = DPAPI-Unprotect( base64decode(Local State .os_crypt.encrypted_key) 去掉 "DPAPI" 前缀 )
Local State = %APPDATA%\freecode-desktop\Local State
```

明文 = `fcv3:` + `{"refreshToken": "...", "dpopPrivateJwk": {kty:EC, crv:P-256, x, y, d}}`

零依赖：DPAPI 用 ctypes 调 `crypt32`，AES-256-GCM 纯 Python 实现。

```bash
python decrypt_credential.py                 # 脱敏摘要
python decrypt_credential.py --raw           # 明文（敏感）
python decrypt_credential.py --protect -     # 从 stdin 读明文，重新加密写回 session.json
```

### 2. 鉴权（`fc_auth.mjs`）

- OAuth2 refresh：`POST {AUTH}/api/auth/oauth2/token`，`grant_type=refresh_token`、`client_id=freecode-cli`
- **DPoP**：`Authorization: DPoP <access_token>` + `DPoP: <ES256 JWT>`，
  payload `{htm, htu, iat, jti, ath}`；令牌端点不带 `ath`
- 时钟漂移：遇到 `invalid_dpop_proof / clock_skew` 会用 `/api/auth/freecode/time` 校准后重试
- **refresh token 会轮换**：relay 把新令牌重新加密写回 `session.json`，否则桌面端下次刷新会 `invalid_grant`

### 3. 设备闸门（`machine_identity.mjs`）

推理端点在服务端的 device-gated 列表里，不带设备指纹会 `403 device_verification_required`。
指纹算法：

```
fingerprint = base64url(sha256("freecode:machine-fingerprint:v1\0" + stableJson(snapshot)))
components  = { os_machine, hardware_uuid, hardware_serial, hostname, system_shape, mac[≤8] }
header      = base64url(JSON({ v:1, f:fingerprint, q:quality, c:components }))
```

`snapshot` = MachineGuid + 主板 UUID + BIOS 序列号 + 主机名 + CPU + 内存桶 + MAC + **Electron 内置 Node 版本**。

> ⚠️ `runtime.nodeVersion` 参与 fingerprint，必须用 freecode 桌面端（Electron）内置的 Node 版本，
> 否则算出来的指纹和桌面端不一致。relay 会自动从 `freecode.exe` 里扫 `node-vX.Y.Z`；
> 也可以用 `--node-version` 手动指定。

首次请求前 relay 会用指纹调一次 `GET /api/auth/get-session` 完成设备登记；遇到 403 会自动重新登记并重试。

### 4. 协议转换（`openai_convert.mjs`）

- `system` / `developer` → Anthropic `system`
- `user` / `assistant` / `tool` → Anthropic `messages`（`tool_calls` → `tool_use`，`role:"tool"` → `tool_result`）
- 连续同角色消息合并；图片 `data:` URL → base64 source，`http(s)` → url source
- `tools` → Anthropic `tools`；`tool_choice`：`auto` / `required`→`any` / 指定函数→`{type:"tool"}` / `none`
- 响应：text / thinking→`reasoning_content` / tool_use→`tool_calls`；`stop_reason` → `finish_reason`
- 流式：Anthropic SSE → `chat.completion.chunk` + `data: [DONE]`；
  真实 usage 在 `message_delta`（`message_start` 里是 0）

## 验证工具

```bash
node probe.mjs                    # 解密 → 刷新 → 注册设备 → 打一次云端推理
node verify_identity.mjs --truth identity.json   # 校验指纹复算（identity.json 由 dump 脚本生成）
python dump_identity_from_process.py             # 从运行中的 freecode 内存只读抓真实指纹头
node selftest.mjs                 # 转换链路自检
node client_test.mjs              # 非流式 + 流式
node client_test2.mjs             # 工具调用 + 流式 usage
node client_test3.mjs             # 多轮 + system + tool_result
```

## 已知限制

- **云端自己会注入约 750 token 的系统提示**：只发一句话时 `input_tokens` 也是 747~754。
  客户端侧无法关闭 —— 本项目保证的是"你发什么就转发什么"。
- 账号有并发槽位（`/api/workspace/account-slots/turn`），本 relay 不做槽位续租，
  并发过高可能拿到 `429 model_account_concurrency_limited`。
- refresh token 轮换：relay 会写回 `session.json`；但**如果桌面端和 relay 恰好同时刷新**，
  一方可能 `invalid_grant`，桌面端会清凭证（等于掉登录）。缓解：提前 60s 才刷新、只写不删。
- 模型名是贴牌 ID（`free` / `gemini-neon` / `gpt-astra` / `muse-ember` / `ergo`），
  真实上游模型由云端决定，客户端看不到。

## 安全说明

- 本仓库**不包含任何凭证**：refresh token、DPoP 私钥、access token 都只在本机
  `session.json`（DPAPI 保护）里；设备指纹缓存 `identity.header` / `identity.json` 已 gitignore。
- relay 默认只监听 `127.0.0.1`；如果要暴露给局域网，务必设 `--api-key`。
- 建议不要把 `--api-key` 写进脚本提交。

## 目录

```
relay.mjs                     HTTP 服务（OpenAI 端点）
fc_auth.mjs                   DPoP / refresh / 设备注册 / 已认证请求
openai_convert.mjs            OpenAI ⇄ Anthropic 双向转换
machine_identity.mjs          设备指纹复算
identity_source.mjs           指纹来源（env > 缓存文件 > 现场复算）
decrypt_credential.py         凭证解密 / 回写
dump_identity_from_process.py 从运行中的进程内存只读抓指纹（校验用）
probe.mjs / raw_probe.mjs / selftest.mjs / verify_identity.mjs / client_test*.mjs   验证脚本
```
