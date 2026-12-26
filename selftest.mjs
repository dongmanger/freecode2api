// 转换链路自检：OpenAI 请求 → Anthropic 请求 → 云端 → OpenAI 响应
import { FreecodeAuth, PATHS } from './fc_auth.mjs';
import { resolveMachineIdentity } from './identity_source.mjs';
import { toAnthropicRequest, anthropicToOpenaiResponse } from './openai_convert.mjs';

const openai = {
  model: 'free',
  messages: [{ role: 'user', content: '用一句中文回答：1+1等于几？' }],
  max_tokens: 64,
  stream: false,
};

const anthropicBody = toAnthropicRequest({ ...openai, model: `freecode/${openai.model}` }, { defaultMaxTokens: 4096 });
console.error('== 转换后的 Anthropic 请求 ==');
console.error(JSON.stringify(anthropicBody, null, 1));

const auth = new FreecodeAuth({ machineIdentity: () => resolveMachineIdentity({ file: 'identity.header' }) });
await auth.accessToken();
await auth.registerDevice();
const res = await auth.request(PATHS.inference, {
  method: 'POST',
  headers: { 'x-freecode-surface': 'desktop' },
  body: anthropicBody,
});
const text = await res.text();
console.error('== 云端原始响应 ==');
console.error(text.slice(0, 2000));
console.error('== 转回 OpenAI ==');
console.log(JSON.stringify(anthropicToOpenaiResponse(JSON.parse(text), { model: openai.model }), null, 1));
