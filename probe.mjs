// 冒烟测试：解密凭证 → DPoP 刷新 → 注册设备 → 直接打云端推理端点
// 用法：node probe.mjs [--model freecode/free] [--prompt "hi"] [--stream] [--no-identity]
import { FreecodeAuth, API_ORIGIN, PATHS } from './fc_auth.mjs';
import { resolveMachineIdentity } from './identity_source.mjs';

const args = process.argv.slice(2);
const arg = (name, fallback) => {
  const i = args.indexOf(`--${name}`);
  return i >= 0 ? args[i + 1] : fallback;
};
const model = arg('model', 'freecode/free');
const prompt = arg('prompt', 'Reply with the single word: pong');
const stream = args.includes('--stream');
const useIdentity = !args.includes('--no-identity');

const machineIdentity = useIdentity ? () => resolveMachineIdentity({ file: 'identity.header' }) : null;
const auth = new FreecodeAuth({ log: (e) => console.error('[auth]', JSON.stringify(e)), machineIdentity });

console.error('== 1. 读取凭证 + 刷新令牌 ==');
const token = await auth.accessToken();
console.error('   access_token 长度 =', token.accessToken.length,
  ' 剩余≈', Math.round((token.expiresAtMs - auth.now()) / 1000), 's');

if (useIdentity) {
  console.error('== 2. 注册设备（get-session + machine identity）==');
  const identity = await auth.identityHeader();
  console.error('   identity 头长度 =', identity?.length ?? 0);
  const s = await auth.registerDevice();
  console.error('   status =', s.status, ' user =', JSON.stringify(s.body?.user ?? s.body)?.slice(0, 160));
}

console.error('== 3. POST', API_ORIGIN + PATHS.inference, '==');
const res = await auth.request(PATHS.inference, {
  method: 'POST',
  body: { model, max_tokens: 64, messages: [{ role: 'user', content: prompt }], stream },
  headers: { 'x-freecode-surface': 'desktop' },
});
console.error('   status =', res.status);
for (const k of ['content-type', 'x-freecode-request-id', 'x-freecode-trace-id', 'x-should-retry',
  'x-freecode-funded-model', 'x-freecode-resume-protocol', 'retry-after']) {
  const v = res.headers.get(k);
  if (v) console.error(`   ${k}: ${v}`);
}
const text = await res.text();
console.log(text.slice(0, 6000));
if (!res.ok) {
  console.error('== 失败 ==');
  process.exitCode = 1;
}
