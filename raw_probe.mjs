// 打印云端原始响应（调试用）：node raw_probe.mjs [--stream] [--max 200] [--prompt ...]
import { FreecodeAuth, PATHS } from './fc_auth.mjs';
import { resolveMachineIdentity } from './identity_source.mjs';

const args = process.argv.slice(2);
const arg = (n, d) => { const i = args.indexOf(`--${n}`); return i >= 0 ? args[i + 1] : d; };
const stream = args.includes('--stream');

const auth = new FreecodeAuth({ machineIdentity: () => resolveMachineIdentity({ file: 'identity.header' }) });
await auth.accessToken();
await auth.registerDevice();

const res = await auth.request(PATHS.inference, {
  method: 'POST',
  headers: { 'x-freecode-surface': 'desktop' },
  body: {
    model: arg('model', 'freecode/free'),
    max_tokens: Number(arg('max', 200)),
    messages: [{ role: 'user', content: arg('prompt', '用一句中文回答：1+1等于几？') }],
    stream,
  },
});
console.error('status', res.status, res.headers.get('content-type'));
console.log(await res.text());
