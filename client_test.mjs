// 用 Node 客户端打 relay（避免 PowerShell 编码问题），测非流式 + 流式
const base = process.env.RELAY_BASE || 'http://127.0.0.1:8787';
const key = process.env.RELAY_API_KEY || 'change-me';
const headers = { 'content-type': 'application/json', authorization: `Bearer ${key}` };

async function nonStream() {
  const res = await fetch(`${base}/v1/chat/completions`, {
    method: 'POST',
    headers,
    body: JSON.stringify({
      model: 'free',
      messages: [{ role: 'user', content: '用一句中文回答：1+1等于几？' }],
      max_tokens: 128,
      stream: false,
    }),
  });
  console.log('== 非流式 ==', res.status);
  console.log(await res.text());
}

async function stream() {
  const res = await fetch(`${base}/v1/chat/completions`, {
    method: 'POST',
    headers,
    body: JSON.stringify({
      model: 'free',
      messages: [{ role: 'user', content: '数到 5，用顿号分隔' }],
      max_tokens: 128,
      stream: true,
      stream_options: { include_usage: true },
    }),
  });
  console.log('== 流式 ==', res.status, res.headers.get('content-type'));
  const reader = res.body.getReader();
  const decoder = new TextDecoder();
  let buffer = '';
  for (;;) {
    const { value, done } = await reader.read();
    if (done) break;
    buffer += decoder.decode(value, { stream: true });
    let i;
    while ((i = buffer.indexOf('\n\n')) !== -1) {
      const frame = buffer.slice(0, i);
      buffer = buffer.slice(i + 2);
      console.log(frame);
    }
  }
  if (buffer.trim()) console.log(buffer);
}

await nonStream();
await stream();
