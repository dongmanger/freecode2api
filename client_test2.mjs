// 工具调用 + 流式 usage 测试
const base = process.env.RELAY_BASE || 'http://127.0.0.1:8787';
const key = process.env.RELAY_API_KEY || 'change-me';
const headers = { 'content-type': 'application/json', authorization: `Bearer ${key}` };

const tools = [{
  type: 'function',
  function: {
    name: 'get_weather',
    description: '查询某个城市的天气',
    parameters: {
      type: 'object',
      properties: { city: { type: 'string', description: '城市名' } },
      required: ['city'],
    },
  },
}];

async function toolsNonStream() {
  const res = await fetch(`${base}/v1/chat/completions`, {
    method: 'POST',
    headers,
    body: JSON.stringify({
      model: 'free',
      messages: [{ role: 'user', content: '上海现在天气怎么样？必须调用工具。' }],
      tools,
      tool_choice: 'auto',
      max_tokens: 300,
      stream: false,
    }),
  });
  console.log('== 工具（非流式）==', res.status);
  console.log(await res.text());
}

async function toolsStream() {
  const res = await fetch(`${base}/v1/chat/completions`, {
    method: 'POST',
    headers,
    body: JSON.stringify({
      model: 'free',
      messages: [{ role: 'user', content: '北京天气？必须调用工具。' }],
      tools,
      tool_choice: 'required',
      max_tokens: 300,
      stream: true,
      stream_options: { include_usage: true },
    }),
  });
  console.log('== 工具（流式）==', res.status);
  const text = await res.text();
  console.log(text);
}

async function streamUsage() {
  const res = await fetch(`${base}/v1/chat/completions`, {
    method: 'POST',
    headers,
    body: JSON.stringify({
      model: 'free',
      messages: [{ role: 'user', content: '说“ok”' }],
      max_tokens: 64,
      stream: true,
      stream_options: { include_usage: true },
    }),
  });
  console.log('== 流式 usage ==', res.status);
  const text = await res.text();
  console.log(text.split('\n').filter((line) => line.includes('usage') || line.includes('DONE')).join('\n'));
}

await streamUsage();
await toolsNonStream();
await toolsStream();
