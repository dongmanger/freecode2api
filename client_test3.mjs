// 多轮 + system + tool_result 回传测试
const base = process.env.RELAY_BASE || 'http://127.0.0.1:8787';
const key = process.env.RELAY_API_KEY || 'change-me';
const headers = { 'content-type': 'application/json', authorization: `Bearer ${key}` };

const tools = [{
  type: 'function',
  function: {
    name: 'get_weather',
    description: '查询某个城市的天气',
    parameters: { type: 'object', properties: { city: { type: 'string' } }, required: ['city'] },
  },
}];

const res = await fetch(`${base}/v1/chat/completions`, {
  method: 'POST',
  headers,
  body: JSON.stringify({
    model: 'free',
    messages: [
      { role: 'system', content: '你是一个只说中文的助手，回答尽量简短。' },
      { role: 'user', content: '上海天气？' },
      {
        role: 'assistant',
        content: null,
        tool_calls: [{ id: 'call_1', type: 'function', function: { name: 'get_weather', arguments: '{"city":"上海"}' } }],
      },
      { role: 'tool', tool_call_id: 'call_1', content: '{"temp":"23℃","cond":"晴"}' },
    ],
    tools,
    max_tokens: 200,
    stream: false,
  }),
});
console.log('== 多轮 + system + tool_result ==', res.status);
console.log(await res.text());
