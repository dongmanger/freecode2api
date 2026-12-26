// OpenAI ⇄ Anthropic(Messages) 双向转换（纯函数，无依赖）
// 目标：把客户端发来的 OpenAI 原始请求**原样**翻译成 Anthropic Messages，
//       不追加任何 system prompt / 工具 / 指令 —— 注入只可能来自云端，客户端无法控制。

const FINISH_REASON = {
  end_turn: 'stop',
  stop_sequence: 'stop',
  max_tokens: 'length',
  tool_use: 'tool_calls',
  refusal: 'content_filter',
  pause_turn: 'stop',
};

const nowSeconds = () => Math.floor(Date.now() / 1000);

// ---------------------------------------------------------------- 请求方向

function textOf(content) {
  if (typeof content === 'string') return content;
  if (Array.isArray(content)) {
    return content.filter((part) => part?.type === 'text' || part?.type === 'input_text')
      .map((part) => part.text ?? '').join('');
  }
  return '';
}

function toBlocks(content) {
  if (typeof content === 'string') return content ? [{ type: 'text', text: content }] : [];
  if (!Array.isArray(content)) return [];
  const blocks = [];
  for (const part of content) {
    if (!part || typeof part !== 'object') continue;
    if (part.type === 'text' || part.type === 'input_text' || part.type === 'output_text') {
      if (part.text) blocks.push({ type: 'text', text: part.text });
    } else if (part.type === 'image_url') {
      const url = part.image_url?.url ?? part.image_url;
      if (typeof url !== 'string') continue;
      const match = /^data:([^;,]+);base64,(.*)$/s.exec(url);
      if (match) {
        blocks.push({ type: 'image', source: { type: 'base64', media_type: match[1], data: match[2] } });
      } else if (/^https?:\/\//i.test(url)) {
        blocks.push({ type: 'image', source: { type: 'url', url } });
      }
    } else if (part.type === 'input_image' && part.image_url) {
      const url = typeof part.image_url === 'string' ? part.image_url : part.image_url.url;
      const match = typeof url === 'string' ? /^data:([^;,]+);base64,(.*)$/s.exec(url) : null;
      if (match) blocks.push({ type: 'image', source: { type: 'base64', media_type: match[1], data: match[2] } });
      else if (typeof url === 'string' && /^https?:\/\//i.test(url)) blocks.push({ type: 'image', source: { type: 'url', url } });
    } else if (part.type === 'thinking' && part.thinking) {
      blocks.push({ type: 'thinking', thinking: part.thinking, signature: part.signature ?? '' });
    }
  }
  return blocks;
}

function toolResultBlock(message) {
  const content = message.content;
  const blocks = [];
  if (typeof content === 'string') {
    blocks.push({ type: 'text', text: content });
  } else if (Array.isArray(content)) {
    for (const part of content) {
      if (part?.type === 'text' || part?.type === 'input_text') blocks.push({ type: 'text', text: part.text ?? '' });
      else if (part?.type === 'image_url') blocks.push(...toBlocks([part]));
    }
  }
  const block = { type: 'tool_result', tool_use_id: message.tool_call_id ?? message.id ?? 'unknown', content: blocks };
  if (message.is_error === true) block.is_error = true;
  return block;
}

function assistantBlocks(message) {
  const blocks = toBlocks(message.content);
  for (const call of message.tool_calls ?? []) {
    let input = {};
    const raw = call.function?.arguments;
    if (typeof raw === 'string' && raw.trim()) {
      try { input = JSON.parse(raw); } catch { input = { __raw: raw }; }
    } else if (raw && typeof raw === 'object') {
      input = raw;
    }
    blocks.push({ type: 'tool_use', id: call.id ?? `call_${blocks.length}`, name: call.function?.name ?? 'tool', input });
  }
  if (typeof message.reasoning_content === 'string' && message.reasoning_content) {
    blocks.unshift({ type: 'thinking', thinking: message.reasoning_content, signature: '' });
  }
  return blocks;
}

function toolChoice(openaiChoice, tools) {
  if (!tools?.length) return undefined;
  if (openaiChoice === undefined || openaiChoice === null) return undefined;
  if (openaiChoice === 'none') return { type: 'none' };
  if (openaiChoice === 'auto') return { type: 'auto' };
  if (openaiChoice === 'required' || openaiChoice === 'any') return { type: 'any' };
  if (typeof openaiChoice === 'object') {
    const name = openaiChoice.function?.name ?? openaiChoice.name;
    if (name) return { type: 'tool', name };
  }
  return undefined;
}

export function toAnthropicRequest(body, { defaultModel = 'free', defaultMaxTokens = 4096, modelMap = {} } = {}) {
  const messages = [];
  const systemParts = [];
  let pendingToolResults = [];

  const flushToolResults = () => {
    if (pendingToolResults.length) {
      messages.push({ role: 'user', content: pendingToolResults });
      pendingToolResults = [];
    }
  };

  for (const message of body.messages ?? []) {
    const role = message?.role;
    if (role === 'system' || role === 'developer') {
      const text = textOf(message.content);
      if (text) systemParts.push(text);
      continue;
    }
    if (role === 'tool' || role === 'function') {
      pendingToolResults.push(toolResultBlock(message));
      continue;
    }
    flushToolResults();
    const blocks = role === 'assistant' ? assistantBlocks(message) : toBlocks(message.content);
    if (!blocks.length) continue;
    const target = role === 'assistant' ? 'assistant' : 'user';
    const last = messages[messages.length - 1];
    if (last && last.role === target && Array.isArray(last.content)) {
      last.content.push(...blocks);           // 合并连续同角色消息
    } else {
      messages.push({ role: target, content: blocks });
    }
  }
  flushToolResults();

  const request = {
    model: modelMap[body.model] ?? body.model ?? defaultModel,
    max_tokens: Number(body.max_completion_tokens ?? body.max_tokens) || defaultMaxTokens,
    messages,
    stream: body.stream === true,
  };
  if (systemParts.length) request.system = systemParts.join('\n\n');
  if (Array.isArray(body.stop) && body.stop.length) request.stop_sequences = body.stop.map(String);
  else if (typeof body.stop === 'string' && body.stop) request.stop_sequences = [body.stop];
  if (typeof body.temperature === 'number') request.temperature = body.temperature;
  if (typeof body.top_p === 'number') request.top_p = body.top_p;
  if (typeof body.top_k === 'number') request.top_k = body.top_k;
  if (body.user) request.metadata = { user_id: String(body.user) };

  const tools = (body.tools ?? [])
    .filter((tool) => tool?.type === 'function' || tool?.function)
    .map((tool) => ({
      name: tool.function?.name ?? tool.name,
      description: tool.function?.description ?? tool.description ?? '',
      input_schema: tool.function?.parameters ?? tool.parameters ?? { type: 'object', properties: {} },
    }))
    .filter((tool) => tool.name);
  if (tools.length) {
    request.tools = tools;
    const choice = toolChoice(body.tool_choice, tools);
    if (choice) request.tool_choice = choice;
    if (body.parallel_tool_calls === false) request.tool_choice = { ...(choice ?? { type: 'auto' }), disable_parallel_tool_use: true };
  }

  // 客户端显式传的 Anthropic 字段（部分 OpenAI 客户端用 extra_body）原样透传
  for (const key of ['thinking', 'metadata', 'service_tier', 'context_management']) {
    if (body[key] !== undefined) request[key] = body[key];
  }
  return request;
}

// ---------------------------------------------------------------- 响应方向

export function usageToOpenai(usage = {}) {
  const prompt = (usage.input_tokens ?? 0) + (usage.cache_read_input_tokens ?? 0) + (usage.cache_creation_input_tokens ?? 0);
  const completion = usage.output_tokens ?? 0;
  return {
    prompt_tokens: prompt,
    completion_tokens: completion,
    total_tokens: prompt + completion,
    ...(usage.cache_read_input_tokens !== undefined || usage.cache_creation_input_tokens !== undefined ? {
      prompt_tokens_details: {
        cached_tokens: usage.cache_read_input_tokens ?? 0,
        cache_creation_tokens: usage.cache_creation_input_tokens ?? 0,
      },
    } : {}),
  };
}

export function anthropicToOpenaiResponse(message, { model } = {}) {
  const text = [];
  const toolCalls = [];
  let reasoning = '';
  for (const block of message.content ?? []) {
    if (block.type === 'text') text.push(block.text ?? '');
    else if (block.type === 'thinking') reasoning += block.thinking ?? '';
    else if (block.type === 'tool_use') {
      toolCalls.push({
        id: block.id,
        type: 'function',
        function: { name: block.name, arguments: JSON.stringify(block.input ?? {}) },
      });
    }
  }
  const choice = {
    index: 0,
    message: {
      role: 'assistant',
      content: text.length ? text.join('') : (toolCalls.length ? null : ''),
      ...(reasoning ? { reasoning_content: reasoning } : {}),
      ...(toolCalls.length ? { tool_calls: toolCalls } : {}),
    },
    logprobs: null,
    finish_reason: FINISH_REASON[message.stop_reason] ?? 'stop',
  };
  return {
    id: `chatcmpl-${String(message.id ?? '').replace(/^msg_/, '') || Date.now()}`,
    object: 'chat.completion',
    created: nowSeconds(),
    model: model ?? message.model ?? 'unknown',
    choices: [choice],
    usage: usageToOpenai(message.usage),
    ...(message.stop_sequence ? { system_fingerprint: null } : {}),
  };
}

// ---------------------------------------------------------------- 流式转换

export function createStreamConverter({ model, includeUsage = false, id } = {}) {
  const completionId = id ?? `chatcmpl-${Date.now().toString(36)}${Math.random().toString(36).slice(2, 8)}`;
  const created = nowSeconds();
  let started = false;
  let finished = false;
  let toolIndex = -1;
  const blockToTool = new Map();
  const usage = { input_tokens: 0, output_tokens: 0 };
  let stopReason = null;

  const chunk = (delta, finishReason = null) => ({
    id: completionId,
    object: 'chat.completion.chunk',
    created,
    model,
    choices: [{ index: 0, delta, logprobs: null, finish_reason: finishReason }],
  });

  const ensureStarted = () => {
    if (started) return [];
    started = true;
    return [chunk({ role: 'assistant', content: '' })];
  };

  const push = (event) => {
    if (finished || !event || typeof event !== 'object') return [];
    const out = [];
    switch (event.type) {
      case 'message_start': {
        out.push(...ensureStarted());
        usage.input_tokens = event.message?.usage?.input_tokens ?? 0;
        usage.cache_read_input_tokens = event.message?.usage?.cache_read_input_tokens;
        usage.cache_creation_input_tokens = event.message?.usage?.cache_creation_input_tokens;
        break;
      }
      case 'content_block_start': {
        out.push(...ensureStarted());
        const block = event.content_block ?? {};
        if (block.type === 'tool_use') {
          toolIndex += 1;
          blockToTool.set(event.index, toolIndex);
          out.push(chunk({
            tool_calls: [{
              index: toolIndex,
              id: block.id,
              type: 'function',
              function: { name: block.name, arguments: '' },
            }],
          }));
        } else if (block.type === 'text' && block.text) {
          out.push(chunk({ content: block.text }));
        }
        break;
      }
      case 'content_block_delta': {
        out.push(...ensureStarted());
        const delta = event.delta ?? {};
        if (delta.type === 'text_delta' && delta.text) out.push(chunk({ content: delta.text }));
        else if (delta.type === 'thinking_delta' && delta.thinking) out.push(chunk({ reasoning_content: delta.thinking }));
        else if (delta.type === 'input_json_delta') {
          const index = blockToTool.get(event.index);
          if (index !== undefined) {
            out.push(chunk({ tool_calls: [{ index, function: { arguments: delta.partial_json ?? '' } }] }));
          }
        }
        break;
      }
      case 'message_delta': {
        stopReason = event.delta?.stop_reason ?? stopReason;
        // freecode 云端把真实 usage 放在 message_delta（message_start 里是 0）
        for (const key of ['input_tokens', 'output_tokens', 'cache_read_input_tokens', 'cache_creation_input_tokens']) {
          if (event.usage?.[key] !== undefined) usage[key] = event.usage[key];
        }
        break;
      }
      case 'message_stop': {
        out.push(...ensureStarted());
        out.push(chunk({}, FINISH_REASON[stopReason] ?? 'stop'));
        if (includeUsage) {
          out.push({
            id: completionId,
            object: 'chat.completion.chunk',
            created,
            model,
            choices: [],
            usage: usageToOpenai(usage),
          });
        }
        finished = true;
        break;
      }
      case 'error': {
        out.push(...ensureStarted());
        out.push(chunk({}, 'stop'));
        finished = true;
        break;
      }
      default:
        break;
    }
    return out;
  };

  const finish = () => {
    if (finished) return [];
    const out = [...ensureStarted(), chunk({}, FINISH_REASON[stopReason] ?? 'stop')];
    if (includeUsage) out.push({ id: completionId, object: 'chat.completion.chunk', created, model, choices: [], usage: usageToOpenai(usage) });
    finished = true;
    return out;
  };

  return { push, finish, id: completionId, model };
}

// ---------------------------------------------------------------- SSE 解析

export async function* parseSse(stream) {
  const decoder = new TextDecoder();
  let buffer = '';
  for await (const piece of stream) {
    buffer += typeof piece === 'string' ? piece : decoder.decode(piece, { stream: true });
    let index;
    while ((index = buffer.indexOf('\n\n')) !== -1) {
      const raw = buffer.slice(0, index);
      buffer = buffer.slice(index + 2);
      const data = raw.split('\n')
        .filter((line) => line.startsWith('data:'))
        .map((line) => line.slice(5).trim())
        .join('\n');
      if (!data || data === '[DONE]') continue;
      try { yield JSON.parse(data); } catch { /* 忽略非 JSON 帧 */ }
    }
  }
  if (buffer.trim()) {
    const data = buffer.split('\n').filter((line) => line.startsWith('data:')).map((line) => line.slice(5).trim()).join('\n');
    if (data && data !== '[DONE]') {
      try { yield JSON.parse(data); } catch { /* ignore */ }
    }
  }
}

export { FINISH_REASON };
