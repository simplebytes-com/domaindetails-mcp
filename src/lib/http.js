// Bounded readers for remote responses. Nothing here follows redirects or
// trusts a declared length.
const MAX_BYTES = 1_000_000;

// Release the connection behind a response whose body will not be read.
export async function discard(response) {
  try {
    await response?.body?.cancel();
  } catch {
    // Already consumed, locked or closed: nothing left to release.
  }
}

export async function readText(response, limit = MAX_BYTES) {
  const declared = Number(response.headers?.get?.('content-length'));
  if (declared > limit) {
    await discard(response);
    throw new Error('Response too large');
  }
  if (!response.body?.getReader) {
    const text = await response.text();
    if (Buffer.byteLength(text) > limit) throw new Error('Response too large');
    return text;
  }
  const reader = response.body.getReader();
  const chunks = [];
  let size = 0;
  for (;;) {
    const { done, value } = await reader.read();
    if (done) break;
    size += value.byteLength;
    if (size > limit) {
      await reader.cancel().catch(() => {});
      throw new Error('Response too large');
    }
    chunks.push(value);
  }
  return Buffer.concat(chunks).toString('utf8');
}

// Streamable HTTP servers may answer a POST with JSON or with an SSE stream
// whose data fields carry the JSON-RPC messages.
export async function readJson(response, limit) {
  const text = await readText(response, limit);
  const type = String(response.headers?.get?.('content-type') || '').toLowerCase();
  if (!type.includes('text/event-stream')) return parse(text);
  const messages = [];
  // SSE allows CRLF, LF or a lone CR as the line ending, and one leading BOM.
  const lines = text.replace(/^\uFEFF/, '').replace(/\r\n?/g, '\n');
  for (const block of lines.split(/\n{2,}/)) {
    const data = block.split('\n').filter(line => line.startsWith('data:'))
      .map(line => line.slice(5).replace(/^ /, '')).join('\n');
    if (data) messages.push(parse(data));
  }
  return messages;
}

function parse(text) {
  try {
    return JSON.parse(text);
  } catch {
    throw new Error('Invalid JSON response');
  }
}

// Remote text is shown to the model. Keep it short and free of control characters.
export function plainText(value, max = 300) {
  return typeof value === 'string'
    ? value.replace(/[\p{Cc}\p{Zl}\p{Zp}]/gu, ' ').replace(/\s+/g, ' ').trim().slice(0, max)
    : '';
}
