import { test } from 'node:test';
import assert from 'node:assert/strict';
// 与 `src/fetchBody.ts` 用**同一个**说明符（#51 方案 A：库侧统一 core 名 `stream`），
// 否则这里的 `instanceof Readable` 判的是另一个家族，测试会假绿。
import { Readable } from 'stream';
import { FetchBody } from '../../src/fetchBody.ts';
import { ReadableStream } from '../../src/webStreams.js';

function streamOf(...chunks: string[]): Readable {
  let index = 0;
  return new Readable({
    read() {
      if (index < chunks.length) {
        this.push(Buffer.from(chunks[index++]));
      } else {
        this.push(null);
      }
    },
  });
}

test('text() 读取流并拼接，首次读取后 bodyUsed 为 true', async () => {
  const body = new FetchBody(streamOf('he', 'llo'));
  assert.equal(body.bodyUsed, false);
  assert.equal(await body.text(), 'hello');
  assert.equal(body.bodyUsed, true);
});

test('Uint8Array 直接作为 body 源', async () => {
  const body = new FetchBody(new Uint8Array([104, 105]));
  assert.equal(await body.text(), 'hi');
});

test('json() 从流式 body 解析', async () => {
  const body = new FetchBody(streamOf('{"a":', '1}'));
  assert.deepEqual(await body.json(), { a: 1 });
});

test('第二次读取抛 TypeError', async () => {
  const body = new FetchBody(streamOf('x'));
  await body.text();
  await assert.rejects(() => body.text(), TypeError);
});

test('clone 后两个 body 都能读取同一份内容', async () => {
  const body = new FetchBody(streamOf('he', 'llo'));
  const clone = body.clone();
  assert.equal(await clone.text(), 'hello');
  assert.equal(await body.text(), 'hello');
});

test('流错误传播到 text()', async () => {
  const body = new FetchBody(new Readable({
    read() {
      this.destroy(new Error('boom'));
    },
  }));
  await assert.rejects(() => body.text(), /boom/);
});

test('destroy() 使进行中的读取拒绝', async () => {
  const body = new FetchBody(streamOf('a', 'b'));
  const pending = body.text();
  body.destroy(new Error('aborted'));
  await assert.rejects(pending, /aborted/);
});

test('blob() 使用传入的 mimeType', async () => {
  const body = new FetchBody(streamOf('hi'));
  const blob = await body.blob('text/plain');
  assert.equal(blob.type, 'text/plain');
});

test('decoder 只执行一次并被 clone 共享', async () => {
  let calls = 0;
  const body = new FetchBody(streamOf('x'), undefined, (bytes: Uint8Array) => {
    calls++;
    const out = new Uint8Array(bytes.length + 1);
    out.set(bytes);
    out[bytes.length] = 33;
    return out;
  });
  const clone = body.clone();
  assert.equal(await clone.text(), 'x!');
  assert.equal(await body.text(), 'x!');
  assert.equal(calls, 1);
});

test('空 body 不调用 decoder（HEAD/204 带 content-encoding 时也不会误解码）', async () => {
  let calls = 0;
  const body = new FetchBody(new Uint8Array(0), undefined, (bytes: Uint8Array) => {
    calls++;
    return bytes;
  });
  assert.equal(await body.text(), '');
  assert.equal(calls, 0);
});

test('body 返回 ReadableStream，支持 getReader() 与 for await...of，并与 bodyUsed/locked 联动', async () => {
  const fb = new FetchBody(streamOf('he', 'llo'));
  assert.ok(fb.body instanceof ReadableStream);
  assert.equal(fb.body, fb.body);
  assert.equal(fb.bodyUsed, false);

  const reader = fb.body!.getReader();
  assert.equal(fb.body!.locked, true);
  assert.equal(fb.bodyUsed, true);
  assert.throws(() => fb.clone(), TypeError);
  await assert.rejects(() => fb.text(), TypeError);

  const parts: string[] = [];
  const dec = new TextDecoder();
  while (true) {
    const { done, value } = await reader.read();
    if (done) break;
    parts.push(dec.decode(value));
  }
  assert.equal(parts.join(''), 'hello');

  const fb2 = new FetchBody(streamOf('foo', 'bar'));
  const chunks: string[] = [];
  for await (const chunk of fb2.body!) {
    chunks.push(dec.decode(chunk));
  }
  assert.equal(chunks.join(''), 'foobar');
  assert.equal(fb2.bodyUsed, true);
});

test('reader.cancel() 触发底层 Readable.destroy()', async () => {
  let destroyed = false;
  const raw = new Readable({
    read() {
      this.push(Buffer.from('chunk1'));
    },
    destroy(_err, cb) {
      destroyed = true;
      cb(null);
    },
  });
  const fb = new FetchBody(raw);
  const reader = fb.body!.getReader();
  const first = await reader.read();
  assert.equal(first.done, false);
  await reader.cancel('user-cancelled');
  assert.equal(destroyed, true);
});

test('null body 返回 null，ReadableStream 可直接作为 FetchBodySource', async () => {
  const nullBody = new FetchBody(null);
  assert.equal(nullBody.body, null);
  assert.equal(nullBody.bodyUsed, false);
  assert.equal(await nullBody.text(), '');

  const webSrc = new ReadableStream<Uint8Array>({
    start(c) {
      c.enqueue(new TextEncoder().encode('from-web-stream'));
      c.close();
    },
  });
  const webBody = new FetchBody(webSrc);
  assert.equal(webBody.body, webSrc);
  assert.equal(await webBody.text(), 'from-web-stream');
});
