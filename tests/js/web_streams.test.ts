import { test } from 'node:test';
import assert from 'node:assert/strict';
import {
  ReadableStream,
  WritableStream,
  TransformStream,
  CountQueuingStrategy,
  ByteLengthQueuingStrategy,
} from '../../src/webStreams.js';

const enc = new TextEncoder();
const dec = new TextDecoder();

test('ReadableStream: getReader() 逐块读取并检查 locked/closed', async () => {
  const rs = new ReadableStream<string>({
    start(controller) {
      controller.enqueue('a');
      controller.enqueue('b');
      controller.close();
    },
  });

  assert.equal(rs.locked, false);
  const reader = rs.getReader();
  assert.equal(rs.locked, true);
  assert.throws(() => rs.getReader(), TypeError);

  assert.deepEqual(await reader.read(), { value: 'a', done: false });
  assert.deepEqual(await reader.read(), { value: 'b', done: false });
  assert.deepEqual(await reader.read(), { value: undefined, done: true });
  await reader.closed;
});

test('ReadableStream: 支持 for await...of 与 values({ preventCancel })', async () => {
  const rs = new ReadableStream<number>({
    start(controller) {
      controller.enqueue(1);
      controller.enqueue(2);
      controller.enqueue(3);
      controller.close();
    },
  });

  const got: number[] = [];
  for await (const chunk of rs) {
    got.push(chunk);
  }
  assert.deepEqual(got, [1, 2, 3]);
  assert.equal(rs.locked, false);

  let cancelled = false;
  const rs2 = new ReadableStream<number>({
    start(controller) {
      controller.enqueue(10);
      controller.enqueue(20);
    },
    cancel() {
      cancelled = true;
    },
  });
  for await (const chunk of rs2.values({ preventCancel: true })) {
    assert.equal(chunk, 10);
    break;
  }
  assert.equal(cancelled, false);
  assert.equal(rs2.locked, false);
  await rs2.cancel();
  assert.equal(cancelled, true);
});

test('ReadableStream: tee() 两路各自读取且单路取消不影响另一路', async () => {
  let sourceCancelled: any = null;
  let i = 0;
  const rs = new ReadableStream<string>({
    pull(controller) {
      if (i < 3) {
        controller.enqueue(`c${i++}`);
      } else {
        controller.close();
      }
    },
    cancel(reason) {
      sourceCancelled = reason;
    },
  });

  const [b1, b2] = rs.tee();
  assert.equal(rs.locked, true);

  const r1 = b1.getReader();
  const r2 = b2.getReader();

  assert.deepEqual(await r1.read(), { value: 'c0', done: false });
  const p1 = r1.cancel('stop-1');
  assert.equal(sourceCancelled, null);

  assert.deepEqual(await r2.read(), { value: 'c0', done: false });
  assert.deepEqual(await r2.read(), { value: 'c1', done: false });
  assert.deepEqual(await r2.read(), { value: 'c2', done: false });
  assert.deepEqual(await r2.read(), { value: undefined, done: true });
  await p1;

  // 第二条流未 cancel 时，再测试双路都 cancel
  const rs2 = new ReadableStream<number>({
    start(c) { c.enqueue(1); },
    cancel(reason) { sourceCancelled = reason; },
  });
  const [c1, c2] = rs2.tee();
  const cp1 = c1.cancel('r1');
  assert.deepEqual(sourceCancelled, null);
  await Promise.all([cp1, c2.cancel('r2')]);
  assert.deepEqual(sourceCancelled, ['r1', 'r2']);
});

test('ReadableStream: desiredSize 背压控制与 ReadableStream.from', async () => {
  const rs = new ReadableStream<Uint8Array>(
    {
      start(c) {
        assert.equal(c.desiredSize, 4);
        c.enqueue(new Uint8Array(2));
        assert.equal(c.desiredSize, 2);
        c.enqueue(new Uint8Array(3));
        assert.equal(c.desiredSize, -1);
        c.close();
      },
    },
    new ByteLengthQueuingStrategy({ highWaterMark: 4 })
  );

  const chunks: Uint8Array[] = [];
  for await (const c of rs) chunks.push(c);
  assert.equal(chunks.length, 2);

  const fromRs = ReadableStream.from(['x', 'y']);
  const out: string[] = [];
  for await (const item of fromRs) out.push(item);
  assert.deepEqual(out, ['x', 'y']);
});

test('WritableStream + TransformStream + pipeThrough / pipeTo', async () => {
  const collected: string[] = [];
  const upper = new TransformStream<Uint8Array, string>({
    transform(chunk, controller) {
      controller.enqueue(dec.decode(chunk).toUpperCase());
    },
  });
  const sink = new WritableStream<string>(
    {
      write(chunk) {
        collected.push(chunk);
      },
    },
    new CountQueuingStrategy({ highWaterMark: 2 })
  );

  const src = new ReadableStream<Uint8Array>({
    start(c) {
      c.enqueue(enc.encode('hello '));
      c.enqueue(enc.encode('world'));
      c.close();
    },
  });

  await src.pipeThrough(upper).pipeTo(sink);
  assert.deepEqual(collected, ['HELLO ', 'WORLD']);
});
