import { test } from 'node:test';
import assert from 'node:assert/strict';
import {
  EMPTY_ARRAY_BUFFER,
  bufferToFeedArrayBuffer,
  drainHttpParser,
} from '../../src/httpParserFeed.ts';

test('bufferToFeedArrayBuffer 在覆盖完整 ArrayBuffer 时零拷贝复用', () => {
  const ab = new Uint8Array([71, 69, 84, 32]).buffer;
  const buf = Buffer.from(ab);
  assert.equal(bufferToFeedArrayBuffer(buf), ab);
});

test('bufferToFeedArrayBuffer 对子视图和池化 Buffer 精确切片', () => {
  const backing = Buffer.from('xxABCDyy');
  const slice = backing.subarray(2, 6);
  const out = bufferToFeedArrayBuffer(slice);
  assert.notEqual(out, slice.buffer);
  assert.equal(Buffer.from(out).toString('utf8'), 'ABCD');

  const pooled = Buffer.from('hello world');
  assert.equal(Buffer.from(bufferToFeedArrayBuffer(pooled)).toString('utf8'), 'hello world');
  assert.equal(bufferToFeedArrayBuffer(Buffer.alloc(0)), EMPTY_ARRAY_BUFFER);
});

test('drainHttpParser 在 has_more=false 时只调用一次 feed', () => {
  const seenInputs: ArrayBuffer[] = [];
  const parser = {
    feed(ab: ArrayBuffer) {
      seenInputs.push(ab);
      return {
        metadata: JSON.stringify({
          method: 'GET',
          path: '/',
          version: 1,
          complete: true,
          is_headers: true,
          is_connect: false,
          has_more: false,
        }),
      };
    },
  };

  const paths: string[] = [];
  drainHttpParser(parser, Buffer.from('GET / HTTP/1.1\r\n\r\n'), (_res, parsed) => {
    paths.push(parsed.path);
    return true;
  });

  assert.deepEqual(paths, ['/']);
  assert.equal(seenInputs.length, 1);
  assert.equal(Buffer.from(seenInputs[0]).toString('utf8'), 'GET / HTTP/1.1\r\n\r\n');
});

test('drainHttpParser 在 has_more=true 时排空 pipelined 消息且复用 EMPTY_ARRAY_BUFFER', () => {
  const seenInputs: ArrayBuffer[] = [];
  const replies = [
    {
      metadata: JSON.stringify({
        method: 'GET',
        path: '/1',
        version: 1,
        complete: true,
        is_headers: true,
        is_connect: false,
        has_more: true,
      }),
    },
    {
      metadata: JSON.stringify({
        method: 'GET',
        path: '/2',
        version: 1,
        complete: true,
        is_headers: true,
        is_connect: false,
        has_more: false,
      }),
    },
  ];
  const parser = {
    feed(ab: ArrayBuffer) {
      seenInputs.push(ab);
      return replies.shift() ?? { metadata: '' };
    },
  };

  const paths: string[] = [];
  drainHttpParser(parser, Buffer.from('pipelined'), (_res, parsed) => {
    paths.push(parsed.path);
    return true;
  });

  assert.deepEqual(paths, ['/1', '/2']);
  assert.equal(seenInputs.length, 2);
  assert.equal(seenInputs[1], EMPTY_ARRAY_BUFFER);
});

test('drainHttpParser 在旧二进制缺少 has_more 时回退到空 metadata 终止', () => {
  let calls = 0;
  const parser = {
    feed(_ab: ArrayBuffer) {
      calls++;
      if (calls === 1) {
        return {
          metadata: JSON.stringify({
            method: 'GET',
            path: '/legacy',
            version: 1,
            complete: true,
            is_headers: true,
            is_connect: false,
          }),
        };
      }
      return { metadata: '' };
    },
  };

  const paths: string[] = [];
  drainHttpParser(parser, Buffer.from('legacy'), (_res, parsed) => {
    paths.push(parsed.path);
    return true;
  });

  assert.deepEqual(paths, ['/legacy']);
  assert.equal(calls, 2);
});

test('drainHttpParser 在回调返回 false 或 ERROR 时立即停止', () => {
  let calls = 0;
  const parser = {
    feed(_ab: ArrayBuffer) {
      calls++;
      return {
        metadata: JSON.stringify({
          method: 'CONNECT',
          path: 'example.com:443',
          version: 1,
          complete: true,
          is_headers: true,
          is_connect: true,
          has_more: true,
        }),
      };
    },
  };

  drainHttpParser(parser, Buffer.from('connect'), () => false);
  assert.equal(calls, 1);

  let errCalls = 0;
  const errParser = {
    feed(_ab: ArrayBuffer) {
      errCalls++;
      return { metadata: 'ERROR:HPE_INVALID_METHOD: Parse Error' };
    },
  };
  let sawNullParsed = false;
  drainHttpParser(errParser, Buffer.from('bad'), (res, parsed) => {
    assert.equal(res.metadata, 'ERROR:HPE_INVALID_METHOD: Parse Error');
    assert.equal(parsed, null);
    sawNullParsed = true;
    return true;
  });
  assert.equal(errCalls, 1);
  assert.equal(sawNullParsed, true);
});
