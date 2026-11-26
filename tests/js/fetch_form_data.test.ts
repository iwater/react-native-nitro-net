import { test } from 'node:test';
import assert from 'node:assert/strict';
import {
  FetchBlob,
  FetchFile,
  FetchFormData,
  encodeFormData,
  encodeFormDataStream,
  parseFormData,
  setUriFileResolver,
  getUriFileResolver,
} from '../../src/fetchFormData.ts';
import { ReadableStream } from '../../src/webStreams.js';

test('FetchBlob supports text, arrayBuffer, bytes, slice, stream, and mime normalization', async () => {
  const blob = new FetchBlob(['hello ', new Uint8Array([119, 111, 114, 108, 100])], {
    type: 'Text/Plain; charset=utf-8',
  });
  assert.equal(blob.size, 11);
  assert.equal(blob.type, 'text/plain; charset=utf-8');
  assert.equal(await blob.text(), 'hello world');
  assert.deepEqual(Array.from(await blob.bytes()), Array.from(Buffer.from('hello world')));
  assert.equal(new TextDecoder().decode(await blob.arrayBuffer()), 'hello world');

  const sliced = blob.slice(6, 11, 'APPLICATION/OCTET-STREAM');
  assert.equal(sliced.type, 'application/octet-stream');
  assert.equal(await sliced.text(), 'world');

  const stream = blob.stream();
  assert.ok(stream instanceof ReadableStream);
  const reader = stream.getReader();
  const chunks: Uint8Array[] = [];
  while (true) {
    const { done, value } = await reader.read();
    if (done) break;
    chunks.push(value);
  }
  assert.equal(Buffer.concat(chunks).toString('utf8'), 'hello world');
});

test('FetchFile preserves name, type, and lastModified', async () => {
  const file = new FetchFile(['abc'], 'demo.txt', {
    type: 'text/plain',
    lastModified: 1700000000000,
  });
  assert.equal(file.name, 'demo.txt');
  assert.equal(file.type, 'text/plain');
  assert.equal(file.lastModified, 1700000000000);
  assert.equal(file.size, 3);
  assert.equal(await file.text(), 'abc');
  assert.equal(Object.prototype.toString.call(file), '[object File]');
});

test('FetchFormData supports append, set, delete, get, getAll, has, and iterators', async () => {
  const fd = new FetchFormData();
  fd.append('a', '1');
  fd.append('a', '2');
  fd.append('b', new FetchBlob(['raw'], { type: 'text/plain' }), 'raw.txt');

  assert.equal(fd.has('a'), true);
  assert.equal(fd.get('a'), '1');
  assert.deepEqual(fd.getAll('a'), ['1', '2']);

  fd.set('a', 'replaced');
  assert.deepEqual(fd.getAll('a'), ['replaced']);

  const fileEntry = fd.get('b') as FetchFile;
  assert.ok(fileEntry instanceof FetchFile);
  assert.equal(fileEntry.name, 'raw.txt');
  assert.equal(await fileEntry.text(), 'raw');

  fd.delete('a');
  assert.equal(fd.has('a'), false);
  assert.deepEqual(Array.from(fd.keys()), ['b']);
});

test('encodeFormData and parseFormData round-trip multipart/form-data and urlencoded', async () => {
  const fd = new FetchFormData();
  fd.append('field1', 'hello\nworld');
  fd.append('file1', new FetchFile([new Uint8Array([1, 2, 3, 4])], 'bin"test.dat', {
    type: 'application/octet-stream',
  }));

  const { bytes, contentType } = await encodeFormData(fd);
  assert.match(contentType, /^multipart\/form-data; boundary=----formdata-nitro-/);

  const parsed = parseFormData(bytes, contentType);
  assert.equal(parsed.get('field1'), 'hello\r\nworld');
  const parsedFile = parsed.get('file1') as FetchFile;
  assert.ok(parsedFile instanceof FetchFile);
  assert.equal(parsedFile.name, 'bin"test.dat');
  assert.equal(parsedFile.type, 'application/octet-stream');
  assert.deepEqual(Array.from(await parsedFile.bytes()), [1, 2, 3, 4]);

  const urlEncoded = parseFormData(
    new TextEncoder().encode('foo=bar+baz&empty=&multi=1&multi=2'),
    'application/x-www-form-urlencoded;charset=UTF-8'
  );
  assert.equal(urlEncoded.get('foo'), 'bar baz');
  assert.equal(urlEncoded.get('empty'), '');
  assert.deepEqual(urlEncoded.getAll('multi'), ['1', '2']);
});

test('React Native { uri } descriptors throw explicit TypeError without resolver and stream with resolver', async () => {
  setUriFileResolver(null);
  assert.equal(getUriFileResolver(), null);

  const fd = new FetchFormData();
  assert.throws(
    () => fd.append('file', { uri: 'file:///tmp/a.mp3', name: 'a.mp3', type: 'audio/mpeg' } as any),
    /React Native FormData file descriptors/
  );

  const fakeRnFormData = {
    _parts: [['file', { uri: 'file:///tmp/a.mp3', name: 'a.mp3', type: 'audio/mpeg' }]],
    append() {},
  };
  await assert.rejects(() => encodeFormData(fakeRnFormData), /React Native FormData file descriptors/);

  // data: URI works without resolver
  const dataFd = new FetchFormData();
  dataFd.append('inline', { uri: 'data:text/plain;base64,aGVsbG8=', name: 'hello.txt' });
  const dataEncoded = await encodeFormData(dataFd);
  const dataParsed = parseFormData(dataEncoded.bytes, dataEncoded.contentType);
  assert.equal(await (dataParsed.get('inline') as FetchFile).text(), 'hello');

  // With resolver: known size computes contentLength; unknown size omits contentLength; cancel destroys sub-stream
  let destroyed = false;
  setUriFileResolver(async (desc) => {
    if (desc.uri === 'file:///known.bin') {
      const payload = new Uint8Array([10, 20, 30, 40]);
      return {
        size: payload.byteLength,
        stream: new ReadableStream({
          start(c) {
            c.enqueue(payload.subarray(0, 2));
            c.enqueue(payload.subarray(2));
            c.close();
          },
        }),
      };
    }
    return {
      stream: new ReadableStream({
        pull(c) {
          c.enqueue(new Uint8Array([99]));
        },
        cancel() {
          destroyed = true;
        },
      }),
    };
  });

  try {
    const knownFd = new FetchFormData();
    knownFd.append('title', 'demo');
    knownFd.append('bin', { uri: 'file:///known.bin', type: 'application/octet-stream' });
    const streamRes = await encodeFormDataStream(knownFd);
    assert.equal(typeof streamRes.contentLength, 'number');

    const reader = streamRes.stream.getReader();
    const out: Uint8Array[] = [];
    while (true) {
      const { done, value } = await reader.read();
      if (done) break;
      out.push(value);
    }
    const full = Buffer.concat(out);
    assert.equal(full.byteLength, streamRes.contentLength);
    const reparsed = parseFormData(full, streamRes.contentType);
    assert.equal(reparsed.get('title'), 'demo');
    const reparsedFile = reparsed.get('bin') as FetchFile;
    assert.equal(reparsedFile.name, 'known.bin');
    assert.deepEqual(Array.from(await reparsedFile.bytes()), [10, 20, 30, 40]);

    // Unknown size omits contentLength and cancel() cleans up underlying stream
    const unknownEncoded = await encodeFormDataStream({
      _parts: [['chunked', { uri: 'content://media/1', name: 'm.bin' }]],
      append() {},
    });
    assert.equal(unknownEncoded.contentLength, undefined);
    const uReader = unknownEncoded.stream.getReader();
    await uReader.read(); // header
    await uReader.read(); // first chunk from sub-stream
    await uReader.cancel('abort');
    assert.equal(destroyed, true);
  } finally {
    setUriFileResolver(null);
  }
});
