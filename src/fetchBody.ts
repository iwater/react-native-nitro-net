// `stream` 说明符的选择见 `net.ts` 顶部（#51：宿主内建表与 RN 的 npm 别名同一份实现）
import { Readable, Transform } from 'stream';
import { ReadableStream, isReadableStreamLike } from './webStreams.js';
import type { ContentDecoderStreamFactory } from './contentDecoder';

export type FetchBodySource = Uint8Array | Readable | ReadableStream<Uint8Array> | null;
export type SyncContentDecoder = (data: Uint8Array) => Uint8Array;
export type ContentDecoder = SyncContentDecoder | ContentDecoderStreamFactory;

function isReadable(value: any): value is Readable {
  return Boolean(
    value &&
      typeof value === 'object' &&
      typeof value.on === 'function' &&
      typeof value.once === 'function'
  );
}

function isStreamFactory(decoder?: ContentDecoder): decoder is ContentDecoderStreamFactory {
  return Boolean(
    decoder &&
      typeof decoder === 'object' &&
      (decoder as ContentDecoderStreamFactory).kind === 'stream' &&
      typeof (decoder as ContentDecoderStreamFactory).create === 'function'
  );
}

function toBytes(chunk: any): Uint8Array {
  if (chunk instanceof Uint8Array) return new Uint8Array(chunk);
  if (chunk instanceof ArrayBuffer) return new Uint8Array(chunk);
  if (ArrayBuffer.isView(chunk)) {
    return new Uint8Array(
      new Uint8Array(chunk.buffer, chunk.byteOffset, chunk.byteLength)
    );
  }
  return new TextEncoder().encode(String(chunk));
}

function concat(chunks: Uint8Array[]): Uint8Array {
  let total = 0;
  for (const chunk of chunks) total += chunk.byteLength;
  const out = new Uint8Array(total);
  let offset = 0;
  for (const chunk of chunks) {
    out.set(chunk, offset);
    offset += chunk.byteLength;
  }
  return out;
}

function createSyncWrapperTransform(decoder: SyncContentDecoder): Transform {
  const chunks: Uint8Array[] = [];
  return new Transform({
    transform(chunk: any, _enc: string, cb: (err?: Error | null) => void) {
      const bytes = toBytes(chunk);
      if (bytes.byteLength > 0) chunks.push(bytes);
      cb();
    },
    flush(cb: (err?: Error | null) => void) {
      if (chunks.length === 0) {
        cb();
        return;
      }
      try {
        const out = decoder(concat(chunks));
        chunks.length = 0;
        if (out.byteLength > 0) {
          this.push(out);
        }
        cb();
      } catch (err: any) {
        chunks.length = 0;
        cb(err);
      }
    },
  });
}

function createDecoderTransform(decoder?: ContentDecoder): Transform | null {
  if (!decoder) return null;
  if (isStreamFactory(decoder)) {
    return decoder.create();
  }
  if (typeof decoder === 'function') {
    return createSyncWrapperTransform(decoder);
  }
  return null;
}

function createReadableStreamFromNodeReadable(
  rawSource: Readable,
  decoder?: ContentDecoder
): { stream: ReadableStream<Uint8Array>; destroy: (err?: Error) => void } {
  const decoderTransform = createDecoderTransform(decoder);
  const activeStream: Readable = decoderTransform
    ? (rawSource.pipe(decoderTransform) as unknown as Readable)
    : rawSource;

  let controller: any = null;
  let ended = false;
  let closed = false;
  let destroyed = false;
  let storedError: Error | null = null;
  let dataAttached = false;

  const noopError = () => {};

  const cleanup = () => {
    activeStream.removeListener('data', onData);
    activeStream.removeListener('end', onEnd);
    activeStream.removeListener('error', onActiveError);
    activeStream.removeListener('close', onActiveClose);
    if (decoderTransform) {
      rawSource.removeListener('error', onRawError);
      rawSource.removeListener('close', onRawClose);
    }
    dataAttached = false;
  };

  const destroyUnderlying = (err?: Error) => {
    if (destroyed) return;
    destroyed = true;
    const reason = err ?? new Error('Body destroyed');
    if (!storedError && !ended) {
      storedError = reason;
    }
    cleanup();
    // Node Readable.destroy(err) 在 nextTick 异步 emit 'error'，保留兜底监听防止 uncaughtException
    activeStream.on('error', noopError);
    if (decoderTransform) {
      rawSource.on('error', noopError);
    }
    if (decoderTransform && typeof (decoderTransform as any).destroy === 'function') {
      try {
        (decoderTransform as any).destroy(reason);
      } catch {
        // ignore
      }
    }
    if (typeof (rawSource as any).destroy === 'function') {
      try {
        (rawSource as any).destroy(reason);
      } catch {
        // ignore
      }
    }
    if (controller && !ended) {
      try {
        controller.error(reason);
      } catch {
        // ignore if already closed/errored
      }
    }
  };

  const fail = (err: Error) => {
    if (storedError || ended) return;
    storedError = err;
    cleanup();
    if (decoderTransform && typeof (decoderTransform as any).destroy === 'function') {
      try {
        (decoderTransform as any).destroy(err);
      } catch {
        // ignore
      }
    }
    if (typeof (rawSource as any).destroy === 'function') {
      try {
        (rawSource as any).destroy(err);
      } catch {
        // ignore
      }
    }
    if (controller) {
      try {
        controller.error(err);
      } catch {
        // ignore
      }
    }
  };

  const onData = (chunk: any) => {
    if (!controller || ended || storedError) return;
    const bytes = toBytes(chunk);
    if (bytes.byteLength === 0) return;
    controller.enqueue(bytes);
    if ((controller.desiredSize ?? 0) <= 0 && typeof (activeStream as any).pause === 'function') {
      (activeStream as any).pause();
    }
  };

  const onEnd = () => {
    if (ended || storedError) return;
    ended = true;
    cleanup();
    if (controller) {
      try {
        controller.close();
      } catch {
        // ignore
      }
    }
  };

  const onActiveError = (err: Error) => {
    fail(err);
  };

  const onRawError = (err: Error) => {
    fail(err);
  };

  const onActiveClose = () => {
    closed = true;
    if (!ended && !storedError) {
      fail(new Error('Premature close'));
    }
  };

  const onRawClose = () => {
    // 若上游在尚未向解码器喂完数据时提前关闭，且解码器尚未结束
    if (!ended && !storedError && !(rawSource as any).readableEnded) {
      fail(new Error('Premature close'));
    }
  };

  // 提前挂上 error / close 监听，避免调用方消费前报错变成未捕获异常。
  activeStream.once('end', onEnd);
  activeStream.once('error', onActiveError);
  activeStream.once('close', onActiveClose);
  if (decoderTransform) {
    rawSource.once('error', onRawError);
    rawSource.once('close', onRawClose);
  }

  const stream = new ReadableStream<Uint8Array>({
    start(ctrl: any) {
      controller = ctrl;
      if (storedError) {
        ctrl.error(storedError);
        return;
      }
      if (ended) {
        ctrl.close();
        return;
      }
      if (closed) {
        ctrl.error(new Error('Premature close'));
        return;
      }
      if (typeof (activeStream as any).pause === 'function') {
        (activeStream as any).pause();
      }
    },
    pull() {
      if (storedError || ended || destroyed) {
        return;
      }
      if (!dataAttached) {
        dataAttached = true;
        activeStream.on('data', onData);
      }
      if (typeof (activeStream as any).resume === 'function') {
        (activeStream as any).resume();
      }
      if (decoderTransform && typeof (rawSource as any).resume === 'function') {
        (rawSource as any).resume();
      }
    },
    cancel(reason: any) {
      const err = reason instanceof Error ? reason : new Error(String(reason ?? 'Body cancelled'));
      destroyUnderlying(err);
    },
  });

  return { stream, destroy: destroyUnderlying };
}

function createReadableStreamFromBytes(
  source: Uint8Array,
  decoder?: ContentDecoder
): { stream: ReadableStream<Uint8Array>; destroy: (err?: Error) => void } {
  let controller: any = null;
  let cancelled = false;

  const stream = new ReadableStream<Uint8Array>({
    start(ctrl: any) {
      controller = ctrl;
      if (source.byteLength === 0) {
        ctrl.close();
        return;
      }
      if (!decoder) {
        ctrl.enqueue(source);
        ctrl.close();
        return;
      }
      if (typeof decoder === 'function') {
        try {
          const decoded = decoder(source);
          if (decoded.byteLength > 0) {
            ctrl.enqueue(decoded);
          }
          ctrl.close();
        } catch (err) {
          ctrl.error(err);
        }
        return;
      }
      if (isStreamFactory(decoder)) {
        const transform = decoder.create();
        const outChunks: Uint8Array[] = [];
        transform.on('data', (chunk: any) => {
          const bytes = toBytes(chunk);
          if (bytes.byteLength > 0) outChunks.push(bytes);
        });
        transform.once('error', (err: Error) => {
          if (!cancelled) {
            try { ctrl.error(err); } catch {}
          }
        });
        transform.once('end', () => {
          if (!cancelled) {
            for (const c of outChunks) ctrl.enqueue(c);
            ctrl.close();
          }
        });
        transform.end(source);
      }
    },
    cancel() {
      cancelled = true;
    },
  });

  return {
    stream,
    destroy: (err?: Error) => {
      cancelled = true;
      if (controller) {
        try {
          controller.error(err ?? new Error('Body destroyed'));
        } catch {
          // ignore
        }
      }
    },
  };
}

export class FetchBody {
  private _stream: ReadableStream<Uint8Array> | null;
  private readonly _destroyRoot: (err?: Error) => void;
  private _consuming = false;

  constructor(
    source: FetchBodySource,
    _unused?: unknown,
    decoder?: ContentDecoder,
    destroyRoot?: (err?: Error) => void
  ) {
    if (source === null || source === undefined) {
      this._stream = null;
      this._destroyRoot = destroyRoot ?? (() => {});
      return;
    }

    if (isReadableStreamLike(source)) {
      this._stream = source as ReadableStream<Uint8Array>;
      this._destroyRoot =
        destroyRoot ??
        ((err?: Error) => {
          if (this._stream && !this._stream.locked) {
            this._stream.cancel(err).catch(() => {});
          }
        });
      return;
    }

    if (isReadable(source)) {
      const wrapped = createReadableStreamFromNodeReadable(source, decoder);
      this._stream = wrapped.stream;
      this._destroyRoot = destroyRoot ?? wrapped.destroy;
      return;
    }

    const bytes = toBytes(source);
    const wrapped = createReadableStreamFromBytes(bytes, decoder);
    this._stream = wrapped.stream;
    this._destroyRoot = destroyRoot ?? wrapped.destroy;
  }

  get body(): ReadableStream<Uint8Array> | null {
    return this._stream;
  }

  get bodyUsed(): boolean {
    if (this._stream === null) return false;
    return (
      this._consuming ||
      this._stream.locked ||
      Boolean((this._stream as any)._disturbed)
    );
  }

  clone(): FetchBody {
    if (this.bodyUsed) {
      throw new TypeError('Cannot clone a Response whose body is already used or locked');
    }
    if (this._stream === null) {
      return new FetchBody(null);
    }
    const [branch1, branch2] = this._stream.tee();
    this._stream = branch1;
    return new FetchBody(branch2, undefined, undefined, this._destroyRoot);
  }

  private async consume(): Promise<Uint8Array> {
    if (this._stream === null) {
      if (this._consuming) {
        throw new TypeError('Body is unusable: body has already been read');
      }
      this._consuming = true;
      return new Uint8Array(0);
    }
    if (this.bodyUsed) {
      throw new TypeError('Body is unusable: body has already been read');
    }
    this._consuming = true;
    const reader = this._stream.getReader();
    const chunks: Uint8Array[] = [];
    try {
      while (true) {
        const { done, value } = await reader.read();
        if (done) break;
        if (value !== undefined && value !== null) {
          const bytes = toBytes(value);
          if (bytes.byteLength > 0) chunks.push(bytes);
        }
      }
      return concat(chunks);
    } finally {
      try {
        reader.releaseLock();
      } catch {
        // ignore
      }
    }
  }

  async text(): Promise<string> {
    return new TextDecoder().decode(await this.consume());
  }

  async json(): Promise<any> {
    return JSON.parse(await this.text());
  }

  async bytes(): Promise<Uint8Array> {
    return new Uint8Array(await this.consume());
  }

  async arrayBuffer(): Promise<ArrayBuffer> {
    const bytes = await this.consume();
    return bytes.buffer.slice(bytes.byteOffset, bytes.byteOffset + bytes.byteLength) as ArrayBuffer;
  }

  async blob(mimeType = ''): Promise<any> {
    const bytes = await this.consume();
    if (typeof globalThis !== 'undefined' && typeof (globalThis as any).Blob === 'function') {
      return new (globalThis as any).Blob([bytes], { type: mimeType });
    }
    // eslint-disable-next-line @typescript-eslint/no-var-requires
    const { FetchBlob } = require('./fetchFormData');
    return new FetchBlob([bytes], { type: mimeType });
  }

  destroy(err?: Error): void {
    this._destroyRoot(err);
  }
}
