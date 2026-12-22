import { Transform } from 'stream';
import { decompress as zstdDecompress } from 'fzstd';

/**
 * fetch 响应的 Content-Encoding 解码。
 *
 * 原生实现通过 provider 注入，避免把 react-native-nitro-zlib 变成硬依赖：
 *   import { setZlibProvider } from 'react-native-nitro-net'
 *   import * as zlib from 'react-native-nitro-zlib'
 *   setZlibProvider(zlib)
 *
 * 无头 JS 宿主也可以设置 globalThis.__nitroZlib。
 * ⚠️ 两条都没接线时，遇到非 identity 的 Content-Encoding 会抛
 *   `ERR_ZLIB_PROVIDER_MISSING`（以前是静默返回压缩字节，见 M3-T0/F8）。
 * zstd 优先使用 provider.zstdDecompressSync，否则回退到纯 JS 的 fzstd。
 */

export interface ZlibProvider {
  gunzipSync(data: Uint8Array): Uint8Array | ArrayBuffer;
  inflateSync(data: Uint8Array): Uint8Array | ArrayBuffer;
  brotliDecompressSync(data: Uint8Array): Uint8Array | ArrayBuffer;
  /** 可选：原生 provider 若支持 zstd，优先于内置 fzstd fallback。 */
  zstdDecompressSync?(data: Uint8Array): Uint8Array | ArrayBuffer;
  /** 可选：流式解压工厂，存在时优先用于响应体流式解码。 */
  createGunzip?(): Transform;
  createInflate?(): Transform;
  createBrotliDecompress?(): Transform;
  createZstdDecompress?(): Transform;
}

const kZlibProviderSymbol = Symbol.for('react-native-nitro-net.zlibProvider');

let explicitProvider: ZlibProvider | null = null;

export function setZlibProvider(provider: ZlibProvider | null): void {
  explicitProvider = provider;
  if (provider) {
    (globalThis as any)[kZlibProviderSymbol] = provider;
  } else {
    delete (globalThis as any)[kZlibProviderSymbol];
  }
}

export function getZlibProvider(): ZlibProvider | null {
  if (explicitProvider) return explicitProvider;
  const injected = (globalThis as any).__nitroZlib;
  return injected ?? null;
}

function toUint8Array(value: Uint8Array | ArrayBuffer): Uint8Array {
  return value instanceof Uint8Array ? value : new Uint8Array(value);
}

function errWithCode(code: string, message: string): Error {
  const err = new Error(message);
  (err as any).code = code;
  return err;
}

/**
 * provider 里必须真的有这个方法。缺了要报得清楚 —— 否则调用方看到的是一句
 * `zlib.brotliDecompressSync is not a function`，排查方向会被带偏到解压实现里。
 */
function requireFn(
  zlib: ZlibProvider,
  name: keyof ZlibProvider,
  encoding: string
): (data: Uint8Array) => Uint8Array | ArrayBuffer {
  const fn = zlib[name];
  if (typeof fn !== 'function') {
    throw errWithCode(
      'ERR_ZLIB_PROVIDER_INCOMPLETE',
      `zlib provider has no ${String(name)} — cannot decode Content-Encoding: ${encoding}`
    );
  }
  return fn.bind(zlib) as (data: Uint8Array) => Uint8Array | ArrayBuffer;
}

/**
 * provider 实际能解哪些编码 —— `fetch` 的 `accept-encoding` 必须按这个来声明，
 * 否则我们会向服务端承诺解不了的东西（zstd 除外：有纯 JS 的 fzstd 兜底）。
 */
export function supportedEncodings(zlib: ZlibProvider | null): string[] {
  const out: string[] = [];
  if (zlib) {
    if (typeof zlib.gunzipSync === 'function') out.push('gzip');
    if (typeof zlib.inflateSync === 'function') out.push('deflate');
    if (typeof zlib.brotliDecompressSync === 'function') out.push('br');
  }
  out.push('zstd');  // fzstd fallback，不依赖 provider
  return out;
}

function requireZlibProvider(zlib: ZlibProvider | null, encoding: string): ZlibProvider {
  if (!zlib) {
    // 这里**不能**回退成「原样返回」：那等于把压缩字节当明文交给调用方，
    // 表现是 body 长度对、内容是二进制垃圾，而且没有任何报错。
    throw errWithCode(
      'ERR_ZLIB_PROVIDER_MISSING',
      `cannot decode Content-Encoding: ${encoding} — no zlib provider is installed. ` +
      'Call setZlibProvider(zlib) (e.g. react-native-nitro-zlib) or set globalThis.__nitroZlib.'
    );
  }
  return zlib;
}

export function decodeContentEncoding(
  data: Uint8Array,
  encoding: string | undefined | null
): Uint8Array {
  if (!encoding) return data;

  const encodings = encoding
    .split(',')
    .map((item) => item.trim().toLowerCase())
    .filter(Boolean);

  if (encodings.length === 0 || encodings.every((item) => item === 'identity')) {
    return data;
  }

  const zlib = getZlibProvider();

  let out = data;
  for (let i = encodings.length - 1; i >= 0; i--) {
    switch (encodings[i]) {
      case 'gzip':
      case 'x-gzip':
        out = toUint8Array(requireFn(requireZlibProvider(zlib, encoding), 'gunzipSync', encoding)(out));
        break;
      case 'deflate':
        out = toUint8Array(requireFn(requireZlibProvider(zlib, encoding), 'inflateSync', encoding)(out));
        break;
      case 'br':
        out = toUint8Array(requireFn(requireZlibProvider(zlib, encoding), 'brotliDecompressSync', encoding)(out));
        break;
      case 'zstd':
        out = zlib?.zstdDecompressSync
          ? toUint8Array(zlib.zstdDecompressSync(out))
          : zstdDecompress(out);
        break;
      case 'identity':
        break;
      default:
        throw errWithCode(
          'ERR_UNSUPPORTED_CONTENT_ENCODING',
          `Unsupported content-encoding: ${encodings[i]}`
        );
    }
  }
  return out;
}

export function createContentDecoder(
  encoding: string | undefined | null
): ((data: Uint8Array) => Uint8Array) | undefined {
  if (!encoding) return undefined;
  const normalized = encoding.trim().toLowerCase();
  if (!normalized || normalized === 'identity') return undefined;
  return (data) => decodeContentEncoding(data, encoding);
}

export interface ContentDecoderStreamFactory {
  readonly kind: 'stream';
  readonly encoding: string;
  create(): Transform;
}

function toChunkBytes(chunk: any): Uint8Array {
  if (chunk instanceof Uint8Array) return chunk;
  if (chunk instanceof ArrayBuffer) return new Uint8Array(chunk);
  if (ArrayBuffer.isView(chunk)) {
    return new Uint8Array(chunk.buffer, chunk.byteOffset, chunk.byteLength);
  }
  return new TextEncoder().encode(String(chunk));
}

function concatBytes(chunks: Uint8Array[]): Uint8Array {
  let total = 0;
  for (const c of chunks) total += c.byteLength;
  const out = new Uint8Array(total);
  let offset = 0;
  for (const c of chunks) {
    out.set(c, offset);
    offset += c.byteLength;
  }
  return out;
}

function createBufferedSyncTransform(fn: (data: Uint8Array) => Uint8Array): Transform {
  const chunks: Uint8Array[] = [];
  return new Transform({
    transform(chunk: any, _enc: string, cb: (err?: Error | null) => void) {
      const bytes = toChunkBytes(chunk);
      if (bytes.byteLength > 0) chunks.push(bytes);
      cb();
    },
    flush(cb: (err?: Error | null) => void) {
      if (chunks.length === 0) {
        cb();
        return;
      }
      try {
        const out = fn(concatBytes(chunks));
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

function createStageTransform(item: string, fullEncoding: string, zlib: ZlibProvider | null): Transform {
  switch (item) {
    case 'gzip':
    case 'x-gzip': {
      const provider = requireZlibProvider(zlib, fullEncoding);
      if (typeof provider.createGunzip === 'function') {
        return provider.createGunzip();
      }
      const syncFn = requireFn(provider, 'gunzipSync', fullEncoding);
      return createBufferedSyncTransform((data) => toUint8Array(syncFn(data)));
    }
    case 'deflate': {
      const provider = requireZlibProvider(zlib, fullEncoding);
      if (typeof provider.createInflate === 'function') {
        return provider.createInflate();
      }
      const syncFn = requireFn(provider, 'inflateSync', fullEncoding);
      return createBufferedSyncTransform((data) => toUint8Array(syncFn(data)));
    }
    case 'br': {
      const provider = requireZlibProvider(zlib, fullEncoding);
      if (typeof provider.createBrotliDecompress === 'function') {
        return provider.createBrotliDecompress();
      }
      const syncFn = requireFn(provider, 'brotliDecompressSync', fullEncoding);
      return createBufferedSyncTransform((data) => toUint8Array(syncFn(data)));
    }
    case 'zstd': {
      if (typeof zlib?.createZstdDecompress === 'function') {
        return zlib.createZstdDecompress();
      }
      if (typeof zlib?.zstdDecompressSync === 'function') {
        const syncFn = zlib.zstdDecompressSync.bind(zlib);
        return createBufferedSyncTransform((data) => toUint8Array(syncFn(data)));
      }
      return createBufferedSyncTransform((data) => zstdDecompress(data));
    }
    default:
      throw errWithCode(
        'ERR_UNSUPPORTED_CONTENT_ENCODING',
        `Unsupported content-encoding: ${item}`
      );
  }
}

function buildDecoderPipeline(encoding: string): Transform[] {
  const encodings = encoding
    .split(',')
    .map((item) => item.trim().toLowerCase())
    .filter((item) => Boolean(item) && item !== 'identity');

  const zlib = getZlibProvider();

  const stages: Transform[] = [];
  for (let i = encodings.length - 1; i >= 0; i--) {
    stages.push(createStageTransform(encodings[i], encoding, zlib));
  }
  return stages;
}

/**
 * 创建一个按 chunk 流式解压的 Transform：
 * - 懒初始化：收到第一个非空字节才解析编码并创建内部解码流（空响应不会误触发解压器）。
 * - 多级编码（如 `gzip, br`）按逆序串联内部 Transform，并在任一环节报错或销毁时级联清理。
 */
export function createContentDecoderStream(
  encoding: string | undefined | null
): Transform | undefined {
  if (!encoding) return undefined;
  const items = encoding
    .split(',')
    .map((item) => item.trim().toLowerCase())
    .filter(Boolean);
  if (items.length === 0 || items.every((item) => item === 'identity')) {
    return undefined;
  }

  let stages: Transform[] | null = null;
  let head: Transform | null = null;
  let tail: Transform | null = null;
  let pipelineError: Error | null = null;
  let destroyed = false;
  let flushCallback: ((err?: Error | null) => void) | null = null;

  const cleanupStages = (err?: Error) => {
    if (!stages) return;
    for (const s of stages) {
      if (typeof (s as any).destroy === 'function') {
        try {
          (s as any).destroy(err);
        } catch {
          // ignore
        }
      }
    }
  };

  const outer = new Transform({
    transform(chunk: any, _enc: string, cb: (err?: Error | null) => void) {
      if (pipelineError) {
        cb(pipelineError);
        return;
      }
      const bytes = toChunkBytes(chunk);
      if (bytes.byteLength === 0) {
        cb();
        return;
      }

      if (!stages) {
        try {
          stages = buildDecoderPipeline(encoding);
        } catch (err: any) {
          pipelineError = err;
          cb(err);
          return;
        }
        head = stages[0];
        tail = stages[stages.length - 1];

        for (let i = 0; i < stages.length; i++) {
          const stage = stages[i];
          stage.on('error', (err: Error) => {
            if (!pipelineError) {
              pipelineError = err;
              if (flushCallback) {
                const fn = flushCallback;
                flushCallback = null;
                fn(err);
              } else {
                outer.destroy(err);
              }
            }
          });
          if (i < stages.length - 1) {
            stage.pipe(stages[i + 1]);
          }
        }

        tail.on('data', (outChunk: any) => {
          outer.push(toChunkBytes(outChunk));
        });
        tail.once('end', () => {
          if (flushCallback) {
            const fn = flushCallback;
            flushCallback = null;
            fn(pipelineError);
          }
        });
      }

      if (destroyed || !head) {
        cb();
        return;
      }
      if (head.write(bytes)) {
        cb();
      } else {
        head.once('drain', () => cb());
      }
    },
    flush(cb: (err?: Error | null) => void) {
      if (pipelineError) {
        cb(pipelineError);
        return;
      }
      if (!head || !tail) {
        cb();
        return;
      }
      flushCallback = cb;
      head.end();
    },
    destroy(err: Error | null, cb: (error: Error | null) => void) {
      destroyed = true;
      cleanupStages(err ?? undefined);
      cb(err);
    },
  });

  return outer;
}

export function createContentDecoderStreamFactory(
  encoding: string | undefined | null
): ContentDecoderStreamFactory | undefined {
  if (!encoding) return undefined;
  const items = encoding
    .split(',')
    .map((item) => item.trim().toLowerCase())
    .filter(Boolean);
  if (items.length === 0 || items.every((item) => item === 'identity')) {
    return undefined;
  }
  return {
    kind: 'stream',
    encoding,
    create: () => createContentDecoderStream(encoding)!,
  };
}
