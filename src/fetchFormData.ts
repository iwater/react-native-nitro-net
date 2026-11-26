import { ReadableStream } from './webStreams.js';

export type NitroBlobPart = string | ArrayBuffer | ArrayBufferView | FetchBlob | { _bytes: Uint8Array; type?: string };

export interface NitroBlobPropertyBag {
  type?: string;
  endings?: 'transparent' | 'native';
}

export interface NitroFilePropertyBag extends NitroBlobPropertyBag {
  lastModified?: number;
}

const textEncoder = new TextEncoder();
const textDecoder = new TextDecoder();

function normalizeMimeType(type: unknown): string {
  if (type === undefined || type === null) return '';
  const str = String(type);
  for (let i = 0; i < str.length; i++) {
    const code = str.charCodeAt(i);
    if (code < 0x20 || code > 0x7e) {
      return '';
    }
  }
  return str.toLowerCase();
}

function normalizeLineEndings(str: string): string {
  return str.replace(/\r\n|\r|\n/g, '\r\n');
}

function concatUint8Arrays(chunks: Uint8Array[]): Uint8Array {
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

function toPartBytes(part: any, endings: 'transparent' | 'native'): Uint8Array {
  if (part instanceof FetchBlob) {
    return part._bytes;
  }
  if (part && typeof part === 'object' && part._bytes instanceof Uint8Array) {
    return part._bytes;
  }
  if (part instanceof ArrayBuffer) {
    return new Uint8Array(part);
  }
  if (ArrayBuffer.isView(part)) {
    return new Uint8Array(part.buffer, part.byteOffset, part.byteLength);
  }
  const str = String(part);
  return textEncoder.encode(endings === 'native' ? normalizeLineEndings(str) : str);
}

export class FetchBlob {
  readonly size: number;
  readonly type: string;
  readonly _bytes: Uint8Array;

  constructor(blobParts: Iterable<NitroBlobPart> = [], options: NitroBlobPropertyBag = {}) {
    const endings = options?.endings === 'native' ? 'native' : 'transparent';
    if (options?.endings !== undefined && options.endings !== 'transparent' && options.endings !== 'native') {
      throw new TypeError(`Failed to construct 'Blob': Invalid endings value '${String(options.endings)}'`);
    }
    const chunks: Uint8Array[] = [];
    if (blobParts !== undefined && blobParts !== null) {
      for (const part of blobParts) {
        chunks.push(toPartBytes(part, endings));
      }
    }
    this._bytes = concatUint8Arrays(chunks);
    this.size = this._bytes.byteLength;
    this.type = normalizeMimeType(options?.type);
  }

  async arrayBuffer(): Promise<ArrayBuffer> {
    return this._bytes.buffer.slice(
      this._bytes.byteOffset,
      this._bytes.byteOffset + this._bytes.byteLength
    ) as ArrayBuffer;
  }

  async bytes(): Promise<Uint8Array> {
    return new Uint8Array(this._bytes);
  }

  async text(): Promise<string> {
    return textDecoder.decode(this._bytes);
  }

  slice(start = 0, end = this.size, contentType = ''): FetchBlob {
    const len = this.size;
    let relStart = start < 0 ? Math.max(len + start, 0) : Math.min(start, len);
    let relEnd = end < 0 ? Math.max(len + end, 0) : Math.min(end, len);
    if (relEnd < relStart) relEnd = relStart;
    return new FetchBlob([this._bytes.subarray(relStart, relEnd)], { type: contentType });
  }

  stream(): ReadableStream<Uint8Array> {
    const copy = new Uint8Array(this._bytes);
    return new ReadableStream<Uint8Array>({
      start(controller: any) {
        if (copy.byteLength > 0) {
          controller.enqueue(copy);
        }
        controller.close();
      },
    });
  }

  get [Symbol.toStringTag](): string {
    return 'Blob';
  }
}

export class FetchFile extends FetchBlob {
  readonly name: string;
  readonly lastModified: number;
  readonly webkitRelativePath: string = '';

  constructor(
    fileBits: Iterable<NitroBlobPart>,
    fileName: string,
    options: NitroFilePropertyBag = {}
  ) {
    if (arguments.length < 2) {
      throw new TypeError(`Failed to construct 'File': 2 arguments required, but only ${arguments.length} present.`);
    }
    super(fileBits, options);
    this.name = String(fileName);
    this.lastModified =
      options?.lastModified !== undefined ? Number(options.lastModified) : Date.now();
  }

  get [Symbol.toStringTag](): string {
    return 'File';
  }
}

export type NitroFormDataEntryValue = string | FetchFile | RnFileDescriptor;

export interface RnFileDescriptor {
  uri: string;
  name?: string;
  type?: string;
}

export interface ResolvedUriFile {
  size?: number;
  bytes?: Uint8Array;
  stream?: ReadableStream<Uint8Array> | AsyncIterable<any> | any;
  name?: string;
  type?: string;
}

export type UriFileResolver = (
  descriptor: RnFileDescriptor
) => ResolvedUriFile | Promise<ResolvedUriFile>;

export interface EncodedMultipartStream {
  contentType: string;
  contentLength?: number;
  stream: ReadableStream<Uint8Array>;
}

let _uriFileResolver: UriFileResolver | null = null;

export function setUriFileResolver(resolver: UriFileResolver | null): void {
  _uriFileResolver = resolver;
}

export function getUriFileResolver(): UriFileResolver | null {
  return _uriFileResolver;
}

export function isRnFileDescriptor(value: unknown): value is RnFileDescriptor {
  if (!value || typeof value !== 'object') return false;
  if (isBlobLike(value)) return false;
  return typeof (value as any).uri === 'string';
}

function throwRnFileDescriptorError(): never {
  throw new TypeError(
    'React Native FormData file descriptors ({ uri, name, type }) are not supported by Node-compatible fetch(). ' +
      'Read the file into a Blob/File/Uint8Array (e.g. via fs.promises.readFile) or register a UriFileResolver via setUriFileResolver().'
  );
}

const BASE64_CHARS = 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/';
const BASE64_LOOKUP = (() => {
  const table = new Int16Array(256).fill(-1);
  for (let i = 0; i < BASE64_CHARS.length; i++) {
    table[BASE64_CHARS.charCodeAt(i)] = i;
  }
  table['-'.charCodeAt(0)] = 62;
  table['_'.charCodeAt(0)] = 63;
  return table;
})();

function decodeBase64Pure(input: string): Uint8Array {
  const clean = input.replace(/[\r\n\s=]/g, '');
  const len = clean.length;
  const outLen = Math.floor((len * 3) / 4);
  const out = new Uint8Array(outLen);
  let p = 0;
  for (let i = 0; i < len; i += 4) {
    const c1 = BASE64_LOOKUP[clean.charCodeAt(i)] ?? 0;
    const c2 = BASE64_LOOKUP[clean.charCodeAt(i + 1)] ?? 0;
    const c3 = i + 2 < len ? (BASE64_LOOKUP[clean.charCodeAt(i + 2)] ?? 0) : -1;
    const c4 = i + 3 < len ? (BASE64_LOOKUP[clean.charCodeAt(i + 3)] ?? 0) : -1;

    out[p++] = (c1 << 2) | (c2 >> 4);
    if (c3 >= 0 && p < outLen) {
      out[p++] = ((c2 & 0x0f) << 4) | (c3 >> 2);
    }
    if (c4 >= 0 && p < outLen) {
      out[p++] = ((c3 & 0x03) << 6) | c4;
    }
  }
  return out;
}

export function decodeDataUri(uri: string): { bytes: Uint8Array; type: string } {
  if (!uri.startsWith('data:')) {
    throw new TypeError(`Not a data URI: ${uri}`);
  }
  const comma = uri.indexOf(',');
  if (comma < 0) {
    throw new TypeError(`Malformed data URI: ${uri}`);
  }
  const meta = uri.slice(5, comma);
  const payload = uri.slice(comma + 1);
  const parts = meta.split(';');
  const isBase64 = parts[parts.length - 1]?.toLowerCase() === 'base64';
  const mime = (isBase64 ? parts.slice(0, -1).join(';') : meta) || 'text/plain;charset=US-ASCII';
  const bytes = isBase64
    ? decodeBase64Pure(payload)
    : textEncoder.encode(decodeURIComponent(payload));
  return { bytes, type: normalizeMimeType(mime) || 'application/octet-stream' };
}

function inferFilenameFromUri(uri: string): string {
  if (uri.startsWith('data:')) return 'blob';
  const clean = uri.split(/[?#]/)[0];
  const idx = clean.lastIndexOf('/');
  const base = idx >= 0 ? clean.slice(idx + 1) : clean;
  if (!base) return 'blob';
  try {
    return decodeURIComponent(base) || 'blob';
  } catch {
    return base || 'blob';
  }
}

export function isBlobLike(value: unknown): value is {
  size: number;
  type: string;
  arrayBuffer?: () => Promise<ArrayBuffer>;
  bytes?: () => Promise<Uint8Array>;
  _bytes?: Uint8Array;
} {
  if (!value || typeof value !== 'object') return false;
  if (value instanceof FetchBlob) return true;
  const tag = (value as any)[Symbol.toStringTag];
  if (tag === 'Blob' || tag === 'File') return true;
  return (
    typeof (value as any).size === 'number' &&
    typeof (value as any).type === 'string' &&
    (typeof (value as any).arrayBuffer === 'function' || (value as any)._bytes instanceof Uint8Array)
  );
}

export function isFileLike(value: unknown): value is {
  name: string;
  size: number;
  type: string;
  lastModified?: number;
  arrayBuffer?: () => Promise<ArrayBuffer>;
  bytes?: () => Promise<Uint8Array>;
  _bytes?: Uint8Array;
} {
  if (!isBlobLike(value)) return false;
  if (value instanceof FetchFile) return true;
  const tag = (value as any)[Symbol.toStringTag];
  if (tag === 'File') return true;
  return typeof (value as any).name === 'string';
}

export function isFormDataLike(value: unknown): value is {
  entries?: () => IterableIterator<[string, any]>;
  [Symbol.iterator]?: () => IterableIterator<[string, any]>;
  _parts?: any[];
} {
  if (!value || typeof value !== 'object') return false;
  if (value instanceof FetchFormData) return true;
  if (isURLSearchParamsLike(value)) return false;
  const tag = (value as any)[Symbol.toStringTag];
  if (tag === 'FormData') return true;
  if (Array.isArray((value as any)._parts) && typeof (value as any).append === 'function') {
    return true;
  }
  return (
    typeof (value as any).append === 'function' &&
    typeof (value as any).getAll === 'function' &&
    (typeof (value as any).entries === 'function' || typeof (value as any)[Symbol.iterator] === 'function')
  );
}

export function isURLSearchParamsLike(value: unknown): value is {
  toString: () => string;
  [Symbol.toStringTag]?: string;
} {
  if (!value || typeof value !== 'object') return false;
  if (typeof URLSearchParams !== 'undefined' && value instanceof URLSearchParams) return true;
  return (value as any)[Symbol.toStringTag] === 'URLSearchParams' && typeof (value as any).toString === 'function';
}

export async function readBlobBytes(blob: any): Promise<Uint8Array> {
  if (blob instanceof FetchBlob) {
    return blob._bytes;
  }
  if (blob && blob._bytes instanceof Uint8Array) {
    return blob._bytes;
  }
  if (blob && typeof blob.bytes === 'function') {
    const b = await blob.bytes();
    return b instanceof Uint8Array ? b : new Uint8Array(b);
  }
  if (blob && typeof blob.arrayBuffer === 'function') {
    return new Uint8Array(await blob.arrayBuffer());
  }
  throw new TypeError('Invalid Blob-like object: cannot read bytes');
}

function toFormDataEntry(value: any, filename?: string): NitroFormDataEntryValue {
  if (isRnFileDescriptor(value)) {
    if (_uriFileResolver === null && !value.uri.startsWith('data:')) {
      throwRnFileDescriptorError();
    }
    return {
      uri: value.uri,
      name: filename !== undefined ? String(filename) : value.name,
      type: value.type,
    };
  }
  if (isBlobLike(value)) {
    if (value instanceof FetchFile && filename === undefined) {
      return value;
    }
    const name = filename !== undefined
      ? String(filename)
      : (isFileLike(value) ? String(value.name) : 'blob');
    const lastModified = isFileLike(value) && typeof value.lastModified === 'number'
      ? value.lastModified
      : Date.now();
    if (value instanceof FetchBlob) {
      return new FetchFile([value._bytes], name, { type: value.type, lastModified });
    }
    // Preserve lazy Blob-like object by copying _bytes if present, or wrapping for later read
    if (value._bytes instanceof Uint8Array) {
      return new FetchFile([value._bytes], name, { type: value.type, lastModified });
    }
    // Wrap external Blob-like object in a FetchFile-compatible proxy when _bytes isn't synchronous
    const wrapped = new FetchFile([], name, { type: value.type, lastModified });
    Object.defineProperty(wrapped, '_externalBlob', { value, enumerable: false });
    Object.defineProperty(wrapped, 'size', { value: value.size, enumerable: true });
    return wrapped;
  }
  if (filename !== undefined) {
    throw new TypeError("Failed to execute 'append' on 'FormData': parameter 2 is not of type 'Blob'.");
  }
  return String(value);
}

export class FetchFormData {
  private _entries: Array<[string, NitroFormDataEntryValue]> = [];

  append(name: string, value: string | FetchBlob | any, filename?: string): void {
    const key = String(name);
    const entry = toFormDataEntry(value, filename);
    this._entries.push([key, entry]);
  }

  set(name: string, value: string | FetchBlob | any, filename?: string): void {
    const key = String(name);
    const entry = toFormDataEntry(value, filename);
    let replaced = false;
    const next: Array<[string, NitroFormDataEntryValue]> = [];
    for (const pair of this._entries) {
      if (pair[0] === key) {
        if (!replaced) {
          next.push([key, entry]);
          replaced = true;
        }
      } else {
        next.push(pair);
      }
    }
    if (!replaced) {
      next.push([key, entry]);
    }
    this._entries = next;
  }

  delete(name: string): void {
    const key = String(name);
    this._entries = this._entries.filter(([k]) => k !== key);
  }

  get(name: string): NitroFormDataEntryValue | null {
    const key = String(name);
    for (const [k, v] of this._entries) {
      if (k === key) return v;
    }
    return null;
  }

  getAll(name: string): NitroFormDataEntryValue[] {
    const key = String(name);
    const out: NitroFormDataEntryValue[] = [];
    for (const [k, v] of this._entries) {
      if (k === key) out.push(v);
    }
    return out;
  }

  has(name: string): boolean {
    const key = String(name);
    return this._entries.some(([k]) => k === key);
  }

  *entries(): IterableIterator<[string, NitroFormDataEntryValue]> {
    for (const [k, v] of this._entries) {
      yield [k, v];
    }
  }

  *keys(): IterableIterator<string> {
    for (const [k] of this._entries) {
      yield k;
    }
  }

  *values(): IterableIterator<NitroFormDataEntryValue> {
    for (const [, v] of this._entries) {
      yield v;
    }
  }

  forEach(
    callback: (value: NitroFormDataEntryValue, key: string, parent: FetchFormData) => void,
    thisArg?: any
  ): void {
    for (const [k, v] of this._entries) {
      callback.call(thisArg, v, k, this);
    }
  }

  [Symbol.iterator](): IterableIterator<[string, NitroFormDataEntryValue]> {
    return this.entries();
  }

  get [Symbol.toStringTag](): string {
    return 'FormData';
  }
}

function escapeDispositionParam(value: string): string {
  return value
    .replace(/\r/g, '%0D')
    .replace(/\n/g, '%0A')
    .replace(/"/g, '%22');
}

function generateBoundary(): string {
  let hex = '';
  for (let i = 0; i < 4; i++) {
    hex += Math.floor(Math.random() * 0x100000000).toString(16).padStart(8, '0');
  }
  return `----formdata-nitro-${hex}`;
}

function iterateFormDataEntries(formData: any): Array<[string, any]> {
  if (typeof formData.entries === 'function') {
    return Array.from(formData.entries());
  }
  if (typeof formData[Symbol.iterator] === 'function') {
    return Array.from(formData[Symbol.iterator]());
  }
  if (Array.isArray(formData._parts)) {
    const out: Array<[string, any]> = [];
    for (const part of formData._parts) {
      if (Array.isArray(part) && part.length >= 2) {
        if (isRnFileDescriptor(part[1]) && _uriFileResolver === null && !part[1].uri.startsWith('data:')) {
          throwRnFileDescriptorError();
        }
        out.push([String(part[0]), part[1]]);
      }
    }
    return out;
  }
  throw new TypeError('Unsupported FormData implementation');
}

type MultipartSegment =
  | { kind: 'bytes'; bytes: Uint8Array }
  | { kind: 'stream'; source: any };

interface StreamSourceCursor {
  nextChunk(): Promise<Uint8Array | null>;
  cancel(reason?: any): Promise<void>;
}

function toUint8ArrayChunk(chunk: any): Uint8Array {
  if (chunk instanceof Uint8Array) return chunk;
  if (chunk instanceof ArrayBuffer) return new Uint8Array(chunk);
  if (ArrayBuffer.isView(chunk)) {
    return new Uint8Array(chunk.buffer, chunk.byteOffset, chunk.byteLength);
  }
  return textEncoder.encode(String(chunk));
}

function createStreamCursor(source: any): StreamSourceCursor {
  if (source && typeof source.getReader === 'function') {
    const reader = source.getReader();
    return {
      async nextChunk() {
        const { done, value } = await reader.read();
        if (done) return null;
        return value !== undefined && value !== null ? toUint8ArrayChunk(value) : new Uint8Array(0);
      },
      async cancel(reason?: any) {
        try {
          await reader.cancel(reason);
        } catch {}
        try {
          reader.releaseLock();
        } catch {}
      },
    };
  }

  if (source && typeof source[Symbol.asyncIterator] === 'function') {
    const iterator: AsyncIterator<any> = source[Symbol.asyncIterator]();
    return {
      async nextChunk() {
        const step = await iterator.next();
        if (step.done) return null;
        return step.value !== undefined && step.value !== null
          ? toUint8ArrayChunk(step.value)
          : new Uint8Array(0);
      },
      async cancel(reason?: any) {
        if (typeof source.destroy === 'function') {
          try { source.destroy(reason instanceof Error ? reason : undefined); } catch {}
        } else if (typeof iterator.return === 'function') {
          try { await iterator.return(reason); } catch {}
        }
      },
    };
  }

  throw new TypeError('UriFileResolver returned an unsupported stream object');
}

export async function encodeFormDataStream(formData: any): Promise<EncodedMultipartStream> {
  const entries = iterateFormDataEntries(formData);
  const boundary = generateBoundary();
  const segments: MultipartSegment[] = [];
  const crlf = textEncoder.encode('\r\n');
  let totalLength = 0;
  let lengthKnown = true;

  const pushBytes = (bytes: Uint8Array) => {
    if (bytes.byteLength === 0) return;
    segments.push({ kind: 'bytes', bytes });
    if (lengthKnown) totalLength += bytes.byteLength;
  };

  for (const [rawName, rawValue] of entries) {
    const name = escapeDispositionParam(String(rawName));
    pushBytes(textEncoder.encode(`--${boundary}\r\n`));

    if (isRnFileDescriptor(rawValue)) {
      let resolved: ResolvedUriFile;
      if (rawValue.uri.startsWith('data:') && _uriFileResolver === null) {
        const decoded = decodeDataUri(rawValue.uri);
        resolved = {
          bytes: decoded.bytes,
          size: decoded.bytes.byteLength,
          type: rawValue.type ?? decoded.type,
          name: rawValue.name ?? 'blob',
        };
      } else if (_uriFileResolver !== null) {
        if (rawValue.uri.startsWith('data:')) {
          const decoded = decodeDataUri(rawValue.uri);
          resolved = {
            bytes: decoded.bytes,
            size: decoded.bytes.byteLength,
            type: rawValue.type ?? decoded.type,
            name: rawValue.name ?? 'blob',
          };
        } else {
          resolved = await _uriFileResolver(rawValue);
        }
      } else {
        throwRnFileDescriptorError();
      }

      const filename = escapeDispositionParam(
        String(rawValue.name ?? resolved.name ?? inferFilenameFromUri(rawValue.uri))
      );
      const contentType = String(
        rawValue.type ?? resolved.type ?? 'application/octet-stream'
      );
      pushBytes(
        textEncoder.encode(
          `Content-Disposition: form-data; name="${name}"; filename="${filename}"\r\n` +
            `Content-Type: ${contentType}\r\n\r\n`
        )
      );

      if (resolved.bytes instanceof Uint8Array) {
        pushBytes(resolved.bytes);
      } else if (resolved.stream !== undefined && resolved.stream !== null) {
        segments.push({ kind: 'stream', source: resolved.stream });
        if (typeof resolved.size === 'number' && Number.isFinite(resolved.size) && resolved.size >= 0) {
          if (lengthKnown) totalLength += resolved.size;
        } else {
          lengthKnown = false;
        }
      } else {
        throw new TypeError(`UriFileResolver returned neither bytes nor stream for "${rawValue.uri}"`);
      }
      pushBytes(crlf);
    } else if (isBlobLike(rawValue)) {
      const external = (rawValue as any)._externalBlob;
      const bytes = external ? await readBlobBytes(external) : await readBlobBytes(rawValue);
      const filename = isFileLike(rawValue) ? escapeDispositionParam(String(rawValue.name)) : 'blob';
      const contentType = rawValue.type ? String(rawValue.type) : 'application/octet-stream';
      pushBytes(
        textEncoder.encode(
          `Content-Disposition: form-data; name="${name}"; filename="${filename}"\r\n` +
            `Content-Type: ${contentType}\r\n\r\n`
        )
      );
      pushBytes(bytes);
      pushBytes(crlf);
    } else {
      const normalized = normalizeLineEndings(String(rawValue));
      pushBytes(
        textEncoder.encode(`Content-Disposition: form-data; name="${name}"\r\n\r\n`)
      );
      pushBytes(textEncoder.encode(normalized));
      pushBytes(crlf);
    }
  }

  pushBytes(textEncoder.encode(`--${boundary}--\r\n`));

  let segmentIndex = 0;
  let activeCursor: StreamSourceCursor | null = null;
  let cancelled = false;

  const stream = new ReadableStream<Uint8Array>({
    async pull(controller: any) {
      while (!cancelled) {
        if (activeCursor) {
          const chunk = await activeCursor.nextChunk();
          if (chunk === null) {
            activeCursor = null;
            continue;
          }
          if (chunk.byteLength > 0) {
            controller.enqueue(chunk);
            return;
          }
          continue;
        }

        if (segmentIndex >= segments.length) {
          controller.close();
          return;
        }

        const seg = segments[segmentIndex++];
        if (seg.kind === 'bytes') {
          if (seg.bytes.byteLength > 0) {
            controller.enqueue(seg.bytes);
            return;
          }
          continue;
        }

        activeCursor = createStreamCursor(seg.source);
      }
    },
    async cancel(reason: any) {
      cancelled = true;
      if (activeCursor) {
        const c = activeCursor;
        activeCursor = null;
        await c.cancel(reason);
      }
      while (segmentIndex < segments.length) {
        const seg = segments[segmentIndex++];
        if (seg.kind === 'stream') {
          try {
            if (seg.source && typeof seg.source.cancel === 'function') {
              await seg.source.cancel(reason);
            } else if (seg.source && typeof seg.source.destroy === 'function') {
              seg.source.destroy(reason instanceof Error ? reason : undefined);
            }
          } catch {}
        }
      }
    },
  });

  return {
    contentType: `multipart/form-data; boundary=${boundary}`,
    contentLength: lengthKnown ? totalLength : undefined,
    stream,
  };
}

export async function encodeFormData(
  formData: any
): Promise<{ bytes: Uint8Array; contentType: string }> {
  const encoded = await encodeFormDataStream(formData);
  const reader = encoded.stream.getReader();
  const chunks: Uint8Array[] = [];
  try {
    while (true) {
      const { done, value } = await reader.read();
      if (done) break;
      if (value && value.byteLength > 0) {
        chunks.push(value);
      }
    }
    return {
      bytes: concatUint8Arrays(chunks),
      contentType: encoded.contentType,
    };
  } finally {
    try { reader.releaseLock(); } catch {}
  }
}

function decodeFormUrlEncodedComponent(str: string): string {
  return decodeURIComponent(str.replace(/\+/g, ' '));
}

function extractBoundary(contentType: string): string | null {
  const parts = contentType.split(';');
  for (let i = 1; i < parts.length; i++) {
    const segment = parts[i].trim();
    const eq = segment.indexOf('=');
    if (eq < 0) continue;
    const key = segment.slice(0, eq).trim().toLowerCase();
    if (key !== 'boundary') continue;
    let val = segment.slice(eq + 1).trim();
    if (val.startsWith('"') && val.endsWith('"') && val.length >= 2) {
      val = val.slice(1, -1).replace(/\\(.)/g, '$1');
    }
    return val || null;
  }
  return null;
}

function indexOfBytes(haystack: Uint8Array, needle: Uint8Array, fromIndex = 0): number {
  const limit = haystack.byteLength - needle.byteLength;
  outer: for (let i = fromIndex; i <= limit; i++) {
    for (let j = 0; j < needle.byteLength; j++) {
      if (haystack[i + j] !== needle[j]) continue outer;
    }
    return i;
  }
  return -1;
}

function parseContentDisposition(headerValue: string): { name: string | null; filename: string | null } {
  let name: string | null = null;
  let filename: string | null = null;
  const paramRegex = /;\s*([a-zA-Z0-9_-]+)\s*=\s*(?:"([^"]*)"|([^;\s]*))/g;
  let match: RegExpExecArray | null;
  while ((match = paramRegex.exec(headerValue)) !== null) {
    const key = match[1].toLowerCase();
    const raw = match[2] !== undefined ? match[2] : (match[3] ?? '');
    const unescaped = raw.replace(/%0D/gi, '\r').replace(/%0A/gi, '\n').replace(/%22/g, '"');
    if (key === 'name') name = unescaped;
    else if (key === 'filename') filename = unescaped;
  }
  return { name, filename };
}

export function parseFormData(bytes: Uint8Array, contentType: string): FetchFormData {
  const mime = String(contentType || '').trim();
  const semi = mime.indexOf(';');
  const essence = (semi >= 0 ? mime.slice(0, semi) : mime).trim().toLowerCase();
  const form = new FetchFormData();

  if (essence === 'application/x-www-form-urlencoded') {
    const text = textDecoder.decode(bytes);
    if (text.length === 0) return form;
    for (const pair of text.split('&')) {
      if (pair === '') continue;
      const eq = pair.indexOf('=');
      if (eq < 0) {
        form.append(decodeFormUrlEncodedComponent(pair), '');
      } else {
        form.append(
          decodeFormUrlEncodedComponent(pair.slice(0, eq)),
          decodeFormUrlEncodedComponent(pair.slice(eq + 1))
        );
      }
    }
    return form;
  }

  if (essence === 'multipart/form-data') {
    const boundary = extractBoundary(mime);
    if (!boundary) {
      throw new TypeError('Invalid multipart/form-data: missing boundary');
    }
    const dashBoundary = textEncoder.encode(`--${boundary}`);
    const headerSep = textEncoder.encode('\r\n\r\n');

    let pos = indexOfBytes(bytes, dashBoundary, 0);
    if (pos < 0) {
      throw new TypeError('Invalid multipart/form-data: boundary not found');
    }

    while (pos >= 0) {
      pos += dashBoundary.byteLength;
      // Check for closing "--"
      if (pos + 2 <= bytes.byteLength && bytes[pos] === 0x2d && bytes[pos + 1] === 0x2d) {
        break;
      }
      // Skip CRLF after boundary
      if (pos + 2 <= bytes.byteLength && bytes[pos] === 0x0d && bytes[pos + 1] === 0x0a) {
        pos += 2;
      } else if (pos < bytes.byteLength && bytes[pos] === 0x0a) {
        pos += 1;
      } else {
        break;
      }

      const headerEnd = indexOfBytes(bytes, headerSep, pos);
      if (headerEnd < 0) {
        throw new TypeError('Invalid multipart/form-data: malformed part headers');
      }
      const headerText = textDecoder.decode(bytes.subarray(pos, headerEnd));
      const bodyStart = headerEnd + headerSep.byteLength;

      const nextBoundary = indexOfBytes(bytes, dashBoundary, bodyStart);
      if (nextBoundary < 0) {
        throw new TypeError('Invalid multipart/form-data: missing closing boundary');
      }

      // Strip trailing CRLF before next boundary
      let bodyEnd = nextBoundary;
      if (bodyEnd >= bodyStart + 2 && bytes[bodyEnd - 2] === 0x0d && bytes[bodyEnd - 1] === 0x0a) {
        bodyEnd -= 2;
      } else if (bodyEnd >= bodyStart + 1 && bytes[bodyEnd - 1] === 0x0a) {
        bodyEnd -= 1;
      }

      let disposition = '';
      let partContentType = 'text/plain';
      let hasPartContentType = false;
      for (const line of headerText.split(/\r?\n/)) {
        const colon = line.indexOf(':');
        if (colon < 0) continue;
        const k = line.slice(0, colon).trim().toLowerCase();
        const v = line.slice(colon + 1).trim();
        if (k === 'content-disposition') disposition = v;
        else if (k === 'content-type') {
          partContentType = v;
          hasPartContentType = true;
        }
      }

      const { name, filename } = parseContentDisposition(disposition);
      const partBytes = bytes.subarray(bodyStart, bodyEnd);
      if (name !== null) {
        if (filename !== null) {
          form.append(
            name,
            new FetchFile([partBytes], filename, {
              type: hasPartContentType ? partContentType : 'application/octet-stream',
            })
          );
        } else {
          form.append(name, textDecoder.decode(partBytes));
        }
      }

      pos = nextBoundary;
    }

    return form;
  }

  throw new TypeError(`Content-Type "${contentType}" cannot be parsed as FormData`);
}
