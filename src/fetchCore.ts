import { FetchBody } from './fetchBody';
import { createContentDecoderStreamFactory, getZlibProvider, supportedEncodings } from './contentDecoder';
import { ReadableStream, isReadableStreamLike } from './webStreams.js';
import {
  FetchBlob,
  FetchFile,
  FetchFormData,
  encodeFormData,
  encodeFormDataStream,
  parseFormData,
  isBlobLike,
  isFormDataLike,
  isURLSearchParamsLike,
  isRnFileDescriptor,
  readBlobBytes,
} from './fetchFormData';
import type { ProxyTlsOptions } from './proxy';

const textEncoder = new TextEncoder();

export interface HttpClientLike {
  request(options: any, callback?: (res: any) => void): any;
}

export interface CreateFetchDeps {
  http: HttpClientLike;
  https: HttpClientLike;
}

export type NitroHeadersInit =
  | FetchHeaders
  | Record<string, string | string[]>
  | Iterable<[string, string]>;

export type NitroBodyInit =
  | string
  | Uint8Array
  | ArrayBuffer
  | ArrayBufferView
  | FetchBlob
  | FetchFile
  | FetchFormData
  | ReadableStream<Uint8Array>
  | AsyncIterable<any>
  | { toString(): string }
  | null;

export interface UploadProgressEvent {
  loaded: number;
  total?: number;
  progress?: number;
  lengthComputable: boolean;
}

export interface NitroRequestInit {
  method?: string;
  headers?: NitroHeadersInit;
  body?: NitroBodyInit;
  signal?: any;
  redirect?: 'follow' | 'manual' | 'error';
  cache?: string;
  credentials?: string;
  mode?: string;
  referrer?: string;
  referrerPolicy?: string;
  integrity?: string;
  keepalive?: boolean;
  duplex?: 'half';
  timeout?: number;
  onUploadProgress?: (event: UploadProgressEvent) => void;
  rejectUnauthorized?: boolean;
  proxy?: string;
  proxyTls?: ProxyTlsOptions;
  impersonate?: boolean | 'chrome';
  profile?: string;
  forceHttp1?: boolean;
  _redirectCount?: number;
  _redirectUrls?: string[];
}

export type FetchInput =
  | string
  | URL
  | FetchRequest
  | {
      url: string;
      method?: string;
      headers?: any;
      body?: any;
      _body?: any;
      signal?: any;
      redirect?: any;
      cache?: string;
      credentials?: string;
      mode?: string;
      referrer?: string;
      referrerPolicy?: string;
      integrity?: string;
      keepalive?: boolean;
      duplex?: 'half';
    };

function parseRequestUrl(input: string): { protocol: string; hostname: string; port: number; path: string; origin: string } {
  const m = /^([a-zA-Z][a-zA-Z0-9+.-]*):\/\/([^/?#]*)([^?#]*)(\?[^#]*)?/.exec(input);
  if (!m) {
    throw new TypeError(
      `fetch(): cannot parse URL ${JSON.stringify(input)} — expected an absolute URL like "https://host/path"`
    );
  }
  const protocol = m[1].toLowerCase() + ':';
  let authority = m[2] || '';
  const path = (m[3] || '/') + (m[4] || '');

  const at = authority.lastIndexOf('@');
  if (at >= 0) authority = authority.slice(at + 1);

  let hostname: string;
  let portStr = '';
  if (authority.startsWith('[')) {
    const end = authority.indexOf(']');
    if (end < 0) throw new TypeError(`fetch(): malformed IPv6 host in ${JSON.stringify(input)}`);
    hostname = authority.slice(1, end);
    const rest = authority.slice(end + 1);
    if (rest.startsWith(':')) portStr = rest.slice(1);
  } else {
    const colon = authority.lastIndexOf(':');
    if (colon >= 0) {
      hostname = authority.slice(0, colon);
      portStr = authority.slice(colon + 1);
    } else {
      hostname = authority;
    }
  }

  if (!hostname) throw new TypeError(`fetch(): missing host in ${JSON.stringify(input)}`);
  const defaultPort = protocol === 'https:' ? 443 : 80;
  const port = portStr ? parseInt(portStr, 10) : defaultPort;
  if (!Number.isFinite(port) || port <= 0) {
    throw new TypeError(`fetch(): invalid port ${JSON.stringify(portStr)} in ${JSON.stringify(input)}`);
  }
  const hostPort = port === defaultPort ? hostname : `${hostname}:${port}`;
  const formattedHost = hostname.includes(':') && !hostname.startsWith('[')
    ? (port === defaultPort ? `[${hostname}]` : `[${hostname}]:${port}`)
    : hostPort;
  return { protocol, hostname, port, path, origin: `${protocol}//${formattedHost}` };
}

// RFC 7230 HTTP token characters
const HEADER_NAME_RE = /^[!#$%&'*+\-.^_`|~0-9A-Za-z]+$/;

function validateHeaderName(name: string, method = 'append'): string {
  const str = String(name);
  if (!HEADER_NAME_RE.test(str)) {
    throw new TypeError(`Headers.${method}: ${JSON.stringify(str)} is an invalid header name.`);
  }
  return str.toLowerCase();
}

function normalizeHeaderValue(value: unknown, method = 'append'): string {
  const str = String(value);
  for (let i = 0; i < str.length; i++) {
    const code = str.charCodeAt(i);
    if (code === 0x00 || code === 0x0a || code === 0x0d) {
      throw new TypeError(`Headers.${method}: ${JSON.stringify(str)} is an invalid header value.`);
    }
  }
  // Trim leading/trailing HTTP whitespace (SP / HTAB)
  return str.replace(/^[ \t]+|[ \t]+$/g, '');
}

function createIllegalInvocationError(): TypeError & { code: string } {
  const err = new TypeError('Illegal invocation') as TypeError & { code: string };
  err.code = 'ERR_INVALID_THIS';
  return err;
}

function createTaggedIterator<T>(items: T[], tag: string): IterableIterator<T> {
  let idx = 0;
  const iter: any = {
    next(): IteratorResult<T> {
      if (idx < items.length) {
        return { value: items[idx++], done: false };
      }
      return { value: undefined, done: true };
    },
    [Symbol.iterator]() {
      return this;
    },
  };
  Object.defineProperty(iter, Symbol.toStringTag, {
    value: tag,
    configurable: true,
  });
  return iter;
}

export class FetchHeaders {
  private headers: Map<string, string>;
  private _setCookies: string[];

  constructor(...args: [NitroHeadersInit | any]) {
    const init = args[0];
    this.headers = new Map();
    this._setCookies = [];
    if (init === undefined || init === null) return;

    if (init instanceof FetchHeaders) {
      for (const [k, v] of init.headers.entries()) {
        this.headers.set(k, v);
      }
      this._setCookies = init._setCookies.slice();
      return;
    }

    if (Array.isArray(init)) {
      for (const pair of init) {
        if (!pair || typeof pair !== 'object' || pair.length !== 2) {
          throw new TypeError('Headers constructor: expected sequence of [name, value] pairs');
        }
        this.append(String(pair[0]), String(pair[1]));
      }
      return;
    }

    if (typeof init.entries === 'function') {
      const it = init.entries();
      if (Array.isArray(it)) {
        for (const [k, v] of it) this.append(String(k), String(v));
      } else {
        for (const [k, v] of it) this.append(String(k), String(v));
      }
      return;
    }

    if (typeof init[Symbol.iterator] === 'function') {
      for (const pair of init) {
        if (!pair || pair.length < 2) {
          throw new TypeError('Headers constructor: expected [name, value] pairs');
        }
        this.append(String(pair[0]), String(pair[1]));
      }
      return;
    }

    if (typeof init === 'object') {
      for (const [key, value] of Object.entries(init)) {
        if (key.toLowerCase() === 'set-cookie' && Array.isArray(value)) {
          for (const cookie of value) {
            this.append('set-cookie', String(cookie));
          }
        } else {
          this.append(key, Array.isArray(value) ? value.join(', ') : String(value));
        }
      }
    }
  }

  get(name: string): string | null {
    if (!(this instanceof FetchHeaders)) throw createIllegalInvocationError();
    if (arguments.length < 1) throw new TypeError('Headers.get: 1 argument required, but 0 found.');
    const key = validateHeaderName(name, 'get');
    if (key === 'set-cookie') {
      return this._setCookies.length > 0 ? this._setCookies.join(', ') : null;
    }
    const v = this.headers.get(key);
    return v === undefined ? null : v;
  }

  set(name: string, value: string): void {
    if (!(this instanceof FetchHeaders)) throw createIllegalInvocationError();
    if (arguments.length < 2) throw new TypeError(`Headers.set: 2 arguments required, but ${arguments.length} found.`);
    const key = validateHeaderName(name, 'set');
    const val = normalizeHeaderValue(value, 'set');
    if (key === 'set-cookie') {
      this._setCookies = [val];
      return;
    }
    this.headers.set(key, val);
  }

  append(name: string, value: string): void {
    if (!(this instanceof FetchHeaders)) throw createIllegalInvocationError();
    if (arguments.length < 2) throw new TypeError(`Headers.append: 2 arguments required, but ${arguments.length} found.`);
    const key = validateHeaderName(name, 'append');
    const val = normalizeHeaderValue(value, 'append');
    if (key === 'set-cookie') {
      this._setCookies.push(val);
      return;
    }
    const cur = this.headers.get(key);
    this.headers.set(key, cur === undefined ? val : `${cur}, ${val}`);
  }

  delete(name: string): void {
    if (!(this instanceof FetchHeaders)) throw createIllegalInvocationError();
    if (arguments.length < 1) throw new TypeError('Headers.delete: 1 argument required, but 0 found.');
    const key = validateHeaderName(name, 'delete');
    if (key === 'set-cookie') {
      this._setCookies = [];
      return;
    }
    this.headers.delete(key);
  }

  has(name: string): boolean {
    if (!(this instanceof FetchHeaders)) throw createIllegalInvocationError();
    if (arguments.length < 1) throw new TypeError('Headers.has: 1 argument required, but 0 found.');
    const key = validateHeaderName(name, 'has');
    if (key === 'set-cookie') {
      return this._setCookies.length > 0;
    }
    return this.headers.has(key);
  }

  getSetCookie(): string[] {
    if (!(this instanceof FetchHeaders)) throw createIllegalInvocationError();
    return this._setCookies.slice();
  }

  private _sortedPairs(): Array<[string, string]> {
    const pairs: Array<[string, string]> = Array.from(this.headers.entries());
    for (const c of this._setCookies) {
      pairs.push(['set-cookie', c]);
    }
    pairs.sort((a, b) => (a[0] < b[0] ? -1 : a[0] > b[0] ? 1 : 0));
    return pairs;
  }

  entries(): IterableIterator<[string, string]> {
    if (!(this instanceof FetchHeaders)) throw createIllegalInvocationError();
    return createTaggedIterator(this._sortedPairs(), 'Headers Iterator');
  }

  keys(): IterableIterator<string> {
    if (!(this instanceof FetchHeaders)) throw createIllegalInvocationError();
    return createTaggedIterator(this._sortedPairs().map(([k]) => k), 'Headers Iterator');
  }

  values(): IterableIterator<string> {
    if (!(this instanceof FetchHeaders)) throw createIllegalInvocationError();
    return createTaggedIterator(this._sortedPairs().map(([, v]) => v), 'Headers Iterator');
  }

  toJSON(): Record<string, string> {
    if (!(this instanceof FetchHeaders)) throw createIllegalInvocationError();
    const out: Record<string, string> = Object.fromEntries(this.headers.entries());
    if (this._setCookies.length > 0) {
      out['set-cookie'] = this._setCookies.join(', ');
    }
    return out;
  }

  forEach(callback: (value: string, name: string, headers: FetchHeaders) => void, thisArg: any = undefined): void {
    if (!(this instanceof FetchHeaders)) throw createIllegalInvocationError();
    if (typeof callback !== 'function') throw new TypeError('Headers.forEach: callback must be a function');
    for (const [k, v] of this._sortedPairs()) {
      callback.call(thisArg, v, k, this);
    }
  }

  get [Symbol.toStringTag](): string {
    return 'Headers';
  }
}
Object.defineProperty(FetchHeaders, 'name', { value: 'Headers', configurable: true });
(FetchHeaders.prototype as any)[Symbol.iterator] = FetchHeaders.prototype.entries;

function headersToObject(h: any): Record<string, string> {
  const out: Record<string, string> = {};
  if (!h) return out;
  if (h instanceof FetchHeaders) {
    for (const [k, v] of h.entries()) {
      out[k] = out[k] !== undefined ? `${out[k]}, ${v}` : v;
    }
    return out;
  }
  if (Array.isArray(h)) {
    for (const pair of h) {
      if (pair && pair.length >= 2) {
        const k = String(pair[0]).toLowerCase();
        const v = String(pair[1]);
        out[k] = out[k] !== undefined ? `${out[k]}, ${v}` : v;
      }
    }
    return out;
  }
  if (typeof h.entries === 'function') {
    const it = h.entries();
    for (const [k, v] of it) {
      const key = String(k).toLowerCase();
      const val = String(v);
      out[key] = out[key] !== undefined ? `${out[key]}, ${val}` : val;
    }
    return out;
  }
  if (typeof h === 'object') {
    for (const [k, v] of Object.entries(h)) {
      out[k.toLowerCase()] = Array.isArray(v) ? v.join(', ') : String(v);
    }
  }
  return out;
}

const STANDARD_METHODS = new Set(['DELETE', 'GET', 'HEAD', 'OPTIONS', 'POST', 'PUT']);
const NULL_BODY_STATUSES = new Set([101, 204, 205, 304]);
const REDIRECT_STATUSES = new Set([301, 302, 303, 307, 308]);

function normalizeMethod(method: unknown): string {
  const str = String(method);
  if (!HEADER_NAME_RE.test(str)) {
    throw new TypeError(`Invalid HTTP method: ${JSON.stringify(str)}`);
  }
  const upper = str.toUpperCase();
  return STANDARD_METHODS.has(upper) ? upper : str;
}

function isNodeReadableLike(value: any): boolean {
  return Boolean(
    value &&
      typeof value === 'object' &&
      typeof value.on === 'function' &&
      typeof value.once === 'function' &&
      typeof value.pipe === 'function'
  );
}

function isAsyncIterableLike(value: any): value is AsyncIterable<any> {
  return Boolean(
    value &&
      typeof value === 'object' &&
      typeof value[Symbol.asyncIterator] === 'function' &&
      !isReadableStreamLike(value) &&
      !isNodeReadableLike(value)
  );
}

function asyncIterableToReadableStream(iterable: AsyncIterable<any>): ReadableStream<Uint8Array> {
  let iterator: AsyncIterator<any> | null = null;
  return new ReadableStream<Uint8Array>({
    async pull(controller: any) {
      if (!iterator) {
        iterator = iterable[Symbol.asyncIterator]();
      }
      const step = await iterator.next();
      if (step.done) {
        controller.close();
        return;
      }
      const val = step.value;
      if (val instanceof Uint8Array) {
        controller.enqueue(val);
      } else if (val instanceof ArrayBuffer) {
        controller.enqueue(new Uint8Array(val));
      } else if (ArrayBuffer.isView(val)) {
        controller.enqueue(new Uint8Array(val.buffer, val.byteOffset, val.byteLength));
      } else {
        controller.enqueue(textEncoder.encode(String(val)));
      }
    },
    async cancel(reason: any) {
      if (iterator && typeof iterator.return === 'function') {
        await iterator.return(reason);
      }
    },
  });
}

function toFixedBytesSync(body: any): { bytes: Uint8Array; defaultContentType: string | null } {
  if (typeof body === 'string') {
    return {
      bytes: textEncoder.encode(body),
      defaultContentType: 'text/plain;charset=UTF-8',
    };
  }
  if (isURLSearchParamsLike(body)) {
    return {
      bytes: textEncoder.encode(body.toString()),
      defaultContentType: 'application/x-www-form-urlencoded;charset=UTF-8',
    };
  }
  if (body instanceof Uint8Array) {
    return { bytes: new Uint8Array(body), defaultContentType: null };
  }
  if (body instanceof ArrayBuffer) {
    return { bytes: new Uint8Array(body), defaultContentType: null };
  }
  if (ArrayBuffer.isView(body)) {
    return {
      bytes: new Uint8Array(body.buffer, body.byteOffset, body.byteLength),
      defaultContentType: null,
    };
  }
  if (body instanceof FetchBlob) {
    return {
      bytes: body._bytes,
      defaultContentType: body.type || null,
    };
  }
  if (body && typeof body === 'object' && body._bytes instanceof Uint8Array) {
    return {
      bytes: body._bytes,
      defaultContentType: typeof body.type === 'string' && body.type ? body.type : null,
    };
  }
  return {
    bytes: textEncoder.encode(String(body)),
    defaultContentType: 'text/plain;charset=UTF-8',
  };
}

function extractBodyInitSync(body: any): {
  fetchBody: FetchBody;
  defaultContentType: string | null;
  rawSource: any;
} {
  if (body === undefined || body === null) {
    return { fetchBody: new FetchBody(null), defaultContentType: null, rawSource: null };
  }
  if (isRnFileDescriptor(body)) {
    throw new TypeError(
      'React Native file descriptors ({ uri, name, type }) are not supported as fetch() body.'
    );
  }
  if (isReadableStreamLike(body)) {
    return { fetchBody: new FetchBody(body), defaultContentType: null, rawSource: body };
  }
  if (isNodeReadableLike(body)) {
    return { fetchBody: new FetchBody(body), defaultContentType: null, rawSource: body };
  }
  if (isAsyncIterableLike(body)) {
    const stream = asyncIterableToReadableStream(body);
    return { fetchBody: new FetchBody(stream), defaultContentType: null, rawSource: stream };
  }
  if (isFormDataLike(body)) {
    // Lazy stream backed by encodeFormData so Request/Response constructors remain synchronous
    const stream = new ReadableStream<Uint8Array>({
      async start(controller: any) {
        try {
          const { bytes } = await encodeFormData(body);
          if (bytes.byteLength > 0) controller.enqueue(bytes);
          controller.close();
        } catch (err) {
          controller.error(err);
        }
      },
    });
    return {
      fetchBody: new FetchBody(stream),
      defaultContentType: null,
      rawSource: body,
    };
  }
  if (isBlobLike(body) && !(body instanceof FetchBlob) && !(body._bytes instanceof Uint8Array)) {
    const stream = new ReadableStream<Uint8Array>({
      async start(controller: any) {
        try {
          const bytes = await readBlobBytes(body);
          if (bytes.byteLength > 0) controller.enqueue(bytes);
          controller.close();
        } catch (err) {
          controller.error(err);
        }
      },
    });
    return {
      fetchBody: new FetchBody(stream),
      defaultContentType: body.type ? String(body.type) : null,
      rawSource: body,
    };
  }
  const { bytes, defaultContentType } = toFixedBytesSync(body);
  return {
    fetchBody: new FetchBody(bytes),
    defaultContentType,
    rawSource: body,
  };
}

export class FetchRequest {
  readonly url: string;
  readonly method: string;
  readonly headers: FetchHeaders;
  readonly redirect: 'follow' | 'manual' | 'error';
  readonly signal: any;
  readonly cache: string;
  readonly credentials: string;
  readonly mode: string;
  readonly referrer: string;
  readonly referrerPolicy: string;
  readonly integrity: string;
  readonly keepalive: boolean;
  readonly destination: string = '';
  readonly duplex: 'half' | undefined;
  readonly _rawBody: any;
  private _body: FetchBody;

  constructor(input: FetchInput, init: NitroRequestInit = {}) {
    const base =
      input !== null && typeof input === 'object' && typeof (input as any).url === 'string'
        ? (input as any)
        : null;

    if (base && base.bodyUsed) {
      throw new TypeError('Cannot construct a Request with a Request object that has already been used.');
    }

    const rawUrl = base ? String(base.url) : String(input);
    parseRequestUrl(rawUrl);
    this.url = rawUrl;

    this.method = normalizeMethod(init.method ?? base?.method ?? 'GET');
    this.redirect = (init.redirect ?? base?.redirect ?? 'follow') as 'follow' | 'manual' | 'error';
    this.signal = init.signal ?? base?.signal ?? undefined;
    this.cache = init.cache ?? base?.cache ?? 'default';
    this.credentials = init.credentials ?? base?.credentials ?? 'same-origin';
    this.mode = init.mode ?? base?.mode ?? 'cors';
    this.referrer = init.referrer ?? base?.referrer ?? 'about:client';
    this.referrerPolicy = init.referrerPolicy ?? base?.referrerPolicy ?? '';
    this.integrity = init.integrity ?? base?.integrity ?? '';
    this.keepalive = Boolean(init.keepalive ?? base?.keepalive ?? false);
    this.duplex = init.duplex ?? base?.duplex;

    this.headers = new FetchHeaders(init.headers ?? base?.headers);

    const hasInitBody = init.body !== undefined;
    const rawBody = hasInitBody
      ? init.body
      : base
        ? base._rawBody !== undefined
          ? base._rawBody
          : base.body
        : null;

    if (rawBody !== null && rawBody !== undefined && (this.method === 'GET' || this.method === 'HEAD')) {
      throw new TypeError(`Request with GET/HEAD method cannot have body.`);
    }

    const { fetchBody, defaultContentType, rawSource } = extractBodyInitSync(rawBody);
    this._body = fetchBody;
    this._rawBody = rawSource;

    if (defaultContentType && !this.headers.has('content-type')) {
      this.headers.set('content-type', defaultContentType);
    }
  }

  get body(): ReadableStream<Uint8Array> | null {
    return this._body.body;
  }

  get bodyUsed(): boolean {
    return this._body.bodyUsed;
  }

  clone(): FetchRequest {
    if (this.bodyUsed) {
      throw new TypeError('Cannot clone a Request whose body is already used or locked');
    }
    const clonedBody = this._body.clone();
    const cloned = new FetchRequest(this.url, {
      method: this.method,
      headers: new FetchHeaders(this.headers),
      redirect: this.redirect,
      signal: this.signal,
      cache: this.cache,
      credentials: this.credentials,
      mode: this.mode,
      referrer: this.referrer,
      referrerPolicy: this.referrerPolicy,
      integrity: this.integrity,
      keepalive: this.keepalive,
      duplex: this.duplex,
    });
    (cloned as any)._body = clonedBody;
    (cloned as any)._rawBody = this._rawBody;
    return cloned;
  }

  async text(): Promise<string> {
    return this._body.text();
  }

  async json(): Promise<any> {
    return this._body.json();
  }

  async arrayBuffer(): Promise<ArrayBuffer> {
    return this._body.arrayBuffer();
  }

  async bytes(): Promise<Uint8Array> {
    return this._body.bytes();
  }

  async blob(): Promise<any> {
    return this._body.blob(this.headers.get('content-type') || '');
  }

  async formData(): Promise<FetchFormData> {
    const ct = this.headers.get('content-type') || '';
    const bytes = await this._body.bytes();
    return parseFormData(bytes, ct);
  }

  get [Symbol.toStringTag](): string {
    return 'Request';
  }
}

const STATUS_TEXT: Record<number, string> = {
  200: 'OK', 201: 'Created', 202: 'Accepted', 203: 'Non-Authoritative Information',
  204: 'No Content', 205: 'Reset Content', 206: 'Partial Content',
  301: 'Moved Permanently', 302: 'Found', 303: 'See Other', 304: 'Not Modified',
  307: 'Temporary Redirect', 308: 'Permanent Redirect',
  400: 'Bad Request', 401: 'Unauthorized', 402: 'Payment Required',
  403: 'Forbidden', 404: 'Not Found', 405: 'Method Not Allowed',
  406: 'Not Acceptable', 408: 'Request Timeout', 409: 'Conflict', 410: 'Gone',
  413: 'Payload Too Large', 415: 'Unsupported Media Type',
  418: "I'm a Teapot", 422: 'Unprocessable Entity', 429: 'Too Many Requests',
  500: 'Internal Server Error', 501: 'Not Implemented', 502: 'Bad Gateway',
  503: 'Service Unavailable', 504: 'Gateway Timeout',
};

export class FetchResponse {
  readonly status: number;
  readonly statusText: string;
  readonly ok: boolean;
  readonly headers: FetchHeaders;
  readonly url: string;
  readonly redirectUrls: string[];
  readonly type: string;
  readonly redirected: boolean;
  private _body: FetchBody;

  get body(): ReadableStream<Uint8Array> | null {
    return this._body.body;
  }

  get bodyUsed(): boolean {
    return this._body.bodyUsed;
  }

  constructor(...args: any[]) {
    const [statusOrBody, bodyOrInit, headers, url, redirectUrls = [], statusText] = args;
    if (typeof statusOrBody !== 'number') {
      // ---- B. WHATWG 形态 (body?, init?) ----
      const init: any = bodyOrInit || {};
      const status = init.status === undefined ? 200 : Number(init.status);
      if (!Number.isInteger(status) || status < 200 || status > 599) {
        throw new RangeError(`The status provided (${status}) is outside the range [200, 599].`);
      }
      if (NULL_BODY_STATUSES.has(status) && statusOrBody !== undefined && statusOrBody !== null) {
        throw new TypeError(`Response with null body status (${status}) cannot have body.`);
      }
      this.status = status;
      this.statusText = init.statusText === undefined ? '' : String(init.statusText);
      this.ok = status >= 200 && status < 300;
      this.headers = init.headers instanceof FetchHeaders
        ? init.headers
        : new FetchHeaders(init.headers);
      const { fetchBody, defaultContentType } = extractBodyInitSync(statusOrBody);
      this._body = fetchBody;
      if (defaultContentType && !this.headers.has('content-type')) {
        this.headers.set('content-type', defaultContentType);
      }
      this.url = init.url === undefined ? '' : String(init.url);
      this.redirectUrls = [];
      this.redirected = false;
      this.type = init.type === undefined ? 'default' : String(init.type);
      return;
    }

    // ---- A. 内部形态 ----
    const status = statusOrBody;
    this.status = status;
    this.statusText = statusText !== undefined
      ? statusText
      : (STATUS_TEXT[status] || (status >= 200 && status < 300 ? 'OK' : ''));
    this.ok = status >= 200 && status < 300;
    this.headers = headers instanceof FetchHeaders ? headers : new FetchHeaders(headers);
    this._body = bodyOrInit instanceof FetchBody
      ? bodyOrInit
      : new FetchBody(
          bodyOrInit === undefined ? new Uint8Array(0) : (bodyOrInit as any),
          undefined,
          createContentDecoderStreamFactory(this.headers.get('content-encoding'))
        );
    this.url = url === undefined ? '' : url;
    this.redirectUrls = redirectUrls;
    this.redirected = redirectUrls.length > 1;
    this.type = 'basic';
  }

  clone(): FetchResponse {
    if (this.bodyUsed) {
      throw new TypeError('Cannot clone a Response whose body is already used or locked');
    }
    return new FetchResponse(
      this.status, this._body.clone(), this.headers, this.url,
      this.redirectUrls.slice(), this.statusText
    );
  }

  static json(data: any, ...rest: [{ status?: number; statusText?: string; headers?: any }?]): FetchResponse {
    const init = rest[0];
    const serialized = JSON.stringify(data);
    if (serialized === undefined) {
      throw new TypeError('Response.json: data is not JSON serializable');
    }
    const status = init?.status === undefined ? 200 : Number(init.status);
    if (!Number.isInteger(status) || status < 200 || status > 599) {
      throw new RangeError(`The status provided (${status}) is outside the range [200, 599].`);
    }
    const body = textEncoder.encode(serialized);
    const headers = new FetchHeaders(init?.headers);
    if (!headers.has('content-type')) headers.set('content-type', 'application/json');
    return new FetchResponse(body, {
      status,
      statusText: init?.statusText ?? '',
      headers,
    });
  }

  static redirect(url: string | URL, status = 302): FetchResponse {
    if (arguments.length < 1) {
      throw new TypeError('Response.redirect: 1 argument required, but 0 found.');
    }
    const location = new URL(String(url)).toString();
    if (!REDIRECT_STATUSES.has(status)) {
      throw new RangeError(`Invalid redirect status: ${status}`);
    }
    return new FetchResponse(null, {
      status,
      headers: { location },
    });
  }

  static error(): FetchResponse {
    const res = new FetchResponse(0, null, {}, '', [], '');
    (res as any).type = 'error';
    (res as any).ok = false;
    return res;
  }

  async text(): Promise<string> {
    return this._body.text();
  }

  async json(): Promise<any> {
    return this._body.json();
  }

  async bytes(): Promise<Uint8Array> {
    return this._body.bytes();
  }

  async blob(): Promise<any> {
    return this._body.blob(this.headers.get('content-type') || '');
  }

  async arrayBuffer(): Promise<ArrayBuffer> {
    return this._body.arrayBuffer();
  }

  async formData(): Promise<FetchFormData> {
    const ct = this.headers.get('content-type') || '';
    const bytes = await this._body.bytes();
    return parseFormData(bytes, ct);
  }

  destroy(err?: Error): void {
    this._body.destroy(err);
  }

  get [Symbol.toStringTag](): string {
    return 'Response';
  }
}
Object.defineProperty(FetchResponse, 'name', { value: 'Response', configurable: true });

type PreparedBody =
  | { kind: 'none' }
  | { kind: 'buffer'; bytes: Uint8Array; defaultContentType: string | null }
  | {
      kind: 'stream';
      stream: ReadableStream<Uint8Array> | any;
      isWebStream: boolean;
      defaultContentType?: string | null;
      contentLength?: number;
      replayable?: boolean;
    };

async function prepareRequestBody(body: any): Promise<PreparedBody> {
  if (body === undefined || body === null) {
    return { kind: 'none' };
  }
  if (isRnFileDescriptor(body)) {
    throw new TypeError(
      'React Native FormData file descriptors ({ uri, name, type }) are not supported directly as fetch() body. ' +
        'Wrap it in FormData or read the file into a Blob/File/Uint8Array.'
    );
  }
  if (isFormDataLike(body)) {
    const { stream, contentType, contentLength } = await encodeFormDataStream(body);
    return {
      kind: 'stream',
      stream,
      isWebStream: true,
      defaultContentType: contentType,
      contentLength,
      replayable: true,
    };
  }
  if (isBlobLike(body)) {
    const bytes = await readBlobBytes(body);
    return { kind: 'buffer', bytes, defaultContentType: body.type ? String(body.type) : null };
  }
  if (isReadableStreamLike(body)) {
    return { kind: 'stream', stream: body, isWebStream: true };
  }
  if (isNodeReadableLike(body)) {
    return { kind: 'stream', stream: body, isWebStream: false };
  }
  if (isAsyncIterableLike(body)) {
    return { kind: 'stream', stream: asyncIterableToReadableStream(body), isWebStream: true };
  }
  const { bytes, defaultContentType } = toFixedBytesSync(body);
  return { kind: 'buffer', bytes, defaultContentType };
}

function hasHeaderCaseInsensitive(headers: Record<string, string>, target: string): boolean {
  const lower = target.toLowerCase();
  return Object.keys(headers).some((k) => k.toLowerCase() === lower);
}

function deleteHeadersCaseInsensitive(headers: Record<string, string>, names: string[]): void {
  const set = new Set(names.map((n) => n.toLowerCase()));
  for (const key of Object.keys(headers)) {
    if (set.has(key.toLowerCase())) {
      delete headers[key];
    }
  }
}

function emitUploadProgress(
  callback: ((event: UploadProgressEvent) => void) | undefined,
  loaded: number,
  total: number | undefined
): void {
  if (typeof callback !== 'function') return;
  const lengthComputable = total !== undefined && Number.isFinite(total) && total >= 0;
  const progress = lengthComputable
    ? (total! > 0 ? Math.min(loaded / total!, 1) : 1)
    : undefined;
  try {
    callback({
      loaded,
      total: lengthComputable ? total : undefined,
      progress,
      lengthComputable,
    });
  } catch {
    // Ignore user callback errors so upload stream state never hangs
  }
}

function getHeaderCaseInsensitive(headers: Record<string, string>, target: string): string | undefined {
  const lower = target.toLowerCase();
  for (const key of Object.keys(headers)) {
    if (key.toLowerCase() === lower) return headers[key];
  }
  return undefined;
}

function writeBufferWithProgress(
  bytes: Uint8Array,
  req: any,
  onProgress: (event: UploadProgressEvent) => void,
  onError: (err: any) => void
): () => void {
  const CHUNK_SIZE = 64 * 1024;
  const total = bytes.byteLength;
  let cancelled = false;
  let offset = 0;

  (async () => {
    try {
      while (!cancelled && !req.destroyed && offset < total) {
        const end = Math.min(offset + CHUNK_SIZE, total);
        const slice = bytes.subarray(offset, end);
        offset = end;
        const ok = req.write(slice);
        emitUploadProgress(onProgress, offset, total);
        if (!ok && offset < total && !cancelled && !req.destroyed) {
          await new Promise<void>((resolve) => {
            const onDrain = () => {
              req.removeListener('close', onClose);
              resolve();
            };
            const onClose = () => {
              req.removeListener('drain', onDrain);
              resolve();
            };
            req.once('drain', onDrain);
            req.once('close', onClose);
          });
        }
      }
      if (!cancelled && !req.destroyed) {
        req.end();
      }
    } catch (err) {
      onError(err);
    }
  })();

  return () => {
    cancelled = true;
  };
}

function pipeStreamToRequest(
  prepared: Extract<PreparedBody, { kind: 'stream' }>,
  req: any,
  signal: any,
  onError: (err: any) => void,
  onChunkWritten?: (bytesWritten: number) => void
): () => void {
  let cancelled = false;

  const writeChunk = (chunk: any): Promise<void> => {
    if (cancelled || req.destroyed) return Promise.resolve();
    const buf =
      chunk instanceof Uint8Array
        ? chunk
        : chunk instanceof ArrayBuffer
          ? new Uint8Array(chunk)
          : ArrayBuffer.isView(chunk)
            ? new Uint8Array(chunk.buffer, chunk.byteOffset, chunk.byteLength)
            : textEncoder.encode(String(chunk));
    if (buf.byteLength === 0) return Promise.resolve();
    const ok = req.write(buf);
    if (onChunkWritten) onChunkWritten(buf.byteLength);
    if (ok) return Promise.resolve();
    return new Promise((resolve) => {
      const onDrain = () => {
        req.removeListener('close', onClose);
        resolve();
      };
      const onClose = () => {
        req.removeListener('drain', onDrain);
        resolve();
      };
      req.once('drain', onDrain);
      req.once('close', onClose);
    });
  };

  if (prepared.isWebStream) {
    const reader = (prepared.stream as ReadableStream<Uint8Array>).getReader();
    (async () => {
      try {
        while (!cancelled && !req.destroyed) {
          const { done, value } = await reader.read();
          if (done) break;
          if (value !== undefined && value !== null) {
            await writeChunk(value);
          }
        }
        if (!cancelled && !req.destroyed) {
          req.end();
        }
      } catch (err) {
        onError(err);
      } finally {
        try { reader.releaseLock(); } catch {}
      }
    })();

    return () => {
      cancelled = true;
      try {
        reader.cancel(signal?.reason).catch(() => {});
      } catch {}
    };
  }

  // Node Readable
  const nodeStream = prepared.stream;
  const onData = (chunk: any) => {
    const len =
      chunk instanceof Uint8Array || ArrayBuffer.isView(chunk) || chunk instanceof ArrayBuffer
        ? chunk.byteLength
        : Buffer.byteLength(String(chunk));
    const ok = req.write(chunk);
    if (onChunkWritten && len > 0) onChunkWritten(len);
    if (!ok && typeof nodeStream.pause === 'function') {
      nodeStream.pause();
    }
  };
  const onDrain = () => {
    if (typeof nodeStream.resume === 'function') {
      nodeStream.resume();
    }
  };
  const onEnd = () => {
    req.removeListener('drain', onDrain);
    if (!cancelled && !req.destroyed) {
      req.end();
    }
  };
  const onStreamErr = (err: any) => {
    req.removeListener('drain', onDrain);
    onError(err);
  };
  req.on('drain', onDrain);
  nodeStream.on('data', onData);
  nodeStream.once('end', onEnd);
  nodeStream.once('error', onStreamErr);

  return () => {
    cancelled = true;
    req.removeListener('drain', onDrain);
    nodeStream.removeListener('data', onData);
    nodeStream.removeListener('end', onEnd);
    nodeStream.removeListener('error', onStreamErr);
    if (typeof nodeStream.destroy === 'function') {
      try { nodeStream.destroy(); } catch {}
    }
  };
}

export function createFetch(deps: CreateFetchDeps) {
  const { http, https } = deps;

  function fetch(
    input: FetchInput,
    ...rest: [NitroRequestInit?]
  ): Promise<FetchResponse> {
    if (arguments.length < 1) {
      return Promise.reject(new TypeError("Failed to execute 'fetch': 1 argument required, but only 0 present."));
    }
    const init = rest[0];
    const base =
      input !== null && typeof input === 'object' && typeof (input as any).url === 'string'
        ? (input as any)
        : null;
    const url = base ? String(base.url) : String(input);
    const method = normalizeMethod(init?.method || (base && base.method) || 'GET');
    const timeout =
      init?.timeout === 0 || init?.timeout === Infinity
        ? 0
        : (init?.timeout ?? 15000);
    const signal = init?.signal || (base && base.signal) || undefined;
    const redirect = init?.redirect || (base && base.redirect) || 'follow';
    const redirectCount = init?._redirectCount || 0;
    const redirectUrls = init?._redirectUrls || [url];
    const body =
      init?.body !== undefined
        ? init.body
        : base
          ? base._rawBody !== undefined
            ? base._rawBody
            : base._body !== undefined
              ? base._body
              : base.body
          : undefined;

    return new Promise((resolve, reject) => {
      if ((method === 'GET' || method === 'HEAD') && body !== undefined && body !== null) {
        reject(new TypeError(`Request with GET/HEAD method cannot have body.`));
        return;
      }

      let parsed: ReturnType<typeof parseRequestUrl>;
      try {
        parsed = parseRequestUrl(url);
      } catch (err) {
        reject(err);
        return;
      }

      const netClient = parsed.protocol === 'https:' ? https : http;
      let req: any;
      let activeRes: any;
      let cancelUploadStream: (() => void) | null = null;
      let settled = false;

      const finishReject = (err: any) => {
        if (settled) return;
        settled = true;
        if (timeoutId !== null) clearTimeout(timeoutId);
        if (signal) signal.removeEventListener('abort', onAbort);
        if (cancelUploadStream) cancelUploadStream();
        reject(err);
      };

      const finishResolve = (res: FetchResponse) => {
        if (settled) return;
        settled = true;
        if (timeoutId !== null) clearTimeout(timeoutId);
        resolve(res);
      };

      const timeoutId: ReturnType<typeof setTimeout> | null =
        timeout > 0
          ? setTimeout(() => {
              try { req?.destroy(); } catch {}
              finishReject(new Error('Request timeout'));
            }, timeout)
          : null;

      const abortError = (): any => {
        const reason = signal && signal.reason;
        if (reason !== undefined) return reason;
        const e: any = new Error('This operation was aborted');
        e.name = 'AbortError';
        return e;
      };

      const onAbort = () => {
        const err = abortError();
        if (activeRes && typeof activeRes.destroy === 'function') {
          try { activeRes.destroy(err); } catch {}
        } else {
          try { req?.destroy(); } catch {}
        }
        finishReject(err);
      };

      if (signal) {
        signal.addEventListener('abort', onAbort);
        if (signal.aborted) {
          onAbort();
          return;
        }
      }

      (async () => {
        let prepared: PreparedBody;
        try {
          prepared = await prepareRequestBody(body);
        } catch (err) {
          finishReject(err);
          return;
        }

        if (settled) return;

        const defaultHeaders: Record<string, string> = {
          'user-agent': 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36',
          'accept': '*/*',
        };
        const requestHeaders: Record<string, string> = {
          ...defaultHeaders,
          ...(base && base.headers ? headersToObject(base.headers) : {}),
          ...headersToObject(init?.headers),
        };

        if (prepared.kind === 'buffer') {
          if (prepared.defaultContentType && !hasHeaderCaseInsensitive(requestHeaders, 'content-type')) {
            requestHeaders['content-type'] = prepared.defaultContentType;
          }
          if (!hasHeaderCaseInsensitive(requestHeaders, 'content-length')) {
            requestHeaders['content-length'] = String(prepared.bytes.byteLength);
          }
        } else if (prepared.kind === 'stream') {
          if (prepared.defaultContentType && !hasHeaderCaseInsensitive(requestHeaders, 'content-type')) {
            requestHeaders['content-type'] = prepared.defaultContentType;
          }
          if (
            prepared.contentLength !== undefined &&
            !hasHeaderCaseInsensitive(requestHeaders, 'content-length') &&
            !hasHeaderCaseInsensitive(requestHeaders, 'transfer-encoding')
          ) {
            requestHeaders['content-length'] = String(prepared.contentLength);
          }
        }

        const supported = supportedEncodings(getZlibProvider());
        if (!hasHeaderCaseInsensitive(requestHeaders, 'accept-encoding') && supported.length > 0) {
          requestHeaders['accept-encoding'] = supported.join(', ');
        }

        const requestOptions = {
          protocol: parsed.protocol,
          hostname: parsed.hostname,
          port: parsed.port,
          path: parsed.path,
          method,
          headers: requestHeaders,
          rejectUnauthorized: init?.rejectUnauthorized,
          proxy: init?.proxy,
          proxyTls: init?.proxyTls,
          impersonate: init?.impersonate,
          profile: init?.profile,
          forceHttp1: init?.forceHttp1,
        };

        try {
          req = netClient.request(requestOptions, (res: any) => {
            const statusCode = res.statusCode || 0;

            if (REDIRECT_STATUSES.has(statusCode)) {
              const location = res.headers?.location;
              if (location) {
                if (redirect === 'error') {
                  res.destroy();
                  finishReject(new TypeError(`fetch failed: redirect encountered with redirect="error"`));
                  return;
                }
                if (redirect === 'follow') {
                  if (redirectCount >= 20) {
                    res.destroy();
                    finishReject(new TypeError('Too many redirects'));
                    return;
                  }

                  res.destroy();

                  let nextUrl: string;
                  try {
                    nextUrl = new URL(location, url).href;
                  } catch {
                    nextUrl = location;
                  }

                  let nextMethod = method;
                  let nextBody: any = body;
                  const nextHeaders: Record<string, string> = { ...requestHeaders };

                  const dropBody =
                    (statusCode === 303 && method !== 'GET' && method !== 'HEAD') ||
                    ((statusCode === 301 || statusCode === 302) && method === 'POST');

                  if (dropBody) {
                    nextMethod = 'GET';
                    nextBody = undefined;
                    deleteHeadersCaseInsensitive(nextHeaders, [
                      'content-length',
                      'content-type',
                      'content-encoding',
                      'content-language',
                      'content-location',
                      'transfer-encoding',
                    ]);
                  } else if (prepared.kind === 'stream' && !prepared.replayable) {
                    finishReject(new TypeError('Cannot follow 307/308 redirect with a streamed request body'));
                    return;
                  } else if (isFormDataLike(nextBody)) {
                    deleteHeadersCaseInsensitive(nextHeaders, ['content-type', 'content-length']);
                  }

                  try {
                    const nextParsed = parseRequestUrl(nextUrl);
                    if (nextParsed.origin !== parsed.origin) {
                      deleteHeadersCaseInsensitive(nextHeaders, ['authorization', 'cookie']);
                    }
                  } catch {
                    // leave headers if nextUrl could not be parsed here; recursive call will reject
                  }

                  if (timeoutId !== null) clearTimeout(timeoutId);
                  if (signal) signal.removeEventListener('abort', onAbort);

                  fetch(nextUrl, {
                    ...init,
                    method: nextMethod,
                    headers: nextHeaders,
                    body: nextBody,
                    _redirectCount: redirectCount + 1,
                    _redirectUrls: [...redirectUrls, nextUrl],
                  })
                    .then(finishResolve)
                    .catch(finishReject);
                  return;
                }
              }
            }

            if (method === 'HEAD') {
              if (signal) signal.removeEventListener('abort', onAbort);
              finishResolve(new FetchResponse(statusCode, null, res.headers || {}, url, redirectUrls));
              res.destroy();
              return;
            }

            activeRes = res;
            if (timeoutId !== null) clearTimeout(timeoutId);

            const cleanup = () => {
              if (signal) signal.removeEventListener('abort', onAbort);
              if (activeRes === res) activeRes = null;
            };
            res.once('end', cleanup);
            res.once('close', cleanup);

            finishResolve(new FetchResponse(statusCode, res, res.headers || {}, url, redirectUrls));
          });

          req.on('error', (err: any) => {
            if (activeRes && typeof activeRes.destroy === 'function') {
              try { activeRes.destroy(err); } catch {}
            }
            finishReject(err);
          });

          const onUploadProgress = init?.onUploadProgress;

          if (prepared.kind === 'buffer') {
            if (prepared.bytes.byteLength > 0) {
              if (onUploadProgress && prepared.bytes.byteLength > 64 * 1024) {
                cancelUploadStream = writeBufferWithProgress(
                  prepared.bytes,
                  req,
                  onUploadProgress,
                  (err) => {
                    try { req?.destroy(err); } catch {}
                    finishReject(err);
                  }
                );
              } else {
                req.write(prepared.bytes);
                emitUploadProgress(onUploadProgress, prepared.bytes.byteLength, prepared.bytes.byteLength);
                req.end();
              }
            } else {
              req.end();
            }
          } else if (prepared.kind === 'stream') {
            let uploadedBytes = 0;
            const rawCl = getHeaderCaseInsensitive(requestHeaders, 'content-length');
            const parsedCl = rawCl !== undefined ? Number(rawCl) : NaN;
            const streamTotal =
              prepared.contentLength !== undefined
                ? prepared.contentLength
                : Number.isFinite(parsedCl) && parsedCl >= 0
                  ? parsedCl
                  : undefined;
            cancelUploadStream = pipeStreamToRequest(
              prepared,
              req,
              signal,
              (err) => {
                try { req?.destroy(err); } catch {}
                finishReject(err);
              },
              onUploadProgress
                ? (bytesWritten) => {
                    uploadedBytes += bytesWritten;
                    emitUploadProgress(onUploadProgress, uploadedBytes, streamTotal);
                  }
                : undefined
            );
          } else {
            req.end();
          }
        } catch (error) {
          finishReject(error);
        }
      })();
    });
  }

  return fetch;
}
