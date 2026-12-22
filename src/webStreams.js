/**
 * Zero-dependency, Hermes/Babel-safe WHATWG Streams implementation.
 * ES2020 ESM compatible with Node `--experimental-strip-types`, TypeScript (`allowJs`),
 * CommonJS transpilation, and React Native Metro bundler.
 */

const kState = Symbol('webStreamsAsyncIteratorState');

function markHandled(promise) {
  if (promise && typeof promise.catch === 'function') {
    promise.catch(() => { });
  }
  return promise;
}

function createDeferred() {
  let resolve;
  let reject;
  const promise = new Promise((res, rej) => {
    resolve = res;
    reject = rej;
  });
  markHandled(promise);
  return { promise, resolve, reject };
}

function resolveAsyncIteratorPrototype() {
  try {
    const genFn = async function* () { };
    const iter = genFn();
    if (iter && typeof iter.return === 'function') {
      void iter.return(undefined);
    }
    const proto = iter ? Object.getPrototypeOf(iter) : null;
    const parentProto = proto ? Object.getPrototypeOf(proto) : null;
    if (parentProto && typeof parentProto === 'object') {
      return parentProto;
    }
  } catch {
    // Ignore when async generators are unavailable
  }
  return Object.prototype;
}

const AsyncIteratorPrototype = resolveAsyncIteratorPrototype();

function extractSizeAlgorithm(strategy) {
  if (strategy && typeof strategy.size === 'function') {
    return (chunk) => strategy.size(chunk);
  }
  return undefined;
}

function extractHighWaterMark(strategy, defaultHWM) {
  if (!strategy || strategy.highWaterMark === undefined) {
    return defaultHWM;
  }
  const hwm = Number(strategy.highWaterMark);
  if (Number.isNaN(hwm) || hwm < 0) {
    throw new RangeError('Invalid highWaterMark');
  }
  return hwm;
}

function validateAndNormalizeSize(size, hasSizeAlgorithm) {
  if (!hasSizeAlgorithm) return 1;
  const n = Number(size);
  if (Number.isNaN(n) || n < 0 || n === Infinity) {
    throw new RangeError('Invalid chunk size');
  }
  return n;
}

/**
 * @param {any} value
 * @returns {boolean}
 */
const kInternal = Symbol('kWebStreamsInternal');

function makeCodedTypeError(code, msg) {
  const err = new TypeError(msg);
  err.code = code;
  return err;
}

function assertReceiver(self, Ctor) {
  if (!(self instanceof Ctor)) {
    throw makeCodedTypeError('ERR_INVALID_THIS', 'Illegal invocation');
  }
}

function assertDictionaryArg(val, name) {
  if (val !== undefined && (val === null || (typeof val !== 'object' && typeof val !== 'function'))) {
    throw makeCodedTypeError('ERR_INVALID_ARG_TYPE', `The "${name}" argument must be an object`);
  }
}

function assertOptionalFn(obj, key, code) {
  if (obj[key] !== undefined && typeof obj[key] !== 'function') {
    const msg = `The "${key}" property must be a function`;
    throw code ? makeCodedTypeError(code, msg) : new TypeError(msg);
  }
}

export function isReadableStreamLike(value) {
  return Boolean(
    value &&
    typeof value === 'object' &&
    typeof value.getReader === 'function' &&
    typeof value.cancel === 'function'
  );
}

export class CountQueuingStrategy {
  /** @param {{ highWaterMark: number }} init */
  constructor(init) {
    if (!init || typeof init !== 'object' || init.highWaterMark === undefined) {
      throw new TypeError('CountQueuingStrategy requires highWaterMark');
    }
    this.highWaterMark = Number(init.highWaterMark);
  }

  size() {
    return 1;
  }
}
Object.defineProperty(CountQueuingStrategy.prototype, Symbol.toStringTag, {
  value: 'CountQueuingStrategy',
  configurable: true,
});

export class ByteLengthQueuingStrategy {
  /** @param {{ highWaterMark: number }} init */
  constructor(init) {
    if (!init || typeof init !== 'object' || init.highWaterMark === undefined) {
      throw new TypeError('ByteLengthQueuingStrategy requires highWaterMark');
    }
    this.highWaterMark = Number(init.highWaterMark);
  }

  /** @param {ArrayBufferView | ArrayBuffer | { byteLength?: number }} chunk */
  size(chunk) {
    return chunk.byteLength;
  }
}
Object.defineProperty(ByteLengthQueuingStrategy.prototype, Symbol.toStringTag, {
  value: 'ByteLengthQueuingStrategy',
  configurable: true,
});

// ---------------------------------------------------------------------------
// ReadableStream
// ---------------------------------------------------------------------------

export class ReadableStreamDefaultController {
  /** @param {ReadableStream<any>} stream */
  constructor(...args) {
    const [stream, token] = args;
    if (token !== kInternal) {
      throw makeCodedTypeError('ERR_ILLEGAL_CONSTRUCTOR', 'Illegal constructor');
    }
    this._stream = stream;
    this._queue = [];
    this._queueTotalSize = 0;
    this._started = false;
    this._closeRequested = false;
    this._pullAgain = false;
    this._pulling = false;
    this._strategySizeAlgorithm = undefined;
    this._strategyHWM = 1;
    this._pullAlgorithm = () => Promise.resolve();
    this._cancelAlgorithm = () => Promise.resolve();
  }

  /** @returns {number | null} */
  get desiredSize() {
    assertReceiver(this, ReadableStreamDefaultController);
    const state = this._stream._state;
    if (state === 'errored') return null;
    if (state === 'closed') return 0;
    return this._strategyHWM - this._queueTotalSize;
  }

  close() {
    assertReceiver(this, ReadableStreamDefaultController);
    if (!this._canCloseOrEnqueue()) {
      throw makeCodedTypeError('ERR_INVALID_STATE', 'Cannot close a ReadableStream that is already closed or errored');
    }
    this._closeRequested = true;
    if (this._queue.length === 0) {
      this._clearAlgorithms();
      this._stream._close();
    }
  }

  /** @param {any} chunk */
  enqueue(chunk) {
    assertReceiver(this, ReadableStreamDefaultController);
    if (!this._canCloseOrEnqueue()) {
      throw makeCodedTypeError('ERR_INVALID_STATE', 'Cannot enqueue into a ReadableStream that is already closed or errored');
    }
    if (this._stream._hasWaitingReadRequest()) {
      this._stream._fulfillReadRequest(chunk, false);
    } else {
      let chunkSize = 1;
      if (this._strategySizeAlgorithm) {
        try {
          chunkSize = validateAndNormalizeSize(this._strategySizeAlgorithm(chunk), true);
        } catch (err) {
          this.error(err);
          throw err;
        }
      }
      this._queue.push({ value: chunk, size: chunkSize });
      this._queueTotalSize += chunkSize;
    }
    this._callPullIfNeeded();
  }

  /** @param {any} e */
  error(e = undefined) {
    assertReceiver(this, ReadableStreamDefaultController);
    if (this._stream._state !== 'readable') return;
    this._queue = [];
    this._queueTotalSize = 0;
    this._clearAlgorithms();
    this._stream._error(e);
  }

  _canCloseOrEnqueue() {
    return !this._closeRequested && this._stream._state === 'readable';
  }

  _clearAlgorithms() {
    this._pullAlgorithm = undefined;
    this._cancelAlgorithm = undefined;
    this._strategySizeAlgorithm = undefined;
  }

  _shouldCallPull() {
    if (!this._canCloseOrEnqueue()) return false;
    if (!this._started) return false;
    if (this._stream._hasReader() && this._stream._hasWaitingReadRequest()) {
      return true;
    }
    const desired = this.desiredSize;
    return desired !== null && desired > 0;
  }

  _callPullIfNeeded() {
    if (!this._shouldCallPull()) return;
    if (this._pulling) {
      this._pullAgain = true;
      return;
    }
    this._pulling = true;
    const pullFn = this._pullAlgorithm;
    Promise.resolve()
      .then(() => (pullFn ? pullFn(this) : undefined))
      .then(
        () => {
          this._pulling = false;
          if (this._pullAgain) {
            this._pullAgain = false;
            this._callPullIfNeeded();
          }
        },
        (err) => {
          this._pulling = false;
          this.error(err);
        }
      );
  }

  _pullSteps(readRequest) {
    if (this._queue.length > 0) {
      const entry = this._queue.shift();
      this._queueTotalSize -= entry.size;
      if (this._queueTotalSize < 0) this._queueTotalSize = 0;
      if (this._closeRequested && this._queue.length === 0) {
        this._clearAlgorithms();
        this._stream._close();
      } else {
        this._callPullIfNeeded();
      }
      readRequest.chunkSteps(entry.value);
      return;
    }
    this._stream._addReadRequest(readRequest);
    this._callPullIfNeeded();
  }

  _cancelSteps(reason) {
    this._queue = [];
    this._queueTotalSize = 0;
    const cancelFn = this._cancelAlgorithm;
    this._clearAlgorithms();
    return Promise.resolve().then(() => (cancelFn ? cancelFn(reason) : undefined));
  }
}
Object.defineProperty(ReadableStreamDefaultController.prototype, Symbol.toStringTag, {
  value: 'ReadableStreamDefaultController',
  configurable: true,
});

function cloneViewWithLength(view, byteLength) {
  if (view instanceof DataView) {
    return new DataView(view.buffer, view.byteOffset, byteLength);
  }
  const Ctor = /** @type {any} */ (view.constructor);
  const bpe = view.BYTES_PER_ELEMENT || 1;
  return new Ctor(view.buffer, view.byteOffset, Math.floor(byteLength / bpe));
}

export class ReadableStreamBYOBRequest {
  constructor(...args) {
    const [controller, view, token] = args;
    if (token !== kInternal) {
      throw makeCodedTypeError('ERR_ILLEGAL_CONSTRUCTOR', 'Illegal constructor');
    }
    this._controller = controller;
    this._view = view;
  }

  get view() {
    assertReceiver(this, ReadableStreamBYOBRequest);
    return this._view;
  }

  respond(bytesWritten) {
    assertReceiver(this, ReadableStreamBYOBRequest);
    if (!this._controller || !this._view) {
      throw makeCodedTypeError('ERR_INVALID_STATE', 'BYOB request has been invalidated');
    }
    const n = Number(bytesWritten);
    if (!Number.isFinite(n) || n > this._view.byteLength) {
      throw new RangeError('bytesWritten is out of range');
    }
    const written = n < 0 ? 0 : Math.floor(n);
    const controller = this._controller;
    const view = this._view;
    this._controller = undefined;
    this._view = null;
    if (controller._pendingBYOBRequest === this) {
      controller._pendingBYOBRequest = undefined;
    }
    controller._respondInternal(view, written);
  }

  respondWithNewView(view) {
    assertReceiver(this, ReadableStreamBYOBRequest);
    if (!this._controller || !this._view) {
      throw makeCodedTypeError('ERR_INVALID_STATE', 'BYOB request has been invalidated');
    }
    if (!ArrayBuffer.isView(view)) {
      throw makeCodedTypeError('ERR_INVALID_ARG_TYPE', 'The "view" argument must be an ArrayBufferView');
    }
    if (
      view.buffer !== this._view.buffer ||
      view.byteOffset !== this._view.byteOffset ||
      view.byteLength > this._view.byteLength
    ) {
      throw new RangeError('The new view does not match the original BYOB request view');
    }
    const controller = this._controller;
    this._controller = undefined;
    this._view = null;
    if (controller._pendingBYOBRequest === this) {
      controller._pendingBYOBRequest = undefined;
    }
    controller._respondWithNewViewInternal(view);
  }
}
Object.defineProperty(ReadableStreamBYOBRequest.prototype, Symbol.toStringTag, {
  value: 'ReadableStreamBYOBRequest',
  configurable: true,
});

export class ReadableByteStreamController {
  constructor(...args) {
    const [stream, token] = args;
    if (token !== kInternal) {
      throw makeCodedTypeError('ERR_ILLEGAL_CONSTRUCTOR', 'Illegal constructor');
    }
    this._stream = stream;
    this._queue = [];
    this._queueTotalSize = 0;
    this._started = false;
    this._closeRequested = false;
    this._pullAgain = false;
    this._pulling = false;
    this._strategyHWM = 0;
    this._autoAllocateChunkSize = undefined;
    this._pendingPullIntos = [];
    this._pendingBYOBRequest = undefined;
    this._pullAlgorithm = () => Promise.resolve();
    this._cancelAlgorithm = () => Promise.resolve();
  }

  get byobRequest() {
    assertReceiver(this, ReadableByteStreamController);
    if (this._pendingBYOBRequest) {
      return this._pendingBYOBRequest;
    }
    if (this._pendingPullIntos.length > 0) {
      const first = this._pendingPullIntos[0];
      this._pendingBYOBRequest = new ReadableStreamBYOBRequest(this, first.view, kInternal);
      return this._pendingBYOBRequest;
    }
    if (this._autoAllocateChunkSize !== undefined && this._stream._hasWaitingReadRequest()) {
      const buf = new ArrayBuffer(this._autoAllocateChunkSize);
      const view = new Uint8Array(buf);
      const desc = { view, autoAllocated: true };
      this._pendingPullIntos.push(desc);
      this._pendingBYOBRequest = new ReadableStreamBYOBRequest(this, view, kInternal);
      return this._pendingBYOBRequest;
    }
    return null;
  }

  get desiredSize() {
    assertReceiver(this, ReadableByteStreamController);
    const state = this._stream._state;
    if (state === 'errored') return null;
    if (state === 'closed') return 0;
    return this._strategyHWM - this._queueTotalSize;
  }

  close() {
    assertReceiver(this, ReadableByteStreamController);
    if (this._closeRequested || this._stream._state !== 'readable') {
      throw makeCodedTypeError('ERR_INVALID_STATE', 'Cannot close a ReadableStream that is already closed or errored');
    }
    this._closeRequested = true;
    if (this._queue.length === 0) {
      this._invalidateBYOBRequest();
      this._clearAlgorithms();
      this._stream._close();
    }
  }

  enqueue(chunk) {
    assertReceiver(this, ReadableByteStreamController);
    if (arguments.length < 1 || !ArrayBuffer.isView(chunk)) {
      throw makeCodedTypeError('ERR_INVALID_ARG_TYPE', 'The "chunk" argument must be an ArrayBufferView');
    }
    if (this._closeRequested || this._stream._state !== 'readable') {
      return;
    }
    const bytes = new Uint8Array(chunk.buffer, chunk.byteOffset, chunk.byteLength);
    let offset = 0;

    while (offset < bytes.byteLength && this._pendingPullIntos.length > 0) {
      const req = this._pendingPullIntos.shift();
      this._invalidateBYOBRequest();
      const target = new Uint8Array(req.view.buffer, req.view.byteOffset, req.view.byteLength);
      const copyLen = Math.min(target.byteLength, bytes.byteLength - offset);
      target.set(bytes.subarray(offset, offset + copyLen), 0);
      offset += copyLen;
      const outView = cloneViewWithLength(req.view, copyLen);
      if (req.autoAllocated) {
        if (this._stream._hasWaitingReadRequest()) {
          this._stream._fulfillReadRequest(outView, false);
        }
      } else if (req.resolve) {
        req.resolve({ value: outView, done: false });
      }
    }

    if (offset < bytes.byteLength) {
      const rem = bytes.slice(offset);
      if (this._stream._hasWaitingReadRequest()) {
        this._stream._fulfillReadRequest(rem, false);
      } else {
        this._queue.push(rem);
        this._queueTotalSize += rem.byteLength;
      }
    }

    this._callPullIfNeeded();
  }

  error(e = undefined) {
    assertReceiver(this, ReadableByteStreamController);
    if (this._stream._state !== 'readable') return;
    this._queue = [];
    this._queueTotalSize = 0;
    this._invalidateBYOBRequest();
    const pending = this._pendingPullIntos.splice(0);
    for (const req of pending) {
      if (req.reject) req.reject(e);
    }
    this._clearAlgorithms();
    this._stream._error(e);
  }

  _respondInternal(view, bytesWritten) {
    const req = this._pendingPullIntos.shift();
    if (!req) return;
    const outView = cloneViewWithLength(view, bytesWritten);
    if (this._stream._state === 'closed') {
      if (req.resolve) req.resolve({ value: cloneViewWithLength(view, 0), done: true });
      return;
    }
    if (req.autoAllocated) {
      if (bytesWritten > 0 && this._stream._hasWaitingReadRequest()) {
        this._stream._fulfillReadRequest(outView, false);
      }
    } else if (req.resolve) {
      req.resolve({ value: outView, done: false });
    }
    this._callPullIfNeeded();
  }

  _respondWithNewViewInternal(view) {
    const req = this._pendingPullIntos.shift();
    if (!req) return;
    if (req.autoAllocated) {
      if (view.byteLength > 0 && this._stream._hasWaitingReadRequest()) {
        this._stream._fulfillReadRequest(view, false);
      }
    } else if (req.resolve) {
      req.resolve({ value: view, done: false });
    }
    this._callPullIfNeeded();
  }

  _invalidateBYOBRequest() {
    if (this._pendingBYOBRequest) {
      this._pendingBYOBRequest._controller = undefined;
      this._pendingBYOBRequest._view = null;
      this._pendingBYOBRequest = undefined;
    }
  }

  _pullSteps(req) {
    if (this._queue.length > 0) {
      const chunk = this._queue.shift();
      this._queueTotalSize -= chunk.byteLength;
      if (this._closeRequested && this._queue.length === 0) {
        this._clearAlgorithms();
        this._stream._close();
      } else {
        this._callPullIfNeeded();
      }
      req.chunkSteps(chunk);
    } else {
      this._stream._addReadRequest(req);
      this._callPullIfNeeded();
    }
  }

  _pullIntoSteps(view, resolve, reject) {
    if (this._queue.length > 0) {
      const target = new Uint8Array(view.buffer, view.byteOffset, view.byteLength);
      let filled = 0;
      while (filled < target.byteLength && this._queue.length > 0) {
        const head = this._queue[0];
        const take = Math.min(target.byteLength - filled, head.byteLength);
        target.set(head.subarray(0, take), filled);
        filled += take;
        this._queueTotalSize -= take;
        if (take < head.byteLength) {
          this._queue[0] = head.subarray(take);
        } else {
          this._queue.shift();
        }
      }
      const outView = cloneViewWithLength(view, filled);
      resolve({ value: outView, done: false });
      if (this._closeRequested && this._queue.length === 0) {
        this._clearAlgorithms();
        this._stream._close();
      } else {
        this._callPullIfNeeded();
      }
      return;
    }
    this._pendingPullIntos.push({ view, resolve, reject, autoAllocated: false });
    this._callPullIfNeeded();
  }

  _cancelSteps(reason) {
    this._queue = [];
    this._queueTotalSize = 0;
    this._invalidateBYOBRequest();
    const pending = this._pendingPullIntos.splice(0);
    for (const req of pending) {
      if (req.resolve) req.resolve({ value: cloneViewWithLength(req.view, 0), done: true });
    }
    const result = Promise.resolve(this._cancelAlgorithm(reason));
    this._clearAlgorithms();
    return result;
  }

  _shouldCallPull() {
    if (this._stream._state !== 'readable') return false;
    if (this._closeRequested || !this._started) return false;
    if (this._stream._hasWaitingReadRequest() || this._pendingPullIntos.length > 0) return true;
    return (this.desiredSize ?? 0) > 0;
  }

  _callPullIfNeeded() {
    if (!this._shouldCallPull()) return;
    if (this._pulling) {
      this._pullAgain = true;
      return;
    }
    this._pulling = true;
    Promise.resolve(this._pullAlgorithm(this)).then(
      () => {
        this._pulling = false;
        if (this._pullAgain) {
          this._pullAgain = false;
          this._callPullIfNeeded();
        }
      },
      (err) => {
        this._pulling = false;
        this.error(err);
      }
    );
  }

  _clearAlgorithms() {
    this._pullAlgorithm = () => Promise.resolve();
    this._cancelAlgorithm = () => Promise.resolve();
  }
}
Object.defineProperty(ReadableByteStreamController.prototype, Symbol.toStringTag, {
  value: 'ReadableByteStreamController',
  configurable: true,
});

export class ReadableStreamBYOBReader {
  /** @param {ReadableStream<Uint8Array>} stream */
  constructor(stream) {
    if (!(stream instanceof ReadableStream)) {
      throw makeCodedTypeError('ERR_INVALID_ARG_TYPE', 'ReadableStreamBYOBReader requires a ReadableStream');
    }
    if (!(stream._controller instanceof ReadableByteStreamController)) {
      throw makeCodedTypeError('ERR_INVALID_ARG_TYPE', 'ReadableStreamBYOBReader requires a byte ReadableStream');
    }
    if (stream.locked) {
      throw makeCodedTypeError('ERR_INVALID_STATE', 'ReadableStream is locked');
    }
    this._stream = stream;
    this._readIntoRequests = [];
    this._closedDeferred = createDeferred();
    stream._reader = this;

    if (stream._state === 'closed') {
      this._closedDeferred.resolve(undefined);
    } else if (stream._state === 'errored') {
      this._closedDeferred.reject(stream._storedError);
    }
  }

  /** @returns {Promise<void>} */
  get closed() {
    assertReceiver(this, ReadableStreamBYOBReader);
    return this._closedDeferred.promise;
  }

  /** @param {ArrayBufferView} view */
  read(view) {
    assertReceiver(this, ReadableStreamBYOBReader);
    if (arguments.length < 1 || !ArrayBuffer.isView(view)) {
      return Promise.reject(makeCodedTypeError('ERR_INVALID_ARG_TYPE', 'The "view" argument must be an ArrayBufferView'));
    }
    if (!this._stream) {
      return Promise.reject(makeCodedTypeError('ERR_INVALID_STATE', 'Reader has been released'));
    }
    if (view.byteLength === 0) {
      return Promise.reject(new TypeError('The "view" byteLength must be greater than 0'));
    }
    this._stream._disturbed = true;
    if (this._stream._state === 'closed') {
      return Promise.resolve({ value: cloneViewWithLength(view, 0), done: true });
    }
    if (this._stream._state === 'errored') {
      return Promise.reject(this._stream._storedError);
    }
    return new Promise((resolve, reject) => {
      const req = { view, resolve, reject };
      this._readIntoRequests.push(req);
      this._stream._controller._pullIntoSteps(
        view,
        (res) => {
          const idx = this._readIntoRequests.indexOf(req);
          if (idx >= 0) this._readIntoRequests.splice(idx, 1);
          resolve(res);
        },
        (err) => {
          const idx = this._readIntoRequests.indexOf(req);
          if (idx >= 0) this._readIntoRequests.splice(idx, 1);
          reject(err);
        }
      );
    });
  }

  /** @param {any} [reason] */
  cancel(reason = undefined) {
    assertReceiver(this, ReadableStreamBYOBReader);
    if (!this._stream) {
      return Promise.resolve(undefined);
    }
    return this._stream._cancel(reason);
  }

  releaseLock() {
    assertReceiver(this, ReadableStreamBYOBReader);
    if (!this._stream) return;
    if (this._readIntoRequests.length > 0) {
      const pending = this._readIntoRequests.splice(0);
      const err = makeCodedTypeError('ERR_INVALID_STATE', 'Reader lock released while read was pending');
      for (const req of pending) {
        req.reject(err);
      }
    }
    if (this._stream._state === 'readable') {
      this._closedDeferred.reject(makeCodedTypeError('ERR_INVALID_STATE', 'Reader lock released'));
    }
    this._closedDeferred = createDeferred();
    this._closedDeferred.reject(makeCodedTypeError('ERR_INVALID_STATE', 'Reader lock released'));
    this._stream._reader = undefined;
    this._stream = undefined;
  }
}
Object.defineProperty(ReadableStreamBYOBReader.prototype, Symbol.toStringTag, {
  value: 'ReadableStreamBYOBReader',
  configurable: true,
});

export class ReadableStreamDefaultReader {
  /** @param {ReadableStream<any>} stream */
  constructor(stream) {
    if (!(stream instanceof ReadableStream)) {
      throw makeCodedTypeError('ERR_INVALID_ARG_TYPE', 'ReadableStreamDefaultReader requires a ReadableStream');
    }
    if (stream.locked) {
      throw makeCodedTypeError('ERR_INVALID_STATE', 'ReadableStream is locked');
    }
    this._stream = stream;
    this._readRequests = [];
    this._closedDeferred = createDeferred();
    stream._reader = this;

    if (stream._state === 'closed') {
      this._closedDeferred.resolve(undefined);
    } else if (stream._state === 'errored') {
      this._closedDeferred.reject(stream._storedError);
    }
  }

  /** @returns {Promise<void>} */
  get closed() {
    assertReceiver(this, ReadableStreamDefaultReader);
    return this._closedDeferred.promise;
  }

  /** @returns {Promise<{ value: any, done: boolean }>} */
  read() {
    assertReceiver(this, ReadableStreamDefaultReader);
    if (!this._stream) {
      return Promise.reject(makeCodedTypeError('ERR_INVALID_STATE', 'Reader has been released'));
    }
    this._stream._disturbed = true;
    if (this._stream._state === 'closed') {
      return Promise.resolve({ value: undefined, done: true });
    }
    if (this._stream._state === 'errored') {
      return Promise.reject(this._stream._storedError);
    }
    return new Promise((resolve, reject) => {
      this._stream._controller._pullSteps({
        chunkSteps: (chunk) => resolve({ value: chunk, done: false }),
        closeSteps: () => resolve({ value: undefined, done: true }),
        errorSteps: (err) => reject(err),
      });
    });
  }

  /** @param {any} [reason] */
  cancel(reason = undefined) {
    assertReceiver(this, ReadableStreamDefaultReader);
    if (!this._stream) {
      return Promise.reject(makeCodedTypeError('ERR_INVALID_STATE', 'Reader has been released'));
    }
    return this._stream._cancel(reason);
  }

  releaseLock() {
    assertReceiver(this, ReadableStreamDefaultReader);
    if (!this._stream) return;
    if (this._readRequests.length > 0) {
      const pending = this._readRequests.splice(0);
      const err = new TypeError('Reader lock released while read was pending');
      for (const req of pending) {
        req.errorSteps(err);
      }
    }
    if (this._stream._state === 'readable') {
      this._closedDeferred.reject(new TypeError('Reader lock released'));
    }
    this._closedDeferred = createDeferred();
    this._closedDeferred.reject(new TypeError('Reader lock released'));
    this._stream._reader = undefined;
    this._stream = undefined;
  }
}
Object.defineProperty(ReadableStreamDefaultReader.prototype, Symbol.toStringTag, {
  value: 'ReadableStreamDefaultReader',
  configurable: true,
});

const ReadableAsyncIteratorProto = Object.create(AsyncIteratorPrototype, {
  next: {
    enumerable: true,
    configurable: true,
    writable: true,
    value: function next() {
      const state = this[kState];
      const step = async () => {
        if (state.done) return { done: true, value: undefined };
        try {
          const result = await state.reader.read();
          if (result.done) {
            state.pending = null;
            state.done = true;
            state.reader.releaseLock();
          }
          return result;
        } catch (err) {
          state.pending = null;
          state.done = true;
          state.reader.releaseLock();
          throw err;
        }
      };
      state.pending = state.pending ? state.pending.then(step, step) : step();
      return state.pending;
    },
  },
  return: {
    enumerable: true,
    configurable: true,
    writable: true,
    value: function returnFn(value) {
      const state = this[kState];
      const step = async () => {
        if (state.done) return { done: true, value };
        state.done = true;
        if (!state.preventCancel) {
          const cancelPromise = state.reader.cancel(value);
          state.reader.releaseLock();
          await cancelPromise;
          return { done: true, value };
        }
        state.reader.releaseLock();
        return { done: true, value };
      };
      state.pending = state.pending ? state.pending.then(step, step) : step();
      return state.pending;
    },
  },
  [Symbol.asyncIterator]: {
    enumerable: false,
    configurable: true,
    writable: true,
    value: function asyncIter() {
      return this;
    },
  },
});

/**
 * @template R
 */
export class ReadableStream {
  /**
   * @param {UnderlyingDefaultSource<R>} [underlyingSource]
   * @param {QueuingStrategy<R>} [strategy]
   */
  constructor(underlyingSource = {}, strategy = {}) {
    assertDictionaryArg(underlyingSource, 'underlyingSource');
    assertDictionaryArg(strategy, 'strategy');
    this._state = 'readable';
    this._storedError = undefined;
    this._reader = undefined;
    this._disturbed = false;

    const src = underlyingSource || {};
    if (src.type !== undefined && src.type !== 'bytes') {
      throw new RangeError('Invalid ReadableStream type');
    }
    const isByteStream = src.type === 'bytes';
    const controller = isByteStream
      ? new ReadableByteStreamController(this, kInternal)
      : new ReadableStreamDefaultController(this, kInternal);
    this._controller = controller;
    if (isByteStream) {
      controller._strategyHWM = extractHighWaterMark(strategy, 0);
      if (src.autoAllocateChunkSize !== undefined) {
        const chunkSize = Number(src.autoAllocateChunkSize);
        if (!Number.isInteger(chunkSize) || chunkSize <= 0) {
          throw new RangeError('autoAllocateChunkSize must be a positive integer');
        }
        controller._autoAllocateChunkSize = chunkSize;
      }
    } else {
      controller._strategySizeAlgorithm = extractSizeAlgorithm(strategy);
      controller._strategyHWM = extractHighWaterMark(strategy, 1);
    }

    assertOptionalFn(src, 'start');
    assertOptionalFn(src, 'pull');
    assertOptionalFn(src, 'cancel');
    if (typeof src.pull === 'function') {
      controller._pullAlgorithm = (ctrl) => src.pull(ctrl);
    }
    if (typeof src.cancel === 'function') {
      controller._cancelAlgorithm = (reason) => src.cancel(reason);
    }

    if (typeof src.start === 'function') {
      const startResult = src.start(controller);
      Promise.resolve(startResult).then(
        () => {
          controller._started = true;
          controller._callPullIfNeeded();
        },
        (err) => {
          controller.error(err);
        }
      );
    } else {
      controller._started = true;
      queueMicrotask(() => controller._callPullIfNeeded());
    }
  }

  get locked() {
    assertReceiver(this, ReadableStream);
    return this._reader !== undefined;
  }

  /** @returns {ReadableStreamDefaultReader<R>} */
  getReader(options = undefined) {
    assertReceiver(this, ReadableStream);
    if (options !== undefined) {
      if (options === null || typeof options !== 'object') {
        throw makeCodedTypeError('ERR_INVALID_ARG_TYPE', 'The "options" argument must be an object');
      }
      if (options.mode !== undefined) {
        if (options.mode === 'byob') {
          return new ReadableStreamBYOBReader(this);
        }
        throw makeCodedTypeError('ERR_INVALID_ARG_VALUE', `Invalid reader mode: ${String(options.mode)}`);
      }
    }
    return new ReadableStreamDefaultReader(this);
  }

  /** @param {any} [reason] */
  cancel(reason = undefined) {
    assertReceiver(this, ReadableStream);
    if (this.locked) {
      return Promise.reject(makeCodedTypeError('ERR_INVALID_STATE', 'Cannot cancel a locked ReadableStream'));
    }
    return this._cancel(reason);
  }

  /** @returns {[ReadableStream<R>, ReadableStream<R>]} */
  tee() {
    assertReceiver(this, ReadableStream);
    if (this.locked) {
      throw makeCodedTypeError('ERR_INVALID_STATE', 'Cannot tee a locked ReadableStream');
    }
    const reader = this.getReader();
    let reading = false;
    let readAgain = false;
    let closed = false;
    let canceled1 = false;
    let canceled2 = false;
    let reason1;
    let reason2;
    let branch1;
    let branch2;
    const cancelDeferred = createDeferred();

    const pullAlgorithm = () => {
      if (closed) {
        return Promise.resolve();
      }
      if (reading) {
        readAgain = true;
        return Promise.resolve();
      }
      reading = true;
      reader.read().then(
        (result) => {
          reading = false;
          if (result.done) {
            closed = true;
            if (!canceled1 && branch1Ctrl._canCloseOrEnqueue()) branch1Ctrl.close();
            if (!canceled2 && branch2Ctrl._canCloseOrEnqueue()) branch2Ctrl.close();
            if (!canceled1 || !canceled2) {
              cancelDeferred.resolve(undefined);
            }
            return;
          }
          const value = result.value;
          if (!canceled1 && branch1Ctrl._canCloseOrEnqueue()) branch1Ctrl.enqueue(value);
          if (!canceled2 && branch2Ctrl._canCloseOrEnqueue()) branch2Ctrl.enqueue(value);
          if (readAgain) {
            readAgain = false;
            pullAlgorithm();
          }
        },
        (err) => {
          reading = false;
          closed = true;
          if (!canceled1 && branch1._state === 'readable') branch1Ctrl.error(err);
          if (!canceled2 && branch2._state === 'readable') branch2Ctrl.error(err);
          cancelDeferred.resolve(undefined);
        }
      );
      return Promise.resolve();
    };

    const cancel1Algorithm = (reason) => {
      canceled1 = true;
      reason1 = reason;
      if (canceled2) {
        const p = reader.cancel([reason1, reason2]);
        cancelDeferred.resolve(p);
      }
      return cancelDeferred.promise;
    };

    const cancel2Algorithm = (reason) => {
      canceled2 = true;
      reason2 = reason;
      if (canceled1) {
        const p = reader.cancel([reason1, reason2]);
        cancelDeferred.resolve(p);
      }
      return cancelDeferred.promise;
    };

    let branch1Ctrl;
    let branch2Ctrl;
    branch1 = new ReadableStream({
      start(c) {
        branch1Ctrl = c;
      },
      pull: pullAlgorithm,
      cancel: cancel1Algorithm,
    });
    branch2 = new ReadableStream({
      start(c) {
        branch2Ctrl = c;
      },
      pull: pullAlgorithm,
      cancel: cancel2Algorithm,
    });

    reader.closed.catch((err) => {
      branch1Ctrl.error(err);
      branch2Ctrl.error(err);
      cancelDeferred.resolve(undefined);
    });

    return [branch1, branch2];
  }

  /**
   * @param {WritableStream<R>} destination
   * @param {{ preventClose?: boolean, preventAbort?: boolean, preventCancel?: boolean, signal?: AbortSignal }} [options]
   */
  pipeTo(destination, options = {}) {
    if (this.locked) {
      return Promise.reject(new TypeError('ReadableStream is locked'));
    }
    if (!destination || typeof destination.getWriter !== 'function' || destination.locked) {
      return Promise.reject(new TypeError('WritableStream is invalid or locked'));
    }

    const preventClose = Boolean(options && options.preventClose);
    const preventAbort = Boolean(options && options.preventAbort);
    const preventCancel = Boolean(options && options.preventCancel);
    const signal = options && options.signal;

    if (signal && signal.aborted) {
      const reason = signal.reason !== undefined ? signal.reason : new Error('Aborted');
      return this._abortPipe(destination, reason, preventAbort, preventCancel);
    }

    const reader = this.getReader();
    const writer = destination.getWriter();
    let shuttingDown = false;
    const resultDeferred = createDeferred();

    const shutdownWithAction = (action, originalError, hasError) => {
      if (shuttingDown) return;
      shuttingDown = true;
      if (signal && onAbort) {
        signal.removeEventListener('abort', onAbort);
      }
      Promise.resolve()
        .then(action)
        .then(
          () => {
            reader.releaseLock();
            writer.releaseLock();
            if (hasError) {
              resultDeferred.reject(originalError);
            } else {
              resultDeferred.resolve(undefined);
            }
          },
          (err) => {
            reader.releaseLock();
            writer.releaseLock();
            resultDeferred.reject(err);
          }
        );
    };

    const onAbort = () => {
      const reason = signal.reason !== undefined ? signal.reason : new Error('Aborted');
      shutdownWithAction(
        async () => {
          if (!preventAbort) await writer.abort(reason).catch(() => { });
          if (!preventCancel) await reader.cancel(reason).catch(() => { });
        },
        reason,
        true
      );
    };

    if (signal) {
      signal.addEventListener('abort', onAbort, { once: true });
    }

    (async () => {
      try {
        while (!shuttingDown) {
          await writer.ready;
          if (shuttingDown) break;
          const { value, done } = await reader.read();
          if (shuttingDown) break;
          if (done) {
            shutdownWithAction(
              () => (preventClose ? undefined : writer.close()),
              undefined,
              false
            );
            break;
          }
          await writer.write(value);
        }
      } catch (err) {
        if (!shuttingDown) {
          if (this._state === 'errored') {
            shutdownWithAction(
              () => (preventAbort ? undefined : writer.abort(err)),
              err,
              true
            );
          } else {
            shutdownWithAction(
              () => (preventCancel ? undefined : reader.cancel(err)),
              err,
              true
            );
          }
        }
      }
    })();

    return resultDeferred.promise;
  }

  _abortPipe(destination, reason, preventAbort, preventCancel) {
    return Promise.all([
      preventAbort ? Promise.resolve() : destination.abort(reason).catch(() => { }),
      preventCancel ? Promise.resolve() : this.cancel(reason).catch(() => { }),
    ]).then(() => {
      throw reason;
    });
  }

  /**
   * @template T
   * @param {{ writable: WritableStream<R>, readable: ReadableStream<T> }} transform
   * @param {{ preventClose?: boolean, preventAbort?: boolean, preventCancel?: boolean, signal?: AbortSignal }} [options]
   * @returns {ReadableStream<T>}
   */
  pipeThrough(transform, options = {}) {
    assertReceiver(this, ReadableStream);
    if (!transform || !transform.writable || !transform.readable) {
      throw makeCodedTypeError('ERR_INVALID_ARG_TYPE', 'pipeThrough requires a { writable, readable } pair');
    }
    this.pipeTo(transform.writable, options).catch(() => { });
    return transform.readable;
  }

  /**
   * @param {{ preventCancel?: boolean }} [options]
   * @returns {AsyncIterableIterator<R>}
   */
  values(options = {}) {
    assertReceiver(this, ReadableStream);
    const reader = this.getReader();
    const iter = Object.create(ReadableAsyncIteratorProto);
    iter[kState] = {
      reader,
      preventCancel: Boolean(options && options.preventCancel),
      done: false,
      pending: null,
    };
    return iter;
  }

  /**
   * @template T
   * @param {Iterable<T> | AsyncIterable<T>} asyncIterable
   * @returns {ReadableStream<T>}
   */
  static from(asyncIterable) {
    const iteratorMethod =
      asyncIterable &&
      (asyncIterable[Symbol.asyncIterator] || asyncIterable[Symbol.iterator]);
    if (typeof iteratorMethod !== 'function') {
      throw new TypeError('ReadableStream.from requires an iterable or async iterable');
    }
    const iterator = iteratorMethod.call(asyncIterable);
    return new ReadableStream({
      async pull(controller) {
        const step = await iterator.next();
        if (step.done) {
          controller.close();
        } else {
          controller.enqueue(step.value);
        }
      },
      async cancel(reason) {
        if (typeof iterator.return === 'function') {
          await iterator.return(reason);
        }
      },
    });
  }

  _hasReader() {
    return this._reader !== undefined;
  }

  _hasWaitingReadRequest() {
    return Boolean(this._reader && this._reader._readRequests && this._reader._readRequests.length > 0);
  }

  _addReadRequest(req) {
    this._reader._readRequests.push(req);
  }

  _fulfillReadRequest(chunk, done) {
    const req = this._reader._readRequests.shift();
    if (!req) return;
    if (done) req.closeSteps();
    else req.chunkSteps(chunk);
  }

  _close() {
    if (this._state !== 'readable') return;
    this._state = 'closed';
    const reader = this._reader;
    if (!reader) return;
    if (reader._readRequests) {
      const reqs = reader._readRequests.splice(0);
      for (const req of reqs) {
        req.closeSteps();
      }
    }
    if (reader._readIntoRequests) {
      const reqs = reader._readIntoRequests.splice(0);
      for (const req of reqs) {
        req.resolve({ value: cloneViewWithLength(req.view, 0), done: true });
      }
    }
    reader._closedDeferred.resolve(undefined);
  }

  _error(e) {
    if (this._state !== 'readable') return;
    this._state = 'errored';
    this._storedError = e;
    const reader = this._reader;
    if (!reader) return;
    if (reader._readRequests) {
      const reqs = reader._readRequests.splice(0);
      for (const req of reqs) {
        req.errorSteps(e);
      }
    }
    if (reader._readIntoRequests) {
      const reqs = reader._readIntoRequests.splice(0);
      for (const req of reqs) {
        req.reject(e);
      }
    }
    reader._closedDeferred.reject(e);
  }

  _cancel(reason) {
    this._disturbed = true;
    if (this._state === 'closed') return Promise.resolve(undefined);
    if (this._state === 'errored') return Promise.reject(this._storedError);
    this._close();
    return this._controller._cancelSteps(reason).then(() => undefined);
  }
}
Object.defineProperty(ReadableStream.prototype, Symbol.asyncIterator, {
  value: ReadableStream.prototype.values,
  writable: true,
  configurable: true,
});
Object.defineProperty(ReadableStream.prototype, Symbol.toStringTag, {
  value: 'ReadableStream',
  configurable: true,
});

// ---------------------------------------------------------------------------
// WritableStream
// ---------------------------------------------------------------------------

export class WritableStreamDefaultController {
  /** @param {WritableStream<any>} stream */
  constructor(...args) {
    const [stream, token] = args;
    if (token !== kInternal) {
      throw makeCodedTypeError('ERR_ILLEGAL_CONSTRUCTOR', 'Illegal constructor');
    }
    this._stream = stream;
    this._abortController = typeof AbortController === 'function' ? new AbortController() : undefined;
    this._queue = [];
    this._queueTotalSize = 0;
    this._started = false;
    this._strategySizeAlgorithm = undefined;
    this._strategyHWM = 1;
    this._writeAlgorithm = () => Promise.resolve();
    this._closeAlgorithm = () => Promise.resolve();
    this._abortAlgorithm = () => Promise.resolve();
    this._inFlightWriteRequest = undefined;
    this._inFlightCloseRequest = undefined;
    this._closeRequest = undefined;
  }

  /** @returns {any} */
  get signal() {
    assertReceiver(this, WritableStreamDefaultController);
    return this._abortController ? this._abortController.signal : undefined;
  }

  /** @param {any} [e] */
  error(e = undefined) {
    assertReceiver(this, WritableStreamDefaultController);
    const state = this._stream._state;
    if (state !== 'writable') return;
    this._stream._startErroring(e);
  }

  _getDesiredSize() {
    const state = this._stream._state;
    if (state === 'errored' || state === 'erroring') return null;
    if (state === 'closed') return 0;
    return this._strategyHWM - this._queueTotalSize;
  }

  _enqueueWrite(chunk, deferred) {
    let chunkSize = 1;
    if (this._strategySizeAlgorithm) {
      try {
        chunkSize = validateAndNormalizeSize(this._strategySizeAlgorithm(chunk), true);
      } catch (err) {
        deferred.reject(err);
        this._stream._errorIfNeeded(err);
        return;
      }
    }
    this._queue.push({ type: 'write', value: chunk, size: chunkSize, deferred });
    this._queueTotalSize += chunkSize;
    this._stream._updateBackpressure();
    this._advanceQueueIfNeeded();
  }

  _enqueueClose(deferred) {
    this._closeRequest = deferred;
    this._queue.push({ type: 'close', deferred });
    this._advanceQueueIfNeeded();
  }

  _advanceQueueIfNeeded() {
    if (!this._started) return;
    if (this._inFlightWriteRequest || this._inFlightCloseRequest) return;
    if (this._stream._state === 'erroring') {
      this._stream._finishErroring();
      return;
    }
    if (this._queue.length === 0) return;

    const entry = this._queue[0];
    if (entry.type === 'close') {
      this._queue.shift();
      this._inFlightCloseRequest = entry.deferred;
      const closeFn = this._closeAlgorithm;
      this._clearAlgorithms();
      Promise.resolve()
        .then(() => (closeFn ? closeFn() : undefined))
        .then(
          () => {
            this._inFlightCloseRequest = undefined;
            if (this._stream._state === 'erroring') {
              entry.deferred.reject(this._stream._storedError);
              this._stream._finishErroring();
            } else {
              this._stream._state = 'closed';
              entry.deferred.resolve(undefined);
              if (this._stream._writer) {
                this._stream._writer._closedDeferred.resolve(undefined);
              }
            }
          },
          (err) => {
            this._inFlightCloseRequest = undefined;
            entry.deferred.reject(err);
            this._stream._dealWithRejection(err);
          }
        );
      return;
    }

    this._inFlightWriteRequest = entry;
    const writeFn = this._writeAlgorithm;
    Promise.resolve()
      .then(() => (writeFn ? writeFn(entry.value, this) : undefined))
      .then(
        () => {
          this._queue.shift();
          this._queueTotalSize -= entry.size;
          if (this._queueTotalSize < 0) this._queueTotalSize = 0;
          this._inFlightWriteRequest = undefined;
          entry.deferred.resolve(undefined);
          this._stream._updateBackpressure();
          this._advanceQueueIfNeeded();
        },
        (err) => {
          this._queue.shift();
          this._queueTotalSize -= entry.size;
          if (this._queueTotalSize < 0) this._queueTotalSize = 0;
          this._inFlightWriteRequest = undefined;
          entry.deferred.reject(err);
          this._stream._dealWithRejection(err);
        }
      );
  }

  _clearAlgorithms() {
    this._writeAlgorithm = undefined;
    this._closeAlgorithm = undefined;
    this._abortAlgorithm = undefined;
    this._strategySizeAlgorithm = undefined;
  }

  _abortSteps(reason) {
    const abortFn = this._abortAlgorithm;
    this._clearAlgorithms();
    return Promise.resolve().then(() => (abortFn ? abortFn(reason) : undefined));
  }
}
Object.defineProperty(WritableStreamDefaultController.prototype, Symbol.toStringTag, {
  value: 'WritableStreamDefaultController',
  configurable: true,
});

export class WritableStreamDefaultWriter {
  /** @param {WritableStream<any>} stream */
  constructor(stream) {
    if (!(stream instanceof WritableStream)) {
      throw makeCodedTypeError('ERR_INVALID_ARG_TYPE', 'WritableStreamDefaultWriter requires a WritableStream');
    }
    if (stream.locked) {
      throw makeCodedTypeError('ERR_INVALID_STATE', 'WritableStream is locked');
    }
    this._stream = stream;
    stream._writer = this;

    this._readyDeferred = createDeferred();
    this._closedDeferred = createDeferred();

    const state = stream._state;
    if (state === 'writable') {
      if (!stream._backpressure) {
        this._readyDeferred.resolve(undefined);
      }
    } else if (state === 'erroring') {
      this._readyDeferred.reject(stream._storedError);
    } else if (state === 'closed') {
      this._readyDeferred.resolve(undefined);
      this._closedDeferred.resolve(undefined);
    } else if (state === 'errored') {
      this._readyDeferred.reject(stream._storedError);
      this._closedDeferred.reject(stream._storedError);
    }
  }

  get closed() {
    assertReceiver(this, WritableStreamDefaultWriter);
    return this._closedDeferred.promise;
  }

  get desiredSize() {
    assertReceiver(this, WritableStreamDefaultWriter);
    if (!this._stream) {
      throw makeCodedTypeError('ERR_INVALID_STATE', 'Writer has been released');
    }
    return this._stream._controller._getDesiredSize();
  }

  get ready() {
    assertReceiver(this, WritableStreamDefaultWriter);
    return this._readyDeferred.promise;
  }

  /** @param {any} [reason] */
  abort(reason = undefined) {
    assertReceiver(this, WritableStreamDefaultWriter);
    if (!this._stream) {
      return Promise.reject(makeCodedTypeError('ERR_INVALID_STATE', 'Writer has been released'));
    }
    return this._stream._abort(reason);
  }

  close() {
    assertReceiver(this, WritableStreamDefaultWriter);
    if (!this._stream) {
      return Promise.reject(makeCodedTypeError('ERR_INVALID_STATE', 'Writer has been released'));
    }
    const state = this._stream._state;
    if (state === 'closed' || state === 'errored') {
      return Promise.reject(makeCodedTypeError('ERR_INVALID_STATE', 'WritableStream is closed or errored'));
    }
    if (this._stream._closeQueuedOrInFlight()) {
      return Promise.reject(makeCodedTypeError('ERR_INVALID_STATE', 'WritableStream is already closing'));
    }
    const d = createDeferred();
    this._stream._controller._enqueueClose(d);
    return d.promise;
  }

  releaseLock() {
    assertReceiver(this, WritableStreamDefaultWriter);
    if (!this._stream) return;
    const err = new TypeError('Writer lock released');
    if (this._stream._state === 'writable' && this._stream._backpressure) {
      this._readyDeferred.reject(err);
    }
    if (this._stream._state === 'writable' || this._stream._state === 'erroring') {
      this._closedDeferred.reject(err);
    }
    this._stream._writer = undefined;
    this._stream = undefined;
  }

  /** @param {any} chunk */
  write(chunk = undefined) {
    assertReceiver(this, WritableStreamDefaultWriter);
    if (!this._stream) {
      return Promise.reject(makeCodedTypeError('ERR_INVALID_STATE', 'Writer has been released'));
    }
    const state = this._stream._state;
    if (state === 'errored' || state === 'erroring') {
      return Promise.reject(this._stream._storedError);
    }
    if (state === 'closed' || this._stream._closeQueuedOrInFlight()) {
      return Promise.reject(makeCodedTypeError('ERR_INVALID_STATE', 'WritableStream is closed or closing'));
    }
    const d = createDeferred();
    this._stream._controller._enqueueWrite(chunk, d);
    return d.promise;
  }
}
Object.defineProperty(WritableStreamDefaultWriter.prototype, Symbol.toStringTag, {
  value: 'WritableStreamDefaultWriter',
  configurable: true,
});

/**
 * @template W
 */
export class WritableStream {
  /**
   * @param {UnderlyingSink<W>} [underlyingSink]
   * @param {QueuingStrategy<W>} [strategy]
   */
  constructor(underlyingSink = {}, strategy = {}) {
    assertDictionaryArg(underlyingSink, 'underlyingSink');
    assertDictionaryArg(strategy, 'strategy');
    this._state = 'writable';
    this._storedError = undefined;
    this._writer = undefined;
    this._backpressure = false;
    this._pendingAbortRequest = undefined;

    const controller = new WritableStreamDefaultController(this, kInternal);
    this._controller = controller;
    controller._strategySizeAlgorithm = extractSizeAlgorithm(strategy);
    controller._strategyHWM = extractHighWaterMark(strategy, 1);

    const sink = underlyingSink || {};
    assertOptionalFn(sink, 'start');
    assertOptionalFn(sink, 'write', 'ERR_INVALID_ARG_TYPE');
    assertOptionalFn(sink, 'close', 'ERR_INVALID_ARG_TYPE');
    assertOptionalFn(sink, 'abort', 'ERR_INVALID_ARG_TYPE');
    if (typeof sink.write === 'function') {
      controller._writeAlgorithm = (chunk, ctrl) => sink.write(chunk, ctrl);
    }
    if (typeof sink.close === 'function') {
      controller._closeAlgorithm = () => sink.close();
    }
    if (typeof sink.abort === 'function') {
      controller._abortAlgorithm = (reason) => sink.abort(reason);
    }

    this._updateBackpressure();

    if (typeof sink.start === 'function') {
      const startResult = sink.start(controller);
      Promise.resolve(startResult).then(
        () => {
          controller._started = true;
          controller._advanceQueueIfNeeded();
        },
        (err) => {
          controller._started = true;
          this._dealWithRejection(err);
        }
      );
    } else {
      controller._started = true;
      queueMicrotask(() => controller._advanceQueueIfNeeded());
    }
  }

  get locked() {
    assertReceiver(this, WritableStream);
    return this._writer !== undefined;
  }

  /** @param {any} [reason] */
  abort(reason = undefined) {
    assertReceiver(this, WritableStream);
    if (this.locked) {
      return Promise.reject(makeCodedTypeError('ERR_INVALID_STATE', 'Cannot abort a locked WritableStream'));
    }
    return this._abort(reason);
  }

  close() {
    assertReceiver(this, WritableStream);
    if (this.locked) {
      return Promise.reject(makeCodedTypeError('ERR_INVALID_STATE', 'Cannot close a locked WritableStream'));
    }
    if (this._state === 'closed' || this._state === 'errored') {
      return Promise.reject(makeCodedTypeError('ERR_INVALID_STATE', 'WritableStream is closed or errored'));
    }
    if (this._closeQueuedOrInFlight()) {
      return Promise.reject(makeCodedTypeError('ERR_INVALID_STATE', 'WritableStream is already closing'));
    }
    const writer = this.getWriter();
    const p = writer.close();
    writer.releaseLock();
    return p;
  }

  /** @returns {WritableStreamDefaultWriter<W>} */
  getWriter() {
    assertReceiver(this, WritableStream);
    return new WritableStreamDefaultWriter(this);
  }

  _closeQueuedOrInFlight() {
    return Boolean(this._controller._closeRequest || this._controller._inFlightCloseRequest);
  }

  _updateBackpressure() {
    const desired = this._controller._getDesiredSize();
    const newBackpressure = desired !== null && desired <= 0;
    if (newBackpressure === this._backpressure) return;
    this._backpressure = newBackpressure;
    if (this._writer && this._state === 'writable') {
      if (newBackpressure) {
        this._writer._readyDeferred = createDeferred();
      } else {
        this._writer._readyDeferred.resolve(undefined);
      }
    }
  }

  _dealWithRejection(err) {
    if (this._state === 'writable') {
      this._startErroring(err);
    } else if (this._state === 'erroring') {
      this._finishErroring();
    }
  }

  _errorIfNeeded(err) {
    if (this._state === 'writable') {
      this._startErroring(err);
    }
  }

  _startErroring(reason) {
    this._state = 'erroring';
    this._storedError = reason;
    if (this._writer) {
      this._writer._readyDeferred.reject(reason);
    }
    if (!this._controller._inFlightWriteRequest && this._controller._started && !this._pendingAbortRequest) {
      this._finishErroring();
    }
  }

  _finishErroring() {
    this._state = 'errored';
    const queued = this._controller._queue.splice(0);
    this._controller._queueTotalSize = 0;
    for (const entry of queued) {
      entry.deferred.reject(this._storedError);
    }
    this._controller._clearAlgorithms();
    if (this._pendingAbortRequest) {
      const req = this._pendingAbortRequest;
      this._pendingAbortRequest = undefined;
      if (req.wasAlreadyErroring) {
        req.deferred.reject(this._storedError);
      } else {
        req.deferred.resolve(undefined);
      }
    }
    if (this._writer) {
      this._writer._closedDeferred.reject(this._storedError);
    }
  }

  _abort(reason) {
    if (this._state === 'closed' || this._state === 'errored') {
      return Promise.resolve(undefined);
    }
    if (this._pendingAbortRequest) {
      return this._pendingAbortRequest.deferred.promise;
    }
    const wasAlreadyErroring = this._state === 'erroring';
    const d = createDeferred();
    this._pendingAbortRequest = { deferred: d, reason, wasAlreadyErroring };
    if (!wasAlreadyErroring) {
      this._startErroring(reason);
    }
    this._controller._abortSteps(reason).then(
      () => {
        if (this._pendingAbortRequest === undefined) return;
        const req = this._pendingAbortRequest;
        this._pendingAbortRequest = undefined;
        if (this._state === 'erroring') {
          this._finishErroring();
        }
        req.deferred.resolve(undefined);
      },
      (err) => {
        if (this._pendingAbortRequest === undefined) return;
        const req = this._pendingAbortRequest;
        this._pendingAbortRequest = undefined;
        req.deferred.reject(err);
      }
    );
    return d.promise;
  }
}
Object.defineProperty(WritableStream.prototype, Symbol.toStringTag, {
  value: 'WritableStream',
  configurable: true,
});

// ---------------------------------------------------------------------------
// TransformStream
// ---------------------------------------------------------------------------

export class TransformStreamDefaultController {
  /** @param {TransformStream<any, any>} stream */
  constructor(...args) {
    const [stream, token] = args;
    if (token !== kInternal) {
      throw makeCodedTypeError('ERR_ILLEGAL_CONSTRUCTOR', 'Illegal constructor');
    }
    this._stream = stream;
  }

  get desiredSize() {
    assertReceiver(this, TransformStreamDefaultController);
    return this._stream._readable._controller.desiredSize;
  }

  /** @param {any} chunk */
  enqueue(chunk = undefined) {
    assertReceiver(this, TransformStreamDefaultController);
    try {
      this._stream._readable._controller.enqueue(chunk);
    } catch (err) {
      this._stream._writable._controller.error(err);
      throw err;
    }
  }

  /** @param {any} [reason] */
  error(reason = undefined) {
    assertReceiver(this, TransformStreamDefaultController);
    this._stream._readable._controller.error(reason);
    this._stream._writable._controller.error(reason);
  }

  terminate() {
    assertReceiver(this, TransformStreamDefaultController);
    if (this._stream._readable._state === 'readable') {
      this._stream._readable._controller.close();
    }
    this._stream._writable._controller.error(new TypeError('TransformStream terminated'));
  }
}
Object.defineProperty(TransformStreamDefaultController.prototype, Symbol.toStringTag, {
  value: 'TransformStreamDefaultController',
  configurable: true,
});

/**
 * @template I, O
 */
export class TransformStream {
  /**
   * @param {Transformer<I, O>} [transformer]
   * @param {QueuingStrategy<I>} [writableStrategy]
   * @param {QueuingStrategy<O>} [readableStrategy]
   */
  constructor(transformer = {}, writableStrategy = {}, readableStrategy = {}) {
    assertDictionaryArg(transformer, 'transformer');
    assertDictionaryArg(writableStrategy, 'writableStrategy');
    assertDictionaryArg(readableStrategy, 'readableStrategy');
    const t = transformer || {};
    if (t.readableType !== undefined) {
      throw new RangeError('Invalid readableType');
    }
    if (t.writableType !== undefined) {
      throw new RangeError('Invalid writableType');
    }
    assertOptionalFn(t, 'start');
    assertOptionalFn(t, 'transform');
    assertOptionalFn(t, 'flush');
    const controller = new TransformStreamDefaultController(this, kInternal);
    this._controller = controller;

    let startDeferred;
    if (typeof t.start === 'function') {
      startDeferred = createDeferred();
      Promise.resolve()
        .then(() => t.start(controller))
        .then(
          () => startDeferred.resolve(undefined),
          (err) => startDeferred.reject(err)
        );
    }

    this._readable = new ReadableStream(
      {
        start: () => (startDeferred ? startDeferred.promise : undefined),
        pull: () => Promise.resolve(),
        cancel: (reason) => {
          this._writable._controller.error(reason);
          return Promise.resolve();
        },
      },
      readableStrategy
    );

    this._writable = new WritableStream(
      {
        start: () => (startDeferred ? startDeferred.promise : undefined),
        write: async (chunk) => {
          if (typeof t.transform === 'function') {
            await t.transform(chunk, controller);
          } else {
            controller.enqueue(chunk);
          }
        },
        close: async () => {
          if (typeof t.flush === 'function') {
            await t.flush(controller);
          }
          if (this._readable._state === 'readable') {
            this._readable._controller.close();
          }
        },
        abort: (reason) => {
          this._readable._controller.error(reason);
        },
      },
      writableStrategy
    );
  }

  /** @returns {ReadableStream<O>} */
  get readable() {
    assertReceiver(this, TransformStream);
    return this._readable;
  }

  /** @returns {WritableStream<I>} */
  get writable() {
    assertReceiver(this, TransformStream);
    return this._writable;
  }
}
Object.defineProperty(TransformStream.prototype, Symbol.toStringTag, {
  value: 'TransformStream',
  configurable: true,
});

// ---------------------------------------------------------------------------
// TextEncoderStream / TextDecoderStream
// ---------------------------------------------------------------------------

export class TextEncoderStream {
  constructor() {
    const encoder = new TextEncoder();
    const ts = new TransformStream({
      transform(chunk, controller) {
        const str = chunk === undefined ? '' : String(chunk);
        if (str.length > 0) {
          controller.enqueue(encoder.encode(str));
        }
      },
    });
    this._ts = ts;
  }

  get encoding() {
    assertReceiver(this, TextEncoderStream);
    return 'utf-8';
  }

  /** @returns {ReadableStream<Uint8Array>} */
  get readable() {
    assertReceiver(this, TextEncoderStream);
    return this._ts.readable;
  }

  /** @returns {WritableStream<string>} */
  get writable() {
    assertReceiver(this, TextEncoderStream);
    return this._ts.writable;
  }
}
Object.defineProperty(TextEncoderStream.prototype, Symbol.toStringTag, {
  value: 'TextEncoderStream',
  configurable: true,
});

export class TextDecoderStream {
  constructor(label = 'utf-8', options = {}) {
    if (arguments.length > 1 && options !== undefined && (options === null || typeof options !== 'object')) {
      throw new TypeError('The "options" argument must be an object');
    }
    const decoder = new TextDecoder(label, options);
    this._decoder = decoder;
    this._ts = new TransformStream({
      transform(chunk, controller) {
        const out = decoder.decode(chunk, { stream: true });
        if (out.length > 0) controller.enqueue(out);
      },
      flush(controller) {
        const out = decoder.decode();
        if (out.length > 0) controller.enqueue(out);
      },
    });
  }

  get encoding() {
    assertReceiver(this, TextDecoderStream);
    return this._decoder.encoding;
  }

  get fatal() {
    assertReceiver(this, TextDecoderStream);
    return this._decoder.fatal;
  }

  get ignoreBOM() {
    assertReceiver(this, TextDecoderStream);
    return this._decoder.ignoreBOM;
  }

  /** @returns {ReadableStream<string>} */
  get readable() {
    assertReceiver(this, TextDecoderStream);
    return this._ts.readable;
  }

  /** @returns {WritableStream<any>} */
  get writable() {
    assertReceiver(this, TextDecoderStream);
    return this._ts.writable;
  }
}
Object.defineProperty(TextDecoderStream.prototype, Symbol.toStringTag, {
  value: 'TextDecoderStream',
  configurable: true,
});

// ---------------------------------------------------------------------------
// CompressionStream / DecompressionStream
// ---------------------------------------------------------------------------

const kZlibProviderSymbol = Symbol.for('react-native-nitro-net.zlibProvider');

function createZlibTransform(ctorName, format, isCompress) {
  const fmt = String(format);
  if (fmt !== 'gzip' && fmt !== 'deflate' && fmt !== 'deflate-raw') {
    throw makeCodedTypeError(
      'ERR_INVALID_ARG_VALUE',
      `Failed to construct '${ctorName}': 1st argument value '${fmt}' is not a valid enum value of type CompressionFormat.`
    );
  }

  let zStream = null;
  const getZlibStream = () => {
    if (zStream) return zStream;
    const g = /** @type {any} */ (globalThis);
    const zlib = g[kZlibProviderSymbol] ?? g.__nitroZlib;
    if (!zlib) {
      throw makeCodedTypeError('ERR_ZLIB_PROVIDER_MISSING', `${ctorName} requires zlib provider`);
    }
    if (isCompress) {
      zStream = fmt === 'gzip' ? zlib.createGzip() : fmt === 'deflate' ? zlib.createDeflate() : zlib.createDeflateRaw();
    } else {
      zStream = fmt === 'gzip' ? zlib.createGunzip() : fmt === 'deflate' ? zlib.createInflate() : zlib.createInflateRaw();
    }
    return zStream;
  };

  return new TransformStream({
    transform(chunk, controller) {
      return new Promise((resolve, reject) => {
        try {
          const zs = getZlibStream();
          const onData = (out) => controller.enqueue(new Uint8Array(out.buffer, out.byteOffset, out.byteLength));
          const onErr = (err) => {
            cleanup();
            reject(err);
          };
          const cleanup = () => {
            zs.off('data', onData);
            zs.off('error', onErr);
          };
          zs.on('data', onData);
          zs.on('error', onErr);
          const buf = chunk instanceof Uint8Array
            ? chunk
            : ArrayBuffer.isView(chunk)
              ? new Uint8Array(chunk.buffer, chunk.byteOffset, chunk.byteLength)
              : chunk instanceof ArrayBuffer
                ? new Uint8Array(chunk)
                : new TextEncoder().encode(String(chunk));
          zs.write(buf, () => {
            cleanup();
            resolve(undefined);
          });
        } catch (err) {
          reject(err);
        }
      });
    },
    flush(controller) {
      if (!zStream) return;
      return new Promise((resolve, reject) => {
        const zs = zStream;
        const onData = (out) => controller.enqueue(new Uint8Array(out.buffer, out.byteOffset, out.byteLength));
        const onErr = (err) => {
          cleanup();
          reject(err);
        };
        const onEnd = () => {
          cleanup();
          resolve(undefined);
        };
        const cleanup = () => {
          zs.off('data', onData);
          zs.off('error', onErr);
          zs.off('end', onEnd);
        };
        zs.on('data', onData);
        zs.on('error', onErr);
        zs.on('end', onEnd);
        zs.end();
      });
    },
  });
}

export class CompressionStream {
  constructor(format) {
    this._ts = createZlibTransform('CompressionStream', format, true);
  }

  /** @returns {ReadableStream<Uint8Array>} */
  get readable() {
    assertReceiver(this, CompressionStream);
    return this._ts.readable;
  }

  /** @returns {WritableStream<any>} */
  get writable() {
    assertReceiver(this, CompressionStream);
    return this._ts.writable;
  }
}
Object.defineProperty(CompressionStream.prototype, Symbol.toStringTag, {
  value: 'CompressionStream',
  configurable: true,
});

export class DecompressionStream {
  constructor(format) {
    this._ts = createZlibTransform('DecompressionStream', format, false);
  }

  /** @returns {ReadableStream<Uint8Array>} */
  get readable() {
    assertReceiver(this, DecompressionStream);
    return this._ts.readable;
  }

  /** @returns {WritableStream<any>} */
  get writable() {
    assertReceiver(this, DecompressionStream);
    return this._ts.writable;
  }
}
Object.defineProperty(DecompressionStream.prototype, Symbol.toStringTag, {
  value: 'DecompressionStream',
  configurable: true,
});
