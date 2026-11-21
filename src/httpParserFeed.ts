export const EMPTY_ARRAY_BUFFER = new ArrayBuffer(0);

export interface HttpFeedParserLike {
    feed(data: ArrayBuffer): { metadata: string; body?: ArrayBuffer };
}

export interface BinarySliceLike {
    readonly byteOffset: number;
    readonly byteLength: number;
    readonly buffer: ArrayBufferLike;
}

/**
 * Convert a Buffer / ArrayBufferView into an ArrayBuffer suitable for `parser.feed()`.
 * Reuses the underlying ArrayBuffer without copying when the view spans `[0, byteLength)`.
 */
export function bufferToFeedArrayBuffer(data: BinarySliceLike): ArrayBuffer {
    if (data.byteLength === 0) return EMPTY_ARRAY_BUFFER;
    if (
        data.byteOffset === 0 &&
        data.byteLength === data.buffer.byteLength &&
        data.buffer instanceof ArrayBuffer
    ) {
        return data.buffer;
    }
    return data.buffer.slice(data.byteOffset, data.byteOffset + data.byteLength) as ArrayBuffer;
}

/**
 * Drain all available parsed HTTP messages from a single inbound Buffer.
 *
 * `onMessage` receives `(rawResult, parsedJson | null)` where `parsedJson` is null
 * when `result.metadata.startsWith('ERROR:')`. Returning `false` stops draining immediately.
 */
export function drainHttpParser(
    parser: HttpFeedParserLike,
    data: BinarySliceLike,
    onMessage: (result: { metadata: string; body?: ArrayBuffer }, parsed: any | null) => boolean,
    maxIterations: number = 2000
): void {
    let input = bufferToFeedArrayBuffer(data);
    for (let iterations = 0; iterations < maxIterations; iterations++) {
        const result = parser.feed(input);
        const metadata = result.metadata;
        if (!metadata || metadata === '') {
            break;
        }
        if (metadata.startsWith('ERROR:')) {
            onMessage(result, null);
            break;
        }
        const parsed = JSON.parse(metadata);
        const shouldContinue = onMessage(result, parsed);
        if (!shouldContinue || parsed.has_more === false) {
            break;
        }
        input = EMPTY_ARRAY_BUFFER;
    }
}
