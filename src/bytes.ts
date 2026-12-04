import type { NumberTypedArray, Uint8Array_ } from "./type";

export function toBufferSource(
	data: string | ArrayBuffer | ArrayBufferView,
): BufferSource {
	if (typeof data === "string") {
		return new TextEncoder().encode(data);
	}
	if (!ArrayBuffer.isView(data)) {
		return data;
	}
	if (data.buffer instanceof ArrayBuffer) {
		return data as ArrayBufferView<ArrayBuffer>;
	}
	return new Uint8Array(data.buffer, data.byteOffset, data.byteLength).slice();
}

/**
 * Converts strings and binary data into a `Uint8Array`.
 *
 * `ArrayBuffer` inputs share memory with the returned view, while number-based
 * `TypedArray` inputs are copied according to native constructor semantics.
 *
 * @see {@link https://developer.mozilla.org/en-US/docs/Web/JavaScript/Reference/Global_Objects/TypedArray#buffer | ArrayBuffer constructor behavior}
 * @see {@link https://developer.mozilla.org/en-US/docs/Web/JavaScript/Reference/Global_Objects/TypedArray#typedarray | TypedArray constructor behavior}
 */
export function toUint8Array(
	data: string | ArrayBuffer | NumberTypedArray,
): Uint8Array_ {
	if (typeof data === "string") {
		return new TextEncoder().encode(data);
	}
	return new Uint8Array(data as ArrayBuffer | ArrayLike<number>);
}

/**
 * loops over `expected.length` so timing never depends on input length
 *
 * @internal
 */
export function constantTimeEqual(input: string, expected: string): boolean {
	let difference = input.length ^ expected.length;
	for (let i = 0; i < expected.length; i++) {
		difference |= input.charCodeAt(i) ^ expected.charCodeAt(i);
	}
	return difference === 0;
}
