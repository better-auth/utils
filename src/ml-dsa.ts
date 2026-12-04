import type { ExportKeyFormat, MLDSAParameterSet, TypedArray } from "./type";
import { toBufferSource } from "./bytes";
import { getWebcryptoSubtle } from "./index";

// TypeScript's DOM types do not declare the ML-DSA context member yet.
type MLDSAParams = Algorithm & {
	context?: BufferSource;
};

// A Record so that a new MLDSAParameterSet member must be listed here too.
const parameterSets: Record<MLDSAParameterSet, true> = {
	"ML-DSA-44": true,
	"ML-DSA-65": true,
	"ML-DSA-87": true,
};

// Take the parameter set from the key, but never run another algorithm.
function parameterSetOf(key: CryptoKey) {
	const { name } = key.algorithm;
	if (!Object.hasOwn(parameterSets, name)) {
		throw new TypeError(`Expected an ML-DSA key, got ${name}`);
	}
	return name;
}

export const mlDsa = {
	generateKeyPair: async (parameterSet: MLDSAParameterSet) => {
		const subtle = getWebcryptoSubtle();
		const keyPair = (await subtle.generateKey(
			{
				name: parameterSet,
			},
			true,
			["sign", "verify"],
		)) as CryptoKeyPair;
		const privateKey = await subtle.exportKey("pkcs8", keyPair.privateKey);
		const publicKey = await subtle.exportKey("spki", keyPair.publicKey);
		return { privateKey, publicKey };
	},
	importPrivateKey: async (
		privateKey: ArrayBuffer | TypedArray,
		parameterSet: MLDSAParameterSet,
		extractable = false,
	): Promise<CryptoKey> => {
		return await getWebcryptoSubtle().importKey(
			"pkcs8",
			toBufferSource(privateKey),
			{
				name: parameterSet,
			},
			extractable,
			["sign"],
		);
	},
	importPublicKey: async (
		publicKey: ArrayBuffer | TypedArray,
		parameterSet: MLDSAParameterSet,
		extractable = false,
	): Promise<CryptoKey> => {
		return await getWebcryptoSubtle().importKey(
			"spki",
			toBufferSource(publicKey),
			{
				name: parameterSet,
			},
			extractable,
			["verify"],
		);
	},
	// Pure ML-DSA. Without a context, Web Crypto uses the empty context.
	sign: async (
		privateKey: CryptoKey,
		data: ArrayBuffer | TypedArray | string,
		{
			context,
		}: {
			context?: ArrayBuffer | TypedArray;
		} = {},
	): Promise<ArrayBuffer> => {
		const params: MLDSAParams = {
			name: parameterSetOf(privateKey),
			context: context && toBufferSource(context),
		};
		return await getWebcryptoSubtle().sign(
			params,
			privateKey,
			toBufferSource(data),
		);
	},
	verify: async (
		publicKey: CryptoKey,
		{
			signature,
			data,
			context,
		}: {
			signature: ArrayBuffer | TypedArray;
			data: ArrayBuffer | TypedArray | string;
			context?: ArrayBuffer | TypedArray;
		},
	): Promise<boolean> => {
		const params: MLDSAParams = {
			name: parameterSetOf(publicKey),
			context: context && toBufferSource(context),
		};
		return await getWebcryptoSubtle().verify(
			params,
			publicKey,
			toBufferSource(signature),
			toBufferSource(data),
		);
	},
	exportKey: async <E extends Exclude<ExportKeyFormat, "raw">>(
		key: CryptoKey,
		format: E,
	): Promise<E extends "jwk" ? JsonWebKey : ArrayBuffer> => {
		return (await getWebcryptoSubtle().exportKey(
			format,
			key,
		)) as E extends "jwk" ? JsonWebKey : ArrayBuffer;
	},
};
