import type { ExportKeyFormat, MLDSAParameterSet, TypedArray } from "./type";
import { toBufferSource } from "./bytes";
import { getWebcryptoSubtle } from "./index";

// TypeScript's DOM types do not declare the ML-DSA context member yet.
type MLDSAParams = Algorithm & {
	context?: BufferSource;
};

const parameterSets: Record<MLDSAParameterSet, true> = {
	"ML-DSA-44": true,
	"ML-DSA-65": true,
	"ML-DSA-87": true,
};

// Never run another algorithm, whether the name comes from the caller or a key.
function checkParameterSet(name: string) {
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
				name: checkParameterSet(parameterSet),
			},
			true,
			["sign", "verify"],
		)) as CryptoKeyPair;
		const [privateKey, publicKey] = await Promise.all([
			subtle.exportKey("pkcs8", keyPair.privateKey),
			subtle.exportKey("spki", keyPair.publicKey),
		]);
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
				name: checkParameterSet(parameterSet),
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
				name: checkParameterSet(parameterSet),
			},
			extractable,
			["verify"],
		);
	},
	importJwk: async (
		jwk: JsonWebKey & { pub?: string; priv?: string },
		parameterSet: MLDSAParameterSet,
		extractable = false,
	): Promise<CryptoKey> => {
		return await getWebcryptoSubtle().importKey(
			"jwk",
			jwk,
			{
				name: checkParameterSet(parameterSet),
			},
			extractable,
			[jwk.priv !== undefined ? "sign" : "verify"],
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
			name: checkParameterSet(privateKey.algorithm.name),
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
			name: checkParameterSet(publicKey.algorithm.name),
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
		checkParameterSet(key.algorithm.name);
		return (await getWebcryptoSubtle().exportKey(
			format,
			key,
		)) as E extends "jwk" ? JsonWebKey : ArrayBuffer;
	},
};
