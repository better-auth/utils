import type { ExportKeyFormat, MLDSAParameterSet, TypedArray } from "./type";
import { toBufferSource } from "./bytes";
import { getWebcryptoSubtle } from "./index";

// Take the parameter set from the key, but never run another algorithm.
function parameterSetOf(key: CryptoKey) {
	const { name } = key.algorithm;
	if (!name.startsWith("ML-DSA-")) {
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
	// Pure ML-DSA with an empty context, the Web Crypto default.
	sign: async (
		privateKey: CryptoKey,
		data: ArrayBuffer | TypedArray | string,
	): Promise<ArrayBuffer> => {
		return await getWebcryptoSubtle().sign(
			{
				name: parameterSetOf(privateKey),
			},
			privateKey,
			toBufferSource(data),
		);
	},
	verify: async (
		publicKey: CryptoKey,
		{
			signature,
			data,
		}: {
			signature: ArrayBuffer | TypedArray;
			data: ArrayBuffer | TypedArray | string;
		},
	): Promise<boolean> => {
		return await getWebcryptoSubtle().verify(
			{
				name: parameterSetOf(publicKey),
			},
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
