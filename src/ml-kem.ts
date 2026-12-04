import type { ExportKeyFormat, MLKEMParameterSet, TypedArray } from "./type";
import { toBufferSource } from "./bytes";
import { getWebcryptoSubtle } from "./index";

// TypeScript's DOM types do not declare the KEM methods or key usages yet.
type KEMUsage = "encapsulateBits" | "decapsulateBits";
type KEMSubtle = SubtleCrypto & {
	generateKey(
		algorithm: AlgorithmIdentifier,
		extractable: boolean,
		keyUsages: KEMUsage[],
	): Promise<CryptoKeyPair>;
	importKey(
		format: "pkcs8" | "spki",
		keyData: BufferSource,
		algorithm: AlgorithmIdentifier,
		extractable: boolean,
		keyUsages: KEMUsage[],
	): Promise<CryptoKey>;
	encapsulateBits(
		algorithm: AlgorithmIdentifier,
		encapsulationKey: CryptoKey,
	): Promise<{ sharedKey: ArrayBuffer; ciphertext: ArrayBuffer }>;
	decapsulateBits(
		algorithm: AlgorithmIdentifier,
		decapsulationKey: CryptoKey,
		ciphertext: BufferSource,
	): Promise<ArrayBuffer>;
};

function getKEMSubtle() {
	const subtle = getWebcryptoSubtle() as KEMSubtle;
	if (typeof subtle.encapsulateBits !== "function") {
		throw new Error(
			"ML-KEM is not supported: crypto.subtle.encapsulateBits is not available in this runtime",
		);
	}
	return subtle;
}

const parameterSets: Record<MLKEMParameterSet, true> = {
	"ML-KEM-768": true,
	"ML-KEM-1024": true,
};

// Take the parameter set from the key, but never run another algorithm.
function parameterSetOf(key: CryptoKey) {
	const { name } = key.algorithm;
	if (!Object.hasOwn(parameterSets, name)) {
		throw new TypeError(
			`Expected an ML-KEM-768 or ML-KEM-1024 key, got ${name}`,
		);
	}
	return name;
}

export const mlKem = {
	generateKeyPair: async (parameterSet: MLKEMParameterSet = "ML-KEM-768") => {
		const subtle = getKEMSubtle();
		const keyPair = await subtle.generateKey(
			{
				name: parameterSet,
			},
			true,
			["encapsulateBits", "decapsulateBits"],
		);
		const [privateKey, publicKey] = await Promise.all([
			subtle.exportKey("pkcs8", keyPair.privateKey),
			subtle.exportKey("spki", keyPair.publicKey),
		]);
		return { privateKey, publicKey };
	},
	importPrivateKey: async (
		privateKey: ArrayBuffer | TypedArray,
		parameterSet: MLKEMParameterSet,
		extractable = false,
	): Promise<CryptoKey> => {
		return await getKEMSubtle().importKey(
			"pkcs8",
			toBufferSource(privateKey),
			{
				name: parameterSet,
			},
			extractable,
			["decapsulateBits"],
		);
	},
	importPublicKey: async (
		publicKey: ArrayBuffer | TypedArray,
		parameterSet: MLKEMParameterSet,
		extractable = false,
	): Promise<CryptoKey> => {
		return await getKEMSubtle().importKey(
			"spki",
			toBufferSource(publicKey),
			{
				name: parameterSet,
			},
			extractable,
			["encapsulateBits"],
		);
	},
	encapsulate: async (publicKey: CryptoKey) => {
		return await getKEMSubtle().encapsulateBits(
			{
				name: parameterSetOf(publicKey),
			},
			publicKey,
		);
	},
	decapsulate: async (
		privateKey: CryptoKey,
		ciphertext: ArrayBuffer | TypedArray,
	): Promise<ArrayBuffer> => {
		return await getKEMSubtle().decapsulateBits(
			{
				name: parameterSetOf(privateKey),
			},
			privateKey,
			toBufferSource(ciphertext),
		);
	},
	exportKey: async <E extends Exclude<ExportKeyFormat, "raw">>(
		key: CryptoKey,
		format: E,
	): Promise<E extends "jwk" ? JsonWebKey : ArrayBuffer> => {
		return (await getKEMSubtle().exportKey(format, key)) as E extends "jwk"
			? JsonWebKey
			: ArrayBuffer;
	},
};
