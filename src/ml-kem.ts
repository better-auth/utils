import type { ExportKeyFormat, MLKEMParameterSet, TypedArray } from "./type";
import { toBufferSource } from "./bytes";
import { getWebcryptoSubtle } from "./index";

// TypeScript's DOM types do not declare the KEM methods or key usages yet.
type KEMUsage =
	| "encapsulateBits"
	| "decapsulateBits"
	| "encapsulateKey"
	| "decapsulateKey";
type SharedKeyAlgorithm = Parameters<SubtleCrypto["importKey"]>[2];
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
	encapsulateKey(
		algorithm: AlgorithmIdentifier,
		encapsulationKey: CryptoKey,
		sharedKeyAlgorithm: SharedKeyAlgorithm,
		extractable: boolean,
		keyUsages: KeyUsage[],
	): Promise<{ sharedKey: CryptoKey; ciphertext: ArrayBuffer }>;
	decapsulateKey(
		algorithm: AlgorithmIdentifier,
		decapsulationKey: CryptoKey,
		ciphertext: BufferSource,
		sharedKeyAlgorithm: SharedKeyAlgorithm,
		extractable: boolean,
		keyUsages: KeyUsage[],
	): Promise<CryptoKey>;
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

// Never run another algorithm, whether the name comes from the caller or a key.
function checkParameterSet(name: string) {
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
				name: checkParameterSet(parameterSet),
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
				name: checkParameterSet(parameterSet),
			},
			extractable,
			["decapsulateBits", "decapsulateKey"],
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
				name: checkParameterSet(parameterSet),
			},
			extractable,
			["encapsulateBits", "encapsulateKey"],
		);
	},
	encapsulate: async (publicKey: CryptoKey) => {
		return await getKEMSubtle().encapsulateBits(
			{
				name: checkParameterSet(publicKey.algorithm.name),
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
				name: checkParameterSet(privateKey.algorithm.name),
			},
			privateKey,
			toBufferSource(ciphertext),
		);
	},
	encapsulateKey: async (
		publicKey: CryptoKey,
		sharedKeyAlgorithm: SharedKeyAlgorithm,
		usages: KeyUsage[],
	) => {
		return await getKEMSubtle().encapsulateKey(
			{
				name: checkParameterSet(publicKey.algorithm.name),
			},
			publicKey,
			sharedKeyAlgorithm,
			false,
			usages,
		);
	},
	decapsulateKey: async (
		privateKey: CryptoKey,
		ciphertext: ArrayBuffer | TypedArray,
		sharedKeyAlgorithm: SharedKeyAlgorithm,
		usages: KeyUsage[],
	): Promise<CryptoKey> => {
		return await getKEMSubtle().decapsulateKey(
			{
				name: checkParameterSet(privateKey.algorithm.name),
			},
			privateKey,
			toBufferSource(ciphertext),
			sharedKeyAlgorithm,
			false,
			usages,
		);
	},
	exportKey: async <E extends Exclude<ExportKeyFormat, "raw">>(
		key: CryptoKey,
		format: E,
	): Promise<E extends "jwk" ? JsonWebKey : ArrayBuffer> => {
		checkParameterSet(key.algorithm.name);
		return (await getKEMSubtle().exportKey(format, key)) as E extends "jwk"
			? JsonWebKey
			: ArrayBuffer;
	},
};
