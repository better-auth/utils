import type {
	AKPJsonWebKey,
	MLKEMParameterSet,
	PQExportKeyFormat,
	PQPrivateKeyFormat,
	PQPublicKeyFormat,
} from "./type";
import { toBufferSource } from "./bytes";
import { getWebcryptoSubtle } from "./index";

export type {
	AKPJsonWebKey,
	MLKEMParameterSet,
	PQExportKeyFormat,
	PQPrivateKeyFormat,
	PQPublicKeyFormat,
};

// TypeScript's DOM types do not declare the modern KEM methods or formats yet.
type KEMUsage =
	| "encapsulateBits"
	| "decapsulateBits"
	| "encapsulateKey"
	| "decapsulateKey";

type SubtleCryptoConstructor = {
	supports?: (
		operation: string,
		algorithm: AlgorithmIdentifier,
		lengthOrAdditionalAlgorithm?: number | AlgorithmIdentifier | null,
	) => boolean;
};

type KEMSharedKeyAlgorithm =
	| AlgorithmIdentifier
	| AesDerivedKeyParams
	| HmacImportParams;

type KEMSubtle = Omit<SubtleCrypto, "importKey" | "exportKey"> & {
	generateKey(
		algorithm: AlgorithmIdentifier,
		extractable: boolean,
		keyUsages: KEMUsage[],
	): Promise<CryptoKeyPair>;
	importKey(
		format: "jwk",
		keyData: AKPJsonWebKey,
		algorithm: AlgorithmIdentifier,
		extractable: boolean,
		keyUsages: KEMUsage[],
	): Promise<CryptoKey>;
	importKey(
		format: "pkcs8" | "spki" | "raw-seed" | "raw-public",
		keyData: BufferSource,
		algorithm: AlgorithmIdentifier,
		extractable: boolean,
		keyUsages: KEMUsage[],
	): Promise<CryptoKey>;
	exportKey(format: "jwk", key: CryptoKey): Promise<AKPJsonWebKey>;
	exportKey(
		format: Exclude<PQExportKeyFormat, "jwk">,
		key: CryptoKey,
	): Promise<ArrayBuffer>;
	exportKey(
		format: PQExportKeyFormat,
		key: CryptoKey,
	): Promise<AKPJsonWebKey | ArrayBuffer>;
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
		encapsulationAlgorithm: AlgorithmIdentifier,
		encapsulationKey: CryptoKey,
		sharedKeyAlgorithm: KEMSharedKeyAlgorithm,
		extractable: boolean,
		keyUsages: KeyUsage[],
	): Promise<{ sharedKey: CryptoKey; ciphertext: ArrayBuffer }>;
	decapsulateKey(
		decapsulationAlgorithm: AlgorithmIdentifier,
		decapsulationKey: CryptoKey,
		ciphertext: BufferSource,
		sharedKeyAlgorithm: KEMSharedKeyAlgorithm,
		extractable: boolean,
		keyUsages: KeyUsage[],
	): Promise<CryptoKey>;
	getPublicKey?: (key: CryptoKey, keyUsages: KEMUsage[]) => Promise<CryptoKey>;
};

const parameterSets: Record<MLKEMParameterSet, true> = {
	"ML-KEM-768": true,
	"ML-KEM-1024": true,
};

function assertParameterSet(
	parameterSet: string,
): asserts parameterSet is MLKEMParameterSet {
	if (!Object.hasOwn(parameterSets, parameterSet)) {
		throw new TypeError(
			`Expected ML-KEM-768 or ML-KEM-1024, got ${parameterSet}`,
		);
	}
}

// Take the parameter set from the key, but never run another algorithm.
function parameterSetOf(key: CryptoKey): MLKEMParameterSet {
	const { name } = key.algorithm;
	if (!Object.hasOwn(parameterSets, name)) {
		throw new TypeError(
			`Expected an ML-KEM-768 or ML-KEM-1024 key, got ${name}`,
		);
	}
	return name as MLKEMParameterSet;
}

function getKEMSubtle(): KEMSubtle {
	const subtle = getWebcryptoSubtle() as unknown as KEMSubtle;
	if (
		typeof subtle.encapsulateBits !== "function" ||
		typeof subtle.decapsulateBits !== "function"
	) {
		throw new DOMException(
			"ML-KEM is not supported: crypto.subtle.encapsulateBits and decapsulateBits are not available in this runtime",
			"NotSupportedError",
		);
	}
	return subtle;
}

function resolveJwkParameterSet(
	jwk: AKPJsonWebKey,
	parameterSet?: MLKEMParameterSet,
): MLKEMParameterSet {
	if (jwk.kty !== "AKP") {
		throw new DOMException(
			`Expected an AKP JWK, got ${String(jwk.kty)}`,
			"DataError",
		);
	}
	if (parameterSet !== undefined) {
		assertParameterSet(parameterSet);
		if (jwk.alg !== undefined && jwk.alg !== parameterSet) {
			throw new DOMException(
				`Expected a ${parameterSet} JWK, got ${jwk.alg}`,
				"DataError",
			);
		}
		return parameterSet;
	}
	if (typeof jwk.alg !== "string") {
		throw new DOMException(
			"ML-KEM JWK must specify an alg parameter or pass parameterSet",
			"DataError",
		);
	}
	assertParameterSet(jwk.alg);
	return jwk.alg;
}

const generateCryptoKeyPair = async (
	parameterSet: MLKEMParameterSet = "ML-KEM-768",
	extractable = false,
): Promise<CryptoKeyPair> => {
	assertParameterSet(parameterSet);
	const subtle = getKEMSubtle();
	return await subtle.generateKey(
		{
			name: parameterSet,
		},
		extractable,
		["encapsulateBits", "decapsulateBits", "encapsulateKey", "decapsulateKey"],
	);
};

export const mlKem = {
	isSupported: async (
		parameterSet: MLKEMParameterSet = "ML-KEM-768",
	): Promise<boolean> => {
		if (!Object.hasOwn(parameterSets, parameterSet)) {
			return false;
		}
		let subtle: KEMSubtle;
		try {
			subtle = getKEMSubtle();
		} catch {
			return false;
		}
		const ctor = subtle.constructor as SubtleCryptoConstructor | undefined;
		if (typeof ctor?.supports === "function") {
			return (
				ctor.supports("generateKey", parameterSet) &&
				ctor.supports("encapsulateBits", parameterSet) &&
				ctor.supports("decapsulateBits", parameterSet)
			);
		}
		try {
			await subtle.generateKey({ name: parameterSet }, false, [
				"encapsulateBits",
				"decapsulateBits",
			]);
			return true;
		} catch {
			return false;
		}
	},
	generateCryptoKeyPair,
	generateKeyPair: async (parameterSet: MLKEMParameterSet = "ML-KEM-768") => {
		const subtle = getKEMSubtle();
		const keyPair = await generateCryptoKeyPair(parameterSet, true);
		const [privateKey, publicKey] = await Promise.all([
			subtle.exportKey("pkcs8", keyPair.privateKey),
			subtle.exportKey("spki", keyPair.publicKey),
		]);
		return { privateKey, publicKey };
	},
	importPrivateKey: async (
		privateKey: ArrayBuffer | ArrayBufferView,
		parameterSet: MLKEMParameterSet,
		extractable = false,
		format: PQPrivateKeyFormat = "pkcs8",
	): Promise<CryptoKey> => {
		assertParameterSet(parameterSet);
		return await getKEMSubtle().importKey(
			format,
			toBufferSource(privateKey),
			{
				name: parameterSet,
			},
			extractable,
			["decapsulateBits", "decapsulateKey"],
		);
	},
	importPublicKey: async (
		publicKey: ArrayBuffer | ArrayBufferView,
		parameterSet: MLKEMParameterSet,
		extractable = false,
		format: PQPublicKeyFormat = "spki",
	): Promise<CryptoKey> => {
		assertParameterSet(parameterSet);
		return await getKEMSubtle().importKey(
			format,
			toBufferSource(publicKey),
			{
				name: parameterSet,
			},
			extractable,
			["encapsulateBits", "encapsulateKey"],
		);
	},
	importJwk: async (
		jwk: AKPJsonWebKey,
		parameterSet?: MLKEMParameterSet,
		extractable = false,
	): Promise<CryptoKey> => {
		const resolvedParameterSet = resolveJwkParameterSet(jwk, parameterSet);
		const isPrivate = jwk.priv !== undefined;
		const defaultUsages: KEMUsage[] = isPrivate
			? ["decapsulateBits", "decapsulateKey"]
			: ["encapsulateBits", "encapsulateKey"];
		const matchedUsages = Array.isArray(jwk.key_ops)
			? defaultUsages.filter((usage) => jwk.key_ops?.includes(usage))
			: defaultUsages;
		return await getKEMSubtle().importKey(
			"jwk",
			jwk,
			{
				name: resolvedParameterSet,
			},
			extractable,
			matchedUsages.length > 0 ? matchedUsages : defaultUsages,
		);
	},
	getPublicKey: async (privateKey: CryptoKey): Promise<CryptoKey> => {
		parameterSetOf(privateKey);
		const subtle = getKEMSubtle();
		if (typeof subtle.getPublicKey !== "function") {
			throw new DOMException(
				"ML-KEM getPublicKey is not supported: crypto.subtle.getPublicKey is not available in this runtime",
				"NotSupportedError",
			);
		}
		return await subtle.getPublicKey(privateKey, [
			"encapsulateBits",
			"encapsulateKey",
		]);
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
		ciphertext: ArrayBuffer | ArrayBufferView,
	): Promise<ArrayBuffer> => {
		return await getKEMSubtle().decapsulateBits(
			{
				name: parameterSetOf(privateKey),
			},
			privateKey,
			toBufferSource(ciphertext),
		);
	},
	encapsulateKey: async (
		publicKey: CryptoKey,
		{
			sharedKeyAlgorithm = "HKDF",
			extractable = false,
			keyUsages = ["deriveKey"],
		}: {
			sharedKeyAlgorithm?: KEMSharedKeyAlgorithm;
			extractable?: boolean;
			keyUsages?: KeyUsage[];
		} = {},
	): Promise<{ sharedKey: CryptoKey; ciphertext: ArrayBuffer }> => {
		const subtle = getKEMSubtle();
		if (typeof subtle.encapsulateKey !== "function") {
			throw new DOMException(
				"ML-KEM encapsulateKey is not supported: crypto.subtle.encapsulateKey is not available in this runtime",
				"NotSupportedError",
			);
		}
		return await subtle.encapsulateKey(
			{
				name: parameterSetOf(publicKey),
			},
			publicKey,
			sharedKeyAlgorithm,
			extractable,
			keyUsages,
		);
	},
	decapsulateKey: async (
		privateKey: CryptoKey,
		ciphertext: ArrayBuffer | ArrayBufferView,
		{
			sharedKeyAlgorithm = "HKDF",
			extractable = false,
			keyUsages = ["deriveKey"],
		}: {
			sharedKeyAlgorithm?: KEMSharedKeyAlgorithm;
			extractable?: boolean;
			keyUsages?: KeyUsage[];
		} = {},
	): Promise<CryptoKey> => {
		const subtle = getKEMSubtle();
		if (typeof subtle.decapsulateKey !== "function") {
			throw new DOMException(
				"ML-KEM decapsulateKey is not supported: crypto.subtle.decapsulateKey is not available in this runtime",
				"NotSupportedError",
			);
		}
		return await subtle.decapsulateKey(
			{
				name: parameterSetOf(privateKey),
			},
			privateKey,
			toBufferSource(ciphertext),
			sharedKeyAlgorithm,
			extractable,
			keyUsages,
		);
	},
	exportKey: async <E extends PQExportKeyFormat>(
		key: CryptoKey,
		format: E,
	): Promise<E extends "jwk" ? AKPJsonWebKey : ArrayBuffer> => {
		parameterSetOf(key);
		return (await getKEMSubtle().exportKey(format, key)) as E extends "jwk"
			? AKPJsonWebKey
			: ArrayBuffer;
	},
};
