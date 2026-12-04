import type {
	AKPJsonWebKey,
	MLDSAParameterSet,
	PQExportKeyFormat,
	PQPrivateKeyFormat,
	PQPublicKeyFormat,
} from "./type";
import { toBufferSource } from "./bytes";
import { getWebcryptoSubtle } from "./index";

export type {
	AKPJsonWebKey,
	MLDSAParameterSet,
	PQExportKeyFormat,
	PQPrivateKeyFormat,
	PQPublicKeyFormat,
};

// TypeScript's DOM types do not declare the ML-DSA context member or modern formats yet.
type MLDSAParams = Algorithm & {
	context?: BufferSource;
};

type SubtleCryptoConstructor = {
	supports?: (
		operation: string,
		algorithm: AlgorithmIdentifier,
		lengthOrAdditionalAlgorithm?: number | AlgorithmIdentifier | null,
	) => boolean;
};

type MLDSASubtle = Omit<SubtleCrypto, "importKey" | "exportKey"> & {
	importKey(
		format: "jwk",
		keyData: AKPJsonWebKey,
		algorithm: AlgorithmIdentifier,
		extractable: boolean,
		keyUsages: KeyUsage[],
	): Promise<CryptoKey>;
	importKey(
		format: "pkcs8" | "spki" | "raw-seed" | "raw-public",
		keyData: BufferSource,
		algorithm: AlgorithmIdentifier,
		extractable: boolean,
		keyUsages: KeyUsage[],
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
	getPublicKey?: (key: CryptoKey, keyUsages: KeyUsage[]) => Promise<CryptoKey>;
};

const parameterSets: Record<MLDSAParameterSet, true> = {
	"ML-DSA-44": true,
	"ML-DSA-65": true,
	"ML-DSA-87": true,
};

function assertParameterSet(
	parameterSet: string,
): asserts parameterSet is MLDSAParameterSet {
	if (!Object.hasOwn(parameterSets, parameterSet)) {
		throw new TypeError(
			`Expected ML-DSA-44, ML-DSA-65, or ML-DSA-87, got ${parameterSet}`,
		);
	}
}

// Take the parameter set from the key, but never run another algorithm.
function parameterSetOf(key: CryptoKey): MLDSAParameterSet {
	const { name } = key.algorithm;
	if (!Object.hasOwn(parameterSets, name)) {
		throw new TypeError(`Expected an ML-DSA key, got ${name}`);
	}
	return name as MLDSAParameterSet;
}

function getMLDSASubtle(): MLDSASubtle {
	return getWebcryptoSubtle() as unknown as MLDSASubtle;
}

function toContext(context: ArrayBuffer | ArrayBufferView | string) {
	const bytes = toBufferSource(context);
	if (bytes.byteLength > 255) {
		throw new DOMException(
			`ML-DSA context must be at most 255 bytes, got ${bytes.byteLength}`,
			"OperationError",
		);
	}
	return bytes;
}

function toParams(
	key: CryptoKey,
	context?: ArrayBuffer | ArrayBufferView | string,
): MLDSAParams {
	const name = parameterSetOf(key);
	return context !== undefined
		? { name, context: toContext(context) }
		: { name };
}

function resolveJwkParameterSet(
	jwk: AKPJsonWebKey,
	parameterSet?: MLDSAParameterSet,
): MLDSAParameterSet {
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
			"ML-DSA JWK must specify an alg parameter or pass parameterSet",
			"DataError",
		);
	}
	assertParameterSet(jwk.alg);
	return jwk.alg;
}

const generateCryptoKeyPair = async (
	parameterSet: MLDSAParameterSet = "ML-DSA-65",
	extractable = false,
): Promise<CryptoKeyPair> => {
	assertParameterSet(parameterSet);
	return (await getMLDSASubtle().generateKey(
		{
			name: parameterSet,
		},
		extractable,
		["sign", "verify"],
	)) as CryptoKeyPair;
};

export const mlDsa = {
	isSupported: async (
		parameterSet: MLDSAParameterSet = "ML-DSA-65",
	): Promise<boolean> => {
		if (!Object.hasOwn(parameterSets, parameterSet)) {
			return false;
		}
		let subtle: MLDSASubtle;
		try {
			subtle = getMLDSASubtle();
		} catch {
			return false;
		}
		const ctor = subtle.constructor as SubtleCryptoConstructor | undefined;
		if (typeof ctor?.supports === "function") {
			return (
				ctor.supports("generateKey", parameterSet) &&
				ctor.supports("sign", parameterSet) &&
				ctor.supports("verify", parameterSet)
			);
		}
		try {
			await subtle.generateKey({ name: parameterSet }, false, [
				"sign",
				"verify",
			]);
			return true;
		} catch {
			return false;
		}
	},
	generateCryptoKeyPair,
	generateKeyPair: async (parameterSet: MLDSAParameterSet = "ML-DSA-65") => {
		const subtle = getMLDSASubtle();
		const keyPair = await generateCryptoKeyPair(parameterSet, true);
		const [privateKey, publicKey] = await Promise.all([
			subtle.exportKey("pkcs8", keyPair.privateKey),
			subtle.exportKey("spki", keyPair.publicKey),
		]);
		return { privateKey, publicKey };
	},
	importPrivateKey: async (
		privateKey: ArrayBuffer | ArrayBufferView,
		parameterSet: MLDSAParameterSet,
		extractable = false,
		format: PQPrivateKeyFormat = "pkcs8",
	): Promise<CryptoKey> => {
		assertParameterSet(parameterSet);
		return await getMLDSASubtle().importKey(
			format,
			toBufferSource(privateKey),
			{
				name: parameterSet,
			},
			extractable,
			["sign"],
		);
	},
	importPublicKey: async (
		publicKey: ArrayBuffer | ArrayBufferView,
		parameterSet: MLDSAParameterSet,
		extractable = false,
		format: PQPublicKeyFormat = "spki",
	): Promise<CryptoKey> => {
		assertParameterSet(parameterSet);
		return await getMLDSASubtle().importKey(
			format,
			toBufferSource(publicKey),
			{
				name: parameterSet,
			},
			extractable,
			["verify"],
		);
	},
	importJwk: async (
		jwk: AKPJsonWebKey,
		parameterSet?: MLDSAParameterSet,
		extractable = false,
	): Promise<CryptoKey> => {
		const resolvedParameterSet = resolveJwkParameterSet(jwk, parameterSet);
		const isPrivate = jwk.priv !== undefined;
		return await getMLDSASubtle().importKey(
			"jwk",
			jwk,
			{
				name: resolvedParameterSet,
			},
			extractable,
			isPrivate ? ["sign"] : ["verify"],
		);
	},
	getPublicKey: async (privateKey: CryptoKey): Promise<CryptoKey> => {
		parameterSetOf(privateKey);
		const subtle = getMLDSASubtle();
		if (typeof subtle.getPublicKey !== "function") {
			throw new DOMException(
				"ML-DSA getPublicKey is not supported: crypto.subtle.getPublicKey is not available in this runtime",
				"NotSupportedError",
			);
		}
		return await subtle.getPublicKey(privateKey, ["verify"]);
	},
	// Pure ML-DSA. Without a context, Web Crypto uses the empty context.
	sign: async (
		privateKey: CryptoKey,
		data: ArrayBuffer | ArrayBufferView | string,
		{
			context,
		}: {
			context?: ArrayBuffer | ArrayBufferView | string;
		} = {},
	): Promise<ArrayBuffer> => {
		return await getMLDSASubtle().sign(
			toParams(privateKey, context),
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
			signature: ArrayBuffer | ArrayBufferView;
			data: ArrayBuffer | ArrayBufferView | string;
			context?: ArrayBuffer | ArrayBufferView | string;
		},
	): Promise<boolean> => {
		return await getMLDSASubtle().verify(
			toParams(publicKey, context),
			publicKey,
			toBufferSource(signature),
			toBufferSource(data),
		);
	},
	exportKey: async <E extends PQExportKeyFormat>(
		key: CryptoKey,
		format: E,
	): Promise<E extends "jwk" ? AKPJsonWebKey : ArrayBuffer> => {
		parameterSetOf(key);
		return (await getMLDSASubtle().exportKey(format, key)) as E extends "jwk"
			? AKPJsonWebKey
			: ArrayBuffer;
	},
};
