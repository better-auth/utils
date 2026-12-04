import { getWebcryptoSubtle } from "./index";
import { toBufferSource } from "./bytes";
import type { RSAHash, RSAModulusLength } from "./type";

type ExportFormat = "jwk" | "spki" | "pkcs8";

const algorithmByUsage = {
	encrypt: "RSA-OAEP",
	decrypt: "RSA-OAEP",
	sign: "RSA-PSS",
	verify: "RSA-PSS",
} as const;

const minModulusLength = 2048;

function checkModulusLength(modulusLength: number) {
	if (!Number.isInteger(modulusLength) || modulusLength < minModulusLength) {
		throw new TypeError(
			`RSA modulusLength must be an integer of at least ${minModulusLength} bits, got ${modulusLength}`,
		);
	}
}

const keyPairGenerator =
	(
		name: (typeof algorithmByUsage)[keyof typeof algorithmByUsage],
		usages: KeyUsage[],
	) =>
	async (modulusLength: RSAModulusLength = 2048, hash: RSAHash = "SHA-256") => {
		checkModulusLength(modulusLength);
		return await getWebcryptoSubtle().generateKey(
			{
				name,
				modulusLength,
				publicExponent: new Uint8Array([0x01, 0x00, 0x01]),
				hash: { name: hash },
			},
			true,
			usages,
		);
	};

const saltLengthByHash: Record<RSAHash, number> = {
	"SHA-256": 32,
	"SHA-384": 48,
	"SHA-512": 64,
};

const defaultSaltLength = (key: CryptoKey) => {
	const { hash } = key.algorithm as KeyAlgorithm & { hash: { name: RSAHash } };
	return saltLengthByHash[hash?.name] ?? 32;
};

export const rsa = {
	generateKeyPair: keyPairGenerator("RSA-OAEP", ["encrypt", "decrypt"]),
	generateSigningKeyPair: keyPairGenerator("RSA-PSS", ["sign", "verify"]),
	exportKey: async <E extends ExportFormat>(
		key: CryptoKey,
		format: E,
	): Promise<E extends "jwk" ? JsonWebKey : ArrayBuffer> => {
		return (await getWebcryptoSubtle().exportKey(
			format,
			key,
		)) as E extends "jwk" ? JsonWebKey : ArrayBuffer;
	},
	importKey: async (
		key: JsonWebKey,
		usage: keyof typeof algorithmByUsage = "encrypt",
		hash: RSAHash = "SHA-256",
		extractable = false,
	) => {
		const cryptoKey = await getWebcryptoSubtle().importKey(
			"jwk",
			key,
			{
				name: algorithmByUsage[usage],
				hash: { name: hash },
			},
			extractable,
			[usage],
		);
		checkModulusLength((cryptoKey.algorithm as RsaKeyAlgorithm).modulusLength);
		return cryptoKey;
	},
	encrypt: async (
		key: CryptoKey,
		data: string | ArrayBuffer | ArrayBufferView,
	) => {
		return await getWebcryptoSubtle().encrypt(
			{ name: "RSA-OAEP" },
			key,
			toBufferSource(data),
		);
	},
	decrypt: async (key: CryptoKey, data: ArrayBuffer | ArrayBufferView) => {
		return await getWebcryptoSubtle().decrypt(
			{ name: "RSA-OAEP" },
			key,
			toBufferSource(data),
		);
	},
	sign: async (
		key: CryptoKey,
		data: string | ArrayBuffer | ArrayBufferView,
		saltLength = defaultSaltLength(key),
	) => {
		return await getWebcryptoSubtle().sign(
			{
				name: "RSA-PSS",
				saltLength,
			},
			key,
			toBufferSource(data),
		);
	},
	verify: async (
		key: CryptoKey,
		{
			signature,
			data,
			saltLength = defaultSaltLength(key),
		}: {
			signature: ArrayBuffer | ArrayBufferView;
			data: string | ArrayBuffer | ArrayBufferView | string;
			saltLength?: number;
		},
	) => {
		if (typeof signature === "string") {
			throw new TypeError("Expected signature bytes, got a string");
		}
		return await getWebcryptoSubtle().verify(
			{
				name: "RSA-PSS",
				saltLength,
			},
			key,
			toBufferSource(signature),
			toBufferSource(data),
		);
	},
};
