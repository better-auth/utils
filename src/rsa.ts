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

const keyPairGenerator =
	(
		name: (typeof algorithmByUsage)[keyof typeof algorithmByUsage],
		usages: KeyUsage[],
	) =>
	async (modulusLength: RSAModulusLength = 2048, hash: RSAHash = "SHA-256") => {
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
	) => {
		return await getWebcryptoSubtle().importKey(
			"jwk",
			key,
			{
				name: algorithmByUsage[usage],
				hash: { name: hash },
			},
			key.ext ?? true,
			[usage],
		);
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
		saltLength = 32,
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
			saltLength = 32,
		}: {
			signature: ArrayBuffer | ArrayBufferView | string;
			data: string | ArrayBuffer | ArrayBufferView | string;
			saltLength?: number;
		},
	) => {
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
