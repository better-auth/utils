import { getWebcryptoSubtle } from "./index";
import { toBufferSource } from "./bytes";

type ExportFormat = "jwk" | "spki" | "pkcs8";

const keyPairGenerator =
	(name: "RSA-OAEP" | "RSA-PSS", usages: KeyUsage[]) =>
	async (
		modulusLength: 2048 | 3072 | 4096 = 2048,
		hash: "SHA-256" | "SHA-384" | "SHA-512" = "SHA-256",
	) => {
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
		usage: "encrypt" | "decrypt" | "sign" | "verify" = "encrypt",
		hash: "SHA-256" | "SHA-384" | "SHA-512" = "SHA-256",
	) => {
		return await getWebcryptoSubtle().importKey(
			"jwk",
			key,
			{
				name: usage === "sign" || usage === "verify" ? "RSA-PSS" : "RSA-OAEP",
				hash: { name: hash },
			},
			true,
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
