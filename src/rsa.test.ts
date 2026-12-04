import { describe, expect, it } from "vitest";
import { base64Url } from "./base64";
import { rsa } from "./rsa";

const message = "Message to sign";
const encryptionKeys = await rsa.generateKeyPair();
const signingKeys = await rsa.generateSigningKeyPair();

const modulusBits = async (key: CryptoKey) => {
	const { n = "" } = await rsa.exportKey(key, "jwk");
	return base64Url.decode(n).length * 8;
};

describe("rsa", () => {
	describe("generateKeyPair", () => {
		it("generates an RSA-OAEP key pair with a 2048-bit modulus and SHA-256 by default", async () => {
			const { publicKey, privateKey } = encryptionKeys;

			expect(publicKey.algorithm).toMatchObject({
				name: "RSA-OAEP",
				modulusLength: 2048,
				publicExponent: new Uint8Array([0x01, 0x00, 0x01]),
				hash: { name: "SHA-256" },
			});
			expect(publicKey.usages).toEqual(["encrypt"]);
			expect(privateKey.usages).toEqual(["decrypt"]);
			await expect(modulusBits(publicKey)).resolves.toBe(2048);
		});

		it.for([4096] as const)(
			"generates a %i-bit modulus",
			async (modulusLength) => {
				const { publicKey } = await rsa.generateKeyPair(
					modulusLength,
					"SHA-512",
				);

				expect(publicKey.algorithm).toMatchObject({
					modulusLength,
					hash: { name: "SHA-512" },
				});
				await expect(modulusBits(publicKey)).resolves.toBe(modulusLength);
			},
		);
	});

	describe("generateSigningKeyPair", () => {
		it("generates an RSA-PSS key pair with a 2048-bit modulus and SHA-256 by default", async () => {
			const { publicKey, privateKey } = signingKeys;

			expect(publicKey.algorithm).toMatchObject({
				name: "RSA-PSS",
				modulusLength: 2048,
				hash: { name: "SHA-256" },
			});
			expect(publicKey.usages).toEqual(["verify"]);
			expect(privateKey.usages).toEqual(["sign"]);
			await expect(modulusBits(publicKey)).resolves.toBe(2048);
		});
	});

	describe("exportKey", () => {
		it("exports the same key as jwk, spki and pkcs8", async () => {
			const { publicKey, privateKey } = encryptionKeys;
			const algorithm = { name: "RSA-OAEP", hash: "SHA-256" };
			const jwk = await rsa.exportKey(publicKey, "jwk");
			const spki = await rsa.exportKey(publicKey, "spki");
			const pkcs8 = await rsa.exportKey(privateKey, "pkcs8");
			const fromSpki = await crypto.subtle.importKey(
				"spki",
				spki,
				algorithm,
				true,
				["encrypt"],
			);
			const fromPkcs8 = await crypto.subtle.importKey(
				"pkcs8",
				pkcs8,
				algorithm,
				true,
				["decrypt"],
			);

			expect(jwk).toMatchObject({
				kty: "RSA",
				alg: "RSA-OAEP-256",
				e: "AQAB",
			});
			await expect(rsa.exportKey(fromSpki, "jwk")).resolves.toMatchObject({
				n: jwk.n,
			});
			await expect(rsa.exportKey(fromPkcs8, "jwk")).resolves.toMatchObject({
				n: jwk.n,
			});
		});
	});

	describe("importKey", () => {
		it("imports a public jwk for encrypt by default", async () => {
			const key = await rsa.importKey(
				await rsa.exportKey(encryptionKeys.publicKey, "jwk"),
			);

			expect(key.algorithm.name).toBe("RSA-OAEP");
			expect(key.usages).toEqual(["encrypt"]);
		});

		it("imports jwks that encrypt and decrypt", async () => {
			const publicKey = await rsa.importKey(
				await rsa.exportKey(encryptionKeys.publicKey, "jwk"),
				"encrypt",
			);
			const privateKey = await rsa.importKey(
				await rsa.exportKey(encryptionKeys.privateKey, "jwk"),
				"decrypt",
			);
			const encrypted = await rsa.encrypt(publicKey, "Sensitive data");
			const decrypted = await rsa.decrypt(privateKey, encrypted);

			expect(new TextDecoder().decode(decrypted)).toBe("Sensitive data");
		});

		it("imports jwks that sign and verify", async () => {
			const privateKey = await rsa.importKey(
				await rsa.exportKey(signingKeys.privateKey, "jwk"),
				"sign",
			);
			const publicKey = await rsa.importKey(
				await rsa.exportKey(signingKeys.publicKey, "jwk"),
				"verify",
			);
			const signature = await rsa.sign(privateKey, message);

			expect(privateKey.algorithm.name).toBe("RSA-PSS");
			await expect(
				rsa.verify(publicKey, { signature, data: message }),
			).resolves.toBe(true);
			await expect(
				rsa.verify(signingKeys.publicKey, { signature, data: message }),
			).resolves.toBe(true);
		});

		it("rejects an RSA-OAEP jwk for sign", async () => {
			const jwk = await rsa.exportKey(encryptionKeys.privateKey, "jwk");

			await expect(rsa.importKey(jwk, "sign")).rejects.toMatchObject({
				name: "DataError",
			});
		});
	});

	describe("encrypt and decrypt", () => {
		it.for([
			["a string", "Sensitive data"],
			["an ArrayBuffer", new TextEncoder().encode("Sensitive data").buffer],
			["a Uint8Array", new TextEncoder().encode("Sensitive data")],
		] as const)("round trips %s", async ([, data]) => {
			const encrypted = await rsa.encrypt(encryptionKeys.publicKey, data);
			const decrypted = await rsa.decrypt(
				encryptionKeys.privateKey,
				new Uint8Array(encrypted),
			);

			expect(encrypted.byteLength).toBe(256);
			expect(new TextDecoder().decode(decrypted)).toBe("Sensitive data");
		});

		it("rejects decryption with another private key", async () => {
			const { privateKey } = await rsa.generateKeyPair();
			const encrypted = await rsa.encrypt(
				encryptionKeys.publicKey,
				"Sensitive data",
			);

			await expect(rsa.decrypt(privateKey, encrypted)).rejects.toMatchObject({
				name: "OperationError",
			});
		});
	});

	describe("sign and verify", () => {
		it("verifies a signature over the signed data", async () => {
			const signature = await rsa.sign(signingKeys.privateKey, message);

			expect(signature.byteLength).toBe(256);
			await expect(
				rsa.verify(signingKeys.publicKey, { signature, data: message }),
			).resolves.toBe(true);
		});

		it("returns false for tampered data", async () => {
			const signature = await rsa.sign(signingKeys.privateKey, message);

			await expect(
				rsa.verify(signingKeys.publicKey, {
					signature,
					data: "Tampered message",
				}),
			).resolves.toBe(false);
		});

		it("returns false for a tampered signature", async () => {
			const signature = new Uint8Array(
				await rsa.sign(signingKeys.privateKey, message),
			);
			signature[0] ^= 1;

			await expect(
				rsa.verify(signingKeys.publicKey, { signature, data: message }),
			).resolves.toBe(false);
		});

		it("returns false for another key pair's public key", async () => {
			const { publicKey } = await rsa.generateSigningKeyPair();
			const signature = await rsa.sign(signingKeys.privateKey, message);

			await expect(
				rsa.verify(publicKey, { signature, data: message }),
			).resolves.toBe(false);
		});

		it("uses a 32-byte salt by default", async () => {
			const signature = await rsa.sign(signingKeys.privateKey, message);

			await expect(
				rsa.verify(signingKeys.publicKey, {
					signature,
					data: message,
					saltLength: 32,
				}),
			).resolves.toBe(true);
			await expect(
				rsa.verify(signingKeys.publicKey, {
					signature,
					data: message,
					saltLength: 0,
				}),
			).resolves.toBe(false);
		});

		it("rejects signing with an RSA-OAEP key", async () => {
			await expect(
				rsa.sign(encryptionKeys.privateKey, message),
			).rejects.toMatchObject({ name: "InvalidAccessError" });
		});
	});
});
