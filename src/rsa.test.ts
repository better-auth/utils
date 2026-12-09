import { describe, expect, it } from "vitest";
import { base64, base64Url } from "./base64";
import { rsa } from "./rsa";

const message = "Message to sign";
const encryptionKeys = await rsa.generateKeyPair();
const signingKeys = await rsa.generateSigningKeyPair();

// RFC 7520 section 3.4 public key and the section 4.2 PS384 example.
const rfc7520 = {
	publicKey: {
		kty: "RSA",
		kid: "bilbo.baggins@hobbiton.example",
		use: "sig",
		n: "n4EPtAOCc9AlkeQHPzHStgAbgs7bTZLwUBZdR8_KuKPEHLd4rHVTeT-O-XV2jRojdNhxJWTDvNd7nqQ0VEiZQHz_AJmSCpMaJMRBSFKrKb2wqVwGU_NsYOYL-QtiWN2lbzcEe6XC0dApr5ydQLrHqkHHig3RBordaZ6Aj-oBHqFEHYpPe7Tpe-OfVfHd1E6cS6M1FZcD1NNLYD5lFHpPI9bTwJlsde3uhGqC0ZCuEHg8lhzwOHrtIQbS0FVbb9k3-tVTU4fg_3L_vniUFAKwuCLqKnS2BYwdq_mzSnbLY7h_qixoR7jig3__kRhuaxwUkRz5iaiQkqgc5gHdrNP5zw",
		e: "AQAB",
	},
	signingInput:
		"eyJhbGciOiJQUzM4NCIsImtpZCI6ImJpbGJvLmJhZ2dpbnNAaG9iYml0b24uZXhhbXBsZSJ9.SXTigJlzIGEgZGFuZ2Vyb3VzIGJ1c2luZXNzLCBGcm9kbywgZ29pbmcgb3V0IHlvdXIgZG9vci4gWW91IHN0ZXAgb250byB0aGUgcm9hZCwgYW5kIGlmIHlvdSBkb24ndCBrZWVwIHlvdXIgZmVldCwgdGhlcmXigJlzIG5vIGtub3dpbmcgd2hlcmUgeW91IG1pZ2h0IGJlIHN3ZXB0IG9mZiB0by4",
	signature:
		"cu22eBqkYDKgIlTpzDXGvaFfz6WGoz7fUDcfT0kkOy42miAh2qyBzk1xEsnk2IpN6-tPid6VrklHkqsGqDqHCdP6O8TTB5dDDItllVo6_1OLPpcbUrhiUSMxbbXUvdvWXzg-UD8biiReQFlfz28zGWVsdiNAUf8ZnyPEgVFn442ZdNqiVJRmBqrYRXe8P_ijQ7p8Vdz0TTrxUeT3lm8d9shnr2lfJT8ImUjvAA2Xez2Mlp8cBE5awDzT0qI0n6uiP1aCN_2_jLAeQTlqRHtfa64QQSUmFAAjVKPbByi7xho0uTOcbH510a6GYmJUAfmWjwZ6oD4ifKo8DYM-X72Eaw",
};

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

		it.for([3072, 4096] as const)(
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

		/** @see https://www.rfc-editor.org/rfc/rfc7518#section-4.3 */
		it.for([1024, 2048.5])(
			"rejects a %s-bit modulus",
			async (modulusLength) => {
				await expect(
					// @ts-expect-error RSAModulusLength only allows 2048, 3072 and 4096.
					rsa.generateKeyPair(modulusLength),
				).rejects.toThrow(
					new TypeError(
						`RSA modulusLength must be an integer of at least 2048 bits, got ${modulusLength}`,
					),
				);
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

		it("generates a 3072-bit modulus", async () => {
			const { publicKey } = await rsa.generateSigningKeyPair(3072);

			expect(publicKey.algorithm).toMatchObject({ modulusLength: 3072 });
			await expect(modulusBits(publicKey)).resolves.toBe(3072);
		});

		/** @see https://www.rfc-editor.org/rfc/rfc7518#section-3.5 */
		it.for([1024, 2048.5])(
			"rejects a %s-bit modulus",
			async (modulusLength) => {
				await expect(
					// @ts-expect-error RSAModulusLength only allows 2048, 3072 and 4096.
					rsa.generateSigningKeyPair(modulusLength),
				).rejects.toThrow(
					new TypeError(
						`RSA modulusLength must be an integer of at least 2048 bits, got ${modulusLength}`,
					),
				);
			},
		);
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

		it("imports a jwk marked non-extractable", async () => {
			const jwk = await rsa.exportKey(signingKeys.publicKey, "jwk");
			const key = await rsa.importKey({ ...jwk, ext: false }, "verify");
			const signature = await rsa.sign(signingKeys.privateKey, message);

			expect(key.extractable).toBe(false);
			await expect(rsa.verify(key, { signature, data: message })).resolves.toBe(
				true,
			);
		});

		/**
		 * @see https://www.rfc-editor.org/rfc/rfc7518#section-3.5
		 * @see https://www.rfc-editor.org/rfc/rfc7518#section-4.3
		 */
		it.for([
			["encrypt", "RSA-OAEP", "publicKey"],
			["decrypt", "RSA-OAEP", "privateKey"],
			["sign", "RSA-PSS", "privateKey"],
			["verify", "RSA-PSS", "publicKey"],
		] as const)(
			"rejects a 1024-bit jwk for %s",
			async ([usage, name, type]) => {
				const keyPair = await crypto.subtle.generateKey(
					{
						name,
						modulusLength: 1024,
						publicExponent: new Uint8Array([0x01, 0x00, 0x01]),
						hash: "SHA-256",
					},
					true,
					name === "RSA-OAEP" ? ["encrypt", "decrypt"] : ["sign", "verify"],
				);
				const jwk = await rsa.exportKey(keyPair[type], "jwk");

				await expect(rsa.importKey(jwk, usage)).rejects.toThrow(
					new TypeError(
						"RSA modulusLength must be an integer of at least 2048 bits, got 1024",
					),
				);
			},
		);

		it.for([
			["public", "verify"],
			["private", "sign"],
		] as const)(
			"imports a %s jwk as non-extractable by default",
			async ([type, usage]) => {
				const jwk = await rsa.exportKey(signingKeys[`${type}Key`], "jwk");
				const key = await rsa.importKey(jwk, usage);

				expect(jwk.ext).toBe(true);
				expect(key.extractable).toBe(false);
			},
		);

		it.for([
			["public", "verify"],
			["private", "sign"],
		] as const)(
			"round trips a %s jwk imported as extractable",
			async ([type, usage]) => {
				const jwk = await rsa.exportKey(signingKeys[`${type}Key`], "jwk");
				const key = await rsa.importKey(jwk, usage, "SHA-256", true);

				expect(key.extractable).toBe(true);
				await expect(rsa.exportKey(key, "jwk")).resolves.toEqual(jwk);
			},
		);

		/** @see https://w3c.github.io/webcrypto/#rsa-pss-operations-import-key */
		it("rejects importing a jwk marked non-extractable as extractable", async () => {
			const jwk = await rsa.exportKey(signingKeys.publicKey, "jwk");

			await expect(
				rsa.importKey({ ...jwk, ext: false }, "verify", "SHA-256", true),
			).rejects.toMatchObject({ name: "DataError" });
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

		/** @see https://www.rfc-editor.org/rfc/rfc7518#section-3.5 */
		it.for([
			["SHA-256", 32, 0],
			["SHA-384", 48, 32],
			["SHA-512", 64, 32],
		] as const)(
			"signs %s with a %i-byte salt by default",
			async ([hash, saltLength, otherSaltLength]) => {
				const { privateKey, publicKey } = await rsa.generateSigningKeyPair(
					2048,
					hash,
				);
				const signature = await rsa.sign(privateKey, message);

				await expect(
					rsa.verify(publicKey, { signature, data: message }),
				).resolves.toBe(true);
				await expect(
					rsa.verify(publicKey, { signature, data: message, saltLength }),
				).resolves.toBe(true);
				await expect(
					rsa.verify(publicKey, {
						signature,
						data: message,
						saltLength: otherSaltLength,
					}),
				).resolves.toBe(false);
			},
		);

		it("uses an explicit salt length as given", async () => {
			const { privateKey, publicKey } = await rsa.generateSigningKeyPair(
				2048,
				"SHA-384",
			);
			const signature = await rsa.sign(privateKey, message, 32);

			await expect(
				rsa.verify(publicKey, { signature, data: message, saltLength: 32 }),
			).resolves.toBe(true);
			await expect(
				rsa.verify(publicKey, { signature, data: message }),
			).resolves.toBe(false);
		});

		it("verifies PS384 with an explicit 48-byte salt", async () => {
			const rfcKey = await rsa.importKey(
				rfc7520.publicKey,
				"verify",
				"SHA-384",
			);
			const { privateKey, publicKey } = await rsa.generateSigningKeyPair(
				2048,
				"SHA-384",
			);
			const signature = await rsa.sign(privateKey, message, 48);

			await expect(
				rsa.verify(rfcKey, {
					signature: base64Url.decode(rfc7520.signature),
					data: rfc7520.signingInput,
					saltLength: 48,
				}),
			).resolves.toBe(true);
			await expect(
				rsa.verify(publicKey, { signature, data: message, saltLength: 48 }),
			).resolves.toBe(true);
		});

		/** @see https://www.rfc-editor.org/rfc/rfc7520#section-4.2 */
		it("verifies the RFC 7520 PS384 example with the default salt", async () => {
			const publicKey = await rsa.importKey(
				rfc7520.publicKey,
				"verify",
				"SHA-384",
			);

			await expect(
				rsa.verify(publicKey, {
					signature: base64Url.decode(rfc7520.signature),
					data: rfc7520.signingInput,
				}),
			).resolves.toBe(true);
		});

		/** @see https://w3c.github.io/webcrypto/#SubtleCrypto-method-verify */
		it("rejects a base64 string signature", async () => {
			const signature = base64.encode(
				await rsa.sign(signingKeys.privateKey, message),
			);

			await expect(
				// @ts-expect-error Signatures must be bytes.
				rsa.verify(signingKeys.publicKey, { signature, data: message }),
			).rejects.toThrow(
				new TypeError("Expected signature bytes, got a string"),
			);
		});

		it("rejects signing with an RSA-OAEP key", async () => {
			await expect(
				rsa.sign(encryptionKeys.privateKey, message),
			).rejects.toMatchObject({ name: "InvalidAccessError" });
		});
	});
});
