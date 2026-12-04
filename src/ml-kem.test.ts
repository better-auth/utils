import { afterEach, describe, expect, it, vi } from "vitest";
import { hex } from "./hex";
import { mlKem } from "./ml-kem";

const supported = "encapsulateBits" in crypto.subtle;

// TypeScript's DOM types do not include the KEM key usages yet.
const kemUsages = [
	"encapsulateBits",
	"decapsulateBits",
] as string[] as KeyUsage[];
// KEM keys the module must refuse, where the runtime can create them.
const mlKem512 = (await crypto.subtle
	.generateKey("ML-KEM-512", false, kemUsages)
	.catch(() => null)) as CryptoKeyPair | null;
const hybridKEM = (await crypto.subtle
	.generateKey("MLKEM768-X25519", false, kemUsages)
	.catch(() => null)) as CryptoKeyPair | null;
const jwkSupported = supported
	? await crypto.subtle
			.generateKey("ML-KEM-768", true, kemUsages)
			.then((kp) =>
				crypto.subtle
					.exportKey("jwk", (kp as CryptoKeyPair).publicKey)
					.then(() => true),
			)
			.catch(() => false)
	: false;

// Known-answer vectors from the Web Platform Tests (WebCryptoAPI/modern-algos).
// privateKey is the seed-only PKCS#8 encoding of the published 64-byte seed.
const vectors = {
	"ML-KEM-768": {
		privateKey: hex.toBytes(
			"3054020100300b06096086480165030404020442804046973b12a054a89f47d5" +
				"3af583ad94676bbe8ac1046b071d666f55813b6898aaaacb5559d007ea681468" +
				"3b499d8be1a0f5bdf0527ad9dfa8669038fb33be26c5",
		),
		ciphertext: hex.toBytes(
			"1ad401a3c43e18a5808d49bcfa19132e0a3c0a551379169c0770376a12d2dd49" +
				"9efbc860e5067707de7be9b164185a4612dc88ef8cc755f253fe9081b9fb2582" +
				"7f2e316a09ae62ebf85d97454693fb220422eec6d3a1782184977fced1951ad0" +
				"a8b7eac897f4e8e3bb7d15fd3f78ed8d37ead1a54ebfa230af95f3326fbb0557" +
				"bc558a8b1950d9e5463a4d2ceaaa1f7a67f8d625c98640a89ed4eec2e63d34c0" +
				"6d7b31ffe83f861a3a7e50fe644b6bc72e78ceb773831d1d905f7a3408acb073" +
				"ac81bf40ed3766f283a5bc07d206a8264afdef771adce3878f8d1d346f9292d6" +
				"bbb8b9c6cb8e857ed0479852828935bb68aa0469828434062aa5ea49307a80f1" +
				"10ffc143ac8644e5aa3a74e5853986ce97a2e699add9cb7753a1983d08d253fd" +
				"5e25efc8d9f110e2bbf89b31957fe0d3cdf5b1f6256ff88d7aa4ecb6b5f91d66" +
				"20e2c861dc870a903834b4f1b608ac904043ea5c5c0a1f8ec44f91c51c9a2e5f" +
				"b879d7dbfb9f948c1917ca607ca103a1bfeaccfad2ef34a8799f39261304d677" +
				"2938b582a2ea948a2839ffb43dc315d0ae311f1e54294cb6dbc1efa904a666b0" +
				"a381c8b528d10a562641ead95293b74ecc78c2e64af98ba6388278b5091ef29f" +
				"8b506e7ea4e2b8591cca6145205efc91f9de7e2860d7e2893c888807be0b765a" +
				"12a8563ce04fcb99d68510312f774fcccd4c5d0f8764cfb9fffffd67b2dc3ff5" +
				"b4b47da0665409d3dc4ec4da3e36b991f9f3ea2cc01e347d69256ff7057b201f" +
				"3e04343b2bc81e67009ea659c120e0c606ed2aebe8a67196481ef3c5301bc173" +
				"a33c61ed931916d21a0e6d9ae73981dd3eb2a33b33a84ecebfbe42249f54a3d8" +
				"17038ec6c60e8998dc9ebd17b96887bd3c69c7b4547f402f24981f5293e0ce5e" +
				"7707aaf333b9bd982195afffab10a80d53a9ecca129579d5f5fddd6dc5245640" +
				"f83cf3bf9ae7f839455a14aeaffc2a177d7a5e93110f74f9ea27ed224df25868" +
				"1753683ae1755ae4a8d616fbae8cc686ea06a31b39df7a563735839aadc4ac05" +
				"f7f4b9edc6b173576fdcc7ce3072dced29dee8355966db7d25bb2f613ea6e32a" +
				"7c513cc2474b71b3db7d5f8a64c66f7cbeadf3417d7b7f60f27e23566adb11da" +
				"10c7049ce129fe55a65ad16f60dfecaa1faa0536c54f66a3a0e41e040010c28b" +
				"2ce6c5e5c9c093599b1bcb0ddd4d23ef4a6a49136a31d769ecd14ca4dd83e66d" +
				"90a93ac101948875b784a3940b024e3f8ce2d04542fe6714cbf00539f650005b" +
				"a58eba04377e3734bfe9ff99b6cabfa08743369e4847e3b15445251a94b64270" +
				"f618a596ce94e22c1f71e40fd19765498bc21c9a59ab7eb77caee81eafed0de8" +
				"d5424ee3ceff860eabb3b1381fa5287642ec50ea9ee9578a8b7abc00eb187b15" +
				"8c75669c175d50e300a4e00bae5a5333a75933938601183f8a69bf547d5be49b" +
				"7faea391bd2a4f5cab057642205b55437f99cc8114cc21ba9e9f16e8844cf9da" +
				"d53931409cf4ef6c6e65e77f21ee2b3e70927129a4b5d78044ea7031264bce6a",
		),
		sharedKey:
			"532e3b9af08e5f5528929b762fb6e4d30b2886f018f970784199f315e3f5cfc3",
	},
	"ML-KEM-1024": {
		privateKey: hex.toBytes(
			"3054020100300b060960864801650304040304428040d710a2bc4789368cf20a" +
				"f5feeedc8b9a8d0a88ebd770f91e9a441146526f6b0e711d945a8786bdce9f16" +
				"7ddc5da8c7ab96dc305d6a366319d5f8a6924f183959",
		),
		ciphertext: hex.toBytes(
			"d54df4d679314cfd6f3291cb644b9973145a788c98ef94e68e9f8d1f92eb8423" +
				"96849e6914d8cf53090257882f26b1fb4c07a2b6adeaf3bd568c5d3c5b54320d" +
				"950fa55980af8d96fd7d4965825b638842929f7b6acf5dfd3033f3f345af3132" +
				"80e0105faadd42715fff55550caa64368967f158ca3a7d00aeb4df1eccde240f" +
				"5b2110efe65f58e9b3ee54987e07eae195279afa373d7462a48d9c79b7c8a3f8" +
				"162d8430bd0d97bd901436297c123e41f74096065469d587b9e742773ffef913" +
				"46e351bb95b43b8c082a287b979891174e7186dc8cf2d64a07711f6e9f17cf02" +
				"addcc3b803fdc2e3eec9d391841f0b385e2d3e0908ab84188267ceddcfb69d2f" +
				"444f69008816458da4dad59a79e33783339ccceb5524a0227f114a2367dbcc5f" +
				"9785ef15665e921e877b2405876743eced6d76af9d4aa6a68033c2435158d7b0" +
				"106058ef9852a81a462bfb3cf8b16027e5e08250c12cb1e4130668173623356f" +
				"9793db05bd065ea36a61326ccaf53d2ec0a134dc1fc6c72a403d274630b73464" +
				"aaa16b46a71c82d8a027cb5005f22426c0b5314b04b708d7aca3f4b8538ec192" +
				"53f940b4b815af22ce82bdcd7da85a61ac187c92ef38c8c29900519164823747" +
				"eaa5f68bea24e87e623cb74dac2c7b57fa1f285316fd744b83800ef36636cdf5" +
				"29230dc69e7bb28bc5c648db1dbb6148ae0510999b48238c1050ee5ea0498627" +
				"4efea863de71f5528cefccd39e0e179b5749b72729013cbb1e85b96a134759d8" +
				"0bcab2a5e4eb93fd7eef26ae23ed1e07d59172a48d09aeeffafe12ad46d791bf" +
				"c6a713307dad2b8ed41487f289eb2ccab83612b0ec61c8dc3280ae899a4b57e2" +
				"e133b5db0d896ad418a5afef5dab36f87c64793239672d50a67b6ac16d6fcbac" +
				"5d3e711d487ccd0e4ac1c964aa5155cc3ba010b5783dcdd0ef10567e7cf19862" +
				"c00d71230241ef1329c5213d0983a58f565c12dd786d68d8bc31158de6cd0273" +
				"bdfd8e58f216489600575b9f3734cfde2a22c6f3301756285019c777f23eed8f" +
				"101109e9ffbd7565523b5c0fb49509e66a28915e26bfcefc755cc02dc8637f31" +
				"d359f0e2a7e8214c99d52f299f8c1f2cba34ff1e967458171a40e3c446f0fd2b" +
				"443a06039f30ace8a07ec9f1577db6f9524f1e705ed797e4a6f99feda605721e" +
				"bc688f1a72e0b267e9cc4f264f5a6c46da620a47f589ab0f80493e18e5c0559f" +
				"9718cc99b3b2a9b8dbfe0d9416ece262265e9318094a24f9c0103ccdcf77d7cd" +
				"00decd2201602b8f4986407021ee683e1a1e21587aff7052d30f76971e9c3486" +
				"a481df81b224c169565237464eeea0d0c6b2e93f35bde3d08736ce85b8ac48ec" +
				"f49da790ed8b26ff131e55a3817403f58503a228431655c28bb584323ed02bde" +
				"2f700c964e5951b71910dd190d71fc37a1fd1931e7a6525c231df5e069e02db1" +
				"76f2e0cff568339d050e7c767a4af85409b60f9a36ba25260157e432c4a5e657" +
				"18e474a2fdee8e954f35333cb0035f65c86559389e985f633d13a6193c6f8140" +
				"275a305cbe675996f683532fed0130b4ae130ceec7476ba0b79ef0c3606e0788" +
				"4947c18f3920a32a3b39f66ccda82c159b3718f266d90de831c901cc758cd0df" +
				"e4a4affb4de77aad1e8f9ddf5acf39cb6594b5009949e5bca50298d9ad8bc7ae" +
				"021c489b304d7be8fcde0e18bf4a817d79f7b512d62b30aff6d2bc31a2940d07" +
				"4e6f78c013c8220696cfd02ec83145e7b9802a97042c28e9e61957cafb7dc45d" +
				"2ba1297223db253ad5c17a71c7de34b67727bfffb6ea54247258550af963751a" +
				"e43e2a2409b63595e82390fc24c67182b574adc14cc7f6536428ad93ee47e91a" +
				"589a51963de73aee5b8b050e37da2c899b0a7b67e586c25efa76a23891ec12f9" +
				"35478c9970f7cee6acf92e3f457c35e633bf2acf087bd0ab5ac27a6df9fe097a" +
				"29e0cf3893dfe4da6b660ce28364a6fb7425789b74f705d8e139481b600616c9" +
				"c3a9c2add0f8862b44e4c14ed4268f8ed9a6a1efbbac2c9882badd148d14e009" +
				"d15044cc4e035992009a6036bad6a9ae75fd3659877cd347a45d99e99db21755" +
				"83ed3ceb2560a8fdcfa35c1509315d4c8fb0e4a0ac298113285629261dd9b2b3" +
				"8fee181cc957a1cb5824711a67b1dce40d99ca28f923b2f99f2b38309643b14c" +
				"014135021247b6e8d115b24bedf9bb206c7ee1f92aa62cb978c1b8db4f259a9c",
		),
		sharedKey:
			"2f521110a9e853867013cee34a38f107bea1c46890671608e4eca113ede9097e",
	},
} as const;

// FIPS 203 Table 3.
const ciphertextLength = {
	"ML-KEM-768": 1088,
	"ML-KEM-1024": 1568,
};
const rawPublicKeyLength = {
	"ML-KEM-768": 1184,
	"ML-KEM-1024": 1568,
};

function slicedView(bytes: Uint8Array) {
	const padded = new Uint8Array(bytes.byteLength + 6);
	padded.fill(0xaa);
	padded.set(bytes, 3);
	return padded.subarray(3, 3 + bytes.byteLength);
}

describe.runIf(supported)("mlKem", () => {
	it("reports runtime support accurately", async () => {
		expect(await mlKem.isSupported()).toBe(true);
		expect(await mlKem.isSupported("ML-KEM-768")).toBe(true);
		expect(await mlKem.isSupported("ML-KEM-1024")).toBe(true);
		expect(await mlKem.isSupported("ML-KEM-512" as any)).toBe(false);
	});

	it.each(["ML-KEM-768", "ML-KEM-1024"] as const)(
		"decapsulates a known ciphertext to the known shared key (%s)",
		async (parameterSet) => {
			const vector = vectors[parameterSet];
			const privateKey = await mlKem.importPrivateKey(
				vector.privateKey,
				parameterSet,
			);
			const sharedKey = await mlKem.decapsulate(privateKey, vector.ciphertext);
			expect(hex.encode(sharedKey)).toBe(vector.sharedKey);
		},
	);

	it.each(["ML-KEM-768", "ML-KEM-1024"] as const)(
		"round-trips a shared key through generated keys (%s)",
		async (parameterSet) => {
			const keyPair = await mlKem.generateKeyPair(parameterSet);
			const publicKey = await mlKem.importPublicKey(
				keyPair.publicKey,
				parameterSet,
			);
			const privateKey = await mlKem.importPrivateKey(
				keyPair.privateKey,
				parameterSet,
			);
			const { sharedKey, ciphertext } = await mlKem.encapsulate(publicKey);
			const decapsulated = await mlKem.decapsulate(privateKey, ciphertext);
			expect(sharedKey.byteLength).toBe(32);
			expect(ciphertext.byteLength).toBe(ciphertextLength[parameterSet]);
			expect(hex.encode(decapsulated)).toBe(hex.encode(sharedKey));
		},
	);

	it("generates non-extractable in-memory CryptoKeyPair by default", async () => {
		const { privateKey, publicKey } = await mlKem.generateCryptoKeyPair();
		expect(privateKey.algorithm.name).toBe("ML-KEM-768");
		expect(privateKey.extractable).toBe(false);
		const { sharedKey, ciphertext } = await mlKem.encapsulate(publicKey);
		const decapsulated = await mlKem.decapsulate(privateKey, ciphertext);
		expect(hex.encode(decapsulated)).toBe(hex.encode(sharedKey));
		await expect(mlKem.exportKey(privateKey, "pkcs8")).rejects.toMatchObject({
			name: "InvalidAccessError",
		});
	});

	it("encapsulates and decapsulates directly to a non-extractable HKDF CryptoKey", async () => {
		const { privateKey, publicKey } = await mlKem.generateCryptoKeyPair();
		const spki = await mlKem.exportKey(publicKey, "spki");
		const { sharedKey: senderHkdf, ciphertext } =
			await mlKem.encapsulateKey(publicKey);
		const recipientHkdf = await mlKem.decapsulateKey(privateKey, ciphertext);

		expect(senderHkdf.algorithm.name).toBe("HKDF");
		expect(senderHkdf.extractable).toBe(false);
		expect(recipientHkdf.algorithm.name).toBe("HKDF");
		expect(recipientHkdf.extractable).toBe(false);

		const salt = new Uint8Array(ciphertext.byteLength + spki.byteLength);
		salt.set(new Uint8Array(ciphertext), 0);
		salt.set(new Uint8Array(spki), ciphertext.byteLength);
		const info = new TextEncoder().encode("better-auth-test ML-KEM-768");

		const encryptKey = await crypto.subtle.deriveKey(
			{ name: "HKDF", hash: "SHA-256", salt, info },
			senderHkdf,
			{ name: "AES-GCM", length: 256 },
			false,
			["encrypt"],
		);
		const decryptKey = await crypto.subtle.deriveKey(
			{ name: "HKDF", hash: "SHA-256", salt, info },
			recipientHkdf,
			{ name: "AES-GCM", length: 256 },
			false,
			["decrypt"],
		);

		const iv = crypto.getRandomValues(new Uint8Array(12));
		const encrypted = await crypto.subtle.encrypt(
			{ name: "AES-GCM", iv, additionalData: ciphertext },
			encryptKey,
			new TextEncoder().encode("post-quantum payload"),
		);
		const decrypted = await crypto.subtle.decrypt(
			{ name: "AES-GCM", iv, additionalData: ciphertext },
			decryptKey,
			encrypted,
		);
		expect(new TextDecoder().decode(decrypted)).toBe("post-quantum payload");
	});

	it("encapsulates and decapsulates directly to a custom AES-GCM key", async () => {
		const { privateKey, publicKey } =
			await mlKem.generateCryptoKeyPair("ML-KEM-1024");
		const { sharedKey: encKey, ciphertext } = await mlKem.encapsulateKey(
			publicKey,
			{
				sharedKeyAlgorithm: { name: "AES-GCM", length: 256 },
				keyUsages: ["encrypt"],
			},
		);
		const decKey = await mlKem.decapsulateKey(privateKey, ciphertext, {
			sharedKeyAlgorithm: { name: "AES-GCM", length: 256 },
			keyUsages: ["decrypt"],
		});
		const iv = crypto.getRandomValues(new Uint8Array(12));
		const encrypted = await crypto.subtle.encrypt(
			{ name: "AES-GCM", iv },
			encKey,
			new TextEncoder().encode("direct key"),
		);
		const decrypted = await crypto.subtle.decrypt(
			{ name: "AES-GCM", iv },
			decKey,
			encrypted,
		);
		expect(new TextDecoder().decode(decrypted)).toBe("direct key");
	});

	it("defaults to ML-KEM-768", async () => {
		const { publicKey } = await mlKem.generateKeyPair();
		const key = await mlKem.importPublicKey(publicKey, "ML-KEM-768");
		expect(key.algorithm.name).toBe("ML-KEM-768");
	});

	it.each(["ML-KEM-768", "ML-KEM-1024"] as const)(
		"exports and imports pkcs8, spki, raw-seed, and raw-public keys (%s)",
		async (parameterSet) => {
			const { privateKey, publicKey } = await mlKem.generateCryptoKeyPair(
				parameterSet,
				true,
			);
			const [pkcs8, spki, rawSeed, rawPublic] = await Promise.all([
				mlKem.exportKey(privateKey, "pkcs8"),
				mlKem.exportKey(publicKey, "spki"),
				mlKem.exportKey(privateKey, "raw-seed"),
				mlKem.exportKey(publicKey, "raw-public"),
			]);
			expect(rawSeed.byteLength).toBe(64);
			expect(rawPublic.byteLength).toBe(rawPublicKeyLength[parameterSet]);

			const fromSeed = await mlKem.importPrivateKey(
				rawSeed,
				parameterSet,
				true,
				"raw-seed",
			);
			const fromRawPub = await mlKem.importPublicKey(
				rawPublic,
				parameterSet,
				true,
				"raw-public",
			);
			expect(hex.encode(await mlKem.exportKey(fromSeed, "pkcs8"))).toBe(
				hex.encode(pkcs8),
			);
			expect(hex.encode(await mlKem.exportKey(fromRawPub, "spki"))).toBe(
				hex.encode(spki),
			);

			const { sharedKey, ciphertext } = await mlKem.encapsulate(fromRawPub);
			const decapsulated = await mlKem.decapsulate(fromSeed, ciphertext);
			expect(hex.encode(decapsulated)).toBe(hex.encode(sharedKey));
		},
	);

	it("derives the public key from a non-extractable private key via getPublicKey", async () => {
		const { privateKey, publicKey } = await mlKem.generateCryptoKeyPair(
			"ML-KEM-768",
			false,
		);
		const derivedPublicKey = await mlKem.getPublicKey(privateKey);
		expect(derivedPublicKey.type).toBe("public");
		expect(hex.encode(await mlKem.exportKey(derivedPublicKey, "spki"))).toBe(
			hex.encode(await mlKem.exportKey(publicKey, "spki")),
		);
		const { sharedKey, ciphertext } = await mlKem.encapsulate(derivedPublicKey);
		expect(hex.encode(await mlKem.decapsulate(privateKey, ciphertext))).toBe(
			hex.encode(sharedKey),
		);
	});

	it.runIf(jwkSupported)(
		"exports and imports public and private AKP JWKs (including subset key_ops)",
		async () => {
			const { privateKey, publicKey } = await mlKem.generateCryptoKeyPair(
				"ML-KEM-768",
				true,
			);
			const publicJwk = await mlKem.exportKey(publicKey, "jwk");
			const privateJwk = await mlKem.exportKey(privateKey, "jwk");
			expect(publicJwk).toMatchObject({ kty: "AKP", alg: "ML-KEM-768" });
			expect(typeof publicJwk.pub).toBe("string");
			expect(typeof privateJwk.priv).toBe("string");

			const importedPub = await mlKem.importJwk(publicJwk);
			const importedPriv = await mlKem.importJwk(privateJwk, "ML-KEM-768");
			const { sharedKey, ciphertext } = await mlKem.encapsulate(importedPub);
			expect(
				hex.encode(await mlKem.decapsulate(importedPriv, ciphertext)),
			).toBe(hex.encode(sharedKey));

			// JWK restricted to encapsulateBits only still imports cleanly.
			const bitsOnlyPub = await mlKem.importJwk({
				...publicJwk,
				key_ops: ["encapsulateBits"],
			});
			const bitsRes = await mlKem.encapsulate(bitsOnlyPub);
			expect(
				hex.encode(await mlKem.decapsulate(importedPriv, bitsRes.ciphertext)),
			).toBe(hex.encode(bitsRes.sharedKey));
		},
	);

	it("rejects invalid or disallowed JWKs", async () => {
		await expect(
			mlKem.importJwk({ kty: "OKP", alg: "ML-KEM-768", pub: "AAAA" }),
		).rejects.toMatchObject({ name: "DataError" });
		await expect(
			mlKem.importJwk({ kty: "AKP", pub: "AAAA" }),
		).rejects.toMatchObject({ name: "DataError" });
		await expect(
			mlKem.importJwk({ kty: "AKP", alg: "ML-KEM-512", pub: "AAAA" }),
		).rejects.toThrow("Expected ML-KEM-768 or ML-KEM-1024, got ML-KEM-512");
		await expect(
			mlKem.importJwk(
				{ kty: "AKP", alg: "ML-KEM-768", pub: "AAAA" },
				"ML-KEM-1024",
			),
		).rejects.toMatchObject({ name: "DataError" });
	});

	it("accepts sub-sliced Uint8Array views and DataView inputs", async () => {
		const vector = vectors["ML-KEM-768"];
		const privateKey = await mlKem.importPrivateKey(
			slicedView(vector.privateKey),
			"ML-KEM-768",
		);
		const sharedKeyFromSlice = await mlKem.decapsulate(
			privateKey,
			slicedView(vector.ciphertext),
		);
		expect(hex.encode(sharedKeyFromSlice)).toBe(vector.sharedKey);

		const ctSlice = slicedView(vector.ciphertext);
		const sharedKeyFromDataView = await mlKem.decapsulate(
			privateKey,
			new DataView(ctSlice.buffer, ctSlice.byteOffset, ctSlice.byteLength),
		);
		expect(hex.encode(sharedKeyFromDataView)).toBe(vector.sharedKey);
	});

	it("returns a different shared key for a modified ciphertext", async () => {
		const vector = vectors["ML-KEM-768"];
		const privateKey = await mlKem.importPrivateKey(
			vector.privateKey,
			"ML-KEM-768",
		);
		const ciphertext = vector.ciphertext.slice();
		ciphertext[0] ^= 1;
		const sharedKey = await mlKem.decapsulate(privateKey, ciphertext);
		expect(hex.encode(sharedKey)).not.toBe(vector.sharedKey);
	});

	it("rejects a ciphertext of the wrong length", async () => {
		const privateKey = await mlKem.importPrivateKey(
			vectors["ML-KEM-768"].privateKey,
			"ML-KEM-768",
		);
		await expect(
			mlKem.decapsulate(privateKey, new Uint8Array(10)),
		).rejects.toMatchObject({ name: "OperationError" });
	});

	it("rejects wrong key types for encapsulate, decapsulate, and getPublicKey", async () => {
		const { privateKey, publicKey } = await mlKem.generateCryptoKeyPair();
		const { ciphertext } = await mlKem.encapsulate(publicKey);
		await expect(mlKem.encapsulate(privateKey)).rejects.toMatchObject({
			name: "InvalidAccessError",
		});
		await expect(
			mlKem.decapsulate(publicKey, ciphertext),
		).rejects.toMatchObject({ name: "InvalidAccessError" });
		await expect(mlKem.getPublicKey(publicKey)).rejects.toMatchObject({
			name: "InvalidAccessError",
		});
	});

	it("rejects keys encoded for another parameter set", async () => {
		const { publicKey } = await mlKem.generateKeyPair("ML-KEM-768");
		await expect(
			mlKem.importPrivateKey(vectors["ML-KEM-768"].privateKey, "ML-KEM-1024"),
		).rejects.toMatchObject({ name: "DataError" });
		await expect(
			mlKem.importPublicKey(publicKey, "ML-KEM-1024"),
		).rejects.toMatchObject({ name: "DataError" });
	});

	it("rejects unsupported parameter sets at runtime", async () => {
		await expect(mlKem.generateKeyPair("ML-KEM-512" as any)).rejects.toThrow(
			"Expected ML-KEM-768 or ML-KEM-1024, got ML-KEM-512",
		);
		await expect(
			mlKem.generateCryptoKeyPair("MLKEM768-X25519" as any),
		).rejects.toThrow(
			"Expected ML-KEM-768 or ML-KEM-1024, got MLKEM768-X25519",
		);
		await expect(
			mlKem.importPrivateKey(
				vectors["ML-KEM-768"].privateKey,
				"ML-KEM-512" as any,
			),
		).rejects.toThrow("Expected ML-KEM-768 or ML-KEM-1024, got ML-KEM-512");
		await expect(
			mlKem.importPublicKey(new Uint8Array(1206), "ML-KEM-512" as any),
		).rejects.toThrow("Expected ML-KEM-768 or ML-KEM-1024, got ML-KEM-512");
	});

	it("rejects a key of another algorithm across all key operations", async () => {
		const ecdh = await crypto.subtle.generateKey(
			{ name: "ECDH", namedCurve: "P-256" },
			true,
			["deriveBits"],
		);
		const msg = "Expected an ML-KEM-768 or ML-KEM-1024 key, got ECDH";
		await expect(mlKem.encapsulate(ecdh.publicKey)).rejects.toThrow(msg);
		await expect(mlKem.encapsulateKey(ecdh.publicKey)).rejects.toThrow(msg);
		await expect(
			mlKem.decapsulate(ecdh.privateKey, vectors["ML-KEM-768"].ciphertext),
		).rejects.toThrow(msg);
		await expect(
			mlKem.decapsulateKey(ecdh.privateKey, vectors["ML-KEM-768"].ciphertext),
		).rejects.toThrow(msg);
		await expect(mlKem.exportKey(ecdh.publicKey, "spki")).rejects.toThrow(msg);
		await expect(mlKem.getPublicKey(ecdh.privateKey)).rejects.toThrow(msg);
	});

	it.runIf(mlKem512)("rejects an ML-KEM-512 key", async () => {
		const msg = "Expected an ML-KEM-768 or ML-KEM-1024 key, got ML-KEM-512";
		await expect(mlKem.encapsulate(mlKem512!.publicKey)).rejects.toThrow(msg);
		await expect(
			mlKem.decapsulate(mlKem512!.privateKey, vectors["ML-KEM-768"].ciphertext),
		).rejects.toThrow(msg);
		await expect(mlKem.exportKey(mlKem512!.publicKey, "spki")).rejects.toThrow(
			msg,
		);
	});

	it.runIf(hybridKEM)("rejects a hybrid KEM key", async () => {
		const msg =
			"Expected an ML-KEM-768 or ML-KEM-1024 key, got MLKEM768-X25519";
		await expect(mlKem.encapsulate(hybridKEM!.publicKey)).rejects.toThrow(msg);
		await expect(
			mlKem.decapsulate(
				hybridKEM!.privateKey,
				vectors["ML-KEM-768"].ciphertext,
			),
		).rejects.toThrow(msg);
		await expect(mlKem.exportKey(hybridKEM!.publicKey, "spki")).rejects.toThrow(
			msg,
		);
	});
});

describe("mlKem without runtime support", () => {
	afterEach(() => {
		vi.unstubAllGlobals();
	});

	it("fails at the call with a NotSupportedError DOMException", async () => {
		vi.stubGlobal("crypto", { subtle: {} });
		const message =
			"ML-KEM is not supported: crypto.subtle.encapsulateBits and decapsulateBits are not available in this runtime";
		expect(await mlKem.isSupported()).toBe(false);
		await expect(mlKem.generateKeyPair()).rejects.toMatchObject({
			name: "NotSupportedError",
			message,
		});
		await expect(
			mlKem.importPublicKey(new Uint8Array(1206), "ML-KEM-768"),
		).rejects.toMatchObject({
			name: "NotSupportedError",
			message,
		});
	});

	it("fails when decapsulateBits is missing", async () => {
		vi.stubGlobal("crypto", { subtle: { encapsulateBits: () => {} } });
		expect(await mlKem.isSupported()).toBe(false);
		await expect(mlKem.generateKeyPair()).rejects.toMatchObject({
			name: "NotSupportedError",
		});
	});
});
