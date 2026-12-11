import { scrypt, randomBytes, timingSafeEqual } from "node:crypto";

const config = {
	N: 16384,
	r: 16,
	p: 1,
	dkLen: 64,
};

function generateKey(password: string, salt: string): Promise<Buffer> {
	return new Promise((resolve, reject) => {
		scrypt(
			password.normalize("NFKC"),
			salt,
			config.dkLen,
			{
				N: config.N,
				r: config.r,
				p: config.p,
				maxmem: 128 * config.N * config.r * 2,
			},
			(err, key) => {
				if (err) reject(err);
				else resolve(key);
			},
		);
	});
}

export async function hashPassword(password: string): Promise<string> {
	const salt = randomBytes(16).toString("hex");
	const key = await generateKey(password, salt);
	return `${salt}:${key.toString("hex")}`;
}

export async function verifyPassword(
	hash: string,
	password: string,
): Promise<boolean> {
	const [salt, key, ...rest] = hash.split(":");
	if (!salt || !key || rest.length > 0) {
		throw new Error("Invalid password hash");
	}
	const targetKey = await generateKey(password, salt);
	const actual = new TextEncoder().encode(targetKey.toString("hex"));
	const expected = new TextEncoder().encode(key);
	if (actual.byteLength !== expected.byteLength) {
		return false;
	}
	return timingSafeEqual(actual, expected);
}
