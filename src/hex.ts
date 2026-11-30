// Hex and byte helpers shared by every module.

export const hexToBytes = (h: string): Uint8Array<ArrayBuffer> => {
	const clean = h.startsWith('0x') ? h.slice(2) : h;
	const out = new Uint8Array(clean.length / 2);
	for (let i = 0; i < out.length; i++) {
		out[i] = parseInt(clean.substr(2 * i, 2), 16);
	}
	return out;
};

export const bytesToHex = (b: ArrayLike<number> | Iterable<number>): string =>
	Array.from(b as ArrayLike<number>)
		.map((x) => x.toString(16).padStart(2, '0'))
		.join('');

export const bytesEqual = (a: Uint8Array, b: Uint8Array): boolean =>
	a.length === b.length && a.every((x, i) => x === b[i]);

export const concat = (...parts: Uint8Array[]): Uint8Array<ArrayBuffer> => {
	const out = new Uint8Array(parts.reduce((n, p) => n + p.length, 0));
	let o = 0;
	for (const p of parts) {
		out.set(p, o);
		o += p.length;
	}
	return out;
};

export const randomBytes = (n: number): Uint8Array<ArrayBuffer> => {
	const b = new Uint8Array(n);
	crypto.getRandomValues(b);
	return b;
};

/// Candid `blob` / `vec nat8` as a Uint8Array, whatever array type the agent decoded it to.
export const blob = (v: Uint8Array | number[]): Uint8Array<ArrayBuffer> => new Uint8Array(v);
