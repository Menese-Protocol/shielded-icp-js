// A reference lookup reads the note log from referenceLogFrom(...) to the tip: from the start of the
// log page holding the earliest note of every envelope on the envelope pages it read.
import { describe, expect, it } from 'vitest';
import { referenceLogFrom } from '../../src/claims.js';
import { BLOCKS_PER_PAGE } from '../../src/config.js';

describe('referenceLogFrom', () => {
	it('starts at the log page of the earliest note on the envelope pages, whatever their order', () => {
		expect(referenceLogFrom([9_000, 7_300, 8_100])).toBe(
			Math.floor(7_300 / BLOCKS_PER_PAGE) * BLOCKS_PER_PAGE
		);
	});

	it('starts at that page even when the payment sits pages later (the range does not narrow it)', () => {
		const earliest = 2 * BLOCKS_PER_PAGE + 5;
		const payment = 6 * BLOCKS_PER_PAGE + 40;

		expect(referenceLogFrom([payment, earliest])).toBe(2 * BLOCKS_PER_PAGE);
	});

	it('never starts after the earliest note, so the range holds it and every later spend', () => {
		for (const position of [0, 1, BLOCKS_PER_PAGE - 1, BLOCKS_PER_PAGE, 10_007]) {
			const from = referenceLogFrom([position]);
			expect(from).toBeLessThanOrEqual(position);
			expect(from % BLOCKS_PER_PAGE).toBe(0);
		}
	});
});
