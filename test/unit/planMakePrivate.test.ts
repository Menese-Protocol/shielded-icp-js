// What making ICP private costs, before anything is sent: two ICP ledger fees per deposit, and on an
// account's first deposit a second note of 1 e8s (a balance in one note could not move).
import { describe, expect, it } from 'vitest';
import { planMakePrivate } from '../../src/plan.js';

const FEE = 10_000n;

describe('planMakePrivate', () => {
	it('first deposit: two deposits (the amount and the 1 e8s note), four ledger fees', () => {
		const p = planMakePrivate({ amountE8s: 100_000_000n, noteCount: 0, publicE8s: 200_000_000n, ledgerFeeE8s: FEE });
		expect(p.possible).toBe(true);
		expect(p.publicFeesE8s).toBe(4n * FEE);
		expect(p.privateFeesE8s).toBe(0n);
		expect(p.steps).toEqual([{ kind: 'main' }, { kind: 'topUp', valueE8s: 1n }]);
	});
	it('later deposits: one deposit, two ledger fees', () => {
		const p = planMakePrivate({ amountE8s: 100_000_000n, noteCount: 2, publicE8s: 200_000_000n, ledgerFeeE8s: FEE });
		expect(p.publicFeesE8s).toBe(2n * FEE);
		expect(p.steps).toEqual([{ kind: 'main' }]);
	});
	it('exactly enough ICP is enough; one e8s less is refused', () => {
		const need = 100_000_000n + 1n + 4n * FEE;
		expect(planMakePrivate({ amountE8s: 100_000_000n, noteCount: 0, publicE8s: need, ledgerFeeE8s: FEE }).possible).toBe(true);
		const short = planMakePrivate({ amountE8s: 100_000_000n, noteCount: 0, publicE8s: need - 1n, ledgerFeeE8s: FEE });
		expect(short.possible).toBe(false);
		expect(short.reason).toMatch(/Not enough ICP/);
	});
	it('refuses no amount', () => {
		expect(planMakePrivate({ amountE8s: 0n, noteCount: 3, publicE8s: 10n ** 9n, ledgerFeeE8s: FEE }).reason).toBe('Enter an amount.');
	});
});
