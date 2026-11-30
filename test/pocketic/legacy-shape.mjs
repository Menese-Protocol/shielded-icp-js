// The acceptance harness drives this package and the released privacy SDK (the control) through one set of
// calls: the SDK's positional ones. This maps each of them onto the package's object-parameter API, one
// call to one call, with nothing added, so the harness checks the package exactly as it checks the SDK.
//
//   engine.makePrivate(amount, onProgress)                 → makePrivate({ amountE8s, onProgress })
//   engine.quote(kind, amount, recipient)                  → quote({ kind, amountE8s, to })
//   engine.sendPrivately(to, amount, onProgress, options)  → sendPrivately({ to, amountE8s, onProgress, orderId })
//   engine.claim(id, onProgress) / takeBack(id, onProgress)→ claim / takeBack({ paymentId, onProgress })
//   engine.moveOut(amount, onProgress)                     → moveOut({ amountE8s, onProgress })
//   engine.receipt(reference)                              → receipt({ reference })
//   engine.sync(onScan)                                    → sync({ onScan })
//   createNodeEngine(network, identity, options)           → createNodeEngine({ network, identity, ...options })
//   checkReceipt(receipt, network, options)                → checkReceipt({ receipt, network, ...options })
// Every other property (open, enable, close, moveOutFee, snapshot, fees, onPayment, keysCached, logStart) is the
// engine's own.

const MAPPED = {
	makePrivate: (e) => (amountE8s, onProgress) => e.makePrivate({ amountE8s, onProgress }),
	quote: (e) => (kind, amountE8s, to) => e.quote({ kind, amountE8s, to }),
	sendPrivately: (e) => (to, amountE8s, onProgress, options = {}) =>
		e.sendPrivately({ to, amountE8s, onProgress, orderId: options.orderId }),
	claim: (e) => (paymentId, onProgress) => e.claim({ paymentId, onProgress }),
	takeBack: (e) => (paymentId, onProgress) => e.takeBack({ paymentId, onProgress }),
	moveOut: (e) => (amountE8s, onProgress) => e.moveOut({ amountE8s, onProgress }),
	receipt: (e) => (reference) => e.receipt({ reference }),
	sync: (e) => (onScan) => e.sync({ onScan })
};

// TRACE=1: each mapped call's start and end, and every progress step, on stderr (diagnosis only).
const TRACE = process.env.TRACE === '1';
let traceId = 0;
const traced = (name, f) =>
	TRACE
		? async (...args) => {
				const id = ++traceId;
				const t0 = Date.now();
				const wrap = args.map((a) =>
					typeof a === 'function' ? (p) => (console.error(`  [trace ${id}] ${name} step ${p.step} ${p.fraction.toFixed(2)}`), a(p)) : a
				);
				console.error(`  [trace ${id}] ${name} start`);
				try {
					return await f(...wrap);
				} finally {
					console.error(`  [trace ${id}] ${name} end ${Date.now() - t0} ms`);
				}
			}
		: f;

const legacyEngine = (engine) =>
	new Proxy(engine, {
		get: (target, prop, receiver) => {
			if (typeof prop === 'string' && prop in MAPPED) return traced(prop, MAPPED[prop](target));
			if (TRACE && prop === 'open') return traced('open', () => target.open());
			const v = Reflect.get(target, prop, receiver);
			return typeof v === 'function' ? v.bind(target) : v;
		},
		set: (target, prop, value) => Reflect.set(target, prop, value)
	});

export const legacyShape = (node) => ({
	createNodeEngine: (network, identity, options = {}) =>
		legacyEngine(node.createNodeEngine({ network, identity, ...options })),
	checkReceipt: (receipt, network, options = {}) => node.checkReceipt({ receipt, network, ...options }),
	verifyReceipt: (receipt, network, options = {}) => node.verifyReceipt({ receipt, network, ...options })
});
