import { default as oisyConfig } from '@dfinity/eslint-config-oisy-wallet';
import { default as vitestConfig } from '@dfinity/eslint-config-oisy-wallet/vitest';

export default [
	...vitestConfig,
	...oisyConfig,
	{
		ignores: ['dist/**', 'src/wasm/**', 'src/declarations/**', 'claim-scan-wasm/**', 'test/fixtures/**']
	},
	{
		// The ported SDK tests and the acceptance harness keep their original shape (they are the oracle
		// the port is checked against), so only the production source is held to every rule.
		files: ['test/**/*', 'tools/**/*', 'vitest.config.ts', 'eslint.config.mjs'],
		rules: {
			'@typescript-eslint/no-explicit-any': 'off',
			'prefer-arrow/prefer-arrow-functions': 'off',
			'func-style': 'off',
			'import/no-relative-parent-imports': 'off',
			curly: 'off',
			'local-rules/prefer-object-params': 'off'
		}
	}
];
