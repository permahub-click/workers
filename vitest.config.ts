import { defineWorkersConfig } from '@cloudflare/vitest-pool-workers/config';
export default defineWorkersConfig({ test: { testTimeout: 20_000, include: ['test/**/*.test.ts'], poolOptions: { workers: { wrangler: { configPath: './wrangler.jsonc' }, miniflare: { compatibilityFlags: ['nodejs_compat'] } } } } });
