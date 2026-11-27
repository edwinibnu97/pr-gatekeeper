// Configuration — everything from env, with safe defaults.
// No secret is ever read from anywhere except process.env.
import { readFileSync, existsSync } from 'node:fs';
import { join, dirname } from 'node:path';
import { fileURLToPath } from 'node:url';

const ROOT = join(dirname(fileURLToPath(import.meta.url)), '..');

function loadDotEnv() {
  const p = join(ROOT, '.env');
  if (!existsSync(p)) return;
  for (const line of readFileSync(p, 'utf8').split('\n')) {
    const m = line.match(/^\s*([A-Z0-9_]+)\s*=\s*(.*)\s*$/);
    if (m && process.env[m[1]] === undefined) process.env[m[1]] = m[2].trim();
  }
}
loadDotEnv();

export const config = {
  root: ROOT,
  githubToken: process.env.GITHUB_TOKEN || '',
  geminiApiKey: process.env.GEMINI_API_KEY || '',
  geminiModel: process.env.GEMINI_MODEL || 'gemini-3-flash-preview',
  port: Number(process.env.PORT || 8787),
  dashboardToken: process.env.DASHBOARD_TOKEN || '',
  // Hard budgets — the policy engine enforces these; the LLM cannot change them.
  maxToolCalls: 20,
  maxMinutesPerRun: 10,
  maxLlmCalls: 3,
  maxFixFiles: 3,
  maxFixLines: 50,
  testTimeoutMs: 120_000,
};
