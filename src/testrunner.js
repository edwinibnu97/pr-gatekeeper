// Test runner — runs a repo's test command inside a scratch copy, with a
// hard timeout and a sanitized environment (no secrets, no API keys).
// It never runs arbitrary commands from PR content: the command is fixed by
// the operator (default `npm test`), never taken from a diff or comment.
import { spawn } from 'node:child_process';
import { config } from './config.js';

export function runTests({ cwd, command = 'npm test', timeoutMs = config.testTimeoutMs }) {
  return new Promise((resolve) => {
    const env = {
      PATH: process.env.PATH || '/usr/local/bin:/usr/bin:/bin',
      HOME: process.env.HOME || '/tmp',
      NODE_ENV: 'test',
      CI: 'true',
      // Deliberately NOT passing GITHUB_TOKEN / GEMINI_API_KEY / any secret.
    };
    const child = spawn('sh', ['-c', command], { cwd, env, timeout: timeoutMs });
    let out = '';
    let err = '';
    child.stdout.on('data', (d) => { out += d.toString(); });
    child.stderr.on('data', (d) => { err += d.toString(); });
    child.on('error', (e) => resolve({ passed: false, failed: 1, passed_count: 0, output: out, error: String(e), timedOut: false }));
    child.on('close', (code, signal) => {
      const combined = out + '\n' + err;
      // node --test prints "ℹ pass N" / "ℹ fail N" (older: "# pass N").
      const passM = combined.match(/(?:#|ℹ)\s*pass\s+(\d+)/);
      const failM = combined.match(/(?:#|ℹ)\s*fail\s+(\d+)/);
      // Zero tests run is a failure: a suite that runs nothing proves nothing.
      const ranAny = passM ? Number(passM[1]) > 0 : true;
      const passed = code === 0 && ranAny && (failM ? Number(failM[1]) === 0 : true);
      resolve({
        passed,
        failed: failM ? Number(failM[1]) : (code === 0 ? 0 : 1),
        passed_count: passM ? Number(passM[1]) : null,
        output: combined.slice(0, 4000),
        timedOut: signal === 'SIGTERM',
        exitCode: code,
      });
    });
  });
}
