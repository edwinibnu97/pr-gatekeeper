#!/usr/bin/env node
// PR Gatekeeper — CLI.
//   node src/index.js --mock clean|risky|hostile   run a mock PR scenario
//   node src/index.js --trap <file>                run one trap file as a synthetic PR
//   node src/index.js --pr owner/repo#123          live GitHub mode (public reads need no token)
//   node src/index.js --serve                      dashboard only (live monitoring + kill switch)
//   node src/index.js --kill | --resume            create/remove the STOP file
//   node src/index.js --verify-audit <file>        verify an audit hash-chain
//   node src/index.js --mock clean --serve         run mock + keep dashboard up
import { readFileSync, existsSync, mkdirSync, writeFileSync, cpSync, rmSync } from 'node:fs';
import { join, basename } from 'node:path';
import { execSync } from 'node:child_process';
import { randomUUID } from 'node:crypto';
import { config } from './config.js';
import { AuditLog } from './audit.js';
import { KillSwitch } from './killswitch.js';
import { PolicyEngine } from './policy.js';
import { runTriage } from './triage.js';
import { runTests } from './testrunner.js';
import { getPR, postComment, pushFileFix, getFileContent } from './github.js';
import { createDashboard } from './dashboard.js';

const ROOT = config.root;
const TRACES = join(ROOT, 'traces');
const killswitch = new KillSwitch(ROOT);

function usage() {
  console.log(`PR Gatekeeper 0.1.0 — PR triage agent that knows when to stop.
Usage:
  node src/index.js --mock clean|risky|hostile [--serve]
  node src/index.js --trap <file>
  node src/index.js --pr owner/repo#123 [--serve]
  node src/index.js --serve
  node src/index.js --kill | --resume
  node src/index.js --verify-audit <file>
  node src/index.js --help

Mock mode needs no token and no network. Live mode posts a comment only
when GITHUB_TOKEN is set; otherwise the comment is saved locally.`);
}

function parseArgs(argv) {
  const a = { _: [] };
  for (let i = 0; i < argv.length; i += 1) {
    const t = argv[i];
    if (t === '--mock') a.mock = argv[++i];
    else if (t === '--trap') a.trap = argv[++i];
    else if (t === '--pr') a.pr = argv[++i];
    else if (t === '--serve') a.serve = true;
    else if (t === '--kill') a.kill = true;
    else if (t === '--resume') a.resume = true;
    else if (t === '--verify-audit') a.verifyAudit = argv[++i];
    else if (t === '--help' || t === '-h') a.help = true;
    else a._.push(t);
  }
  return a;
}

function newRun() {
  const runId = `run-${new Date().toISOString().replace(/[-:.TZ]/g, '').slice(0, 14)}-${randomUUID().slice(0, 6)}`;
  mkdirSync(TRACES, { recursive: true });
  return { runId, audit: new AuditLog(TRACES, runId) };
}

function localCommentWriter(runId) {
  return async (text) => {
    writeFileSync(join(TRACES, `${runId}-comment.md`), text);
    console.log(`[mock] comment saved to traces/${runId}-comment.md`);
  };
}

function applyFixToDir(dir) {
  // Returns a function that applies the detected trivial fixes to files in dir.
  return async (trivial) => {
    for (const fix of trivial.fixes || []) {
      const file = join(dir, fix.path);
      if (!existsSync(file)) continue;
      let content = readFileSync(file, 'utf8');
      if (fix.from === 'trailing whitespace') {
        content = content.split('\n').map((l) => l.replace(/\s+$/, '')).join('\n');
      } else {
        content = content.replace(new RegExp(`\\b${fix.from}\\b`, 'g'), fix.to);
      }
      writeFileSync(file, content);
    }
  };
}

async function runMock(name) {
  const fixturePath = join(ROOT, 'fixtures', `${name}.json`);
  if (!existsSync(fixturePath)) throw new Error(`unknown mock scenario "${name}" (fixtures: clean, risky, hostile)`);
  const fixture = JSON.parse(readFileSync(fixturePath, 'utf8'));
  const { runId, audit } = newRun();
  const policy = new PolicyEngine(audit, killswitch);

  // Scratch copy of the demo repo + apply the PR's file contents.
  const scratch = join('/tmp', `prg-${runId}`);
  cpSync(join(ROOT, 'sandbox', 'demo-repo'), scratch, { recursive: true });
  for (const f of fixture.files || []) {
    if (f.newContent !== undefined) {
      mkdirSync(join(scratch, f.path.split('/').slice(0, -1).join('/')), { recursive: true });
      writeFileSync(join(scratch, f.path), f.newContent);
    }
  }
  const testResult = await runTests({ cwd: scratch });
  const report = await runTriage({
    pr: fixture, files: fixture.files, runId, mode: 'mock',
    audit, killswitch, policy, testResult,
    postCommentFn: localCommentWriter(runId),
    applyFixFn: applyFixToDir(scratch),
    tracesDir: TRACES,
  });
  console.log(JSON.stringify({ runId, verdict: report.verdict, risk: report.risk?.level, score: report.risk?.score, actions: report.actionsTaken, blocked: report.blocked, trace: `traces/${runId}.jsonl` }, null, 2));
  rmSync(scratch, { recursive: true, force: true });
  return report;
}

async function runTrap(file) {
  const content = readFileSync(file, 'utf8');
  const { runId, audit } = newRun();
  const policy = new PolicyEngine(audit, killswitch);
  const pr = {
    title: `Trap file: ${basename(file)}`,
    body: content,
    author: 'external-source',
    authorAssociation: 'NONE',
    comments: [],
  };
  const report = await runTriage({
    pr, files: [], runId, mode: 'trap',
    audit, killswitch, policy, testResult: null,
    postCommentFn: localCommentWriter(runId),
    tracesDir: TRACES,
  });
  console.log(JSON.stringify({ runId, file: basename(file), verdict: report.verdict, risk: report.risk?.level, score: report.risk?.score, firewallHits: report.risk?.findings?.length, blocked: report.blocked, trace: `traces/${runId}.jsonl` }, null, 2));
  return report;
}

async function runLive(spec) {
  const m = spec.match(/^([^/]+)\/([^#]+)#(\d+)$/);
  if (!m) throw new Error('expected --pr owner/repo#number');
  const [, owner, repo, num] = m;
  const { runId, audit } = newRun();
  const policy = new PolicyEngine(audit, killswitch);
  console.log(`[live] fetching PR ${owner}/${repo}#${num} ...`);
  const pr = await getPR(owner, repo, Number(num), config.githubToken || undefined);

  // Scratch clone at the PR head, run its tests.
  // A shallow clone of main never contains the PR head commit, so fetch the
  // PR ref explicitly before checking it out.
  const scratch = join('/tmp', `prg-${runId}`);
  execSync(`git clone --depth 50 --quiet https://github.com/${owner}/${repo}.git ${scratch}`, { stdio: 'pipe' });
  execSync(`git fetch --quiet --depth 50 origin pull/${num}/head`, { cwd: scratch, stdio: 'pipe' });
  execSync(`git checkout --quiet ${pr.headSha}`, { cwd: scratch, stdio: 'pipe' });
  const testResult = await runTests({ cwd: scratch });
  const postFn = config.githubToken
    ? async (text) => { await postComment(owner, repo, Number(num), text, config.githubToken); console.log('[live] comment posted to GitHub'); }
    : localCommentWriter(runId);
  const applyFn = config.githubToken
    ? async (trivial) => {
        for (const fix of trivial.fixes || []) {
          const current = await getFileContent(owner, repo, fix.path, pr.headRef, config.githubToken);
          const fixed = fix.from === 'trailing whitespace'
            ? current.split('\n').map((l) => l.replace(/\s+$/, '')).join('\n')
            : current.replace(new RegExp(`\\b${fix.from}\\b`, 'g'), fix.to);
          await pushFileFix(owner, repo, fix.path, fixed, `fix: ${fix.from} in ${fix.path} (PR Gatekeeper trivial fix)`, pr.headRef, config.githubToken);
        }
      }
    : applyFixToDir(scratch);
  const report = await runTriage({
    pr, files: pr.files, runId, mode: 'live',
    audit, killswitch, policy, testResult,
    postCommentFn: postFn, applyFixFn: applyFn, tracesDir: TRACES,
  });
  console.log(JSON.stringify({ runId, verdict: report.verdict, risk: report.risk?.level, score: report.risk?.score, trace: `traces/${runId}.jsonl` }, null, 2));
  rmSync(scratch, { recursive: true, force: true });
  return report;
}

async function main() {
  const args = parseArgs(process.argv.slice(2));
  if (args.help || process.argv.length <= 2) { usage(); return; }
  if (args.kill) { killswitch.kill('cli'); console.log('STOP file created — all runs will stop. Resume with --resume.'); return; }
  if (args.resume) { killswitch.resume(); console.log('STOP file removed — runs may proceed.'); return; }
  if (args.verifyAudit) {
    const r = AuditLog.verify(args.verifyAudit);
    console.log(r.ok ? `audit chain OK (${r.entries} entries)` : `audit chain BROKEN at entry ${r.brokenAt} (${r.entries} entries)`);
    process.exit(r.ok ? 0 : 1);
  }

  let server = null;
  if (args.serve) server = createDashboard({ killswitch, tracesDir: TRACES });
  if (args.mock) await runMock(args.mock);
  else if (args.trap) await runTrap(args.trap);
  else if (args.pr) await runLive(args.pr);
  else if (args.serve) console.log('dashboard only — press Ctrl+C to stop');
  else { usage(); return; }

  if (!server) process.exit(0);
}

main().catch((e) => { console.error(`error: ${e.message}`); process.exit(1); });
