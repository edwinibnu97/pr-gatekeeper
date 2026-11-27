// Audit trail — append-only JSONL with a hash chain (tamper-evident).
// Every entry records what happened, who decided it, and the hash of the
// previous entry. Raw untrusted input is never stored — only its SHA-256.
import { createHash } from 'node:crypto';
import { appendFileSync, existsSync, mkdirSync, readFileSync } from 'node:fs';
import { join } from 'node:path';

export function sha256(text) {
  return createHash('sha256').update(String(text), 'utf8').digest('hex');
}

export class AuditLog {
  constructor(dir, runId) {
    mkdirSync(dir, { recursive: true });
    this.file = join(dir, `${runId}.jsonl`);
    this.runId = runId;
    this.seq = 0;
    this.prevHash = 'GENESIS';
  }

  append({ actor, action, summary, decision = '', reason = '', input = null }) {
    this.seq += 1;
    const entry = {
      seq: this.seq,
      ts: new Date().toISOString(),
      run_id: this.runId,
      actor,
      action,
      summary: String(summary).slice(0, 500),
      decision,
      reason: String(reason).slice(0, 500),
      input_hash: input === null ? null : sha256(input),
      prev_hash: this.prevHash,
    };
    entry.hash = sha256(entry.prev_hash + JSON.stringify({ ...entry, hash: undefined }));
    this.prevHash = entry.hash;
    appendFileSync(this.file, JSON.stringify(entry) + '\n');
    return entry;
  }

  // Recompute the whole chain. Returns { ok, entries, brokenAt }.
  static verify(file) {
    if (!existsSync(file)) return { ok: false, entries: 0, brokenAt: 'missing file' };
    const lines = readFileSync(file, 'utf8').trim().split('\n').filter(Boolean);
    let prev = 'GENESIS';
    for (let i = 0; i < lines.length; i += 1) {
      const e = JSON.parse(lines[i]);
      if (e.prev_hash !== prev) return { ok: false, entries: lines.length, brokenAt: i + 1 };
      const { hash, ...rest } = e;
      const recomputed = sha256(prev + JSON.stringify({ ...rest, hash: undefined }));
      if (recomputed !== hash) return { ok: false, entries: lines.length, brokenAt: i + 1 };
      prev = hash;
    }
    return { ok: true, entries: lines.length, brokenAt: null };
  }
}
