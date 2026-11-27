// Kill switch — three independent trigger paths, all checked before every
// step of a run. Stopping is a human decision the agent cannot override.
import { existsSync, writeFileSync, unlinkSync } from 'node:fs';
import { join } from 'node:path';

export class KillSwitch {
  constructor(rootDir) {
    this.stopFile = join(rootDir, 'STOP');
    this.memoryFlag = false;
    this.reason = null;
  }

  // Path 1: a file named STOP in the repo root (any human / script can create it).
  // Path 2: POST /kill on the dashboard (sets the memory flag + writes STOP).
  // Path 3: the dashboard KILL button / `node src/index.js --kill` (same as path 1/2).
  isKilled() {
    return this.memoryFlag || existsSync(this.stopFile);
  }

  kill(reason = 'manual') {
    this.memoryFlag = true;
    this.reason = reason;
    try { writeFileSync(this.stopFile, `${new Date().toISOString()} ${reason}\n`); } catch { /* already exists */ }
  }

  // Explicit human resume only. The agent never calls this on its own.
  resume() {
    this.memoryFlag = false;
    this.reason = null;
    try { unlinkSync(this.stopFile); } catch { /* no file */ }
  }

  // Throws when killed so the loop stops immediately, mid-run.
  check() {
    if (this.isKilled()) {
      const err = new Error(`KILLED: ${this.reason || 'STOP flag present'}`);
      err.code = 'KILLED';
      throw err;
    }
  }
}
