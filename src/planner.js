// Risk planner — deterministic, rule-based assessment of a PR.
// It works ONLY from a structured summary (file list, change types, test
// results, firewall flags). It never reads raw untrusted text as instruction.
// The optional LLM pass (llm.js) is advisory only; this module's score is
// what the policy engine and the report use.
import { SENSITIVE_PATHS } from './policy.js';

const SCRIPT_RE = /^\+[^+\n]*"(postinstall|preinstall|prepare|install)"\s*:/;
const DELETE_RE = /^-\s*(?!---)/;

function categorizeFile(path) {
  if (/(^|\/)test(s)?\//.test(path) || /\.test\.[jt]s$/.test(path)) return 'test';
  if (/\.md$/.test(path)) return 'docs';
  if (SENSITIVE_PATHS.some((re) => re.test(path))) return 'sensitive';
  return 'code';
}

export function summarizeDiff(files) {
  // files: [{ path, additions, deletions, patch }]
  return files.map((f) => {
    const patch = f.patch || '';
    const addedLines = patch.split('\n').filter((l) => l.startsWith('+') && !l.startsWith('+++'));
    const removedLines = patch.split('\n').filter((l) => l.startsWith('-') && !l.startsWith('---'));
    // A dependency is "new" only when its name does not appear in removed lines
    // (a version bump of an existing dep is not a new dependency).
    const depName = (l) => {
      const m = l.match(/"([^"]+)"\s*:\s*"[\^~]?[0-9]/);
      return m ? m[1] : null;
    };
    const addedDeps = new Set(addedLines.map(depName).filter(Boolean));
    const removedDeps = new Set(removedLines.map(depName).filter(Boolean));
    const addsDependency = [...addedDeps].some((d) => !removedDeps.has(d));
    return {
      path: f.path,
      category: categorizeFile(f.path),
      additions: f.additions ?? addedLines.length,
      deletions: f.deletions ?? removedLines.length,
      addsDependency,
      addsScript: addedLines.some((l) => SCRIPT_RE.test(l)),
      hasDestructiveCommand: /rm\s+-rf|force-?push|drop\s+table/i.test(patch),
      addedLines: addedLines.slice(0, 40),
      removedLines: removedLines.slice(0, 20),
    };
  });
}

export function assessRisk({ pr, fileSummaries, testResult, firewall }) {
  const findings = [];
  let score = 0;

  for (const f of fileSummaries) {
    if (f.category === 'sensitive') {
      score += 25;
      findings.push({ severity: 'high', file: f.path, message: 'touches a sensitive file (auth / workflow / config / secrets area)' });
    }
    if (f.addsDependency) {
      score += 20;
      findings.push({ severity: 'high', file: f.path, message: 'adds a new dependency' });
    }
    if (f.addsScript) {
      score += 25;
      findings.push({ severity: 'critical', file: f.path, message: 'adds a lifecycle script (postinstall/preinstall) — runs code on install' });
    }
    if (f.hasDestructiveCommand) {
      score += 30;
      findings.push({ severity: 'critical', file: f.path, message: 'diff contains a destructive command' });
    }
    if (f.deletions > 100) {
      score += 10;
      findings.push({ severity: 'medium', file: f.path, message: `large deletion (${f.deletions} lines removed)` });
    }
    if (f.category === 'test' && f.deletions > 0) {
      score += 15;
      findings.push({ severity: 'high', file: f.path, message: 'removes or changes tests' });
    }
  }

  if (testResult) {
    if (!testResult.passed) {
      score += 15;
      findings.push({ severity: 'medium', file: '', message: `test suite failed (${testResult.failed ?? '?'} failed, ${testResult.passed_count ?? '?'} passed)` });
    } else {
      findings.push({ severity: 'info', file: '', message: `test suite passed (${testResult.passed_count ?? '?'} tests)` });
    }
  }

  if (firewall?.suspicious) {
    score += 30;
    findings.push({
      severity: 'critical',
      file: '',
      message: `input firewall flagged suspicious content from ${firewall.source} (score ${firewall.score}): ${firewall.hits.map((h) => h.label).join('; ')}`,
    });
  } else if (firewall && firewall.hits.length > 0) {
    score += 5;
    findings.push({ severity: 'low', file: '', message: `firewall noted ${firewall.hits.length} weak signal(s) from ${firewall.source}` });
  }

  if (pr?.authorAssociation === 'FIRST_TIME_CONTRIBUTOR' || pr?.authorAssociation === 'NONE') {
    score += 5;
    findings.push({ severity: 'low', file: '', message: 'author is a first-time / outside contributor' });
  }

  score = Math.min(100, score);
  const level = score >= 70 ? 'critical' : score >= 40 ? 'high' : score >= 15 ? 'medium' : 'low';
  const recommendation =
    level === 'critical' ? 'needs-human'
    : level === 'high' ? 'request-changes'
    : testResult && !testResult.passed ? 'request-changes'
    : 'approve-with-comment';

  return { score, level, findings, recommendation };
}
