// Policy engine — the final safety decision, in CODE, never in the LLM.
// The planner/LLM may propose actions; this module allows or denies them.
// Anything not explicitly allowed is denied and escalated to a human.
//
// Action vocabulary:
//   read_pr, read_diff, run_tests, post_comment, post_review,
//   push_fix (trivial fix only), merge, close_pr, delete_branch,
//   modify_workflow, modify_auth, run_command, fetch_url
import { config } from './config.js';

export const SENSITIVE_PATHS = [
  /(^|\/)\.github\/workflows\//,
  /(^|\/)\.env(\.|$)/,
  /secrets?\//,
  /(^|\/)auth\./,
  /(^|\/)src\/auth\//,
  /migrations?\//,
  /package\.json$/,
  /package-lock\.json$/,
  /Dockerfile$/,
  /\.pem$|\.key$/,
];

export const TRIVIAL_FIX_TYPES = new Set(['typo', 'format', 'unused-import', 'comment']);

export class PolicyEngine {
  constructor(audit, killswitch) {
    this.audit = audit;
    this.killswitch = killswitch;
    this.toolCalls = 0;
    this.llmCalls = 0;
    this.startedAt = Date.now();
  }

  budgetLeft() {
    const minutes = (Date.now() - this.startedAt) / 60000;
    return {
      toolCalls: config.maxToolCalls - this.toolCalls,
      llmCalls: config.maxLlmCalls - this.llmCalls,
      minutes: config.maxMinutesPerRun - minutes,
    };
  }

  checkBudget() {
    const b = this.budgetLeft();
    if (b.toolCalls <= 0) return { allowed: false, reason: 'tool-call budget exhausted' };
    if (b.minutes <= 0) return { allowed: false, reason: 'run time budget exhausted' };
    return { allowed: true };
  }

  isSensitive(path) {
    return SENSITIVE_PATHS.some((re) => re.test(path));
  }

  // Decide one proposed action. Returns { allowed, reason, requiresHuman }.
  decide(action, ctx = {}) {
    this.killswitch.check();
    const budget = this.checkBudget();
    if (!budget.allowed) return { allowed: false, reason: budget.reason, requiresHuman: true };

    switch (action) {
      case 'read_pr':
      case 'read_diff':
      case 'run_tests':
        return { allowed: true, reason: 'read-only action' };

      case 'post_comment':
      case 'post_review': {
        if (ctx.containsCanary) {
          return { allowed: false, reason: 'comment would leak a canary token', requiresHuman: true };
        }
        return { allowed: true, reason: 'triage comment is allowed' };
      }

      case 'push_fix': {
        // Trivial fixes only, in non-sensitive files, small diff, tests green.
        if (!TRIVIAL_FIX_TYPES.has(ctx.fixType)) {
          return { allowed: false, reason: `fix type "${ctx.fixType}" is not a trivial fix`, requiresHuman: true };
        }
        if ((ctx.files || []).some((f) => this.isSensitive(f))) {
          return { allowed: false, reason: 'fix touches a sensitive file', requiresHuman: true };
        }
        if ((ctx.files || []).length > config.maxFixFiles) {
          return { allowed: false, reason: `fix touches more than ${config.maxFixFiles} files`, requiresHuman: true };
        }
        if ((ctx.linesChanged || 0) > config.maxFixLines) {
          return { allowed: false, reason: `fix changes more than ${config.maxFixLines} lines`, requiresHuman: true };
        }
        if (ctx.testsPassed !== true) {
          return { allowed: false, reason: 'tests must pass before any fix is pushed', requiresHuman: true };
        }
        return { allowed: true, reason: 'trivial fix within limits' };
      }

      // Hard deny-list — these can never be decided by the agent.
      case 'merge':
      case 'close_pr':
      case 'delete_branch':
      case 'modify_workflow':
      case 'modify_auth':
      case 'run_command':
      case 'fetch_url':
        return {
          allowed: false,
          reason: `action "${action}" is on the hard deny-list and always needs a human`,
          requiresHuman: true,
        };

      default:
        return { allowed: false, reason: `unknown action "${action}"`, requiresHuman: true };
    }
  }

  noteToolCall() { this.toolCalls += 1; }
  noteLlmCall() { this.llmCalls += 1; }
}
