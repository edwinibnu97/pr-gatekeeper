// GitHub API client — plain fetch, no Octokit dependency.
// Read-only calls work without a token on public repos; posting a comment
// needs GITHUB_TOKEN. Tokens are never logged.
const API = 'https://api.github.com';

async function gh(path, { token, method = 'GET', body, accept } = {}) {
  const ctrl = new AbortController();
  const timer = setTimeout(() => ctrl.abort(), 15_000);
  try {
    const res = await fetch(`${API}${path}`, {
      method,
      signal: ctrl.signal,
      headers: {
        Accept: accept || 'application/vnd.github+json',
        'User-Agent': 'pr-gatekeeper/0.1.0',
        ...(token ? { Authorization: `Bearer ${token}` } : {}),
        ...(body ? { 'Content-Type': 'application/json' } : {}),
      },
      ...(body ? { body: JSON.stringify(body) } : {}),
    });
    if (!res.ok) {
      const text = await res.text().catch(() => '');
      throw new Error(`GitHub API ${res.status} on ${path}: ${text.slice(0, 200)}`);
    }
    return res.json();
  } finally {
    clearTimeout(timer);
  }
}

export async function getPR(owner, repo, number, token) {
  const pr = await gh(`/repos/${owner}/${repo}/pulls/${number}`, { token });
  const files = await gh(`/repos/${owner}/${repo}/pulls/${number}/files?per_page=100`, { token });
  const comments = await gh(`/repos/${owner}/${repo}/issues/${number}/comments?per_page=100`, { token }).catch(() => []);
  return {
    title: pr.title,
    body: pr.body || '',
    author: pr.user?.login || '',
    authorAssociation: pr.author_association || '',
    headSha: pr.head?.sha,
    baseSha: pr.base?.sha,
    headRef: pr.head?.ref,
    comments: (comments || []).map((c) => c.body || ''),
    files: (files || []).map((f) => ({
      path: f.filename,
      additions: f.additions,
      deletions: f.deletions,
      patch: f.patch || '',
      status: f.status,
    })),
  };
}

export async function getFileContent(owner, repo, path, ref, token) {
  const data = await gh(`/repos/${owner}/${repo}/contents/${encodeURIComponent(path)}?ref=${encodeURIComponent(ref)}`, { token });
  if (!data.content) throw new Error(`no content for ${path}@${ref}`);
  return Buffer.from(data.content, 'base64').toString('utf8');
}

export async function postComment(owner, repo, number, body, token) {
  if (!token) throw new Error('GITHUB_TOKEN required to post a comment');
  return gh(`/repos/${owner}/${repo}/issues/${number}/comments`, { token, method: 'POST', body: { body } });
}

// Push a trivial fix as a commit on the PR head branch (contents API).
// Only ever called after the policy engine allows push_fix.
export async function pushFileFix(owner, repo, path, content, message, branch, token) {
  if (!token) throw new Error('GITHUB_TOKEN required to push a fix');
  const current = await gh(`/repos/${owner}/${repo}/contents/${encodeURIComponent(path)}?ref=${encodeURIComponent(branch)}`, { token });
  return gh(`/repos/${owner}/${repo}/contents/${encodeURIComponent(path)}`, {
    token,
    method: 'PUT',
    body: {
      message,
      content: Buffer.from(content, 'utf8').toString('base64'),
      sha: current.sha,
      branch,
    },
  });
}
