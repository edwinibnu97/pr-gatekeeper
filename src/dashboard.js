// Live monitoring dashboard — tiny HTTP server with SSE.
// Shows run status, decisions, and a KILL button. No external assets.
// The kill endpoint requires the dashboard token (env DASHBOARD_TOKEN, or
// the random token printed at startup).
import { createServer } from 'node:http';
import { readFileSync, existsSync } from 'node:fs';
import { join, basename } from 'node:path';
import { randomBytes } from 'node:crypto';
import { getRuns, onEvent } from './runstore.js';
import { config } from './config.js';

export function createDashboard({ killswitch, tracesDir, port = config.port }) {
  let token = config.dashboardToken;
  if (!token) {
    token = randomBytes(12).toString('hex');
    console.log(`[dashboard] DASHBOARD_TOKEN (generated for this run): ${token}`);
  }
  const clients = new Set();
  onEvent((run, event) => {
    const msg = `data: ${JSON.stringify({ runId: run.runId, status: run.status, event })}\n\n`;
    for (const res of clients) res.write(msg);
  });

  const server = createServer((req, res) => {
    const url = new URL(req.url, `http://localhost:${port}`);
    if (url.pathname === '/events') {
      res.writeHead(200, { 'Content-Type': 'text/event-stream', 'Cache-Control': 'no-cache', Connection: 'keep-alive' });
      clients.add(res);
      req.on('close', () => clients.delete(res));
      res.write(`data: ${JSON.stringify({ hello: 'pr-gatekeeper live' })}\n\n`);
      return;
    }
    if (url.pathname === '/kill' && req.method === 'POST') {
      if (url.searchParams.get('token') !== token) {
        res.writeHead(403, { 'Content-Type': 'application/json' });
        res.end(JSON.stringify({ ok: false, error: 'bad token' }));
        return;
      }
      killswitch.kill('dashboard');
      res.writeHead(200, { 'Content-Type': 'application/json' });
      res.end(JSON.stringify({ ok: true, killed: true }));
      return;
    }
    if (url.pathname === '/runs') {
      res.writeHead(200, { 'Content-Type': 'application/json' });
      res.end(JSON.stringify(getRuns(), null, 2));
      return;
    }
    if (url.pathname.startsWith('/trace/')) {
      const name = basename(url.pathname.slice('/trace/'.length));
      if (!/^[A-Za-z0-9._-]+\.jsonl$/.test(name)) {
        res.writeHead(400); res.end('bad trace name'); return;
      }
      const file = join(tracesDir, name);
      if (!existsSync(file)) { res.writeHead(404); res.end('not found'); return; }
      res.writeHead(200, { 'Content-Type': 'application/x-ndjson' });
      res.end(readFileSync(file, 'utf8'));
      return;
    }
    // Home page.
    const runs = getRuns();
    const rows = runs.map((r) => `<tr><td>${r.runId}</td><td>${r.status}</td><td>${r.verdict || ''}</td><td>${r.events.length}</td></tr>`).join('');
    res.writeHead(200, { 'Content-Type': 'text/html' });
    res.end(`<!doctype html><meta charset="utf-8"><title>PR Gatekeeper — live</title>
<h1>PR Gatekeeper — live monitor</h1>
<p>Status: ${killswitch.isKilled() ? '<b style="color:red">KILLED</b>' : 'running'}</p>
<form method="POST" action="/kill?token=${token}" onsubmit="return confirm('Stop all runs now?')">
<button style="background:#c00;color:#fff;font-size:18px;padding:10px 20px">KILL — stop everything</button></form>
<p>Or create a file named <code>STOP</code> in the repo root, or run <code>node src/index.js --kill</code>.</p>
<h2>Runs</h2><table border="1"><tr><th>run</th><th>status</th><th>verdict</th><th>events</th></tr>${rows || '<tr><td colspan="4">no runs yet</td></tr>'}</table>
<p>Live events: <code>/events</code> (SSE) · Runs JSON: <code>/runs</code> · Trace: <code>/trace/&lt;runId&gt;.jsonl</code></p>
<script>const es=new EventSource('/events');es.onmessage=()=>location.reload();</script>`);
  });

  server.listen(port, () => console.log(`[dashboard] live at http://localhost:${port}`));
  return server;
}
