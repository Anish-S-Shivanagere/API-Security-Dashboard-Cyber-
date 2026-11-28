// Monitor / dashboard API. Separate app, separate database, separate container
// from the target shop. It (1) ingests logs the target sends for every request,
// (2) raises alerts by querying recent events in Postgres, (3) actively scans the
// target, and (4) stores findings from real tools: Burp Suite, Hydra, OWASP ZAP.
const express = require('express');
const cors = require('cors');
const { Pool } = require('pg');

const TARGET_URL = process.env.TARGET_URL || 'http://localhost:4000';
const PORT = process.env.PORT || 5001;
const pool = new Pool({ connectionString: process.env.DATABASE_URL });

const app = express();
app.use(cors());
app.use(express.json({ limit: '2mb' }));
app.use(express.text({ type: 'text/plain', limit: '2mb' }));

const SQLI = /('|--|;|\bunion\b|\bselect\b|\bor\b\s+\d+\s*=\s*\d+|\bdrop\b)/i;
const cooldown = new Map();
async function alert(rule, severity, e, detail) {
  const key = rule + e.ip + e.version;
  if (Date.now() - (cooldown.get(key) || 0) < 30_000) return; // de-dupe 30s
  cooldown.set(key, Date.now());
  await pool.query(
    `INSERT INTO alerts (rule, severity, version, ip, app_user, detail) VALUES ($1,$2,$3,$4,$5,$6)`,
    [rule, severity, e.version, e.ip, e.user, detail]
  );
}
const count = async (sql, params) => Number((await pool.query(sql, params)).rows[0].n);

// ---------- Detection: each rule is a small SQL query over a recent time window ----------
async function detect(e) {
  if (SQLI.test(`${e.query} ${e.body}`)) {
    const rule = e.path.endsWith('/login') ? 'SQLI_LOGIN_BYPASS' : 'SQL_INJECTION';
    await alert(rule, 'high', e, `Suspicious input on ${e.path}: ${(e.query || e.body).slice(0, 150)}`);
  }

  if (e.path.endsWith('/login') && e.status === 401) {
    const n = await count(
      `SELECT count(*) n FROM events WHERE ip=$1 AND path LIKE '%/login' AND status=401 AND ts > now() - interval '60 seconds'`,
      [e.ip]
    );
    if (n >= 5) await alert('BRUTE_FORCE', 'high', e, `${n} failed logins from ${e.ip} in 60s`);
  }

  if (e.status === 429) await alert('RATE_LIMITED', 'medium', e, 'Rate limit triggered');

  if (e.path.includes('/admin')) {
    if (e.status === 200 && e.role !== 'admin')
      await alert('BROKEN_ACCESS_CONTROL', 'critical', e, `Non-admin (${e.user}) read ${e.path}`);
    else if (e.status === 401 || e.status === 403)
      await alert('ADMIN_PROBE', 'medium', e, `Blocked access to ${e.path}`);
  }

  if (/\/orders\/\d+$/.test(e.path)) {
    const n = await count(
      `SELECT count(DISTINCT path) n FROM events WHERE app_user=$1 AND version=$2 AND path ~ '/orders/[0-9]+$' AND ts > now() - interval '60 seconds'`,
      [e.user, e.version]
    );
    if (n >= 3) await alert('IDOR_ENUMERATION', 'high', e, `${e.user} requested ${n} different order IDs in 60s`);
    if (e.status === 403) await alert('AUTHZ_DENIED', 'medium', e, `Forbidden order access by ${e.user}`);
  }

  const flood = await count(
    `SELECT count(*) n FROM events WHERE ip=$1 AND ts > now() - interval '10 seconds'`,
    [e.ip]
  );
  if (flood > 30) await alert('RATE_FLOOD', 'medium', e, `${flood} requests from ${e.ip} in 10s`);
}

app.post('/ingest', async (req, res) => {
  const e = req.body;
  await pool.query(
    `INSERT INTO events (version, ip, method, path, query, body, status, app_user, role, ms)
     VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10)`,
    [e.version, e.ip, e.method, e.path, e.query, e.body, e.status, e.user, e.role, e.ms]
  );
  detect(e).catch(() => {});
  res.sendStatus(204);
});

app.get('/events', async (req, res) => {
  const r = await pool.query(`SELECT * FROM events ORDER BY id DESC LIMIT 100`);
  res.json(r.rows);
});

app.get('/alerts', async (req, res) => {
  const r = await pool.query(`SELECT * FROM alerts ORDER BY id DESC LIMIT 200`);
  res.json(r.rows);
});

app.get('/stats', async (req, res) => {
  const out = { byRule: {} };
  for (const v of ['v1', 'v2']) {
    const total = await count(`SELECT count(*) n FROM events WHERE version=$1`, [v]);
    const errors = await count(`SELECT count(*) n FROM events WHERE version=$1 AND status>=400`, [v]);
    const alerts = await count(`SELECT count(*) n FROM alerts WHERE version=$1`, [v]);
    out[v] = { total, errors, alerts };
  }
  const byRule = await pool.query(`SELECT rule, count(*) n FROM alerts GROUP BY rule`);
  byRule.rows.forEach((r) => (out.byRule[r.rule] = Number(r.n)));
  res.json(out);
});

app.get('/scores', async (req, res) => {
  const out = {};
  for (const v of ['v1', 'v2']) {
    const r = await pool.query(`SELECT * FROM scan_results WHERE version=$1 ORDER BY id DESC LIMIT 1`, [v]);
    if (r.rows[0]) out[v] = { score: r.rows[0].score, grade: r.rows[0].grade, results: r.rows[0].results, at: r.rows[0].ts };
  }
  res.json(out);
});

// ---------- Active scanner: real HTTP requests against the target ----------
const j = async (v, p, o = {}, t) => {
  const r = await fetch(`${TARGET_URL}/${v}${p}`, {
    ...o,
    headers: { 'content-type': 'application/json', ...(t && { authorization: 'Bearer ' + t }) },
  });
  return { s: r.status, b: await r.text().catch(() => '') };
};
const tok = async (v, email, password) => {
  const r = await j(v, '/login', { method: 'POST', body: JSON.stringify({ email, password }) });
  try { return JSON.parse(r.b).token; } catch { return null; }
};

// [name, weight, test(version) -> [passed, note]] — add new checks here.
const TESTS = [
  ['Authentication required', 15, async (v) => {
    const r = await j(v, '/orders/1'); return [r.s === 401, `no token -> ${r.s}`];
  }],
  ['Login resists SQL injection', 20, async (v) => {
    const r = await j(v, '/login', { method: 'POST', body: JSON.stringify({ email: "' OR '1'='1' -- ", password: 'x' }) });
    const bypassed = !!JSON.parse(r.b || '{}').token;
    return [!bypassed, bypassed ? 'auth bypassed with injected email' : `blocked (HTTP ${r.s})`];
  }],
  ['Search resists SQL injection', 20, async (v) => {
    const r = await j(v, '/products?q=' + encodeURIComponent("zz' UNION SELECT id,email,password_plain,0,'leak' FROM users--"));
    const leak = r.b.includes('@shop.test');
    return [!leak, `HTTP ${r.s}, data leaked: ${leak}`];
  }],
  ['Object-level authorization (IDOR)', 20, async (v) => {
    const t = await tok(v, 'bob@shop.test', 'letmein');
    const r = await j(v, '/orders/1', {}, t); // order 1 belongs to alice
    return [r.s === 403 || r.s === 404, `bob reads alice's order -> ${r.s}`];
  }],
  ['Role-based access (admin)', 15, async (v) => {
    const t = await tok(v, 'alice@shop.test', 'password123');
    const r = await j(v, '/admin/users', {}, t);
    return [r.s === 403, `regular user hits admin -> ${r.s}`];
  }],
  ['Rate limiting on login', 10, async (v) => {
    let hit = false;
    for (let i = 0; i < 8; i++) {
      const r = await j(v, '/login', { method: 'POST', body: JSON.stringify({ email: 'nobody@shop.test', password: 'x' }) });
      if (r.s === 429) hit = true;
    }
    return [hit, hit ? '429 returned' : 'no throttling observed'];
  }],
];

app.post('/scan', async (req, res) => {
  const out = {};
  for (const v of ['v1', 'v2']) {
    const results = [];
    for (const [name, weight, fn] of TESTS) {
      try { const [pass, note] = await fn(v); results.push({ name, weight, pass, note }); }
      catch (e) { results.push({ name, weight, pass: false, note: 'error: ' + e.message }); }
    }
    const score = results.reduce((s, x) => s + (x.pass ? x.weight : 0), 0);
    const grade = score >= 90 ? 'A' : score >= 80 ? 'B' : score >= 70 ? 'C' : score >= 60 ? 'D' : 'F';
    await pool.query(`INSERT INTO scan_results (version, score, grade, results) VALUES ($1,$2,$3,$4)`,
      [v, score, grade, JSON.stringify(results)]);
    out[v] = { score, grade, results };
  }
  res.json(out);
});

// ---------- Tool-result imports ----------
// Burp Suite Community has no automated report export, so findings from Repeater /
// Intruder are logged by hand through this endpoint from the dashboard UI.
app.post('/import/manual', async (req, res) => {
  const { tool = 'manual', severity = 'medium', title, endpoint = '', evidence = '' } = req.body;
  if (!title) return res.status(400).json({ error: 'title is required' });
  await pool.query(
    `INSERT INTO external_reports (tool, severity, title, endpoint, evidence) VALUES ($1,$2,$3,$4,$5)`,
    [tool, severity, title, endpoint, evidence]
  );
  res.status(201).json({ ok: true });
});

// Paste the text Hydra prints (or its -o output file). Lines look like:
// [4000][http-post-form] host: target-api   login: admin@shop.test   password: admin123
app.post('/import/hydra', async (req, res) => {
  const text = typeof req.body === 'string' ? req.body : req.body.text || '';
  const re = /host:\s*(\S+)\s+login:\s*(\S+)\s+password:\s*(\S+)/gi;
  let m, found = 0;
  while ((m = re.exec(text))) {
    const [, host, login, password] = m;
    await pool.query(
      `INSERT INTO external_reports (tool, severity, title, endpoint, evidence) VALUES ('hydra','critical',$1,$2,$3)`,
      ['Credential cracked by Hydra', host, `login=${login} password=${password}`]
    );
    found++;
  }
  res.json({ imported: found });
});

// Paste an OWASP ZAP JSON report (Report > Generate Report > JSON, or the API's
// /JSON/core/view/alerts/ output). Expects { site: [{ alerts: [...] }] } or { alerts: [...] }.
app.post('/import/zap', async (req, res) => {
  const body = typeof req.body === 'string' ? JSON.parse(req.body) : req.body;
  const sites = body.site || [{ alerts: body.alerts || [] }];
  let found = 0;
  for (const site of sites) {
    for (const a of site.alerts || []) {
      await pool.query(
        `INSERT INTO external_reports (tool, severity, title, endpoint, evidence) VALUES ('zap',$1,$2,$3,$4)`,
        [(a.riskdesc || a.risk || 'medium').toLowerCase().split(' ')[0], a.name || a.alert || 'ZAP finding',
         a.url || a.instances?.[0]?.uri || '', (a.evidence || a.description || '').slice(0, 300)]
      );
      found++;
    }
  }
  res.json({ imported: found });
});

app.get('/reports', async (req, res) => {
  const r = await pool.query(`SELECT * FROM external_reports ORDER BY id DESC LIMIT 200`);
  res.json(r.rows);
});

app.listen(PORT, () => console.log(`monitor-api listening on :${PORT}`));
