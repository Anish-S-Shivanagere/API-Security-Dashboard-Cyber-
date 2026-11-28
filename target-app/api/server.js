// ShopLab target API. /v1 = intentionally vulnerable (LAB USE ONLY). /v2 = hardened.
// Both versions share the same PostgreSQL database, the way a real app often runs
// an old and a new API version against one backend.
const express = require('express');
const cors = require('cors');
const jwt = require('jsonwebtoken');
const bcrypt = require('bcryptjs');
const rateLimit = require('express-rate-limit');
const { Pool } = require('pg');

const SECRET = process.env.JWT_SECRET || 'dev-secret-change-me';
const MONITOR_URL = process.env.MONITOR_URL || 'http://localhost:5001/ingest';
const PORT = process.env.PORT || 4000;
const pool = new Pool({ connectionString: process.env.DATABASE_URL });

// ---------- auth helpers ----------
const sign = (u) => jwt.sign({ uid: u.id, email: u.email, role: u.role }, SECRET, { expiresIn: '1h' });
const auth = (req, res, next) => {
  try {
    const token = (req.headers.authorization || '').replace('Bearer ', '');
    req.user = jwt.verify(token, SECRET);
    next();
  } catch (e) {
    res.status(401).json({ error: 'unauthorized' });
  }
};

const app = express();
app.use(cors());
app.use(express.json());

// Log every request to the monitor app (fire-and-forget). This is what lets the
// dashboard see traffic that comes from the browser, cURL, Burp Suite or Hydra alike.
app.use((req, res, next) => {
  const t0 = Date.now();
  res.on('finish', () => {
    const [path, query = ''] = req.originalUrl.split('?');
    fetch(MONITOR_URL, {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify({
        version: path.startsWith('/v2') ? 'v2' : 'v1',
        ip: req.ip,
        method: req.method,
        path,
        query,
        body: JSON.stringify(req.body || {}).slice(0, 300),
        status: res.statusCode,
        user: req.user?.email || null,
        role: req.user?.role || null,
        ms: Date.now() - t0,
      }),
    }).catch(() => {});
  });
  next();
});

// ====================================================================
// v1: WEAK — string-built SQL, no rate limit, broken access control
// ====================================================================
const v1 = express.Router();

// Classic SQL-injection auth bypass: email/password are concatenated straight
// into the query. Try email = `' OR '1'='1' -- ` with any password.
v1.post('/login', async (req, res) => {
  const { email = '', password = '' } = req.body;
  try {
    const q = `SELECT * FROM users WHERE email = '${email}' AND password_plain = '${password}'`;
    const r = await pool.query(q);
    if (r.rows.length === 0) return res.status(401).json({ error: 'invalid credentials' });
    res.json({ token: sign(r.rows[0]) });
  } catch (e) {
    res.status(500).json({ error: e.message }); // leaks the DB error (error-based SQLi oracle)
  }
});

// SQL injection via search: try q = zz' UNION SELECT id,email,password_plain,0,'leak' FROM users--
v1.get('/products', async (req, res) => {
  const q = req.query.q || '';
  try {
    const r = await pool.query(
      `SELECT id, name, description, price, category FROM products WHERE name ILIKE '%${q}%'`
    );
    res.json(r.rows);
  } catch (e) {
    res.status(500).json({ error: e.message });
  }
});

v1.get('/cart', auth, async (req, res) => {
  const r = await pool.query(
    `SELECT c.id, c.product_id, c.quantity, p.name, p.price FROM cart_items c
     JOIN products p ON p.id = c.product_id WHERE c.user_id = $1`,
    [req.user.uid]
  );
  res.json(r.rows);
});

v1.post('/cart', auth, async (req, res) => {
  const { productId, quantity = 1 } = req.body;
  await pool.query(
    `INSERT INTO cart_items (user_id, product_id, quantity) VALUES ($1,$2,$3)
     ON CONFLICT (user_id, product_id) DO UPDATE SET quantity = cart_items.quantity + $3`,
    [req.user.uid, productId, quantity]
  );
  res.status(201).json({ ok: true });
});

// IDOR: deletes any cart item by id, not just the caller's own.
v1.delete('/cart/:itemId', auth, async (req, res) => {
  await pool.query(`DELETE FROM cart_items WHERE id = $1`, [req.params.itemId]);
  res.json({ ok: true });
});

v1.post('/checkout', auth, async (req, res) => {
  const items = (await pool.query(
    `SELECT c.product_id, c.quantity, p.price FROM cart_items c
     JOIN products p ON p.id = c.product_id WHERE c.user_id = $1`,
    [req.user.uid]
  )).rows;
  if (!items.length) return res.status(400).json({ error: 'cart is empty' });
  const total = items.reduce((s, i) => s + Number(i.price) * i.quantity, 0);
  const order = (await pool.query(
    `INSERT INTO orders (user_id, total) VALUES ($1,$2) RETURNING id`,
    [req.user.uid, total]
  )).rows[0];
  for (const i of items) {
    await pool.query(
      `INSERT INTO order_items (order_id, product_id, quantity, price) VALUES ($1,$2,$3,$4)`,
      [order.id, i.product_id, i.quantity, i.price]
    );
  }
  await pool.query(`DELETE FROM cart_items WHERE user_id = $1`, [req.user.uid]);
  res.status(201).json({ orderId: order.id, total });
});

// Excessive data exposure: returns EVERY user's orders, not just the caller's.
v1.get('/orders', auth, async (req, res) => {
  const r = await pool.query(
    `SELECT o.id, o.user_id, u.email, o.total, o.created_at FROM orders o
     JOIN users u ON u.id = o.user_id ORDER BY o.id`
  );
  res.json(r.rows);
});

// IDOR: no check that the order belongs to the caller.
v1.get('/orders/:id', auth, async (req, res) => {
  const r = await pool.query(`SELECT * FROM orders WHERE id = $1`, [req.params.id]);
  if (!r.rows.length) return res.status(404).json({ error: 'not found' });
  res.json(r.rows[0]);
});

// Broken function-level access control: any logged-in user, not just admins,
// and it leaks both password columns.
v1.get('/admin/users', auth, async (req, res) => {
  const r = await pool.query(`SELECT id, email, role, password_plain, password_hash FROM users`);
  res.json(r.rows);
});

// ====================================================================
// v2: HARDENED — parameterized SQL, rate limiting, real access control
// ====================================================================
const v2 = express.Router();
const loginLimiter = rateLimit({ windowMs: 60_000, max: 5, standardHeaders: true, legacyHeaders: false });

v2.post('/login', loginLimiter, async (req, res) => {
  const { email = '', password = '' } = req.body;
  const r = await pool.query(`SELECT * FROM users WHERE email = $1`, [email]);
  const u = r.rows[0];
  const ok = u && (await bcrypt.compare(password, u.password_hash));
  if (!ok) return res.status(401).json({ error: 'invalid credentials' }); // same message either way
  res.json({ token: sign(u) });
});

v2.get('/products', async (req, res) => {
  const q = String(req.query.q || '');
  if (!/^[\w\s-]{0,50}$/.test(q)) return res.status(400).json({ error: 'invalid query' });
  const r = await pool.query(
    `SELECT id, name, description, price, category FROM products WHERE name ILIKE $1`,
    [`%${q}%`]
  );
  res.json(r.rows);
});

v2.get('/cart', auth, async (req, res) => {
  const r = await pool.query(
    `SELECT c.id, c.product_id, c.quantity, p.name, p.price FROM cart_items c
     JOIN products p ON p.id = c.product_id WHERE c.user_id = $1`,
    [req.user.uid]
  );
  res.json(r.rows);
});

v2.post('/cart', auth, async (req, res) => {
  const productId = Number(req.body.productId);
  const quantity = Math.max(1, Number(req.body.quantity) || 1);
  if (!Number.isInteger(productId)) return res.status(400).json({ error: 'invalid product' });
  await pool.query(
    `INSERT INTO cart_items (user_id, product_id, quantity) VALUES ($1,$2,$3)
     ON CONFLICT (user_id, product_id) DO UPDATE SET quantity = cart_items.quantity + $3`,
    [req.user.uid, productId, quantity]
  );
  res.status(201).json({ ok: true });
});

v2.delete('/cart/:itemId', auth, async (req, res) => {
  const r = await pool.query(
    `DELETE FROM cart_items WHERE id = $1 AND user_id = $2`,
    [req.params.itemId, req.user.uid]
  );
  if (!r.rowCount) return res.status(404).json({ error: 'not found' });
  res.json({ ok: true });
});

v2.post('/checkout', auth, async (req, res) => {
  const items = (await pool.query(
    `SELECT c.product_id, c.quantity, p.price FROM cart_items c
     JOIN products p ON p.id = c.product_id WHERE c.user_id = $1`,
    [req.user.uid]
  )).rows;
  if (!items.length) return res.status(400).json({ error: 'cart is empty' });
  const total = items.reduce((s, i) => s + Number(i.price) * i.quantity, 0);
  const order = (await pool.query(
    `INSERT INTO orders (user_id, total) VALUES ($1,$2) RETURNING id`,
    [req.user.uid, total]
  )).rows[0];
  for (const i of items) {
    await pool.query(
      `INSERT INTO order_items (order_id, product_id, quantity, price) VALUES ($1,$2,$3,$4)`,
      [order.id, i.product_id, i.quantity, i.price]
    );
  }
  await pool.query(`DELETE FROM cart_items WHERE user_id = $1`, [req.user.uid]);
  res.status(201).json({ orderId: order.id, total });
});

v2.get('/orders', auth, async (req, res) => {
  const r = await pool.query(`SELECT * FROM orders WHERE user_id = $1 ORDER BY id`, [req.user.uid]);
  res.json(r.rows);
});

v2.get('/orders/:id', auth, async (req, res) => {
  const r = await pool.query(`SELECT * FROM orders WHERE id = $1`, [req.params.id]);
  const o = r.rows[0];
  if (!o) return res.status(404).json({ error: 'not found' });
  if (o.user_id !== req.user.uid && req.user.role !== 'admin')
    return res.status(403).json({ error: 'forbidden' });
  res.json(o);
});

v2.get('/admin/users', auth, async (req, res) => {
  if (req.user.role !== 'admin') return res.status(403).json({ error: 'forbidden' });
  const r = await pool.query(`SELECT id, email, role FROM users`); // never returns password fields
  res.json(r.rows);
});

app.use('/v1', v1);
app.use('/v2', v2);
app.get('/health', (req, res) => res.json({ ok: true }));

app.listen(PORT, () => console.log(`target-api listening on :${PORT}`));
