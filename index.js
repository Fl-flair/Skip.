const express = require("express");
const { Pool } = require("pg");
const bcrypt = require("bcryptjs");
const jwt = require("jsonwebtoken");
const cookieParser = require("cookie-parser");

const db = new Pool({ connectionString: process.env.DATABASE_URL || process.env.POSTGRES_URL, max: 1 });
if (process.env.VERCEL && !process.env.JWT_SECRET) throw new Error("Set JWT_SECRET in Vercel project settings");
const SECRET = process.env.JWT_SECRET || "dev-secret-change-me";
const ADMIN = (process.env.ADMIN_EMAIL || "").toLowerCase();
const app = express();
app.use(express.json());
app.use(cookieParser());
let ready;
app.use(async (_req, res, next) => {
  try { await (ready = ready || init()); next(); }
  catch (e) { ready = null; console.error(e); res.status(500).json({ error: "Database not ready" }); }
});

const SEED = [
 ["Wireless earbuds","Phones","Jumia",18500,6200,1300,10],["20,000mAh power bank","Phones","Temu",24000,9800,1500,8],
 ["Phone ring light","Phones","Jumia",9500,2900,800,15],["LED desk lamp","Home","Jumia",12000,3900,900,12],
 ["Electric kettle 2L","Home","Jumia",15500,6800,1900,10],["Bedsheet set","Home","Temu",14000,4600,1700,10],
 ["Running sneakers","Fashion","Jumia",28000,10500,2500,8],["Backpack 30L","Fashion","Temu",16500,5200,1600,12],
 ["Hair dryer 2000W","Beauty","Jumia",14500,5100,700,10],["Makeup brush set","Beauty","Temu",7500,2200,500,15],
 ["Electric hair trimmer","Beauty","Jumia",11000,3600,600,12],["Blender 1.5L","Kitchen","Jumia",21000,8300,2400,8],
 ["Non-stick pot set","Kitchen","Jumia",26500,10200,1400,10],["Insulated lunch box","Kitchen","Temu",8500,2500,900,15],
 ["Yoga mat","Sports","Temu",9800,2800,1100,12],["Adjustable dumbbells","Sports","Jumia",32000,13500,1200,8]];

async function init() {
  await db.query(`
    CREATE TABLE IF NOT EXISTS users(id SERIAL PRIMARY KEY, name TEXT NOT NULL, email TEXT UNIQUE NOT NULL,
      hash TEXT NOT NULL, created_at TIMESTAMPTZ DEFAULT now());
    CREATE TABLE IF NOT EXISTS products(id INT PRIMARY KEY, name TEXT, cat TEXT, store TEXT,
      retail INT, source INT, ship INT, need INT);
    CREATE TABLE IF NOT EXISTS joins(user_id INT REFERENCES users ON DELETE CASCADE, product_id INT REFERENCES products,
      name TEXT, qty INT DEFAULT 1, status TEXT DEFAULT 'reserved', created_at TIMESTAMPTZ DEFAULT now(),
      PRIMARY KEY(user_id, product_id));`);
  const n = await db.query("SELECT count(*) FROM products");
  if (+n.rows[0].count === 0)
    for (let i = 0; i < SEED.length; i++)
      await db.query("INSERT INTO products VALUES($1,$2,$3,$4,$5,$6,$7,$8) ON CONFLICT (id) DO NOTHING", [i + 1, ...SEED[i]]);
}

function auth(req, _res, next) {
  try { req.user = jwt.verify(req.cookies.skip, SECRET); } catch { req.user = null; }
  next();
}
app.use(auth);
const need = (req, res, next) => (req.user ? next() : res.status(401).json({ error: "Log in first" }));
const setCookie = (res, u) => res.cookie("skip", jwt.sign({ id: u.id, name: u.name, admin: u.email === ADMIN }, SECRET, { expiresIn: "30d" }),
  { httpOnly: true, sameSite: "lax", secure: !!process.env.VERCEL, maxAge: 30 * 864e5 });

app.post("/api/signup", async (req, res) => {
  const { name = "", email = "", password = "" } = req.body;
  if (!name.trim() || !/^\S+@\S+\.\S+$/.test(email) || password.length < 8)
    return res.status(400).json({ error: "Enter a name, a valid email and a password of 8+ characters." });
  try {
    const r = await db.query("INSERT INTO users(name,email,hash) VALUES($1,$2,$3) RETURNING id,name,email",
      [name.trim(), email.toLowerCase(), await bcrypt.hash(password, 10)]);
    setCookie(res, r.rows[0]); res.json({ ok: true });
  } catch { res.status(409).json({ error: "That email already has an account." }); }
});

app.post("/api/login", async (req, res) => {
  const { email = "", password = "" } = req.body;
  const r = await db.query("SELECT * FROM users WHERE email=$1", [email.toLowerCase()]);
  const u = r.rows[0];
  if (!u || !(await bcrypt.compare(password, u.hash))) return res.status(401).json({ error: "Wrong email or password." });
  setCookie(res, u); res.json({ ok: true });
});

app.post("/api/logout", (_req, res) => { res.clearCookie("skip"); res.json({ ok: true }); });

// Everything the page needs in one call
app.get("/api/state", async (req, res) => {
  const p = await db.query("SELECT * FROM products ORDER BY id");
  const products = p.rows.map(r => ({ id: String(r.id), n: r.name, c: r.cat, s: r.store, r: r.retail, x: r.source, h: r.ship, need: r.need,
    t: [1.14, 1.1, 1.07, 1.04, 1.02, 1].map(f => Math.round(r.retail * f / 100) * 100) }));
  const c = await db.query("SELECT product_id, count(*)::int AS n FROM joins GROUP BY product_id");
  const counts = {}; c.rows.forEach(r => counts[r.product_id] = r.n);
  const mine = {}, out = { products, counts, mine, user: req.user };
  if (req.user) {
    (await db.query("SELECT * FROM joins WHERE user_id=$1", [req.user.id])).rows
      .forEach(r => mine[r.product_id] = { qty: r.qty, status: r.status });
    if (req.user.admin)
      out.rows = (await db.query("SELECT user_id, product_id, name, qty, status FROM joins ORDER BY created_at DESC")).rows;
  }
  res.json(out);
});

app.post("/api/join", need, async (req, res) => {
  const { productId, name = "", qty = 1 } = req.body;
  if (!name.trim()) return res.status(400).json({ error: "Name needed" });
  await db.query(`INSERT INTO joins(user_id,product_id,name,qty) VALUES($1,$2,$3,$4)
    ON CONFLICT (user_id,product_id) DO NOTHING`, [req.user.id, +productId, name.trim().slice(0, 40), Math.min(20, Math.max(1, +qty || 1))]);
  res.json({ ok: true });
});

app.post("/api/admin/paid", need, async (req, res) => {
  if (!req.user.admin) return res.sendStatus(403);
  await db.query("UPDATE joins SET status='paid' WHERE user_id=$1 AND product_id=$2", [+req.body.userId, +req.body.productId]);
  res.json({ ok: true });
});

module.exports = app; // Vercel runs this as a serverless function
if (require.main === module) app.listen(process.env.PORT || 3000, () => console.log("Skip on http://localhost:3000"));
