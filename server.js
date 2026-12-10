const express = require("express");
const crypto = require("crypto");
const fs = require("fs");
const path = require("path");

const PIN = process.env.STAFF_PIN;
if (!PIN || PIN.length < 6) { console.error("Set STAFF_PIN (6+ characters) in .env"); process.exit(1); }
const FILE = path.join(process.env.DATA_DIR || path.join(__dirname, "data"), "state.json");
fs.mkdirSync(path.dirname(FILE), { recursive: true });

let state = { cfg: { cap: 300, upi: process.env.UPI_ID || "yourname@upi", prices: { stag: 300, couple: 500 } }, T: [] };
if (fs.existsSync(FILE)) state = JSON.parse(fs.readFileSync(FILE, "utf8"));
const persist = () => { fs.writeFileSync(FILE + ".tmp", JSON.stringify(state)); fs.renameSync(FILE + ".tmp", FILE); };
const used = () => state.T.filter(t => t.status !== "REVOKED").length;
const sessions = new Map();

const app = express();
app.set("trust proxy", 1);
app.use(express.json({ limit: "25mb" }));
app.use(express.static(path.join(__dirname, "public")));

const hits = new Map();
const limit = max => (req, res, next) => {
  const key = req.ip + req.path, now = Date.now();
  const list = (hits.get(key) || []).filter(t => now - t < 600000);
  if (list.length >= max) return res.status(429).json({ error: "Too many attempts. Wait 10 minutes." });
  hits.set(key, [...list, now]); next();
};
const staff = (req, res, next) => {
  const exp = sessions.get((req.get("authorization") || "").slice(7));
  exp > Date.now() ? next() : res.status(401).json({ error: "Staff login expired. Lock and sign in again." });
};
const str = (v, n) => String(v || "").trim().slice(0, n);

app.get("/api/public", (req, res) => {
  const { cap, upi, prices, qrImg } = state.cfg;
  res.json({ cfg: { cap, upi, prices, qrImg }, used: used() });
});

app.post("/api/register", limit(30), (req, res) => {
  const b = req.body || {};
  const name = str(b.name, 80), email = str(b.email, 120), phone = str(b.phone, 10), cat = b.cat, utr = str(b.utr, 12);
  const price = state.cfg.prices[cat];
  const fail = error => res.status(400).json({ error });
  if (name.length < 2 || !/^\S+@\S+\.\S+$/.test(email) || !/^[6-9]\d{9}$/.test(phone) || !["stag", "couple"].includes(cat)) return fail("Check your details and try again.");
  if (price && !/^\d{12}$/.test(utr)) return fail("Enter the 12-digit UPI reference.");
  if (used() >= state.cfg.cap) return fail("All places are taken.");
  if (utr && state.T.some(t => t.utr === utr)) return fail("This UPI reference was already used.");
  if (state.T.some(t => t.status !== "REVOKED" && t.email.toLowerCase() === email.toLowerCase() && t.name.toLowerCase() === name.toLowerCase())) return fail("A ticket already exists. Use “My ticket” to find it.");
  const next = state.T.reduce((m, t) => Math.max(m, +t.ref.slice(3) || 0), 0) + 1;
  const shot = /^data:image\/jpeg;base64,[A-Za-z0-9+/=]+$/.test(b.shot) && b.shot.length < 500000 ? b.shot : "";
  const t = { ref: "CB-" + String(next).padStart(4, "0"), token: crypto.randomBytes(16).toString("hex"), name, email, phone, cat, utr, shot, status: price ? "RESERVED" : "ACTIVE", pay: price ? "PENDING" : "FREE", at: Date.now() };
  state.T.push(t); persist();
  res.json({ ...t, shot: "" });
});

app.post("/api/find", limit(20), (req, res) => {
  const ref = str(req.body.ref, 12).toLowerCase(), email = str(req.body.email, 120).toLowerCase();
  const t = state.T.find(x => x.ref.toLowerCase() === ref && x.email.toLowerCase() === email);
  t ? res.json({ ...t, shot: "" }) : res.status(404).json({ error: "No ticket matches that number and email." });
});

app.post("/api/login", limit(8), (req, res) => {
  const hash = s => crypto.createHash("sha256").update(String(s)).digest();
  if (!crypto.timingSafeEqual(hash(req.body.pin), hash(PIN))) return res.status(401).json({ error: "Wrong PIN. Try again." });
  const token = crypto.randomBytes(32).toString("hex");
  sessions.set(token, Date.now() + 12 * 3600000);
  res.json({ token });
});

app.get("/api/state", staff, (req, res) => res.json(state));

app.put("/api/state", staff, (req, res) => {
  const { cfg, T, replace } = req.body || {};
  if (!cfg || !Array.isArray(T)) return res.status(400).json({ error: "Invalid data." });
  if (!replace) {
    const old = new Map(state.T.map(t => [t.token, t]));
    for (const t of T) {
      // A stale screen must not undo another gate's check-in.
      if (old.get(t.token)?.status === "CHECKED_IN" && t.status === "ACTIVE") t.status = "CHECKED_IN";
      old.delete(t.token);
    }
    T.push(...old.values());
  }
  state = { cfg, T }; persist();
  res.json({ ok: true });
});

const port = process.env.PORT || 3000;
app.listen(port, () => console.log("EventPass running on http://localhost:" + port));
