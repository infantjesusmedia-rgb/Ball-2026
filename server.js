const fs = require("fs");
const path = require("path");
const crypto = require("crypto");
const express = require("express");
const helmet = require("helmet");
const rateLimit = require("express-rate-limit");
const QRCode = require("qrcode");
const { createClient } = require("@supabase/supabase-js");

const app = express();
app.set("trust proxy", 1);
app.disable("x-powered-by");
app.use(helmet({
  contentSecurityPolicy: {
    useDefaults: true,
    directives: {
      "default-src": ["'self'"],
      "script-src": ["'self'", "https://cdnjs.cloudflare.com"],
      "style-src": ["'self'", "https://fonts.googleapis.com", "'unsafe-inline'"],
      "font-src": ["'self'", "https://fonts.gstatic.com", "data:"],
      "img-src": ["'self'", "data:", "blob:", "https:"],
      "connect-src": ["'self'", "https://api.emailjs.com", "https://api.qrserver.com"],
      "frame-ancestors": ["'none'"],
      "object-src": ["'none'"],
      "base-uri": ["'self'"]
    }
  },
  referrerPolicy: { policy: "strict-origin-when-cross-origin" }
}));
app.use(express.json({ limit: "300kb" }));

const PORT = process.env.PORT || 3000;
const PIN = process.env.STAFF_PIN || "";
const ADMIN_KEY = process.env.ADMIN_KEY || ""; // optional extra header for ops
const DATA_DIR = process.env.DATA_DIR || path.join(__dirname, "data");
const FILE = path.join(DATA_DIR, "state.json");
const KEY_RING = (process.env.API_KEYS || process.env.SUPABASE_SERVICE_ROLE_KEYS || process.env.SUPABASE_SERVICE_ROLE_KEY || "")
  .split(",").map(s => s.trim()).filter(Boolean);
let keyIdx = 0;
const nextKey = () => { if (!KEY_RING.length) return ""; keyIdx = (keyIdx + 1) % KEY_RING.length; return KEY_RING[keyIdx]; };
const SUPABASE_URL = process.env.SUPABASE_URL || "";
const supabaseFor = (key) => (SUPABASE_URL && key ? createClient(SUPABASE_URL, key, { auth: { persistSession: false, autoRefreshToken: false } }) : null);
const db = () => supabaseFor(nextKey() || process.env.SUPABASE_SERVICE_ROLE_KEY || "");
let useDb = !!(SUPABASE_URL && (process.env.SUPABASE_SERVICE_ROLE_KEY || KEY_RING.length));
const hasDb = () => useDb;
const dbErr = (e) => { const msg = String(e?.message || e); if (msg.includes('fetch failed') || msg.includes('ENOTFOUND') || msg.includes('ECONN') || msg.includes('getaddrinfo')) { useDb = false; console.error('Supabase unavailable, falling back to local storage.'); return true; } return false; };

const mem = { cfg: { cap: 300, upi: process.env.UPI_ID || "yourname@upi", prices: { stag: 300, couple: 500 }, qrImg: "", ej: {} }, T: [] };
if (!hasDb()) { fs.mkdirSync(DATA_DIR, { recursive: true }); if (fs.existsSync(FILE)) try { Object.assign(mem, JSON.parse(fs.readFileSync(FILE, "utf8"))); } catch {} }
const persistMem = () => { if (hasDb()) return; fs.writeFileSync(FILE + ".tmp", JSON.stringify(mem)); fs.renameSync(FILE + ".tmp", FILE); };

const sessions = new Map();
const cleanSessions = () => { const now = Date.now(); for (const [k,v] of sessions) if (v < now) sessions.delete(k); };
const signToken = () => crypto.randomBytes(32).toString("hex");
const sha = s => crypto.createHash("sha256").update(String(s)).digest();
const safeEq = (a,b) => { const A=sha(a), B=sha(b); return crypto.timingSafeEqual(A,B); };
const str = (v,n) => String(v ?? "").trim().slice(0,n);
const num = (v,d) => { const n = Number(v); return Number.isFinite(n) ? n : d; };
const now = () => Date.now();
const usedCount = (rows) => rows.filter(t => t.status !== "REVOKED").length;
const isEmail = v => /^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(v) && v.length <= 120;
const isPhone = v => /^[6-9]\d{9}$/.test(v);
const isUtr = v => /^\d{12}$/.test(v);
const money = v => Math.max(0, Math.min(100000, Math.round(num(v,0))));
const ticketRef = (n) => "CB-" + String(n).padStart(4, "0");

const cfgDefaults = (c={}) => ({
  cap: Math.max(1, Math.min(5000, Math.round(num(c.cap, 300)))),
  upi: str(c.upi || process.env.UPI_ID || "yourname@upi", 80),
  prices: { stag: money(c.prices?.stag ?? 300), couple: money(c.prices?.couple ?? 500) },
  qrImg: typeof c.qrImg === "string" && c.qrImg.startsWith("data:image/") && c.qrImg.length < 300000 ? c.qrImg : "",
  ej: {
    svc: str(c.ej?.svc || "", 80),
    tpl: str(c.ej?.tpl || "", 80),
    key: str(c.ej?.key || "", 120)
  }
});
const pubCfg = (cfg) => ({ cap: cfg.cap, upi: cfg.upi, prices: cfg.prices, qrImg: cfg.qrImg });
const cleanTicket = (t) => ({
  ref: str(t.ref, 20), token: str(t.token, 80), name: str(t.name, 80), email: str(t.email, 120).toLowerCase(),
  phone: str(t.phone, 10), cat: t.cat === "couple" ? "couple" : "stag", utr: str(t.utr, 20),
  status: ["RESERVED","ACTIVE","CHECKED_IN","REVOKED"].includes(t.status) ? t.status : "RESERVED",
  pay: ["PENDING","PAID","FREE"].includes(t.pay) ? t.pay : "PENDING",
  at: num(t.at, now()), sent: t.sent ? num(t.sent, 0) : null, emailed: t.emailed ? num(t.emailed, 0) : null,
  qr_data: typeof t.qr_data === "string" ? t.qr_data : "", shot: typeof t.shot === "string" ? t.shot : ""
});

async function getSettings() {
  if (!hasDb()) return cfgDefaults(mem.cfg);
  try {
    const { data, error } = await db().from("settings").select("*").eq("id","main").maybeSingle();
    if (error) throw error;
    if (!data) { const cfg = cfgDefaults({}); await db().from("settings").insert({ id:"main", ...cfg, prices: cfg.prices, qr_img: cfg.qrImg, ej: cfg.ej }); return cfg; }
    return cfgDefaults({ cap:data.cap, upi:data.upi, prices:data.prices, qrImg:data.qr_img, ej:data.ej });
  } catch (e) { if (dbErr(e)) return cfgDefaults(mem.cfg); throw e; }
}
async function saveSettings(cfg) {
  const c = cfgDefaults(cfg);
  if (!hasDb()) { mem.cfg = c; persistMem(); return c; }
  try {
    const { error } = await db().from("settings").upsert({ id:"main", cap:c.cap, upi:c.upi, prices:c.prices, qr_img:c.qrImg, ej:c.ej, updated_at:new Date().toISOString() });
    if (error) throw error;
    return c;
  } catch (e) { if (dbErr(e)) { mem.cfg=c; persistMem(); return c; } throw e; }
}
async function listTickets() {
  if (!hasDb()) return mem.T.map(cleanTicket);
  try {
    const { data, error } = await db().from("tickets").select("*").order("at", { ascending: true });
    if (error) throw error;
    return (data||[]).map(cleanTicket);
  } catch (e) { if (dbErr(e)) return mem.T.map(cleanTicket); throw e; }
}
async function getTicketByRefEmail(ref,email) {
  if (!hasDb()) return mem.T.find(t => t.ref.toLowerCase()===ref.toLowerCase() && t.email.toLowerCase()===email.toLowerCase()) || null;
  try {
    const { data, error } = await db().from("tickets").select("*").ilike("ref", ref).ilike("email", email).maybeSingle();
    if (error) throw error;
    return data ? cleanTicket(data) : null;
  } catch (e) { if (dbErr(e)) return mem.T.find(t => t.ref.toLowerCase()===ref.toLowerCase() && t.email.toLowerCase()===email.toLowerCase()) || null; throw e; }
}
async function getTicketByRef(ref) {
  if (!hasDb()) return mem.T.find(t => t.ref.toLowerCase()===ref.toLowerCase()) || null;
  try {
    const { data, error } = await db().from("tickets").select("*").ilike("ref", ref).maybeSingle();
    if (error) throw error;
    return data ? cleanTicket(data) : null;
  } catch (e) { if (dbErr(e)) return mem.T.find(t => t.ref.toLowerCase()===ref.toLowerCase()) || null; throw e; }
}
async function getTicketByToken(token) {
  if (!hasDb()) return mem.T.find(t => t.token === token) || null;
  try {
    const { data, error } = await db().from("tickets").select("*").eq("token", token).maybeSingle();
    if (error) throw error;
    return data ? cleanTicket(data) : null;
  } catch (e) { if (dbErr(e)) return mem.T.find(t => t.token === token) || null; throw e; }
}
async function insertTicket(t) {
  const row = cleanTicket(t);
  if (!hasDb()) { mem.T.push(row); persistMem(); return row; }
  try {
    const { data, error } = await db().from("tickets").insert({
      ref:row.ref, token:row.token, name:row.name, email:row.email, phone:row.phone, cat:row.cat, utr:row.utr,
      shot:row.shot, status:row.status, pay:row.pay, at:row.at, sent:row.sent, emailed:row.emailed, qr_data:row.qr_data
    }).select("*").single();
    if (error) throw error;
    return cleanTicket(data);
  } catch (e) { if (dbErr(e)) { mem.T.push(row); persistMem(); return row; } throw e; }
}
async function updateTicket(ref, patch) {
  if (!hasDb()) { const t = mem.T.find(x=>x.ref===ref); if(!t) return null; Object.assign(t, patch); persistMem(); return cleanTicket(t); }
  try {
    const { data, error } = await db().from("tickets").update(patch).eq("ref", ref).select("*").maybeSingle();
    if (error) throw error;
    return data ? cleanTicket(data) : null;
  } catch (e) { if (dbErr(e)) { const t = mem.T.find(x=>x.ref===ref); if(!t) return null; Object.assign(t, patch); persistMem(); return cleanTicket(t); } throw e; }
}
async function nextRef() {
  const rows = await listTickets();
  const max = rows.reduce((m,t)=>Math.max(m, parseInt(String(t.ref).slice(3),10)||0), 0);
  return ticketRef(max+1);
}
async function makeQrData(token) {
  return QRCode.toDataURL(token, { errorCorrectionLevel:"M", margin:1, width:256, color:{ dark:"#14203f", light:"#ffffff" } });
}

const limiter = (max, windowMs=10*60*1000) => rateLimit({ windowMs, max, standardHeaders:true, legacyHeaders:false, message:{ error:"Too many attempts. Wait and try again." } });
const authStaff = (req,res,next) => {
  cleanSessions();
  const tok = (req.get("authorization") || "").slice(7);
  const exp = sessions.get(tok);
  if (exp && exp > now()) { req.staff = true; return next(); }
  return res.status(401).json({ error:"Staff login expired. Lock and sign in again." });
};

app.get("/api/health", async (req,res) => {
  try { const cfg = await getSettings(); res.json({ ok:true, storage: hasDb() ? "supabase" : "local", ts: now(), cap: cfg.cap }); }
  catch (e) { res.status(500).json({ ok:false, error:"Health check failed." }); }
});

app.get("/api/public", limiter(120), async (req,res) => {
  try {
    const [cfg, rows] = await Promise.all([getSettings(), listTickets()]);
    res.json({ cfg: pubCfg(cfg), used: usedCount(rows) });
  } catch (e) { res.status(500).json({ error:"Could not load event details." }); }
});

app.post("/api/register", limiter(30), async (req,res) => {
  try {
    const b = req.body || {};
    const name = str(b.name, 80);
    const email = str(b.email, 120).toLowerCase();
    const phone = str(b.phone, 14).replace(/[\s-]/g,"").replace(/^(\+91|91|0)(?=\d{10}$)/,"");
    const cat = b.cat === "couple" ? "couple" : (b.cat === "stag" ? "stag" : "");
    const utr = str(b.utr, 20).replace(/\D/g,"");
    const shot = typeof b.shot === "string" && /^data:image\/(jpeg|png|webp);base64,[A-Za-z0-9+/=]+$/.test(b.shot) && b.shot.length < 350000 ? b.shot : "";
    const cfg = await getSettings();
    const rows = await listTickets();
    const price = cfg.prices[cat];
    if (name.length < 2) return res.status(400).json({ error:"Enter your full name." });
    if (!isEmail(email)) return res.status(400).json({ error:"Enter a valid email." });
    if (!isPhone(phone)) return res.status(400).json({ error:"Enter a valid 10-digit mobile number." });
    if (!cat) return res.status(400).json({ error:"Choose a ticket type." });
    if (price > 0 && !isUtr(utr)) return res.status(400).json({ error:"Enter the 12-digit UPI reference." });
    if (usedCount(rows) >= cfg.cap) return res.status(400).json({ error:"All places are taken." });
    if (utr && rows.some(t => t.utr === utr)) return res.status(400).json({ error:"This UPI reference was already used." });
    if (rows.some(t => t.status !== "REVOKED" && t.email.toLowerCase() === email && t.name.toLowerCase() === name.toLowerCase()))
      return res.status(400).json({ error:"A ticket already exists. Use \"My ticket\" to find it." });
    const ref = await nextRef();
    const token = crypto.randomBytes(16).toString("hex");
    const qr_data = await makeQrData(token);
    const t = { ref, token, name, email, phone, cat, utr, shot, status: price > 0 ? "RESERVED" : "ACTIVE", pay: price > 0 ? "PENDING" : "FREE", at: now(), sent:null, emailed:null, qr_data };
    const saved = await insertTicket(t);
    res.json({ ...saved, shot:"" });
  } catch (e) {
    console.error("register_error", e.code || e.message);
    res.status(500).json({ error:"Could not save registration. Try again." });
  }
});

app.post("/api/find", limiter(20), async (req,res) => {
  try {
    const ref = str(req.body?.ref, 20);
    const email = str(req.body?.email, 120).toLowerCase();
    if (!ref || !isEmail(email)) return res.status(400).json({ error:"Enter your ticket number and email." });
    const t = await getTicketByRefEmail(ref, email);
    if (!t) return res.status(404).json({ error:"No ticket matches that number and email." });
    res.json({ ...t, shot:"" });
  } catch (e) { res.status(500).json({ error:"Could not look up ticket." }); }
});

app.post("/api/login", limiter(10), (req,res) => {
  if (!PIN || PIN.length < 4) return res.status(500).json({ error:"Staff PIN is not configured on the server." });
  const pin = str(req.body?.pin, 100);
  if (!safeEq(pin, PIN)) return res.status(401).json({ error:"Wrong PIN. Try again." });
  cleanSessions();
  const token = signToken();
  sessions.set(token, now() + 12 * 3600000);
  res.json({ token });
});

app.get("/api/state", authStaff, async (req,res) => {
  try {
    const [cfg, rows] = await Promise.all([getSettings(), listTickets()]);
    res.json({ cfg, T: rows });
  } catch (e) { res.status(500).json({ error:"Could not load staff data." }); }
});

app.put("/api/state", authStaff, async (req,res) => {
  try {
    const body = req.body || {};
    const cfg = cfgDefaults(body.cfg || {});
    const incoming = Array.isArray(body.T) ? body.T.map(cleanTicket) : null;
    if (!incoming) return res.status(400).json({ error:"Invalid data." });
    await saveSettings(cfg);
    if (!hasDb()) { mem.T = incoming; persistMem(); return res.json({ ok:true }); }

    const existing = await listTickets();
    const byRef = new Map(existing.map(t => [t.ref, t]));
    for (const t of incoming) {
      const old = byRef.get(t.ref);
      if (!old) continue;
      // never downgrade a checked-in ticket from a stale screen
      const status = (old.status === "CHECKED_IN" && t.status === "ACTIVE") ? "CHECKED_IN" : t.status;
      const patch = { status, pay: t.pay, sent: t.sent || old.sent || null, emailed: t.emailed || old.emailed || null, utr: t.utr || old.utr, name: t.name, email: t.email, phone: t.phone, cat: t.cat };
      await db().from("tickets").update(patch).eq("ref", t.ref);
      byRef.delete(t.ref);
    }
    // do not delete rows missing from a stale client; staff dashboard merges.
    res.json({ ok:true });
  } catch (e) { console.error("state_put_error", e.message); res.status(500).json({ error:"Could not save staff data." }); }
});

app.patch("/api/tickets/:ref", authStaff, async (req,res) => {
  try {
    const ref = str(req.params.ref, 20);
    const t = await getTicketByRef(ref);
    if (!t) return res.status(404).json({ error:"Ticket not found." });
    const action = str(req.body?.action, 30);
    const patch = {};
    if (action === "confirm") { patch.status = "ACTIVE"; patch.pay = "PAID"; }
    else if (action === "revoke") { patch.status = "REVOKED"; }
    else if (action === "checkin") {
      if (t.status === "REVOKED" || t.status === "RESERVED") return res.status(400).json({ error:"Ticket is not active." });
      if (t.status === "CHECKED_IN") return res.json({ ...t, already:true });
      patch.status = "CHECKED_IN";
    } else if (action === "mark_sent") { patch.sent = now(); }
    else if (action === "mark_emailed") { patch.emailed = now(); }
    else return res.status(400).json({ error:"Unknown action." });
    const saved = await updateTicket(ref, patch);
    res.json(saved || t);
  } catch (e) { res.status(500).json({ error:"Could not update ticket." }); }
});

app.post("/api/scan", authStaff, limiter(120), async (req,res) => {
  try {
    const code = str(req.body?.code, 120).replace(/[-\s]/g,"").toLowerCase();
    if (!code) return res.status(400).json({ error:"Enter a ticket code." });
    const rows = await listTickets();
    const t = rows.find(x => x.ref.toLowerCase() === str(req.body?.code,120).toLowerCase() || x.token.toLowerCase() === code);
    if (!t) return res.json({ k:"bad", h:"Invalid", m:"No ticket matches that code." });
    if (t.status === "REVOKED") return res.json({ k:"bad", h:"Cancelled", m:`${t.ref} was revoked.`, t });
    if (t.status === "RESERVED") return res.json({ k:"bad", h:"Not paid", m:`${t.ref} - payment not confirmed yet.`, t });
    if (t.status === "CHECKED_IN") return res.json({ k:"warn", h:"Already used", m:`${t.ref} - ${t.name}`, t });
    const saved = await updateTicket(t.ref, { status:"CHECKED_IN" });
    return res.json({ k:"ok", h:"Admit", m:`${t.ref} - ${t.name}`, t: saved || { ...t, status:"CHECKED_IN" } });
  } catch (e) { res.status(500).json({ error:"Could not verify ticket." }); }
});

app.use(express.static(path.join(__dirname, "public"), { extensions:["html"] }));
app.get("*", (req,res) => res.sendFile(path.join(__dirname, "public", "index.html")));

if (require.main === module) {
  app.listen(PORT, () => console.log(`EventPass running on http://localhost:${PORT} (${hasDb() ? "supabase" : "local file"})`));
}
module.exports = app;


