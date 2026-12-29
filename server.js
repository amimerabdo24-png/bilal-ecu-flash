const express = require('express'), multer = require('multer'), fs = require('fs'),
  path = require('path'), crypto = require('crypto');

try { process.loadEnvFile(path.join(__dirname, '.env')); } catch {} // .env اختياري (Node 20.12+)

const PORT = process.env.PORT || 3000;
const DATA = process.env.DATA_DIR || path.join(__dirname, 'data');
const ADMIN_PASSWORD = process.env.ADMIN_PASSWORD;
if (!ADMIN_PASSWORD || ADMIN_PASSWORD.length < 8) {
  console.error('اضبط ADMIN_PASSWORD (8 أحرف على الأقل) / Set ADMIN_PASSWORD (min 8 chars)');
  process.exit(1);
}
const PP_ID = process.env.PAYPAL_CLIENT_ID, PP_SECRET = process.env.PAYPAL_SECRET;
const PP_BASE = process.env.PAYPAL_ENV === 'live' ? 'https://api-m.paypal.com' : 'https://api-m.sandbox.paypal.com';
const ST_KEY = process.env.STRIPE_SECRET_KEY, ST_WH = process.env.STRIPE_WEBHOOK_SECRET;
const CUR = (process.env.CURRENCY || process.env.PAYPAL_CURRENCY || 'USD').toUpperCase();
const SECRET = process.env.SECRET || ADMIN_PASSWORD;
const SITE_URL = (process.env.SITE_URL || process.env.RENDER_EXTERNAL_URL || 'http://localhost:' + PORT).replace(/\/$/, '');
// Phone notification through ntfy.sh (free app). Set NTFY_TOPIC to a long secret name; empty = off.
const NTFY = process.env.NTFY_TOPIC;
function notify(title, msg) {
  if (!NTFY) return;
  fetch('https://ntfy.sh/' + encodeURIComponent(NTFY), { method: 'POST',
    headers: { Title: title, Tags: 'car', Click: SITE_URL + '/admin' }, body: msg, signal: AbortSignal.timeout(10000) })
    .catch(e => console.error('notify', e.message));
}

fs.mkdirSync(path.join(DATA, 'uploads'), { recursive: true });
const DB = path.join(DATA, 'orders.json');
const load = () => { try { return JSON.parse(fs.readFileSync(DB, 'utf8')); } catch { return []; } };
const save = (o) => { fs.writeFileSync(DB + '.tmp', JSON.stringify(o)); fs.renameSync(DB + '.tmp', DB); };
const filePath = (name) => path.join(DATA, 'uploads', path.basename(name));
const rm = (name) => { if (name) fs.rm(filePath(name), { force: true }, () => {}); };

const app = express();
app.set('trust proxy', 1);
app.use((req, res, next) => {
  if (process.env.FORCE_HTTPS === '1' && req.protocol !== 'https')
    return res.redirect(301, 'https://' + req.headers.host + req.originalUrl);
  res.set({
    'X-Content-Type-Options': 'nosniff', 'X-Frame-Options': 'DENY',
    'Referrer-Policy': 'same-origin', 'Strict-Transport-Security': 'max-age=31536000'
  });
  next();
});
// ---- Stripe webhook (needs the raw body, so it must stay above express.json) ----
function stripeSigned(raw, header) {
  const parts = String(header || '').split(',').map(p => p.split('='));
  const ts = (parts.find(p => p[0] === 't') || [])[1];
  if (!ts || !(Math.abs(Date.now() / 1000 - Number(ts)) <= 300)) return false;
  const want = crypto.createHmac('sha256', ST_WH).update(ts + '.').update(raw).digest();
  return parts.some(([k, v]) => {
    if (k !== 'v1') return false;
    const got = Buffer.from(v || '', 'hex');
    return got.length === want.length && crypto.timingSafeEqual(got, want);
  });
}
app.post('/api/stripe/webhook', express.raw({ type: '*/*', limit: '1mb' }), (req, res) => {
  if (!ST_WH || !Buffer.isBuffer(req.body) || !stripeSigned(req.body, req.headers['stripe-signature']))
    return res.status(400).send('bad signature');
  let ev; try { ev = JSON.parse(req.body); } catch { return res.status(400).send('bad json'); }
  if (['checkout.session.completed', 'checkout.session.async_payment_succeeded'].includes(ev.type)) stripePaid(ev.data.object);
  res.json({ received: true });
});
app.use(express.json());

const upload = multer({
  storage: multer.diskStorage({
    destination: path.join(DATA, 'uploads'),
    filename: (q, f, cb) => cb(null, crypto.randomBytes(16).toString('hex'))
  }),
  limits: { fileSize: 50 * 1024 * 1024, files: 1 }
});

// ---- rate limiting (in memory) ----
const hits = new Map();
function limit(key, max, ms) {
  const now = Date.now(), arr = (hits.get(key) || []).filter(t => now - t < ms);
  if (arr.length >= max) return false;
  arr.push(now); hits.set(key, arr); return true;
}

// ---- admin auth ----
const token = crypto.createHmac('sha256', SECRET).update('admin-session').digest('hex');
const isAdmin = (req) => {
  const m = (req.headers.cookie || '').match(/(?:^|; )adm=([a-f0-9]+)/);
  return !!m && m[1].length === token.length &&
    crypto.timingSafeEqual(Buffer.from(m[1]), Buffer.from(token));
};
// Marks the owner's browser so its visits are never counted. Stays after logout; gives no access to anything.
// Lax (not Strict) so it is also sent when the owner opens the site from a link in WhatsApp, Facebook, etc.
const markOwner = (req, res) => res.append('Set-Cookie', `own=1; HttpOnly; SameSite=Lax; Path=/; Max-Age=34560000${req.secure ? '; Secure' : ''}`);
const isOwner = (req) => isAdmin(req) || /(?:^|; )own=1(?:;|$)/.test(req.headers.cookie || '');
const needAdmin = (req, res, next) => isAdmin(req) ? next() : res.status(401).json({ error: 'غير مصرّح' });

app.post('/api/admin/login', (req, res) => {
  if (!limit('login:' + req.ip, 8, 15 * 60 * 1000))
    return res.status(429).json({ error: 'محاولات كثيرة، انتظر قليلاً' });
  const a = Buffer.from(String(req.body.password || '')), b = Buffer.from(ADMIN_PASSWORD);
  const ok = a.length === b.length && crypto.timingSafeEqual(a, b);
  if (!ok) return res.status(401).json({ error: 'كلمة السر غير صحيحة' });
  res.append('Set-Cookie', `adm=${token}; HttpOnly; SameSite=Strict; Path=/; Max-Age=31536000${req.secure ? '; Secure' : ''}`);
  markOwner(req, res);
  res.json({ ok: true });
});
app.post('/api/admin/logout', (req, res) => {
  res.append('Set-Cookie', 'adm=; HttpOnly; SameSite=Strict; Path=/; Max-Age=0');
  res.json({ ok: true });
});

app.get('/api/admin/me', (req, res) => {
  res.set('Cache-Control', 'no-store');
  if (!isAdmin(req)) return res.json({ admin: false });
  markOwner(req, res); // also covers devices that were already logged in
  res.json({ admin: true, newCount: load().filter(o => o.status === 'new').length });
});

// ---- customer: create order ----
const ALPHA = 'ABCDEFGHJKLMNPQRSTUVWXYZ23456789';
const newCode = () => 'AW-' + Array.from(crypto.randomBytes(6), b => ALPHA[b % ALPHA.length]).join('');
const clean = (s, n) => String(s || '').trim().slice(0, n);

app.post('/api/orders', (req, res, next) => {
  if (!limit('order:' + req.ip, 6, 60 * 60 * 1000))
    return res.status(429).json({ error: 'طلبات كثيرة، حاول لاحقاً' });
  next();
}, upload.single('file'), (req, res) => {
  const name = clean(req.body.name, 80), phone = clean(req.body.phone, 20).replace(/[^\d+]/g, ''),
    car = clean(req.body.car, 120), problem = clean(req.body.problem, 1000);
  if (!name || phone.replace(/\D/g, '').length < 8 || !car || !req.file) {
    if (req.file) rm(req.file.filename);
    return res.status(400).json({ error: 'أكمل الاسم والهاتف والسيارة وأرفق الملف' });
  }
  const orders = load();
  const o = {
    id: crypto.randomUUID(), code: newCode(), name, phone, car, problem,
    status: 'new', note: '', createdAt: new Date().toISOString(),
    file: req.file.filename, fileName: path.basename(req.file.originalname || 'file.bin').slice(0, 120),
    fixedFile: null, fixedName: null
  };
  orders.push(o); save(orders);
  notify('New order ' + o.code, o.car + '\n' + o.name + ' - ' + o.phone + (problem ? '\n' + problem.slice(0, 200) : ''));
  res.json({ code: o.code });
});

// ---- customer: track + download fixed file ----
const findCode = (code) => load().find(o => o.code === String(code || '').toUpperCase().trim());
app.get('/api/track/:code', (req, res) => {
  if (!limit('track:' + req.ip, 30, 10 * 60 * 1000)) return res.status(429).json({ error: 'محاولات كثيرة' });
  const o = findCode(req.params.code);
  if (!o) return res.status(404).json({ error: 'لا يوجد طلب بهذا الرقم' });
  res.json({ code: o.code, car: o.car, status: o.status, note: o.note, createdAt: o.createdAt, fixedReady: !!o.fixedFile, fixedName: o.fixedFile ? o.fixedName : null, price: o.price || 0, paid: !!o.paid, currency: CUR });
});
app.get('/api/track/:code/download', (req, res) => {
  const o = findCode(req.params.code);
  if (!o || !o.fixedFile) return res.status(404).send('الملف غير جاهز');
  if (o.price > 0 && !o.paid) return res.status(402).send('يجب الدفع أولاً');
  res.download(filePath(o.fixedFile), o.fixedName);
});

// ---- PayPal ----
app.get('/api/config', (req, res) => res.json({ paypalClientId: PP_ID && PP_SECRET ? PP_ID : null, stripe: !!ST_KEY, currency: CUR }));
async function ppToken() {
  const r = await fetch(PP_BASE + '/v1/oauth2/token', { method: 'POST',
    headers: { Authorization: 'Basic ' + Buffer.from(PP_ID + ':' + PP_SECRET).toString('base64'), 'Content-Type': 'application/x-www-form-urlencoded' },
    body: 'grant_type=client_credentials' });
  if (!r.ok) throw new Error('paypal auth');
  return (await r.json()).access_token;
}
app.post('/api/pay/create', async (req, res) => {
  if (!limit('pay:' + req.ip, 20, 10 * 60 * 1000)) return res.status(429).json({ error: 'many' });
  const o = findCode(req.body.code);
  if (!PP_ID || !PP_SECRET || !o || !(o.price > 0) || o.paid) return res.status(400).json({ error: 'bad' });
  try {
    const tk = await ppToken();
    const r = await fetch(PP_BASE + '/v2/checkout/orders', { method: 'POST',
      headers: { Authorization: 'Bearer ' + tk, 'Content-Type': 'application/json' },
      body: JSON.stringify({ intent: 'CAPTURE', purchase_units: [{ reference_id: o.code, description: 'Billel ECU Flash LLC ' + o.code, amount: { currency_code: CUR, value: o.price.toFixed(2) } }] }) });
    const j = await r.json();
    if (!r.ok || !j.id) throw new Error('create');
    res.json({ id: j.id });
  } catch (e) { console.error('paypal create', e.message); res.status(502).json({ error: 'paypal' }); }
});
app.post('/api/pay/capture', async (req, res) => {
  if (!limit('pay:' + req.ip, 20, 10 * 60 * 1000)) return res.status(429).json({ error: 'many' });
  const orders = load(), code = String(req.body.code || '').toUpperCase().trim(), o = orders.find(x => x.code === code);
  if (!PP_ID || !PP_SECRET || !o || !(o.price > 0) || !req.body.orderID) return res.status(400).json({ error: 'bad' });
  if (o.paid) return res.json({ ok: true });
  try {
    const tk = await ppToken();
    const r = await fetch(PP_BASE + '/v2/checkout/orders/' + encodeURIComponent(req.body.orderID) + '/capture', { method: 'POST',
      headers: { Authorization: 'Bearer ' + tk, 'Content-Type': 'application/json' } });
    const j = await r.json();
    const pu = j.purchase_units && j.purchase_units[0], cap = pu && pu.payments && pu.payments.captures && pu.payments.captures[0];
    const ok = r.ok && j.status === 'COMPLETED' && cap && cap.status === 'COMPLETED' && pu.reference_id === o.code &&
      cap.amount.currency_code === CUR && Number(cap.amount.value) === o.price;
    if (!ok) return res.status(402).json({ error: 'not paid' });
    o.paid = true; o.paidAt = new Date().toISOString(); o.paypalId = cap.id; save(orders); notify('Paid ' + o.code, o.price + ' ' + CUR + ' - PayPal');
    res.json({ ok: true });
  } catch (e) { console.error('paypal capture', e.message); res.status(502).json({ error: 'paypal' }); }
});

// ---- Stripe Checkout ----
const cents = (price) => Math.round(price * 100);
async function stripeApi(method, url, params, idem) {
  const body = params && new URLSearchParams(params).toString();
  const headers = { Authorization: 'Bearer ' + ST_KEY, 'Stripe-Version': '2026-12-16.endive' }; // pinned: Stripe changes parameters between versions
  if (body) headers['Content-Type'] = 'application/x-www-form-urlencoded';
  if (idem) headers['Idempotency-Key'] = crypto.createHash('sha256').update(idem + body).digest('hex');
  const r = await fetch('https://api.stripe.com/v1/' + url, { method, headers, body, signal: AbortSignal.timeout(15000) });
  const j = await r.json();
  if (!r.ok) throw Object.assign(new Error((j.error && j.error.message) || 'stripe ' + r.status), { status: r.status });
  return j;
}
// Marks the order paid only if Stripe says so and the amount matches. Safe to call twice.
function stripePaid(s) {
  if (s.payment_status !== 'paid') return false;
  const orders = load(), o = orders.find(x => x.code === s.client_reference_id);
  if (!o) { console.error('stripe: paid session without order', s.id); return false; }
  if (o.paid) { if (o.stripeSession !== s.id || !o.stripePaymentId) console.error('stripe: order paid twice?', o.code, s.id); return true; }
  if (s.amount_total !== cents(o.price || 0) || s.currency !== CUR.toLowerCase()) {
    console.error('stripe: amount mismatch, check manually', o.code, s.id); return false;
  }
  o.paid = true; o.paidAt = new Date().toISOString(); o.stripeSession = s.id; o.stripePaymentId = s.payment_intent;
  save(orders); notify('Paid ' + o.code, o.price + ' ' + CUR + ' - Stripe'); return true;
}
const stripeSession = (id) => stripeApi('GET', 'checkout/sessions/' + encodeURIComponent(id))
  .catch(e => { if (e.status === 404) return null; throw e; });

app.post('/api/pay/stripe', async (req, res) => {
  if (!limit('pay:' + req.ip, 20, 10 * 60 * 1000)) return res.status(429).json({ error: 'many' });
  const o = findCode(req.body.code);
  if (!ST_KEY || !o || !(o.price > 0) || o.paid) return res.status(400).json({ error: 'bad' });
  const back = SITE_URL + '/?order=' + o.code + '&pay=';
  try {
    // Reuse the open session so that a customer with two tabs cannot pay twice.
    const old = o.stripeSession ? await stripeSession(o.stripeSession) : null;
    if (old && stripePaid(old)) return res.json({ url: back + 'ok#track' });
    if (old && old.status === 'open' && old.amount_total === cents(o.price) && old.currency === CUR.toLowerCase())
      return res.json({ url: old.url });
    const s = await stripeApi('POST', 'checkout/sessions', {
      mode: 'payment', 'allowed_payment_method_types[0]': 'card', client_reference_id: o.code,
      'line_items[0][quantity]': 1,
      'line_items[0][price_data][currency]': CUR.toLowerCase(),
      'line_items[0][price_data][unit_amount]': cents(o.price),
      'line_items[0][price_data][product_data][name]': 'ECU file ' + o.code,
      'payment_intent_data[metadata][order]': o.code,
      success_url: back + 'ok#track', cancel_url: back + 'cancel#track'
    }, (o.stripeSession || '') + o.id);
    const orders = load(), cur = orders.find(x => x.id === o.id); // reload: the file may have changed while waiting
    if (!cur || cur.paid || cur.price !== o.price) {
      await stripeApi('POST', 'checkout/sessions/' + s.id + '/expire');
      return res.status(409).json({ error: 'changed' });
    }
    cur.stripeSession = s.id; save(orders);
    res.json({ url: s.url });
  } catch (e) { console.error('stripe create', e.message); res.status(502).json({ error: 'stripe' }); }
});
// Called when the customer comes back, in case the webhook is late or not set up.
app.post('/api/pay/stripe/confirm', async (req, res) => {
  if (!limit('pay:' + req.ip, 20, 10 * 60 * 1000)) return res.status(429).json({ error: 'many' });
  const o = findCode(req.body.code);
  if (!ST_KEY || !o || !o.stripeSession) return res.status(400).json({ error: 'bad' });
  if (o.paid) return res.json({ paid: true });
  try {
    const s = await stripeSession(o.stripeSession);
    res.json({ paid: !!s && stripePaid(s) });
  } catch (e) { console.error('stripe confirm', e.message); res.status(502).json({ error: 'stripe' }); }
});
// Before a price change or a delete: close the open payment page. False = it was already paid.
async function stripeClose(o) {
  if (!ST_KEY || !o.stripeSession || o.paid) return true;
  const s = await stripeSession(o.stripeSession);
  if (s && s.status === 'open') await stripeApi('POST', 'checkout/sessions/' + s.id + '/expire');
  return !(s && stripePaid(s));
}

// ---- admin ----
app.get('/api/admin/orders', needAdmin, (req, res) =>
  res.json(load().reverse().map(({ file, fixedFile, ...o }) => ({ ...o, hasOriginal: !!file, hasFixed: !!fixedFile }))));
app.post('/api/admin/orders', needAdmin, upload.single('file'), (req, res) => {
  const name = clean(req.body.name, 80), phone = clean(req.body.phone, 20).replace(/[^\d+]/g, ''), car = clean(req.body.car, 120);
  if (!name || !car) { if (req.file) rm(req.file.filename); return res.status(400).json({ error: 'الاسم والسيارة مطلوبان' }); }
  const orders = load();
  const o = { id: crypto.randomUUID(), code: newCode(), name, phone, car, problem: clean(req.body.problem, 1000), status: 'new', note: '',
    createdAt: new Date().toISOString(), file: req.file ? req.file.filename : null,
    fileName: req.file ? path.basename(req.file.originalname || 'file.bin').slice(0, 120) : '', fixedFile: null, fixedName: null };
  orders.push(o); save(orders); res.json({ code: o.code });
});
app.get('/api/admin/orders/:id/original', needAdmin, (req, res) => {
  const o = load().find(x => x.id === req.params.id);
  if (!o || !o.file) return res.status(404).send('غير موجود');
  res.download(filePath(o.file), o.fileName);
});
app.get('/api/admin/orders/:id/fixed', needAdmin, (req, res) => {
  const o = load().find(x => x.id === req.params.id);
  if (!o || !o.fixedFile) return res.status(404).send('غير موجود');
  res.download(filePath(o.fixedFile), o.fixedName);
});
app.post('/api/admin/orders/:id/fixed', needAdmin, upload.single('file'), (req, res) => {
  const orders = load(), o = orders.find(x => x.id === req.params.id);
  if (!o || !req.file) { if (req.file) rm(req.file.filename); return res.status(400).json({ error: 'بيانات ناقصة' }); }
  rm(o.fixedFile);
  o.fixedFile = req.file.filename;
  o.fixedName = path.basename(req.file.originalname || 'fixed.bin').slice(0, 120);
  o.status = 'done';
  if (req.body.note) o.note = clean(req.body.note, 500);
  save(orders); res.json({ ok: true });
});
app.patch('/api/admin/orders/:id', needAdmin, async (req, res) => {
  const before = load().find(x => x.id === req.params.id);
  if (before && req.body.price !== undefined && Number(req.body.price) !== before.price) {
    try { if (!await stripeClose(before)) return res.status(400).json({ error: 'الزبون دفع للتو، حدّث الصفحة' }); }
    catch (e) { console.error('stripe close', e.message); return res.status(502).json({ error: 'تعذّر الاتصال بـ Stripe، حاول مرة أخرى' }); }
  }
  const orders = load(), o = orders.find(x => x.id === req.params.id);
  if (!o) return res.status(404).json({ error: 'غير موجود' });
  if (['new', 'working', 'done'].includes(req.body.status)) o.status = req.body.status;
  if (req.body.price !== undefined) {
    const p = Math.round(Number(req.body.price) * 100) / 100;
    if (o.paid || !(p >= 0 && p <= 100000)) return res.status(400).json({ error: 'السعر غير صالح أو الطلب مدفوع' });
    o.price = p;
  }
  if (typeof req.body.note === 'string') o.note = clean(req.body.note, 500);
  save(orders); res.json({ ok: true });
});
app.delete('/api/admin/orders/:id', needAdmin, async (req, res) => {
  const before = load().find(x => x.id === req.params.id);
  try { if (before && !await stripeClose(before)) return res.status(400).json({ error: 'الزبون دفع للتو، حدّث الصفحة' }); }
  catch (e) { console.error('stripe close', e.message); return res.status(502).json({ error: 'تعذّر الاتصال بـ Stripe، حاول مرة أخرى' }); }
  const orders = load(), i = orders.findIndex(x => x.id === req.params.id);
  if (i < 0) return res.status(404).json({ error: 'غير موجود' });
  rm(orders[i].file); rm(orders[i].fixedFile);
  orders.splice(i, 1); save(orders); res.json({ ok: true });
});

// ---- SEO + static ----
app.get('/robots.txt', (q, r) => r.type('text/plain').send(`User-agent: *\nDisallow: /admin\nDisallow: /api/\nSitemap: ${SITE_URL}/sitemap.xml\n`));
app.get('/sitemap.xml', (q, r) => r.type('application/xml').send(
  `<?xml version="1.0" encoding="UTF-8"?><urlset xmlns="http://www.sitemaps.org/schemas/sitemap/0.9"><url><loc>${SITE_URL}/</loc></url></urlset>`));
app.get('/admin', (q, r) => r.sendFile(path.join(__dirname, 'public', 'admin.html')));

// ---- visitor counter (home page only; every visit counts; skips bots and the admin) ----
const STATS = path.join(DATA, 'stats.json');
let stats; try { stats = JSON.parse(fs.readFileSync(STATS, 'utf8')); } catch { stats = { total: 0, days: {} }; }
const BOT = /bot|crawl|spider|slurp|curl|wget|python|node-fetch|axios|go-http|java\/|headless|lighthouse|monitor|preview|facebookexternalhit|whatsapp|telegram/i;
const dayKey = (t = Date.now()) => new Date(t + 3600e3).toISOString().slice(0, 10); // Algeria time (UTC+1)
app.get('/', (req, res, next) => {
  try {
    const ua = req.get('user-agent') || '';
    if (ua && !BOT.test(ua) && !isOwner(req)) {
      const d = dayKey(), who = crypto.createHmac('sha256', SECRET || 'x').update(req.ip + '|' + ua).digest('hex').slice(0, 12);
      const list = stats.days[d] || (stats.days[d] = []);
      list.push(who); stats.total++; // every visit counts, even the same person again
      const keep = Object.keys(stats.days).sort().slice(-60); // keep 60 days
      stats.days = Object.fromEntries(keep.map(k => [k, stats.days[k]]));
      fs.writeFile(STATS, JSON.stringify(stats), () => {});
    }
  } catch (e) { console.error('stats', e.message); }
  next();
});
app.get('/api/admin/stats', needAdmin, (req, res) => {
  const n = (k) => (stats.days[k] || []).length;
  const last7 = Array.from({ length: 7 }, (_, i) => dayKey(Date.now() - i * 864e5));
  res.json({ today: n(last7[0]), week: last7.reduce((s, k) => s + n(k), 0), total: stats.total,
    days: last7.map(k => ({ date: k, count: n(k) })) });
});

// ---- visitors who chose to leave their email (the address is typed by the visitor, not verified) ----
const VIS = path.join(DATA, 'visitors.json');
const loadVis = () => { try { return JSON.parse(fs.readFileSync(VIS, 'utf8')); } catch { return []; } };
const saveVis = (v) => { fs.writeFileSync(VIS + '.tmp', JSON.stringify(v)); fs.renameSync(VIS + '.tmp', VIS); };
app.post('/api/visitor', (req, res) => {
  if (!limit('visitor:' + req.ip, 20, 60 * 60 * 1000)) return res.status(429).json({ error: 'محاولات كثيرة' });
  const email = clean(req.body.email, 255).toLowerCase(), name = clean(req.body.name, 80);
  if (email.length > 254 || !/^[^\s@<>"]+@[^\s@<>"]+\.[^\s@<>"]{2,}$/.test(email)) return res.status(400).json({ error: 'الإيميل غير صحيح' });
  const all = loadVis(), now = new Date().toISOString();
  let v = all.find(x => x.email === email);
  if (!v) {
    if (all.length >= 5000) return res.status(503).json({ error: 'القائمة ممتلئة' });
    v = { id: crypto.randomUUID(), email, name: '', first: now, visits: 0 }; all.push(v);
  }
  if (name) v.name = name;
  v.last = now; v.visits++;
  saveVis(all); res.json({ ok: true });
});
app.get('/api/admin/visitors', needAdmin, (req, res) => {
  res.set('Cache-Control', 'no-store');
  res.json(loadVis().sort((a, b) => b.last.localeCompare(a.last)));
});
app.delete('/api/admin/visitors/:id', needAdmin, (req, res) => {
  const all = loadVis(), i = all.findIndex(x => x.id === req.params.id);
  if (i < 0) return res.status(404).json({ error: 'غير موجود' });
  all.splice(i, 1); saveVis(all); res.json({ ok: true });
});
app.use(express.static(path.join(__dirname, 'public')));

app.use((err, req, res, next) => {
  if (err.code === 'LIMIT_FILE_SIZE') return res.status(413).json({ error: 'الملف أكبر من 50 ميغابايت' });
  console.error(err); res.status(500).json({ error: 'خطأ في الخادم' });
});
app.listen(PORT, () => console.log('Running on port ' + PORT));
