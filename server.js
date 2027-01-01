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

const TMP = path.join(DATA, 'tmp'); // uploads wait here until they are stored
fs.mkdirSync(TMP, { recursive: true });
let store; try { store = require('./store')(DATA); } catch (e) { console.error(e.message); process.exit(1); }
const rmTmp = (f) => { if (f) fs.rm(f.path, { force: true }, () => {}); };
const rm = (name) => { if (name) store.delFile(name).catch(e => console.error('delete file', e.message)); };
// Stores the uploaded file, then runs fn; if fn fails the stored file is removed again.
async function keepFile(f, fn) {
  try {
    await store.putFile(f.filename, f.path);
    try { return await fn(); } catch (e) { rm(f.filename); throw e; }
  } finally { rmTmp(f); }
}
const h = (fn) => (req, res, next) => Promise.resolve(fn(req, res, next)).catch(next); // async errors go to the error handler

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
app.post('/api/stripe/webhook', express.raw({ type: '*/*', limit: '1mb' }), h(async (req, res) => {
  if (!ST_WH || !Buffer.isBuffer(req.body) || !stripeSigned(req.body, req.headers['stripe-signature']))
    return res.status(400).send('bad signature');
  let ev; try { ev = JSON.parse(req.body); } catch { return res.status(400).send('bad json'); }
  if (['checkout.session.completed', 'checkout.session.async_payment_succeeded'].includes(ev.type)) await stripePaid(ev.data.object);
  res.json({ received: true });
}));
app.use(express.json());

const upload = multer({
  storage: multer.diskStorage({
    destination: TMP,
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

app.get('/api/admin/me', h(async (req, res) => {
  res.set('Cache-Control', 'no-store');
  if (!isAdmin(req)) return res.json({ admin: false });
  markOwner(req, res); // also covers devices that were already logged in
  res.json({ admin: true, newCount: (await store.list()).filter(o => o.status === 'new').length });
}));

// ---- customer: create order ----
const ALPHA = 'ABCDEFGHJKLMNPQRSTUVWXYZ23456789';
const newCode = () => 'AW-' + Array.from(crypto.randomBytes(6), b => ALPHA[b % ALPHA.length]).join('');
const clean = (s, n) => String(s || '').replace(/\0/g, '').trim().slice(0, n);
const fileLabel = (f, def) => clean(path.basename(f.originalname || ''), 120) || def;

app.post('/api/orders', (req, res, next) => {
  if (!limit('order:' + req.ip, 6, 60 * 60 * 1000))
    return res.status(429).json({ error: 'طلبات كثيرة، حاول لاحقاً' });
  next();
}, upload.single('file'), h(async (req, res) => {
  const name = clean(req.body.name, 80), phone = clean(req.body.phone, 20).replace(/[^\d+]/g, ''),
    car = clean(req.body.car, 120), problem = clean(req.body.problem, 1000);
  const later = req.body.fileLater === '1'; // phone could not open its files: the customer sends the file on WhatsApp
  if (!name || phone.replace(/\D/g, '').length < 8 || !car || (!req.file && !later)) {
    rmTmp(req.file);
    return res.status(400).json({ error: 'أكمل الاسم والهاتف والسيارة وأرفق الملف' });
  }
  const o = {
    id: crypto.randomUUID(), code: newCode(), name, phone, car, problem,
    status: 'new', note: '', createdAt: new Date().toISOString(),
    file: req.file ? req.file.filename : null, fileName: req.file ? fileLabel(req.file, 'file.bin') : '',
    fixedFile: null, fixedName: null
  };
  if (req.file) await keepFile(req.file, () => store.add(o)); else await store.add(o);
  notify('New order ' + o.code + (o.file ? '' : ' (file on WhatsApp)'), o.car + '\n' + o.name + ' - ' + o.phone + (problem ? '\n' + problem.slice(0, 200) : ''));
  res.json({ code: o.code });
}));

// ---- customer: track + download fixed file ----
const findCode = (code) => store.byCode(clean(code, 40).toUpperCase());
app.get('/api/track/:code', h(async (req, res) => {
  if (!limit('track:' + req.ip, 30, 10 * 60 * 1000)) return res.status(429).json({ error: 'محاولات كثيرة' });
  const o = await findCode(req.params.code);
  if (!o) return res.status(404).json({ error: 'لا يوجد طلب بهذا الرقم' });
  res.json({ code: o.code, car: o.car, status: o.status, note: o.note, createdAt: o.createdAt, fixedReady: !!o.fixedFile, fixedName: o.fixedFile ? o.fixedName : null, price: o.price || 0, paid: !!o.paid, currency: CUR });
}));
app.get('/api/track/:code/download', h(async (req, res) => {
  const o = await findCode(req.params.code);
  if (!o || !o.fixedFile) return res.status(404).send('الملف غير جاهز');
  if (o.price > 0 && !o.paid) return res.status(402).send('يجب الدفع أولاً');
  if (!await store.sendFile(res, o.fixedFile, o.fixedName)) res.status(404).send('الملف غير جاهز');
}));

// ---- PayPal ----
app.get('/api/config', (req, res) => res.json({ paypalClientId: PP_ID && PP_SECRET ? PP_ID : null, stripe: !!ST_KEY, currency: CUR }));
async function ppToken() {
  const r = await fetch(PP_BASE + '/v1/oauth2/token', { method: 'POST',
    headers: { Authorization: 'Basic ' + Buffer.from(PP_ID + ':' + PP_SECRET).toString('base64'), 'Content-Type': 'application/x-www-form-urlencoded' },
    body: 'grant_type=client_credentials' });
  if (!r.ok) throw new Error('paypal auth');
  return (await r.json()).access_token;
}
app.post('/api/pay/create', h(async (req, res) => {
  if (!limit('pay:' + req.ip, 20, 10 * 60 * 1000)) return res.status(429).json({ error: 'many' });
  const o = await findCode(req.body.code);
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
}));
app.post('/api/pay/capture', h(async (req, res) => {
  if (!limit('pay:' + req.ip, 20, 10 * 60 * 1000)) return res.status(429).json({ error: 'many' });
  const o = await findCode(req.body.code);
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
    await store.edit(o.id, x => { x.paid = true; x.paidAt = new Date().toISOString(); x.paypalId = cap.id; }); notify('Paid ' + o.code, o.price + ' ' + CUR + ' - PayPal');
    res.json({ ok: true });
  } catch (e) { console.error('paypal capture', e.message); res.status(502).json({ error: 'paypal' }); }
}));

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
async function stripePaid(s) {
  if (s.payment_status !== 'paid') return false;
  const found = await findCode(s.client_reference_id);
  if (!found) { console.error('stripe: paid session without order', s.id); return false; }
  let ok = false, first = false;
  const o = await store.edit(found.id, o => {
    if (o.paid) { if (o.stripeSession !== s.id || !o.stripePaymentId) console.error('stripe: order paid twice?', o.code, s.id); ok = true; return false; }
    if (s.amount_total !== cents(o.price || 0) || s.currency !== CUR.toLowerCase()) {
      console.error('stripe: amount mismatch, check manually', o.code, s.id); return false;
    }
    o.paid = true; o.paidAt = new Date().toISOString(); o.stripeSession = s.id; o.stripePaymentId = s.payment_intent;
    ok = first = true;
  });
  if (first) notify('Paid ' + o.code, o.price + ' ' + CUR + ' - Stripe');
  return ok;
}
const stripeSession = (id) => stripeApi('GET', 'checkout/sessions/' + encodeURIComponent(id))
  .catch(e => { if (e.status === 404) return null; throw e; });

app.post('/api/pay/stripe', h(async (req, res) => {
  if (!limit('pay:' + req.ip, 20, 10 * 60 * 1000)) return res.status(429).json({ error: 'many' });
  const o = await findCode(req.body.code);
  if (!ST_KEY || !o || !(o.price > 0) || o.paid) return res.status(400).json({ error: 'bad' });
  const back = SITE_URL + '/?order=' + o.code + '&pay=';
  try {
    // Reuse the open session so that a customer with two tabs cannot pay twice.
    const old = o.stripeSession ? await stripeSession(o.stripeSession) : null;
    if (old && await stripePaid(old)) return res.json({ url: back + 'ok#track' });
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
    let same = false; // the order may have changed while waiting
    await store.edit(o.id, cur => { if (cur.paid || cur.price !== o.price) return false; same = true; cur.stripeSession = s.id; });
    if (!same) {
      await stripeApi('POST', 'checkout/sessions/' + s.id + '/expire');
      return res.status(409).json({ error: 'changed' });
    }
    res.json({ url: s.url });
  } catch (e) { console.error('stripe create', e.message); res.status(502).json({ error: 'stripe' }); }
}));
// Called when the customer comes back, in case the webhook is late or not set up.
app.post('/api/pay/stripe/confirm', h(async (req, res) => {
  if (!limit('pay:' + req.ip, 20, 10 * 60 * 1000)) return res.status(429).json({ error: 'many' });
  const o = await findCode(req.body.code);
  if (!ST_KEY || !o || !o.stripeSession) return res.status(400).json({ error: 'bad' });
  if (o.paid) return res.json({ paid: true });
  try {
    const s = await stripeSession(o.stripeSession);
    res.json({ paid: !!s && await stripePaid(s) });
  } catch (e) { console.error('stripe confirm', e.message); res.status(502).json({ error: 'stripe' }); }
}));
// Before a price change or a delete: close the open payment page. False = it was already paid.
async function stripeClose(o) {
  if (!ST_KEY || !o.stripeSession || o.paid) return true;
  const s = await stripeSession(o.stripeSession);
  if (s && s.status === 'open') await stripeApi('POST', 'checkout/sessions/' + s.id + '/expire');
  return !(s && await stripePaid(s));
}

// ---- admin ----
app.get('/api/admin/orders', needAdmin, h(async (req, res) =>
  res.json((await store.list()).reverse().map(({ file, fixedFile, ...o }) => ({ ...o, hasOriginal: !!file, hasFixed: !!fixedFile })))));
app.post('/api/admin/orders', needAdmin, upload.single('file'), h(async (req, res) => {
  const name = clean(req.body.name, 80), phone = clean(req.body.phone, 20).replace(/[^\d+]/g, ''), car = clean(req.body.car, 120);
  if (!name || !car) { rmTmp(req.file); return res.status(400).json({ error: 'الاسم والسيارة مطلوبان' }); }
  const o = { id: crypto.randomUUID(), code: newCode(), name, phone, car, problem: clean(req.body.problem, 1000), status: 'new', note: '',
    createdAt: new Date().toISOString(), file: req.file ? req.file.filename : null,
    fileName: req.file ? fileLabel(req.file, 'file.bin') : '', fixedFile: null, fixedName: null };
  if (req.file) await keepFile(req.file, () => store.add(o)); else await store.add(o);
  res.json({ code: o.code });
}));
app.get('/api/admin/orders/:id/original', needAdmin, h(async (req, res) => {
  const o = await store.byId(req.params.id);
  if (!o || !o.file) return res.status(404).send('غير موجود');
  if (!await store.sendFile(res, o.file, o.fileName)) res.status(404).send('غير موجود');
}));
app.get('/api/admin/orders/:id/fixed', needAdmin, h(async (req, res) => {
  const o = await store.byId(req.params.id);
  if (!o || !o.fixedFile) return res.status(404).send('غير موجود');
  if (!await store.sendFile(res, o.fixedFile, o.fixedName)) res.status(404).send('غير موجود');
}));
app.post('/api/admin/orders/:id/fixed', needAdmin, upload.single('file'), h(async (req, res) => {
  if (!req.file || !await store.byId(req.params.id)) { rmTmp(req.file); return res.status(400).json({ error: 'بيانات ناقصة' }); }
  let old;
  await keepFile(req.file, async () => {
    const o = await store.edit(req.params.id, o => {
      old = o.fixedFile;
      o.fixedFile = req.file.filename;
      o.fixedName = fileLabel(req.file, 'fixed.bin');
      o.status = 'done';
      if (req.body.note) o.note = clean(req.body.note, 500);
    });
    if (!o) throw new Error('order deleted during upload');
  });
  rm(old); res.json({ ok: true });
}));
app.patch('/api/admin/orders/:id', needAdmin, h(async (req, res) => {
  const before = await store.byId(req.params.id);
  if (before && req.body.price !== undefined && Number(req.body.price) !== before.price) {
    try { if (!await stripeClose(before)) return res.status(400).json({ error: 'الزبون دفع للتو، حدّث الصفحة' }); }
    catch (e) { console.error('stripe close', e.message); return res.status(502).json({ error: 'تعذّر الاتصال بـ Stripe، حاول مرة أخرى' }); }
  }
  let bad = false;
  const o = await store.edit(req.params.id, o => {
    if (req.body.price !== undefined) {
      const p = Math.round(Number(req.body.price) * 100) / 100;
      if (o.paid || !(p >= 0 && p <= 100000)) { bad = true; return false; }
      o.price = p;
    }
    if (['new', 'working', 'done'].includes(req.body.status)) o.status = req.body.status;
    if (typeof req.body.note === 'string') o.note = clean(req.body.note, 500);
  });
  if (!o) return res.status(404).json({ error: 'غير موجود' });
  if (bad) return res.status(400).json({ error: 'السعر غير صالح أو الطلب مدفوع' });
  res.json({ ok: true });
}));
app.delete('/api/admin/orders/:id', needAdmin, h(async (req, res) => {
  const before = await store.byId(req.params.id);
  try { if (before && !await stripeClose(before)) return res.status(400).json({ error: 'الزبون دفع للتو، حدّث الصفحة' }); }
  catch (e) { console.error('stripe close', e.message); return res.status(502).json({ error: 'تعذّر الاتصال بـ Stripe، حاول مرة أخرى' }); }
  const o = await store.remove(req.params.id);
  if (!o) return res.status(404).json({ error: 'غير موجود' });
  rm(o.file); rm(o.fixedFile);
  res.json({ ok: true });
}));

// ---- SEO + static ----
app.get('/robots.txt', (q, r) => r.type('text/plain').send(`User-agent: *\nDisallow: /admin\nDisallow: /api/\nSitemap: ${SITE_URL}/sitemap.xml\n`));
app.get('/sitemap.xml', (q, r) => r.type('application/xml').send(
  `<?xml version="1.0" encoding="UTF-8"?><urlset xmlns="http://www.sitemaps.org/schemas/sitemap/0.9"><url><loc>${SITE_URL}/</loc></url></urlset>`));
app.get('/admin', (q, r) => r.sendFile(path.join(__dirname, 'public', 'admin.html')));

// ---- visitor counter: a visit counts once, and only after a person touches, scrolls or types (see /api/seen) ----
const BOT = /bot|crawl|spider|slurp|curl|wget|python|node-fetch|axios|go-http|java\/|headless|lighthouse|monitor|preview|facebookexternalhit|whatsapp|telegram|gpt|openai|claude|anthropic|perplexity|gemini|puppeteer|playwright|selenium|phantom/i;
const dayKey = (t = Date.now()) => new Date(t + 3600e3).toISOString().slice(0, 10); // Algeria time (UTC+1)
app.get('/api/admin/stats', needAdmin, h(async (req, res) => {
  const stats = await store.visits(), n = (k) => stats.days[k] || 0;
  const last7 = Array.from({ length: 7 }, (_, i) => dayKey(Date.now() - i * 864e5));
  res.json({ today: n(last7[0]), week: last7.reduce((s, k) => s + n(k), 0), total: stats.total,
    days: last7.map(k => ({ date: k, count: n(k) })) });
}));
// ---- visit list: device, app, source and what the visitor did. No name, no IP address, nothing kept on the visitor's device. ----
const srcOf = (ua, ref) => {
  if (/FBAN|FBAV|FB_IAB/i.test(ua)) return 'facebook';
  if (/Instagram/i.test(ua)) return 'instagram';
  if (/tiktok|musical_ly|bytedance|trill/i.test(ua)) return 'tiktok';
  let host = ''; try { host = new URL(ref).hostname; } catch {}
  const own = new URL(SITE_URL).hostname;
  if (!host || host === own) return 'direct';
  const m = host.match(/facebook|instagram|tiktok|google|whatsapp|youtube|bing/);
  return m ? m[0] : clean(host, 60);
};
app.post('/api/seen', h(async (req, res) => {
  const ua = req.get('user-agent') || '', b = req.body || {};
  res.status(204).end(); // the page does not wait
  if (b.moved !== true) return;
  if (!ua || BOT.test(ua) || isOwner(req) || !/^[a-f0-9]{24}$/.test(b.id) || !limit('seen:' + req.ip, 100, 10 * 60 * 1000)) return;
  try { if (await store.seen(b.id, {
    device: /iPhone|iPad|iPod/.test(ua) ? 'iphone' : /Android/.test(ua) ? 'android' : 'pc',
    browser: /SamsungBrowser/.test(ua) ? 'Samsung' : /Edg/.test(ua) ? 'Edge' : /OPR|Opera/.test(ua) ? 'Opera' : /Firefox|FxiOS/.test(ua) ? 'Firefox' : /Chrome|CriOS/.test(ua) ? 'Chrome' : /Safari/.test(ua) ? 'Safari' : '',
    from: srcOf(ua, b.ref), tz: /^[A-Za-z_]+(\/[\w+-]+){0,2}$/.test(b.tz) ? clean(b.tz, 40) : '',
    secs: Math.min(7200, Math.max(0, Math.round(Number(b.secs)) || 0)), form: b.form === true, wa: b.wa === true
  })) await store.visit(dayKey()); } catch (e) { console.error('visit list', e.message); }
}));
app.get('/api/admin/visits', needAdmin, h(async (req, res) => res.set('Cache-Control', 'no-store').json(await store.seenList(30))));
const FILE_LIMIT = 5e9; // Neon free plan: 5 GB of files
app.get('/api/admin/usage', needAdmin, h(async (req, res) => res.json({ used: await store.usage(), limit: FILE_LIMIT })));
app.use(express.static(path.join(__dirname, 'public'), {
  // images rarely change: let browsers keep them 7 days so repeat visits load fast
  setHeaders: (res, p) => { if (/\.(jpe?g|png|webp|svg|ico)$/i.test(p)) res.set('Cache-Control', 'public, max-age=604800'); }
}));

app.use((err, req, res, next) => {
  if (err.code === 'LIMIT_FILE_SIZE') return res.status(413).json({ error: 'الملف أكبر من 50 ميغابايت' });
  console.error(err); if (res.headersSent) return next(err);
  res.status(500).json({ error: 'خطأ في الخادم' });
});
// ---- stay awake: Render's free plan stops the site after 15 minutes without a request, so it asks for its own page every 3 minutes. ----
// Day and night: about 744 of the 750 free hours a month. If the site does stop, keep-awake.yml or a visitor wakes it.
if (process.env.RENDER_EXTERNAL_URL) setInterval(() => {
  fetch(process.env.RENDER_EXTERNAL_URL.replace(/\/$/, '') + '/robots.txt', { signal: AbortSignal.timeout(20000) })
    .then(r => r.text()).catch(e => console.error('stay awake', e.message));
}, 3 * 60 * 1000);
(async () => {
  for (let i = 1; ; i++) {
    try { await store.init(); break; } catch (e) {
      console.error('storage not ready (try ' + i + ')', e.message);
      if (i === 5) process.exit(1);
      await new Promise(r => setTimeout(r, 3000));
    }
  }
  app.listen(PORT, () => console.log('Running on port ' + PORT + ' - storage: ' + store.kind));
})();
