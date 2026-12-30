// Where orders, customer files and visit counts are kept.
// DATABASE_URL set   -> Neon: Postgres for the data, Object Storage (S3 API) for the files.
// DATABASE_URL empty -> the local data folder (for trying the site on your own computer).
const fs = require('fs'), path = require('path'), { pipeline } = require('stream/promises');

function localStore(dir) {
  const up = path.join(dir, 'uploads'), DB = path.join(dir, 'orders.json'), ST = path.join(dir, 'stats.json'), VL = path.join(dir, 'visit-log.json');
  fs.mkdirSync(up, { recursive: true });
  const read = (f, def) => { try { return JSON.parse(fs.readFileSync(f, 'utf8')); } catch { return def; } };
  const write = (f, v) => { fs.writeFileSync(f + '.tmp', JSON.stringify(v)); fs.renameSync(f + '.tmp', f); };
  const file = (name) => path.join(up, path.basename(name));
  return {
    kind: 'local folder',
    async init() {},
    async list() { return read(DB, []); },
    async byCode(code) { return read(DB, []).find(o => o.code === code); },
    async byId(id) { return read(DB, []).find(o => o.id === id); },
    async add(o) { const all = read(DB, []); all.push(o); write(DB, all); },
    async edit(id, fn) {
      const all = read(DB, []), o = all.find(x => x.id === id);
      if (!o) return null;
      if (fn(o) !== false) write(DB, all);
      return o;
    },
    async remove(id) {
      const all = read(DB, []), i = all.findIndex(x => x.id === id);
      if (i < 0) return null;
      const [o] = all.splice(i, 1); write(DB, all); return o;
    },
    async putFile(name, from) { fs.renameSync(from, file(name)); },
    async getFile(name) {
      if (!fs.existsSync(file(name))) return null;
      return { size: fs.statSync(file(name)).size, body: fs.createReadStream(file(name)) };
    },
    async delFile(name) { fs.rmSync(file(name), { force: true }); },
    async usage() { return fs.readdirSync(up).reduce((n, f) => n + fs.statSync(file(f)).size, 0); },
    async visit(day) {
      const s = read(ST, { total: 0, days: {} });
      (s.days[day] || (s.days[day] = [])).push(1); s.total++; write(ST, s);
    },
    async visits() {
      const s = read(ST, { total: 0, days: {} });
      return { total: s.total, days: Object.fromEntries(Object.entries(s.days).map(([d, l]) => [d, l.length])) };
    },
    async seen(id, v) {
      const all = read(VL, []), old = all.find(x => x.id === id);
      if (old) Object.assign(old, v); else all.push({ id, at: new Date().toISOString(), ...v });
      write(VL, all.filter(x => Date.now() - new Date(x.at) < 30 * 864e5));
      return !old;
    },
    async seenList(n) { return read(VL, []).slice(-n).reverse().map(({ id, ...v }) => v); }
  };
}

function neonStore(env) {
  const need = ['AWS_ENDPOINT_URL_S3', 'AWS_REGION', 'AWS_ACCESS_KEY_ID', 'AWS_SECRET_ACCESS_KEY', 'S3_BUCKET'].filter(k => !env[k]);
  if (need.length) throw new Error('DATABASE_URL is set but these are missing: ' + need.join(', '));
  const { Pool } = require('pg');
  const { S3Client, PutObjectCommand, GetObjectCommand, DeleteObjectCommand, ListObjectsV2Command } = require('@aws-sdk/client-s3');
  const pool = new Pool({
    connectionString: env.DATABASE_URL.trim().replace(/sslmode=require\b/, 'sslmode=verify-full'), // same check, without pg's warning
    max: 5, connectionTimeoutMillis: 15000, idleTimeoutMillis: 30000
  });
  pool.on('error', e => console.error('db idle connection', e.message)); // Neon sleeps when idle and drops connections
  const s3 = new S3Client({
    region: env.AWS_REGION.trim(), endpoint: env.AWS_ENDPOINT_URL_S3.trim(), forcePathStyle: true, requestChecksumCalculation: 'WHEN_REQUIRED',
    credentials: { accessKeyId: env.AWS_ACCESS_KEY_ID.trim(), secretAccessKey: env.AWS_SECRET_ACCESS_KEY.trim() }
  });
  const obj = (name) => ({ Bucket: env.S3_BUCKET.trim(), Key: 'uploads/' + path.basename(name) });
  const one = async (sql, args) => { const r = await pool.query(sql, args); return r.rows[0] && r.rows[0].data; };
  return {
    kind: 'Neon',
    async init() {
      await pool.query(`CREATE TABLE IF NOT EXISTS orders (id text PRIMARY KEY, code text UNIQUE NOT NULL, created_at timestamptz NOT NULL, data jsonb NOT NULL)`);
      await pool.query(`CREATE TABLE IF NOT EXISTS visits (day text PRIMARY KEY, n integer NOT NULL)`);
      await pool.query(`CREATE TABLE IF NOT EXISTS visit_log (id text PRIMARY KEY, at timestamptz NOT NULL DEFAULT now(), data jsonb NOT NULL)`);
    },
    async list() { return (await pool.query('SELECT data FROM orders ORDER BY created_at')).rows.map(r => r.data); },
    byCode: (code) => one('SELECT data FROM orders WHERE code = $1', [code]),
    byId: (id) => one('SELECT data FROM orders WHERE id = $1', [id]),
    async add(o) { await pool.query('INSERT INTO orders (id, code, created_at, data) VALUES ($1, $2, $3, $4)', [o.id, o.code, o.createdAt, JSON.stringify(o)]); },
    // The row stays locked while fn changes it, so a payment and an admin edit cannot overwrite each other.
    async edit(id, fn) {
      const c = await pool.connect(); let broken;
      try {
        await c.query('BEGIN');
        const r = await c.query('SELECT data FROM orders WHERE id = $1 FOR UPDATE', [id]), o = r.rows[0] && r.rows[0].data;
        if (o && fn(o) !== false) await c.query('UPDATE orders SET data = $2 WHERE id = $1', [id, JSON.stringify(o)]);
        await c.query('COMMIT');
        return o || null;
      } catch (e) { await c.query('ROLLBACK').catch(x => { broken = x; }); throw e; } finally { c.release(broken); }
    },
    remove: (id) => one('DELETE FROM orders WHERE id = $1 RETURNING data', [id]),
    async putFile(name, from) {
      await s3.send(new PutObjectCommand({ ...obj(name), Body: fs.createReadStream(from), ContentLength: fs.statSync(from).size, ContentType: 'application/octet-stream' }));
    },
    async getFile(name) {
      try { const r = await s3.send(new GetObjectCommand(obj(name))); return { size: r.ContentLength, body: r.Body }; }
      catch (e) { if (e.name === 'NoSuchKey') return null; throw e; }
    },
    async delFile(name) { await s3.send(new DeleteObjectCommand(obj(name))); },
    // Bytes used by all stored files.
    async usage() {
      let n = 0, next;
      do {
        const r = await s3.send(new ListObjectsV2Command({ Bucket: env.S3_BUCKET.trim(), ContinuationToken: next }));
        for (const f of r.Contents || []) n += f.Size;
        next = r.IsTruncated ? r.NextContinuationToken : undefined;
      } while (next);
      return n;
    },
    async visit(day) { await pool.query('INSERT INTO visits (day, n) VALUES ($1, 1) ON CONFLICT (day) DO UPDATE SET n = visits.n + 1', [day]); },
    async visits() {
      const days = Object.fromEntries((await pool.query('SELECT day, n FROM visits')).rows.map(r => [r.day, r.n]));
      return { total: Object.values(days).reduce((a, b) => a + b, 0), days };
    },
    // One row per page opening, updated while the visitor stays. Kept 30 days.
    async seen(id, v) {
      const r = await pool.query('INSERT INTO visit_log (id, data) VALUES ($1, $2) ON CONFLICT (id) DO UPDATE SET data = EXCLUDED.data RETURNING (xmax = 0) AS fresh', [id, JSON.stringify(v)]);
      if (r.rows[0].fresh) await pool.query("DELETE FROM visit_log WHERE at < now() - interval '30 days'");
      return r.rows[0].fresh;
    },
    async seenList(n) { return (await pool.query('SELECT at, data FROM visit_log ORDER BY at DESC LIMIT $1', [n])).rows.map(r => ({ at: r.at, ...r.data })); }
  };
}

module.exports = function open(dir) {
  const s = process.env.DATABASE_URL ? neonStore(process.env) : localStore(dir);
  // Sends a stored file as a download. False = the file does not exist.
  s.sendFile = async (res, name, as) => {
    const f = await s.getFile(name);
    if (!f) return false;
    res.attachment(as); if (f.size !== undefined) res.set('Content-Length', String(f.size));
    try { await pipeline(f.body, res); } catch (e) { if (e.code !== 'ERR_STREAM_PREMATURE_CLOSE') throw e; } // customer cancelled
    return true;
  };
  return s;
};
