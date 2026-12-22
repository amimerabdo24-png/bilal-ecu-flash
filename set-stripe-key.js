// Saves the Stripe key (test or live) from stdin into .env after checking it with Stripe. Never prints the key.
// Usage (PowerShell): Get-Clipboard | node set-stripe-key.js
const fs = require('fs'), path = require('path');
const file = path.join(__dirname, '.env');
(async () => {
  const key = fs.readFileSync(0, 'utf8').replace(/^\uFEFF/, '').trim();
  if (!/^(sk|rk)_(test|live)_\w+$/.test(key)) return console.log('NO - the copied text is not a full secret key (sk_live_ / rk_live_ / sk_test_). Copy the key again.');
  const r = await fetch('https://api.stripe.com/v1/checkout/sessions?limit=1', { headers: { Authorization: 'Bearer ' + key } });
  if (!r.ok) return console.log('NO - Stripe refused the key (' + r.status + '). Use the Copy button in Stripe and try again.');
  const live = key.includes('_live_'), ar = await fetch('https://api.stripe.com/v1/account', { headers: { Authorization: 'Bearer ' + key } });
  const acc = ar.ok ? await ar.json() : null; // a restricted key may not be allowed to read this
  if (live && acc && !acc.charges_enabled) return console.log('NO - this account cannot take real payments yet. Key not saved.');
  const s = fs.readFileSync(file, 'utf8');
  if (!/^STRIPE_SECRET_KEY=/m.test(s)) return console.log('NO - STRIPE_SECRET_KEY line is missing in .env');
  fs.writeFileSync(file, s.replace(/^STRIPE_SECRET_KEY=.*$/m, () => 'STRIPE_SECRET_KEY=' + key));
  console.log('OK - ' + (live ? 'LIVE (real money)' : 'TEST') + ' key saved' + (live && !acc ? ' - could not check if the account is activated' : ''));
})().catch(e => console.log('NO - ' + e.message));