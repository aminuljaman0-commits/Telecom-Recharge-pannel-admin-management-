const { spawn } = require('child_process');
const path = require('path');
const fs = require('fs');

const PORT = 3999;
const BASE = 'http://127.0.0.1:' + PORT;
const DATA = path.join(__dirname, 'panel-test-data.json');
try { fs.unlinkSync(DATA); } catch (e) {}

const srv = spawn(process.execPath, [path.join(__dirname, '..', 'amount-panel', 'server.js')], {
  env: Object.assign({}, process.env, { PORT: String(PORT), DATA_FILE: DATA }),
  stdio: ['ignore', 'pipe', 'pipe'],
});
let srvLog = '';
srv.stdout.on('data', d => { srvLog += d; });
srv.stderr.on('data', d => { srvLog += d; });

let pass = 0, fail = 0;
function ok(name, cond, extra) {
  if (cond) { pass++; console.log('  PASS  ' + name); }
  else { fail++; console.log('  FAIL  ' + name + (extra ? '  -> ' + JSON.stringify(extra) : '')); }
}
async function j(p, o) {
  const r = await fetch(BASE + p, o);
  let b = null; try { b = await r.json(); } catch (e) {}
  return { s: r.status, b };
}
const post = (p, body, tok) => j(p, {
  method: 'POST',
  headers: Object.assign({ 'Content-Type': 'application/json' }, tok ? { Authorization: 'Bearer ' + tok } : {}),
  body: JSON.stringify(body || {}),
});

(async () => {
  for (let i = 0; i < 60; i++) {
    try { const h = await j('/api/health'); if (h.s === 200) break; } catch (e) {}
    await new Promise(r => setTimeout(r, 150));
  }

  console.log('\n--- health ---');
  let r = await j('/api/health');
  ok('health 200', r.s === 200 && r.b.ok === true, r);

  console.log('\n--- add ---');
  r = await j('/api/add?amount=1800&worker=1&cid=abc123');
  ok('add 1800 -> total 1800', r.s === 200 && r.b.total === 1800 && r.b.count === 1, r.b);
  r = await j('/api/add?amount=1300.50&worker=1');
  ok('add 1300.50 -> total 3100.5', r.s === 200 && r.b.total === 3100.5 && r.b.count === 2, r.b);
  r = await j('/api/add?amount=0');
  ok('add 0 rejected 400', r.s === 400, r.b);
  r = await j('/api/add');
  ok('add missing amount 400', r.s === 400, r.b);
  r = await j('/api/add?amt=300');
  ok('alias amt= works', r.s === 200 && r.b.entry.amount === 300, r.b);

  console.log('\n--- login ---');
  r = await post('/api/login', { password: 'wrong' });
  ok('wrong pass 401', r.s === 401, r.b);
  r = await post('/api/login', { password: 'admin@2026' });
  ok('admin login', r.s === 200 && r.b.role === 'admin' && !!r.b.token, r.b);
  const adminTok = r.b && r.b.token;
  r = await post('/api/login', { password: 'mod@2026' });
  ok('mod login', r.s === 200 && r.b.role === 'mod' && !!r.b.token, r.b);
  const modTok = r.b && r.b.token;

  console.log('\n--- entries ---');
  r = await j('/api/entries');
  ok('entries without token 401', r.s === 401, r.b);
  r = await j('/api/entries', { headers: { Authorization: 'Bearer ' + modTok } });
  ok('entries as mod: 3 rows, total 3400.5', r.s === 200 && r.b.entries.length === 3 && r.b.totals.total === 3400.5, r.b && r.b.totals);
  ok('newest first', r.b.entries[0].amount === 300, r.b.entries.map(e => e.amount));

  console.log('\n--- password change ---');
  r = await post('/api/password', { role: 'mod', newPassword: 'newmod123' }, modTok);
  ok('mod cannot change pass (403)', r.s === 403, r.b);
  r = await post('/api/password', { role: 'mod', newPassword: 'newmod123' }, adminTok);
  ok('admin changes mod pass', r.s === 200 && r.b.ok, r.b);
  r = await post('/api/login', { password: 'newmod123' });
  ok('new mod pass works', r.s === 200 && r.b.role === 'mod', r.b);
  r = await post('/api/login', { password: 'mod@2026' });
  ok('old mod pass rejected', r.s === 401, r.b);
  r = await post('/api/password', { role: 'admin', newPassword: 'x1234' }, adminTok);
  ok('admin self-change needs current pass (403)', r.s === 403, r.b);
  r = await post('/api/password', { role: 'admin', currentPassword: 'admin@2026', newPassword: 'adminNEW9' }, adminTok);
  ok('admin self-change with current pass', r.s === 200, r.b);
  r = await post('/api/login', { password: 'adminNEW9' });
  ok('new admin pass works', r.s === 200 && r.b.role === 'admin', r.b);
  const adminTok2 = r.b && r.b.token;

  console.log('\n--- persistence ---');
  const saved = JSON.parse(fs.readFileSync(DATA, 'utf8'));
  ok('data file has 3 entries', saved.entries.length === 3, saved.entries.length);
  ok('no plaintext passwords in data file', !JSON.stringify(saved.auth).includes('adminNEW9'));

  console.log('\n--- clear ---');
  r = await post('/api/clear', {}, modTok);
  ok('mod cannot clear (403)', r.s === 403, r.b);
  r = await post('/api/clear', {}, adminTok2);
  ok('admin clears', r.s === 200 && r.b.cleared === 3, r.b);
  r = await j('/api/entries', { headers: { Authorization: 'Bearer ' + adminTok2 } });
  ok('empty after clear', r.b.entries.length === 0 && r.b.totals.total === 0, r.b && r.b.totals);

  console.log('\n--- static ---');
  const html = await fetch(BASE + '/');
  const body = await html.text();
  ok('panel html served', html.status === 200 && body.includes('Calculator') && body.includes('Clear history'), html.status);
  const nf = await fetch(BASE + '/nope.html');
  ok('404 for missing file', nf.status === 404, nf.status);

  console.log('\n===== ' + pass + ' passed, ' + fail + ' failed =====');
  if (fail) console.log('\nserver log:\n' + srvLog);
  srv.kill('SIGKILL');
  process.exit(fail ? 1 : 0);
})().catch(e => { console.error('test crash', e); srv.kill('SIGKILL'); process.exit(2); });
