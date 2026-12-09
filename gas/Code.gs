/**
 * Amount Panel - simple GET backend (Google Apps Script + Google Sheet).
 *
 * Everything is a plain GET, so the phone worker and the panel both just call a URL:
 *
 *   add    : <BASE>?action=add&amount=1800&worker=1&cid=abc      -> {ok:true,id:12}
 *   list   : <BASE>?action=list&limit=800                        -> {ok:true,entries:[{id,amount,worker,cid,at}]}
 *   delete : <BASE>?action=delete&id=12&key=SECRET               -> {ok:true,deleted:1}   (one transaction)
 *   request: <BASE>?action=request&pct=10                        -> {ok:true,id:3,amount:3249} (mod payout ask)
 *   requests:<BASE>?action=requests&limit=50                     -> {ok:true,entries:[{id,at,pct,amount,status}]}
 *   approve: <BASE>?action=approve&id=3&key=ADMIN                -> {ok:true,action:'approved'}
 *   reject : <BASE>?action=reject&id=3&key=ADMIN                 -> {ok:true,action:'rejected'}
 *   clear  : <BASE>?action=clear&key=SECRET                      -> {ok:true,deleted:11}  (whole panel reset)
 *   ping   : <BASE>?action=ping                                  -> {ok:true,entries:11,time:"..."}
 *
 * SETUP (2 minutes)
 *   1. sheet.new -> name it "amount-panel" (tab name does not matter, the script makes its own "entries" tab)
 *   2. Extensions -> Apps Script -> paste this file over Code.gs -> Save
 *   3. set KEY (and optionally ADMIN_KEY) below if you want a secret in the URL
 *   4. Deploy -> New deployment -> type "Web app"
 *        Execute as: Me
 *        Who has access: Anyone
 *      -> Deploy -> copy the "Web app" URL (ends with /exec)
 *   5. that URL is the panel's "API base URL". Test it:
 *        <BASE>?action=ping
 *
 * NOTE: keep it GET only. Apps Script cannot answer CORS preflight, so a POST/JSON
 * request from the browser fails - GET with query params always works.
 */

const SHEET_NAME = 'entries';
const REQ_SHEET = 'requests';  // payout requests: time | pct | amount | status
const KEY = '';        // shared secret; '' = no key needed (anyone with the URL can write)
const ADMIN_KEY = '';  // key for ?action=clear; '' = falls back to KEY

function doGet(e) {
  const p = (e && e.parameter) || {};
  const action = String(p.action || 'list').toLowerCase();
  try {
    if (action === 'add') return json(add(p));
    if (action === 'list') return json({ ok: true, action: 'list', entries: list(p) });
    if (action === 'delete') return json(del(p));
    if (action === 'clear') return json(clear(p));
    if (action === 'request') return json(request(p));
    if (action === 'requests') return json({ ok: true, action: 'requests', entries: requests(p) });
    if (action === 'approve') return json(reqAct(p, 'approved'));
    if (action === 'reject') return json(reqAct(p, 'rejected'));
    if (action === 'ping') return json({ ok: true, action: 'ping', entries: list({ limit: 2000 }).length, time: new Date().toISOString() });
    return json({ ok: false, error: 'unknown action: ' + action });
  } catch (err) {
    return json({ ok: false, error: String((err && err.message) || err) });
  }
}

function json(obj) {
  return ContentService.createTextOutput(JSON.stringify(obj)).setMimeType(ContentService.MimeType.JSON);
}

function sheet() {
  const ss = SpreadsheetApp.getActiveSpreadsheet();
  let sh = ss.getSheetByName(SHEET_NAME);
  if (!sh) sh = ss.insertSheet(SHEET_NAME);
  if (sh.getLastRow() === 0) {
    sh.appendRow(['time', 'amount', 'worker', 'cid']);
    sh.getRange(1, 1, 1, 4).setFontWeight('bold');
    sh.setFrozenRows(1);
  }
  return sh;
}

function assertKey(p, adminOnly) {
  const need = adminOnly && ADMIN_KEY ? ADMIN_KEY : KEY;
  if (!need) return;
  if (String(p.key || '') !== need) throw new Error('bad key');
}

/** Payout requests live on their own tab: time | pct | amount | status. id = row - 1. */
function reqSheet() {
  const ss = SpreadsheetApp.getActiveSpreadsheet();
  let sh = ss.getSheetByName(REQ_SHEET);
  if (!sh) sh = ss.insertSheet(REQ_SHEET);
  if (sh.getLastRow() === 0) {
    sh.appendRow(['time', 'pct', 'amount', 'status']);
    sh.getRange(1, 1, 1, 4).setFontWeight('bold');
    sh.setFrozenRows(1);
  }
  return sh;
}

/** Moderator asks for total minus pct%. Amount is computed server-side from the real total. */
function request(p) {
  assertKey(p, false);
  const pct = Number(p.pct);
  if (!isFinite(pct) || pct < 0 || pct > 100) throw new Error('bad pct');

  const lock = LockService.getScriptLock();
  lock.waitLock(20000);
  try {
    const total = list({ limit: 100000 }).reduce(function (s, e) { return s + e.amount; }, 0);
    const amount = Math.round(total * (1 - pct / 100));
    const sh = reqSheet();
    sh.appendRow([new Date(), pct, amount, 'pending']);
    return { ok: true, action: 'request', id: sh.getLastRow() - 1, pct: pct, amount: amount, total: total, status: 'pending' };
  } finally {
    lock.releaseLock();
  }
}

function requests(p) {
  assertKey(p, false);
  const sh = reqSheet();
  const n = Math.max(sh.getLastRow() - 1, 0);
  if (n <= 0) return [];
  const rows = sh.getRange(2, 1, n, 4).getValues();
  const lim = Math.min(Number(p.limit) || 50, 200);
  const out = [];
  for (let i = rows.length - 1; i >= 0 && out.length < lim; i--) {
    const amount = Number(rows[i][2]);
    if (!isFinite(amount) || amount <= 0) continue;
    out.push({
      id: i + 1,
      at: rows[i][0] instanceof Date ? rows[i][0].toISOString() : String(rows[i][0] || ''),
      pct: Number(rows[i][1]),
      amount: amount,
      status: String(rows[i][3] || 'pending').toLowerCase(),
    });
  }
  return out;
}

function reqAct(p, status) {
  assertKey(p, true);
  const id = Number(p.id);
  if (!isFinite(id) || id <= 0) throw new Error('bad id');

  const lock = LockService.getScriptLock();
  lock.waitLock(20000);
  try {
    const sh = reqSheet();
    const row = id + 1;
    if (row < 2 || row > sh.getLastRow()) throw new Error('no such request: ' + id);
    const cur = String(sh.getRange(row, 4).getValue() || 'pending').toLowerCase();
    if (cur !== 'pending') throw new Error('already ' + cur);
    sh.getRange(row, 4).setValue(status);
    return { ok: true, action: status, id: id, amount: Number(sh.getRange(row, 3).getValue()) };
  } finally {
    lock.releaseLock();
  }
}

function add(p) {
  assertKey(p, false);
  const amount = Number(p.amount);
  if (!isFinite(amount) || amount <= 0) throw new Error('bad amount');

  const lock = LockService.getScriptLock();
  lock.waitLock(20000);
  try {
    const sh = sheet();
    sh.appendRow([new Date(), amount, String(p.worker || ''), String(p.cid || '')]);
    return { ok: true, action: 'add', id: sh.getLastRow() - 1, amount: amount };
  } finally {
    lock.releaseLock();
  }
}

function list(p) {
  const limit = Math.min(Math.max(Number(p.limit) || 500, 1), 2000);
  const sh = sheet();
  const last = sh.getLastRow();
  if (last < 2) return [];

  const values = sh.getRange(2, 1, last - 1, 4).getValues();
  const out = [];
  for (let i = values.length - 1; i >= 0 && out.length < limit; i--) {
    const r = values[i];
    const amt = Number(r[1]);
    if (!isFinite(amt) || amt <= 0) continue;
    const d = r[0] instanceof Date ? r[0] : new Date(String(r[0]));
    out.push({
      id: i + 1,
      amount: amt,
      worker: String(r[2] || ''),
      cid: String(r[3] || ''),
      at: isNaN(d.getTime()) ? '' : d.toISOString(),
    });
  }
  return out;
}

function clear(p) {
  assertKey(p, true);
  const sh = sheet();
  const n = Math.max(sh.getLastRow() - 1, 0);
  if (n > 0) sh.getRange(2, 1, n, Math.max(sh.getLastColumn(), 4)).clearContent();
  const rq = reqSheet();
  const rn = Math.max(rq.getLastRow() - 1, 0);
  if (rn > 0) rq.getRange(2, 1, rn, 4).clearContent();
  return { ok: true, action: 'clear', deleted: n, requests: rn };
}

/** Delete one transaction. id is the row offset returned by list() (row = id + 1). */
function del(p) {
  assertKey(p, true);
  const id = Number(p.id);
  if (!isFinite(id) || id <= 0) throw new Error('bad id');

  const lock = LockService.getScriptLock();
  lock.waitLock(20000);
  try {
    const sh = sheet();
    const row = id + 1;
    if (row < 2 || row > sh.getLastRow()) throw new Error('no such row: ' + id);
    if (p.amount !== undefined && Number(p.amount) !== Number(sh.getRange(row, 2).getValue())) {
      throw new Error('row mismatch: id ' + id + ' is not amount ' + p.amount + ' (refresh koro)');
    }
    sh.deleteRow(row);
    return { ok: true, action: 'delete', id: id, deleted: 1 };
  } finally {
    lock.releaseLock();
  }
}
