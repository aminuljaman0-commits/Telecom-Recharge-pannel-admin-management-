import crypto from 'crypto';
import fs from 'fs';
import path from 'path';
import type { PanelRole } from './auth.ts';

export interface LocalEntryRecord {
  id: string;
  amount: number;
  worker: string;
  cid: string;
  at: string;
}

export interface LocalPayoutRecord {
  id: string;
  at: string;
  pct: number;
  amount: number;
  totalAtRequest: number;
  status: 'pending' | 'approved' | 'rejected';
}

export interface LocalNoteRecord {
  id: string;
  text: string;
  seq: number;
  status: 'pending' | 'consumed';
  worker?: string;
  createdAt: string;
  consumedAt?: string;
}

export interface LocalScheduledNoteRecord {
  id: string;
  text: string;
  seq: number;
  worker?: string;
  createdAt: string;
  lastServedAt?: string;
  serveCount: number;
}

interface LocalDbSchema {
  entries: LocalEntryRecord[];
  payoutRequests: LocalPayoutRecord[];
  notes: LocalNoteRecord[];
  scheduledNotes: LocalScheduledNoteRecord[];
  noteKeyHash?: string;
  scheduledNoteKeyHash?: string;
  scheduledIntervalHours?: number;
  authRoles: {
    admin?: string;
    mod?: string;
  };
}

export const DEFAULT_SCHEDULED_INTERVAL_HOURS = 8;

const DATA_DIR = path.resolve('data');
const DATA_FILE = path.join(DATA_DIR, 'panel-data.json');
const MAX_ENTRIES = 20000;

let writeQueue: Promise<void> = Promise.resolve();
let memoryCache: LocalDbSchema | null = null;

function withWriteLock<T>(fn: () => Promise<T> | T): Promise<T> {
  const next = writeQueue.then(() => fn());
  writeQueue = next.then(
    () => undefined,
    () => undefined,
  );
  return next;
}

function readDb(): LocalDbSchema {
  if (memoryCache) return memoryCache;
  try {
    if (fs.existsSync(DATA_FILE)) {
      const raw = JSON.parse(fs.readFileSync(DATA_FILE, 'utf8')) as Partial<LocalDbSchema>;
      memoryCache = {
        entries: Array.isArray(raw.entries) ? raw.entries : [],
        payoutRequests: Array.isArray(raw.payoutRequests) ? raw.payoutRequests : [],
        notes: Array.isArray(raw.notes) ? raw.notes : [],
        scheduledNotes: Array.isArray(raw.scheduledNotes) ? raw.scheduledNotes : [],
        noteKeyHash: typeof raw.noteKeyHash === 'string' ? raw.noteKeyHash : undefined,
        scheduledNoteKeyHash:
          typeof raw.scheduledNoteKeyHash === 'string' ? raw.scheduledNoteKeyHash : undefined,
        scheduledIntervalHours:
          typeof raw.scheduledIntervalHours === 'number' &&
          isFinite(raw.scheduledIntervalHours) &&
          raw.scheduledIntervalHours > 0
            ? raw.scheduledIntervalHours
            : undefined,
        authRoles: raw.authRoles && typeof raw.authRoles === 'object' ? raw.authRoles : {},
      };
      return memoryCache;
    }
  } catch {
    // Initialize fresh store if unreadable or absent
  }
  memoryCache = { entries: [], payoutRequests: [], notes: [], scheduledNotes: [], authRoles: {} };
  return memoryCache;
}

function persistDb(db: LocalDbSchema): void {
  memoryCache = db;
  try {
    fs.mkdirSync(DATA_DIR, { recursive: true });
    const tmp = `${DATA_FILE}.${process.pid}.tmp`;
    fs.writeFileSync(tmp, JSON.stringify(db, null, 2), 'utf8');
    fs.renameSync(tmp, DATA_FILE);
  } catch {
    // Keep in-memory state if container filesystem is read-only
  }
}

function hashPasscode(password: string): string {
  const salt = crypto.randomBytes(16).toString('hex');
  const derived = crypto.scryptSync(password, salt, 64).toString('hex');
  return `${salt}:${derived}`;
}

function verifyScrypt(password: string, storedHash: string): boolean {
  const parts = storedHash.split(':');
  if (parts.length !== 2) return false;
  const [salt, keyHex] = parts;
  if (!salt || !keyHex) return false;
  try {
    const keyBuf = Buffer.from(keyHex, 'hex');
    const derivedBuf = crypto.scryptSync(password, salt, 64);
    if (keyBuf.length !== derivedBuf.length) return false;
    return crypto.timingSafeEqual(keyBuf, derivedBuf);
  } catch {
    return false;
  }
}

function computeTotals(list: LocalEntryRecord[]) {
  const now = new Date();
  const y = now.getFullYear();
  const m = now.getMonth();
  const d = now.getDate();
  let total = 0;
  let today = 0;
  let month = 0;
  for (const e of list) {
    const t = new Date(e.at);
    if (isNaN(t.getTime())) continue;
    total += e.amount;
    if (t.getFullYear() === y && t.getMonth() === m) {
      month += e.amount;
      if (t.getDate() === d) today += e.amount;
    }
  }
  return {
    total: Math.max(0, Math.round(total * 100) / 100),
    today: Math.max(0, Math.round(today * 100) / 100),
    month: Math.max(0, Math.round(month * 100) / 100),
    count: Math.max(0, Math.trunc(list.length)),
  };
}

export async function localGetAuthStatus() {
  const envAdmin = Boolean(process.env.ADMIN_PASSCODE?.trim());
  const envMod = Boolean(process.env.MOD_PASSCODE?.trim());
  const db = readDb();
  return {
    adminConfigured: envAdmin || Boolean(db.authRoles.admin),
    envAdminActive: envAdmin,
    envModActive: envMod,
  };
}

export async function localClaimInitialAdmin(password: string): Promise<boolean> {
  return withWriteLock(() => {
    if (process.env.ADMIN_PASSCODE?.trim()) return false;
    const db = readDb();
    if (db.authRoles.admin) return false;
    db.authRoles.admin = hashPasscode(password);
    persistDb(db);
    return true;
  });
}

export async function localAuthenticatePasscode(password: string): Promise<PanelRole | null> {
  const db = readDb();
  if (!process.env.ADMIN_PASSCODE?.trim() && db.authRoles.admin) {
    if (verifyScrypt(password, db.authRoles.admin)) return 'admin';
  }
  if (!process.env.MOD_PASSCODE?.trim() && db.authRoles.mod) {
    if (verifyScrypt(password, db.authRoles.mod)) return 'mod';
  }
  return null;
}

export async function localUpdateRolePasscode(
  target: PanelRole,
  newPassword: string,
  currentAdminPassword?: string,
): Promise<{ ok: true } | { ok: false; error: string; status: number }> {
  return withWriteLock(() => {
    const db = readDb();
    if (target === 'admin') {
      const stored = db.authRoles.admin || '';
      if (!stored || !currentAdminPassword || !verifyScrypt(currentAdminPassword, stored)) {
        return { ok: false, status: 403, error: 'current admin password wrong' };
      }
    }
    db.authRoles[target] = hashPasscode(newPassword);
    persistDb(db);
    return { ok: true };
  });
}

export async function localGetEntriesWithSummary(limitCount = 800) {
  const db = readDb();
  const approvedTotal = db.payoutRequests.reduce(
    (sum, r) => (r.status === 'approved' ? sum + r.amount : sum),
    0,
  );
  const roundedApproved = Math.max(0, Math.round(approvedTotal * 100) / 100);
  const base = computeTotals(db.entries);
  return {
    entries: db.entries.slice(0, limitCount),
    summary: {
      total: Math.max(0, Math.round((base.total - roundedApproved) * 100) / 100),
      today: base.today,
      month: base.month,
      count: base.count,
      approvedPayouts: roundedApproved,
    },
  };
}

export async function localCreateEntry(input: {
  amount: number;
  worker: string;
  cid: string;
}): Promise<LocalEntryRecord> {
  return withWriteLock(() => {
    const db = readDb();
    const entry: LocalEntryRecord = {
      id: crypto.randomBytes(8).toString('hex'),
      amount: Math.round(input.amount * 100) / 100,
      worker: input.worker,
      cid: input.cid,
      at: new Date().toISOString(),
    };
    db.entries.unshift(entry);
    if (db.entries.length > MAX_ENTRIES) {
      db.entries = db.entries.slice(0, MAX_ENTRIES);
    }
    persistDb(db);
    return entry;
  });
}

export async function localDeleteEntryById(id: string): Promise<boolean> {
  return withWriteLock(() => {
    const db = readDb();
    const before = db.entries.length;
    db.entries = db.entries.filter(e => e.id !== id);
    if (db.entries.length === before) return false;
    persistDb(db);
    return true;
  });
}

export async function localClearAllPanelData() {
  return withWriteLock(() => {
    const db = readDb();
    const entriesDeleted = db.entries.length;
    const requestsDeleted = db.payoutRequests.length;
    db.entries = [];
    db.payoutRequests = [];
    persistDb(db);
    return { entriesDeleted, requestsDeleted };
  });
}

export async function localListPayoutRequests(limitCount = 50): Promise<LocalPayoutRecord[]> {
  const db = readDb();
  return db.payoutRequests.slice(0, limitCount);
}

export async function localCreatePayoutRequest(pct: number): Promise<LocalPayoutRecord> {
  return withWriteLock(() => {
    const db = readDb();
    const entriesTotal = db.entries.reduce((sum, e) => sum + e.amount, 0);
    const approvedTotal = db.payoutRequests.reduce(
      (sum, r) => (r.status === 'approved' ? sum + r.amount : sum),
      0,
    );
    const availableTotal = Math.max(0, Math.round((entriesTotal - approvedTotal) * 100) / 100);
    const cut = Math.round((availableTotal * pct) / 100);
    const amount = Math.max(0, Math.min(100000000, Math.round(availableTotal - cut)));

    const req: LocalPayoutRecord = {
      id: crypto.randomBytes(8).toString('hex'),
      at: new Date().toISOString(),
      pct,
      amount,
      totalAtRequest: availableTotal,
      status: 'pending',
    };
    db.payoutRequests.unshift(req);
    persistDb(db);
    return req;
  });
}

export async function localDecidePayoutRequest(
  id: string,
  status: 'approved' | 'rejected',
  onInsufficientBalance: () => Error,
): Promise<{ id: string; status: 'approved' | 'rejected' } | null> {
  return withWriteLock(() => {
    const db = readDb();
    const req = db.payoutRequests.find(r => r.id === id);
    if (!req || req.status !== 'pending') return null;

    if (status === 'approved') {
      const entriesTotal = db.entries.reduce((sum, e) => sum + e.amount, 0);
      const approvedTotal = db.payoutRequests.reduce(
        (sum, r) => (r.status === 'approved' ? sum + r.amount : sum),
        0,
      );
      const availableBalance = Math.max(0, Math.round((entriesTotal - approvedTotal) * 100) / 100);
      if (req.amount > availableBalance + 0.01) {
        throw onInsufficientBalance();
      }
    }

    req.status = status;
    persistDb(db);
    return { id: req.id, status };
  });
}

// One-time notes queue (atomic FIFO consume-once)
export async function localCreateNotesBatch(
  texts: string[],
  worker = '',
): Promise<LocalNoteRecord[]> {
  const cleanedWorker = worker.trim().slice(0, 64);
  return withWriteLock(() => {
    const db = readDb();
    let maxSeq = db.notes.reduce((m, n) => (n.seq > m ? n.seq : m), 0);
    const nowIso = new Date().toISOString();
    const created: LocalNoteRecord[] = [];
    for (const raw of texts) {
      const text = raw.trim().slice(0, 2000);
      if (!text) continue;
      maxSeq += 1;
      created.push({
        id: crypto.randomBytes(8).toString('hex'),
        text,
        seq: maxSeq,
        status: 'pending',
        ...(cleanedWorker ? { worker: cleanedWorker } : {}),
        createdAt: nowIso,
      });
    }
    if (created.length > 0) {
      db.notes.push(...created);
      if (db.notes.length > 500) {
        // Trim oldest consumed notes if queue history grows large
        const pending = db.notes.filter(n => n.status === 'pending');
        const consumed = db.notes.filter(n => n.status === 'consumed').slice(-100);
        db.notes = [...consumed, ...pending];
      }
      persistDb(db);
    }
    return created;
  });
}

export async function localListNotes(limitCount = 50): Promise<LocalNoteRecord[]> {
  const db = readDb();
  const pending = db.notes
    .filter(n => n.status === 'pending')
    .sort((a, b) => a.seq - b.seq);
  const consumed = db.notes
    .filter(n => n.status === 'consumed')
    .sort((a, b) => b.seq - a.seq);
  return [...pending, ...consumed].slice(0, limitCount);
}

export async function localConsumeNextNote(worker = ''): Promise<LocalNoteRecord | null> {
  const targetWorker = worker.trim();
  return withWriteLock(() => {
    const db = readDb();
    const pending = db.notes
      .filter(n => n.status === 'pending')
      .sort((a, b) => a.seq - b.seq);
    const next = targetWorker
      ? pending.find(n => (n.worker || '') === targetWorker) || pending.find(n => !n.worker)
      : pending.find(n => !n.worker);
    if (!next) return null;
    next.status = 'consumed';
    next.consumedAt = new Date().toISOString();
    persistDb(db);
    return { ...next };
  });
}

export async function localDeleteNoteById(id: string): Promise<boolean> {
  return withWriteLock(() => {
    const db = readDb();
    const before = db.notes.length;
    db.notes = db.notes.filter(n => n.id !== id);
    if (db.notes.length === before) return false;
    persistDb(db);
    return true;
  });
}

export async function localSetNoteKey(newKey: string): Promise<void> {
  return withWriteLock(() => {
    const db = readDb();
    db.noteKeyHash = newKey ? hashPasscode(newKey) : undefined;
    persistDb(db);
  });
}

export async function localHasSavedNoteKey(): Promise<boolean> {
  const db = readDb();
  return Boolean(db.noteKeyHash);
}

export async function localVerifySavedNoteKey(candidate: string): Promise<boolean> {
  const db = readDb();
  if (!db.noteKeyHash || !candidate) return false;
  return verifyScrypt(candidate, db.noteKeyHash);
}

export async function localSetScheduledNoteKey(newKey: string): Promise<void> {
  return withWriteLock(() => {
    const db = readDb();
    db.scheduledNoteKeyHash = newKey ? hashPasscode(newKey) : undefined;
    persistDb(db);
  });
}

export async function localHasSavedScheduledNoteKey(): Promise<boolean> {
  const db = readDb();
  return Boolean(db.scheduledNoteKeyHash);
}

export async function localVerifySavedScheduledNoteKey(candidate: string): Promise<boolean> {
  const db = readDb();
  if (!db.scheduledNoteKeyHash || !candidate) return false;
  return verifyScrypt(candidate, db.scheduledNoteKeyHash);
}

// Separate Scheduled Notes (GET-added, delivered once per configurable interval)
export async function localGetScheduledNoteHours(): Promise<number> {
  const db = readDb();
  return db.scheduledIntervalHours && db.scheduledIntervalHours > 0
    ? db.scheduledIntervalHours
    : DEFAULT_SCHEDULED_INTERVAL_HOURS;
}

export async function localSetScheduledNoteHours(hours: number): Promise<number> {
  return withWriteLock(() => {
    const db = readDb();
    const cleaned = Math.round(hours * 100) / 100;
    db.scheduledIntervalHours = cleaned;
    persistDb(db);
    return cleaned;
  });
}

export async function localCreateScheduledNote(
  rawText: string,
  worker = '',
): Promise<LocalScheduledNoteRecord> {
  const cleanedWorker = worker.trim().slice(0, 64);
  return withWriteLock(() => {
    const db = readDb();
    const text = rawText.trim().slice(0, 2000);
    let maxSeq = db.scheduledNotes.reduce((m, n) => (n.seq > m ? n.seq : m), 0);
    maxSeq += 1;
    const record: LocalScheduledNoteRecord = {
      id: crypto.randomBytes(8).toString('hex'),
      text,
      seq: maxSeq,
      ...(cleanedWorker ? { worker: cleanedWorker } : {}),
      createdAt: new Date().toISOString(),
      serveCount: 0,
    };
    db.scheduledNotes.push(record);
    if (db.scheduledNotes.length > 500) {
      db.scheduledNotes = db.scheduledNotes.slice(-500);
    }
    persistDb(db);
    return { ...record };
  });
}

export async function localListScheduledNotes(
  limitCount = 50,
): Promise<LocalScheduledNoteRecord[]> {
  const db = readDb();
  return [...db.scheduledNotes].sort((a, b) => b.seq - a.seq).slice(0, limitCount);
}

export async function localDeleteScheduledNoteById(id: string): Promise<boolean> {
  return withWriteLock(() => {
    const db = readDb();
    const before = db.scheduledNotes.length;
    db.scheduledNotes = db.scheduledNotes.filter(n => n.id !== id);
    if (db.scheduledNotes.length === before) return false;
    persistDb(db);
    return true;
  });
}

export async function localConsumeNextScheduledNote(
  overrideIntervalHours?: number,
  worker = '',
): Promise<{
  note: LocalScheduledNoteRecord | null;
  intervalHours: number;
  nextAvailableAt: string | null;
}> {
  const targetWorker = worker.trim();
  return withWriteLock(() => {
    const db = readDb();
    const intervalHours =
      overrideIntervalHours && overrideIntervalHours > 0
        ? overrideIntervalHours
        : db.scheduledIntervalHours && db.scheduledIntervalHours > 0
          ? db.scheduledIntervalHours
          : DEFAULT_SCHEDULED_INTERVAL_HOURS;
    const intervalMs = Math.max(1000, Math.round(intervalHours * 60 * 60 * 1000));
    const nowMs = Date.now();

    const eligible = db.scheduledNotes.filter(n =>
      targetWorker ? (n.worker || '') === targetWorker || !n.worker : !n.worker,
    );

    if (eligible.length === 0) {
      return { note: null, intervalHours, nextAvailableAt: null };
    }

    const withDue = eligible.map(n => {
      const baseIso = n.lastServedAt || n.createdAt;
      const parsed = new Date(baseIso).getTime();
      const baseMs = isFinite(parsed) ? parsed : 0;
      return {
        record: n,
        exactMatch: targetWorker ? (n.worker || '') === targetWorker : !n.worker,
        dueAtMs: baseMs + intervalMs,
      };
    });

    const due = withDue
      .filter(item => item.dueAtMs <= nowMs)
      .sort(
        (a, b) =>
          Number(b.exactMatch) - Number(a.exactMatch) ||
          a.dueAtMs - b.dueAtMs ||
          a.record.seq - b.record.seq,
      );

    if (due.length === 0) {
      const earliestDueMs = Math.min(...withDue.map(item => item.dueAtMs));
      return {
        note: null,
        intervalHours,
        nextAvailableAt: new Date(earliestDueMs).toISOString(),
      };
    }

    const target = due[0].record;
    const nowIso = new Date(nowMs).toISOString();
    target.lastServedAt = nowIso;
    target.serveCount = (target.serveCount || 0) + 1;
    persistDb(db);

    const remainingDueTimes = withDue.map(item =>
      item.record.id === target.id ? nowMs + intervalMs : item.dueAtMs,
    );
    const earliestNextMs = Math.min(...remainingDueTimes);

    return {
      note: { ...target },
      intervalHours,
      nextAvailableAt: new Date(earliestNextMs).toISOString(),
    };
  });
}



