import crypto from 'crypto';
import { getApp, getApps, initializeApp } from 'firebase-admin/app';
import { FieldValue, getFirestore, Timestamp } from 'firebase-admin/firestore';
import firebaseConfig from '../../firebase-applet-config.json' with { type: 'json' };
import type { PanelRole } from './auth.ts';
import {
  DEFAULT_SCHEDULED_INTERVAL_HOURS,
  localAuthenticatePasscode,
  localClaimInitialAdmin,
  localClearAllPanelData,
  localConsumeNextNote,
  localConsumeNextScheduledNote,
  localCreateEntry,
  localCreateNotesBatch,
  localCreatePayoutRequest,
  localCreateScheduledNote,
  localDecidePayoutRequest,
  localDeleteEntryById,
  localDeleteNoteById,
  localDeleteScheduledNoteById,
  localGetAuthStatus,
  localGetEntriesWithSummary,
  localGetScheduledNoteHours,
  localHasSavedNoteKey,
  localHasSavedScheduledNoteKey,
  localListNotes,
  localListPayoutRequests,
  localListScheduledNotes,
  localSetNoteKey,
  localSetScheduledNoteHours,
  localSetScheduledNoteKey,
  localUpdateRolePasscode,
  localVerifySavedNoteKey,
  localVerifySavedScheduledNoteKey,
} from './localRepo.ts';

const adminApp = getApps().length
  ? getApp()
  : initializeApp({ projectId: firebaseConfig.projectId });

export const adminDb =
  firebaseConfig.firestoreDatabaseId && firebaseConfig.firestoreDatabaseId !== '(default)'
    ? getFirestore(adminApp, firebaseConfig.firestoreDatabaseId)
    : getFirestore(adminApp);

const VALID_ID_RE = /^[a-zA-Z0-9_-]{1,128}$/;
let firestoreDeniedUntil = 0;
let loggedPermissionFallback = false;

function isPermissionDeniedError(error: unknown): boolean {
  const code = (error as { code?: number | string })?.code;
  const msg = error instanceof Error ? error.message : String(error);
  return code === 7 || code === 'permission-denied' || msg.includes('PERMISSION_DENIED');
}

async function withFirestoreFallback<T>(
  firestoreFn: () => Promise<T>,
  fallbackFn: () => Promise<T>,
): Promise<T> {
  if (Date.now() < firestoreDeniedUntil) {
    return fallbackFn();
  }
  try {
    return await firestoreFn();
  } catch (error) {
    if (error instanceof BalanceError) throw error;
    if (isPermissionDeniedError(error)) {
      firestoreDeniedUntil = Date.now() + 60_000;
      if (!loggedPermissionFallback) {
        loggedPermissionFallback = true;
        console.warn(
          'Firestore Admin SDK returned PERMISSION_DENIED; using local data/panel-data.json store until IAM roles/datastore.user is granted.',
        );
      }
      return fallbackFn();
    }
    throw error;
  }
}

export interface EntryRecord {
  id: string;
  amount: number;
  worker: string;
  cid: string;
  at: string;
}

export interface PayoutRecord {
  id: string;
  at: string;
  pct: number;
  amount: number;
  totalAtRequest: number;
  status: 'pending' | 'approved' | 'rejected';
}

export interface NoteRecord {
  id: string;
  text: string;
  seq: number;
  status: 'pending' | 'consumed';
  worker?: string;
  createdAt: string;
  consumedAt?: string;
}

export interface ScheduledNoteRecord {
  id: string;
  text: string;
  seq: number;
  worker?: string;
  createdAt: string;
  lastServedAt?: string;
  serveCount: number;
}

export type NoteKeySource = 'env' | 'saved' | 'entry-env' | 'unset';
export type ScheduledKeySource = 'env' | 'saved' | 'note-env' | 'note-saved' | 'entry-env' | 'unset';

function toIso(val: unknown): string {
  if (val instanceof Timestamp) return val.toDate().toISOString();
  if (typeof val === 'string' && val) return val;
  if (
    val &&
    typeof val === 'object' &&
    'toDate' in val &&
    typeof (val as { toDate: () => Date }).toDate === 'function'
  ) {
    return (val as { toDate: () => Date }).toDate().toISOString();
  }
  return new Date().toISOString();
}

function sanitizeId(raw: string): string {
  const cleaned = raw.replace(/[^a-zA-Z0-9_-]/g, '_').slice(0, 128);
  return cleaned && VALID_ID_RE.test(cleaned) ? cleaned : `id_${Date.now()}`;
}

export function isValidDocId(id: string): boolean {
  return VALID_ID_RE.test(id);
}

export class DbPermissionError extends Error {
  status = 403;
  constructor(message: string) {
    super(message);
    this.name = 'DbPermissionError';
  }
}

export class BalanceError extends Error {
  status = 400;
  constructor(message: string) {
    super(message);
    this.name = 'BalanceError';
  }
}

function formatDbError(error: unknown, context: string): Error {
  if (error instanceof BalanceError || error instanceof DbPermissionError) {
    return error;
  }
  const msg = error instanceof Error ? error.message : String(error);
  console.error(`Firestore error (${context}):`, msg);
  if (msg.includes('PERMISSION_DENIED') || (error as { code?: number })?.code === 7) {
    return new DbPermissionError(
      'Firestore permission denied for server service account. Grant roles/datastore.user in IAM (or upgrade project from Starter Tier).',
    );
  }
  return new Error('Database operation failed. Please try again.');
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

function verifyEnvPasscode(input: string, expected: string): boolean {
  const a = crypto.createHash('sha256').update(input).digest();
  const b = crypto.createHash('sha256').update(expected).digest();
  return crypto.timingSafeEqual(a, b);
}

function computeTotals(list: EntryRecord[]) {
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

// Auth passcode operations
export async function getAuthStatus() {
  const envAdmin = Boolean(process.env.ADMIN_PASSCODE?.trim());
  const envMod = Boolean(process.env.MOD_PASSCODE?.trim());
  if (envAdmin) {
    return { adminConfigured: true, envAdminActive: true, envModActive: envMod };
  }
  return withFirestoreFallback(
    async () => {
      try {
        const docSnap = await adminDb.collection('authRoles').doc('admin').get();
        return {
          adminConfigured: docSnap.exists,
          envAdminActive: false,
          envModActive: envMod,
        };
      } catch (error) {
        if (isPermissionDeniedError(error)) throw error;
        throw formatDbError(error, 'getAuthStatus');
      }
    },
    () => localGetAuthStatus(),
  );
}

export async function claimInitialAdmin(password: string): Promise<boolean> {
  if (process.env.ADMIN_PASSCODE?.trim()) return false;
  const passwordHash = hashPasscode(password);
  return withFirestoreFallback(
    async () => {
      try {
        await adminDb.collection('authRoles').doc('admin').create({
          role: 'admin',
          passwordHash,
          updatedAt: FieldValue.serverTimestamp(),
        });
        return true;
      } catch (error) {
        if (isPermissionDeniedError(error)) throw error;
        const code = (error as { code?: number | string })?.code;
        if (code === 6 || code === 'already-exists') {
          return false;
        }
        throw formatDbError(error, 'claimInitialAdmin');
      }
    },
    () => localClaimInitialAdmin(password),
  );
}

export async function authenticatePasscode(password: string): Promise<PanelRole | null> {
  const envAdmin = process.env.ADMIN_PASSCODE?.trim();
  const envMod = process.env.MOD_PASSCODE?.trim();

  if (envAdmin && verifyEnvPasscode(password, envAdmin)) {
    return 'admin';
  }
  if (envMod && verifyEnvPasscode(password, envMod)) {
    return 'mod';
  }

  // Only read authRoles when at least one role isn't managed by env secrets
  if (!envAdmin || !envMod) {
    return withFirestoreFallback(
      async () => {
        try {
          const [adminSnap, modSnap] = await Promise.all([
            !envAdmin ? adminDb.collection('authRoles').doc('admin').get() : Promise.resolve(null),
            !envMod ? adminDb.collection('authRoles').doc('mod').get() : Promise.resolve(null),
          ]);

          if (!envAdmin && adminSnap?.exists) {
            const hash = String(adminSnap.data()?.passwordHash || '');
            if (hash && verifyScrypt(password, hash)) return 'admin';
          }
          if (!envMod && modSnap?.exists) {
            const hash = String(modSnap.data()?.passwordHash || '');
            if (hash && verifyScrypt(password, hash)) return 'mod';
          }
          return null;
        } catch (error) {
          if (isPermissionDeniedError(error)) throw error;
          throw formatDbError(error, 'authenticatePasscode');
        }
      },
      () => localAuthenticatePasscode(password),
    );
  }

  return null;
}

export async function updateRolePasscode(
  target: PanelRole,
  newPassword: string,
  currentAdminPassword?: string,
): Promise<{ ok: true } | { ok: false; error: string; status: number }> {
  if (target === 'admin' && process.env.ADMIN_PASSCODE?.trim()) {
    return {
      ok: false,
      status: 400,
      error: 'Admin passcode is managed by the ADMIN_PASSCODE secret',
    };
  }
  if (target === 'mod' && process.env.MOD_PASSCODE?.trim()) {
    return {
      ok: false,
      status: 400,
      error: 'Moderator passcode is managed by the MOD_PASSCODE secret',
    };
  }

  return withFirestoreFallback(
    async () => {
      if (target === 'admin') {
        try {
          const adminSnap = await adminDb.collection('authRoles').doc('admin').get();
          const storedHash = adminSnap.exists ? String(adminSnap.data()?.passwordHash || '') : '';
          if (!storedHash || !currentAdminPassword || !verifyScrypt(currentAdminPassword, storedHash)) {
            return { ok: false, status: 403, error: 'current admin password wrong' };
          }
        } catch (error) {
          if (isPermissionDeniedError(error)) throw error;
          throw formatDbError(error, 'updateRolePasscode:verify');
        }
      }

      try {
        await adminDb
          .collection('authRoles')
          .doc(target)
          .set({
            role: target,
            passwordHash: hashPasscode(newPassword),
            updatedAt: FieldValue.serverTimestamp(),
          });
        return { ok: true };
      } catch (error) {
        if (isPermissionDeniedError(error)) throw error;
        throw formatDbError(error, 'updateRolePasscode:save');
      }
    },
    () => localUpdateRolePasscode(target, newPassword, currentAdminPassword),
  );
}

// Panel entries & aggregates
async function getAllEntriesSorted(): Promise<EntryRecord[]> {
  const snap = await adminDb.collection('entries').get();
  const list: EntryRecord[] = snap.docs.map(d => {
    const data = d.data();
    return {
      id: d.id,
      amount: Number(data.amount || 0),
      worker: String(data.worker || ''),
      cid: String(data.cid || ''),
      at: String(data.recordedAt || toIso(data.createdAt)),
    };
  });
  list.sort((a, b) => new Date(b.at).getTime() - new Date(a.at).getTime());
  return list;
}

async function getApprovedPayoutTotal(): Promise<number> {
  const snap = await adminDb
    .collection('payoutRequests')
    .where('status', '==', 'approved')
    .get();
  let sum = 0;
  for (const doc of snap.docs) {
    sum += Number(doc.data().amount || 0);
  }
  return Math.max(0, Math.round(sum * 100) / 100);
}

async function syncPanelSummaryAndHistory(
  entries: EntryRecord[],
  updatedBy: string,
  extraOps?: (batch: FirebaseFirestore.WriteBatch) => void,
  approvedTotalOverride?: number,
) {
  const totals = computeTotals(entries);
  const approvedTotal =
    approvedTotalOverride !== undefined ? approvedTotalOverride : await getApprovedPayoutTotal();
  const netTotal = Math.max(0, Math.round((totals.total - approvedTotal) * 100) / 100);

  const top200 = entries.slice(0, 200).map(e => ({
    id: e.id,
    amount: e.amount,
    worker: e.worker.slice(0, 64),
    cid: e.cid.slice(0, 128),
    at: e.at.slice(0, 64),
  }));

  const batch = adminDb.batch();
  if (extraOps) extraOps(batch);

  const panelRef = adminDb.collection('panels').doc('main');
  const historyRef = panelRef.collection('history').doc('latest');
  batch.set(panelRef, {
    total: netTotal,
    today: totals.today,
    month: totals.month,
    count: totals.count,
    updatedBy,
    updatedAt: FieldValue.serverTimestamp(),
  });
  batch.set(historyRef, {
    items: top200,
    updatedBy,
    updatedAt: FieldValue.serverTimestamp(),
  });
  await batch.commit();
}

export async function listEntries(limitCount = 800): Promise<EntryRecord[]> {
  return withFirestoreFallback(
    async () => {
      try {
        const all = await getAllEntriesSorted();
        return all.slice(0, limitCount);
      } catch (error) {
        if (isPermissionDeniedError(error)) throw error;
        throw formatDbError(error, 'listEntries');
      }
    },
    async () => (await localGetEntriesWithSummary(limitCount)).entries,
  );
}

export async function getEntriesWithSummary(limitCount = 800) {
  return withFirestoreFallback(
    async () => {
      try {
        const [all, approvedTotal] = await Promise.all([
          getAllEntriesSorted(),
          getApprovedPayoutTotal(),
        ]);
        const base = computeTotals(all);
        return {
          entries: all.slice(0, limitCount),
          summary: {
            total: Math.max(0, Math.round((base.total - approvedTotal) * 100) / 100),
            today: base.today,
            month: base.month,
            count: base.count,
            approvedPayouts: approvedTotal,
          },
        };
      } catch (error) {
        if (isPermissionDeniedError(error)) throw error;
        throw formatDbError(error, 'getEntriesWithSummary');
      }
    },
    () => localGetEntriesWithSummary(limitCount),
  );
}

export async function createEntry(input: {
  amount: number;
  worker: string;
  cid: string;
  createdByRole: PanelRole | 'public';
}): Promise<EntryRecord> {
  return withFirestoreFallback(
    async () => {
      try {
        const current = await getAllEntriesSorted();
        const docRef = adminDb.collection('entries').doc();
        const recordedAt = new Date().toISOString();
        const entry: EntryRecord = {
          id: docRef.id,
          amount: Math.round(input.amount * 100) / 100,
          worker: input.worker,
          cid: input.cid,
          at: recordedAt,
        };

        await syncPanelSummaryAndHistory([entry, ...current], input.createdByRole, batch => {
          batch.set(docRef, {
            amount: entry.amount,
            worker: entry.worker,
            cid: entry.cid,
            createdBy: input.createdByRole,
            recordedAt,
            createdAt: FieldValue.serverTimestamp(),
          });
        });

        return entry;
      } catch (error) {
        if (isPermissionDeniedError(error)) throw error;
        throw formatDbError(error, 'createEntry');
      }
    },
    () => localCreateEntry({ amount: input.amount, worker: input.worker, cid: input.cid }),
  );
}

export async function deleteEntryById(id: string, deletedByRole: PanelRole): Promise<boolean> {
  if (!isValidDocId(id)) return false;
  return withFirestoreFallback(
    async () => {
      try {
        const docRef = adminDb.collection('entries').doc(id);
        const snap = await docRef.get();
        if (!snap.exists) return false;

        const current = await getAllEntriesSorted();
        const next = current.filter(e => e.id !== id);
        await syncPanelSummaryAndHistory(next, deletedByRole, batch => {
          batch.delete(docRef);
        });
        return true;
      } catch (error) {
        if (isPermissionDeniedError(error)) throw error;
        throw formatDbError(error, 'deleteEntryById');
      }
    },
    () => localDeleteEntryById(id),
  );
}

export async function clearAllPanelData(clearedByRole: PanelRole) {
  return withFirestoreFallback(
    async () => {
      try {
        const [entriesSnap, reqsSnap] = await Promise.all([
          adminDb.collection('entries').get(),
          adminDb.collection('payoutRequests').get(),
        ]);

        const refs = [...entriesSnap.docs.map(d => d.ref), ...reqsSnap.docs.map(d => d.ref)];
        for (let i = 0; i < refs.length; i += 400) {
          const chunk = refs.slice(i, i + 400);
          const batch = adminDb.batch();
          for (const ref of chunk) batch.delete(ref);
          await batch.commit();
        }

        await syncPanelSummaryAndHistory([], clearedByRole, undefined, 0);
        return {
          entriesDeleted: entriesSnap.size,
          requestsDeleted: reqsSnap.size,
        };
      } catch (error) {
        if (isPermissionDeniedError(error)) throw error;
        throw formatDbError(error, 'clearAllPanelData');
      }
    },
    () => localClearAllPanelData(),
  );
}

export async function importExternalEntries(
  items: Array<{
    externalKey: string;
    amount: number;
    worker: string;
    cid: string;
    recordedAt: Date;
    createdByRole: PanelRole;
  }>,
): Promise<number> {
  if (items.length === 0) return 0;
  try {
    const current = await getAllEntriesSorted();
    const existingIds = new Set(current.map(e => e.id));

    const fresh = items
      .map(item => ({
        id: sanitizeId(item.externalKey),
        amount: Math.round(item.amount * 100) / 100,
        worker: item.worker.trim().slice(0, 64),
        cid: item.cid.trim().slice(0, 128),
        at: item.recordedAt.toISOString(),
        createdByRole: item.createdByRole,
      }))
      .filter(item => item.amount > 0 && item.amount <= 100000000 && !existingIds.has(item.id));

    if (fresh.length === 0) return 0;

    const combined: EntryRecord[] = [
      ...fresh.map(({ id, amount, worker, cid, at }) => ({ id, amount, worker, cid, at })),
      ...current,
    ];
    combined.sort((a, b) => new Date(b.at).getTime() - new Date(a.at).getTime());

    for (let i = 0; i < fresh.length; i += 350) {
      const chunk = fresh.slice(i, i + 350);
      const isLast = i + 350 >= fresh.length;
      if (isLast) {
        await syncPanelSummaryAndHistory(combined, fresh[0].createdByRole, batch => {
          for (const item of chunk) {
            batch.set(adminDb.collection('entries').doc(item.id), {
              amount: item.amount,
              worker: item.worker,
              cid: item.cid,
              createdBy: item.createdByRole,
              recordedAt: item.at,
              createdAt: FieldValue.serverTimestamp(),
            });
          }
        });
      } else {
        const batch = adminDb.batch();
        for (const item of chunk) {
          batch.set(adminDb.collection('entries').doc(item.id), {
            amount: item.amount,
            worker: item.worker,
            cid: item.cid,
            createdBy: item.createdByRole,
            recordedAt: item.at,
            createdAt: FieldValue.serverTimestamp(),
          });
        }
        await batch.commit();
      }
    }

    return fresh.length;
  } catch (error) {
    throw formatDbError(error, 'importExternalEntries');
  }
}

// Payout requests
export async function listPayoutRequests(limitCount = 50): Promise<PayoutRecord[]> {
  return withFirestoreFallback(
    async () => {
      try {
        const snap = await adminDb
          .collection('payoutRequests')
          .orderBy('createdAt', 'desc')
          .limit(limitCount)
          .get();
        return snap.docs.map(d => {
          const data = d.data();
          return {
            id: d.id,
            at: toIso(data.createdAt),
            pct: Number(data.pct || 0),
            amount: Number(data.amount || 0),
            totalAtRequest: Number(data.totalAtRequest || 0),
            status: (data.status as PayoutRecord['status']) || 'pending',
          };
        });
      } catch (error) {
        if (isPermissionDeniedError(error)) throw error;
        throw formatDbError(error, 'listPayoutRequests');
      }
    },
    () => localListPayoutRequests(limitCount),
  );
}

export async function createPayoutRequest(input: { pct: number; requestedByRole: PanelRole }) {
  return withFirestoreFallback(
    async () => {
      try {
        const [entries, approvedTotal] = await Promise.all([
          getAllEntriesSorted(),
          getApprovedPayoutTotal(),
        ]);
        const entriesTotal = entries.reduce((sum, e) => sum + e.amount, 0);
        const availableTotal = Math.max(0, Math.round((entriesTotal - approvedTotal) * 100) / 100);
        const cut = Math.round((availableTotal * input.pct) / 100);
        const amount = Math.max(0, Math.min(100000000, Math.round(availableTotal - cut)));

        const reqRef = adminDb.collection('payoutRequests').doc();
        await reqRef.set({
          pct: input.pct,
          amount,
          totalAtRequest: availableTotal,
          status: 'pending',
          requestedBy: input.requestedByRole,
          requestedByName: input.requestedByRole === 'admin' ? 'Admin' : 'Moderator',
          createdAt: FieldValue.serverTimestamp(),
        });

        return {
          id: reqRef.id,
          at: new Date().toISOString(),
          pct: input.pct,
          amount,
          totalAtRequest: availableTotal,
          status: 'pending' as const,
        };
      } catch (error) {
        if (isPermissionDeniedError(error)) throw error;
        throw formatDbError(error, 'createPayoutRequest');
      }
    },
    () => localCreatePayoutRequest(input.pct),
  );
}

export async function decidePayoutRequest(
  id: string,
  status: 'approved' | 'rejected',
  decidedByRole: PanelRole,
): Promise<{ id: string; status: 'approved' | 'rejected' } | null> {
  if (!isValidDocId(id)) return null;
  return withFirestoreFallback(
    async () => {
      try {
        const reqRef = adminDb.collection('payoutRequests').doc(id);
        const panelRef = adminDb.collection('panels').doc('main');
        const updated = await adminDb.runTransaction(async tx => {
          const snap = await tx.get(reqRef);
          if (!snap.exists) return null;
          const reqData = snap.data();
          if (reqData?.status !== 'pending') return null;

          if (status === 'approved') {
            const [entriesSnap, approvedSnap] = await Promise.all([
              tx.get(adminDb.collection('entries')),
              tx.get(adminDb.collection('payoutRequests').where('status', '==', 'approved')),
            ]);
            const entryList: EntryRecord[] = entriesSnap.docs.map(d => {
              const data = d.data();
              return {
                id: d.id,
                amount: Number(data.amount || 0),
                worker: String(data.worker || ''),
                cid: String(data.cid || ''),
                at: String(data.recordedAt || toIso(data.createdAt)),
              };
            });
            const entriesTotals = computeTotals(entryList);
            let approvedTotal = 0;
            for (const doc of approvedSnap.docs) {
              approvedTotal += Number(doc.data().amount || 0);
            }
            const availableBalance = Math.max(
              0,
              Math.round((entriesTotals.total - approvedTotal) * 100) / 100,
            );
            const reqAmount = Number(reqData?.amount || 0);
            if (reqAmount > availableBalance + 0.01) {
              throw new BalanceError('Insufficient total balance to approve this payout request.');
            }
            const nextTotal = Math.max(0, Math.round((availableBalance - reqAmount) * 100) / 100);

            tx.update(reqRef, {
              status,
              decidedBy: decidedByRole,
              updatedAt: FieldValue.serverTimestamp(),
            });
            tx.set(panelRef, {
              total: nextTotal,
              today: entriesTotals.today,
              month: entriesTotals.month,
              count: entriesTotals.count,
              updatedBy: decidedByRole,
              updatedAt: FieldValue.serverTimestamp(),
            });
          } else {
            tx.update(reqRef, {
              status,
              decidedBy: decidedByRole,
              updatedAt: FieldValue.serverTimestamp(),
            });
          }

          return { id, status };
        });
        return updated;
      } catch (error) {
        if (isPermissionDeniedError(error)) throw error;
        throw formatDbError(error, 'decidePayoutRequest');
      }
    },
    () =>
      localDecidePayoutRequest(
        id,
        status,
        () => new BalanceError('Insufficient total balance to approve this payout request.'),
      ),
  );
}

// Endpoint config
export async function getEndpointSetting(): Promise<{ base: string; key: string }> {
  try {
    const snap = await adminDb.collection('settings').doc('endpoint').get();
    if (!snap.exists) return { base: '', key: '' };
    const d = snap.data() || {};
    return {
      base: String(d.base || ''),
      key: String(d.key || ''),
    };
  } catch (error) {
    throw formatDbError(error, 'getEndpointSetting');
  }
}

export async function upsertEndpointSetting(
  base: string,
  key: string,
  updatedByRole: PanelRole,
): Promise<{ base: string; key: string }> {
  try {
    await adminDb.collection('settings').doc('endpoint').set({
      base,
      key,
      updatedBy: updatedByRole,
      updatedAt: FieldValue.serverTimestamp(),
    });
    return { base, key };
  } catch (error) {
    throw formatDbError(error, 'upsertEndpointSetting');
  }
}

// One-time notes queue & public key management
export async function getNoteKeyStatus(): Promise<{
  keyConfigured: boolean;
  keySource: NoteKeySource;
}> {
  if (process.env.NOTE_PUBLIC_KEY?.trim()) {
    return { keyConfigured: true, keySource: 'env' };
  }
  const hasSaved = await withFirestoreFallback(
    async () => {
      try {
        const snap = await adminDb.collection('settings').doc('noteEndpoint').get();
        return Boolean(snap.exists && String(snap.data()?.keyHash || ''));
      } catch (error) {
        if (isPermissionDeniedError(error)) throw error;
        throw formatDbError(error, 'getNoteKeyStatus');
      }
    },
    () => localHasSavedNoteKey(),
  );
  if (hasSaved) {
    return { keyConfigured: true, keySource: 'saved' };
  }
  if (process.env.PUBLIC_ENTRY_KEY?.trim()) {
    return { keyConfigured: true, keySource: 'entry-env' };
  }
  return { keyConfigured: false, keySource: 'unset' };
}

export async function setNotePublicKey(
  newKey: string,
  updatedByRole: PanelRole,
): Promise<{ keyConfigured: boolean; keySource: NoteKeySource }> {
  const cleaned = newKey.trim();
  const keyHash = cleaned ? hashPasscode(cleaned) : '';
  await withFirestoreFallback(
    async () => {
      try {
        const ref = adminDb.collection('settings').doc('noteEndpoint');
        if (!keyHash) {
          await ref.delete();
        } else {
          await ref.set({
            keyHash,
            updatedBy: updatedByRole,
            updatedAt: FieldValue.serverTimestamp(),
          });
        }
      } catch (error) {
        if (isPermissionDeniedError(error)) throw error;
        throw formatDbError(error, 'setNotePublicKey');
      }
    },
    () => localSetNoteKey(cleaned),
  );
  return getNoteKeyStatus();
}

export async function verifyNotePublicKey(
  candidate: string,
): Promise<{ configured: boolean; valid: boolean }> {
  const envNoteKey = process.env.NOTE_PUBLIC_KEY?.trim();
  if (envNoteKey) {
    return {
      configured: true,
      valid: Boolean(candidate && verifyEnvPasscode(candidate, envNoteKey)),
    };
  }

  const savedResult = await withFirestoreFallback(
    async () => {
      try {
        const snap = await adminDb.collection('settings').doc('noteEndpoint').get();
        const storedHash = snap.exists ? String(snap.data()?.keyHash || '') : '';
        if (!storedHash) return null;
        return Boolean(candidate && verifyScrypt(candidate, storedHash));
      } catch (error) {
        if (isPermissionDeniedError(error)) throw error;
        throw formatDbError(error, 'verifyNotePublicKey');
      }
    },
    async () => {
      const hasSaved = await localHasSavedNoteKey();
      if (!hasSaved) return null;
      return localVerifySavedNoteKey(candidate);
    },
  );
  if (savedResult !== null) {
    return { configured: true, valid: savedResult };
  }

  const envEntryKey = process.env.PUBLIC_ENTRY_KEY?.trim();
  if (envEntryKey) {
    return {
      configured: true,
      valid: Boolean(candidate && verifyEnvPasscode(candidate, envEntryKey)),
    };
  }

  return { configured: false, valid: false };
}

export async function createNotesBatch(
  rawTexts: string[],
  createdByRole: PanelRole,
  worker = '',
): Promise<NoteRecord[]> {
  const cleanedTexts = rawTexts
    .map(t => t.trim().slice(0, 2000))
    .filter(Boolean)
    .slice(0, 10);
  if (cleanedTexts.length === 0) return [];
  const cleanedWorker = worker.trim().slice(0, 64);

  return withFirestoreFallback(
    async () => {
      try {
        const topSnap = await adminDb
          .collection('notes')
          .orderBy('seq', 'desc')
          .limit(1)
          .get();
        let maxSeq = topSnap.empty ? 0 : Number(topSnap.docs[0].data().seq || 0);
        const nowIso = new Date().toISOString();
        const batch = adminDb.batch();
        const created: NoteRecord[] = [];

        for (const text of cleanedTexts) {
          maxSeq += 1;
          const docRef = adminDb.collection('notes').doc();
          batch.set(docRef, {
            text,
            seq: maxSeq,
            status: 'pending',
            ...(cleanedWorker ? { worker: cleanedWorker } : {}),
            createdBy: createdByRole,
            createdAt: FieldValue.serverTimestamp(),
          });
          created.push({
            id: docRef.id,
            text,
            seq: maxSeq,
            status: 'pending',
            ...(cleanedWorker ? { worker: cleanedWorker } : {}),
            createdAt: nowIso,
          });
        }
        await batch.commit();
        return created;
      } catch (error) {
        if (isPermissionDeniedError(error)) throw error;
        throw formatDbError(error, 'createNotesBatch');
      }
    },
    () => localCreateNotesBatch(cleanedTexts, cleanedWorker),
  );
}

export async function listNotes(limitCount = 50): Promise<NoteRecord[]> {
  return withFirestoreFallback(
    async () => {
      try {
        const snap = await adminDb.collection('notes').get();
        const all: NoteRecord[] = snap.docs.map(d => {
          const data = d.data();
          const status = data.status === 'consumed' ? 'consumed' : 'pending';
          const workerVal = typeof data.worker === 'string' && data.worker ? data.worker : undefined;
          return {
            id: d.id,
            text: String(data.text || ''),
            seq: Number(data.seq || 0),
            status,
            ...(workerVal ? { worker: workerVal } : {}),
            createdAt: toIso(data.createdAt),
            consumedAt: data.consumedAt ? toIso(data.consumedAt) : undefined,
          };
        });
        const pending = all.filter(n => n.status === 'pending').sort((a, b) => a.seq - b.seq);
        const consumed = all.filter(n => n.status === 'consumed').sort((a, b) => b.seq - a.seq);
        return [...pending, ...consumed].slice(0, limitCount);
      } catch (error) {
        if (isPermissionDeniedError(error)) throw error;
        throw formatDbError(error, 'listNotes');
      }
    },
    () => localListNotes(limitCount),
  );
}

export async function consumeNextNote(worker = ''): Promise<NoteRecord | null> {
  const targetWorker = worker.trim();
  return withFirestoreFallback<NoteRecord | null>(
    async () => {
      try {
        const pendingQuery = adminDb.collection('notes').where('status', '==', 'pending');
        return await adminDb.runTransaction(async tx => {
          const snap = await tx.get(pendingQuery);
          if (snap.empty) return null;
          const sorted = [...snap.docs].sort(
            (a, b) => Number(a.data().seq || 0) - Number(b.data().seq || 0),
          );
          const target = targetWorker
            ? sorted.find(d => String(d.data().worker || '') === targetWorker) ||
              sorted.find(d => !String(d.data().worker || ''))
            : sorted.find(d => !String(d.data().worker || ''));
          if (!target) return null;
          const data = target.data();
          const workerVal = typeof data.worker === 'string' && data.worker ? data.worker : undefined;
          const consumedAtIso = new Date().toISOString();
          tx.update(target.ref, {
            status: 'consumed',
            consumedAt: FieldValue.serverTimestamp(),
          });
          return {
            id: target.id,
            text: String(data.text || ''),
            seq: Number(data.seq || 0),
            status: 'consumed' as const,
            ...(workerVal ? { worker: workerVal } : {}),
            createdAt: toIso(data.createdAt),
            consumedAt: consumedAtIso,
          };
        });
      } catch (error) {
        if (isPermissionDeniedError(error)) throw error;
        throw formatDbError(error, 'consumeNextNote');
      }
    },
    () => localConsumeNextNote(targetWorker),
  );
}

export async function deleteNoteById(id: string): Promise<boolean> {
  if (!isValidDocId(id)) return false;
  return withFirestoreFallback(
    async () => {
      try {
        const docRef = adminDb.collection('notes').doc(id);
        const snap = await docRef.get();
        if (!snap.exists) return false;
        await docRef.delete();
        return true;
      } catch (error) {
        if (isPermissionDeniedError(error)) throw error;
        throw formatDbError(error, 'deleteNoteById');
      }
    },
    () => localDeleteNoteById(id),
  );
}

// Separate Scheduled Notes (GET-added, delivered once per configurable interval)
export async function getScheduledNoteKeyStatus(): Promise<{
  keyConfigured: boolean;
  keySource: ScheduledKeySource;
}> {
  if (process.env.SCHEDULED_NOTE_PUBLIC_KEY?.trim()) {
    return { keyConfigured: true, keySource: 'env' };
  }
  const hasSavedScheduled = await withFirestoreFallback(
    async () => {
      try {
        const snap = await adminDb.collection('settings').doc('scheduledNoteEndpoint').get();
        return Boolean(snap.exists && String(snap.data()?.keyHash || ''));
      } catch (error) {
        if (isPermissionDeniedError(error)) throw error;
        throw formatDbError(error, 'getScheduledNoteKeyStatus');
      }
    },
    () => localHasSavedScheduledNoteKey(),
  );
  if (hasSavedScheduled) {
    return { keyConfigured: true, keySource: 'saved' };
  }
  const noteKeyStatus = await getNoteKeyStatus();
  if (noteKeyStatus.keySource === 'env') {
    return { keyConfigured: true, keySource: 'note-env' };
  }
  if (noteKeyStatus.keySource === 'saved') {
    return { keyConfigured: true, keySource: 'note-saved' };
  }
  if (noteKeyStatus.keySource === 'entry-env') {
    return { keyConfigured: true, keySource: 'entry-env' };
  }
  return { keyConfigured: false, keySource: 'unset' };
}

export async function setScheduledNotePublicKey(
  newKey: string,
  updatedByRole: PanelRole,
): Promise<{ keyConfigured: boolean; keySource: ScheduledKeySource }> {
  const cleaned = newKey.trim();
  const keyHash = cleaned ? hashPasscode(cleaned) : '';
  await withFirestoreFallback(
    async () => {
      try {
        const ref = adminDb.collection('settings').doc('scheduledNoteEndpoint');
        if (!keyHash) {
          await ref.delete();
        } else {
          await ref.set({
            keyHash,
            updatedBy: updatedByRole,
            updatedAt: FieldValue.serverTimestamp(),
          });
        }
      } catch (error) {
        if (isPermissionDeniedError(error)) throw error;
        throw formatDbError(error, 'setScheduledNotePublicKey');
      }
    },
    () => localSetScheduledNoteKey(cleaned),
  );
  return getScheduledNoteKeyStatus();
}

export async function verifyScheduledNotePublicKey(
  candidate: string,
): Promise<{ configured: boolean; valid: boolean }> {
  const envSchedKey = process.env.SCHEDULED_NOTE_PUBLIC_KEY?.trim();
  if (envSchedKey) {
    return {
      configured: true,
      valid: Boolean(candidate && verifyEnvPasscode(candidate, envSchedKey)),
    };
  }

  const savedResult = await withFirestoreFallback(
    async () => {
      try {
        const snap = await adminDb.collection('settings').doc('scheduledNoteEndpoint').get();
        const storedHash = snap.exists ? String(snap.data()?.keyHash || '') : '';
        if (!storedHash) return null;
        return Boolean(candidate && verifyScrypt(candidate, storedHash));
      } catch (error) {
        if (isPermissionDeniedError(error)) throw error;
        throw formatDbError(error, 'verifyScheduledNotePublicKey');
      }
    },
    async () => {
      const hasSaved = await localHasSavedScheduledNoteKey();
      if (!hasSaved) return null;
      return localVerifySavedScheduledNoteKey(candidate);
    },
  );
  if (savedResult !== null) {
    return { configured: true, valid: savedResult };
  }

  return verifyNotePublicKey(candidate);
}

export async function getScheduledNoteHours(): Promise<number> {
  return withFirestoreFallback(
    async () => {
      try {
        const snap = await adminDb.collection('settings').doc('scheduledNotes').get();
        const raw = snap.exists ? Number(snap.data()?.intervalHours || 0) : 0;
        return Number.isFinite(raw) && raw > 0 ? raw : DEFAULT_SCHEDULED_INTERVAL_HOURS;
      } catch (error) {
        if (isPermissionDeniedError(error)) throw error;
        throw formatDbError(error, 'getScheduledNoteHours');
      }
    },
    () => localGetScheduledNoteHours(),
  );
}

export async function setScheduledNoteHours(
  hours: number,
  updatedByRole: PanelRole,
): Promise<number> {
  const cleaned = Math.round(hours * 100) / 100;
  return withFirestoreFallback(
    async () => {
      try {
        await adminDb.collection('settings').doc('scheduledNotes').set({
          intervalHours: cleaned,
          updatedBy: updatedByRole,
          updatedAt: FieldValue.serverTimestamp(),
        });
        return cleaned;
      } catch (error) {
        if (isPermissionDeniedError(error)) throw error;
        throw formatDbError(error, 'setScheduledNoteHours');
      }
    },
    () => localSetScheduledNoteHours(cleaned),
  );
}

export async function createScheduledNote(
  rawText: string,
  createdByRole: PanelRole | 'public',
  worker = '',
): Promise<ScheduledNoteRecord> {
  const text = rawText.trim().slice(0, 2000);
  const cleanedWorker = worker.trim().slice(0, 64);
  return withFirestoreFallback(
    async () => {
      try {
        const topSnap = await adminDb
          .collection('scheduledNotes')
          .orderBy('seq', 'desc')
          .limit(1)
          .get();
        const maxSeq = topSnap.empty ? 0 : Number(topSnap.docs[0].data().seq || 0);
        const nextSeq = maxSeq + 1;
        const docRef = adminDb.collection('scheduledNotes').doc();
        const nowIso = new Date().toISOString();
        await docRef.set({
          text,
          seq: nextSeq,
          ...(cleanedWorker ? { worker: cleanedWorker } : {}),
          createdBy: createdByRole,
          createdAt: FieldValue.serverTimestamp(),
          serveCount: 0,
        });
        return {
          id: docRef.id,
          text,
          seq: nextSeq,
          ...(cleanedWorker ? { worker: cleanedWorker } : {}),
          createdAt: nowIso,
          serveCount: 0,
        };
      } catch (error) {
        if (isPermissionDeniedError(error)) throw error;
        throw formatDbError(error, 'createScheduledNote');
      }
    },
    () => localCreateScheduledNote(text, cleanedWorker),
  );
}

export async function listScheduledNotes(limitCount = 50): Promise<ScheduledNoteRecord[]> {
  return withFirestoreFallback(
    async () => {
      try {
        const snap = await adminDb
          .collection('scheduledNotes')
          .orderBy('seq', 'desc')
          .limit(limitCount)
          .get();
        return snap.docs.map(d => {
          const data = d.data();
          const workerVal = typeof data.worker === 'string' && data.worker ? data.worker : undefined;
          return {
            id: d.id,
            text: String(data.text || ''),
            seq: Number(data.seq || 0),
            ...(workerVal ? { worker: workerVal } : {}),
            createdAt: toIso(data.createdAt),
            lastServedAt: data.lastServedAt ? toIso(data.lastServedAt) : undefined,
            serveCount: Number(data.serveCount || 0),
          };
        });
      } catch (error) {
        if (isPermissionDeniedError(error)) throw error;
        throw formatDbError(error, 'listScheduledNotes');
      }
    },
    () => localListScheduledNotes(limitCount),
  );
}

export async function deleteScheduledNoteById(id: string): Promise<boolean> {
  if (!isValidDocId(id)) return false;
  return withFirestoreFallback(
    async () => {
      try {
        const docRef = adminDb.collection('scheduledNotes').doc(id);
        const snap = await docRef.get();
        if (!snap.exists) return false;
        await docRef.delete();
        return true;
      } catch (error) {
        if (isPermissionDeniedError(error)) throw error;
        throw formatDbError(error, 'deleteScheduledNoteById');
      }
    },
    () => localDeleteScheduledNoteById(id),
  );
}

export async function consumeNextScheduledNote(worker = ''): Promise<{
  note: ScheduledNoteRecord | null;
  intervalHours: number;
  nextAvailableAt: string | null;
}> {
  const targetWorker = worker.trim();
  const intervalHours = await getScheduledNoteHours();
  return withFirestoreFallback<{
    note: ScheduledNoteRecord | null;
    intervalHours: number;
    nextAvailableAt: string | null;
  }>(
    async () => {
      try {
        const query = adminDb.collection('scheduledNotes');
        const intervalMs = Math.max(1000, Math.round(intervalHours * 60 * 60 * 1000));
        return await adminDb.runTransaction(async tx => {
          const snap = await tx.get(query);
          if (snap.empty) {
            return { note: null, intervalHours, nextAvailableAt: null };
          }
          const eligible = snap.docs.filter(d => {
            const w = String(d.data().worker || '');
            return targetWorker ? w === targetWorker || !w : !w;
          });
          if (eligible.length === 0) {
            return { note: null, intervalHours, nextAvailableAt: null };
          }
          const nowMs = Date.now();
          const withDue = eligible.map(d => {
            const data = d.data();
            const w = String(data.worker || '');
            const baseIso = data.lastServedAt
              ? toIso(data.lastServedAt)
              : toIso(data.createdAt);
            const parsed = new Date(baseIso).getTime();
            const baseMs = isFinite(parsed) ? parsed : 0;
            return {
              doc: d,
              data,
              seq: Number(data.seq || 0),
              exactMatch: targetWorker ? w === targetWorker : !w,
              dueAtMs: baseMs + intervalMs,
            };
          });

          const due = withDue
            .filter(item => item.dueAtMs <= nowMs)
            .sort(
              (a, b) =>
                Number(b.exactMatch) - Number(a.exactMatch) ||
                a.dueAtMs - b.dueAtMs ||
                a.seq - b.seq,
            );

          if (due.length === 0) {
            const earliestDueMs = Math.min(...withDue.map(item => item.dueAtMs));
            return {
              note: null,
              intervalHours,
              nextAvailableAt: new Date(earliestDueMs).toISOString(),
            };
          }

          const target = due[0];
          const nextCount = Number(target.data.serveCount || 0) + 1;
          const nowIso = new Date(nowMs).toISOString();
          const workerVal =
            typeof target.data.worker === 'string' && target.data.worker
              ? target.data.worker
              : undefined;
          tx.update(target.doc.ref, {
            lastServedAt: FieldValue.serverTimestamp(),
            serveCount: nextCount,
          });

          const remainingDueTimes = withDue.map(item =>
            item.doc.id === target.doc.id ? nowMs + intervalMs : item.dueAtMs,
          );
          const earliestNextMs = Math.min(...remainingDueTimes);

          return {
            note: {
              id: target.doc.id,
              text: String(target.data.text || ''),
              seq: target.seq,
              ...(workerVal ? { worker: workerVal } : {}),
              createdAt: toIso(target.data.createdAt),
              lastServedAt: nowIso,
              serveCount: nextCount,
            },
            intervalHours,
            nextAvailableAt: new Date(earliestNextMs).toISOString(),
          };
        });
      } catch (error) {
        if (isPermissionDeniedError(error)) throw error;
        throw formatDbError(error, 'consumeNextScheduledNote');
      }
    },
    () => localConsumeNextScheduledNote(intervalHours, targetWorker),
  );
}



