import 'dotenv/config';
import crypto from 'crypto';
import express, { type Request, type Response } from 'express';
import path from 'path';
import {
  clearSessionCookie,
  getSessionFromRequest,
  requireAdmin,
  requireAuth,
  setSessionCookie,
  signSessionToken,
  type AuthRequest,
} from './src/server/auth.ts';
import {
  authenticatePasscode,
  BalanceError,
  claimInitialAdmin,
  clearAllPanelData,
  consumeNextNote,
  consumeNextScheduledNote,
  createEntry,
  createNotesBatch,
  createPayoutRequest,
  createScheduledNote,
  DbPermissionError,
  decidePayoutRequest,
  deleteEntryById,
  deleteNoteById,
  deleteScheduledNoteById,
  getAuthStatus,
  getEntriesWithSummary,
  getNoteKeyStatus,
  getScheduledNoteHours,
  getScheduledNoteKeyStatus,
  isValidDocId,
  listNotes,
  listPayoutRequests,
  listScheduledNotes,
  setNotePublicKey,
  setScheduledNoteHours,
  setScheduledNotePublicKey,
  updateRolePasscode,
  verifyNotePublicKey,
  verifyScheduledNotePublicKey,
} from './src/server/firestoreRepo.ts';

function errorStatus(error: unknown, fallback = 500): number {
  if (error instanceof DbPermissionError || error instanceof BalanceError) {
    return error.status;
  }
  return fallback;
}

function timingSafeMatch(input: string, expected: string): boolean {
  const a = crypto.createHash('sha256').update(input).digest();
  const b = crypto.createHash('sha256').update(expected).digest();
  return crypto.timingSafeEqual(a, b);
}

const app = express();
app.set('trust proxy', 1);
app.use(express.json());

// Auth routes
app.get('/api/auth/status', async (req, res) => {
  const session = getSessionFromRequest(req);
  try {
    const status = await getAuthStatus();
    return res.json({
      ...status,
      role: session?.role || '',
      publicKeyRequired: Boolean(process.env.PUBLIC_ENTRY_KEY?.trim()),
    });
  } catch (error: unknown) {
    const message = error instanceof Error ? error.message : 'Failed to check auth status';
    return res.status(503).json({
      adminConfigured: Boolean(process.env.ADMIN_PASSCODE?.trim()),
      envAdminActive: Boolean(process.env.ADMIN_PASSCODE?.trim()),
      envModActive: Boolean(process.env.MOD_PASSCODE?.trim()),
      role: session?.role || '',
      publicKeyRequired: Boolean(process.env.PUBLIC_ENTRY_KEY?.trim()),
      error: message,
    });
  }
});

app.post('/api/auth/setup', async (req, res) => {
  try {
    const password = String(req.body?.password ?? '').trim();
    const modPassword = String(req.body?.modPassword ?? '').trim();
    if (password.length < 4 || password.length > 128) {
      return res.status(400).json({ error: 'Password must be 4-128 characters' });
    }
    if (modPassword && (modPassword.length < 4 || modPassword.length > 128)) {
      return res.status(400).json({ error: 'Moderator password must be 4-128 characters' });
    }
    if (modPassword && modPassword === password) {
      return res.status(400).json({ error: 'Moderator password must differ from admin password' });
    }
    const claimed = await claimInitialAdmin(password);
    if (!claimed) {
      return res.status(409).json({ error: 'Admin password is already configured' });
    }
    if (modPassword && !process.env.MOD_PASSCODE?.trim()) {
      await updateRolePasscode('mod', modPassword);
    }
    const token = signSessionToken('admin');
    setSessionCookie(res, token);
    return res.status(201).json({ role: 'admin', token });
  } catch (error: unknown) {
    const message = error instanceof Error ? error.message : 'Setup failed';
    return res.status(errorStatus(error)).json({ error: message });
  }
});

app.post('/api/auth/login', async (req, res) => {
  try {
    const password = String(req.body?.password ?? '');
    if (!password) {
      return res.status(400).json({ error: 'Password is required' });
    }
    const role = await authenticatePasscode(password);
    if (!role) {
      return res.status(401).json({ error: 'wrong password' });
    }
    const token = signSessionToken(role);
    setSessionCookie(res, token);
    return res.json({ role, token });
  } catch (error: unknown) {
    const message = error instanceof Error ? error.message : 'Login failed';
    return res.status(errorStatus(error)).json({ error: message });
  }
});

app.post('/api/auth/logout', (_req, res) => {
  clearSessionCookie(res);
  return res.json({ ok: true });
});

app.get('/api/auth/me', requireAuth, (req: AuthRequest, res) => {
  return res.json({ role: req.role });
});

app.post('/api/auth/change-password', requireAuth, requireAdmin, async (req: AuthRequest, res) => {
  try {
    const target = req.body?.target;
    const newPassword = String(req.body?.newPassword ?? '').trim();
    const currentAdminPassword =
      typeof req.body?.currentAdminPassword === 'string' ? req.body.currentAdminPassword : undefined;

    if (target !== 'admin' && target !== 'mod') {
      return res.status(400).json({ error: 'Invalid target role' });
    }
    if (newPassword.length < 4 || newPassword.length > 128) {
      return res.status(400).json({ error: 'minimum 4 characters' });
    }

    const result = await updateRolePasscode(target, newPassword, currentAdminPassword);
    if (result.ok === false) {
      return res.status(result.status).json({ error: result.error });
    }
    return res.json({ ok: true });
  } catch (error: unknown) {
    const message = error instanceof Error ? error.message : 'Failed to change password';
    return res.status(errorStatus(error)).json({ error: message });
  }
});

// Public GET endpoint for easy amount entry via curl / worker GET requests
async function handlePublicAdd(req: Request, res: Response) {
  res.setHeader('Cache-Control', 'no-store');
  try {
    const requiredKey = process.env.PUBLIC_ENTRY_KEY?.trim();
    if (requiredKey) {
      const provided = String(req.query.key ?? req.header('x-api-key') ?? '');
      if (!provided || !timingSafeMatch(provided, requiredKey)) {
        return res.status(401).json({ ok: false, error: 'Invalid key' });
      }
    }

    const action = req.query.action ? String(req.query.action).trim().toLowerCase() : 'add';
    if (action !== 'add') {
      return res.status(400).json({ ok: false, error: 'Unsupported action on public endpoint' });
    }

    const rawAmount = req.query.amount ?? req.query.amt;
    const amount = Number(rawAmount);
    if (!Number.isFinite(amount) || amount <= 0 || amount > 100000000) {
      return res.status(400).json({ ok: false, error: 'Amount must be between 0.01 and 100,000,000' });
    }

    const worker = String(req.query.worker ?? '').trim().slice(0, 64);
    const cid = String(req.query.cid ?? req.query.customer_id ?? '').trim().slice(0, 128);

    const entry = await createEntry({
      amount: Math.round(amount * 100) / 100,
      worker,
      cid,
      createdByRole: 'public',
    });

    return res.json({
      ok: true,
      id: entry.id,
      amount: entry.amount,
      worker: entry.worker,
      cid: entry.cid,
      at: entry.at,
      entry,
    });
  } catch (error: unknown) {
    const message = error instanceof Error ? error.message : 'Failed to add entry';
    return res.status(errorStatus(error)).json({ ok: false, error: message });
  }
}

app.get('/api/add', handlePublicAdd);
app.get('/api/public', handlePublicAdd);

// Public GET endpoint for single-use one-time note retrieval
async function handlePublicGetNote(req: Request, res: Response) {
  res.setHeader('Cache-Control', 'no-store');
  try {
    const provided = String(req.query.key ?? req.header('x-api-key') ?? '').trim();
    const keyCheck = await verifyNotePublicKey(provided);
    if (!keyCheck.configured) {
      return res.status(503).json({ ok: false, error: 'Note public key not configured' });
    }
    if (!keyCheck.valid) {
      return res.status(401).json({ ok: false, error: 'Invalid key' });
    }

    const worker = String(req.query.worker ?? '').trim().slice(0, 64);
    const note = await consumeNextNote(worker);
    if (!note) {
      if (String(req.query.format || '').toLowerCase() === 'text') {
        res.setHeader('X-Content-Type-Options', 'nosniff');
        res.setHeader('Content-Type', 'text/plain; charset=utf-8');
        return res.status(200).send('NO_DATA');
      }
      return res.status(200).json({ ok: false, code: 'NO_DATA', note: null, error: 'NO_DATA' });
    }

    if (String(req.query.format || '').toLowerCase() === 'text') {
      res.setHeader('X-Content-Type-Options', 'nosniff');
      res.setHeader('Content-Type', 'text/plain; charset=utf-8');
      return res.status(200).send(note.text);
    }

    return res.json({
      ok: true,
      id: note.id,
      note: note.text,
      ...(note.worker ? { worker: note.worker } : {}),
      createdAt: note.createdAt,
      consumedAt: note.consumedAt,
    });
  } catch (error: unknown) {
    const message = error instanceof Error ? error.message : 'Failed to fetch note';
    return res.status(errorStatus(error)).json({ ok: false, error: message });
  }
}

app.get('/api/note', handlePublicGetNote);
app.get('/api/public/note', handlePublicGetNote);

// Separate public GET endpoints for Scheduled Notes (added via GET, available every N hours)
async function handlePublicAddScheduledNote(req: Request, res: Response) {
  res.setHeader('Cache-Control', 'no-store');
  const isTextFormat = String(req.query.format || '').toLowerCase() === 'text';
  const sendText = (status: number, body: string) => {
    res.setHeader('X-Content-Type-Options', 'nosniff');
    res.setHeader('Content-Type', 'text/plain; charset=utf-8');
    return res.status(status).send(body);
  };
  try {
    const provided = String(req.query.key ?? req.header('x-api-key') ?? '').trim();
    const keyCheck = await verifyScheduledNotePublicKey(provided);
    if (!keyCheck.configured) {
      return isTextFormat
        ? sendText(503, 'ERROR: Scheduled note public key not configured')
        : res.status(503).json({ ok: false, error: 'Scheduled note public key not configured' });
    }
    if (!keyCheck.valid) {
      return isTextFormat
        ? sendText(401, 'ERROR: Invalid key')
        : res.status(401).json({ ok: false, error: 'Invalid key' });
    }

    const rawText = String(req.query.note ?? req.query.text ?? req.query.msg ?? '').trim();
    if (!rawText) {
      return isTextFormat
        ? sendText(400, 'ERROR: Note parameter is required')
        : res.status(400).json({ ok: false, error: 'Note parameter is required' });
    }
    if (rawText.length > 2000) {
      return isTextFormat
        ? sendText(400, 'ERROR: Note must be 2000 characters or fewer')
        : res.status(400).json({ ok: false, error: 'Note must be 2000 characters or fewer' });
    }

    const rawWorker = String(req.query.worker ?? '').trim();
    if (rawWorker && !/^(?:[1-9][0-9]?|100)$/.test(rawWorker)) {
      return isTextFormat
        ? sendText(400, 'ERROR: Worker ID must be between 1 and 100')
        : res.status(400).json({ ok: false, error: 'Worker ID must be between 1 and 100' });
    }

    const [created, intervalHours] = await Promise.all([
      createScheduledNote(rawText, 'public', rawWorker),
      getScheduledNoteHours(),
    ]);
    const intervalMs = Math.max(1000, Math.round(intervalHours * 60 * 60 * 1000));
    const nextAvailableAt = new Date(new Date(created.createdAt).getTime() + intervalMs).toISOString();

    if (isTextFormat) {
      return sendText(200, created.text);
    }

    return res.json({
      ok: true,
      id: created.id,
      note: created.text,
      ...(created.worker ? { worker: created.worker } : {}),
      createdAt: created.createdAt,
      intervalHours,
      nextAvailableAt,
    });
  } catch (error: unknown) {
    const message = error instanceof Error ? error.message : 'Failed to add scheduled note';
    return isTextFormat
      ? sendText(errorStatus(error), `ERROR: ${message}`)
      : res.status(errorStatus(error)).json({ ok: false, error: message });
  }
}

async function handlePublicGetScheduledNote(req: Request, res: Response) {
  res.setHeader('Cache-Control', 'no-store');
  try {
    const provided = String(req.query.key ?? req.header('x-api-key') ?? '').trim();
    const keyCheck = await verifyScheduledNotePublicKey(provided);
    if (!keyCheck.configured) {
      return res.status(503).json({ ok: false, error: 'Scheduled note public key not configured' });
    }
    if (!keyCheck.valid) {
      return res.status(401).json({ ok: false, error: 'Invalid key' });
    }

    const worker = String(req.query.worker ?? '').trim().slice(0, 64);
    const result = await consumeNextScheduledNote(worker);
    if (!result.note) {
      if (String(req.query.format || '').toLowerCase() === 'text') {
        res.setHeader('X-Content-Type-Options', 'nosniff');
        res.setHeader('Content-Type', 'text/plain; charset=utf-8');
        return res.status(200).send('NO_DATA');
      }
      return res.status(200).json({
        ok: false,
        code: 'NO_DATA',
        note: null,
        intervalHours: result.intervalHours,
        nextAvailableAt: result.nextAvailableAt,
        error: 'NO_DATA',
      });
    }

    if (String(req.query.format || '').toLowerCase() === 'text') {
      res.setHeader('X-Content-Type-Options', 'nosniff');
      res.setHeader('Content-Type', 'text/plain; charset=utf-8');
      return res.status(200).send(result.note.text);
    }

    return res.json({
      ok: true,
      id: result.note.id,
      note: result.note.text,
      ...(result.note.worker ? { worker: result.note.worker } : {}),
      createdAt: result.note.createdAt,
      lastServedAt: result.note.lastServedAt,
      serveCount: result.note.serveCount,
      intervalHours: result.intervalHours,
      nextAvailableAt: result.nextAvailableAt,
    });
  } catch (error: unknown) {
    const message = error instanceof Error ? error.message : 'Failed to fetch scheduled note';
    return res.status(errorStatus(error)).json({ ok: false, error: message });
  }
}

app.get('/api/scheduled-note/add', handlePublicAddScheduledNote);
app.get('/api/public/scheduled-note/add', handlePublicAddScheduledNote);
app.get('/api/scheduled-note', handlePublicGetScheduledNote);
app.get('/api/public/scheduled-note', handlePublicGetScheduledNote);

// Admin-only one-time note queue management endpoints
app.get('/api/notes', requireAuth, requireAdmin, async (_req: AuthRequest, res) => {
  try {
    const [notes, keyStatus] = await Promise.all([listNotes(50), getNoteKeyStatus()]);
    return res.json({ notes, ...keyStatus });
  } catch (error: unknown) {
    const message = error instanceof Error ? error.message : 'Failed to load notes';
    return res.status(errorStatus(error)).json({ error: message });
  }
});

app.post('/api/notes', requireAuth, requireAdmin, async (req: AuthRequest, res) => {
  try {
    const rawList =
      typeof req.body?.note === 'string'
        ? [req.body.note]
        : Array.isArray(req.body?.notes)
          ? req.body.notes
          : [];
    const texts = rawList
      .map((item: unknown) => (typeof item === 'string' ? item.trim() : ''))
      .filter(Boolean);
    if (texts.length === 0) {
      return res.status(400).json({ error: 'Enter 1 non-empty note' });
    }
    if (texts.length > 1) {
      return res.status(400).json({ error: 'Only 1 note can be added at a time' });
    }
    if (texts[0].length > 2000) {
      return res.status(400).json({ error: 'Note must be 2000 characters or fewer' });
    }
    const rawWorker =
      typeof req.body?.worker === 'string' || typeof req.body?.worker === 'number'
        ? String(req.body.worker).trim()
        : '';
    if (rawWorker && !/^(?:[1-9][0-9]?|100)$/.test(rawWorker)) {
      return res.status(400).json({ error: 'Worker ID must be between 1 and 100' });
    }
    const created = await createNotesBatch(texts, req.role!, rawWorker);
    return res.status(201).json({ note: created[0], notes: created });
  } catch (error: unknown) {
    const message = error instanceof Error ? error.message : 'Failed to add note';
    return res.status(errorStatus(error)).json({ error: message });
  }
});

app.put('/api/notes/key', requireAuth, requireAdmin, async (req: AuthRequest, res) => {
  try {
    if (process.env.NOTE_PUBLIC_KEY?.trim()) {
      return res.status(400).json({
        error: 'Note public key is managed by the NOTE_PUBLIC_KEY secret',
      });
    }
    const key = String(req.body?.key ?? '').trim();
    if (key && (key.length < 4 || key.length > 128)) {
      return res.status(400).json({ error: 'Key must be 4-128 characters (or empty to reset)' });
    }
    const status = await setNotePublicKey(key, req.role!);
    return res.json({ ok: true, ...status });
  } catch (error: unknown) {
    const message = error instanceof Error ? error.message : 'Failed to save note key';
    return res.status(errorStatus(error)).json({ error: message });
  }
});

app.delete('/api/notes/:id', requireAuth, requireAdmin, async (req: AuthRequest, res) => {
  try {
    const id = String(req.params.id ?? '');
    if (!isValidDocId(id)) {
      return res.status(400).json({ error: 'Invalid note ID' });
    }
    const deleted = await deleteNoteById(id);
    if (!deleted) {
      return res.status(404).json({ error: 'Note not found' });
    }
    return res.json({ ok: true, id });
  } catch (error: unknown) {
    const message = error instanceof Error ? error.message : 'Failed to delete note';
    return res.status(errorStatus(error)).json({ error: message });
  }
});

// Admin-only separate scheduled notes management endpoints
app.get('/api/scheduled-notes', requireAuth, requireAdmin, async (_req: AuthRequest, res) => {
  try {
    const [notes, keyStatus, intervalHours] = await Promise.all([
      listScheduledNotes(50),
      getScheduledNoteKeyStatus(),
      getScheduledNoteHours(),
    ]);
    return res.json({ notes, ...keyStatus, intervalHours });
  } catch (error: unknown) {
    const message = error instanceof Error ? error.message : 'Failed to load scheduled notes';
    return res.status(errorStatus(error)).json({ error: message });
  }
});

app.put('/api/scheduled-notes/key', requireAuth, requireAdmin, async (req: AuthRequest, res) => {
  try {
    if (process.env.SCHEDULED_NOTE_PUBLIC_KEY?.trim()) {
      return res.status(400).json({
        error: 'Scheduled note public key is managed by the SCHEDULED_NOTE_PUBLIC_KEY secret',
      });
    }
    const key = String(req.body?.key ?? '').trim();
    if (key && (key.length < 4 || key.length > 128)) {
      return res.status(400).json({ error: 'Key must be 4-128 characters (or empty to reset)' });
    }
    const status = await setScheduledNotePublicKey(key, req.role!);
    return res.json({ ok: true, ...status });
  } catch (error: unknown) {
    const message = error instanceof Error ? error.message : 'Failed to save scheduled note key';
    return res.status(errorStatus(error)).json({ error: message });
  }
});

app.put(
  '/api/scheduled-notes/schedule',
  requireAuth,
  requireAdmin,
  async (req: AuthRequest, res) => {
    try {
      const hours = Number(req.body?.hours);
      if (!Number.isFinite(hours) || hours < 0.01 || hours > 720) {
        return res.status(400).json({ error: 'Schedule hours must be between 0.01 and 720' });
      }
      const saved = await setScheduledNoteHours(hours, req.role!);
      return res.json({ ok: true, intervalHours: saved });
    } catch (error: unknown) {
      const message = error instanceof Error ? error.message : 'Failed to save schedule';
      return res.status(errorStatus(error)).json({ error: message });
    }
  },
);

app.delete(
  '/api/scheduled-notes/:id',
  requireAuth,
  requireAdmin,
  async (req: AuthRequest, res) => {
    try {
      const id = String(req.params.id ?? '');
      if (!isValidDocId(id)) {
        return res.status(400).json({ error: 'Invalid scheduled note ID' });
      }
      const deleted = await deleteScheduledNoteById(id);
      if (!deleted) {
        return res.status(404).json({ error: 'Scheduled note not found' });
      }
      return res.json({ ok: true, id });
    } catch (error: unknown) {
      const message = error instanceof Error ? error.message : 'Failed to delete scheduled note';
      return res.status(errorStatus(error)).json({ error: message });
    }
  },
);

// Protected entries endpoints
app.get('/api/entries', requireAuth, async (_req: AuthRequest, res) => {
  try {
    const data = await getEntriesWithSummary(800);
    return res.json(data);
  } catch (error: unknown) {
    const message = error instanceof Error ? error.message : 'Failed to load entries';
    return res.status(errorStatus(error)).json({ error: message });
  }
});

app.post('/api/entries', requireAuth, requireAdmin, async (req: AuthRequest, res) => {
  try {
    const amount = Number(req.body?.amount);
    if (!isFinite(amount) || amount <= 0 || amount > 100000000) {
      return res.status(400).json({ error: 'Amount must be between 0.01 and 100,000,000' });
    }
    const worker = String(req.body?.worker ?? '').trim().slice(0, 64);
    const cid = String(req.body?.cid ?? '').trim().slice(0, 128);
    const entry = await createEntry({
      amount: Math.round(amount * 100) / 100,
      worker,
      cid,
      createdByRole: req.role!,
    });
    return res.status(201).json({ entry });
  } catch (error: unknown) {
    const message = error instanceof Error ? error.message : 'Failed to add entry';
    return res.status(errorStatus(error)).json({ error: message });
  }
});

app.delete('/api/entries/:id', requireAuth, requireAdmin, async (req: AuthRequest, res) => {
  try {
    const id = String(req.params.id ?? '');
    if (!isValidDocId(id)) {
      return res.status(400).json({ error: 'Invalid entry ID' });
    }
    const deleted = await deleteEntryById(id, req.role!);
    if (!deleted) {
      return res.status(404).json({ error: 'Entry not found' });
    }
    return res.json({ ok: true, id });
  } catch (error: unknown) {
    const message = error instanceof Error ? error.message : 'Failed to delete entry';
    return res.status(errorStatus(error)).json({ error: message });
  }
});

app.delete('/api/entries', requireAuth, requireAdmin, async (req: AuthRequest, res) => {
  try {
    const result = await clearAllPanelData(req.role!);
    return res.json({ ok: true, ...result });
  } catch (error: unknown) {
    const message = error instanceof Error ? error.message : 'Failed to clear entries';
    return res.status(errorStatus(error)).json({ error: message });
  }
});

// Payout requests endpoints
app.get('/api/payout-requests', requireAuth, async (_req: AuthRequest, res) => {
  try {
    const requests = await listPayoutRequests(50);
    return res.json({ requests });
  } catch (error: unknown) {
    const message = error instanceof Error ? error.message : 'Failed to load payout requests';
    return res.status(errorStatus(error)).json({ error: message });
  }
});

app.post('/api/payout-requests', requireAuth, async (req: AuthRequest, res) => {
  try {
    const pct = Number(req.body?.pct);
    if (!isFinite(pct) || pct < 0 || pct > 100) {
      return res.status(400).json({ error: 'Percent must be between 0 and 100' });
    }
    const request = await createPayoutRequest({
      pct,
      requestedByRole: req.role!,
    });
    return res.status(201).json({ request });
  } catch (error: unknown) {
    const message = error instanceof Error ? error.message : 'Failed to submit payout request';
    return res.status(errorStatus(error)).json({ error: message });
  }
});

app.patch('/api/payout-requests/:id', requireAuth, requireAdmin, async (req: AuthRequest, res) => {
  try {
    const id = String(req.params.id ?? '');
    const status = req.body?.status;
    if (!isValidDocId(id)) {
      return res.status(400).json({ error: 'Invalid request ID' });
    }
    if (status !== 'approved' && status !== 'rejected') {
      return res.status(400).json({ error: 'Status must be approved or rejected' });
    }
    const updated = await decidePayoutRequest(id, status, req.role!);
    if (!updated) {
      return res.status(404).json({ error: 'Pending request not found' });
    }
    return res.json({ ok: true, id: updated.id, status: updated.status });
  } catch (error: unknown) {
    const message = error instanceof Error ? error.message : 'Failed to update payout request';
    return res.status(errorStatus(error)).json({ error: message });
  }
});

async function startServer() {
  const PORT = Number(process.env.PORT) || 3000;

  if (process.env.NODE_ENV !== 'production') {
    const { createServer: createViteServer } = await import('vite');
    const vite = await createViteServer({
      server: { middlewareMode: true },
      appType: 'spa',
    });
    app.use(vite.middlewares);
  } else {
    const distDir = path.resolve('dist');
    app.use('/api', (_req, res) => {
      res.status(404).json({ error: 'Not found' });
    });
    app.use(express.static(distDir));
    app.use((_req, res) => {
      res.sendFile(path.join(distDir, 'index.html'));
    });
  }

  app.listen(PORT, '0.0.0.0', () => {
    console.log(`Server listening on http://0.0.0.0:${PORT}`);
  });
}

void startServer();
