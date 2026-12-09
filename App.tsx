import { useCallback, useEffect, useMemo, useRef, useState } from 'react';

type Entry = { id: string; amount: number; worker: string; cid: string; at: string };
type Summary = { total: number; today: number; month: number; count: number; approvedPayouts?: number };
type Role = 'admin' | 'mod';
type ReqStatus = 'pending' | 'approved' | 'rejected';
type Req = { id: string; at: string; pct: number; amount: number; status: ReqStatus };
type NoteKeySource = 'env' | 'saved' | 'entry-env' | 'unset';
type ScheduledKeySource = 'env' | 'saved' | 'note-env' | 'note-saved' | 'entry-env' | 'unset';
type NoteItem = {
  id: string;
  text: string;
  seq: number;
  status: 'pending' | 'consumed';
  worker?: string;
  createdAt: string;
  consumedAt?: string;
};
type ScheduledNoteItem = {
  id: string;
  text: string;
  seq: number;
  worker?: string;
  createdAt: string;
  lastServedAt?: string;
  serveCount: number;
};

const REFRESH_MS = 20000;
const CALC_STORAGE_KEY = 'ap_calc_state_v1';
const ADD_DRAFT_KEY = 'ap_add_draft_v1';
const PAYOUT_PCT_KEY = 'ap_payout_pct_v1';

function readStorage<T>(key: string, fallback: T): T {
  try {
    const raw = window.localStorage.getItem(key);
    if (!raw) return fallback;
    return JSON.parse(raw) as T;
  } catch {
    return fallback;
  }
}

function writeStorage(key: string, value: unknown): void {
  try {
    window.localStorage.setItem(key, JSON.stringify(value));
  } catch {
    // Ignore storage quota or restricted-mode errors
  }
}

function removeStorage(key: string): void {
  try {
    window.localStorage.removeItem(key);
  } catch {
    // Ignore
  }
}

async function copyText(text: string): Promise<boolean> {
  if (!text) return false;
  try {
    if (navigator.clipboard && typeof navigator.clipboard.writeText === 'function') {
      await navigator.clipboard.writeText(text);
      return true;
    }
  } catch {
    // Fall back to execCommand below
  }
  try {
    const ta = document.createElement('textarea');
    ta.value = text;
    ta.setAttribute('readonly', '');
    ta.className = 'sr-copy';
    document.body.appendChild(ta);
    ta.select();
    const ok = document.execCommand('copy');
    document.body.removeChild(ta);
    return ok;
  } catch {
    return false;
  }
}

function fmt(n: number): string {
  if (!isFinite(n)) return '0';
  const neg = n < 0;
  const s = (Math.round(Math.abs(n) * 100) / 100).toString();
  const p = s.split('.');
  p[0] = p[0].replace(/\B(?=(\d{3})+(?!\d))/g, ',');
  return (neg ? '-' : '') + p.join('.');
}

function computeTotals(list: Entry[]) {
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
    total: Math.round(total * 100) / 100,
    today: Math.round(today * 100) / 100,
    month: Math.round(month * 100) / 100,
    count: list.length,
  };
}

export default function App() {
  const [authChecked, setAuthChecked] = useState(false);
  const [adminConfigured, setAdminConfigured] = useState(true);
  const [envAdminActive, setEnvAdminActive] = useState(false);
  const [envModActive, setEnvModActive] = useState(false);
  const [publicKeyRequired, setPublicKeyRequired] = useState(false);
  const [dbError, setDbError] = useState('');
  const [role, setRole] = useState<Role | ''>('');
  const [entries, setEntries] = useState<Entry[]>([]);
  const [summary, setSummary] = useState<Summary | null>(null);
  const [reqs, setReqs] = useState<Req[]>([]);
  const [notes, setNotes] = useState<NoteItem[]>([]);
  const [noteKeyConfigured, setNoteKeyConfigured] = useState(false);
  const [noteKeySource, setNoteKeySource] = useState<NoteKeySource>('unset');
  const [scheduledNotes, setScheduledNotes] = useState<ScheduledNoteItem[]>([]);
  const [scheduledIntervalHours, setScheduledIntervalHours] = useState<number>(8);
  const [scheduledKeyConfigured, setScheduledKeyConfigured] = useState(false);
  const [scheduledKeySource, setScheduledKeySource] = useState<ScheduledKeySource>('unset');
  const [loading, setLoading] = useState(false);
  const [err, setErr] = useState('');
  const [status, setStatus] = useState('');
  const [resetOpen, setResetOpen] = useState(false);
  const [confirmDelId, setConfirmDelId] = useState<string | null>(null);

  // Hold session bearer token in React memory only
  const tokenRef = useRef<string>('');

  const apiFetch = useCallback(async <T,>(path: string, init: RequestInit = {}): Promise<T> => {
    const headers: Record<string, string> = {
      'Content-Type': 'application/json',
      'X-Requested-With': 'XMLHttpRequest',
      ...(init.headers as Record<string, string> | undefined),
    };
    if (tokenRef.current) {
      headers.Authorization = `Bearer ${tokenRef.current}`;
    }
    const res = await fetch(path, {
      ...init,
      headers,
      credentials: 'include',
      cache: 'no-store',
    });
    const data = (await res.json().catch(() => ({}))) as Record<string, unknown>;
    if (!res.ok) {
      if (res.status === 401) {
        tokenRef.current = '';
        setRole('');
      }
      throw new Error(String(data.error || `HTTP ${res.status}`));
    }
    return data as T;
  }, []);

  const checkAuthStatus = useCallback(async () => {
    try {
      const res = await fetch('/api/auth/status', {
        credentials: 'include',
        cache: 'no-store',
      });
      const data = (await res.json().catch(() => ({}))) as {
        adminConfigured?: boolean;
        envAdminActive?: boolean;
        envModActive?: boolean;
        role?: Role | '';
        publicKeyRequired?: boolean;
        error?: string;
      };
      setAdminConfigured(Boolean(data.adminConfigured));
      setEnvAdminActive(Boolean(data.envAdminActive));
      setEnvModActive(Boolean(data.envModActive));
      setPublicKeyRequired(Boolean(data.publicKeyRequired));
      if (data.role === 'admin' || data.role === 'mod') {
        setRole(data.role);
      }
      setDbError(data.error ? String(data.error) : '');
    } catch {
      setAdminConfigured(true);
    } finally {
      setAuthChecked(true);
    }
  }, []);

  useEffect(() => {
    void checkAuthStatus();
  }, [checkAuthStatus]);

  const loadPanelData = useCallback(
    async (activeRole: Role | '') => {
      if (!activeRole) return;
      setLoading(true);
      setErr('');
      try {
        const [entriesRes, reqsRes, notesRes, schedRes] = await Promise.all([
          apiFetch<{ entries: Entry[]; summary?: Summary }>('/api/entries'),
          apiFetch<{ requests: Req[] }>('/api/payout-requests'),
          activeRole === 'admin'
            ? apiFetch<{
                notes: NoteItem[];
                keyConfigured: boolean;
                keySource: NoteKeySource;
              }>('/api/notes')
            : Promise.resolve(null),
          activeRole === 'admin'
            ? apiFetch<{
                notes: ScheduledNoteItem[];
                keyConfigured?: boolean;
                keySource?: ScheduledKeySource;
                intervalHours?: number;
              }>('/api/scheduled-notes')
            : Promise.resolve(null),
        ]);
        setEntries(entriesRes.entries || []);
        setSummary(entriesRes.summary ?? null);
        setReqs(reqsRes.requests || []);
        if (notesRes) {
          setNotes(notesRes.notes || []);
          setNoteKeyConfigured(Boolean(notesRes.keyConfigured));
          setNoteKeySource(notesRes.keySource || 'unset');
        }
        if (schedRes) {
          setScheduledNotes(schedRes.notes || []);
          setScheduledKeyConfigured(Boolean(schedRes.keyConfigured));
          setScheduledKeySource(schedRes.keySource || 'unset');
          if (typeof schedRes.intervalHours === 'number' && schedRes.intervalHours > 0) {
            setScheduledIntervalHours(schedRes.intervalHours);
          }
        }
        setStatus('updated ' + new Date().toLocaleTimeString());
      } catch (e) {
        setErr(e instanceof Error ? e.message : 'failed to load');
      } finally {
        setLoading(false);
      }
    },
    [apiFetch],
  );

  useEffect(() => {
    if (!role) return;
    void loadPanelData(role);
    const t = setInterval(() => {
      void loadPanelData(role);
    }, REFRESH_MS);
    return () => clearInterval(t);
  }, [role, loadPanelData]);

  const totals = useMemo(() => {
    if (summary) return summary;
    const base = computeTotals(entries);
    const approvedPayouts = reqs.reduce((sum, r) => (r.status === 'approved' ? sum + r.amount : sum), 0);
    return {
      ...base,
      total: Math.max(0, Math.round((base.total - approvedPayouts) * 100) / 100),
      approvedPayouts: Math.round(approvedPayouts * 100) / 100,
    };
  }, [summary, entries, reqs]);

  const addEntry = async (amount: number, worker = '1', cid = '') => {
    await apiFetch('/api/entries', {
      method: 'POST',
      body: JSON.stringify({ amount, worker, cid }),
    });
    await loadPanelData(role);
  };

  const delEntry = async (e: Entry) => {
    setErr('');
    try {
      await apiFetch(`/api/entries/${e.id}`, { method: 'DELETE' });
      setConfirmDelId(null);
      await loadPanelData(role);
    } catch (error) {
      setErr(error instanceof Error ? error.message : 'delete failed');
    }
  };

  const requestPayout = async (pct: number) => {
    await apiFetch('/api/payout-requests', {
      method: 'POST',
      body: JSON.stringify({ pct }),
    });
    await loadPanelData(role);
  };

  const actOnReq = async (action: 'approve' | 'reject', id: string) => {
    setErr('');
    try {
      await apiFetch(`/api/payout-requests/${id}`, {
        method: 'PATCH',
        body: JSON.stringify({ status: action === 'approve' ? 'approved' : 'rejected' }),
      });
      await loadPanelData(role);
    } catch (error) {
      setErr(error instanceof Error ? error.message : `${action} failed`);
    }
  };

  const resetAllPanelData = async () => {
    await apiFetch('/api/entries', { method: 'DELETE' });
    await loadPanelData(role);
  };

  const addNotesBatch = async (noteTexts: string[], worker = '') => {
    await apiFetch('/api/notes', {
      method: 'POST',
      body: JSON.stringify({ notes: noteTexts, worker }),
    });
    await loadPanelData(role);
  };

  const deleteNote = async (id: string) => {
    await apiFetch(`/api/notes/${id}`, { method: 'DELETE' });
    await loadPanelData(role);
  };

  const saveNoteKey = async (key: string) => {
    const res = await apiFetch<{ keyConfigured: boolean; keySource: NoteKeySource }>(
      '/api/notes/key',
      {
        method: 'PUT',
        body: JSON.stringify({ key }),
      },
    );
    setNoteKeyConfigured(Boolean(res.keyConfigured));
    setNoteKeySource(res.keySource || 'unset');
  };

  const saveScheduledHours = async (hours: number) => {
    const res = await apiFetch<{ intervalHours?: number }>('/api/scheduled-notes/schedule', {
      method: 'PUT',
      body: JSON.stringify({ hours }),
    });
    if (typeof res.intervalHours === 'number' && res.intervalHours > 0) {
      setScheduledIntervalHours(res.intervalHours);
    }
  };

  const deleteScheduledNote = async (id: string) => {
    await apiFetch(`/api/scheduled-notes/${id}`, { method: 'DELETE' });
    await loadPanelData(role);
  };

  const saveScheduledNoteKey = async (key: string) => {
    const res = await apiFetch<{ keyConfigured: boolean; keySource: ScheduledKeySource }>(
      '/api/scheduled-notes/key',
      {
        method: 'PUT',
        body: JSON.stringify({ key }),
      },
    );
    setScheduledKeyConfigured(Boolean(res.keyConfigured));
    setScheduledKeySource(res.keySource || 'unset');
  };

  const changePassword = async (
    target: 'mod' | 'admin',
    newPassword: string,
    currentAdminPassword?: string,
  ) => {
    await apiFetch('/api/auth/change-password', {
      method: 'POST',
      body: JSON.stringify({ target, newPassword, currentAdminPassword }),
    });
  };

  const logout = async () => {
    try {
      await fetch('/api/auth/logout', {
        method: 'POST',
        credentials: 'include',
        headers: { 'X-Requested-With': 'XMLHttpRequest' },
      });
    } catch {
      // Ignore network errors during logout cleanup
    }
    tokenRef.current = '';
    setEntries([]);
    setSummary(null);
    setReqs([]);
    setNotes([]);
    setNoteKeyConfigured(false);
    setNoteKeySource('unset');
    setScheduledNotes([]);
    setScheduledIntervalHours(8);
    setScheduledKeyConfigured(false);
    setScheduledKeySource('unset');
    setErr('');
    setRole('');
    removeStorage(CALC_STORAGE_KEY);
    removeStorage(ADD_DRAFT_KEY);
    removeStorage(PAYOUT_PCT_KEY);
  };

  if (!authChecked) {
    return (
      <div className="wrap">
        <h1>
          amount <b>panel</b>
        </h1>
        <div className="card">
          <div className="muted">loading…</div>
        </div>
      </div>
    );
  }

  if (!role) {
    return (
      <Login
        adminConfigured={adminConfigured}
        dbError={dbError}
        onSuccess={(nextRole, token) => {
          tokenRef.current = token;
          setAdminConfigured(true);
          setRole(nextRole);
        }}
      />
    );
  }

  return (
    <div className="wrap">
      <div className="top">
        <h1>
          amount <b>panel</b>
        </h1>
        <div className="row tight">
          <span className={'badge' + (role === 'admin' ? ' admin' : '')}>{role}</span>
          <button
            className="ghost"
            onClick={() => void loadPanelData(role)}
            disabled={loading}
            title="refresh"
          >
            ↻
          </button>
          <button className="ghost danger" onClick={() => void logout()}>
            exit
          </button>
        </div>
      </div>

      <div className="card">
        <h2>
          <span>Summary</span>
          <span className="muted" style={{ textTransform: 'none', letterSpacing: 0 }}>
            {loading ? 'loading…' : status}
          </span>
        </h2>
        <div className="grid">
          <div className="stat">
            <div className="k">Total amount</div>
            <div className="v">{fmt(totals.total)}</div>
          </div>
          <div className="stat gold">
            <div className="k">Entries</div>
            <div className="v">{fmt(totals.count)}</div>
          </div>
          <div className="stat">
            <div className="k">Today</div>
            <div className="v">{fmt(totals.today)}</div>
          </div>
          <div className="stat">
            <div className="k">This month</div>
            <div className="v">{fmt(totals.month)}</div>
          </div>
        </div>
        {role === 'admin' && (
          <div className="row" style={{ marginTop: 12 }}>
            <button className="danger" style={{ width: '100%' }} onClick={() => setResetOpen(true)}>
              Reset panel (clear all)
            </button>
          </div>
        )}
        {resetOpen && role === 'admin' && (
          <PanelReset
            onConfirm={async () => {
              await resetAllPanelData();
              setResetOpen(false);
            }}
            onCancel={() => setResetOpen(false)}
          />
        )}
        <div className="err">{err}</div>
      </div>

      {role === 'admin' && (
        <AddEntryCard publicKeyRequired={publicKeyRequired} onAdd={addEntry} />
      )}

      <Calculator total={totals.total} />

      {role === 'mod' && <PayoutCard total={totals.total} reqs={reqs} onSubmit={requestPayout} />}

      {role === 'admin' && <Approvals reqs={reqs} onAct={actOnReq} />}

      <div className="card">
        <h2>
          <span>History</span>
          <span className="muted" style={{ textTransform: 'none', letterSpacing: 0 }}>
            {entries.length} rows
          </span>
        </h2>
        <div className="scroll">
          <table>
            <thead>
              <tr>
                <th>#</th>
                <th>Time</th>
                <th>Amount</th>
                <th>Src</th>
                {role === 'admin' && <th />}
              </tr>
            </thead>
            <tbody>
              {entries.length === 0 && (
                <tr>
                  <td colSpan={role === 'admin' ? 5 : 4} className="muted">
                    no entries
                  </td>
                </tr>
              )}
              {entries.map((e, i) => (
                <tr key={e.id}>
                  <td className="muted">{entries.length - i}</td>
                  <td>{new Date(e.at).toLocaleString()}</td>
                  <td className="amt">{fmt(e.amount)}</td>
                  <td className="muted">{e.worker ? `w${e.worker}` : e.cid ? e.cid.slice(0, 8) : '—'}</td>
                  {role === 'admin' && (
                    <td style={{ textAlign: 'right', padding: 0, whiteSpace: 'nowrap' }}>
                      {confirmDelId === e.id ? (
                        <span className="row tight" style={{ justifyContent: 'flex-end', gap: 4 }}>
                          <button
                            className="ghost danger tiny"
                            onClick={() => void delEntry(e)}
                            title="Confirm delete"
                          >
                            del
                          </button>
                          <button
                            className="ghost tiny"
                            onClick={() => setConfirmDelId(null)}
                            title="Cancel"
                          >
                            no
                          </button>
                        </span>
                      ) : (
                        <button
                          className="rowdel"
                          title="delete this transaction"
                          onClick={() => setConfirmDelId(e.id)}
                        >
                          ×
                        </button>
                      )}
                    </td>
                  )}
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      </div>

      {role === 'admin' && (
        <NotesCard
          notes={notes}
          keyConfigured={noteKeyConfigured}
          keySource={noteKeySource}
          onAddBatch={addNotesBatch}
          onDelete={deleteNote}
          onSaveKey={saveNoteKey}
        />
      )}

      {role === 'admin' && (
        <ScheduledNotesCard
          notes={scheduledNotes}
          keyConfigured={scheduledKeyConfigured}
          keySource={scheduledKeySource}
          intervalHours={scheduledIntervalHours}
          onSaveSchedule={saveScheduledHours}
          onSaveKey={saveScheduledNoteKey}
          onDelete={deleteScheduledNote}
        />
      )}

      {role === 'admin' && (
        <PasswordCard
          envAdminActive={envAdminActive}
          envModActive={envModActive}
          onChangePassword={changePassword}
        />
      )}

      <div className="foot">amount panel · live</div>
    </div>
  );
}

function Login({
  adminConfigured,
  dbError,
  onSuccess,
}: {
  adminConfigured: boolean;
  dbError: string;
  onSuccess: (role: Role, token: string) => void;
}) {
  const [pass, setPass] = useState('');
  const [confirmPass, setConfirmPass] = useState('');
  const [modPass, setModPass] = useState('');
  const [err, setErr] = useState('');
  const [busy, setBusy] = useState(false);

  const submitLogin = async () => {
    if (!pass) return;
    setBusy(true);
    setErr('');
    try {
      const res = await fetch('/api/auth/login', {
        method: 'POST',
        credentials: 'include',
        headers: {
          'Content-Type': 'application/json',
          'X-Requested-With': 'XMLHttpRequest',
        },
        body: JSON.stringify({ password: pass }),
      });
      const data = (await res.json().catch(() => ({}))) as {
        role?: Role;
        token?: string;
        error?: string;
      };
      if (!res.ok || !data.role || !data.token) {
        setErr(data.error || 'wrong password');
        return;
      }
      onSuccess(data.role, data.token);
    } catch (e) {
      setErr(e instanceof Error ? e.message : 'login failed');
    } finally {
      setBusy(false);
    }
  };

  const submitSetup = async () => {
    setErr('');
    if (pass.trim().length < 4) {
      setErr('minimum 4 characters');
      return;
    }
    if (pass !== confirmPass) {
      setErr('passwords do not match');
      return;
    }
    if (modPass.trim() && modPass.trim().length < 4) {
      setErr('moderator password minimum 4 characters');
      return;
    }
    setBusy(true);
    try {
      const res = await fetch('/api/auth/setup', {
        method: 'POST',
        credentials: 'include',
        headers: {
          'Content-Type': 'application/json',
          'X-Requested-With': 'XMLHttpRequest',
        },
        body: JSON.stringify({ password: pass.trim(), modPassword: modPass.trim() }),
      });
      const data = (await res.json().catch(() => ({}))) as {
        role?: Role;
        token?: string;
        error?: string;
      };
      if (!res.ok || !data.role || !data.token) {
        setErr(data.error || 'setup failed');
        return;
      }
      onSuccess(data.role, data.token);
    } catch (e) {
      setErr(e instanceof Error ? e.message : 'setup failed');
    } finally {
      setBusy(false);
    }
  };

  if (!adminConfigured) {
    return (
      <div className="wrap">
        <h1>
          amount <b>panel</b>
        </h1>
        <div className="card">
          <h2>Initial Admin Setup</h2>
          <p className="muted" style={{ marginTop: 0 }}>
            Set your admin passcode (and optional moderator passcode), or configure{' '}
            <code>ADMIN_PASSCODE</code> / <code>MOD_PASSCODE</code> in Settings → Secrets.
          </p>
          {dbError && <div className="err" style={{ marginBottom: 8 }}>{dbError}</div>}
          <input
            type="password"
            placeholder="new admin password (min 4 chars)"
            value={pass}
            autoFocus
            onChange={e => setPass(e.target.value)}
          />
          <div style={{ height: 8 }} />
          <input
            type="password"
            placeholder="confirm admin password"
            value={confirmPass}
            onChange={e => setConfirmPass(e.target.value)}
          />
          <div style={{ height: 8 }} />
          <input
            type="password"
            placeholder="moderator password (optional, min 4 chars)"
            value={modPass}
            onChange={e => setModPass(e.target.value)}
            onKeyDown={e => {
              if (e.key === 'Enter') void submitSetup();
            }}
          />
          <div className="err">{err}</div>
          <button
            className="primary"
            style={{ width: '100%', marginTop: 6 }}
            onClick={() => void submitSetup()}
            disabled={busy}
          >
            {busy ? '…' : 'Set Admin Password & Enter'}
          </button>
        </div>
      </div>
    );
  }

  return (
    <div className="wrap">
      <h1>
        amount <b>panel</b>
      </h1>
      <div className="card">
        <h2>Login</h2>
        {dbError && <div className="err" style={{ marginBottom: 8 }}>{dbError}</div>}
        <input
          type="password"
          placeholder="enter password"
          value={pass}
          autoFocus
          onChange={e => setPass(e.target.value)}
          onKeyDown={e => {
            if (e.key === 'Enter') void submitLogin();
          }}
        />
        <div className="err">{err}</div>
        <button
          className="primary"
          style={{ width: '100%', marginTop: 6 }}
          onClick={() => void submitLogin()}
          disabled={busy}
        >
          {busy ? '…' : 'Enter'}
        </button>
        <p className="muted" style={{ margin: '12px 0 0' }}>
          admin: full control + payout approvals. moderator: read + payout requests.
        </p>
      </div>
    </div>
  );
}

function AddEntryCard({
  publicKeyRequired,
  onAdd,
}: {
  publicKeyRequired: boolean;
  onAdd: (amount: number, worker: string, cid: string) => Promise<void>;
}) {
  const initialDraft = readStorage<{ amount: string; worker: string; cid: string }>(ADD_DRAFT_KEY, {
    amount: '',
    worker: '1',
    cid: '',
  });
  const [amount, setAmount] = useState(initialDraft.amount);
  const [worker, setWorker] = useState(initialDraft.worker);
  const [cid, setCid] = useState(initialDraft.cid);
  const [busy, setBusy] = useState(false);
  const [msg, setMsg] = useState('');
  const [err, setErr] = useState('');
  const [copyNote, setCopyNote] = useState('');

  useEffect(() => {
    writeStorage(ADD_DRAFT_KEY, { amount, worker, cid });
  }, [amount, worker, cid]);

  const submit = async () => {
    setErr('');
    setMsg('');
    const num = Number(amount);
    if (!isFinite(num) || num <= 0 || num > 100000000) {
      setErr('enter an amount between 0.01 and 100,000,000');
      return;
    }
    setBusy(true);
    try {
      await onAdd(num, worker, cid);
      setAmount('');
      setCid('');
      setMsg('entry added');
    } catch (e) {
      setErr(e instanceof Error ? e.message : 'add failed');
    } finally {
      setBusy(false);
    }
  };

  const publicUrl =
    `${window.location.origin}/api/add?amount=AMOUNT&worker=1&cid=CID` +
    (publicKeyRequired ? '&key=PUBLIC_ENTRY_KEY' : '');
  const curlCmd = `curl -s '${publicUrl}'`;

  const handleCopy = async (value: string, label: string) => {
    const ok = await copyText(value);
    setCopyNote(ok ? label : 'copy failed');
    setTimeout(() => setCopyNote(''), 2200);
  };

  return (
    <div className="card">
      <h2>Add entry</h2>
      <div className="row">
        <input
          type="number"
          inputMode="decimal"
          min={0.01}
          max={100000000}
          step="any"
          placeholder="amount"
          value={amount}
          onChange={e => setAmount(e.target.value)}
          onKeyDown={e => {
            if (e.key === 'Enter') void submit();
          }}
        />
        <input
          placeholder="worker (e.g. 1)"
          value={worker}
          maxLength={64}
          onChange={e => setWorker(e.target.value)}
          style={{ maxWidth: 130 }}
        />
        <input
          placeholder="cid (optional)"
          value={cid}
          maxLength={128}
          onChange={e => setCid(e.target.value)}
          style={{ maxWidth: 150 }}
        />
      </div>
      <div className="row" style={{ marginTop: 8 }}>
        <button className="primary" onClick={() => void submit()} disabled={busy}>
          {busy ? 'saving…' : 'Add amount'}
        </button>
      </div>
      {msg && <div className="ok">{msg}</div>}
      {err && <div className="err">{err}</div>}

      <div className="setup-sub">
        <div className="sub-h" style={{ marginTop: 0 }}>
          Public GET endpoint
        </div>
        <input
          type="text"
          readOnly
          className="code-input"
          value={publicUrl}
          title="Click to copy public GET endpoint"
          onClick={e => {
            e.currentTarget.select();
            void handleCopy(publicUrl, 'copied endpoint');
          }}
        />
        <div className="row tight" style={{ marginTop: 8 }}>
          <button
            className="ghost tiny"
            onClick={() => void handleCopy(publicUrl, 'copied endpoint')}
          >
            Copy
          </button>
          <button
            className="ghost tiny"
            onClick={() => void handleCopy(curlCmd, 'copied curl')}
          >
            Copy curl
          </button>
          {copyNote && <span className="ok" style={{ marginTop: 0 }}>{copyNote}</span>}
        </div>
      </div>
    </div>
  );
}

function Calculator({ total }: { total: number }) {
  const initialCalc = readStorage<{
    disp: string;
    acc: number | null;
    op: string | null;
    fresh: boolean;
    sub: string;
    open: boolean;
  }>(CALC_STORAGE_KEY, {
    disp: '0',
    acc: null,
    op: null,
    fresh: true,
    sub: '',
    open: true,
  });
  const [disp, setDisp] = useState(initialCalc.disp);
  const [acc, setAcc] = useState<number | null>(initialCalc.acc);
  const [op, setOp] = useState<string | null>(initialCalc.op);
  const [fresh, setFresh] = useState(initialCalc.fresh);
  const [sub, setSub] = useState(initialCalc.sub);
  const [open, setOpen] = useState(initialCalc.open);

  useEffect(() => {
    writeStorage(CALC_STORAGE_KEY, { disp, acc, op, fresh, sub, open });
  }, [disp, acc, op, fresh, sub, open]);

  const cur = () => {
    const n = Number(disp);
    return isFinite(n) ? n : 0;
  };

  const apply = (a: number, b: number, o: string) => {
    if (o === '+') return a + b;
    if (o === '-') return a - b;
    if (o === '*') return a * b;
    if (o === '/') return b === 0 ? NaN : a / b;
    return b;
  };

  const sym = (o: string) => ({ '+': '+', '-': '−', '*': '×', '/': '÷' } as Record<string, string>)[o] || o;

  const press = (k: string) => {
    if (/^[0-9]$/.test(k) || k === '.' || k === '00') {
      if (fresh) {
        setDisp(k === '.' ? '0.' : k);
        setFresh(false);
      } else if (k === '.') {
        if (disp.indexOf('.') < 0) setDisp(disp + '.');
      } else {
        setDisp((disp === '0' ? '' : disp) + k);
      }
      return;
    }
    if (k === 'clear') {
      setDisp('0');
      setAcc(null);
      setOp(null);
      setFresh(true);
      setSub('');
      return;
    }
    if (k === 'back') {
      setDisp(disp.length > 1 ? disp.slice(0, -1) : '0');
      return;
    }
    if (k === 'total') {
      setDisp(String(total || 0));
      setFresh(false);
      return;
    }
    if (k === 'pct') {
      setDisp(String(cur() / 100));
      setFresh(false);
      return;
    }
    if (k.startsWith('op:')) {
      const o = k.slice(3);
      let base = acc;
      if (op !== null && !fresh) {
        base = apply(acc ?? 0, cur(), op);
        setAcc(base);
        setDisp(String(base));
      } else {
        base = cur();
        setAcc(base);
      }
      setOp(o);
      setFresh(true);
      setSub(fmt(base ?? 0) + ' ' + sym(o));
      return;
    }
    if (k === 'eq') {
      if (op !== null) {
        const b = cur();
        const r = apply(acc ?? 0, b, op);
        setSub(fmt(acc ?? 0) + ' ' + sym(op) + ' ' + fmt(b) + ' =');
        setDisp(isFinite(r) ? String(r) : '0');
        setAcc(null);
        setOp(null);
        setFresh(true);
      } else {
        setFresh(true);
      }
    }
  };

  const keys: Array<{ k: string; label: string; cls?: string; span?: number }> = [
    { k: 'clear', label: 'C', cls: 'fn' },
    { k: 'total', label: 'Σ total', cls: 'fn' },
    { k: 'back', label: '⌫', cls: 'fn' },
    { k: 'op:/', label: '÷', cls: 'op' },
    { k: '7', label: '7' },
    { k: '8', label: '8' },
    { k: '9', label: '9' },
    { k: 'op:*', label: '×', cls: 'op' },
    { k: '4', label: '4' },
    { k: '5', label: '5' },
    { k: '6', label: '6' },
    { k: 'op:-', label: '−', cls: 'op' },
    { k: '1', label: '1' },
    { k: '2', label: '2' },
    { k: '3', label: '3' },
    { k: 'op:+', label: '+', cls: 'op' },
    { k: '0', label: '0' },
    { k: '00', label: '00' },
    { k: '.', label: '.' },
    { k: 'pct', label: '%', cls: 'op' },
    { k: 'eq', label: '=', cls: 'eq', span: 4 },
  ];

  return (
    <div className="card">
      <h2>
        <span>Calculator</span>
        <span className="muted" style={{ textTransform: 'none', letterSpacing: 0 }}>
          Σ total shortcut
        </span>
        <button className="ghost tiny" onClick={() => setOpen(o => !o)}>
          {open ? 'hide' : 'show'}
        </button>
      </h2>
      {open && (
        <>
          <div className="calc-disp">{fmt(Number(disp) || 0)}</div>
          <div className="calc-sub">{sub}</div>
          <div className="keys">
            {keys.map(k => (
              <button
                key={k.k}
                className={k.cls || ''}
                style={k.span ? { gridColumn: `span ${k.span}` } : undefined}
                onClick={() => press(k.k)}
              >
                {k.label}
              </button>
            ))}
          </div>
        </>
      )}
    </div>
  );
}

function PayoutCard({
  total,
  reqs,
  onSubmit,
}: {
  total: number;
  reqs: Req[];
  onSubmit: (pct: number) => Promise<void>;
}) {
  const [pct, setPct] = useState(() => readStorage<string>(PAYOUT_PCT_KEY, '10'));
  const [busy, setBusy] = useState(false);
  const [msg, setMsg] = useState('');

  useEffect(() => {
    writeStorage(PAYOUT_PCT_KEY, pct);
  }, [pct]);

  const p = Math.max(0, Math.min(100, Number(pct) || 0));
  const cut = Math.round((total * p) / 100);
  const result = Math.max(0, total - cut);

  const send = async () => {
    setBusy(true);
    setMsg('');
    try {
      await onSubmit(p);
      setMsg('request sent — awaiting admin approval');
    } catch (e) {
      setMsg(e instanceof Error ? e.message : 'request failed');
    } finally {
      setBusy(false);
    }
  };

  const mine = reqs.slice(0, 12);

  return (
    <div className="card">
      <h2>
        <span>Payout</span>
        <span className="muted" style={{ textTransform: 'none', letterSpacing: 0 }}>
          percent minus on total
        </span>
      </h2>
      <div className="row tight between">
        <span className="muted">Total balance</span>
        <b>{fmt(total)}</b>
      </div>
      <div className="row tight">
        <span className="muted" style={{ minWidth: 72 }}>
          Percent
        </span>
        <input
          type="number"
          inputMode="decimal"
          min={0}
          max={100}
          value={pct}
          onChange={e => setPct(e.target.value)}
          style={{ flex: 1, textAlign: 'right' }}
        />
        <span className="muted">%</span>
      </div>
      <div className="row tight between">
        <span className="muted">Cut ({p}%)</span>
        <span className="muted">− {fmt(cut)}</span>
      </div>
      <div className="card-inner">
        <div className="muted">Result (total − {p}%)</div>
        <div className="big">{fmt(result)}</div>
      </div>
      <button onClick={() => void send()} disabled={busy || total <= 0} style={{ width: '100%', marginTop: 10 }}>
        {busy ? 'sending…' : 'Request payout'}
      </button>
      <div className="ok">{msg}</div>

      <div className="sub-h">My requests</div>
      {mine.length === 0 && <div className="muted">no request yet</div>}
      {mine.map(r => (
        <div className="reqrow" key={r.id}>
          <div>
            <b>{fmt(r.amount)}</b> <span className="muted">({r.pct}% cut)</span>
          </div>
          <span className={'pill ' + r.status}>{r.status}</span>
        </div>
      ))}
    </div>
  );
}

function Approvals({
  reqs,
  onAct,
}: {
  reqs: Req[];
  onAct: (a: 'approve' | 'reject', id: string) => Promise<void>;
}) {
  const pend = reqs.filter(r => r.status === 'pending');
  const done = reqs.filter(r => r.status !== 'pending').slice(0, 5);
  return (
    <div className="card">
      <h2>
        <span>Approvals</span>
        <span className="muted" style={{ textTransform: 'none', letterSpacing: 0 }}>
          {pend.length} pending
        </span>
      </h2>
      {pend.length === 0 && <div className="muted">nothing pending</div>}
      {pend.map(r => (
        <div className="reqrow" key={r.id}>
          <div>
            <b>{fmt(r.amount)}</b> <span className="muted">({r.pct}% cut)</span>
            <div className="muted tiny-txt">{r.at ? new Date(r.at).toLocaleString() : ''}</div>
          </div>
          <div className="row tight" style={{ gap: 6 }}>
            <button className="ok" onClick={() => void onAct('approve', r.id)}>
              approve
            </button>
            <button className="ghost danger" onClick={() => void onAct('reject', r.id)}>
              reject
            </button>
          </div>
        </div>
      ))}
      {done.length > 0 && (
        <>
          <div className="sub-h">Recently decided</div>
          {done.map(r => (
            <div className="reqrow" key={r.id}>
              <div>
                <b>{fmt(r.amount)}</b> <span className="muted">({r.pct}%)</span>
              </div>
              <span className={'pill ' + r.status}>{r.status}</span>
            </div>
          ))}
        </>
      )}
    </div>
  );
}

function PanelReset({
  onConfirm,
  onCancel,
}: {
  onConfirm: () => Promise<void>;
  onCancel: () => void;
}) {
  const [msg, setMsg] = useState('');
  const [busy, setBusy] = useState(false);

  const clear = async () => {
    setBusy(true);
    setMsg('');
    try {
      await onConfirm();
    } catch (e) {
      setMsg(e instanceof Error ? e.message : 'failed');
    } finally {
      setBusy(false);
    }
  };

  return (
    <div style={{ marginTop: 12 }}>
      <button className="danger" onClick={() => void clear()} disabled={busy} style={{ width: '100%' }}>
        {busy ? 'clearing…' : 'Yes, reset all'}
      </button>
      <button className="ghost" onClick={onCancel} disabled={busy} style={{ width: '100%', marginTop: 8 }}>
        Cancel
      </button>
      <div className="err">{msg}</div>
    </div>
  );
}

function PasswordCard({
  envAdminActive,
  envModActive,
  onChangePassword,
}: {
  envAdminActive: boolean;
  envModActive: boolean;
  onChangePassword: (target: 'mod' | 'admin', newPassword: string, curAdmin?: string) => Promise<void>;
}) {
  const [modPass, setModPass] = useState('');
  const [curAdmin, setCurAdmin] = useState('');
  const [newAdmin, setNewAdmin] = useState('');
  const [msg, setMsg] = useState('');
  const [err, setErr] = useState('');
  const [busy, setBusy] = useState(false);

  const changeMod = async () => {
    setErr('');
    setMsg('');
    if (modPass.trim().length < 4) {
      setErr('minimum 4 characters');
      return;
    }
    setBusy(true);
    try {
      await onChangePassword('mod', modPass.trim());
      setModPass('');
      setMsg('moderator password changed');
    } catch (e) {
      setErr(e instanceof Error ? e.message : 'failed');
    } finally {
      setBusy(false);
    }
  };

  const changeAdmin = async () => {
    setErr('');
    setMsg('');
    if (newAdmin.trim().length < 4) {
      setErr('new password minimum 4 characters');
      return;
    }
    setBusy(true);
    try {
      await onChangePassword('admin', newAdmin.trim(), curAdmin);
      setCurAdmin('');
      setNewAdmin('');
      setMsg('admin password changed');
    } catch (e) {
      setErr(e instanceof Error ? e.message : 'failed');
    } finally {
      setBusy(false);
    }
  };

  return (
    <div className="card">
      <h2>Passwords (admin)</h2>
      {envModActive ? (
        <div className="muted">Moderator password is managed by MOD_PASSCODE secret.</div>
      ) : (
        <>
          <input
            type="password"
            placeholder="new MODERATOR password"
            value={modPass}
            onChange={e => setModPass(e.target.value)}
          />
          <div className="row" style={{ marginTop: 8 }}>
            <button className="primary" onClick={() => void changeMod()} disabled={busy}>
              Change moderator
            </button>
          </div>
        </>
      )}
      {envAdminActive ? (
        <div className="muted" style={{ marginTop: 10 }}>
          Admin password is managed by ADMIN_PASSCODE secret.
        </div>
      ) : (
        <>
          <div style={{ height: 14 }} />
          <input
            type="password"
            placeholder="current ADMIN password"
            value={curAdmin}
            onChange={e => setCurAdmin(e.target.value)}
          />
          <div style={{ height: 8 }} />
          <input
            type="password"
            placeholder="new ADMIN password"
            value={newAdmin}
            onChange={e => setNewAdmin(e.target.value)}
          />
          <div className="row" style={{ marginTop: 8 }}>
            <button onClick={() => void changeAdmin()} disabled={busy}>
              Change admin
            </button>
          </div>
        </>
      )}
      {msg && <div className="ok">{msg}</div>}
      {err && <div className="err">{err}</div>}
    </div>
  );
}

const WORKER_OPTIONS = Array.from({ length: 100 }, (_, i) => String(i + 1));

function NotesCard({
  notes,
  keyConfigured,
  keySource,
  onAddBatch,
  onDelete,
  onSaveKey,
}: {
  notes: NoteItem[];
  keyConfigured: boolean;
  keySource: NoteKeySource;
  onAddBatch: (notes: string[], worker?: string) => Promise<void>;
  onDelete: (id: string) => Promise<void>;
  onSaveKey: (key: string) => Promise<void>;
}) {
  const [noteText, setNoteText] = useState('');
  const [worker, setWorker] = useState('');
  const [newKey, setNewKey] = useState('');
  const [busy, setBusy] = useState(false);
  const [msg, setMsg] = useState('');
  const [err, setErr] = useState('');
  const [copyNote, setCopyNote] = useState('');

  const pendingCount = notes.filter(n => n.status === 'pending').length;

  const submitNotes = async () => {
    setErr('');
    setMsg('');
    const trimmed = noteText.trim();
    if (!trimmed) {
      setErr('enter a note');
      return;
    }
    setBusy(true);
    try {
      await onAddBatch([trimmed], worker);
      setNoteText('');
      setMsg(worker ? `note added for worker ${worker}` : 'note added to queue');
    } catch (e) {
      setErr(e instanceof Error ? e.message : 'failed to add note');
    } finally {
      setBusy(false);
    }
  };

  const submitKey = async () => {
    setErr('');
    setMsg('');
    const trimmed = newKey.trim();
    if (trimmed && trimmed.length < 4) {
      setErr('public key minimum 4 characters');
      return;
    }
    setBusy(true);
    try {
      await onSaveKey(trimmed);
      setNewKey('');
      setMsg(trimmed ? 'note public key updated' : 'custom note key cleared');
    } catch (e) {
      setErr(e instanceof Error ? e.message : 'failed to save key');
    } finally {
      setBusy(false);
    }
  };

  const removeNote = async (id: string) => {
    setErr('');
    setMsg('');
    try {
      await onDelete(id);
    } catch (e) {
      setErr(e instanceof Error ? e.message : 'delete failed');
    }
  };

  const keyPlaceholder =
    keySource === 'entry-env'
      ? 'PUBLIC_ENTRY_KEY'
      : keyConfigured
        ? 'NOTE_PUBLIC_KEY'
        : 'SET_PUBLIC_KEY';
  const noteUrl = `${window.location.origin}/api/note?key=${keyPlaceholder}${worker ? `&worker=${encodeURIComponent(worker)}` : ''}`;
  const curlCmd = `curl -s '${noteUrl}'`;

  const handleCopy = async (value: string, label: string) => {
    const ok = await copyText(value);
    setCopyNote(ok ? label : 'copy failed');
    setTimeout(() => setCopyNote(''), 2200);
  };

  return (
    <div className="card">
      <h2>
        <span>One-time note (admin)</span>
        <span className="muted" style={{ textTransform: 'none', letterSpacing: 0 }}>
          {pendingCount} pending · 1 read per GET
        </span>
      </h2>
      <div className="row">
        <input
          placeholder="Note"
          value={noteText}
          maxLength={2000}
          onChange={e => setNoteText(e.target.value)}
          onKeyDown={e => {
            if (e.key === 'Enter') void submitNotes();
          }}
        />
        <select
          aria-label="Worker ID"
          value={worker}
          onChange={e => setWorker(e.target.value)}
          style={{ maxWidth: 140, flex: '0 0 auto' }}
        >
          <option value="">Any worker</option>
          {WORKER_OPTIONS.map(id => (
            <option key={id} value={id}>
              Worker {id}
            </option>
          ))}
        </select>
        <button
          className="primary"
          style={{ flex: '0 0 auto' }}
          onClick={() => void submitNotes()}
          disabled={busy}
        >
          {busy ? 'saving…' : 'Add note'}
        </button>
      </div>

      <div className="setup-sub">
        <div className="sub-h" style={{ marginTop: 0 }}>
          Public GET endpoint (1 note returned once per call)
        </div>
        <input
          type="text"
          readOnly
          className="code-input"
          value={noteUrl}
          title="Click to copy public note GET endpoint"
          onClick={e => {
            e.currentTarget.select();
            void handleCopy(noteUrl, 'copied endpoint');
          }}
        />
        <div className="row tight" style={{ marginTop: 8 }}>
          <button
            className="ghost tiny"
            onClick={() => void handleCopy(noteUrl, 'copied endpoint')}
          >
            Copy
          </button>
          <button
            className="ghost tiny"
            onClick={() => void handleCopy(curlCmd, 'copied curl')}
          >
            Copy curl
          </button>
          {copyNote && <span className="ok" style={{ marginTop: 0 }}>{copyNote}</span>}
        </div>
        <div className="muted" style={{ marginTop: 8 }}>
          {keySource === 'env' && 'Key active from NOTE_PUBLIC_KEY secret.'}
          {keySource === 'saved' && 'Custom note public key active.'}
          {keySource === 'entry-env' && 'Using PUBLIC_ENTRY_KEY fallback (or set a dedicated key below).'}
          {keySource === 'unset' && 'Set NOTE_PUBLIC_KEY in Secrets or set a key below before calling.'}
        </div>
        {keySource !== 'env' && (
          <div className="row" style={{ marginTop: 8 }}>
            <input
              type="password"
              placeholder="set note public key (min 4 chars)"
              value={newKey}
              onChange={e => setNewKey(e.target.value)}
            />
            <button
              className="ghost"
              style={{ flex: '0 0 auto' }}
              onClick={() => void submitKey()}
              disabled={busy || !newKey.trim()}
            >
              Save key
            </button>
          </div>
        )}
      </div>

      {msg && <div className="ok">{msg}</div>}
      {err && <div className="err">{err}</div>}

      <div className="sub-h">Note queue</div>
      {notes.length === 0 && <div className="muted">no notes yet</div>}
      {notes.slice(0, 12).map(n => (
        <div className="reqrow" key={n.id}>
          <div style={{ minWidth: 0, overflowWrap: 'anywhere' }}>
            <div>{n.text}</div>
            <div className="muted tiny-txt">
              #{n.seq}
              {n.worker ? ` · worker ${n.worker}` : ''} · added {new Date(n.createdAt).toLocaleString()}
              {n.consumedAt ? ` · read ${new Date(n.consumedAt).toLocaleString()}` : ''}
            </div>
          </div>
          <div className="row tight" style={{ gap: 6 }}>
            <span className={'pill ' + (n.status === 'pending' ? 'pending' : '')}>
              {n.status}
            </span>
            <button
              className="rowdel"
              title="delete note"
              onClick={() => void removeNote(n.id)}
            >
              ×
            </button>
          </div>
        </div>
      ))}
    </div>
  );
}

function ScheduledNotesCard({
  notes,
  keyConfigured,
  keySource,
  intervalHours,
  onSaveSchedule,
  onSaveKey,
  onDelete,
}: {
  notes: ScheduledNoteItem[];
  keyConfigured: boolean;
  keySource: ScheduledKeySource;
  intervalHours: number;
  onSaveSchedule: (hours: number) => Promise<void>;
  onSaveKey: (key: string) => Promise<void>;
  onDelete: (id: string) => Promise<void>;
}) {
  const [hoursInput, setHoursInput] = useState(String(intervalHours));
  const [worker, setWorker] = useState('');
  const [textFormat, setTextFormat] = useState(true);
  const [newKey, setNewKey] = useState('');
  const [busy, setBusy] = useState(false);
  const [msg, setMsg] = useState('');
  const [err, setErr] = useState('');
  const [copyNote, setCopyNote] = useState('');

  useEffect(() => {
    setHoursInput(String(intervalHours));
  }, [intervalHours]);

  const intervalMs = Math.max(1000, Math.round(intervalHours * 60 * 60 * 1000));
  const nowMs = Date.now();
  const readyCount = notes.filter(n => {
    const nextDue = new Date(n.lastServedAt || n.createdAt).getTime() + intervalMs;
    return isFinite(nextDue) && nextDue <= nowMs;
  }).length;

  const submitSchedule = async () => {
    setErr('');
    setMsg('');
    const num = Number(hoursInput);
    if (!isFinite(num) || num < 0.01 || num > 720) {
      setErr('hours must be between 0.01 and 720');
      return;
    }
    setBusy(true);
    try {
      await onSaveSchedule(num);
      setMsg(`schedule updated (every ${Math.round(num * 100) / 100}h)`);
    } catch (e) {
      setErr(e instanceof Error ? e.message : 'failed to save schedule');
    } finally {
      setBusy(false);
    }
  };

  const submitKey = async () => {
    setErr('');
    setMsg('');
    const trimmed = newKey.trim();
    if (trimmed && trimmed.length < 4) {
      setErr('public key minimum 4 characters');
      return;
    }
    setBusy(true);
    try {
      await onSaveKey(trimmed);
      setNewKey('');
      setMsg(trimmed ? 'scheduled note public key updated' : 'custom scheduled note key cleared');
    } catch (e) {
      setErr(e instanceof Error ? e.message : 'failed to save key');
    } finally {
      setBusy(false);
    }
  };

  const removeNote = async (id: string) => {
    setErr('');
    setMsg('');
    try {
      await onDelete(id);
    } catch (e) {
      setErr(e instanceof Error ? e.message : 'delete failed');
    }
  };

  const keyPlaceholder =
    keySource === 'env' || keySource === 'saved'
      ? 'SCHEDULED_NOTE_PUBLIC_KEY'
      : keySource === 'note-env' || keySource === 'note-saved'
        ? 'NOTE_PUBLIC_KEY'
        : keySource === 'entry-env'
          ? 'PUBLIC_ENTRY_KEY'
          : keyConfigured
            ? 'SCHEDULED_NOTE_PUBLIC_KEY'
            : 'SET_SCHEDULED_KEY';
  const workerQuery = worker ? `&worker=${encodeURIComponent(worker)}` : '';
  const formatQuery = textFormat ? '&format=text' : '';
  const addUrl = `${window.location.origin}/api/scheduled-note/add?note=NOTE&key=${keyPlaceholder}${workerQuery}${formatQuery}`;
  const addCurlCmd = `curl -s '${addUrl}'`;
  const getUrl = `${window.location.origin}/api/scheduled-note?key=${keyPlaceholder}${workerQuery}${formatQuery}`;
  const getCurlCmd = `curl -s '${getUrl}'`;

  const handleCopy = async (value: string, label: string) => {
    const ok = await copyText(value);
    setCopyNote(ok ? label : 'copy failed');
    setTimeout(() => setCopyNote(''), 2200);
  };

  return (
    <div className="card">
      <h2>
        <span>Scheduled notes (admin)</span>
        <span className="muted" style={{ textTransform: 'none', letterSpacing: 0 }}>
          {readyCount} ready · every {intervalHours}h
        </span>
      </h2>

      <div className="row" style={{ marginBottom: 8 }}>
        <span className="muted" style={{ flex: '0 0 auto' }}>
          Available every
        </span>
        <input
          type="number"
          inputMode="decimal"
          min={0.01}
          max={720}
          step="any"
          value={hoursInput}
          onChange={e => setHoursInput(e.target.value)}
          style={{ maxWidth: 110, textAlign: 'right' }}
        />
        <span className="muted" style={{ flex: '0 0 auto' }}>
          hours
        </span>
        <button
          className="primary"
          style={{ flex: '0 0 auto' }}
          onClick={() => void submitSchedule()}
          disabled={busy}
        >
          {busy ? 'saving…' : 'Save schedule'}
        </button>
      </div>

      <div className="row" style={{ marginBottom: 8 }}>
        <span className="muted" style={{ flex: '0 0 auto' }}>
          Worker ID
        </span>
        <select
          aria-label="Scheduled worker ID"
          value={worker}
          onChange={e => setWorker(e.target.value)}
          style={{ maxWidth: 160, flex: '0 0 auto' }}
        >
          <option value="">Any worker</option>
          {WORKER_OPTIONS.map(id => (
            <option key={id} value={id}>
              Worker {id}
            </option>
          ))}
        </select>
        <label
          className="muted"
          style={{ flex: '0 0 auto', display: 'flex', alignItems: 'center', gap: 6, cursor: 'pointer' }}
        >
          <input
            type="checkbox"
            checked={textFormat}
            onChange={e => setTextFormat(e.target.checked)}
            style={{ width: 'auto', margin: 0 }}
          />
          format=text
        </label>
      </div>

      <div className="setup-sub">
        <div className="sub-h" style={{ marginTop: 0 }}>
          Public GET endpoint (Add note)
        </div>
        <input
          type="text"
          readOnly
          className="code-input"
          value={addUrl}
          title="Click to copy add scheduled note GET endpoint"
          onClick={e => {
            e.currentTarget.select();
            void handleCopy(addUrl, 'copied add endpoint');
          }}
        />
        <div className="row tight" style={{ marginTop: 8 }}>
          <button
            className="ghost tiny"
            onClick={() => void handleCopy(addUrl, 'copied add endpoint')}
          >
            Copy
          </button>
          <button
            className="ghost tiny"
            onClick={() => void handleCopy(addCurlCmd, 'copied add curl')}
          >
            Copy curl
          </button>
        </div>

        <div className="sub-h">Public GET endpoint (Get note every {intervalHours}h)</div>
        <input
          type="text"
          readOnly
          className="code-input"
          value={getUrl}
          title="Click to copy get scheduled note endpoint"
          onClick={e => {
            e.currentTarget.select();
            void handleCopy(getUrl, 'copied get endpoint');
          }}
        />
        <div className="row tight" style={{ marginTop: 8 }}>
          <button
            className="ghost tiny"
            onClick={() => void handleCopy(getUrl, 'copied get endpoint')}
          >
            Copy
          </button>
          <button
            className="ghost tiny"
            onClick={() => void handleCopy(getCurlCmd, 'copied get curl')}
          >
            Copy curl
          </button>
          {copyNote && <span className="ok" style={{ marginTop: 0 }}>{copyNote}</span>}
        </div>
        <div className="muted" style={{ marginTop: 8 }}>
          {keySource === 'env' && 'Dedicated key active from SCHEDULED_NOTE_PUBLIC_KEY secret.'}
          {keySource === 'saved' && 'Dedicated scheduled note public key active.'}
          {(keySource === 'note-env' || keySource === 'note-saved') &&
            'Using NOTE_PUBLIC_KEY fallback (or set a separate scheduled key below).'}
          {keySource === 'entry-env' &&
            'Using PUBLIC_ENTRY_KEY fallback (or set a separate scheduled key below).'}
          {keySource === 'unset' &&
            'Set SCHEDULED_NOTE_PUBLIC_KEY in Secrets or set a key below before calling.'}
        </div>
        {keySource !== 'env' && (
          <div className="row" style={{ marginTop: 8 }}>
            <input
              type="password"
              placeholder="set scheduled note key (min 4 chars)"
              value={newKey}
              onChange={e => setNewKey(e.target.value)}
            />
            <button
              className="ghost"
              style={{ flex: '0 0 auto' }}
              onClick={() => void submitKey()}
              disabled={busy || !newKey.trim()}
            >
              Save key
            </button>
          </div>
        )}
      </div>

      {msg && <div className="ok">{msg}</div>}
      {err && <div className="err">{err}</div>}

      <div className="sub-h">Scheduled note queue</div>
      {notes.length === 0 && <div className="muted">no scheduled notes yet</div>}
      {notes.slice(0, 12).map(n => {
        const nextDueMs = new Date(n.lastServedAt || n.createdAt).getTime() + intervalMs;
        const isReady = isFinite(nextDueMs) && nextDueMs <= nowMs;
        return (
          <div className="reqrow" key={n.id}>
            <div style={{ minWidth: 0, overflowWrap: 'anywhere' }}>
              <div>{n.text}</div>
              <div className="muted tiny-txt">
                #{n.seq}
                {n.worker ? ` · worker ${n.worker}` : ''} · added {new Date(n.createdAt).toLocaleString()}
                {n.serveCount ? ` · read ×${n.serveCount}` : ''}
                {isFinite(nextDueMs)
                  ? isReady
                    ? ' · ready now'
                    : ` · next ${new Date(nextDueMs).toLocaleString()}`
                  : ''}
              </div>
            </div>
            <div className="row tight" style={{ gap: 6 }}>
              <span className={'pill ' + (isReady ? 'pending' : '')}>
                {isReady ? 'ready' : 'waiting'}
              </span>
              <button
                className="rowdel"
                title="delete scheduled note"
                onClick={() => void removeNote(n.id)}
              >
                ×
              </button>
            </div>
          </div>
        );
      })}
    </div>
  );
}


