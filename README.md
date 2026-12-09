# Amount Panel

Recharge **amount-success tracker**. The worker fires one plain **GET** when an amount succeeds; the panel logs it,
sums it up, and gives you a calculator next to the total.

Everything is a **single GET request** — no SDK, no POST, no websocket, no npm backend:

```
worker  --GET-->  <BASE>?action=add&amount=1800&worker=1&cid=abc
panel   --GET-->  <BASE>?action=list&limit=800
admin   --GET-->  <BASE>?action=clear&key=SECRET
mod     --GET-->  <BASE>?action=request&pct=10
panel   --GET-->  <BASE>?action=requests&limit=50
admin   --GET-->  <BASE>?action=approve&id=3&key=SECRET     (or action=reject)
health  --GET-->  <BASE>?action=ping
```

`<BASE>` is any URL that answers that contract. The repo ships one: `gas/Code.gs` — a Google Apps Script web app
backed by a Google Sheet (free, no server, no card).

---

## Features

- Total amount / entries / **today** / **this month**
- History table — amount + date/time + source worker, newest first, 20 s auto refresh
- **Reset panel** (admin, one click, in the Summary card) — wipes every entry
- **Delete one transaction** (admin) — the `×` at the end of a history row
- **Payout request → approval** — moderator types a percent, sees `total − pct%`, sends the request;
  it stays **pending** until **admin approves** (then **approved**; admin can reject too)
- **Calculator** — `Σ total` drops the current total into the display, then `+ − × ÷ %` shortcuts (`00`, `.`, `⌫`, `C`, `=`) — **hide / show** toggle in the card header
- **Two roles, view vs control**
  - `moderator`: read only — no setup card, no endpoint URL, no delete, no reset, no password card; gets
  the **Payout** box (percent → `total − pct%` → request) and sees his requests as pending/approved
  - `admin`: everything above plus the **Approvals** card, per-row delete and reset
- Endpoint setup card inside the panel: base URL + optional key, **Test add 10**, and the exact worker GET line
- Tolerant reader: accepts `{entries:[]}`, `{feeds:[]}`, `{items:[]}` or a bare array, and maps
  `amount|field1|value`, `worker|field2`, `cid|field3`, `at|created_at|time|date`

---

## 1. Backend: 2 minutes (Google Sheet + Apps Script)

1. <https://sheet.new> → new spreadsheet → name it `amount-panel`
2. **Extensions → Apps Script** → delete the sample → paste **`gas/Code.gs`** → **Save**
3. Optional: set `KEY` (and `ADMIN_KEY` for clear) at the top of that file
4. **Deploy → New deployment → Web app**
   - Execute as: **Me**
   - Who has access: **Anyone**
   - → **Deploy** → copy the URL ending in `/exec`
5. Test it in a browser: `<BASE>?action=ping` → `{"ok":true,"entries":0,...}`

Rows land in the `entries` tab (time, amount, worker, cid). To start fresh: `<BASE>?action=clear&key=...`
or delete the rows in the Sheet.

### Why GET only

Apps Script cannot answer a CORS preflight, so `POST`/JSON from the browser fails; a plain `GET` with query params
always works. Keep the contract GET-only.

### Rate limits

Apps Script quotas (free Gmail): ~20k URL fetches/day, ~90 min script runtime/day. One GET per successful recharge is
nothing. Avoid `?action=list` in a tight loop — the panel polls every 20 s, which is ~4.3k/day if left open 24 h; raise
`REFRESH_MS` in `App.tsx` if that matters.

---

## 2. Import the panel

Repo: **https://github.com/liyakottonmoy7-source/amount-panel** (public, and a GitHub *template*)

- **AI Studio**: *Import from GitHub* only accepts repos your connected account can access →
  **Use this template → Create a new repository**, then import `https://github.com/<your-user>/amount-panel`
- or plain static hosting: build command `npm run build`, output dir `dist`

Layout (AI Studio shape):

```
index.html  index.tsx  App.tsx  index.css
metadata.json  package.json  tsconfig.json  vite.config.ts
gas/Code.gs            <- the GET backend
server-node/           <- older self-hosted variant (own API paths, not wired to this build)
```

## 3. Hook the worker (one line)

Panel → **GET endpoint setup** → base URL paste → **Save** → **Test add 10**. The card then shows exactly:

```
<BASE>?action=add&amount=1800&worker=1&key=SECRET
```

In the worker's SUCCESS branch:

```js
function reportAmountApi(amount, cid) {
  try {
    fetch('https://script.google.com/macros/s/XXXX/exec?action=add&amount=' + amount +
          '&worker=1&cid=' + encodeURIComponent(cid || '')).catch(() => {});
  } catch (e) {}
}
```

Fire-and-forget: `.catch(() => {})` so a panel outage can never break the recharge loop.

---

## Default passwords

| role | password |
|---|---|
| admin | `admin@2026` |
| moderator | `mod@2026` |

Admin → *Passwords (admin)* card → change both. Hashes (SHA-256) live in the browser's `localStorage`.
**This is UI-level auth** — a static app cannot keep secrets. The real gate is the `KEY` in the Apps Script endpoint,
which the worker and the panel both send (`ADMIN_KEY`, if set, is what `delete` / `clear` demand).
