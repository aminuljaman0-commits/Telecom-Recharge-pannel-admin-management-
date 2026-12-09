# Security Specification — Amount Panel

## 1. Data Invariants

1. **Identity & Role Integrity**: A non-bootstrapped user CANNOT self-assign `role: 'admin'` or `role: 'mod'` when creating or updating `/users/{userId}`. Only `aminuljaman0@gmail.com` (verified) is bootstrapped as `admin`, and only an existing `admin` may promote or demote another user's `role`.
2. **PII Isolation**: User email addresses reside exclusively in `/users/{userId}/private/info` and are readable only by the owning user or an `admin`. Unrelated users cannot read or list any PII.
3. **Orphan Prevention**: `/users/{userId}/private/info` cannot be created unless `/users/{userId}` exists in the same atomic batch (`existsAfter`). `/panels/main/history/latest` cannot exist without `/panels/main`.
4. **Financial Entry Integrity**: `/entries/{entryId}` documents require positive finite `amount > 0`, `createdBy == request.auth.uid`, `createdAt == request.time`, and `isAdmin()`. Entries are immutable once created (no client updates).
5. **Payout Request State Machine**: `/payoutRequests/{requestId}` can only be created by an authorized member (`admin` or `mod`) with `status == 'pending'`, `requestedBy == request.auth.uid`, and `createdAt == request.time`. Only `admin` may transition `status` from `'pending'` to `'approved'` or `'rejected'`, locking terminal states against further changes.
6. **Temporal Integrity**: All `createdAt` and `updatedAt` fields must match server `request.time`.
7. **Query Isolation**: `allow list` rules never perform `get()` or `exists()` lookups and never rely on blanket `isSignedIn()`. `/payoutRequests` list queries strictly enforce `isBootstrappedAdmin() || existing().requestedBy == request.auth.uid`.
8. **Admin-Only Settings**: `/settings/endpoint` is readable and writable exclusively by `isAdmin()`.
9. **One-Time Note Queue**: `/notes/{noteId}` can only be created, read, or deleted by `isAdmin()`, starts in `status == 'pending'`, and transitions at most once to `status == 'consumed'` with `consumedAt == request.time`.
10. **Scheduled Note Queue**: `/scheduledNotes/{noteId}` is admin-only (`isAdmin()`), requires bounded `text` (`1..2000` chars), `createdAt == request.time`, and updates can only modify `lastServedAt` (`request.time`) and increment `serveCount` while keeping `text`, `seq`, `createdBy`, and `createdAt` immutable.

## 2. The "Dirty Dozen" Adversarial Payloads

1. **Self-Assigned Admin Role on Signup**: Non-admin user attempts to create `/users/{uid}` with `role: 'admin'`. -> `PERMISSION_DENIED`
2. **Privilege Escalation via Profile Update**: Moderator attempts to update `/users/{uid}` changing `role` from `'mod'` to `'admin'`. -> `PERMISSION_DENIED`
3. **Shadow Field Injection on Entry**: Admin attempts to create `/entries/{id}` with extra ghost field `isVerified: true`. -> `PERMISSION_DENIED`
4. **Email Spoofing Without Verification**: User with `email: 'aminuljaman0@gmail.com'` and `email_verified: false` attempts to read `/entries` or `/settings/endpoint`. -> `PERMISSION_DENIED`
5. **PII Cross-Read Attack**: Authenticated non-admin user attempts `get` on `/users/{otherUid}/private/info`. -> `PERMISSION_DENIED`
6. **Unauthorized Entry Creation by Moderator**: Approved moderator attempts to create `/entries/{id}` directly. -> `PERMISSION_DENIED`
7. **Negative / Zero Amount Poisoning**: Admin attempts to create `/entries/{id}` with `amount: -500` or `amount: 0`. -> `PERMISSION_DENIED`
8. **Payout Self-Approval**: Moderator attempts to create `/payoutRequests/{id}` with `status: 'approved'` or update their own request to `'approved'`. -> `PERMISSION_DENIED`
9. **Terminal State Re-Mutation**: Admin or moderator attempts to update an already `'approved'` payout request back to `'pending'` or alter `amount`. -> `PERMISSION_DENIED`
10. **ID Poisoning Attack**: User attempts to write to `/entries/invalid$id!with*badchars` or a 500-char document ID. -> `PERMISSION_DENIED`
11. **Client-Forged Timestamp**: User attempts to create `/payoutRequests/{id}` with a backdated `createdAt` instead of `request.time`. -> `PERMISSION_DENIED`
12. **Blanket Query Scraping**: Pending or moderator user attempts an unfiltered `list` on `/entries` or `/users` or scrapes another user's `/payoutRequests`. -> `PERMISSION_DENIED`
