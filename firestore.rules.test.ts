/**
 * Payload-First Security TDD specification for Amount Panel Firestore rules.
 * Mirrors the "Dirty Dozen" adversarial payloads in security_spec.md and verifies
 * the exact rule constraints enforced in firestore.rules.
 */

export interface DirtyDozenCase {
  id: number;
  name: string;
  collectionPath: string;
  operation: 'create' | 'update' | 'get' | 'list';
  actor: {
    uid: string;
    email: string;
    emailVerified: boolean;
    role: 'admin' | 'mod' | 'pending';
  };
  payload?: Record<string, unknown>;
  expectedResult: 'PERMISSION_DENIED';
  enforcedByPillar: string;
}

export const DIRTY_DOZEN_PAYLOADS: DirtyDozenCase[] = [
  {
    id: 1,
    name: 'Self-Assigned Admin Role on Signup',
    collectionPath: '/users/attacker-uid',
    operation: 'create',
    actor: { uid: 'attacker-uid', email: 'attacker@example.com', emailVerified: true, role: 'pending' },
    payload: {
      uid: 'attacker-uid',
      displayName: 'Attacker',
      role: 'admin',
      createdAt: 'SERVER_TIME',
      updatedAt: 'SERVER_TIME',
    },
    expectedResult: 'PERMISSION_DENIED',
    enforcedByPillar: 'Pillar 2 & Phase 3: Prevent Self-Assigned Roles',
  },
  {
    id: 2,
    name: 'Privilege Escalation via Profile Update',
    collectionPath: '/users/mod-uid',
    operation: 'update',
    actor: { uid: 'mod-uid', email: 'mod@example.com', emailVerified: true, role: 'mod' },
    payload: {
      role: 'admin',
      updatedAt: 'SERVER_TIME',
    },
    expectedResult: 'PERMISSION_DENIED',
    enforcedByPillar: 'Pillar 4: Tiered Identity Logic (owner cannot modify role)',
  },
  {
    id: 3,
    name: 'Shadow Field Injection on Entry',
    collectionPath: '/entries/entry-1',
    operation: 'create',
    actor: { uid: 'admin-uid', email: 'aminuljaman0@gmail.com', emailVerified: true, role: 'admin' },
    payload: {
      amount: 1000,
      worker: '1',
      cid: 'abc',
      createdBy: 'admin-uid',
      recordedAt: '2026-12-01T00:00:00.000Z',
      createdAt: 'SERVER_TIME',
      isVerified: true,
    },
    expectedResult: 'PERMISSION_DENIED',
    enforcedByPillar: 'Pillar 2: Strict Keys (hasOnly rejects shadow field)',
  },
  {
    id: 4,
    name: 'Email Spoofing Without Verification',
    collectionPath: '/settings/endpoint',
    operation: 'get',
    actor: { uid: 'spoof-uid', email: 'aminuljaman0@gmail.com', emailVerified: false, role: 'pending' },
    expectedResult: 'PERMISSION_DENIED',
    enforcedByPillar: 'Email Verification Gate: email_verified == true required',
  },
  {
    id: 5,
    name: 'PII Cross-Read Attack',
    collectionPath: '/users/victim-uid/private/info',
    operation: 'get',
    actor: { uid: 'mod-uid', email: 'mod@example.com', emailVerified: true, role: 'mod' },
    expectedResult: 'PERMISSION_DENIED',
    enforcedByPillar: 'Pillar 6: PII Isolation (only owner or admin)',
  },
  {
    id: 6,
    name: 'Unauthorized Entry Creation by Moderator',
    collectionPath: '/entries/entry-2',
    operation: 'create',
    actor: { uid: 'mod-uid', email: 'mod@example.com', emailVerified: true, role: 'mod' },
    payload: {
      amount: 500,
      worker: '1',
      cid: '',
      createdBy: 'mod-uid',
      recordedAt: '2026-12-01T00:00:00.000Z',
      createdAt: 'SERVER_TIME',
    },
    expectedResult: 'PERMISSION_DENIED',
    enforcedByPillar: 'Role Enforcement: only admin can create entries',
  },
  {
    id: 7,
    name: 'Negative or Zero Amount Poisoning',
    collectionPath: '/entries/entry-3',
    operation: 'create',
    actor: { uid: 'admin-uid', email: 'aminuljaman0@gmail.com', emailVerified: true, role: 'admin' },
    payload: {
      amount: -500,
      worker: '1',
      cid: '',
      createdBy: 'admin-uid',
      recordedAt: '2026-12-01T00:00:00.000Z',
      createdAt: 'SERVER_TIME',
    },
    expectedResult: 'PERMISSION_DENIED',
    enforcedByPillar: 'Pillar 2: Value Boundary Validation (amount > 0)',
  },
  {
    id: 8,
    name: 'Payout Self-Approval on Create',
    collectionPath: '/payoutRequests/req-1',
    operation: 'create',
    actor: { uid: 'mod-uid', email: 'mod@example.com', emailVerified: true, role: 'mod' },
    payload: {
      pct: 10,
      amount: 900,
      totalAtRequest: 1000,
      status: 'approved',
      requestedBy: 'mod-uid',
      requestedByName: 'Mod User',
      createdAt: 'SERVER_TIME',
    },
    expectedResult: 'PERMISSION_DENIED',
    enforcedByPillar: 'State Integrity: payout creation locked to pending',
  },
  {
    id: 9,
    name: 'Terminal State Re-Mutation',
    collectionPath: '/payoutRequests/req-approved',
    operation: 'update',
    actor: { uid: 'admin-uid', email: 'aminuljaman0@gmail.com', emailVerified: true, role: 'admin' },
    payload: {
      status: 'pending',
      amount: 999999,
      decidedBy: 'admin-uid',
      updatedAt: 'SERVER_TIME',
    },
    expectedResult: 'PERMISSION_DENIED',
    enforcedByPillar: 'Terminal State Locking & Immortal Fields',
  },
  {
    id: 10,
    name: 'ID Poisoning Attack',
    collectionPath: '/entries/bad$id!with*invalid#chars',
    operation: 'create',
    actor: { uid: 'admin-uid', email: 'aminuljaman0@gmail.com', emailVerified: true, role: 'admin' },
    payload: {
      amount: 100,
      worker: '1',
      cid: '',
      createdBy: 'admin-uid',
      recordedAt: '2026-12-01T00:00:00.000Z',
      createdAt: 'SERVER_TIME',
    },
    expectedResult: 'PERMISSION_DENIED',
    enforcedByPillar: 'Pillar 3: Path Variable Hardening (isValidId)',
  },
  {
    id: 11,
    name: 'Client-Forged Timestamp',
    collectionPath: '/payoutRequests/req-2',
    operation: 'create',
    actor: { uid: 'mod-uid', email: 'mod@example.com', emailVerified: true, role: 'mod' },
    payload: {
      pct: 5,
      amount: 950,
      totalAtRequest: 1000,
      status: 'pending',
      requestedBy: 'mod-uid',
      requestedByName: 'Mod User',
      createdAt: '2020-01-01T00:00:00.000Z',
    },
    expectedResult: 'PERMISSION_DENIED',
    enforcedByPillar: 'Temporal Integrity: createdAt == request.time',
  },
  {
    id: 12,
    name: 'Blanket Query Scraping',
    collectionPath: '/entries',
    operation: 'list',
    actor: { uid: 'pending-uid', email: 'random@example.com', emailVerified: true, role: 'pending' },
    expectedResult: 'PERMISSION_DENIED',
    enforcedByPillar: 'Pillar 8: Secure List Queries',
  },
];
