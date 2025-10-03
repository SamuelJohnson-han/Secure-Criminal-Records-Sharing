// permission-system.test.ts

import { describe, it, expect, beforeEach } from "vitest";

const ERR_NOT_AUTHORIZED = 3000;
const ERR_RECORD_NOT_FOUND = 3001;
const ERR_PERMISSION_ALREADY_GRANTED = 3004;
const ERR_PERMISSION_NOT_GRANTED = 3005;
const ERR_INVALID_PERMISSION_LEVEL = 3006;
const ERR_INVALID_EXPIRATION = 3007;
const ERR_PERMISSION_EXPIRED = 3008;
const ERR_INVALID_RECORD_ID = 3009;
const ERR_INVALID_USER = 3010;
const ERR_DELEGATION_NOT_ALLOWED = 3012;
const ERR_INVALID_TIMESTAMP = 3018;
const ERR_MAX_PERMISSIONS_EXCEEDED = 3020;

interface Permission {
  granted: boolean;
  level: number;
  expires: number | null;
  grantedBy: string;
  grantedAt: number;
  status: boolean;
}

interface Delegation {
  level: number;
  expires: number | null;
  delegatedAt: number;
}

interface PermissionHistory {
  recordId: number;
  action: string;
  actor: string;
  timestamp: number;
}

interface OkResult<T> {
  ok: true;
  value: T;
}

interface ErrResult {
  ok: false;
  value: number;
}

type Result<T> = OkResult<T> | ErrResult;

type PermissionsKey = { recordId: number; user: string };
type DelegationsKey = { delegator: string; delegatee: string; recordId: number };

class PermissionSystemMock {
  state: {
    admin: string;
    authorityContract: string | null;
    maxPermissionsPerRecord: number;
    maxDelegationsPerUser: number;
    delegationEnabled: boolean;
    permissions: Map<string, Permission>;
    delegations: Map<string, Delegation>;
    permissionHistory: Map<number, PermissionHistory>;
    permissionCounts: Map<number, number>;
  } = {
    admin: "",
    authorityContract: null,
    maxPermissionsPerRecord: 100,
    maxDelegationsPerUser: 50,
    delegationEnabled: true,
    permissions: new Map(),
    delegations: new Map(),
    permissionHistory: new Map(),
    permissionCounts: new Map(),
  };
  blockHeight: number = 0;
  caller: string = "ST1TEST";
  records: Map<number, { owner: string }> = new Map();
  roles: Map<string, number> = new Map();
  auditLogs: Array<{ action: string; actor: string; recordId: number }> = [];

  constructor() {
    this.reset();
  }

  reset() {
    this.state = {
      admin: this.caller,
      authorityContract: null,
      maxPermissionsPerRecord: 100,
      maxDelegationsPerUser: 50,
      delegationEnabled: true,
      permissions: new Map(),
      delegations: new Map(),
      permissionHistory: new Map(),
      permissionCounts: new Map(),
    };
    this.blockHeight = 0;
    this.caller = "ST1TEST";
    this.records = new Map();
    this.roles = new Map([[this.caller, 3]]);
    this.auditLogs = [];
  }

  private getPermissionsKey(key: PermissionsKey): string {
    return `${key.recordId}-${key.user}`;
  }

  private getDelegationsKey(key: DelegationsKey): string {
    return `${key.delegator}-${key.delegatee}-${key.recordId}`;
  }

  setAuthorityContract(contractPrincipal: string): Result<boolean> {
    if (this.caller !== this.state.admin) return { ok: false, value: ERR_NOT_AUTHORIZED };
    this.state.authorityContract = contractPrincipal;
    return { ok: true, value: true };
  }

  toggleDelegation(enabled: boolean): Result<boolean> {
    if (this.caller !== this.state.admin) return { ok: false, value: ERR_NOT_AUTHORIZED };
    this.state.delegationEnabled = enabled;
    return { ok: true, value: true };
  }

  setMaxPermissionsPerRecord(newMax: number): Result<boolean> {
    if (this.caller !== this.state.admin) return { ok: false, value: ERR_NOT_AUTHORIZED };
    this.state.maxPermissionsPerRecord = newMax;
    return { ok: true, value: true };
  }

  setMaxDelegationsPerUser(newMax: number): Result<boolean> {
    if (this.caller !== this.state.admin) return { ok: false, value: ERR_NOT_AUTHORIZED };
    this.state.maxDelegationsPerUser = newMax;
    return { ok: true, value: true };
  }

  grantAccess(recordId: number, toUser: string, level: number, expires: number | null): Result<boolean> {
    if (recordId <= 0) return { ok: false, value: ERR_INVALID_RECORD_ID };
    if (toUser === this.caller) return { ok: false, value: ERR_INVALID_USER };
    if (level < 1 || level > 5) return { ok: false, value: ERR_INVALID_PERMISSION_LEVEL };
    if (expires !== null && expires <= this.blockHeight) return { ok: false, value: ERR_INVALID_EXPIRATION };
    const record = this.records.get(recordId);
    if (!record) return { ok: false, value: ERR_RECORD_NOT_FOUND };
    const callerRole = this.roles.get(this.caller) ?? 0;
    if (!(this.caller === record.owner || callerRole >= 3)) return { ok: false, value: ERR_NOT_AUTHORIZED };
    const key: PermissionsKey = { recordId, user: toUser };
    if (this.state.permissions.has(this.getPermissionsKey(key))) return { ok: false, value: ERR_PERMISSION_ALREADY_GRANTED };
    const currentCount = this.state.permissionCounts.get(recordId) ?? 0;
    if (currentCount >= this.state.maxPermissionsPerRecord) return { ok: false, value: ERR_MAX_PERMISSIONS_EXCEEDED };
    this.state.permissionCounts.set(recordId, currentCount + 1);
    this.state.permissions.set(this.getPermissionsKey(key), {
      granted: true,
      level,
      expires,
      grantedBy: this.caller,
      grantedAt: this.blockHeight,
      status: true,
    });
    this.auditLogs.push({ action: "grant-access", actor: this.caller, recordId });
    return { ok: true, value: true };
  }

  revokeAccess(recordId: number, fromUser: string): Result<boolean> {
    if (recordId <= 0) return { ok: false, value: ERR_INVALID_RECORD_ID };
    if (fromUser === this.caller) return { ok: false, value: ERR_INVALID_USER };
    const record = this.records.get(recordId);
    if (!record) return { ok: false, value: ERR_RECORD_NOT_FOUND };
    const callerRole = this.roles.get(this.caller) ?? 0;
    if (!(this.caller === record.owner || callerRole >= 3)) return { ok: false, value: ERR_NOT_AUTHORIZED };
    const key: PermissionsKey = { recordId, user: fromUser };
    const perm = this.state.permissions.get(this.getPermissionsKey(key));
    if (!perm) return { ok: false, value: ERR_PERMISSION_NOT_GRANTED };
    this.state.permissions.set(this.getPermissionsKey(key), { ...perm, granted: false, status: false });
    this.auditLogs.push({ action: "revoke-access", actor: this.caller, recordId });
    return { ok: true, value: true };
  }

  updatePermission(recordId: number, user: string, newLevel: number, newExpires: number | null, newStatus: boolean): Result<boolean> {
    if (recordId <= 0) return { ok: false, value: ERR_INVALID_RECORD_ID };
    if (user === this.caller) return { ok: false, value: ERR_INVALID_USER };
    if (newLevel < 1 || newLevel > 5) return { ok: false, value: ERR_INVALID_PERMISSION_LEVEL };
    if (newExpires !== null && newExpires <= this.blockHeight) return { ok: false, value: ERR_INVALID_EXPIRATION };
    const record = this.records.get(recordId);
    if (!record) return { ok: false, value: ERR_RECORD_NOT_FOUND };
    const callerRole = this.roles.get(this.caller) ?? 0;
    if (!(this.caller === record.owner || callerRole >= 3)) return { ok: false, value: ERR_NOT_AUTHORIZED };
    const key: PermissionsKey = { recordId, user };
    const perm = this.state.permissions.get(this.getPermissionsKey(key));
    if (!perm) return { ok: false, value: ERR_PERMISSION_NOT_GRANTED };
    this.state.permissions.set(this.getPermissionsKey(key), { ...perm, level: newLevel, expires: newExpires, status: newStatus });
    this.auditLogs.push({ action: "update-permission", actor: this.caller, recordId });
    return { ok: true, value: true };
  }

  delegateAccess(recordId: number, delegatee: string, level: number, expires: number | null): Result<boolean> {
    if (recordId <= 0) return { ok: false, value: ERR_INVALID_RECORD_ID };
    if (delegatee === this.caller) return { ok: false, value: ERR_INVALID_USER };
    if (!this.state.delegationEnabled) return { ok: false, value: ERR_DELEGATION_NOT_ALLOWED };
    const key: DelegationsKey = { delegator: this.caller, delegatee, recordId };
    this.state.delegations.set(this.getDelegationsKey(key), { level, expires, delegatedAt: this.blockHeight });
    this.auditLogs.push({ action: "delegate-access", actor: this.caller, recordId });
    return { ok: true, value: true };
  }

  revokeDelegation(recordId: number, delegatee: string): Result<boolean> {
    if (recordId <= 0) return { ok: false, value: ERR_INVALID_RECORD_ID };
    if (delegatee === this.caller) return { ok: false, value: ERR_INVALID_USER };
    const key: DelegationsKey = { delegator: this.caller, delegatee, recordId };
    if (!this.state.delegations.has(this.getDelegationsKey(key))) return { ok: false, value: ERR_PERMISSION_NOT_GRANTED };
    this.state.delegations.delete(this.getDelegationsKey(key));
    this.auditLogs.push({ action: "revoke-delegation", actor: this.caller, recordId });
    return { ok: true, value: true };
  }

  hasAccess(recordId: number, user: string): Result<number> {
    if (!this.records.has(recordId)) return { ok: false, value: ERR_RECORD_NOT_FOUND };
    const record = this.records.get(recordId)!;
    if (user === record.owner) return { ok: true, value: 5 };
    const key: PermissionsKey = { recordId, user };
    const perm = this.state.permissions.get(this.getPermissionsKey(key));
    if (!perm || !perm.granted || !perm.status) return { ok: false, value: ERR_PERMISSION_NOT_GRANTED };
    if (perm.expires !== null && perm.expires <= this.blockHeight) return { ok: false, value: ERR_PERMISSION_EXPIRED };
    return { ok: true, value: perm.level };
  }

  logPermissionHistory(recordId: number, action: string, actor: string, timestamp: number): Result<number> {
    if (recordId <= 0) return { ok: false, value: ERR_INVALID_RECORD_ID };
    if (timestamp < this.blockHeight) return { ok: false, value: ERR_INVALID_TIMESTAMP };
    if (this.caller !== this.state.admin) return { ok: false, value: ERR_NOT_AUTHORIZED };
    const nextId = this.state.permissionHistory.size;
    this.state.permissionHistory.set(nextId, { recordId, action, actor, timestamp });
    return { ok: true, value: nextId };
  }
}

describe("PermissionSystem", () => {
  let contract: PermissionSystemMock;

  beforeEach(() => {
    contract = new PermissionSystemMock();
    contract.reset();
    contract.records.set(1, { owner: "ST1TEST" });
    contract.roles.set("ST1TEST", 3);
  });

  it("grants access successfully", () => {
    const result = contract.grantAccess(1, "ST2USER", 2, null);
    expect(result.ok).toBe(true);
    expect(result.value).toBe(true);
    const perm = contract.state.permissions.get("1-ST2USER");
    expect(perm?.level).toBe(2);
    expect(contract.auditLogs[0].action).toBe("grant-access");
  });

  it("rejects grant for invalid level", () => {
    const result = contract.grantAccess(1, "ST2USER", 6, null);
    expect(result.ok).toBe(false);
    expect(result.value).toBe(ERR_INVALID_PERMISSION_LEVEL);
  });

  it("rejects grant if already granted", () => {
    contract.grantAccess(1, "ST2USER", 2, null);
    const result = contract.grantAccess(1, "ST2USER", 3, null);
    expect(result.ok).toBe(false);
    expect(result.value).toBe(ERR_PERMISSION_ALREADY_GRANTED);
  });

  it("revokes access successfully", () => {
    contract.grantAccess(1, "ST2USER", 2, null);
    const result = contract.revokeAccess(1, "ST2USER");
    expect(result.ok).toBe(true);
    expect(result.value).toBe(true);
    const perm = contract.state.permissions.get("1-ST2USER");
    expect(perm?.granted).toBe(false);
  });

  it("rejects revoke if not granted", () => {
    const result = contract.revokeAccess(1, "ST2USER");
    expect(result.ok).toBe(false);
    expect(result.value).toBe(ERR_PERMISSION_NOT_GRANTED);
  });

  it("updates permission successfully", () => {
    contract.grantAccess(1, "ST2USER", 2, null);
    const result = contract.updatePermission(1, "ST2USER", 3, 100, false);
    expect(result.ok).toBe(true);
    expect(result.value).toBe(true);
    const perm = contract.state.permissions.get("1-ST2USER");
    expect(perm?.level).toBe(3);
    expect(perm?.status).toBe(false);
  });

  it("rejects delegation if not enabled", () => {
    contract.toggleDelegation(false);
    const result = contract.delegateAccess(1, "ST3DELEGATEE", 2, null);
    expect(result.ok).toBe(false);
    expect(result.value).toBe(ERR_DELEGATION_NOT_ALLOWED);
  });

  it("checks access successfully", () => {
    contract.grantAccess(1, "ST2USER", 2, null);
    const result = contract.hasAccess(1, "ST2USER");
    expect(result.ok).toBe(true);
    expect(result.value).toBe(2);
  });

  it("rejects access if expired", () => {
    contract.grantAccess(1, "ST2USER", 2, 10);
    contract.blockHeight = 11;
    const result = contract.hasAccess(1, "ST2USER");
    expect(result.ok).toBe(false);
    expect(result.value).toBe(ERR_PERMISSION_EXPIRED);
  });

  it("logs permission history successfully", () => {
    const result = contract.logPermissionHistory(1, "test-action", "ST1TEST", 0);
    expect(result.ok).toBe(true);
    expect(result.value).toBe(0);
    const hist = contract.state.permissionHistory.get(0);
    expect(hist?.action).toBe("test-action");
  });

  it("rejects history log if not admin", () => {
    contract.caller = "ST4NONADMIN";
    const result = contract.logPermissionHistory(1, "test-action", "ST1TEST", 0);
    expect(result.ok).toBe(false);
    expect(result.value).toBe(ERR_NOT_AUTHORIZED);
  });

  it("rejects grant if max permissions exceeded", () => {
    contract.setMaxPermissionsPerRecord(0);
    const result = contract.grantAccess(1, "ST2USER", 2, null);
    expect(result.ok).toBe(false);
    expect(result.value).toBe(ERR_MAX_PERMISSIONS_EXCEEDED);
  });

  it("sets max permissions successfully", () => {
    const result = contract.setMaxPermissionsPerRecord(200);
    expect(result.ok).toBe(true);
    expect(result.value).toBe(true);
    expect(contract.state.maxPermissionsPerRecord).toBe(200);
  });
});