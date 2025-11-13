// tests/RecordRegistry.test.ts
import { describe, it, expect, beforeEach } from "vitest";
import { ClarityValue, uintCV, stringAsciiCV, stringUtf8CV, principalCV } from "@stacks/transactions";
import { ClarityType } from "@stacks/transactions";

const ERR_NOT_AUTHORIZED = 100;
const ERR_USER_NOT_REGISTERED = 101;
const ERR_RECORD_NOT_FOUND = 102;
const ERR_HASH_TOO_LONG = 103;
const ERR_METADATA_TOO_LONG = 104;
const ERR_INVALID_RECORD_TYPE = 105;
const ERR_RECORD_ALREADY_EXISTS = 106;
const ERR_INSUFFICIENT_ROLE = 107;
const ERR_INVALID_STATUS = 109;
const ERR_OWNER_CANNOT_BE_CHANGED = 110;

const ROLE_POLICE = 1;
const ROLE_JUDGE = 2;
const ROLE_ADMIN = 3;

interface Record {
  owner: string;
  hash: string;
  title: string;
  metadata: string;
  recordType: string;
  status: boolean;
  createdAt: bigint;
  updatedAt: bigint;
  version: bigint;
}

interface Result<T> {
  ok: boolean;
  value: T;
}

class RecordRegistryMock {
  state: {
    nextRecordId: bigint;
    registryAdmin: string;
    userManagementContract: string | null;
    records: Map<bigint, Record>;
    recordOwners: Map<string, Set<bigint>>;
    recordHashes: Map<string, bigint>;
  } = {
    nextRecordId: BigInt(1),
    registryAdmin: "ST1ADMIN",
    userManagementContract: null,
    records: new Map(),
    recordOwners: new Map(),
    recordHashes: new Map(),
  };

  blockHeight: bigint = BigInt(100);
  caller: string = "ST1POLICE";
  userRoles: Map<string, number> = new Map();

  constructor() {
    this.reset();
  }

  reset() {
    this.state = {
      nextRecordId: BigInt(1),
      registryAdmin: "ST1ADMIN",
      userManagementContract: null,
      records: new Map(),
      recordOwners: new Map(),
      recordHashes: new Map(),
    };
    this.blockHeight = BigInt(100);
    this.caller = "ST1POLICE";
    this.userRoles = new Map([
      ["ST1POLICE", ROLE_POLICE],
      ["ST1JUDGE", ROLE_JUDGE],
      ["ST1ADMIN", ROLE_ADMIN],
      ["ST1POLICE2", ROLE_POLICE],
    ]);
  }

  setUserManagementContract(contract: string): Result<boolean> {
    if (this.caller !== this.state.registryAdmin) return { ok: false, value: false };
    if (this.state.userManagementContract !== null) return { ok: false, value: false };
    this.state.userManagementContract = contract;
    return { ok: true, value: true };
  }

  getUserRole(user: string): number | null {
    if (!this.state.userManagementContract) return null;
    return this.userRoles.get(user) ?? null;
  }

  hasMinimumRole(user: string, minRole: number): boolean {
    const role = this.getUserRole(user);
    return role !== null && role >= minRole;
  }

  isValidHash(hash: string): boolean {
    return hash.length === 64;
  }

  isValidRecordType(type: string): boolean {
    return ["arrest", "conviction", "warrant", "probation", "sealed"].includes(type);
  }

  createRecord(
    hash: string,
    title: string,
    metadata: string,
    recordType: string
  ): Result<bigint> {
    const role = this.getUserRole(this.caller);
    if (role === null) return { ok: false, value: BigInt(ERR_USER_NOT_REGISTERED) };
    if (role < ROLE_POLICE) return { ok: false, value: BigInt(ERR_INSUFFICIENT_ROLE) };
    if (!this.isValidHash(hash)) return { ok: false, value: BigInt(ERR_HASH_TOO_LONG) };
    if (title.length > 100) return { ok: false, value: BigInt(ERR_METADATA_TOO_LONG) };
    if (metadata.length > 1000) return { ok: false, value: BigInt(ERR_METADATA_TOO_LONG) };
    if (!this.isValidRecordType(recordType)) return { ok: false, value: BigInt(ERR_INVALID_RECORD_TYPE) };
    if (this.state.recordHashes.has(hash)) return { ok: false, value: BigInt(ERR_RECORD_ALREADY_EXISTS) };

    const id = this.state.nextRecordId;
    const record: Record = {
      owner: this.caller,
      hash,
      title,
      metadata,
      recordType,
      status: true,
      createdAt: this.blockHeight,
      updatedAt: this.blockHeight,
      version: BigInt(1),
    };

    this.state.records.set(id, record);
    this.state.recordHashes.set(hash, id);
    if (!this.state.recordOwners.has(this.caller)) {
      this.state.recordOwners.set(this.caller, new Set());
    }
    this.state.recordOwners.get(this.caller)!.add(id);
    this.state.nextRecordId += BigInt(1);

    return { ok: true, value: id };
  }

  getRecord(id: bigint): Record | null {
    return this.state.records.get(id) ?? null;
  }

  updateRecordMetadata(
    recordId: bigint,
    newTitle: string,
    newMetadata: string
  ): Result<boolean> {
    const record = this.state.records.get(recordId);
    if (!record) return { ok: false, value: false };
    const role = this.getUserRole(this.caller);
    if (role === null) return { ok: false, value: false };
    if (this.caller !== record.owner && role < ROLE_JUDGE) {
      return { ok: false, value: false };
    }
    if (newTitle.length > 100) return { ok: false, value: false };
    if (newMetadata.length > 1000) return { ok: false, value: false };

    const updated = {
      ...record,
      title: newTitle,
      metadata: newMetadata,
      updatedAt: this.blockHeight,
      version: record.version + BigInt(1),
    };
    this.state.records.set(recordId, updated);
    return { ok: true, value: true };
  }

  sealRecord(recordId: bigint): Result<boolean> {
    const record = this.state.records.get(recordId);
    if (!record) return { ok: false, value: false };
    const role = this.getUserRole(this.caller);
    if (role === null || role < ROLE_JUDGE) return { ok: false, value: false };
    if (!record.status) return { ok: false, value: false };

    const sealed = {
      ...record,
      status: false,
      updatedAt: this.blockHeight,
      version: record.version + BigInt(1),
    };
    this.state.records.set(recordId, sealed);
    return { ok: true, value: true };
  }

  transferOwnership(recordId: bigint, newOwner: string): Result<boolean> {
    const record = this.state.records.get(recordId);
    if (!record) return { ok: false, value: false };
    if (this.caller !== record.owner) return { ok: false, value: false };
    if (!this.hasMinimumRole(newOwner, ROLE_POLICE)) return { ok: false, value: false };

    this.state.recordOwners.get(this.caller)?.delete(recordId);
    if (!this.state.recordOwners.has(newOwner)) {
      this.state.recordOwners.set(newOwner, new Set());
    }
    this.state.recordOwners.get(newOwner)!.add(recordId);

    const transferred = {
      ...record,
      owner: newOwner,
      updatedAt: this.blockHeight,
      version: record.version + BigInt(1),
    };
    this.state.records.set(recordId, transferred);
    return { ok: true, value: true };
  }

  getRecordCount(): Result<bigint> {
    return { ok: true, value: this.state.nextRecordId - BigInt(1) };
  }
}

describe("RecordRegistry", () => {
  let registry: RecordRegistryMock;

  beforeEach(() => {
    registry = new RecordRegistryMock();
    registry.reset();
  });

  it("sets user management contract successfully by admin", () => {
    registry.caller = "ST1ADMIN";
    const result = registry.setUserManagementContract("ST2USERMGMT");
    expect(result.ok).toBe(true);
    expect(result.value).toBe(true);
  });

  it("rejects user management contract set by non-admin", () => {
    registry.caller = "ST1POLICE";
    const result = registry.setUserManagementContract("ST2USERMGMT");
    expect(result.ok).toBe(false);
    expect(result.value).toBe(false);
  });

  it("rejects duplicate user management contract set", () => {
    registry.caller = "ST1ADMIN";
    registry.setUserManagementContract("ST2USERMGMT");
    const result = registry.setUserManagementContract("ST3OTHER");
    expect(result.ok).toBe(false);
    expect(result.value).toBe(false);
  });

  it("creates record successfully with valid police role", () => {
    registry.caller = "ST1ADMIN";
    registry.setUserManagementContract("ST2USERMGMT");
    registry.caller = "ST1POLICE";
    const hash = "a".repeat(64);
    const result = registry.createRecord(
      hash,
      "Theft Arrest",
      "Details of arrest on 2025-11-01",
      "arrest"
    );
    expect(result.ok).toBe(true);
    expect(result.value).toBe(BigInt(1));
    const record = registry.getRecord(BigInt(1));
    expect(record?.owner).toBe("ST1POLICE");
    expect(record?.hash).toBe(hash);
    expect(record?.title).toBe("Theft Arrest");
    expect(record?.recordType).toBe("arrest");
    expect(record?.status).toBe(true);
  });

  it("rejects record creation with invalid hash length", () => {
    registry.caller = "ST1ADMIN";
    registry.setUserManagementContract("ST2USERMGMT");
    registry.caller = "ST1POLICE";
    const result = registry.createRecord(
      "short",
      "Title",
      "Metadata",
      "arrest"
    );
    expect(result.ok).toBe(false);
    expect(result.value).toBe(BigInt(ERR_HASH_TOO_LONG));
  });

  it("rejects record creation with title too long", () => {
    registry.caller = "ST1ADMIN";
    registry.setUserManagementContract("ST2USERMGMT");
    registry.caller = "ST1POLICE";
    const longTitle = "x".repeat(101);
    const result = registry.createRecord(
      "a".repeat(64),
      longTitle,
      "Metadata",
      "arrest"
    );
    expect(result.ok).toBe(false);
    expect(result.value).toBe(BigInt(ERR_METADATA_TOO_LONG));
  });

  it("rejects record creation with metadata too long", () => {
    registry.caller = "ST1ADMIN";
    registry.setUserManagementContract("ST2USERMGMT");
    registry.caller = "ST1POLICE";
    const longMeta = "x".repeat(1001);
    const result = registry.createRecord(
      "a".repeat(64),
      "Title",
      longMeta,
      "arrest"
    );
    expect(result.ok).toBe(false);
    expect(result.value).toBe(BigInt(ERR_METADATA_TOO_LONG));
  });

  it("rejects record creation with invalid record type", () => {
    registry.caller = "ST1ADMIN";
    registry.setUserManagementContract("ST2USERMGMT");
    registry.caller = "ST1POLICE";
    const result = registry.createRecord(
      "a".repeat(64),
      "Title",
      "Metadata",
      "invalid"
    );
    expect(result.ok).toBe(false);
    expect(result.value).toBe(BigInt(ERR_INVALID_RECORD_TYPE));
  });

  it("rejects duplicate record by hash", () => {
    registry.caller = "ST1ADMIN";
    registry.setUserManagementContract("ST2USERMGMT");
    registry.caller = "ST1POLICE";
    const hash = "a".repeat(64);
    registry.createRecord(hash, "First", "Meta1", "arrest");
    const result = registry.createRecord(hash, "Second", "Meta2", "arrest");
    expect(result.ok).toBe(false);
    expect(result.value).toBe(BigInt(ERR_RECORD_ALREADY_EXISTS));
  });

  it("rejects record creation by non-police role", () => {
    registry.caller = "ST1ADMIN";
    registry.setUserManagementContract("ST2USERMGMT");
    registry.caller = "ST1CITIZEN";
    registry.userRoles.set("ST1CITIZEN", 0);
    const result = registry.createRecord(
      "a".repeat(64),
      "Title",
      "Metadata",
      "arrest"
    );
    expect(result.ok).toBe(false);
    expect(result.value).toBe(BigInt(ERR_INSUFFICIENT_ROLE));
  });

  it("rejects record creation without user management contract", () => {
    registry.caller = "ST1POLICE";
    const result = registry.createRecord(
      "a".repeat(64),
      "Title",
      "Metadata",
      "arrest"
    );
    expect(result.ok).toBe(false);
    expect(result.value).toBe(BigInt(ERR_USER_NOT_REGISTERED));
  });

  it("updates record metadata by owner", () => {
    registry.caller = "ST1ADMIN";
    registry.setUserManagementContract("ST2USERMGMT");
    registry.caller = "ST1POLICE";
    const hash = "a".repeat(64);
    registry.createRecord(hash, "Old Title", "Old Meta", "arrest");
    const result = registry.updateRecordMetadata(
      BigInt(1),
      "New Title",
      "New Metadata"
    );
    expect(result.ok).toBe(true);
    const record = registry.getRecord(BigInt(1));
    expect(record?.title).toBe("New Title");
    expect(record?.metadata).toBe("New Metadata");
    expect(record?.version).toBe(BigInt(2));
  });

  it("updates record metadata by judge", () => {
    registry.caller = "ST1ADMIN";
    registry.setUserManagementContract("ST2USERMGMT");
    registry.caller = "ST1POLICE";
    registry.createRecord("a".repeat(64), "Title", "Meta", "arrest");
    registry.caller = "ST1JUDGE";
    const result = registry.updateRecordMetadata(
      BigInt(1),
      "Judge Update",
      "Judge Meta"
    );
    expect(result.ok).toBe(true);
  });

  it("rejects metadata update by unauthorized user", () => {
    registry.caller = "ST1ADMIN";
    registry.setUserManagementContract("ST2USERMGMT");
    registry.caller = "ST1POLICE";
    registry.createRecord("a".repeat(64), "Title", "Meta", "arrest");
    registry.caller = "ST1CITIZEN";
    registry.userRoles.set("ST1CITIZEN", 0);
    const result = registry.updateRecordMetadata(BigInt(1), "Hack", "Hack");
    expect(result.ok).toBe(false);
  });

  it("seals record by judge", () => {
    registry.caller = "ST1ADMIN";
    registry.setUserManagementContract("ST2USERMGMT");
    registry.caller = "ST1POLICE";
    registry.createRecord("a".repeat(64), "Title", "Meta", "arrest");
    registry.caller = "ST1JUDGE";
    const result = registry.sealRecord(BigInt(1));
    expect(result.ok).toBe(true);
    const record = registry.getRecord(BigInt(1));
    expect(record?.status).toBe(false);
  });

  it("rejects seal by non-judge", () => {
    registry.caller = "ST1ADMIN";
    registry.setUserManagementContract("ST2USERMGMT");
    registry.caller = "ST1POLICE";
    registry.createRecord("a".repeat(64), "Title", "Meta", "arrest");
    const result = registry.sealRecord(BigInt(1));
    expect(result.ok).toBe(false);
  });

  it("rejects sealing already sealed record", () => {
    registry.caller = "ST1ADMIN";
    registry.setUserManagementContract("ST2USERMGMT");
    registry.caller = "ST1POLICE";
    registry.createRecord("a".repeat(64), "Title", "Meta", "arrest");
    registry.caller = "ST1JUDGE";
    registry.sealRecord(BigInt(1));
    const result = registry.sealRecord(BigInt(1));
    expect(result.ok).toBe(false);
  });

  it("transfers ownership to valid police user", () => {
    registry.caller = "ST1ADMIN";
    registry.setUserManagementContract("ST2USERMGMT");
    registry.caller = "ST1POLICE";
    registry.createRecord("a".repeat(64), "Title", "Meta", "arrest");
    const result = registry.transferOwnership(BigInt(1), "ST1POLICE2");
    expect(result.ok).toBe(true);
    const record = registry.getRecord(BigInt(1));
    expect(record?.owner).toBe("ST1POLICE2");
  });

  it("rejects ownership transfer by non-owner", () => {
    registry.caller = "ST1ADMIN";
    registry.setUserManagementContract("ST2USERMGMT");
    registry.caller = "ST1POLICE";
    registry.createRecord("a".repeat(64), "Title", "Meta", "arrest");
    registry.caller = "ST1HACKER";
    const result = registry.transferOwnership(BigInt(1), "ST1HACKER");
    expect(result.ok).toBe(false);
  });

  it("rejects ownership transfer to non-police", () => {
    registry.caller = "ST1ADMIN";
    registry.setUserManagementContract("ST2USERMGMT");
    registry.caller = "ST1POLICE";
    registry.createRecord("a".repeat(64), "Title", "Meta", "arrest");
    registry.userRoles.set("ST1CITIZEN", 0);
    const result = registry.transferOwnership(BigInt(1), "ST1CITIZEN");
    expect(result.ok).toBe(false);
  });

  it("returns correct record count", () => {
    registry.caller = "ST1ADMIN";
    registry.setUserManagementContract("ST2USERMGMT");
    registry.caller = "ST1POLICE";
    registry.createRecord("a".repeat(64), "1", "M1", "arrest");
    registry.createRecord("b".repeat(64), "2", "M2", "conviction");
    const result = registry.getRecordCount();
    expect(result.ok).toBe(true);
    expect(result.value).toBe(BigInt(2));
  });

  it("increments version on each update", () => {
    registry.caller = "ST1ADMIN";
    registry.setUserManagementContract("ST2USERMGMT");
    registry.caller = "ST1POLICE";
    registry.createRecord("a".repeat(64), "T", "M", "arrest");
    registry.updateRecordMetadata(BigInt(1), "T2", "M2");
    registry.updateRecordMetadata(BigInt(1), "T3", "M3");
    const record = registry.getRecord(BigInt(1));
    expect(record?.version).toBe(BigInt(3));
  });

  it("preserves created-at timestamp", () => {
    registry.caller = "ST1ADMIN";
    registry.setUserManagementContract("ST2USERMGMT");
    registry.caller = "ST1POLICE";
    registry.createRecord("a".repeat(64), "T", "M", "arrest");
    const initial = registry.getRecord(BigInt(1))?.createdAt;
    registry.blockHeight += BigInt(100);
    registry.updateRecordMetadata(BigInt(1), "New", "New");
    const record = registry.getRecord(BigInt(1));
    expect(record?.createdAt).toBe(initial);
    expect(record?.updatedAt).toBe(registry.blockHeight);
  });
});