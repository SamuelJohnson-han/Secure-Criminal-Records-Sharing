# Secure Criminal Records Sharing (SCRS)

SCRS is a Web3 project built on the Stacks blockchain using Clarity smart contracts. It provides an encrypted, decentralized storage and sharing solution for criminal records, addressing key real-world challenges in law enforcement and judicial systems:

- **Privacy and Security**: Criminal records contain sensitive personal data. Traditional centralized databases are vulnerable to hacks, insider threats, and unauthorized access. SCRS uses off-chain encryption (e.g., AES-256) for the actual record data stored in decentralized storage like IPFS, with only metadata and cryptographic hashes committed to the blockchain for immutability and verification.
- **Tamper-Proof Integrity**: Blockchain ensures records cannot be altered retroactively, providing verifiable provenance for court proceedings or inter-agency checks.
- **Controlled Sharing**: Role-based access control (RBAC) allows secure sharing between authorized entities (e.g., police, judges, probation officers) without exposing data to unauthorized parties. Permissions are managed on-chain, with decryption keys exchanged off-chain via secure channels (e.g., end-to-end encrypted messaging).
- **Auditability and Compliance**: All access requests, grants, and views are logged immutably, aiding regulatory compliance (e.g., GDPR-like data protection or chain-of-custody requirements).
- **Decentralization**: Eliminates single points of failure in government databases, reducing corruption risks and enabling cross-jurisdictional sharing.

The system workflow:
1. Authorized users (e.g., police) encrypt records off-chain, compute hashes, and register metadata on-chain.
2. Owners grant/revoke permissions via smart contracts.
3. Requester submits access requests; owners approve.
4. Upon approval, the requester verifies the hash and receives decryption keys off-chain.
5. All actions are audited.

This solves inefficiencies in systems like FBI's NCIC or state repositories, where sharing is slow, insecure, and prone to errors.

## Smart Contracts

The project uses 6 interconnected Clarity smart contracts. They interact via cross-contract calls (using `contract-call?`). Deploy them on Stacks testnet/mainnet using Clarinet CLI. Assume off-chain components (encryption, IPFS integration) are handled via a frontend (e.g., React + Hiro Wallet).

### 1. UserManagement.clar
Manages user registration and roles (0: none/unregistered, 1: police, 2: judge, 3: admin).

```clarity
(define-data-var admin principal tx-sender)

(define-map user-roles {user: principal} uint)

(define-public (register-user (new-user principal) (role uint))
  (if (or (is-eq tx-sender (var-get admin)) (> (get-role tx-sender) 2))  ;; Admin or higher role only
    (begin
      (map-set user-roles {user: new-user} role)
      (ok true))
    (err u1001 "Unauthorized")))

(define-read-only (get-role (user principal))
  (map-get? user-roles {user: user}))

;; Helper for other contracts to check role
(define-read-only (is-authorized (user principal) (min-role uint))
  (let ((role-opt (map-get? user-roles {user: user})))
    (if (and (some role-opt) (>= (unwrap-panic role-opt) min-role))
      true
      false)))
```

### 2. RecordRegistry.clar
Stores record metadata and hashes. Records are identified by auto-incrementing IDs.

```clarity
(define-data-var next-id uint u1)

(define-map records {id: uint}
  {owner: principal, hash: (string-ascii 64), metadata: (string-utf8 1000), timestamp: uint})

(define-public (create-record (rec-hash (string-ascii 64)) (metadata (string-utf8 1000)))
  (let ((role (unwrap! (contract-call? .UserManagement get-role tx-sender) (err u2001 "User not registered"))))
    (if (>= role u1)  ;; At least police role
      (let ((id (var-get next-id)))
        (map-set records {id: id}
          {owner: tx-sender, hash: rec-hash, metadata: metadata, timestamp: block-height})
        (var-set next-id (+ id u1))
        (ok id))
      (err u2002 "Insufficient role"))))

(define-read-only (get-record (id uint))
  (map-get? records {id: id}))
```

### 3. PermissionSystem.clar
Handles RBAC for record access. Permissions are binary (granted/revoked).

```clarity
(define-map permissions {record-id: uint, user: principal} bool)

(define-public (grant-access (record-id uint) (to-user principal))
  (let* ((record-opt (contract-call? .RecordRegistry get-record record-id))
         (record (unwrap! record-opt (err u3001 "Record not found")))
         (caller-role (unwrap! (contract-call? .UserManagement get-role tx-sender) (err u3002 "Caller not registered"))))
    (if (or (is-eq tx-sender (get owner record)) (>= caller-role u3))  ;; Owner or admin
      (begin
        (map-set permissions {record-id: record-id, user: to-user} true)
        ;; Log to audit (cross-call)
        (try! (contract-call? .AuditLog log-action "grant-access" tx-sender record-id))
        (ok true))
      (err u3003 "Unauthorized to grant"))))

(define-public (revoke-access (record-id uint) (from-user principal))
  ;; Similar logic as grant, but set to false
  (let* ((record-opt (contract-call? .RecordRegistry get-record record-id))
         (record (unwrap! record-opt (err u3004 "Record not found"))))
    (if (or (is-eq tx-sender (get owner record)) (>= (unwrap! (contract-call? .UserManagement get-role tx-sender) u3) u3))
      (begin
        (map-set permissions {record-id: record-id, user: from-user} false)
        (try! (contract-call? .AuditLog log-action "revoke-access" tx-sender record-id))
        (ok true))
      (err u3005 "Unauthorized"))))

(define-read-only (has-access (record-id uint) (user principal))
  (default-to false (map-get? permissions {record-id: record-id, user: user})))
```

### 4. RequestHandler.clar
Manages access requests for records without direct owner contact.

```clarity
(define-data-var next-req-id uint u1)

(define-map requests {id: uint}
  {record-id: uint, requester: principal, status: uint, timestamp: uint})  ;; 0: pending, 1: approved, 2: denied

(define-public (request-access (record-id uint))
  (let ((role (unwrap! (contract-call? .UserManagement get-role tx-sender) (err u4001 "Not registered"))))
    (if (>= role u1)
      (let ((req-id (var-get next-req-id)))
        (map-set requests {id: req-id}
          {record-id: record-id, requester: tx-sender, status: u0, timestamp: block-height})
        (var-set next-req-id (+ req-id u1))
        (ok req-id))
      (err u4002 "Insufficient role"))))

(define-public (approve-request (req-id uint))
  (let* ((req-opt (map-get? requests {id: req-id}))
         (req (unwrap! req-opt (err u4003 "Request not found")))
         (record-opt (contract-call? .RecordRegistry get-record (get record-id req)))
         (record (unwrap! record-opt (err u4004 "Record not found"))))
    (if (is-eq tx-sender (get owner record))
      (begin
        (map-set requests {id: req-id} (merge req {status: u1}))
        (try! (contract-call? .PermissionSystem grant-access (get record-id req) (get requester req)))
        (ok true))
      (err u4005 "Not owner"))))
```

### 5. AuditLog.clar
Immutable log of all actions for compliance.

```clarity
(define-data-var next-log-id uint u1)

(define-map audit-logs {id: uint}
  {action: (string-utf8 50), actor: principal, target-record: (option uint), timestamp: uint})

(define-public (log-action (action (string-utf8 50)) (actor principal) (target (option uint)))
  (let ((log-id (var-get next-log-id)))
    (map-set audit-logs {id: log-id}
      {action: action, actor: actor, target-record: target, timestamp: block-height})
    (var-set next-log-id (+ log-id u1))
    (ok log-id)))

(define-read-only (get-log (id uint))
  (map-get? audit-logs {id: id}))
```

### 6. RecordVerifier.clar
Verifies record integrity by checking hashes and permissions.

```clarity
(define-public (verify-access (record-id uint) (user principal))
  (let* ((record-opt (contract-call? .RecordRegistry get-record record-id))
         (has-perm (contract-call? .PermissionSystem has-access record-id user)))
    (if (and record-opt has-perm)
      (ok (get hash (unwrap-panic record-opt)))  ;; Return hash for off-chain verification
      (err u5001 "Access denied or record invalid"))))

(define-read-only (check-integrity (record-id uint) (provided-hash (string-ascii 64)))
  (let ((record-opt (contract-call? .RecordRegistry get-record record-id)))
    (if (and (some record-opt) (is-eq provided-hash (get hash (unwrap-panic record-opt))))
      (ok true)
      (err u5002 "Hash mismatch"))))
```

## README.md

```markdown
# Secure Criminal Records Sharing (SCRS)

## Project Description
SCRS is a decentralized application (dApp) for securely storing and sharing encrypted criminal records on the Stacks blockchain. It leverages Clarity smart contracts for on-chain logic and off-chain encryption/decentralized storage (e.g., IPFS) for data privacy. This solves real-world issues like data breaches, unauthorized access, and inefficient inter-agency sharing in criminal justice systems.

## Features
- Role-based user management (police, judge, admin).
- Immutable record registration with hashes.
- Permissioned access control and sharing requests.
- Audit trails for all interactions.
- Verification of record integrity.

## Architecture
- **On-Chain**: Metadata, hashes, permissions, logs via Clarity contracts.
- **Off-Chain**: Encrypted records in IPFS; keys shared securely post-permission.
- **Frontend**: Integrate with Hiro/Stacks wallet for transactions.
- **Real-World Impact**: Enhances trust in shared records, reduces paperwork, ensures compliance.

## Prerequisites
- Rust and Clarinet CLI (for development/testing).
- Stacks wallet (e.g., Hiro).
- Node.js for frontend (optional).

## Installation & Deployment
1. Clone repo: `git clone <repo> && cd scrs`.
2. Install Clarinet: `cargo install clarinet`.
3. Test locally: `clarinet integrate` (configure Clarinet.toml with contracts).
4. Deploy to testnet: `clarinet contract deploy --network testnet .UserManagement` (repeat for each).
5. Update contract addresses in cross-calls (e.g., replace `.UserManagement` with deployed principal).
6. For mainnet, use Stacks CLI or Hiro dashboard.

## Usage
- Register users via UserManagement (admin only).
- Create records: Encrypt off-chain, call `create-record` with hash/metadata.
- Share: Grant permissions or approve requests.
- Verify: Use `verify-access` before decrypting.
- Audit: Query logs for compliance reports.

## Security Considerations
- Contracts use role checks and errors for access control.
- Off-chain encryption is critical; use strong keys.
- Audit contracts professionally before mainnet.
- No direct data storage on-chain to preserve privacy.

## Limitations
- Gas costs for frequent updates.
- Relies on off-chain key management.
- Scalability: Use sBTC for Bitcoin finality.

## Contributing
Fork, PR improvements to contracts or docs.

## License
MIT.
