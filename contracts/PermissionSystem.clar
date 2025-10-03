(define-constant ERR-NOT-AUTHORIZED u3000)
(define-constant ERR-RECORD-NOT-FOUND u3001)
(define-constant ERR-USER-NOT-REGISTERED u3002)
(define-constant ERR-INSUFFICIENT-ROLE u3003)
(define-constant ERR-PERMISSION-ALREADY-GRANTED u3004)
(define-constant ERR-PERMISSION-NOT-GRANTED u3005)
(define-constant ERR-INVALID-PERMISSION-LEVEL u3006)
(define-constant ERR-INVALID-EXPIRATION u3007)
(define-constant ERR-PERMISSION-EXPIRED u3008)
(define-constant ERR-INVALID-RECORD-ID u3009)
(define-constant ERR-INVALID-USER u3010)
(define-constant ERR-AUDIT-LOG-FAIL u3011)
(define-constant ERR-DELEGATION-NOT-ALLOWED u3012)
(define-constant ERR-INVALID-DELEGATION-LEVEL u3013)
(define-constant ERR-MAX-DELEGATIONS-EXCEEDED u3014)
(define-constant ERR-INVALID-UPDATE-PARAM u3015)
(define-constant ERR-PERMISSION-UPDATE-NOT-ALLOWED u3016)
(define-constant ERR-AUTHORITY-NOT-VERIFIED u3017)
(define-constant ERR-INVALID-TIMESTAMP u3018)
(define-constant ERR-INVALID-STATUS u3019)
(define-constant ERR-MAX-PERMISSIONS-EXCEEDED u3020)

(define-data-var admin principal tx-sender)
(define-data-var authority-contract (optional principal) none)
(define-data-var max-permissions-per-record uint u100)
(define-data-var max-delegations-per-user uint u50)
(define-data-var delegation-enabled bool true)

(define-map permissions
  {record-id: uint, user: principal}
  {granted: bool,
   level: uint,
   expires: (optional uint),
   granted-by: principal,
   granted-at: uint,
   status: bool})

(define-map delegations
  {delegator: principal, delegatee: principal, record-id: uint}
  {level: uint,
   expires: (optional uint),
   delegated-at: uint})

(define-map permission-history
  uint
  {record-id: uint,
   action: (string-utf8 50),
   actor: principal,
   timestamp: uint})

(define-map permission-counts
  uint
  uint)

(define-read-only (get-permission (record-id uint) (user principal))
  (map-get? permissions {record-id: record-id, user: user}))

(define-read-only (has-access (record-id uint) (user principal))
  (let ((perm (map-get? permissions {record-id: record-id, user: user})))
    (match perm
      p
      (if (and (get granted p)
               (get status p)
               (match (get expires p)
                 exp (if (<= exp block-height) false true)
                 true))
        (ok (get level p))
        (err ERR-PERMISSION-NOT-GRANTED))
      (err ERR-PERMISSION-NOT-GRANTED))))

(define-read-only (get-delegation (delegator principal) (delegatee principal) (record-id uint))
  (map-get? delegations {delegator: delegator, delegatee: delegatee, record-id: record-id}))

(define-read-only (get-permission-history (history-id uint))
  (map-get? permission-history history-id))

(define-read-only (get-permission-count (record-id uint))
  (default-to u0 (map-get? permission-counts record-id)))

(define-private (validate-record-id (id uint))
  (if (> id u0)
    (ok true)
    (err ERR-INVALID-RECORD-ID)))

(define-private (validate-user (user principal))
  (if (not (is-eq user (as-contract tx-sender)))
    (ok true)
    (err ERR-INVALID-USER)))

(define-private (validate-principal (principal-to-check principal))
  (if (not (is-eq principal-to-check 'SP000000000000000000002Q6VF78))
    (ok true)
    (err ERR-NOT-AUTHORIZED)))

(define-private (validate-permission-level (level uint))
  (if (and (>= level u1) (<= level u5))
    (ok true)
    (err ERR-INVALID-PERMISSION-LEVEL)))

(define-private (validate-expiration (expires (optional uint)))
  (match expires
    exp (if (> exp block-height) (ok true) (err ERR-INVALID-EXPIRATION))
    (ok true)))

(define-private (validate-timestamp (ts uint))
  (if (>= ts block-height)
    (ok true)
    (err ERR-INVALID-TIMESTAMP)))

(define-private (validate-status (status bool))
  (ok true))

(define-private (validate-delegation-level (level uint))
  (if (and (>= level u1) (<= level u3))
    (ok true)
    (err ERR-INVALID-DELEGATION-LEVEL)))

(define-private (is-owner-or-admin (record-id uint))
  (let* ((record-opt (contract-call? .record-registry get-record record-id))
         (record (unwrap! record-opt (err ERR-RECORD-NOT-FOUND)))
         (caller-role (unwrap! (contract-call? .user-management get-role tx-sender) (err ERR-USER-NOT-REGISTERED))))
    (or (is-eq tx-sender (get owner record)) (>= caller-role u3))))

(define-private (increment-permission-count (record-id uint))
  (let ((current-count (get-permission-count record-id)))
    (if (< current-count (var-get max-permissions-per-record))
      (begin
        (map-set permission-counts record-id (+ current-count u1))
        (ok true))
      (err ERR-MAX-PERMISSIONS-EXCEEDED))))

(define-public (set-authority-contract (contract-principal principal))
  (begin
    (try! (validate-principal contract-principal))
    (asserts! (is-eq tx-sender (var-get admin)) (err ERR-NOT-AUTHORIZED))
    (var-set authority-contract (some contract-principal))
    (ok true)))

(define-public (toggle-delegation (enabled bool))
  (begin
    (asserts! (is-eq tx-sender (var-get admin)) (err ERR-NOT-AUTHORIZED))
    (var-set delegation-enabled enabled)
    (ok true)))

(define-public (set-max-permissions-per-record (new-max uint))
  (begin
    (asserts! (> new-max u0) (err ERR-INVALID-UPDATE-PARAM))
    (asserts! (is-eq tx-sender (var-get admin)) (err ERR-NOT-AUTHORIZED))
    (var-set max-permissions-per-record new-max)
    (ok true)))

(define-public (set-max-delegations-per-user (new-max uint))
  (begin
    (asserts! (> new-max u0) (err ERR-INVALID-UPDATE-PARAM))
    (asserts! (is-eq tx-sender (var-get admin)) (err ERR-NOT-AUTHORIZED))
    (var-set max-delegations-per-user new-max)
    (ok true)))

(define-public (grant-access (record-id uint) (to-user principal) (level uint) (expires (optional uint)))
  (begin
    (try! (validate-record-id record-id))
    (try! (validate-user to-user))
    (try! (validate-permission-level level))
    (try! (validate-expiration expires))
    (asserts! (is-owner-or-admin record-id) (err ERR-NOT-AUTHORIZED))
    (asserts! (is-none (map-get? permissions {record-id: record-id, user: to-user})) (err ERR-PERMISSION-ALREADY-GRANTED))
    (try! (increment-permission-count record-id))
    (map-set permissions {record-id: record-id, user: to-user}
      {granted: true,
       level: level,
       expires: expires,
       granted-by: tx-sender,
       granted-at: block-height,
       status: true})
    (try! (contract-call? .audit-log log-action "grant-access" tx-sender record-id))
    (print {event: "access-granted", record-id: record-id, user: to-user, level: level})
    (ok true)))

(define-public (revoke-access (record-id uint) (from-user principal))
  (begin
    (try! (validate-record-id record-id))
    (try! (validate-user from-user))
    (asserts! (is-owner-or-admin record-id) (err ERR-NOT-AUTHORIZED))
    (let ((perm (unwrap! (map-get? permissions {record-id: record-id, user: from-user}) (err ERR-PERMISSION-NOT-GRANTED))))
      (map-set permissions {record-id: record-id, user: from-user}
        (merge perm {granted: false, status: false}))
      (try! (contract-call? .audit-log log-action "revoke-access" tx-sender record-id))
      (print {event: "access-revoked", record-id: record-id, user: from-user})
      (ok true))))

(define-public (update-permission (record-id uint) (user principal) (new-level uint) (new-expires (optional uint)) (new-status bool))
  (begin
    (try! (validate-record-id record-id))
    (try! (validate-user user))
    (try! (validate-permission-level new-level))
    (try! (validate-expiration new-expires))
    (try! (validate-status new-status))
    (asserts! (is-owner-or-admin record-id) (err ERR-NOT-AUTHORIZED))
    (let ((perm (unwrap! (map-get? permissions {record-id: record-id, user: user}) (err ERR-PERMISSION-NOT-GRANTED))))
      (map-set permissions {record-id: record-id, user: user}
        (merge perm {level: new-level, expires: new-expires, status: new-status}))
      (try! (contract-call? .audit-log log-action "update-permission" tx-sender record-id))
      (print {event: "permission-updated", record-id: record-id, user: user, new-level: new-level})
      (ok true))))

(define-public (delegate-access (record-id uint) (delegatee principal) (level uint) (expires (optional uint)))
  (begin
    (try! (validate-record-id record-id))
    (try! (validate-user delegatee))
    (try! (validate-delegation-level level))
    (try! (validate-expiration expires))
    (asserts! (var-get delegation-enabled) (err ERR-DELEGATION-NOT-ALLOWED))
    (let ((perm (unwrap! (has-access record-id tx-sender) (err ERR-NOT-AUTHORIZED))))
      (asserts! (>= perm level) (err ERR-INVALID-DELEGATION-LEVEL))
      (asserts! (is-none (map-get? delegations {delegator: tx-sender, delegatee: delegatee, record-id: record-id})) (err ERR-PERMISSION-ALREADY-GRANTED))
      (map-set delegations {delegator: tx-sender, delegatee: delegatee, record-id: record-id}
        {level: level,
         expires: expires,
         delegated-at: block-height})
      (try! (contract-call? .audit-log log-action "delegate-access" tx-sender record-id))
      (print {event: "access-delegated", record-id: record-id, delegatee: delegatee, level: level})
      (ok true))))

(define-public (revoke-delegation (record-id uint) (delegatee principal))
  (begin
    (try! (validate-record-id record-id))
    (try! (validate-user delegatee))
    (unwrap! (map-get? delegations {delegator: tx-sender, delegatee: delegatee, record-id: record-id}) (err ERR-PERMISSION-NOT-GRANTED))
    (map-delete delegations {delegator: tx-sender, delegatee: delegatee, record-id: record-id})
    (try! (contract-call? .audit-log log-action "revoke-delegation" tx-sender record-id))
    (print {event: "delegation-revoked", record-id: record-id, delegatee: delegatee})
    (ok true)))

(define-public (check-delegated-access (record-id uint) (user principal))
  (fold check-delegation-iter (list user) (err ERR-PERMISSION-NOT-GRANTED)))

(define-private (check-delegation-iter (user principal) (prev (response uint uint)))
  (match prev
    level (ok level)
    (match (map-get? delegations {delegator: user, delegatee: tx-sender, record-id: record-id})
      del
      (if (match (get expires del)
            exp (if (<= exp block-height) false true)
            true)
        (ok (get level del))
        (err ERR-PERMISSION-EXPIRED))
      (err ERR-PERMISSION-NOT-GRANTED))))

(define-public (log-permission-history (record-id uint) (action (string-utf8 50)) (actor principal) (ts uint))
  (begin
    (try! (validate-record-id record-id))
    (try! (validate-timestamp ts))
    (try! (validate-principal actor))
    (asserts! (is-eq tx-sender (var-get admin)) (err ERR-NOT-AUTHORIZED))
    (let ((next-id (len (map-keys permission-history))))
      (map-set permission-history next-id
        {record-id: record-id,
         action: action,
         actor: actor,
         timestamp: ts})
      (ok next-id))))