;; contracts/RecordRegistry.clar
(define-constant ERR-NOT-AUTHORIZED u100)
(define-constant ERR-USER-NOT-REGISTERED u101)
(define-constant ERR-RECORD-NOT-FOUND u102)
(define-constant ERR-HASH-TOO-LONG u103)
(define-constant ERR-METADATA-TOO-LONG u104)
(define-constant ERR-INVALID-RECORD-TYPE u105)
(define-constant ERR-RECORD-ALREADY-EXISTS u106)
(define-constant ERR-INSUFFICIENT-ROLE u107)
(define-constant ERR-ROLE-NOT-FOUND u108)
(define-constant ERR-INVALID-STATUS u109)
(define-constant ERR-OWNER-CANNOT-BE-CHANGED u110)
(define-constant ERR-UPDATE-NOT-ALLOWED u111)

(define-constant ROLE-NONE u0)
(define-constant ROLE-POLICE u1)
(define-constant ROLE-JUDGE u2)
(define-constant ROLE-ADMIN u3)

(define-constant RECORD-TYPE-ARREST "arrest")
(define-constant RECORD-TYPE-CONVICTION "conviction")
(define-constant RECORD-TYPE-WARRANT "warrant")
(define-constant RECORD-TYPE-PROBATION "probation")
(define-constant RECORD-TYPE-SEALED "sealed")

(define-constant MAX-HASH-LENGTH u64)
(define-constant MAX-METADATA-LENGTH u1000)
(define-constant MAX-TITLE-LENGTH u100)

(define-data-var next-record-id uint u1)
(define-data-var registry-admin principal tx-sender)
(define-data-var user-management-contract (optional principal) none)

(define-map records
  { id: uint }
  {
    owner: principal,
    hash: (string-ascii 64),
    title: (string-utf8 100),
    metadata: (string-utf8 1000),
    record-type: (string-utf8 20),
    status: bool,
    created-at: uint,
    updated-at: uint,
    version: uint
  }
)

(define-map record-owners
  { owner: principal, record-id: uint }
  bool
)

(define-map record-hashes
  (string-ascii 64)
  uint
)

(define-read-only (get-record (id uint))
  (map-get? records { id: id })
)

(define-read-only (get-record-by-hash (hash (string-ascii 64)))
  (map-get? record-hashes hash)
)

(define-read-only (is-valid-hash (hash (string-ascii 64)))
  (is-eq (len hash) MAX-HASH-LENGTH)
)

(define-read-only (is-valid-record-type (record-type (string-utf8 20)))
  (or
    (is-eq record-type RECORD-TYPE-ARREST)
    (is-eq record-type RECORD-TYPE-CONVICTION)
    (is-eq record-type RECORD-TYPE-WARRANT)
    (is-eq record-type RECORD-TYPE-PROBATION)
    (is-eq record-type RECORD-TYPE-SEALED)
  )
)

(define-read-only (get-user-role (user principal))
  (match (var-get user-management-contract)
    contract-principal
      (contract-call? contract-principal get-role user)
    (err ERR-USER-NOT-REGISTERED)
  )
)

(define-read-only (has-minimum-role (user principal) (min-role uint))
  (match (get-user-role user)
    role (>= role min-role)
    false
  )
)

(define-public (set-user-management-contract (contract principal))
  (begin
    (asserts! (is-eq tx-sender (var-get registry-admin)) (err ERR-NOT-AUTHORIZED))
    (asserts! (is-none (var-get user-management-contract)) (err ERR-UPDATE-NOT-ALLOWED))
    (var-set user-management-contract (some contract))
    (ok true)
  )
)

(define-public (create-record 
  (hash (string-ascii 64))
  (title (string-utf8 100))
  (metadata (string-utf8 1000))
  (record-type (string-utf8 20))
)
  (let (
    (record-id (var-get next-record-id))
    (caller tx-sender)
    (caller-role (unwrap! (get-user-role caller) (err ERR-USER-NOT-REGISTERED)))
  )
    (asserts! (>= caller-role ROLE-POLICE) (err ERR-INSUFFICIENT-ROLE))
    (asserts! (is-valid-hash hash) (err ERR-HASH-TOO-LONG))
    (asserts! (<= (len title) MAX-TITLE-LENGTH) (err ERR-METADATA-TOO-LONG))
    (asserts! (<= (len metadata) MAX-METADATA-LENGTH) (err ERR-METADATA-TOO-LONG))
    (asserts! (is-valid-record-type record-type) (err ERR-INVALID-RECORD-TYPE))
    (asserts! (is-none (map-get? record-hashes hash)) (err ERR-RECORD-ALREADY-EXISTS))
    (map-set records
      { id: record-id }
      {
        owner: caller,
        hash: hash,
        title: title,
        metadata: metadata,
        record-type: record-type,
        status: true,
        created-at: block-height,
        updated-at: block-height,
        version: u1
      }
    )
    (map-set record-hashes hash record-id)
    (map-set record-owners { owner: caller, record-id: record-id } true)
    (var-set next-record-id (+ record-id u1))
    (print { event: "record-created", id: record-id, owner: caller, hash: hash })
    (ok record-id)
  )
)

(define-public (update-record-metadata
  (record-id uint)
  (new-title (string-utf8 100))
  (new-metadata (string-utf8 1000))
)
  (let (
    (record (unwrap! (map-get? records { id: record-id }) (err ERR-RECORD-NOT-FOUND)))
    (caller tx-sender)
    (caller-role (unwrap! (get-user-role caller) (err ERR-USER-NOT-REGISTERED)))
  )
    (asserts! (or (is-eq caller (get owner record)) (>= caller-role ROLE-JUDGE)) (err ERR-NOT-AUTHORIZED))
    (asserts! (<= (len new-title) MAX-TITLE-LENGTH) (err ERR-METADATA-TOO-LONG))
    (asserts! (<= (len new-metadata) MAX-METADATA-LENGTH) (err ERR-METADATA-TOO-LONG))
    (map-set records
      { id: record-id }
      (merge record
        {
          title: new-title,
          metadata: new-metadata,
          updated-at: block-height,
          version: (+ (get version record) u1)
        }
      )
    )
    (print { event: "record-updated", id: record-id, updater: caller })
    (ok true)
  )
)

(define-public (seal-record (record-id uint))
  (let (
    (record (unwrap! (map-get? records { id: record-id }) (err ERR-RECORD-NOT-FOUND)))
    (caller tx-sender)
    (caller-role (unwrap! (get-user-role caller) (err ERR-USER-NOT-REGISTERED)))
  )
    (asserts! (>= caller-role ROLE-JUDGE) (err ERR-INSUFFICIENT-ROLE))
    (asserts! (get status record) (err ERR-INVALID-STATUS))
    (map-set records
      { id: record-id }
      (merge record
        {
          status: false,
          updated-at: block-height,
          version: (+ (get version record) u1)
        }
      )
    )
    (print { event: "record-sealed", id: record-id, judge: caller })
    (ok true)
  )
)

(define-public (transfer-ownership (record-id uint) (new-owner principal))
  (let (
    (record (unwrap! (map-get? records { id: record-id }) (err ERR-RECORD-NOT-FOUND)))
    (caller tx-sender)
    (caller-role (unwrap! (get-user-role caller) (err ERR-USER-NOT-REGISTERED)))
  )
    (asserts! (is-eq caller (get owner record)) (err ERR-NOT-AUTHORIZED))
    (asserts! (has-minimum-role new-owner ROLE-POLICE) (err ERR-INSUFFICIENT-ROLE))
    (map-delete record-owners { owner: caller, record-id: record-id })
    (map-set record-owners { owner: new-owner, record-id: record-id } true)
    (map-set records
      { id: record-id }
      (merge record
        {
          owner: new-owner,
          updated-at: block-height,
          version: (+ (get version record) u1)
        }
      )
    )
    (print { event: "ownership-transferred", id: record-id, from: caller, to: new-owner })
    (ok true)
  )
)

(define-read-only (get-record-count)
  (ok (- (var-get next-record-id) u1))
)