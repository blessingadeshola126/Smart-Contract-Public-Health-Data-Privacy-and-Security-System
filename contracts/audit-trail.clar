;; Data Usage Audit Trail Contract
;; Monitors who accesses health data and for what purpose

;; Error codes
(define-constant ERR-NOT-AUTHORIZED (err u400))
(define-constant ERR-INVALID-ACCESS-TYPE (err u401))
(define-constant ERR-PATIENT-NOT-FOUND (err u402))
(define-constant ERR-ACCESS-DENIED (err u403))

;; Data structures
(define-map access-logs
  { log-id: uint }
  {
    patient-id: uint,
    accessor: principal,
    access-type: (string-ascii 9),
    purpose: (string-ascii 200),
    timestamp: uint,
    ip-hash: (string-ascii 64),
    session-id: (string-ascii 50),
    data-fields: (string-ascii 300)
  }
)

(define-map access-permissions
  { accessor: principal, access-type: (string-ascii 9) }
  {
    granted-by: principal,
    granted-date: uint,
    expiry-date: (optional uint),
    max-records: (optional uint),
    active: bool
  }
)

(define-map daily-access-counts
  { accessor: principal, date: uint }
  {
    total-accesses: uint,
    unique-patients: uint,
    last-access: uint
  }
)

(define-map suspicious-activity
  { accessor: principal, timestamp: uint }
  {
    activity-type: (string-ascii 50),
    risk-score: uint,
    details: (string-ascii 500),
    investigated: bool
  }
)

;; Data variables
(define-data-var next-log-id uint u1)
(define-data-var authorized-auditors (list 5 principal) (list))
(define-data-var contract-owner principal tx-sender)
(define-data-var max-daily-accesses uint u1000)
(define-data-var suspicious-threshold uint u50)

;; Valid access types
(define-constant VALID-ACCESS-TYPES (list "read" "export" "analysis" "research" "treatment" "emergency"))

;; Risk scoring constants
(define-constant HIGH-VOLUME-THRESHOLD u100)
(define-constant OFF-HOURS-PENALTY u20)
(define-constant UNUSUAL-PATTERN-PENALTY u30)

;; Private functions
(define-private (is-valid-access-type (access-type (string-ascii 9)))
  (is-some (index-of VALID-ACCESS-TYPES access-type))
)

(define-private (is-authorized-auditor (auditor principal))
  (or
    (is-eq auditor (var-get contract-owner))
    (is-some (index-of (var-get authorized-auditors) auditor))
  )
)

(define-private (has-access-permission (accessor principal) (access-type (string-ascii 9)))
  (match (map-get? access-permissions { accessor: accessor, access-type: access-type })
    permission-data
    (let
      (
        (is-active (get active permission-data))
        (expiry (get expiry-date permission-data))
      )
      (and
        is-active
        (match expiry
          expiry-block (<= block-height expiry-block)
          true
        )
      )
    )
    false
  )
)

(define-private (calculate-risk-score (accessor principal) (access-count uint) (hour uint))
  (let
    (
      (volume-score (if (> access-count HIGH-VOLUME-THRESHOLD) u40 u0))
      (time-score (if (or (< hour u8) (> hour u18)) OFF-HOURS-PENALTY u0))
      (base-score u10)
    )
    (+ base-score volume-score time-score)
  )
)

(define-private (get-current-date)
  (/ block-height u144) ;; Approximate blocks per day
)

;; Public functions

;; Log data access event
(define-public (log-access (patient-id uint) (access-type (string-ascii 9)) (purpose (string-ascii 200)) (ip-hash (string-ascii 64)) (session-id (string-ascii 50)) (data-fields (string-ascii 300)))
  (begin
    (asserts! (is-valid-access-type access-type) ERR-INVALID-ACCESS-TYPE)
    (asserts! (has-access-permission tx-sender access-type) ERR-ACCESS-DENIED)

    (let
      (
        (log-id (var-get next-log-id))
        (current-date (get-current-date))
      )
      ;; Create access log
      (map-set access-logs
        { log-id: log-id }
        {
          patient-id: patient-id,
          accessor: tx-sender,
          access-type: access-type,
          purpose: purpose,
          timestamp: block-height,
          ip-hash: ip-hash,
          session-id: session-id,
          data-fields: data-fields
        }
      )

      ;; Update daily access counts
      (let
        (
          (current-counts (default-to
            { total-accesses: u0, unique-patients: u0, last-access: u0 }
            (map-get? daily-access-counts { accessor: tx-sender, date: current-date })
          ))
        )
        (map-set daily-access-counts
          { accessor: tx-sender, date: current-date }
          {
            total-accesses: (+ (get total-accesses current-counts) u1),
            unique-patients: (get unique-patients current-counts), ;; Simplified for this example
            last-access: block-height
          }
        )
      )

      ;; Check for suspicious activity
      (let
        (
          (daily-count (+ (get total-accesses (default-to { total-accesses: u0, unique-patients: u0, last-access: u0 } (map-get? daily-access-counts { accessor: tx-sender, date: current-date }))) u1))
          (risk-score (calculate-risk-score tx-sender daily-count u12)) ;; Simplified hour calculation
        )
        (if (> risk-score (var-get suspicious-threshold))
          (map-set suspicious-activity
            { accessor: tx-sender, timestamp: block-height }
            {
              activity-type: "high-volume-access",
              risk-score: risk-score,
              details: purpose,
              investigated: false
            }
          )
          true
        )
      )

      (var-set next-log-id (+ log-id u1))
      (ok log-id)
    )
  )
)

;; Grant access permission
(define-public (grant-access-permission (accessor principal) (access-type (string-ascii 9)) (has-expiry bool) (expiry-blocks (optional uint)) (max-records (optional uint)))
  (begin
    (asserts! (is-authorized-auditor tx-sender) ERR-NOT-AUTHORIZED)
    (asserts! (is-valid-access-type access-type) ERR-INVALID-ACCESS-TYPE)

    (let
      (
        (expiry-date (if has-expiry
          (match expiry-blocks
            blocks (some (+ block-height blocks))
            none
          )
          none
        ))
      )
      (map-set access-permissions
        { accessor: accessor, access-type: access-type }
        {
          granted-by: tx-sender,
          granted-date: block-height,
          expiry-date: expiry-date,
          max-records: max-records,
          active: true
        }
      )
      (ok true)
    )
  )
)

;; Revoke access permission
(define-public (revoke-access-permission (accessor principal) (access-type (string-ascii 9)))
  (begin
    (asserts! (is-authorized-auditor tx-sender) ERR-NOT-AUTHORIZED)

    (match (map-get? access-permissions { accessor: accessor, access-type: access-type })
      permission-data
      (begin
        (map-set access-permissions
          { accessor: accessor, access-type: access-type }
          (merge permission-data { active: false })
        )
        (ok true)
      )
      (err u404)
    )
  )
)

;; Mark suspicious activity as investigated
(define-public (mark-investigated (accessor principal) (timestamp uint) (notes (string-ascii 500)))
  (begin
    (asserts! (is-authorized-auditor tx-sender) ERR-NOT-AUTHORIZED)

    (match (map-get? suspicious-activity { accessor: accessor, timestamp: timestamp })
      activity-data
      (begin
        (map-set suspicious-activity
          { accessor: accessor, timestamp: timestamp }
          (merge activity-data { investigated: true })
        )
        (ok true)
      )
      (err u404)
    )
  )
)

;; Add authorized auditor (owner only)
(define-public (add-auditor (auditor principal))
  (begin
    (asserts! (is-eq tx-sender (var-get contract-owner)) ERR-NOT-AUTHORIZED)
    (var-set authorized-auditors
      (unwrap-panic (as-max-len? (append (var-get authorized-auditors) auditor) u5))
    )
    (ok true)
  )
)

;; Read-only functions

;; Get access log
(define-read-only (get-access-log (log-id uint))
  (map-get? access-logs { log-id: log-id })
)

;; Get access permission
(define-read-only (get-access-permission (accessor principal) (access-type (string-ascii 9)))
  (map-get? access-permissions { accessor: accessor, access-type: access-type })
)

;; Get daily access counts
(define-read-only (get-daily-access-counts (accessor principal) (date uint))
  (map-get? daily-access-counts { accessor: accessor, date: date })
)

;; Get suspicious activity
(define-read-only (get-suspicious-activity (accessor principal) (timestamp uint))
  (map-get? suspicious-activity { accessor: accessor, timestamp: timestamp })
)

;; Check if accessor has permission
(define-read-only (check-access-permission (accessor principal) (access-type (string-ascii 9)))
  (has-access-permission accessor access-type)
)

;; Get authorized auditors
(define-read-only (get-authorized-auditors)
  (var-get authorized-auditors)
)

;; Get next log ID
(define-read-only (get-next-log-id)
  (var-get next-log-id)
)
