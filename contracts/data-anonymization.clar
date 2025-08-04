;; Data Anonymization Verification Contract
;; Ensures health data is properly anonymized before research use

;; Error codes
(define-constant ERR-NOT-AUTHORIZED (err u200))
(define-constant ERR-INVALID-METHOD (err u201))
(define-constant ERR-DATASET-NOT-FOUND (err u202))
(define-constant ERR-ALREADY-VERIFIED (err u203))
(define-constant ERR-VERIFICATION-FAILED (err u204))

;; Data structures
(define-map datasets
  { dataset-id: uint }
  {
    name: (string-ascii 100),
    creator: principal,
    creation-date: uint,
    record-count: uint,
    status: (string-ascii 20)
  }
)

(define-map anonymization-records
  { dataset-id: uint }
  {
    method: (string-ascii 12),
    parameters: (string-ascii 200),
    verifier: principal,
    verification-date: uint,
    risk-score: uint,
    verified: bool
  }
)

(define-map verification-history
  { dataset-id: uint, timestamp: uint }
  {
    action: (string-ascii 30),
    verifier: principal,
    method-used: (string-ascii 12),
    risk-assessment: uint,
    notes: (string-ascii 300)
  }
)

;; Data variables
(define-data-var next-dataset-id uint u1)
(define-data-var authorized-verifiers (list 10 principal) (list))
(define-data-var contract-owner principal tx-sender)

;; Valid anonymization methods
(define-constant VALID-METHODS (list "k-anonymity" "l-diversity" "t-closeness" "diff-privacy" "synthetic"))

;; Risk score thresholds
(define-constant LOW-RISK-THRESHOLD u30)
(define-constant MEDIUM-RISK-THRESHOLD u70)
(define-constant HIGH-RISK-THRESHOLD u100)

;; Private functions
(define-private (is-valid-method (method (string-ascii 12)))
  (is-some (index-of VALID-METHODS method))
)

(define-private (is-authorized-verifier (verifier principal))
  (or
    (is-eq verifier (var-get contract-owner))
    (is-some (index-of (var-get authorized-verifiers) verifier))
  )
)

(define-private (calculate-risk-score (method (string-ascii 12)) (record-count uint))
  (let
    (
      (base-score (if (is-eq method "diff-privacy") u10
                   (if (is-eq method "synthetic") u15
                   (if (is-eq method "t-closeness") u25
                   (if (is-eq method "l-diversity") u35
                   u45)))))
      (size-factor (if (> record-count u10000) u0
                   (if (> record-count u1000) u10
                   (if (> record-count u100) u20
                   u30))))
    )
    (+ base-score size-factor)
  )
)

;; Public functions

;; Register a new dataset for anonymization
(define-public (register-dataset (name (string-ascii 100)) (record-count uint))
  (let
    (
      (dataset-id (var-get next-dataset-id))
    )
    (map-set datasets
      { dataset-id: dataset-id }
      {
        name: name,
        creator: tx-sender,
        creation-date: block-height,
        record-count: record-count,
        status: "pending"
      }
    )
    (var-set next-dataset-id (+ dataset-id u1))
    (ok dataset-id)
  )
)

;; Verify anonymization of a dataset
(define-public (verify-anonymization (dataset-id uint) (method (string-ascii 12)) (parameters (string-ascii 200)) (notes (string-ascii 300)))
  (begin
    (asserts! (is-authorized-verifier tx-sender) ERR-NOT-AUTHORIZED)
    (asserts! (is-valid-method method) ERR-INVALID-METHOD)

    (match (map-get? datasets { dataset-id: dataset-id })
      dataset-data
      (let
        (
          (record-count (get record-count dataset-data))
          (risk-score (calculate-risk-score method record-count))
          (is-verified (<= risk-score MEDIUM-RISK-THRESHOLD))
        )
        ;; Record verification history
        (map-set verification-history
          { dataset-id: dataset-id, timestamp: block-height }
          {
            action: "verification-attempt",
            verifier: tx-sender,
            method-used: method,
            risk-assessment: risk-score,
            notes: notes
          }
        )

        ;; Set anonymization record
        (map-set anonymization-records
          { dataset-id: dataset-id }
          {
            method: method,
            parameters: parameters,
            verifier: tx-sender,
            verification-date: block-height,
            risk-score: risk-score,
            verified: is-verified
          }
        )

        ;; Update dataset status
        (map-set datasets
          { dataset-id: dataset-id }
          (merge dataset-data { status: (if is-verified "verified" "rejected") })
        )

        (if is-verified
          (ok risk-score)
          ERR-VERIFICATION-FAILED
        )
      )
      ERR-DATASET-NOT-FOUND
    )
  )
)

;; Add authorized verifier (owner only)
(define-public (add-verifier (verifier principal))
  (begin
    (asserts! (is-eq tx-sender (var-get contract-owner)) ERR-NOT-AUTHORIZED)
    (var-set authorized-verifiers
      (unwrap-panic (as-max-len? (append (var-get authorized-verifiers) verifier) u10))
    )
    (ok true)
  )
)

;; Check if dataset is properly anonymized
(define-read-only (is-anonymized (dataset-id uint))
  (match (map-get? anonymization-records { dataset-id: dataset-id })
    record (get verified record)
    false
  )
)

;; Get dataset information
(define-read-only (get-dataset (dataset-id uint))
  (map-get? datasets { dataset-id: dataset-id })
)

;; Get anonymization record
(define-read-only (get-anonymization-record (dataset-id uint))
  (map-get? anonymization-records { dataset-id: dataset-id })
)

;; Get verification history
(define-read-only (get-verification-history (dataset-id uint) (timestamp uint))
  (map-get? verification-history { dataset-id: dataset-id, timestamp: timestamp })
)

;; Get risk assessment for method and size
(define-read-only (assess-risk (method (string-ascii 12)) (record-count uint))
  (if (is-valid-method method)
    (ok (calculate-risk-score method record-count))
    ERR-INVALID-METHOD
  )
)

;; Get authorized verifiers
(define-read-only (get-authorized-verifiers)
  (var-get authorized-verifiers)
)
