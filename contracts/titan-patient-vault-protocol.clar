;; titan-patient-metadata-framework

;; Core vault data structure
(define-map vault-documentation-archive
  { vault-increment-id: uint }
  {
    patient-reference-code: (string-ascii 64),
    responsible-practitioner: principal,
    payload-size-bytes: uint,
    blockchain-timestamp: uint,
    medical-annotation: (string-ascii 128),
    metadata-taxonomy: (list 10 (string-ascii 32)),
    priority-level-code: uint,
    integrity-checksum: uint
  }
)

;; Practitioner certification registry
(define-map practitioner-license-vault
  { practitioner-address: principal }
  {
    license-status-active: bool,
    practice-domain-codes: (list 5 (string-ascii 16)),
    issuing-authority: principal,
    expiration-block-number: uint
  }
)

;; Access control mapping
(define-map permission-control-matrix
  { vault-increment-id: uint, requesting-principal: principal }
  { 
    grant-status: bool,
    authorization-level: uint,
    expiry-block-height: uint
  }
)

;; Transaction audit trail
(define-map blockchain-activity-ledger
  { ledger-entry-index: uint }
  {
    affected-vault-id: uint,
    operation-type-label: (string-ascii 32),
    executing-principal: principal,
    execution-block-height: uint,
    operation-success-flag: bool
  }
)

;; Operational failure codes
(define-constant FAIL_ADMIN_RESTRICTED (err u400))
(define-constant FAIL_RECORD_ABSENT (err u401))
(define-constant FAIL_DUPLICATE_DETECTED (err u402))
(define-constant FAIL_LENGTH_CONSTRAINT (err u403))
(define-constant FAIL_VALUE_BOUNDARY (err u404))
(define-constant FAIL_CREDENTIAL_INVALID (err u405))
(define-constant FAIL_PRACTITIONER_INACTIVE (err u406))
(define-constant FAIL_TAXONOMY_ERROR (err u407))


;; Protocol administration identifiers
(define-constant PROTOCOL_ADMIN contract-caller)
(define-constant TRANSACTION_ORIGINATOR tx-sender)

(define-constant FAIL_ACCESS_VIOLATION (err u408))
(define-constant FAIL_PROCESS_HALTED (err u409))

;; Protocol state counters
(define-data-var vault-increment-counter uint u0)
(define-data-var protocol-active-state bool true)
(define-data-var system-freeze-toggle bool false)


;; Taxonomy element validation helper
(define-private (validate-taxonomy-element (element-value (string-ascii 32)))
  (and 
    (>= (len element-value) u1)
    (<= (len element-value) u32)
    (not (is-eq element-value ""))
  )
)

;; Priority level bounds checker
(define-private (validate-priority-range (priority-input uint))
  (and (>= priority-input u1) (<= priority-input u5))
)

;; Checksum generator for integrity
(define-private (generate-integrity-checksum (reference-code (string-ascii 64)) (size-value uint))
  (+ (len reference-code) size-value)
)

;; Time-based access verification
(define-private (verify-time-bound-access (vault-increment-id uint) (requesting-principal principal))
  (let
    (
      (permission-entry (map-get? permission-control-matrix 
        { vault-increment-id: vault-increment-id, requesting-principal: requesting-principal }))
    )
    (match permission-entry
      access-data
        (and 
          (get grant-status access-data)
          (> (get expiry-block-height access-data) block-height)
        )
      false
    )
  )
)

;; Taxonomy list fold validator
(define-private (taxonomy-fold-validator (taxonomy-item (string-ascii 32)) (accumulator-state bool))
  (and accumulator-state (validate-taxonomy-element taxonomy-item))
)

;; Vault metrics calculator
(define-private (calculate-vault-size (vault-increment-id uint))
  (let
    (
      (vault-data (map-get? vault-documentation-archive { vault-increment-id: vault-increment-id }))
    )
    (match vault-data
      archive-entry (get payload-size-bytes archive-entry)
      u0
    )
  )
)

;; Vault record existence checker
(define-private (vault-record-exists (vault-increment-id uint))
  (begin
    (asserts! (> vault-increment-id u0) false)
    (is-some (map-get? vault-documentation-archive { vault-increment-id: vault-increment-id }))
  )
)

;; Practitioner authorization verifier
(define-private (verify-practitioner-rights (vault-increment-id uint) (practitioner-address principal))
  (let
    (
      (vault-data (map-get? vault-documentation-archive { vault-increment-id: vault-increment-id }))
    )
    (match vault-data
      archive-entry 
        (and 
          (is-eq (get responsible-practitioner archive-entry) practitioner-address)
          (is-some (map-get? practitioner-license-vault { practitioner-address: practitioner-address }))
        )
      false
    )
  )
)

;; Public endpoint for documentation registration
(define-public (register-vault-documentation 
  (patient-reference-code (string-ascii 64))
  (medical-annotation (string-ascii 128))
  (metadata-taxonomy (list 10 (string-ascii 32)))
  (priority-level-code uint))
  (let
    (
      (incremented-vault-id (+ (var-get vault-increment-counter) u1))
      (current-block-height block-height)
      (combined-payload-size (+ (len patient-reference-code) (len medical-annotation)))
      (practitioner-credentials (map-get? practitioner-license-vault { practitioner-address: tx-sender }))
    )
    ;; Protocol state guards
    (asserts! (var-get protocol-active-state) FAIL_PROCESS_HALTED)
    (asserts! (not (var-get system-freeze-toggle)) FAIL_ADMIN_RESTRICTED)
    (asserts! (is-some practitioner-credentials) FAIL_PRACTITIONER_INACTIVE)

    ;; Patient reference validation
    (asserts! (and (>= (len patient-reference-code) u3) (<= (len patient-reference-code) u64)) FAIL_LENGTH_CONSTRAINT)
    (asserts! (not (is-eq patient-reference-code "")) FAIL_LENGTH_CONSTRAINT)

    ;; Medical annotation validation
    (asserts! (and (>= (len medical-annotation) u5) (<= (len medical-annotation) u128)) FAIL_LENGTH_CONSTRAINT)
    (asserts! (not (is-eq medical-annotation "")) FAIL_LENGTH_CONSTRAINT)

    ;; Taxonomy validation
    (asserts! (> (len metadata-taxonomy) u0) FAIL_TAXONOMY_ERROR)
    (asserts! (fold taxonomy-fold-validator metadata-taxonomy true) FAIL_TAXONOMY_ERROR)

    ;; Priority validation
    (asserts! (validate-priority-range priority-level-code) FAIL_VALUE_BOUNDARY)

    ;; Size boundary enforcement
    (asserts! (<= combined-payload-size u1000) FAIL_VALUE_BOUNDARY)

    ;; Audit trail creation
    (map-insert blockchain-activity-ledger
      { ledger-entry-index: incremented-vault-id }
      {
        affected-vault-id: incremented-vault-id,
        operation-type-label: "RECORD_CREATION",
        executing-principal: tx-sender,
        execution-block-height: current-block-height,
        operation-success-flag: true
      }
    )

    ;; Counter increment
    (var-set vault-increment-counter incremented-vault-id)

    ;; Success response
    (ok incremented-vault-id)
  )
)

;; Public endpoint for critical access override
(define-public (initiate-critical-override 
  (vault-increment-id uint) 
  (emergency-practitioner-address principal)
  (justification-narrative (string-ascii 64))
  (grant-duration-blocks uint))
  (let
    (
      (vault-archive-entry (unwrap! (map-get? vault-documentation-archive { vault-increment-id: vault-increment-id }) FAIL_RECORD_ABSENT))
      (emergency-credentials (unwrap! (map-get? practitioner-license-vault { practitioner-address: emergency-practitioner-address }) FAIL_PRACTITIONER_INACTIVE))
      (block-height-now block-height)
      (calculated-expiry-block (+ block-height grant-duration-blocks))
      (audit-sequence-id (+ vault-increment-id u3000000))
      (initial-custodian (get responsible-practitioner vault-archive-entry))
    )
    ;; Protocol availability validation
    (asserts! (var-get protocol-active-state) FAIL_PROCESS_HALTED)
    (asserts! (not (var-get system-freeze-toggle)) FAIL_ADMIN_RESTRICTED)

    ;; Vault existence check
    (asserts! (vault-record-exists vault-increment-id) FAIL_RECORD_ABSENT)

    ;; Emergency credentials verification
    (asserts! (get license-status-active emergency-credentials) FAIL_PRACTITIONER_INACTIVE)
    (asserts! (> (get expiration-block-number emergency-credentials) block-height) FAIL_PRACTITIONER_INACTIVE)

    ;; Justification validation
    (asserts! (and (>= (len justification-narrative) u10) (<= (len justification-narrative) u64)) FAIL_LENGTH_CONSTRAINT)
    (asserts! (not (is-eq justification-narrative "")) FAIL_LENGTH_CONSTRAINT)

    ;; Duration boundary check
    (asserts! (and (>= grant-duration-blocks u144) (<= grant-duration-blocks u1440)) FAIL_VALUE_BOUNDARY)

    ;; Self-access prevention
    (asserts! (not (is-eq tx-sender initial-custodian)) FAIL_CREDENTIAL_INVALID)

    ;; Audit logging
    (map-insert blockchain-activity-ledger
      { ledger-entry-index: audit-sequence-id }
      {
        affected-vault-id: vault-increment-id,
        operation-type-label: "EMERGENCY_OVERRIDE",
        executing-principal: tx-sender,
        execution-block-height: block-height-now,
        operation-success-flag: true
      }
    )

    ;; Override confirmation response
    (ok {
      emergency-access-granted: true,
      authorized-medical-authority: emergency-practitioner-address,
      access-expiration-block: calculated-expiry-block,
      original-responsible-authority: initial-custodian,
      emergency-timestamp: block-height-now,
      override-operation-id: audit-sequence-id
    })
  )
)

;; Public endpoint for custodian reassignment
(define-public (transfer-vault-custodianship (vault-increment-id uint) (successor-practitioner-address principal))
  (let
    (
      (current-vault-entry (unwrap! (map-get? vault-documentation-archive { vault-increment-id: vault-increment-id }) FAIL_RECORD_ABSENT))
      (reassignment-block-height block-height)
    )
    ;; Existence and authorization checks
    (asserts! (vault-record-exists vault-increment-id) FAIL_RECORD_ABSENT)
    (asserts! (is-eq (get responsible-practitioner current-vault-entry) tx-sender) FAIL_CREDENTIAL_INVALID)
    (asserts! (var-get protocol-active-state) FAIL_PROCESS_HALTED)

    ;; Vault entry update
    (map-set vault-documentation-archive
      { vault-increment-id: vault-increment-id }
      (merge current-vault-entry { responsible-practitioner: successor-practitioner-address })
    )

    ;; Audit trail logging
    (map-insert blockchain-activity-ledger
      { ledger-entry-index: (+ vault-increment-id u1000000) }
      {
        affected-vault-id: vault-increment-id,
        operation-type-label: "CUSTODIANSHIP_TRANSFER",
        executing-principal: tx-sender,
        execution-block-height: reassignment-block-height,
        operation-success-flag: true
      }
    )

    (ok true)
  )
)

