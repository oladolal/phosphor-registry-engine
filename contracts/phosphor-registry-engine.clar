;; phosphor-registry-engine - Light-emission metaphor for illuminated records

;; Error response codes
(define-constant ERR_RECORD_ABSENT (err u401))
(define-constant ERR_RECORD_EXISTS (err u402))
(define-constant ERR_INVALID_LABEL (err u403))
(define-constant ERR_INVALID_METRICS (err u404))
(define-constant ERR_NO_AUTHORITY (err u405))
(define-constant ERR_INVALID_SOURCE (err u406))
(define-constant ERR_RESTRICTED_OP (err u407))
(define-constant ERR_ACCESS_BLOCKED (err u408))
(define-constant ERR_INVALID_TOKEN (err u409))
(define-constant ERR_INVALID_ENTITY (err u410))
(define-constant ERR_ALREADY_MONITORED (err u411))
(define-constant ERR_NOT_MONITORED (err u412))

;; Global sequence tracker for artifact entries
(define-data-var artifact-sequence-index uint u0)


;; Core artifact repository structure
(define-map artifact-vault-registry
  { artifact-id: uint }
  {
    artifact-label: (string-ascii 64),
    custodian-entity: principal,
    mass-value: uint,
    inception-height: uint,
    source-realm: (string-ascii 32),
    metadata-text: (string-ascii 128),
    classification-markers: (list 10 (string-ascii 32))
  }
)

;; Custodian monitoring configurations
(define-map custodian-watch-registry
  { custodian-addr: principal, artifact-id: uint }
  {
    watch-start: uint,
    watch-update: uint
  }
)

;; Authorization matrix for artifact access
(define-map authorization-matrix
  { artifact-id: uint, entity-addr: principal }
  { 
    is-authorized: bool,
    authorizer-entity: principal,
    auth-height: uint
  }
)

;; Primary vault orchestrator identity
(define-constant PRIMARY_ORCHESTRATOR tx-sender)


;; Verify if artifact record exists in registry
(define-private (artifact-exists-check (id uint))
  (is-some (map-get? artifact-vault-registry { artifact-id: id }))
)

;; Confirm entity holds custodian role for artifact
(define-private (is-custodian-check (id uint) (entity principal))
  (match (map-get? artifact-vault-registry { artifact-id: id })
    record (is-eq (get custodian-entity record) entity)
    false
  )
)

;; Validate individual classification marker format
(define-private (marker-format-valid (marker (string-ascii 32)))
  (and 
    (> (len marker) u0)
    (< (len marker) u33)
  )
)

;; Validate complete classification marker set
(define-private (marker-set-valid (markers (list 10 (string-ascii 32))))
  (and
    (> (len markers) u0)
    (<= (len markers) u10)
    (is-eq (len (filter marker-format-valid markers)) (len markers))
  )
)

;; Validate entity principal format
(define-private (entity-valid-check (entity principal))
  (not (is-eq entity 'ST000000000000000000002AMW42H))
)

;; Check if entity has authorization for artifact
(define-private (check-authorization (id uint) (entity principal))
  (match (map-get? authorization-matrix { artifact-id: id, entity-addr: entity })
    auth-record (get is-authorized auth-record)
    false
  )
)

;; Determine if artifact is actively monitored by custodian
(define-private (monitoring-active-check (id uint) (custodian principal))
  (is-some (map-get? custodian-watch-registry { custodian-addr: custodian, artifact-id: id }))
)

;; Retrieve mass value for specified artifact
(define-private (get-artifact-mass (id uint))
  (default-to u0 
    (get mass-value 
      (map-get? artifact-vault-registry { artifact-id: id })
    )
  )
)

;; Initialize new artifact entry in vault registry
(define-public (initialize-artifact-record (label (string-ascii 64)) (mass uint) (source (string-ascii 32)) 
                                         (metadata (string-ascii 128)) (markers (list 10 (string-ascii 32))))
  (let
    (
      (next-id (+ (var-get artifact-sequence-index) u1))
    )
    (asserts! (> (len label) u0) ERR_INVALID_LABEL)
    (asserts! (< (len label) u65) ERR_INVALID_LABEL)
    (asserts! (> mass u0) ERR_INVALID_METRICS)
    (asserts! (< mass u1000000000) ERR_INVALID_METRICS)
    (asserts! (> (len source) u0) ERR_INVALID_SOURCE)
    (asserts! (< (len source) u33) ERR_INVALID_SOURCE)
    (asserts! (> (len metadata) u0) ERR_INVALID_LABEL)
    (asserts! (< (len metadata) u129) ERR_INVALID_LABEL)
    (asserts! (marker-set-valid markers) ERR_INVALID_LABEL)

    (map-insert artifact-vault-registry
      { artifact-id: next-id }
      {
        artifact-label: label,
        custodian-entity: tx-sender,
        mass-value: mass,
        inception-height: block-height,
        source-realm: source,
        metadata-text: metadata,
        classification-markers: markers
      }
    )

    (map-insert authorization-matrix
      { artifact-id: next-id, entity-addr: tx-sender }
      { 
        is-authorized: true,
        authorizer-entity: tx-sender,
        auth-height: block-height
      }
    )
    (var-set artifact-sequence-index next-id)
    (ok next-id)
  )
)

;; Remove authorization from specific entity for artifact
(define-public (remove-entity-authorization (id uint) (entity principal))
  (let
    (
      (vault-record (unwrap! (map-get? artifact-vault-registry { artifact-id: id }) ERR_RECORD_ABSENT))
      (auth-record (unwrap! (map-get? authorization-matrix { artifact-id: id, entity-addr: entity }) ERR_NO_AUTHORITY))
    )
    (asserts! (artifact-exists-check id) ERR_RECORD_ABSENT)
    (asserts! (is-custodian-check id tx-sender) ERR_NO_AUTHORITY)
    (asserts! (not (is-eq entity tx-sender)) ERR_INVALID_TOKEN)

    (map-delete authorization-matrix { artifact-id: id, entity-addr: entity })
    (if (monitoring-active-check id entity)
      (map-delete custodian-watch-registry { custodian-addr: entity, artifact-id: id })
      true
    )
    (ok true)
  )
)

;; Query entity authorization status for artifact
(define-read-only (query-authorization-status (id uint) (entity principal))
  (ok (check-authorization id entity))
)

;; Transfer custodian role to different entity
(define-public (reassign-custodian-role (id uint) (successor principal))
  (let
    (
      (vault-record (unwrap! (map-get? artifact-vault-registry { artifact-id: id }) ERR_RECORD_ABSENT))
    )
    (asserts! (artifact-exists-check id) ERR_RECORD_ABSENT)
    (asserts! (is-custodian-check id tx-sender) ERR_NO_AUTHORITY)
    (asserts! (not (is-eq successor tx-sender)) ERR_INVALID_TOKEN)
    (asserts! (entity-valid-check successor) ERR_INVALID_ENTITY)

    (map-set artifact-vault-registry
      { artifact-id: id }
      (merge vault-record { custodian-entity: successor })
    )

    (map-set authorization-matrix
      { artifact-id: id, entity-addr: successor }
      {
        is-authorized: true,
        authorizer-entity: tx-sender,
        auth-height: block-height
      }
    )
    (ok true)
  )
)

;; Update existing artifact record attributes
(define-public (update-artifact-attributes (id uint) (updated-label (string-ascii 64)) (updated-mass uint) 
                                   (updated-source (string-ascii 32)) (updated-metadata (string-ascii 128)) 
                                   (updated-markers (list 10 (string-ascii 32))))
  (let
    (
      (vault-record (unwrap! (map-get? artifact-vault-registry { artifact-id: id }) ERR_RECORD_ABSENT))
    )
    (asserts! (artifact-exists-check id) ERR_RECORD_ABSENT)
    (asserts! (is-eq (get custodian-entity vault-record) tx-sender) ERR_NO_AUTHORITY)
    (asserts! (> (len updated-label) u0) ERR_INVALID_LABEL)
    (asserts! (< (len updated-label) u65) ERR_INVALID_LABEL)
    (asserts! (> updated-mass u0) ERR_INVALID_METRICS)
    (asserts! (< updated-mass u1000000000) ERR_INVALID_METRICS)
    (asserts! (> (len updated-source) u0) ERR_INVALID_SOURCE)
    (asserts! (< (len updated-source) u33) ERR_INVALID_SOURCE)
    (asserts! (> (len updated-metadata) u0) ERR_INVALID_LABEL)
    (asserts! (< (len updated-metadata) u129) ERR_INVALID_LABEL)
    (asserts! (marker-set-valid updated-markers) ERR_INVALID_LABEL)

    (map-set artifact-vault-registry
      { artifact-id: id }
      (merge vault-record { 
        artifact-label: updated-label, 
        mass-value: updated-mass, 
        source-realm: updated-source, 
        metadata-text: updated-metadata, 
        classification-markers: updated-markers 
      })
    )
    (ok true)
  )
)

;; Execute multi-layered security validation protocol
(define-public (execute-security-protocol (id uint) (validation-code uint) (operation-type (string-ascii 32)))
  (let
    (
      (vault-record (unwrap! (map-get? artifact-vault-registry { artifact-id: id }) ERR_RECORD_ABSENT))
      (auth-record (unwrap! (map-get? authorization-matrix { artifact-id: id, entity-addr: tx-sender }) ERR_ACCESS_BLOCKED))
      (computed-hash (+ id block-height (get mass-value vault-record)))
    )
    (asserts! (artifact-exists-check id) ERR_RECORD_ABSENT)
    (asserts! (check-authorization id tx-sender) ERR_ACCESS_BLOCKED)
    (asserts! (> (len operation-type) u0) ERR_INVALID_LABEL)
    (asserts! (< (len operation-type) u33) ERR_INVALID_LABEL)
    (asserts! (> validation-code u0) ERR_INVALID_TOKEN)

    (asserts! (is-eq (mod computed-hash u1000) (mod validation-code u1000)) ERR_INVALID_TOKEN)

    (map-set authorization-matrix
      { artifact-id: id, entity-addr: tx-sender }
      (merge auth-record { auth-height: block-height })
    )

    (ok computed-hash)
  )
)

;; Generate compliance audit trail entry
(define-public (create-audit-entry (id uint) (entry-type (string-ascii 32)) (entry-notes (string-ascii 96)))
  (let
    (
      (vault-record (unwrap! (map-get? artifact-vault-registry { artifact-id: id }) ERR_RECORD_ABSENT))
    )
    (asserts! (artifact-exists-check id) ERR_RECORD_ABSENT)
    (asserts! (check-authorization id tx-sender) ERR_ACCESS_BLOCKED)
    (asserts! (> (len entry-type) u0) ERR_INVALID_LABEL)
    (asserts! (< (len entry-type) u33) ERR_INVALID_LABEL)
    (asserts! (> (len entry-notes) u0) ERR_INVALID_LABEL)
    (asserts! (< (len entry-notes) u97) ERR_INVALID_LABEL)

    (map-set authorization-matrix
      { artifact-id: id, entity-addr: tx-sender }
      { 
        is-authorized: true,
        authorizer-entity: tx-sender,
        auth-height: block-height
      }
    )

    (ok block-height)
  )
)

;; Perform comprehensive artifact integrity validation
(define-public (perform-integrity-check (id uint))
  (let
    (
      (vault-record (unwrap! (map-get? artifact-vault-registry { artifact-id: id }) ERR_RECORD_ABSENT))
      (custodian-auth (map-get? authorization-matrix { artifact-id: id, entity-addr: (get custodian-entity vault-record) }))
    )
    (asserts! (artifact-exists-check id) ERR_RECORD_ABSENT)
    (asserts! (is-custodian-check id tx-sender) ERR_NO_AUTHORITY)

    (asserts! (is-some custodian-auth) ERR_ACCESS_BLOCKED)
    (asserts! (and (> (len (get artifact-label vault-record)) u0) (< (len (get artifact-label vault-record)) u65)) ERR_INVALID_LABEL)
    (asserts! (and (> (get mass-value vault-record) u0) (< (get mass-value vault-record) u1000000000)) ERR_INVALID_METRICS)
    (asserts! (and (> (len (get source-realm vault-record)) u0) (< (len (get source-realm vault-record)) u33)) ERR_INVALID_SOURCE)
    (asserts! (and (> (len (get metadata-text vault-record)) u0) (< (len (get metadata-text vault-record)) u129)) ERR_INVALID_LABEL)
    (asserts! (marker-set-valid (get classification-markers vault-record)) ERR_INVALID_LABEL)

    (ok true)
  )
)

;; Execute critical custodian override with orchestrator authority
(define-public (orchestrator-override-transfer (id uint) (successor principal) (justification (string-ascii 64)))
  (let
    (
      (vault-record (unwrap! (map-get? artifact-vault-registry { artifact-id: id }) ERR_RECORD_ABSENT))
    )
    (asserts! (is-eq tx-sender PRIMARY_ORCHESTRATOR) ERR_NO_AUTHORITY)
    (asserts! (artifact-exists-check id) ERR_RECORD_ABSENT)
    (asserts! (entity-valid-check successor) ERR_INVALID_ENTITY)
    (asserts! (> (len justification) u0) ERR_INVALID_LABEL)
    (asserts! (< (len justification) u65) ERR_INVALID_LABEL)
    (asserts! (not (is-eq successor (get custodian-entity vault-record))) ERR_INVALID_TOKEN)

    (map-set artifact-vault-registry
      { artifact-id: id }
      (merge vault-record { custodian-entity: successor })
    )

    (map-set authorization-matrix
      { artifact-id: id, entity-addr: successor }
      {
        is-authorized: true,
        authorizer-entity: PRIMARY_ORCHESTRATOR,
        auth-height: block-height
      }
    )
    (ok true)
  )
)

