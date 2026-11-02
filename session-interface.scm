;; session-interface.scm
(module session-interface
        (
         ;; Session record
         make-session
         session?
         session-id
         session-user-id
         session-created
         session-expires
         session-data
         
         ;; Session provider interface
         make-session-provider
         session-provider?
         session-provider-create
         session-provider-validate
         session-provider-invalidate
         session-provider-refresh
         session-provider-cleanup
         )
        
        (import scheme
                (scheme base)
                (chicken base)
                (chicken time))

;; Define the session record
(define-record-type session
  (make-session id user-id created expires data)
  session?
  (id session-id)           ; Session token/ID
  (user-id session-user-id) ; User ID this session belongs to
  (created session-created) ; Creation timestamp
  (expires session-expires) ; Expiration timestamp
  (data session-data))      ; Additional session data (alist)

;; Define the session provider interface
(define-record-type session-provider
  (make-session-provider create validate invalidate refresh cleanup)
  session-provider?
  (create session-provider-create)         ; (user-id [ttl] [data]) -> session
  (validate session-provider-validate)     ; (token) -> session or #f
  (invalidate session-provider-invalidate) ; (token) -> boolean
  (refresh session-provider-refresh)       ; (token [ttl]) -> session or #f
  (cleanup session-provider-cleanup))      ; () -> count-of-expired-sessions-removed
)
