;; db-session-provider.scm
(module db-session-provider
        (
         create-db-session-provider
         )
        
        (import scheme
                (chicken base)
                (chicken condition)
                (chicken string)
                (chicken random)
                (chicken time)
                (chicken format)
                (chicken port)
                srfi-69
                (prefix sqlite3 sqlite3:)
                json
                session-interface)

;; Safe version of sqlite3:first-row that returns #f on exception
(define-syntax sqlite3:safe-first-row
  (syntax-rules ()
    [(_ db query arg ...)
     (condition-case
      (sqlite3:first-row db query arg ...)
      [(exn sqlite3) #f])]))

;; Generate a cryptographically secure session token
(define (generate-token)
  (let* ((timestamp (number->string (current-seconds)))
         (random-part (number->string (pseudo-random-integer 1000000000))))
    (string-append "session-" timestamp "-" random-part)))

;; Create a database-backed session provider
(define (create-db-session-provider db #!key (default-ttl (* 60 60 24)))
  
  ;; Set up the sessions table if it doesn't exist
  (sqlite3:execute db "
    CREATE TABLE IF NOT EXISTS sessions (
      id TEXT PRIMARY KEY,
      user_id TEXT NOT NULL,
      created INTEGER NOT NULL,
      expires INTEGER NOT NULL,
      data TEXT,
      FOREIGN KEY(user_id) REFERENCES users(id)
    );")
  
  ;; Create a new session for a user
  (define (create-session user-id #!optional (ttl default-ttl) (data '()))
    (let* ((token (generate-token))
           (now (current-seconds))
           (expires (+ now ttl))
           (data-json (with-output-to-string
                        (lambda () (json-write (alist->hash-table data))))))
      
      (sqlite3:execute db "
        INSERT INTO sessions (id, user_id, created, expires, data)
        VALUES (?, ?, ?, ?, ?)"
        token user-id now expires data-json)
      
      (make-session token user-id now expires data)))
  
  ;; Validate a session token
  (define (validate-session token)
    (let* ((now (current-seconds))
           (result (sqlite3:safe-first-row db "
                  SELECT id, user_id, created, expires, data
                  FROM sessions 
                  WHERE id = ? AND expires > ?"
                  token now)))
      (if result
          (make-session 
           (list-ref result 0)  ; id
           (list-ref result 1)  ; user_id
           (list-ref result 2)  ; created
           (list-ref result 3)  ; expires
           (with-input-from-string (list-ref result 4)
             (lambda () (vector->list (json-read)))))
          #f)))
  
  ;; Invalidate (delete) a session
  (define (invalidate-session token)
    (sqlite3:execute db "
          DELETE FROM sessions
          WHERE id = ?"
          token))
  
  ;; Refresh a session (extend its expiration time)
  (define (refresh-session token #!optional (ttl default-ttl))
    (let ((now (current-seconds))
          (new-expires (+ (current-seconds) ttl)))
      
      (sqlite3:execute db "
        UPDATE sessions
        SET expires = ?
        WHERE id = ? AND expires > ?"
        new-expires token now)
      
      (validate-session token)))
  
  ;; Cleanup expired sessions
  (define (cleanup-sessions)
    (let ((now (current-seconds)))
      (sqlite3:execute db "
        DELETE FROM sessions
        WHERE expires <= ?"
        now)))
  
  ;; Return the session provider
  (make-session-provider create-session validate-session
                        invalidate-session refresh-session
                        cleanup-sessions))
)
