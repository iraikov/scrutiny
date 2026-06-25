
;; Issue tracker library.
;;
;; Copyright 2025 Ivan Raikov.
;;
;; This program is free software: you can redistribute it and/or
;; modify it under the terms of the Lesser GNU General Public License as
;; published by the Free Software Foundation, either version 3 of the
;; License, or (at your option) any later version.
;;
;; This program is distributed in the hope that it will be useful, but
;; WITHOUT ANY WARRANTY; without even the implied warranty of
;; MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the GNU
;; General Public License for more details.
;;
;; A full copy of the GPL license can be found at

;; <http://www.gnu.org/licenses/>.
;;


(module scrutiny-lib
	
        (
         ;; Database initialization
         init-db ensure-db get-db *db-file*
         
         ;; Data conversion helpers
         json->fields fields->json
         json->attachments attachments->json
         
         ;; Issue CRUD operations
         save-issue get-issue delete-issue list-issues
         
         ;; Comment operations
         save-comment get-comments-for-issue get-replies-for-comment
         
         ;; Base types
         instance-config? make-instance-config 
         instance-config-name instance-config-home-path instance-config-field-defs
         
         issue? make-issue
         issue-id issue-timestamp issue-fields issue-comments
         
         comment? make-comment
         comment-id comment-author comment-timestamp comment-body comment-replies
         comment-attachments

         field-def? make-field-def
         field-def-name field-def-default field-def-type field-def-predicate field-def-filter
         
         field-type? field-type
         FieldText FieldSelect FieldMultiSelect FieldFile

         generate-id

         ;; Authentication
         set-auth-provider! current-auth-provider
         register-user authenticate-user get-user check-permission
         with-authenticated-user

         ;; Session management
         set-session-provider! current-session-provider
         create-session validate-session invalidate-session refresh-session
         login-user with-session with-user-session
         
         )


        
        (import scheme (chicken base) (chicken string) (chicken format)
                (chicken time) (chicken port) (chicken random)
                datatype json
                (prefix (only srfi-1 fold any) list.)
                srfi-69
                (prefix sqlite3 sqlite3:)
                auth-interface
                session-interface
                )


(define-record-type instance-config
  (make-instance-config name home-path field-defs )
  instance-config?
  (name        instance-config-name) 
  (home-path   instance-config-home-path) 
  (field-defs  instance-config-field-defs) 
  )


(define-record-type issue
  (make-issue id timestamp fields comments)
  issue?
  (id          issue-id) 
  (timestamp   issue-timestamp) 
  (fields      issue-fields) 
  (comments    issue-comments) 
  )


(define-record-type comment
  (make-comment id author timestamp body replies attachments)
  comment?
  (id          comment-id) 
  (author      comment-author) 
  (timestamp   comment-timestamp) 
  (body        comment-body) 
  (replies     comment-replies) 
  (attachments comment-attachments) 
  )


(define-record-type field-def
  (make-field-def name default type predicate filter)
  field-def?
  (name        field-def-name) 
  (default     field-def-default) 
  (type        field-def-type) 
  (predicate   field-def-predicate) 
  (filter      field-def-filter) 
  )


(define-datatype field-type field-type?
  (FieldText (s string?))
  (FieldSelect (choices pair?))
  (FieldMultiSelect (choices pair?))
  (FieldFile)
  )

(define (generate-id)
  (string-append 
   (number->string (current-seconds)) 
   "-" 
   (number->string (pseudo-random-integer 1000000))))


(define (alist-extend k v lst #!key (cmp eqv?) (extend cons) (initial list))
  (let loop ((lst lst))
    (cond ((null? lst)
           (list (cons k (initial v))))
          ((not (pair? lst))
           (error 'alist-extend "bad argument type" lst))
          (else
           (let ((a (car lst)))
             (cond ((not (pair? a))
                    (error 'alist-extend "bad argument type" a))
                   ((cmp k (car a))
                    (let ((u (cdr a)))
                      (cons (cons k (extend v u)) (cdr lst))))
                   (else
                    (cons a (loop (cdr lst))))))))))



(define (group-by foldf get-key seq  #!key (cmp eqv?))
  (let* ((groups (foldf (lambda (obj ax)
                          (alist-extend (get-key obj) obj ax cmp: cmp))
                        '() seq)))
    groups))

;; Session provider configuration
(define current-session-provider (make-parameter #f))

(define (set-session-provider! provider)
  (unless (session-provider? provider)
    (error 'set-session-provider! "Not a valid session provider"))
  (current-session-provider provider))

;; Session management functions
(define (create-session user-id #!optional ttl data)
  (unless (current-session-provider)
    (error 'create-session "No session provider configured"))
  (if ttl
      (if data
          ((session-provider-create (current-session-provider)) user-id ttl data)
          ((session-provider-create (current-session-provider)) user-id ttl))
      ((session-provider-create (current-session-provider)) user-id)))

(define (validate-session token)
  (unless (current-session-provider)
    (error 'validate-session "No session provider configured"))
  ((session-provider-validate (current-session-provider)) token))

(define (invalidate-session token)
  (unless (current-session-provider)
    (error 'invalidate-session "No session provider configured"))
  ((session-provider-invalidate (current-session-provider)) token))

(define (refresh-session token #!optional ttl)
  (unless (current-session-provider)
    (error 'refresh-session "No session provider configured"))
  (if ttl
      ((session-provider-refresh (current-session-provider)) token ttl)
      ((session-provider-refresh (current-session-provider)) token)))

;; Login function that creates a session
(define (login-user username password #!optional (ttl #f))
  (let ((user (authenticate-user username password)))
    (and user
         (create-session (user-id user) ttl))))

;; Session middleware
(define-syntax with-session
  (syntax-rules ()
    ((_ token body ...)
     (let ((session (validate-session token)))
       (if session
           (begin body ...)
           (error 'with-session "Invalid or expired session"))))))

(define-syntax with-user-session
  (syntax-rules ()
    ((_ token required-permission body ...)
     (let ((session (validate-session token)))
       (if session
           (let ((user (get-user (session-user-id session))))
             (if (and user (check-permission user required-permission))
                 (begin body ...)
                 (error 'with-user-session "Permission denied")))
           (error 'with-user-session "Invalid or expired session"))))))

;; Authentication provider configuration
(define current-auth-provider (make-parameter #f))

(define (set-auth-provider! provider)
  (unless (auth-provider? provider)
    (error 'set-auth-provider! "Not a valid auth provider"))
  (current-auth-provider provider))

;; Authentication utility functions
(define (register-user username email password . metadata)
  (unless (current-auth-provider)
    (error 'register-user "No authentication provider configured"))
  (apply (auth-provider-register (current-auth-provider))
         (list username email password 
               (if (null? metadata) '() (car metadata)))))

(define (authenticate-user username password)
  (unless (current-auth-provider)
    (error 'authenticate-user "No authentication provider configured"))
  ((auth-provider-authenticate (current-auth-provider)) username password))

(define (get-user id-or-username)
  (unless (current-auth-provider)
    (error 'get-user "No authentication provider configured"))
  ((auth-provider-get-user (current-auth-provider)) id-or-username))

(define (check-permission user permission)
  (unless (current-auth-provider)
    (error 'check-permission "No authentication provider configured"))
  ((auth-provider-check-permission (current-auth-provider)) user permission))

;; Authentication middleware for secure operations
(define-syntax with-authenticated-user
  (syntax-rules ()
    ((_ username password required-permission body ...)
     (let ((user (authenticate-user username password)))
       (if (and user (check-permission user required-permission))
           (begin body ...)
           (error 'with-authenticated-user 
                  "Authentication failed or permission denied"))))))

;; Database setup
(define *db-file* (make-parameter "scrutiny.db"))
(define *db* (make-parameter #f))

(define (init-db db-file)
  (let ((db (sqlite3:open-database db-file)))
    (sqlite3:execute db "
      CREATE TABLE IF NOT EXISTS issues (
        id TEXT PRIMARY KEY,
        timestamp INTEGER,
        fields TEXT
      );")
    (sqlite3:execute db "
      CREATE TABLE IF NOT EXISTS comments (
        id TEXT PRIMARY KEY,
        issue_id TEXT,
        parent_id TEXT NULL,
        author TEXT,
        timestamp INTEGER,
        body TEXT,
        attachments TEXT,
        FOREIGN KEY(issue_id) REFERENCES issues(id),
        FOREIGN KEY(parent_id) REFERENCES comments(id)
      );")
    (sqlite3:execute db "
      CREATE TABLE IF NOT EXISTS attachments (
        id TEXT PRIMARY KEY,
        comment_id TEXT,
        filename TEXT,
        content_type TEXT,
        data BLOB,
        FOREIGN KEY(comment_id) REFERENCES comments(id)
      );")
    db))

(define (get-db)
  (*db*))

(define (ensure-db . rest)
  (let-optionals rest ((db-file #f))
     (if db-file (*db-file* db-file))
     (if (not (*db*))
         (*db* (init-db (*db-file*))))
     ))

;; Helper functions for data conversion

(define (json->fields json-str)
  (map (lambda (x)
         `(,(string->symbol (car x)) . ,(cdr x)))
       (vector->list
        (with-input-from-string json-str
          (lambda () (json-read)))))
  )

(define (fields->json fields)
  (with-output-to-string
    (lambda () (json-write (alist->hash-table fields)))))

(define (json->attachments json-str)
  (with-input-from-string json-str
    (lambda () (json-read))))

(define (attachments->json attachments)
  (with-output-to-string
    (lambda () (json-write attachments))))

;; CRUD operations for issues

(define (save-issue issue . rest)
  (let-optionals rest ((db-file #f))
  (ensure-db db-file)
  (let* ((id (issue-id issue))
         (timestamp (issue-timestamp issue))
         (fields (fields->json (issue-fields issue))))
    (sqlite3:execute (*db*) "
      INSERT OR REPLACE INTO issues (id, timestamp, fields)
      VALUES (?, ?, ?)" 
      id timestamp fields)
    
    ;; Save comments
    (for-each (lambda (x) (save-comment x (*db*))) (issue-comments issue))
    
    issue))
  )

(define (get-issue id . rest)
  (let-optionals rest ((db-file #f))
  (ensure-db db-file)
  (let ((result (sqlite3:first-row (*db*) "
                SELECT id, timestamp, fields
                FROM issues 
                WHERE id = ?"
                id)))
    (if result
        (let* ((id (car result))
               (timestamp (cadr result))
               (fields (json->fields (caddr result)))
               (comments (get-comments-for-issue id)))
          (make-issue id timestamp fields comments))
        #f)))
  )

(define (delete-issue id)
  (ensure-db)
  (sqlite3:execute (*db*) "DELETE FROM issues WHERE id = ?" id))

(define (list-issues . rest)
  (let-optionals rest ((db-file #f))
  (ensure-db db-file)
  (sqlite3:map-row
   (lambda row
     (let* ((id (car row))
            (timestamp (cadr row))
            (fields (json->fields (caddr row)))
            (comments (get-comments-for-issue id)))
       (make-issue id timestamp fields comments)))
   (*db*) "SELECT id, timestamp, fields
                 FROM issues
                 ORDER BY timestamp DESC"))
  )

;; Comment related functions

(define (save-comment comment)
  (ensure-db)
  (let* ((id (comment-id comment))
         (author (comment-author comment))
         (timestamp (comment-timestamp comment))
         (body (comment-body comment))
         (attachments (attachments->json (comment-attachments comment)))
         (parent-id (if (null? (comment-replies comment)) 
                      '() 
                      (comment-id (car (comment-replies comment))))))
    (sqlite3:execute (*db*) "
      INSERT OR REPLACE INTO comments 
      (id, issue_id, parent_id, author, timestamp, body, attachments)
      VALUES (?, ?, ?, ?, ?, ?, ?)" 
      id "" parent-id author timestamp body attachments)
    
    ;; Save replies recursively
    (for-each save-comment (comment-replies comment))
    
    comment))

(define (get-comments-for-issue issue-id)
  (ensure-db)
  (sqlite3:map-row
   (lambda (row)
     (let* ((id (car row))
            (author (cadr row))
            (timestamp (caddr row))
            (body (cadddr row))
            (attachments (json->attachments (car (cddddr row))))
            (replies (get-replies-for-comment id)))
       (make-comment id author timestamp body replies attachments)))
   (*db*) "SELECT id, author, timestamp, body, attachments
                 FROM comments
                 WHERE issue_id = ? AND parent_id IS NULL
                 ORDER BY timestamp ASC"
   issue-id))

(define (get-replies-for-comment comment-id)
  (ensure-db)
  (sqlite3:map-row
   (lambda (row)
     (let* ((id (car row))
            (author (cadr row))
            (timestamp (caddr row))
            (body (cadddr row))
            (attachments (json->attachments (car (cddddr row))))
            (replies (get-replies-for-comment id)))
       (make-comment id author timestamp body replies attachments)))
   (*db*) "SELECT id, author, timestamp, body, attachments
                 FROM comments
                 WHERE parent_id = ?
                 ORDER BY timestamp ASC"
                 comment-id))


)
