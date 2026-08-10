;; local-auth-provider.scm
(module local-auth-provider
        (
         create-local-auth-provider
         create-role
         create-permission
         assign-permission-to-role
         assign-role-to-user
         get-user-roles
         get-user-permissions
         list-users
         )
        
        (import scheme
                (chicken base)
                (chicken blob)
                (chicken condition)
                (chicken string)
                (chicken random)
                (chicken time)
                (chicken format)
                (chicken port)
                json
                (prefix sqlite3 sqlite3:)
                auth-interface)

(define *db* (make-parameter #f))
(define (get-db) (*db*))

;; Safe version of sqlite3:first-row that returns #f on exception
(define-syntax sqlite3:safe-first-row
  (syntax-rules ()
    [(_ db query arg ...)
     (condition-case
      (sqlite3:first-row db query arg ...)
      [(exn sqlite3) #f])]))

;; Create a role
(define (create-role name description)
  (let ((id (string-append "role-" (number->string (current-seconds))
                           "-" (number->string (pseudo-random-integer 1000000)))))
    (sqlite3:execute (get-db) "
        INSERT INTO roles (id, name, description)
        VALUES (?, ?, ?)"
                     id name description)
    id))

  ;; Create a permission
(define (create-permission name description)
  (let ((id (string-append "perm-" (number->string (current-seconds))
                             "-" (number->string (pseudo-random-integer 1000000)))))
    (sqlite3:execute (get-db) "
        INSERT INTO permissions (id, name, description)
        VALUES (?, ?, ?)"
                     id name description)
    id))

  ;; Assign a permission to a role
(define (assign-permission-to-role role-name permission-name)
  (let ((role-id (sqlite3:safe-first-row (get-db) "SELECT id FROM roles WHERE name = ?" role-name))
        (permission-id (sqlite3:safe-first-row (get-db) "SELECT id FROM permissions WHERE name = ?" permission-name)))
    (if (and role-id permission-id)
        (begin
          (sqlite3:execute (get-db) "
              INSERT OR IGNORE INTO role_permissions (role_id, permission_id)
              VALUES (?, ?)"
              (car role-id) (car permission-id))
          #t)
        #f)))

  ;; Assign a role to a user
(define (assign-role-to-user user-id role-name)
  (let ((role-id (sqlite3:safe-first-row (get-db) "SELECT id FROM roles WHERE name = ?" role-name)))
    (if role-id
        (begin
          (sqlite3:execute (get-db) "
              INSERT OR IGNORE INTO user_roles (user_id, role_id)
              VALUES (?, ?)"
              user-id (car role-id))
          #t)
        #f)))

  ;; Get all roles for a user
(define (get-user-roles user-id)
  (sqlite3:map-row
   (lambda (x) x)
   (get-db) "
     SELECT r.name
     FROM user_roles ur
     JOIN roles r ON ur.role_id = r.id
     WHERE ur.user_id = ?"
   user-id))

;; Get all permissions for a user
(define (get-user-permissions user-id)
  (sqlite3:map-row
   (lambda (x) x)
   (get-db) "
     SELECT DISTINCT p.name
     FROM user_roles ur
     JOIN role_permissions rp ON ur.role_id = rp.role_id
     JOIN permissions p ON rp.permission_id = p.id
     WHERE ur.user_id = ?"
   user-id))

;; List all registered users
(define (list-users)
  (sqlite3:map-row
   (lambda (id username email) (list id username email))
   (get-db) "SELECT id, username, email FROM users"))


;; Validate a reset token
(define (validate-reset-token token)
  (let* ((now (current-seconds))
         (result (sqlite3:safe-first-row (get-db) "
                SELECT user_id, expires
                FROM password_reset_tokens 
                WHERE token = ? AND expires > ? AND consumed = 0"
                token now)))
    (if result
        (car result)  ; Return user-id
        #f)))

;; Clean up expired tokens
(define (cleanup-reset-tokens)
  (let ((now (current-seconds)))
    (sqlite3:execute (get-db) "
      DELETE FROM password_reset_tokens
      WHERE expires <= ? OR consumed = 1"
                     now)))

(define (check-rate-limit ip-address)
  (let* ((now (current-seconds))
         (hour-ago (- now 3600))
         (attempts (sqlite3:safe-first-row (get-db) "
                   SELECT COUNT(*) FROM reset_attempts 
                   WHERE ip_address = ? AND attempt_time > ?"
                   ip-address hour-ago)))
    (< attempts 5)))  ;; Allow 5 attempts per hour

;; Create a local auth provider that uses the database
(define (create-local-auth-provider db)

  (*db* db)
  
  ;; Set up the users table if it doesn't exist
  (sqlite3:execute (get-db) "
    CREATE TABLE IF NOT EXISTS users (
      id TEXT PRIMARY KEY,
      username TEXT UNIQUE,
      email TEXT UNIQUE,
      password_hash TEXT,
      metadata TEXT
    );")
    
  ;; Set up role-based permission tables
  (sqlite3:execute (get-db) "
    CREATE TABLE IF NOT EXISTS roles (
      id TEXT PRIMARY KEY,
      name TEXT UNIQUE,
      description TEXT
    );")

  (sqlite3:execute (get-db) "
    CREATE TABLE IF NOT EXISTS permissions (
      id TEXT PRIMARY KEY,
      name TEXT UNIQUE,
      description TEXT
    );")

  (sqlite3:execute (get-db) "
    CREATE TABLE IF NOT EXISTS role_permissions (
      role_id TEXT,
      permission_id TEXT,
      PRIMARY KEY (role_id, permission_id),
      FOREIGN KEY(role_id) REFERENCES roles(id),
      FOREIGN KEY(permission_id) REFERENCES permissions(id)
    );")

  (sqlite3:execute (get-db) "
    CREATE TABLE IF NOT EXISTS user_roles (
      user_id TEXT,
      role_id TEXT,
      PRIMARY KEY (user_id, role_id),
      FOREIGN KEY(user_id) REFERENCES users(id),
      FOREIGN KEY(role_id) REFERENCES roles(id)
    );")
  

  ;; Create password reset tokens table
  (sqlite3:execute db "
  CREATE TABLE IF NOT EXISTS password_reset_tokens (
    user_id TEXT NOT NULL,
    token TEXT NOT NULL,
    created INTEGER NOT NULL,
    expires INTEGER NOT NULL,
    consumed BOOLEAN DEFAULT 0,
    PRIMARY KEY (token),
    FOREIGN KEY(user_id) REFERENCES users(id)
  );")
  
  ;; Initialize default roles and permissions
  (define (init-default-roles-and-permissions)
    ;; Create default roles if they don't exist
    (let ((roles (sqlite3:map-row (lambda (x) x) (get-db) "SELECT name FROM roles")))
      (unless (member "admin" roles)
        (create-role "admin" "Administrator with full access"))
      (unless (member "user" roles)
        (create-role "user" "Regular user with limited access")))
    
    ;; Create default permissions if they don't exist
    (let ((permissions (sqlite3:map-row (lambda (x) x) (get-db) "SELECT name FROM permissions")))
      (unless (member "list_issues" permissions)
        (create-permission "list_issues" "List all issues"))
      (unless (member "view_issue" permissions)
        (create-permission "view_issue" "View issue details"))
      (unless (member "create_issue" permissions)
        (create-permission "create_issue" "Create new issues"))
      (unless (member "update_issue" permissions)
        (create-permission "update_issue" "Update existing issues"))
      (unless (member "delete_issue" permissions)
        (create-permission "delete_issue" "Delete issues"))
      (unless (member "comment_issue" permissions)
        (create-permission "comment_issue" "Add comments to issues"))
      (unless (member "manage_users" permissions)
        (create-permission "manage_users" "Manage users, roles and permissions"))
      ;; Create project management permissions
      (unless (member "create_project" permissions)
        (create-permission "create_project" "Create new projects"))
      (unless (member "view_project" permissions)
        (create-permission "view_project" "View project details"))
      (unless (member "manage_projects" permissions)
        (create-permission "manage_projects" "Manage project settings and members"))
      (unless (member "list_projects" permissions)
        (create-permission "list_projects" "List all projects"))

      )
    
    ;; Assign permissions to roles
    (let ((admin-permissions '("list_issues" "view_issue" "create_issue" 
                               "update_issue" "delete_issue" "comment_issue"
                               "manage_users"
                               "create_project" "view_project"
                               "manage_projects" "list_projects"
                               ))
          (user-permissions '("list_issues" "view_issue" "create_issue"
                              "update_issue" "comment_issue"
                              "create_project" "view_project" "list_projects"
                              )))

      ;; Assign admin permissions
      (for-each
       (lambda (perm)
         (assign-permission-to-role "admin" perm))
       admin-permissions)
      
      ;; Assign user permissions
      (for-each
       (lambda (perm)
         (assign-permission-to-role "user" perm))
       user-permissions)))

  ;; Initialize roles and permissions
  (init-default-roles-and-permissions)
  
  ;; Implementation of authentication functions
  (let* ((authenticate
         (lambda (username password)
           (let ((result (sqlite3:safe-first-row (get-db) "
                         SELECT id, username, email, password_hash, metadata
                         FROM users 
                         WHERE username = ?"
                         username)))
             (and result
                  (verify-password password (list-ref result 3))
                  (let ((user-id (list-ref result 0)))
                    (make-user
                     user-id
                     (list-ref result 1)          ; username
                     (list-ref result 2)          ; email
                     (get-user-roles user-id)     ; roles
                     (json->sexp (list-ref result 4))))))))  ; metadata
        
        (register
         (lambda (username email password . metadata-args)
           (let* ((id (string-append "user-" (number->string (current-seconds)) 
                                    "-" (number->string (pseudo-random-integer 1000000))))
                  (password-hash (hash-password password))
                  (metadata (if (null? metadata-args) 
                               "{}" 
                               (sexp->json (car metadata-args)))))
             (sqlite3:execute (get-db) "
               INSERT INTO users (id, username, email, password_hash, metadata)
               VALUES (?, ?, ?, ?, ?)"
               id username email password-hash metadata)
             
             ;; Assign default "user" role
             (assign-role-to-user id "user")

             (make-user id username email 
                       (get-user-roles id) 
                       (json->sexp metadata))

             )))
        
        (get-user
         (lambda (id-or-username)
           (let ((by-id (sqlite3:safe-first-row (get-db) "
                        SELECT id, username, email, metadata
                        FROM users 
                        WHERE id = ?"
                        id-or-username)))
             (if by-id
                 (let ((user-id (list-ref by-id 0)))
                   (make-user
                    user-id
                    (list-ref by-id 1)          ; username
                    (list-ref by-id 2)          ; email
                    (get-user-roles user-id)    ; roles
                    (json->sexp (list-ref by-id 3))))  ; metadata
                 
                 (let ((by-username (sqlite3:safe-first-row (get-db) "
                                   SELECT id, username, email, metadata
                                   FROM users 
                                   WHERE username = ?"
                                   id-or-username)))
                   (and by-username
                        (let ((user-id (list-ref by-username 0)))
                          (make-user
                           user-id
                           (list-ref by-username 1)        ; username
                           (list-ref by-username 2)        ; email
                           (get-user-roles user-id)        ; roles
                           (json->sexp (list-ref by-username 3))))))))))  ; metadata

        ;; Get user by username or email
        (get-user-by-username-or-email
         (lambda (username-or-email)
           (let ((by-username (get-user username-or-email)))
             (if by-username
                 by-username
                 (let ((result (sqlite3:safe-first-row (get-db) "
                      SELECT id FROM users 
                      WHERE email = ?"
                      username-or-email)))
                   (and result (get-user (car result))))))))
        
        (check-permission
         (lambda (user permission)
           (let* ((this-user-id (user-id user))
                  (has-permission
                   (sqlite3:safe-first-row (get-db) "
                   SELECT 1
                   FROM user_roles ur
                   JOIN role_permissions rp ON ur.role_id = rp.role_id
                   JOIN permissions p ON rp.permission_id = p.id
                   WHERE ur.user_id = ? AND p.name = ?"
                   this-user-id permission)))
             (not (not has-permission)))))


        ;; Request a password reset for a user
        (request-password-reset
         (lambda (username-or-email #!key (ttl (* 60 60 24)))
           (let ((user (get-user-by-username-or-email username-or-email)))
             (if user
                 (let* ((user-id (user-id user))
                        (token (generate-reset-token))
                        (now (current-seconds))
                        (expires (+ now ttl)))
                   
                   ;; Store token in database
                   (sqlite3:execute (get-db) "
                    INSERT INTO password_reset_tokens (user_id, token, created, expires)
                    VALUES (?, ?, ?, ?)"
                    user-id token now expires)
          
                   ;; Return token and user information
                   (values token user))
                 (values #f #f)))))

        ;; Reset a user's password using a token
        (reset-password-with-token
         (lambda (token new-password)
           (let ((user-id (validate-reset-token token)))
             (if user-id
                 (let ((password-hash (hash-password new-password)))
                   ;; Update user's password
                   (sqlite3:execute (get-db) "
                    UPDATE users 
                    SET password_hash = ?
                    WHERE id = ?"
                    password-hash user-id)
                   
                   ;; Mark token as consumed
                   (sqlite3:execute (get-db) "
                    UPDATE password_reset_tokens
                    SET consumed = 1
                    WHERE token = ?"
                    token)
          
                   ;; Return the user
                   (get-user user-id))
                 #f))
           ))
        
        )
    
    ;; Return the auth provider
    (make-auth-provider authenticate register get-user check-permission
                        request-password-reset reset-password-with-token)
    ))


;; Helper functions for JSON conversion
(define (json->sexp json-str)
  (with-input-from-string json-str
    (lambda () (json-read))))

(define (sexp->json sexp)
  (with-output-to-string
    (lambda () (json-write sexp))))

)
