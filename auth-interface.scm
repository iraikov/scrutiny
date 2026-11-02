;; auth-interface.scm
(module auth-interface
        (
         ;; Core interface
         make-auth-provider
         auth-provider?
         auth-provider-authenticate
         auth-provider-register
         auth-provider-get-user
         auth-provider-check-permission
         auth-provider-check-permission
         auth-provider-request-password-reset
         auth-provider-reset-password-with-token
         
         ;; User record
         make-user
         user?
         user-id
         user-username
         user-email
         user-roles
         user-metadata

         ;; Utility function for password entry
         prompt-password
         hash-password
         verify-password
         generate-reset-token
         random-hex
         )
        
        (import scheme
                (scheme base)
                (chicken base)
                (chicken bytevector)
                (chicken foreign)
                (chicken string)
                (chicken time)
                crypt ; For password hashing
                pbkdf2
                base64
                binary-utils
                )

;; Define the user record
(define-record-type user
  (make-user id username email roles metadata)
  user?
  (id user-id)
  (username user-username)
  (email user-email)
  (roles user-roles)
  (metadata user-metadata))

;; Define the auth provider interface
(define-record-type auth-provider
  (make-auth-provider authenticate register get-user check-permission
                      request-password-reset reset-password-with-token)
  auth-provider?
  (authenticate auth-provider-authenticate)       ; (username password) -> user or #f
  (register auth-provider-register)               ; (username email password [metadata]) -> user
  (get-user auth-provider-get-user)               ; (id-or-username) -> user or #f
  (check-permission auth-provider-check-permission) ; (user permission) -> boolean
  (request-password-reset auth-provider-request-password-reset) ; (username-or-email) -> (token user) or (#f #f)
  (reset-password-with-token auth-provider-reset-password-with-token) ; (token new-password) -> user or #f
  )


(define prompt-password
  (foreign-lambda nonnull-c-string "getpass" nonnull-c-string))

;; The PBKDF2 key of password with salt (a raw string), as a raw string.
;; The password is taken as its UTF-8 bytes, as the CHICKEN 5 build did,
;; so that stored hashes still verify.
(define (password-key password salt)
  (latin1->string (pbkdf2-hmac-sha256 (text->raw password) salt 10000 37)))

;; Helper for hashing passwords
(define (hash-password password)
  (let* ((salt (crypt password))
         (key (password-key password salt)))
    (string-append
     (base64-encode salt)
     "$"
     (base64-encode key))))

(define (verify-password password hash)
  (let* ((parts (string-split hash "$"))
         (salt (base64-decode (car parts)))
         (stored-hash (base64-decode (cadr parts)))
         (computed-hash (password-key password salt)))
    (equal? stored-hash computed-hash)))

;; N bytes from the operating system's entropy source, as 2N lowercase
;; hex digits.  Tokens and identifiers are built from this so that they
;; cannot be predicted from the time or from another process's output.
(define (random-hex n)
  (bytevector->hex (random-bytevector n)))

;; Generate a secure reset token: the time followed by 128 random bits
(define (generate-reset-token)
  (string-append "reset-" (number->string (current-seconds)) "-" (random-hex 16)))

)
