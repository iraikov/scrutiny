
(module credentials
        (
         ;; Database initialisation
         init-credential-db

         ;; User key management
         generate-user-keys
         get-user-private-key

         ;; Project key management
         generate-project-key
         get-project-key

         ;; Credential encryption/decryption
         encrypt-project-credentials
         decrypt-project-credentials

         ;; Per-user project key encryption
         encrypt-project-key-for-user
         decrypt-project-key-for-user

         ;; Access control
         grant-user-access-to-project-credentials
         revoke-user-access-to-project-credentials
         get-user-project-key
         )

        (import scheme
                (scheme base)
                (chicken base)
                (chicken bytevector)
                (chicken bitwise)
                (chicken format)
                (chicken string)
                (chicken time)
                (prefix locked-sqlite3 sqlite3:)
                (openssl random)
                (openssl digest)
                (openssl cipher)
                pbkdf2
                base64
                binary-utils
                scrutiny-lib
                )


;;; Private helpers

;; Keys, salts and digests are raw strings (one character per byte; see
;; binary-utils.scm), which is what base64-encode and pbkdf2 take.

(define *sha256-digest* (digest-by-name "sha256"))

;; The SHA-256 digest of the raw string s, as a raw string.
(define (sha256-string s)
  (latin1->string (bytevector-digest *sha256-digest* (string->latin1 s))))

;; The private key of a user: the PBKDF2 key of password (text) with
;; salt (a raw string), as a raw string.
(define (password-private-key password salt)
  (latin1->string (pbkdf2-hmac-sha256 (text->raw password) salt 10000 32)))

(define *aes-256-gcm* (cipher-by-name "aes-256-gcm"))

;; XOR every byte of `data` with cycling bytes of `keymat` (both raw strings).
(define (xor-bytes data keymat)
  (let* ((n (string-length data))
         (k (string-length keymat))
         (out (make-string n)))
    (do ((i 0 (+ i 1))) ((= i n) out)
      (string-set! out i
        (integer->char
          (bitwise-xor (char->integer (string-ref data i))
                       (char->integer (string-ref keymat (modulo i k)))))))))


;;; Database schema

;; The schema is created and upgraded by the migrations in migrations/
;; (see schema-migrations.scm); this is kept for existing callers.
(define (init-credential-db db)
  db)


;;; User key management

;; Generate a PBKDF2-derived key pair for a user and persist the salt and
;; public key.  Returns the raw private key string.
(define (generate-user-keys user-id password)
  (let* ((salt        (latin1->string (random-bytes 16)))
         (private-key (password-private-key password salt))
         (public-key  (base64-encode (sha256-string private-key))))
    (ensure-db)
    (sqlite3:execute (get-db) "
      INSERT OR REPLACE INTO user_keys
        (user_id, salt, public_key, created_timestamp)
      VALUES (?, ?, ?, ?)"
      user-id (base64-encode salt) public-key (current-seconds))
    private-key))

;; Re-derive a user's private key from their password and the stored salt.
(define (get-user-private-key user-id password)
  (ensure-db)
  (let ((rows (sqlite3:map-row (lambda (val) val) (get-db)
                "SELECT salt FROM user_keys WHERE user_id = ?"
                user-id)))
    (if (null? rows)
        (error 'get-user-private-key
               (format "No key found for user: ~A" user-id))
        (let* ((salt        (base64-decode (car rows)))
               (private-key (password-private-key password salt)))
          private-key))))


;;; Project key generation

;; Generate a fresh 256-bit symmetric project key encoded as base64.
(define (generate-project-key)
  (base64-encode (latin1->string (random-bytes 32))))

;; Read the plaintext project key stored in the projects table.
(define (get-project-key project-id)
  (ensure-db)
  (let ((rows (sqlite3:map-row (lambda (val) val) (get-db)
                "SELECT encryption_key FROM projects WHERE id = ?"
                project-id)))
    (if (null? rows)
        (error 'get-project-key
               (format "No encryption key found for project: ~A" project-id))
        (car rows))))


;;; AES-256-GCM credential encryption

;; Returns "$"-joined base64(iv)$base64(ciphertext)$base64(tag).
;; The openssl cipher API takes and returns bytevectors; credentials
;; (text) are encrypted as their UTF-8 bytes.
(define (encrypt-project-credentials credentials project-key)
  (let* ((key (string->latin1 (base64-decode project-key)))
         (iv  (random-bytes 12)))
    (let-values (((ct tag) (bytevector-encrypt-and-digest *aes-256-gcm*
                                                          (string->utf8 credentials)
                                                          key iv
                                                          tag-length: 16)))
      (string-append (base64-encode (latin1->string iv)) "$"
                     (base64-encode (latin1->string ct)) "$"
                     (base64-encode (latin1->string tag))))))

;; Inverse of `encrypt-project-credentials`.
(define (decrypt-project-credentials encrypted-data project-key)
  (let* ((parts (string-split encrypted-data "$"))
         (bytes (lambda (i) (string->latin1 (base64-decode (list-ref parts i)))))
         (key   (string->latin1 (base64-decode project-key))))
    (utf8->string
     (bytevector-decrypt-and-verify *aes-256-gcm* (bytes 1) (bytes 2) key (bytes 0)))))


;;; Per-user project-key wrapping (XOR with user's public key material)

;; Encrypt `project-key` (base64) for storage in project_key_access.
;; Uses the user's stored public key (= sha256(private-key)) directly as XOR mask.
(define (encrypt-project-key-for-user project-key user-id)
  (ensure-db)
  (let ((rows (sqlite3:map-row (lambda (val) val) (get-db)
                "SELECT public_key FROM user_keys WHERE user_id = ?"
                user-id)))
    (if (null? rows)
        (error 'encrypt-project-key-for-user
               (format "No public key found for user: ~A" user-id))
        (let* ((raw-public (base64-decode (car rows)))
               (key-bytes  (base64-decode project-key))
               (encrypted  (xor-bytes key-bytes raw-public)))
          (base64-encode encrypted)))))

;; Decrypt an encrypted project key using the user's raw private key.
;; `private-key` is the raw string returned by `get-user-private-key`.
(define (decrypt-project-key-for-user encrypted-project-key private-key)
  (let* ((enc-bytes (base64-decode encrypted-project-key))
         (key-hash  (sha256-string private-key))
         (decrypted (xor-bytes enc-bytes key-hash)))
    (base64-encode decrypted)))


;;; Access control

;; Grant `user-id` access to `project-id` credentials.
;; The user must already have a row in user_keys (call generate-user-keys first).
(define (grant-user-access-to-project-credentials project-id user-id)
  (ensure-db)
  (let* ((project-key   (get-project-key project-id))
         (encrypted-key (encrypt-project-key-for-user project-key user-id)))
    (sqlite3:execute (get-db) "
      INSERT OR REPLACE INTO project_key_access
        (project_id, user_id, encrypted_project_key)
      VALUES (?, ?, ?)"
      project-id user-id encrypted-key)))

;; Revoke `user-id`'s access to `project-id` credentials.
(define (revoke-user-access-to-project-credentials project-id user-id)
  (ensure-db)
  (sqlite3:execute (get-db) "
    DELETE FROM project_key_access
    WHERE project_id = ? AND user_id = ?"
    project-id user-id))

;; Decrypt and return the project key for `project-id` using `user-id`'s password.
(define (get-user-project-key project-id user-id password)
  (ensure-db)
  (let ((rows (sqlite3:map-row (lambda (val) val) (get-db) "
              SELECT encrypted_project_key
              FROM project_key_access
              WHERE project_id = ? AND user_id = ?"
              project-id user-id)))
    (if (null? rows)
        (error 'get-user-project-key
               (format "User ~A does not have access to project ~A"
                       user-id project-id))
        (let* ((encrypted-key (car rows))
               (private-key   (get-user-private-key user-id password)))
          (decrypt-project-key-for-user encrypted-key private-key)))))

)
