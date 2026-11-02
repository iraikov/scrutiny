;;; tests/test-c5-golden.scm -- data written by the CHICKEN 5 build
;;;
;;; tests/fixtures/c5-golden.scm holds values produced by the CHICKEN 5
;;; build of Scrutiny: password hashes, a user's key material, a wrapped
;;; project key, encrypted repository credentials and an attachment.
;;; These tests check that the current build reads each of them back:
;;; passwords verify, keys re-derive and unwrap, credentials decrypt, and
;;; the attachment has the same size and digest.  Non-ASCII inputs are
;;; stored in the fixture as base64 of their UTF-8 bytes.

(import scheme
        (scheme base)
        (chicken base)
        (chicken bytevector)
        (chicken file)
        (chicken format)
        (chicken time)
        (prefix sqlite3 sqlite3:)
        base64
        test
        binary-utils
        scrutiny-lib
        auth-interface
        credentials)

(define golden (with-input-from-file "tests/fixtures/c5-golden.scm" read))
(define (section name) (alist-ref name golden))
(define (field s name) (alist-ref name s))

;; The text whose UTF-8 bytes are base64-encoded in s.
(define (b64-text s) (raw->text (base64-decode s)))

(define test-db-file (format "/tmp/scrutiny-golden-test-~A.db" (current-seconds)))
(ensure-db test-db-file)


(test-begin "password hashes")

(for-each
 (lambda (entry)
   (let ((password (b64-text (field entry 'password-b64)))
         (hash (field entry 'hash)))
     (test-assert (format "the hash of ~S verifies" password)
                  (verify-password password hash))
     (test "a wrong password does not verify" #f
           (verify-password (string-append password "x") hash))))
 (section 'password-hashes))

(let ((password (b64-text (field (cadr (section 'password-hashes)) 'password-b64))))
  (test-assert "a new hash of a non-ASCII password verifies"
               (verify-password password (hash-password password))))

(test-end "password hashes")


(test-begin "user and project keys")

(let* ((keys (section 'user-keys))
       (user-id (field keys 'user-id))
       (password (b64-text (field keys 'password-b64))))
  (sqlite3:execute (get-db) "
    INSERT INTO user_keys (user_id, salt, public_key, created_timestamp)
    VALUES (?, ?, ?, 0)"
    user-id (field keys 'salt) (field keys 'public-key))
  (let ((private-key (get-user-private-key user-id password)))
    (test "the private key re-derives from the password and salt"
          (field keys 'private-key-b64) (base64-encode private-key))
    (let ((project (section 'project-keys)))
      (test "the wrapped project key unwraps"
            (field project 'project-key)
            (decrypt-project-key-for-user (field project 'wrapped-project-key)
                                          private-key))
      (test "wrapping the project key again gives the stored value"
            (field project 'wrapped-project-key)
            (encrypt-project-key-for-user (field project 'project-key) user-id)))))

(test-end "user and project keys")


(test-begin "repository credentials")

(let* ((creds (section 'credentials))
       (plaintext (b64-text (field creds 'plaintext-b64)))
       (key (field creds 'project-key)))
  (test "credentials encrypted by CHICKEN 5 decrypt" plaintext
        (decrypt-project-credentials (field creds 'encrypted) key))
  (test "credentials encrypted now decrypt" plaintext
        (decrypt-project-credentials (encrypt-project-credentials plaintext key) key)))

(test-end "repository credentials")


(test-begin "attachment")

(let* ((att-fields (section 'attachment))
       (bytes (string->latin1 (base64-decode (field att-fields 'data-b64))))
       (att (bytes->attachment "golden-issue" "all-bytes.bin" #f bytes)))
  (test "the size is the same" (field att-fields 'size) (attachment-size att))
  (test "the digest is the same" (field att-fields 'sha256) (attachment-sha256 att)))

(test-end "attachment")


(when (file-exists? test-db-file)
  (delete-file test-db-file))

(test-exit)
