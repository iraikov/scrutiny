;;; tests/test-cli-fixes.scm
;;;
;;; Regression tests for two scrutiny-cli.scm bugs found while
;;; verifying README tutorial steps:
;;;
;;;   1. `login` printed a blank username ("Logged in as: ") because
;;;      api:login's result never included a `username` key -- fixed
;;;      in scrutiny-api.scm by mirroring api:session-status's
;;;      existing pattern of looking the username up and appending it.
;;;
;;;   2. `register-admin`'s bootstrap path (fresh database, no
;;;      existing admin token -- the only way to create the very
;;;      first admin) created a user with the default "user" role
;;;      instead of "admin", despite printing "Admin user created" --
;;;      fixed in scrutiny-cli.scm's cmd-register-admin by making the
;;;      role-assignment call unconditional instead of gated on
;;;      `(when token ...)`.
;;;
;;; scrutiny-cli.scm is compiled as a (program ...), not an
;;; (extension ...), so it has no .import.scm and cannot be imported
;;; like scrutiny-api/scrutiny-lib elsewhere in this test suite --
;;; these bugs can only be caught by actually driving the compiled
;;; `scrutiny` binary as a subprocess.
;;;
;;; Uses shell input/output redirection (via `system`) rather than
;;; (chicken process)'s bidirectional pipes: cmd-login/cmd-register-admin
;;; go through prompt-password, which uses the C getpass() FFI and
;;; does not reliably read from a (chicken process) pipe the way it
;;; does from a real redirected-stdin file descriptor.
;;;
;;; Run as an isolated csi subprocess from tests/run.scm, with its own
;;; scratch directory and HOME (so ~/.scrutiny-session and scrutiny.db
;;; never touch the real ones), following the same isolation
;;; precedent as tests/test-rest-api.scm and tests/test-web-ui.scm.

(import scheme
        (chicken base)
        (chicken process)
        (chicken process-context)
        (chicken io)
        (chicken file)
        (chicken pathname)
        (chicken format)
        (chicken time)
        (chicken string)
        srfi-13
        test)

(define project-dir (current-directory))
(define cli-binary (make-pathname project-dir "scrutiny"))
(define scratch-dir (format "/tmp/scrutiny-cli-fix-test-~A" (current-seconds)))
(define scratch-home (make-pathname scratch-dir "home"))
(define call-counter 0)

(create-directory scratch-dir #t)
(create-directory scratch-home #t)

;; Run one CLI command with the given lines fed to its stdin (in
;; order, one per prompt), inside the scratch dir/home, and return its
;; full stdout+stderr as a string.
(define (run-cli command input-lines)
  (set! call-counter (+ call-counter 1))
  (let ((input-file (format "~A/in-~A.txt" scratch-dir call-counter))
        (output-file (format "~A/out-~A.txt" scratch-dir call-counter)))
    (call-with-output-file input-file
      (lambda (p) (for-each (lambda (line) (display line p) (newline p)) input-lines)))
    (system (format "cd ~A && env HOME=~A ~A ~A < ~A > ~A 2>&1"
                     scratch-dir scratch-home cli-binary command input-file output-file))
    (call-with-input-file output-file (lambda (p) (read-string #f p)))))

(test-begin "scrutiny-cli fixes")

;; Bootstrap the very first admin on a completely fresh database --
;; exactly the "register-admin on an empty users table" branch that
;; used to skip role assignment.
(run-cli "register-admin" (list "cliadmin" "cliadmin@example.com" "cliadminpass123"))

;; Fix 1: login should show the actual username, not a blank.
(let ((out (run-cli "login" (list "cliadmin" "cliadminpass123"))))
  (test-assert "login shows the logged-in username, not a blank"
    (substring-index "Logged in as: cliadmin" out)))

;; Fix 2: the bootstrap-created user should actually have the "admin"
;; role. `roles` requires manage_users, which a plain "user"-role
;; account does not have, so this fails with "permission-denied"
;; unless the bootstrap path really granted admin.
(let ((out (run-cli "roles" '())))
  (test-assert "roles command succeeds for the bootstrap admin (has manage_users)"
    (not (substring-index "permission-denied" out)))
  (test-assert "roles listing includes the admin role"
    (substring-index "admin" out)))

(run-cli "logout" '())

(test-end "scrutiny-cli fixes")

(delete-directory scratch-dir #t)

(test-exit)
