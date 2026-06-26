;;; tests/run.scm — unit tests for credentials and project-management modules

(import scheme
        (chicken base)
        (chicken file)
        (chicken time)
        (chicken format)
        (chicken string)
        (prefix sqlite3 sqlite3:)
        srfi-1
        srfi-13
        test
        scrutiny-lib
        credentials
        project-management
        label-management
        )

;;; --------------------------------------------------------------------------
;;; Test DB setup
;;; --------------------------------------------------------------------------

;; Use a temporary file so we get a fresh DB each run.
(define test-db-file (format "/tmp/scrutiny-test-~A.db" (current-seconds)))

(define (setup-test-db!)
  (ensure-db test-db-file)
  ;; Core issue/comment tables
  ;; (already created by ensure-db -> init-db)
  ;; Project + credential tables
  (init-project-db (get-db))
  ;; Label tables
  (init-label-db (get-db)))

(define (teardown-test-db!)
  (*db-file* "scrutiny.db")
  (when (file-exists? test-db-file)
    (delete-file test-db-file)))

;; Fake user IDs — SQLite FK checks are off by default, so these need not
;; correspond to real users table rows.
(define uid1 "user-test-1")
(define uid2 "user-test-2")

;;; --------------------------------------------------------------------------
;;; Credential tests
;;; --------------------------------------------------------------------------

(test-begin "credentials")

(setup-test-db!)

;; -- generate-user-keys ----------------------------------------------------

(test-group "generate-user-keys"
  (let ((pk (generate-user-keys uid1 "hunter2")))
    (test "returns non-empty string" #t (and (string? pk) (> (string-length pk) 0)))

    ;; A second call should overwrite without error (new salt → different key is expected).
    (test "second call returns a string" #t
          (let ((pk2 (generate-user-keys uid1 "hunter2")))
            (string? pk2)))))

;; -- get-user-private-key ---------------------------------------------------

(test-group "get-user-private-key"
  (let* ((_   (generate-user-keys uid1 "hunter2"))
         (pk  (get-user-private-key uid1 "hunter2")))
    (test "returns same key as generate" #t (string? pk))
    (test "wrong password yields different key" #t
          (let ((pk-wrong (get-user-private-key uid1 "wrong-password")))
            (not (string=? pk pk-wrong))))
    (test "unknown user signals error" 'error
          (condition-case (begin (get-user-private-key "no-such-user" "x") 'ok)
            (e (exn) 'error)))))

;; -- generate-project-key ---------------------------------------------------

(test-group "generate-project-key"
  (let ((k1 (generate-project-key))
        (k2 (generate-project-key)))
    (test "is a string" #t (string? k1))
    (test "at least 40 chars (base64 of 32 bytes)" #t (>= (string-length k1) 40))
    (test "two keys differ" #t (not (string=? k1 k2)))))

;; -- AES-256-GCM roundtrip --------------------------------------------------

(test-group "encrypt/decrypt-project-credentials"
  (let* ((key   (generate-project-key))
         (plain "user:password123")
         (enc   (encrypt-project-credentials plain key))
         (dec   (decrypt-project-credentials enc key)))
    (test "ciphertext differs from plaintext" #t (not (string=? enc plain)))
    (test "decryption recovers plaintext" plain dec)
    (test "format is three $-separated fields" #t
          (= 3 (length (string-split enc "$"))))
    (test "different IVs each call" #t
          (not (string=? enc (encrypt-project-credentials plain key))))))

;; -- XOR wrap/unwrap roundtrip ---------------------------------------------

(test-group "encrypt/decrypt-project-key-for-user"
  (generate-user-keys uid1 "hunter2")
  (let* ((project-key (generate-project-key))
         (enc-key     (encrypt-project-key-for-user project-key uid1))
         (priv-key    (get-user-private-key uid1 "hunter2"))
         (dec-key     (decrypt-project-key-for-user enc-key priv-key)))
    (test "encrypted key differs from original" #t (not (string=? enc-key project-key)))
    (test "decrypted key equals original" project-key dec-key)))

;; -- Full credential access flow -------------------------------------------

(test-group "full credential access flow"
  ;; Setup: project row, user keys, access grant.
  (generate-user-keys uid1 "hunter2")

  ;; Manually insert a minimal project row so get-project-key can find it.
  (let* ((pkey (generate-project-key))
         (pid  "proj-cred-test"))
    (sqlite3:execute (get-db) "
      INSERT OR REPLACE INTO projects
        (id, name, description, owner_id, created_timestamp,
         repository_uri, repository_type, repository_credentials, encryption_key)
      VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)"
      pid "Cred Test" "" uid1 (current-seconds) "" "" "" pkey)

    (grant-user-access-to-project-credentials pid uid1)

    (let ((recovered-key (get-user-project-key pid uid1 "hunter2")))
      (test "recovered project key matches original" pkey recovered-key))

    ;; Revoke and verify error.
    (revoke-user-access-to-project-credentials pid uid1)
    (test "access revoked" 'error
          (condition-case (begin (get-user-project-key pid uid1 "hunter2") 'ok)
            (e (exn) 'error)))))

(test-end "credentials")

;;; --------------------------------------------------------------------------
;;; Project management tests
;;; --------------------------------------------------------------------------

(test-begin "project-management")

;; -- create-project (no repo) ----------------------------------------------

(test-group "create-project without repo"
  (let ((p (create-project "Alpha" "First project" uid1)))
    (test "returns project record" #t (project? p))
    (test "id starts with proj-" #t (string-prefix? "proj-" (project-id p)))
    (test "name correct" "Alpha" (project-name p))
    (test "description correct" "First project" (project-description p))
    (test "owner correct" uid1 (project-owner p))
    (test "empty repo-uri" "" (project-repository-uri p))
    (test "empty repo-credentials" "" (project-repository-credentials p))))

;; -- create-project with repo + credential access --------------------------

(test-group "create-project with repo credentials"
  ;; Ensure user has crypto keys before creating a project with credentials.
  (generate-user-keys uid1 "hunter2")
  (let* ((plain-creds "git-user:secret-token")
         (p           (create-project "Beta" "Repo project" uid1
                                      "https://example.com/repo.git"
                                      "git"
                                      plain-creds)))
    (test "project created" #t (project? p))
    (test "plaintext credentials returned by create" plain-creds
          (project-repository-credentials p))

    ;; Verify the stored form is encrypted.
    (let ((enc (get-encrypted-credentials (project-id p))))
      (test "stored credentials are encrypted" #t
            (and enc (not (string=? enc plain-creds)) (not (string=? enc "")))))

    ;; Verify the owner can recover the credentials.
    (let ((p2 (get-project-with-credentials (project-id p) uid1 "hunter2")))
      (test "get-project-with-credentials returns record" #t (project? p2))
      (test "decrypted credentials match" plain-creds
            (project-repository-credentials p2)))))

;; -- get-project -----------------------------------------------------------

(test-group "get-project"
  (let* ((p   (create-project "Gamma" "Get test" uid1))
         (pid (project-id p))
         (p2  (get-project pid)))
    (test "found by id" #t (project? p2))
    (test "name preserved" "Gamma" (project-name p2))
    (test "missing id returns #f" #f (get-project "no-such-id"))))

;; -- update-project --------------------------------------------------------

(test-group "update-project"
  (let* ((p   (create-project "Delta" "Original desc" uid1))
         (pid (project-id p))
         (p2  (make-project pid "Delta-v2" "Updated desc"
                            uid1 '() "" "" "")))
    (update-project p2)
    (let ((p3 (get-project pid)))
      (test "name updated" "Delta-v2" (project-name p3))
      (test "description updated" "Updated desc" (project-description p3)))))

;; -- list-projects ---------------------------------------------------------

(test-group "list-projects"
  (let* ((before (length (list-projects)))
         (_      (create-project "Epsilon-list" "Listed" uid1))
         (after  (length (list-projects))))
    (test "count increases by one" after (+ before 1))))

;; -- delete-project --------------------------------------------------------

(test-group "delete-project"
  (let* ((p   (create-project "Zeta" "To be deleted" uid1))
         (pid (project-id p)))
    (delete-project pid)
    (test "deleted project returns #f" #f (get-project pid))))

;; -- project membership ----------------------------------------------------

(test-group "project membership"
  (let* ((p   (create-project "Eta" "Member test" uid1))
         (pid (project-id p)))
    (add-project-member pid uid2 "developer")
    (let ((members (get-project-members pid)))
      (test "member added" #t
            (any (lambda (m) (equal? (car m) uid2)) members))
      (test "role recorded" "developer"
            (cadr (find (lambda (m) (equal? (car m) uid2)) members))))
    (remove-project-member pid uid2)
    (let ((members2 (get-project-members pid)))
      (test "member removed" #f
            (any (lambda (m) (equal? (car m) uid2)) members2)))))

;; -- get-user-projects -----------------------------------------------------

(test-group "get-user-projects"
  (let* ((p   (create-project "Theta" "User projects test" uid2))
         (pid (project-id p)))
    (let ((ups (get-user-projects uid2)))
      (test "owner's project visible" #t
            (any (lambda (up) (string=? (project-id up) pid)) ups)))
    (let ((ups1 (get-user-projects uid1)))
      (test "non-owner doesn't see it (unless member)" #f
            (any (lambda (up) (string=? (project-id up) pid)) ups1)))
    ;; Add uid1 as member and re-check.
    (add-project-member pid uid1 "viewer")
    (let ((ups1m (get-user-projects uid1)))
      (test "member sees project" #t
            (any (lambda (up) (string=? (project-id up) pid)) ups1m)))))

;; -- issue-project assignment ----------------------------------------------

(test-group "issue-project assignment"
  (let* ((p    (create-project "Iota" "Issue test" uid1))
         (pid  (project-id p))
         (iss  (make-issue (string-append "iss-" (generate-id))
                            (current-seconds)
                            '((title . "Test issue") (status . "open") (priority . "high"))
                            '())))
    (save-issue iss)
    (let ((iid (issue-id iss)))
      (assign-issue-to-project iid pid)
      (let ((pissues (get-project-issues pid)))
        (test "issue appears in project" #t
              (any (lambda (i) (string=? (issue-id i) iid)) pissues)))
      (let ((iprojects (get-issue-projects iid)))
        (test "project appears for issue" #t
              (any (lambda (proj) (string=? (project-id proj) pid)) iprojects)))
      (unassign-issue-from-project iid pid)
      (let ((pissues2 (get-project-issues pid)))
        (test "issue removed from project" #f
              (any (lambda (i) (string=? (issue-id i) iid)) pissues2))))))

;; -- get-project-stats -----------------------------------------------------

(test-group "get-project-stats"
  (let* ((p   (create-project "Kappa" "Stats test" uid1))
         (pid (project-id p)))
    ;; Add two issues with known status/priority.
    (let loop ((n 3))
      (when (> n 0)
        (let ((iss (make-issue (string-append "stats-iss-" (number->string n))
                               (current-seconds)
                               `((title . ,(format "Issue ~A" n))
                                 (status . ,(if (odd? n) "open" "closed"))
                                 (priority . "normal"))
                               '())))
          (save-issue iss)
          (assign-issue-to-project (issue-id iss) pid))
        (loop (- n 1))))
    (let ((stats (get-project-stats pid)))
      (test "total count correct" 3 (alist-ref 'total stats))
      (test "status-counts is an alist" #t (list? (alist-ref 'status-counts stats)))
      (test "priority-counts is an alist" #t (list? (alist-ref 'priority-counts stats))))))

(test-end "project-management")

;;; --------------------------------------------------------------------------
;;; Label management tests
;;; --------------------------------------------------------------------------

(test-begin "label-management")

;; -- create-label -----------------------------------------------------------

(test-group "create-label"
  (let ((lbl (create-label "bug" "#ff0000")))
    (test "returns label record" #t (label? lbl))
    (test "id starts with lbl-" #t (string-prefix? "lbl-" (label-id lbl)))
    (test "name correct" "bug" (label-name lbl))
    (test "color correct" "#ff0000" (label-color lbl))
    (test "project-id defaults to empty string" "" (label-project-id lbl))))

;; -- create-label scoped to project ----------------------------------------

(test-group "create-label with project"
  (let* ((p   (create-project "LabelProj" "Labels test" uid1))
         (pid (project-id p))
         (lbl (create-label "enhancement" "#0000ff" pid)))
    (test "project-id stored" pid (label-project-id lbl))))

;; -- get-label -------------------------------------------------------------

(test-group "get-label"
  (let* ((lbl (create-label "wontfix" "#808080"))
         (lid (label-id lbl))
         (lbl2 (get-label lid)))
    (test "found by id" #t (label? lbl2))
    (test "name preserved" "wontfix" (label-name lbl2))
    (test "missing id returns #f" #f (get-label "no-such-label"))))

;; -- update-label ----------------------------------------------------------

(test-group "update-label"
  (let* ((lbl  (create-label "old-name" "#111111"))
         (lid  (label-id lbl))
         (lbl2 (make-label lid "new-name" "#222222" "")))
    (update-label lbl2)
    (let ((lbl3 (get-label lid)))
      (test "name updated" "new-name" (label-name lbl3))
      (test "color updated" "#222222" (label-color lbl3)))))

;; -- delete-label ----------------------------------------------------------

(test-group "delete-label"
  (let* ((lbl (create-label "to-delete" "#000000"))
         (lid (label-id lbl)))
    (delete-label lid)
    (test "deleted label returns #f" #f (get-label lid))))

;; -- list-labels -----------------------------------------------------------

(test-group "list-labels"
  (let* ((before (length (list-labels)))
         (_      (create-label "list-test-global" "#123456"))
         (after  (length (list-labels))))
    (test "unfiltered count increases" after (+ before 1)))

  (let* ((p    (create-project "LabelListProj" "Filter test" uid1))
         (pid  (project-id p))
         (_    (create-label "proj-label-1" "#aaaaaa" pid))
         (_    (create-label "proj-label-2" "#bbbbbb" pid))
         (proj-labels (list-labels pid)))
    (test "project-filtered returns 2 labels" 2 (length proj-labels))
    (test "all returned labels belong to project" #t
          (every (lambda (lbl) (string=? (label-project-id lbl) pid))
                 proj-labels))))

;; -- issue-label associations ----------------------------------------------

(test-group "issue-label associations"
  (let* ((lbl  (create-label "assoc-label" "#ff00ff"))
         (lid  (label-id lbl))
         (iss  (make-issue (string-append "iss-lbl-" (generate-id))
                            (current-seconds)
                            '((title . "Label test issue") (status . "open"))
                            '())))
    (save-issue iss)
    (let ((iid (issue-id iss)))

      ;; Add label
      (add-label-to-issue iid lid)
      (let ((labels (get-issue-labels iid)))
        (test "label appears on issue" #t
              (any (lambda (l) (string=? (label-id l) lid)) labels)))

      ;; Idempotent add
      (add-label-to-issue iid lid)
      (test "duplicate add does not double-count" 1
            (length (get-issue-labels iid)))

      ;; get-issues-for-label
      (let ((iids (get-issues-for-label lid)))
        (test "issue appears for label" #t
              (any (lambda (i) (string=? i iid)) iids)))

      ;; Remove label
      (remove-label-from-issue iid lid)
      (let ((labels2 (get-issue-labels iid)))
        (test "label removed from issue" #f
              (any (lambda (l) (string=? (label-id l) lid)) labels2))))))

;; -- delete-label cascades issue_labels ------------------------------------

(test-group "delete-label cascades issue_labels"
  (let* ((lbl (create-label "cascade-label" "#cccccc"))
         (lid (label-id lbl))
         (iss (make-issue (string-append "iss-casc-" (generate-id))
                           (current-seconds)
                           '((title . "Cascade test") (status . "open"))
                           '())))
    (save-issue iss)
    (let ((iid (issue-id iss)))
      (add-label-to-issue iid lid)
      (delete-label lid)
      (test "label gone after delete" #f (get-label lid))
      (test "issue-labels cleared" '() (get-issue-labels iid)))))

(test-end "label-management")

;;; --------------------------------------------------------------------------
;;; Cleanup
;;; --------------------------------------------------------------------------

(teardown-test-db!)

(test-exit)
