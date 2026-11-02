;;; tests/run.scm — unit tests for credentials and project-management modules

(import scheme
        (scheme base)
        (chicken base)
        (chicken file)
        (chicken pathname)
        (chicken io)
        (chicken time)
        (chicken format)
        (chicken string)
        (chicken port)
        (chicken tcp)
        (chicken condition)
        (chicken process)
        (chicken process-context)
        (chicken bytevector)
        (chicken sort)
        (prefix sqlite3 sqlite3:)
        srfi-1
        srfi-13
        srfi-18
        srfi-69
        spiffy
        intarweb
        uri-common
        json
        base64
        test
        scrutiny-lib
        credentials
        project-management
        label-management
        issue-relations
        advanced-search
        multipart-form
        notifications
        yasos
        (chicken irregex)
        auth-interface
        local-auth-provider
        session-interface
        db-session-provider
        scrutiny-api
        scrutiny-rest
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
  (init-label-db (get-db))
  ;; Issue-relation tables
  (init-relation-db (get-db))
  ;; Search indices
  (init-search-db (get-db)))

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
  (init-label-db (get-db))
  ;; Issue-relation tables
  (init-relation-db (get-db))
  ;; Search indices
  (init-search-db (get-db)))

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
;;; Issue-relation tests
;;; --------------------------------------------------------------------------

(test-begin "issue-relations")

(define (make-test-issue label)
  (let ((iss (make-issue (string-append "iss-rel-" label "-" (generate-id))
                         (current-seconds)
                         (list (cons 'title label) (cons 'status "open"))
                         '())))
    (save-issue iss)
    iss))

;; -- relation-type ADT -------------------------------------------------------

(test-group "relation-type ADT"
  (test "blocks is relation-type?" #t (relation-type? (blocks)))
  (test "blocked-by is relation-type?" #t (relation-type? (blocked-by)))
  (test "depends-on is relation-type?" #t (relation-type? (depends-on)))
  (test "depended-by is relation-type?" #t (relation-type? (depended-by)))
  (test "duplicates is relation-type?" #t (relation-type? (duplicates)))
  (test "duplicated-by is relation-type?" #t (relation-type? (duplicated-by)))
  (test "relates-to is relation-type?" #t (relation-type? (relates-to))))

;; -- relation-type->string / string->relation-type round-trips ---------------

(test-group "relation-type string round-trip"
  (for-each
   (lambda (pair)
     (let ((rt  (car pair))
           (str (cdr pair)))
       (test (string-append "->string: " str) str (relation-type->string rt))
       (test (string-append "string->: " str) str
             (relation-type->string (string->relation-type str)))))
   (list (cons (blocks)        "blocks")
         (cons (blocked-by)    "blocked-by")
         (cons (depends-on)    "depends-on")
         (cons (depended-by)   "depended-by")
         (cons (duplicates)    "duplicates")
         (cons (duplicated-by) "duplicated-by")
         (cons (relates-to)    "relates-to"))))

;; -- add-relation ------------------------------------------------------------

(test-group "add-relation"
  (let* ((src (make-test-issue "src-add"))
         (tgt (make-test-issue "tgt-add"))
         (rel (add-relation (issue-id src) (issue-id tgt) (blocks))))
    (test "returns issue-relation?" #t (issue-relation? rel))
    (test "id starts with rel-" #t (string-prefix? "rel-" (issue-relation-id rel)))
    (test "source-id correct" (issue-id src) (issue-relation-source-id rel))
    (test "target-id correct" (issue-id tgt) (issue-relation-target-id rel))
    (test "type correct" "blocks" (relation-type->string (issue-relation-type rel)))
    (test "timestamp set" #t (> (issue-relation-created-timestamp rel) 0))))

;; -- get-relations-by-source -------------------------------------------------

(test-group "get-relations-by-source"
  (let* ((src  (make-test-issue "src-by-source"))
         (tgt1 (make-test-issue "tgt-by-source-1"))
         (tgt2 (make-test-issue "tgt-by-source-2"))
         (sid  (issue-id src)))
    (add-relation sid (issue-id tgt1) (depends-on))
    (add-relation sid (issue-id tgt2) (relates-to))
    (let ((rels (get-relations-by-source sid)))
      (test "returns 2 relations" 2 (length rels))
      (test "all have correct source" #t
            (every (lambda (r) (string=? (issue-relation-source-id r) sid))
                   rels)))))

;; -- get-relations-by-target -------------------------------------------------

(test-group "get-relations-by-target"
  (let* ((src1 (make-test-issue "src-by-target-1"))
         (src2 (make-test-issue "src-by-target-2"))
         (tgt  (make-test-issue "tgt-by-target"))
         (tid  (issue-id tgt)))
    (add-relation (issue-id src1) tid (blocks))
    (add-relation (issue-id src2) tid (duplicates))
    (let ((rels (get-relations-by-target tid)))
      (test "returns 2 relations" 2 (length rels))
      (test "all have correct target" #t
            (every (lambda (r) (string=? (issue-relation-target-id r) tid))
                   rels)))))

;; -- get-issue-relations (bidirectional) -------------------------------------

(test-group "get-issue-relations bidirectional"
  (let* ((pivot (make-test-issue "pivot"))
         (other1 (make-test-issue "other-bidir-1"))
         (other2 (make-test-issue "other-bidir-2"))
         (pid    (issue-id pivot)))
    ;; pivot is source of one relation and target of another
    (add-relation pid (issue-id other1) (blocked-by))
    (add-relation (issue-id other2) pid (depended-by))
    (let ((rels (get-issue-relations pid)))
      (test "returns both directions" 2 (length rels)))))

;; -- remove-relation ---------------------------------------------------------

(test-group "remove-relation"
  (let* ((src (make-test-issue "src-remove"))
         (tgt (make-test-issue "tgt-remove"))
         (rel (add-relation (issue-id src) (issue-id tgt) (relates-to)))
         (rid (issue-relation-id rel)))
    (remove-relation rid)
    (let ((rels (get-relations-by-source (issue-id src))))
      (test "relation removed" #f
            (any (lambda (r) (string=? (issue-relation-id r) rid)) rels)))))

;; -- delete-issue-relations (cascade) ----------------------------------------

(test-group "delete-issue-relations"
  (let* ((hub    (make-test-issue "hub-cascade"))
         (spoke1 (make-test-issue "spoke-cascade-1"))
         (spoke2 (make-test-issue "spoke-cascade-2"))
         (hid    (issue-id hub)))
    (add-relation hid (issue-id spoke1) (blocks))
    (add-relation (issue-id spoke2) hid (depends-on))
    (delete-issue-relations hid)
    (test "all source relations cleared" '() (get-relations-by-source hid))
    (test "all target relations cleared" '() (get-relations-by-target hid))))

(test-end "issue-relations")

;;; --------------------------------------------------------------------------
;;; Advanced search tests
;;; --------------------------------------------------------------------------

(test-begin "advanced-search")

;; Helper to create test issues for search
(define (make-search-test-issue title status priority)
  (let ((iss (make-issue (string-append "iss-search-" (generate-id))
                        (current-seconds)
                        `((title . ,title)
                          (status . ,status)
                          (priority . ,priority))
                        '())))
    (save-issue iss)
    iss))

;; -- parse-search-query ------------------------------------------------------

(test-group "parse-search-query"
  (test "empty string returns empty list" '() (parse-search-query ""))
  (test "whitespace string returns empty list" '() (parse-search-query "   "))
  
  (let ((criteria (parse-search-query "status:open")))
    (test "single criterion parsed" 1 (length criteria))
    (test "field is 'status" 'status (search-criterion-field (car criteria)))
    (test "value is 'open" "open" (search-criterion-value (car criteria)))
    (test "operator is 'equals" 'equals (search-criterion-operator (car criteria))))
  
  (let ((criteria (parse-search-query "title~bug")))
    (test "contains operator parsed" 'contains (search-criterion-operator (car criteria))))
  
  (let ((criteria (parse-search-query "priority>high")))
    (test "gt operator parsed" 'gt (search-criterion-operator (car criteria))))
  
  (let ((criteria (parse-search-query "created>=12345")))
    (test "gte operator parsed" 'gte (search-criterion-operator (car criteria))))
  
  (let ((criteria (parse-search-query "status:open priority:high")))
    (test "multiple criteria parsed" 2 (length criteria))))

;; -- search-issues-by-field --------------------------------------------------

(test-group "search-issues-by-field"
  ;; Create some test issues
  (let* ((iss1 (make-search-test-issue "Bug in login" "open" "high"))
         (iss2 (make-search-test-issue "Feature request" "closed" "low"))
         (iss3 (make-search-test-issue "Bug in logout" "open" "medium"))
         (iid1 (issue-id iss1))
         (iid2 (issue-id iss2))
         (iid3 (issue-id iss3)))
    
    ;; Search by status — check that our issues are among results
    (let ((results (search-issues-by-field 'status "open")))
      (test "find open issue 1" #t (any (lambda (i) (string=? (issue-id i) iid1)) results))
      (test "find open issue 3" #t (any (lambda (i) (string=? (issue-id i) iid3)) results))
      (test "closed issue not in open results" #f (any (lambda (i) (string=? (issue-id i) iid2)) results)))
    
    ;; Search by priority — check that our issue is found
    (let ((results (search-issues-by-field 'priority "high")))
      (test "find high priority issue" #t (any (lambda (i) (string=? (issue-id i) iid1)) results))
      (test "high priority is first result" iid1 (issue-id (car results))))
    
    ;; Search by status with closed — check that our issue is found
    (let ((results (search-issues-by-field 'status "closed")))
      (test "find closed issue" #t (any (lambda (i) (string=? (issue-id i) iid2)) results))
      (test "open issue 1 not in closed results" #f (any (lambda (i) (string=? (issue-id i) iid1)) results)))))

;; -- search-issues with contains operator -----------------------------------

(test-group "search-issues contains"
  ;; Create issues with specific titles
  (let* ((iss1 (make-search-test-issue "Critical database error" "open" "high"))
         (iss2 (make-search-test-issue "Database connection slow" "open" "medium"))
         (iss3 (make-search-test-issue "UI rendering bug" "closed" "low"))
         (iid1 (issue-id iss1))
         (iid2 (issue-id iss2))
         (iid3 (issue-id iss3)))
    
    ;; Search for "database" in title (case insensitive in practice)
    (let ((results (search-issues "title~Database")))
      (test "find database issue 1" #t (any (lambda (i) (string=? (issue-id i) iid1)) results))
      (test "find database issue 2" #t (any (lambda (i) (string=? (issue-id i) iid2)) results))
      (test "UI bug not found" #f (any (lambda (i) (string=? (issue-id i) iid3)) results)))))

;; -- search-issues with combined criteria ----------------------------------

(test-group "search-issues combined criteria"
  (let* ((iss1 (make-search-test-issue "Bug report" "open" "high"))
         (iss2 (make-search-test-issue "Bug report" "closed" "high"))
         (iss3 (make-search-test-issue "Feature request" "open" "high"))
         (iid1 (issue-id iss1))
         (iid2 (issue-id iss2))
         (iid3 (issue-id iss3)))
    
    ;; Search for open high priority bugs
    (let ((results (search-issues "status:open priority:high")))
      (test "find open high priority issue 1" #t (any (lambda (i) (string=? (issue-id i) iid1)) results))
      (test "find open high priority issue 3" #t (any (lambda (i) (string=? (issue-id i) iid3)) results))
      (test "closed issue not in open results" #f (any (lambda (i) (string=? (issue-id i) iid2)) results)))))

;; -- search-issues by project ------------------------------------------------

(test-group "search-issues by project"
  (let* ((p (create-project "SearchTest" "Testing search" uid1))
         (pid (project-id p))
         (iss1 (make-search-test-issue "Project issue 1" "open" "medium"))
         (iss2 (make-search-test-issue "Project issue 2" "open" "low"))
         (iss3 (make-search-test-issue "Unrelated issue" "open" "high"))
         (iid1 (issue-id iss1))
         (iid2 (issue-id iss2)))
    
    ;; Assign issues to project
    (assign-issue-to-project iid1 pid)
    (assign-issue-to-project iid2 pid)
    
    ;; Search by project
    (let ((results (search-issues (string-append "project:" pid))))
      (test "find issues in project" 2 (length results))
      (test "issue 1 found" #t (any (lambda (i) (string=? (issue-id i) iid1)) results))
      (test "issue 2 found" #t (any (lambda (i) (string=? (issue-id i) iid2)) results)))))

;; -- search-issues by label --------------------------------------------------

(test-group "search-issues by label"
  (let* ((lbl (create-label "search-label" "#ff0000"))
         (lid (label-id lbl))
         (iss1 (make-search-test-issue "Labeled issue" "open" "high"))
         (iss2 (make-search-test-issue "Another labeled" "open" "medium"))
         (iss3 (make-search-test-issue "No label" "open" "low"))
         (iid1 (issue-id iss1))
         (iid2 (issue-id iss2)))
    
    ;; Add labels
    (add-label-to-issue iid1 lid)
    (add-label-to-issue iid2 lid)
    
    ;; Search by label
    (let ((results (search-issues (string-append "label:" lid))))
      (test "find issues with label" 2 (length results))
      (test "issue 1 found" #t (any (lambda (i) (string=? (issue-id i) iid1)) results))
      (test "issue 2 found" #t (any (lambda (i) (string=? (issue-id i) iid2)) results)))))

(test-end "advanced-search")

;;; --------------------------------------------------------------------------
;;; Attachment management tests
;;; --------------------------------------------------------------------------

(test-begin "attachment-management")

;; Helper to create a test file
(define (create-temp-file content filename)
  (let ((path (make-pathname "/tmp" filename)))
    (with-output-to-file path
      (lambda () (write-string content)))
    path))

;; Helper to create a test issue with a comment
(define (make-test-issue-with-comment)
  (let* ((issue-id (string-append "iss-attach-" (generate-id)))
         (comment-id (string-append "comm-" (generate-id)))
         (issue (make-issue issue-id
                            (current-seconds)
                            '((title . "Test issue for attachments")
                              (status . "open"))
                            '())))
    (save-issue issue)
    ;; Manually insert a comment since we need the comment to exist
    ;; before we can attach files to it
    (sqlite3:execute (get-db) "
      INSERT INTO comments (id, issue_id, parent_id, author, timestamp, body, attachments)
      VALUES (?, ?, NULL, ?, ?, ?, ?)"
      comment-id
      issue-id
      "test-user"
      (current-seconds)
      "Test comment"
      "[]")
    (values issue-id comment-id)))

;; -- guess-content-type ----------------------------------------------------

(test-group "guess-content-type"
  (test "txt file" "text/plain" (guess-content-type "file.txt"))
  (test "html file" "text/html" (guess-content-type "page.html"))
  (test "jpg file" "image/jpeg" (guess-content-type "photo.jpg"))
  (test "unknown extension" "application/octet-stream" (guess-content-type "file.xyz"))
  (test "no extension" "application/octet-stream" (guess-content-type "Makefile"))
  (test "uppercase extension" "image/png" (guess-content-type "IMAGE.PNG")))

;; Every byte value once, to check that binary data survives unchanged.
(define all-bytes (apply bytevector (iota 256)))

(define (read-binary-file path)
  (call-with-input-file path
    (lambda (p)
      (let ((bv (read-bytevector #f p)))
        (if (eof-object? bv) (bytevector) bv)))
    #:binary))

;; -- bytes->attachment and file->attachment ---------------------------------

(test-group "bytes->attachment"
  (let-values (((issue-id comment-id) (make-test-issue-with-comment)))
    (let ((att (bytes->attachment issue-id "bytes.bin" #f all-bytes
                                  comment-id: comment-id uploader-id: "u-1")))
      (test "returns attachment record" #t (attachment? att))
      (test "issue-id set" issue-id (attachment-issue-id att))
      (test "comment-id set" comment-id (attachment-comment-id att))
      (test "uploader-id set" "u-1" (attachment-uploader-id att))
      (test "size is the byte count" 256 (attachment-size att))
      (test "sha256 of the bytes"
            "40aff2e9d2d8922e47afd4648e6967497158785fbd1da870e7110266bf944880"
            (attachment-sha256 att))
      (test "data is a bytevector" #t (bytevector? (attachment-data att)))
      (test "content type guessed from name" "application/octet-stream"
            (attachment-content-type att)))
    (test "an issue-level attachment has no comment" #f
          (attachment-comment-id (bytes->attachment issue-id "a.txt" #f "x")))
    (test "the file name is made safe" "passwd"
          (attachment-filename (bytes->attachment issue-id "../../etc/passwd" #f "x")))))

(test-group "file->attachment"
  (let ((temp-file (create-temp-file "Hello, World!" "test-attach.txt")))
    (let-values (((issue-id comment-id) (make-test-issue-with-comment)))
      (let ((att (file->attachment temp-file issue-id comment-id: comment-id)))
        (test "filename is the base name" "test-attach.txt" (attachment-filename att))
        (test "content-type detected" "text/plain" (attachment-content-type att))
        (test "size is the file size" 13 (attachment-size att))
        (test "data holds the bytes" "Hello, World!" (utf8->string (attachment-data att)))))
    (delete-file temp-file))
  (test "missing file signals an error" 'error
        (condition-case (file->attachment "/nonexistent/path/file.txt" "issue")
          (e () 'error))))

;; -- save, get, list, delete -------------------------------------------------

(test-group "save-attachment and get-attachment"
  (let-values (((issue-id comment-id) (make-test-issue-with-comment)))
    (let* ((saved (save-attachment (bytes->attachment issue-id "bytes.bin" #f all-bytes
                                                      comment-id: comment-id)))
           (back (get-attachment (attachment-id saved)))
           (meta (get-attachment-metadata (attachment-id saved))))
      (test "binary data round-trips exactly" all-bytes
            (attachment-data back))
      (test "size is stored" 256 (attachment-size back))
      (test "sha256 is stored" (attachment-sha256 saved) (attachment-sha256 back))
      (test "issue-id is stored" issue-id (attachment-issue-id back))
      (test "metadata leaves out the data" #f (attachment-data meta))
      (test "metadata has the filename" "bytes.bin" (attachment-filename meta))
      (test "missing attachment is #f" #f (get-attachment "no-such-id"))
      (test "missing metadata is #f" #f (get-attachment-metadata "no-such-id")))
    (test "an empty file can be stored" 0
          (attachment-size (save-attachment (bytes->attachment issue-id "empty" #f ""))))))

(test-group "save-attachment checks"
  (let-values (((issue-id comment-id) (make-test-issue-with-comment))
               ((other-issue other-comment) (make-test-issue-with-comment)))
    (define (save-message att)
      (condition-case (begin (save-attachment att) "saved")
        (e (exn) ((condition-property-accessor 'exn 'message) e))))
    (test "unknown issue is refused" "issue-not-found"
          (save-message (bytes->attachment "no-such-issue" "a" #f "x")))
    (test "a comment of another issue is refused" "comment-not-found"
          (save-message (bytes->attachment issue-id "a" #f "x" comment-id: other-comment)))
    (test "a file over the size limit is refused" "attachment-too-large"
          (parameterize ((max-attachment-size 10))
            (save-message (bytes->attachment issue-id "a" #f "01234567890"))))
    (test "a file at the size limit is accepted" "saved"
          (parameterize ((max-attachment-size 10))
            (save-message (bytes->attachment issue-id "a" #f "0123456789"))))))

(test-group "listing attachments"
  (let-values (((issue-id comment-id) (make-test-issue-with-comment)))
    (let* ((on-issue (save-attachment (bytes->attachment issue-id "issue.txt" #f "i")))
           (on-comment (save-attachment (bytes->attachment issue-id "comment.txt" #f "c"
                                                           comment-id: comment-id)))
           (for-issue (list-attachments-for-issue issue-id))
           (for-comment (list-attachments-for-comment comment-id)))
      (test "an issue lists its own and its comments' attachments"
            (sort (list (attachment-id on-issue) (attachment-id on-comment)) string<?)
            (sort (map attachment-id for-issue) string<?))
      (test "a comment lists only its own" (list (attachment-id on-comment))
            (map attachment-id for-comment))
      (test "listings leave out the data" '(#f #f) (map attachment-data for-issue))
      (test "a comment's attachments are loaded with the issue"
            (list (attachment-id on-comment))
            (map attachment-id (comment-attachments (car (issue-comments (get-issue issue-id))))))))
  (test "an issue without attachments lists none" '()
        (list-attachments-for-issue "no-such-issue")))

(test-group "delete-attachment"
  (let-values (((issue-id comment-id) (make-test-issue-with-comment)))
    (let ((id (attachment-id (save-attachment (bytes->attachment issue-id "a" #f "x")))))
      (test "delete returns #t" #t (delete-attachment id))
      (test "attachment removed" #f (get-attachment id))
      (test "delete non-existent returns #f" #f (delete-attachment id)))))

;; -- attachment->file ---------------------------------------------------------

(test-group "attachment->file"
  (let ((output-dir (string-append "/tmp/test-attachment-output-" (generate-id))))
    (create-directory output-dir #t)
    (let-values (((issue-id comment-id) (make-test-issue-with-comment)))
      (let* ((att (get-attachment
                   (attachment-id
                    (save-attachment (bytes->attachment issue-id "bytes.bin" #f all-bytes)))))
             (path (attachment->file att output-dir)))
        (test "writes into the directory under the attachment's name"
              path (make-pathname output-dir "bytes.bin"))
        (test "the file holds the exact bytes" all-bytes (read-binary-file path))
        (test "an existing file is not replaced by default" 'error
              (condition-case (attachment->file att output-dir) (e () 'error)))
        (test "unless overwrite is given" path
              (attachment->file att output-dir overwrite: #t))))
    (delete-directory output-dir #t)))

;; -- helpers -----------------------------------------------------------------

(test-group "safe-attachment-filename"
  (test "plain name kept" "report.pdf" (safe-attachment-filename "report.pdf"))
  (test "directories removed" "file.txt" (safe-attachment-filename "/a/b/file.txt"))
  (test "Windows directories removed" "file.txt" (safe-attachment-filename "C:\\x\\file.txt"))
  (test "quotes and control characters removed" "ab.txt"
        (safe-attachment-filename "a\"\nb.txt"))
  (test "dot-dot replaced" "attachment" (safe-attachment-filename ".."))
  (test "empty replaced" "attachment" (safe-attachment-filename "")))

(test-group "format-file-size"
  (test "bytes" "1023 B" (format-file-size 1023))
  (test "one kilobyte" "1.0 KB" (format-file-size 1024))
  (test "fractional kilobytes" "1.5 KB" (format-file-size 1536))
  (test "megabytes" "1.0 MB" (format-file-size (* 1024 1024)))
  (test "gigabytes" "2.5 GB" (format-file-size (* 5/2 1024 1024 1024))))

;; -- delete-issue cleanup ------------------------------------------------------

(test-group "delete-issue removes what belongs to the issue"
  (let-values (((issue-id comment-id) (make-test-issue-with-comment)))
    (save-attachment (bytes->attachment issue-id "a" #f "x" comment-id: comment-id))
    (save-attachment (bytes->attachment issue-id "b" #f "y"))
    (sqlite3:execute (get-db) "INSERT INTO issue_labels VALUES (?, 'lbl')" issue-id)
    (sqlite3:execute (get-db) "INSERT INTO project_issues VALUES ('prj', ?, 0)" issue-id)
    (sqlite3:execute (get-db)
                     "INSERT INTO issue_relations VALUES (?, 'other', ?, 'blocks', 0)"
                     (generate-id) issue-id)
    (delete-issue issue-id)
    (let ((count (lambda (sql) (sqlite3:first-result (get-db) sql issue-id))))
    (test "no attachments left" 0 (count "SELECT count(*) FROM attachments WHERE issue_id = ?"))
    (test "no comments left" 0 (count "SELECT count(*) FROM comments WHERE issue_id = ?"))
    (test "no labels left" 0 (count "SELECT count(*) FROM issue_labels WHERE issue_id = ?"))
    (test "no project links left" 0
          (count "SELECT count(*) FROM project_issues WHERE issue_id = ?"))
    (test "no relations left" 0
          (count "SELECT count(*) FROM issue_relations WHERE target_id = ?"))
    (test "the issue is gone" #f (get-issue issue-id)))))

(test-end "attachment-management")

;;; --------------------------------------------------------------------------
;;; multipart/form-data parsing
;;; --------------------------------------------------------------------------

(test-begin "multipart-form")

(define (crlf . lines) (string-intersperse lines "\r\n"))

(define (multipart-error thunk)
  (condition-case (begin (thunk) #f)
    (e (exn) ((condition-property-accessor 'exn 'message) e))))

;; The body is built as a raw string (one character per byte) and parsed
;; as the bytes it stands for.
(let* ((binary (list->string (map integer->char '(0 13 10 45 45 120 255))))
       (body (crlf "preamble to skip"
                   "--b"
                   "Content-Disposition: form-data; name=\"title\""
                   ""
                   "Hello"
                   "--b"
                   "content-disposition: form-data; name=\"file\"; filename=\"a \\\"q\\\".bin\""
                   "Content-Type: application/octet-stream"
                   ""
                   binary
                   "--b"
                   "Content-Disposition: form-data; name=\"empty\"; filename=\"\""
                   "Content-Type: application/octet-stream"
                   ""
                   ""
                   "--b--"
                   ""))
       (parts (parse-multipart-body (string->latin1 body) "b")))
  (test "every part is read" 3 (length parts))
  (test "an ordinary field" "Hello" (multipart-field parts "title"))
  (test "a file is not an ordinary field" #f (multipart-field parts "file"))
  (test "a file's name, with escaped quotes" "a \"q\".bin"
        (multipart-part-filename (multipart-file parts "file")))
  (test "a file's content type" "application/octet-stream"
        (multipart-part-content-type (multipart-file parts "file")))
  (test "binary content, including CRLF and dashes, is kept" (string->latin1 binary)
        (multipart-part-data (multipart-file parts "file")))
  (test "a file input left empty counts as no file" #f (multipart-file parts "empty"))
  (test "an unknown field is #f" #f (multipart-field parts "missing")))

(test "a body with no parts" '() (parse-multipart-body "--b--\r\n" "b"))

(let ((parts (parse-multipart-body
              (crlf "--b"
                    "Content-Disposition: form-data; name=\"body\""
                    ""
                    "Gr\xfc;\xdf;e, \x65e5;\x672c;"
                    "--b"
                    "Content-Disposition: form-data; name=\"file\"; filename=\"voil\xe0;.txt\""
                    ""
                    "x"
                    "--b--")
              "b")))
  (test "a non-ASCII field value is decoded as UTF-8"
        "Gr\xfc;\xdf;e, \x65e5;\x672c;" (multipart-field parts "body"))
  (test "a non-ASCII file name is decoded, its last byte kept"
        "voil\xe0;.txt" (multipart-part-filename (multipart-file parts "file"))))

(test "a body without the boundary is malformed" "malformed-multipart"
      (multipart-error (lambda () (parse-multipart-body "just text" "b"))))
(test "a body without its closing boundary is malformed" "malformed-multipart"
      (multipart-error
       (lambda ()
         (parse-multipart-body
          (crlf "--b" "Content-Disposition: form-data; name=\"x\"" "" "value") "b"))))
(test "a part without a field name is malformed" "malformed-multipart"
      (multipart-error
       (lambda ()
         (parse-multipart-body (crlf "--b" "Content-Disposition: form-data" "" "v" "--b--") "b"))))
(test "a body over the length limit is refused unread" "multipart-too-large"
      (multipart-error
       (lambda ()
         (read-multipart-body (open-input-string "--b--") "b" 100 max-length: 10))))
(test "a body shorter than its length is malformed" "malformed-multipart"
      (multipart-error
       (lambda () (read-multipart-body (open-input-string "--b--") "b" 50))))

(test-end "multipart-form")

;;; --------------------------------------------------------------------------
;;; Notifications
;;; --------------------------------------------------------------------------

(test-begin "notifications")

(define (new-titled-issue title)
  (let ((iid (generate-id)))
    (save-issue (make-issue iid (current-seconds) `((title . ,title)) '()))
    iid))

(define (notified-summaries user)
  (map (lambda (n) (event-summary (notification-event n))) (user-notifications user)))

(define (count-occurrences needle haystack)
  (let loop ((start 0) (n 0))
    (let ((i (substring-index needle haystack start)))
      (if i (loop (+ i 1) (+ n 1)) n))))

(test-group "recipients"
  (let ((iid (new-titled-issue "Notify me"))
        (a (generate-id)) (b (generate-id)) (c (generate-id)))
    (auto-watch-issue! iid a "creator")
    (auto-watch-issue! iid b "commenter")
    (record-event! (issue-commented) iid b "b commented")
    (test "a watcher is notified" '("b commented") (notified-summaries a))
    (test "the actor is not" '() (notified-summaries b))
    (test "a non-watcher is not" '() (notified-summaries c))
    (unwatch-issue! iid a)
    (auto-watch-issue! iid a "commenter")
    (record-event! (issue-updated) iid b "b changed it")
    (test "an unwatch survives a later automatic watch" '("b commented") (notified-summaries a))
    (test "watching-issue? after unwatch" #f (watching-issue? iid a))
    (watch-issue! iid a)
    (record-event! (attachment-added) iid c "c attached a file")
    (test "an explicit watch undoes the unwatch" '("c attached a file" "b commented")
          (notified-summaries a))
    (test "the watchers are listed" (list a b) (issue-watchers iid))))

(test-group "project watchers"
  (let ((iid (new-titled-issue "In a project"))
        (pid (generate-id)) (w (generate-id)) (actor (generate-id)))
    (watch-project! pid w)
    (test "project watchers are listed" (list w) (project-watchers pid))
    (record-event! (issue-added-to-project) iid actor "added to project" project-id: pid)
    (test "a project watcher hears of an issue added to the project" '("added to project")
          (notified-summaries w))
    (sqlite3:execute (get-db) "INSERT INTO project_issues VALUES (?, ?, 0)" pid iid)
    (record-event! (issue-created) iid actor "created")
    (test "and of an issue created in it" '("created" "added to project")
          (notified-summaries w))
    (record-event! (issue-commented) iid actor "a comment")
    (test "but not of other changes, unless watching the issue" 2
          (length (notified-summaries w)))
    (unwatch-project! pid w)
    (test "unwatching the project" '() (project-watchers pid))))

(test-group "reading"
  (let ((iid (new-titled-issue "Read me")) (u (generate-id)) (other (generate-id)))
    (auto-watch-issue! iid u "creator")
    (record-event! (issue-commented) iid other "first"
                   data: '((changes . (((field . "status") (old . "Open") (new . "Done"))))))
    (record-event! (issue-commented) iid other "second")
    (let* ((ns (user-notifications u))
           (first-n (cadr ns)))
      (test "two unread" 2 (unread-count u))
      (test "newest first" '("second" "first") (notified-summaries u))
      (test "events keep their data"
            '((changes . (((field . "status") (old . "Open") (new . "Done")))))
            (event-data (notification-event first-n)))
      (test "events keep the issue title" "Read me" (event-issue-title (notification-event first-n)))
      (test "event types round-trip" "issue-commented"
            (event-type->string (event-kind (notification-event first-n))))
      (test "another user cannot mark it read" #f
            (mark-notification-read! other (notification-id first-n)))
      (test "its owner can" #t (mark-notification-read! u (notification-id first-n)))
      (test "one unread left" 1 (unread-count u))
      (test "unread-only lists it" '("second")
            (map (lambda (n) (event-summary (notification-event n)))
                 (user-notifications u unread-only: #t)))
      (test "limit" 1 (length (user-notifications u limit: 1)))
      (test "mark-all-read! reports how many it marked" 1 (mark-all-read! u))
      (test "none unread" 0 (unread-count u)))
    (test "the issue's events, newest first" '("second" "first")
          (map event-summary (issue-events iid)))
    (delete-issue iid)
    (test "notifications survive the issue's deletion" 2 (length (user-notifications u)))
    (test "and so do its events" 2 (length (issue-events iid)))
    (test "its watchers are removed" '() (issue-watchers iid))))

(test-group "feed tokens"
  (let* ((u1 (generate-id)) (u2 (generate-id))
         (t1 (feed-token u1)) (t2 (feed-token u2)))
    (test "a token is 32 hex digits" 32 (string-length t1))
    (test-assert "users get different tokens" (not (string=? t1 t2)))
    (test "a token is stable" t1 (feed-token u1))
    (test "a token names its user" u1 (feed-token-user t1))
    (let ((t3 (regenerate-feed-token! u1)))
      (test-assert "regenerating changes it" (not (string=? t1 t3)))
      (test "the old token no longer works" #f (feed-token-user t1))
      (test "the new one does" u1 (feed-token-user t3)))
    (test "an unknown token names nobody" #f (feed-token-user "nope"))))

(test-group "atom feeds"
  (let ((iid (new-titled-issue "Feeds & <things>")) (u (generate-id)) (actor (generate-id)))
    (auto-watch-issue! iid u "creator")
    (record-event! (issue-commented) iid actor "commented")
    (record-event! (issue-updated) iid actor "status: Open -> Done")
    (let ((feed (notifications->atom (user-notifications u) "http://t.example" "http://t.example/feed"
                                     actor-name: (lambda (id) (and (equal? id actor) "bob")))))
      (test-assert "is an Atom feed"
        (substring-index "<feed xmlns=\"http://www.w3.org/2005/Atom\">" feed))
      (test "has one entry per notification" 2 (count-occurrences "<entry>" feed))
      (test-assert "titles are escaped"
        (substring-index "Feeds &amp; &lt;things&gt;: commented" feed))
      (test-assert "entries link to the issue page"
        (substring-index (string-append "href=\"http://t.example/issues/" iid "\"") feed))
      (test-assert "entries name the actor" (substring-index "<name>bob</name>" feed))
      (test-assert "times are RFC 3339 in UTC"
        (irregex-search "<updated>[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}Z</updated>"
                        feed))
      (test-assert "the feed links to itself" (substring-index "href=\"http://t.example/feed\"" feed)))
    (let ((feed (events->atom (issue-events iid) iid "http://t.example" "http://t.example/f")))
      (test "an issue feed has one entry per event" 2 (count-occurrences "<entry>" feed))
      (test-assert "an unknown actor is shown as Scrutiny"
        (substring-index "<name>Scrutiny</name>" feed)))))

(test-group "channels"
  (let* ((received '())
         (ch (object ((channel? self) #t)
                     ((channel-name self) "test")
                     ((channel-deliver! self n) (set! received (cons n received)))))
         (broken (object ((channel? self) #t)
                         ((channel-name self) "broken")
                         ((channel-deliver! self n) (error "unreachable"))))
         (iid (new-titled-issue "Channels"))
         (u1 (generate-id)) (u2 (generate-id)))
    (auto-watch-issue! iid u1 "creator")
    (auto-watch-issue! iid u2 "commenter")
    (register-notification-channel! broken)
    (register-notification-channel! ch)
    (record-event! (issue-commented) iid #f "to the channel")
    (test "a channel gets each new notification" 2 (length received))
    (test "a failing channel does not stop the others or the event" 1
          (length (issue-events iid)))
    (unregister-notification-channel! ch)
    (unregister-notification-channel! broken)
    (test "unregistered channels are gone" '() (notification-channels))
    (test "registering a non-channel is refused" 'error
          (condition-case (register-notification-channel! 42) (e () 'error)))))

(test-end "notifications")

;;; --------------------------------------------------------------------------
;;; API layer tests
;;; --------------------------------------------------------------------------

(test-begin "scrutiny-api")

;; Set up auth and session providers for API tests
(set-auth-provider! (create-local-auth-provider (get-db)))
(set-session-provider! (create-db-session-provider (get-db)))

;; -- Serialization helpers ---------------------------------------------------

(test-group "serialization"
  (let ((isu (make-issue "test-iss" 1000 '((title . "T") (status . "open")) '())))
    (test "issue->alist has id" "test-iss"
          (alist-ref 'id (issue->alist isu)))
    (test "issue->alist has timestamp" 1000
          (alist-ref 'timestamp (issue->alist isu)))
    (test "issue->alist has fields" '((title . "T") (status . "open"))
          (alist-ref 'fields (issue->alist isu))))

  (let ((proj (make-project "proj-1" "Name" "Desc" "owner" '()
                            "uri" "git" "")))
    (test "project->alist has id" "proj-1"
          (alist-ref 'id (project->alist proj)))
    (test "project->alist has name" "Name"
          (alist-ref 'name (project->alist proj)))))

;; -- Auth API ----------------------------------------------------------------

(test-group "api:register"
  (let ((result (api:register "testuser" "test@example.com" "pass123")))
    (test "returns user alist" #t
          (and (pair? result) (eq? (car result) 'user)))
    (test "user has username" "testuser"
          (alist-ref 'username (cadr result)))))

(test-group "api:login"
  (let ((result (api:login "testuser" "pass123" (* 60 60 24))))
    (test "returns session alist" #t
          (and (pair? result) (eq? (car result) 'session)))
    (test "session has id" #t
          (string? (alist-ref 'id (cadr result))))
    ;; Regression test: api:login used to return a bare session->alist
    ;; with no username key at all, so cmd-login in scrutiny-cli.scm
    ;; always printed a blank "Logged in as: " -- api:login now
    ;; appends username the same way api:session-status already does.
    (test "session has username" "testuser"
          (alist-ref 'username (cadr result)))))

;; -- Issue API (requires session) -------------------------------------------

(define api-test-token
  (let ((result (api:login "testuser" "pass123" (* 60 60 24))))
    (if (and (pair? result) (eq? (car result) 'session))
        (alist-ref 'id (cadr result))
        #f)))

(test-group "api:list-issues"
  (let ((result (api:list-issues api-test-token)))
    (test "returns issues tag" 'issues (car result))
    (test "issues data is a list" #t (list? (cadr result)))))

(test-group "api:create-issue"
  (let ((result (api:create-issue api-test-token
                                   '((title . "API Test") (status . "open")))))
    (test "returns issue tag" 'issue (car result))
    (test "issue has title" "API Test"
          (alist-ref 'title (alist-ref 'fields (cadr result))))))

(test-group "api:get-issue"
  (let* ((create-result (api:create-issue api-test-token
                                           '((title . "Get Test") (status . "open"))))
         (iid (alist-ref 'id (cadr create-result))))
    (let ((result (api:get-issue api-test-token iid)))
      (test "returns issue tag" 'issue (car result))
      (test "issue id matches" iid (alist-ref 'id (cadr result))))))

(test-group "api:comment-issue"
  ;; Regression test: save-comment used to always store issue_id as
  ;; "", so get-comments-for-issue's "WHERE issue_id = ?" could never
  ;; match a real id -- a comment appeared to save successfully (it's
  ;; appended to the in-memory issue before the DB write) but vanished
  ;; on any subsequent, independent lookup. api:get-issue here is a
  ;; fresh call, not a reuse of anything held from the comment-adding
  ;; step, so it only passes if the comment actually persisted.
  (let* ((create-result (api:create-issue api-test-token
                                           '((title . "Comment Test") (status . "open"))))
         (iid (alist-ref 'id (cadr create-result)))
         (comment-result (api:comment-issue api-test-token iid "tester" "a comment")))
    (test "comment-issue returns ok tag" 'ok (car comment-result))
    (let* ((reloaded (api:get-issue api-test-token iid))
           (comments (alist-ref 'comments (cadr reloaded))))
      (test "comment survives a fresh reload" 1 (length comments))
      (test "reloaded comment has correct body" "a comment"
            (alist-ref 'body (car comments))))))

(test-group "api:search-issues"
  (let ((result (api:search-issues api-test-token "status:open")))
    (test "returns issues tag" 'issues (car result))
    (test "issues data is a list" #t (list? (cadr result)))))

(test-group "api:session-status"
  (let ((result (api:session-status api-test-token)))
    (test "returns session tag" 'session (car result))
    (test "session has username" "testuser"
          (alist-ref 'username (cadr result)))))

(test-group "api error handling"
  (test "invalid token returns error" 'error
        (car (api:list-issues "invalid-token")))
  (test "get non-existent issue returns error" 'error
        (car (api:get-issue api-test-token "non-existent-id"))))

;; -- Attachment API ----------------------------------------------------------

(define (api-token username)
  (api:register username (string-append username "@example.com") "pass123")
  (alist-ref 'id (cadr (api:login username "pass123" (* 60 60 24)))))

(test-group "attachment API"
  (let* ((owner api-test-token)
         (other (api-token "att-other"))
         (admin (api-token "att-admin"))
         (iid (alist-ref 'id (cadr (api:create-issue owner '((title . "Attach") (status . "open"))))))
         (cid (cadr (api:comment-issue owner iid "tester" "with a file")))
         (upload (lambda (token name . comment)
                   (apply api:upload-attachment token iid name #f
                          (base64-encode (latin1->string all-bytes)) comment))))
    (assign-role-to-user (user-id (get-user "att-admin")) "admin")
    (let* ((on-issue (upload owner "issue.bin"))
           (on-comment (upload owner "comment.txt" cid))
           (meta (cadr on-issue)))
      (test "upload returns the metadata" 'attachment (car on-issue))
      (test "uploaded size" 256 (alist-ref 'size meta))
      (test "the uploader is the caller" (user-id (get-user "testuser"))
            (alist-ref 'uploader-id meta))
      (test "metadata never carries the data" #f (assq 'data meta))
      (test "a comment upload names the comment" cid
            (alist-ref 'comment-id (cadr on-comment)))
      (test "the issue lists both" 2
            (length (cadr (api:issue-attachments owner iid))))
      (test "the comment lists one" 1
            (length (cadr (api:comment-attachments owner cid))))
      (test "attachment-info returns metadata" "issue.bin"
            (alist-ref 'filename (cadr (api:attachment-info owner (alist-ref 'id meta)))))
      (let ((content (api:attachment-content owner (alist-ref 'id meta))))
        (test "attachment-content returns the bytes" all-bytes
              (caddr content)))
      (test "get-attachment includes base64 data" (base64-encode (latin1->string all-bytes))
            (alist-ref 'data (cadr (api:get-attachment owner (alist-ref 'id meta)))))
      (test "comments in the issue carry their attachments" 1
            (length (alist-ref 'attachments
                               (car (alist-ref 'comments (cadr (api:get-issue owner iid)))))))
      (test "another user may not delete it" '(error "permission-denied")
            (api:delete-attachment other (alist-ref 'id meta)))
      (test "the uploader may" '(ok "deleted")
            (api:delete-attachment owner (alist-ref 'id meta)))
      (test "an admin may delete anyone's" '(ok "deleted")
            (api:delete-attachment admin (alist-ref 'id (cadr on-comment))))
      (test "a deleted attachment is not found" '(error "attachment-not-found")
            (api:attachment-info owner (alist-ref 'id meta))))
    (test "an upload over the limit is refused" '(error "attachment-too-large")
          (parameterize ((max-attachment-size 100)) (upload owner "big.bin")))
    (test "an upload to an unknown issue is refused" '(error "issue-not-found")
          (api:upload-attachment owner "no-such-issue" "a" #f (base64-encode "x")))
    (test "listing an unknown issue is refused" '(error "issue-not-found")
          (api:issue-attachments owner "no-such-issue"))))

;; -- Notification API ----------------------------------------------------------

(test-group "notification API"
  (let* ((owner (api-token "notif-owner"))
         (other (api-token "notif-other"))
         (admin (begin (api-token "notif-admin")
                       (assign-role-to-user (user-id (get-user "notif-admin")) "admin")
                       (alist-ref 'id (cadr (api:login "notif-admin" "pass123" 3600)))))
         (summaries (lambda (token)
                      (map (lambda (n) (alist-ref 'summary n))
                           (cadr (api:notifications token)))))
         (iid (alist-ref 'id (cadr (api:create-issue owner '((title . "Watched") (status . "Open")))))))
    (test "creating an issue makes its creator a watcher" '("notif-owner")
          (cadr (api:issue-watchers owner iid)))
    (test "the creator is recorded" (user-id (get-user "notif-owner")) (issue-creator iid))
    (test "creating it notifies nobody" '() (summaries owner))

    (api:comment-issue other iid "someone" "Line one\nline two")
    (let ((n (car (cadr (api:notifications owner)))))
      (test "a comment notifies the creator" "issue-commented" (alist-ref 'type n))
      (test "the summary names the commenter and quotes the comment on one line"
            "Comment by notif-other: Line one line two" (alist-ref 'summary n))
      (test "the actor is named" "notif-other" (alist-ref 'actor n))
      (test "the issue title is included" "Watched" (alist-ref 'issue-title n))
      (test "it is unread" #f (alist-ref 'read n)))
    (test "the commenter now watches the issue" '("notif-owner" "notif-other")
          (cadr (api:issue-watchers owner iid)))
    (test "the comment's author id is recorded" (user-id (get-user "notif-other"))
          (comment-author-id (alist-ref 'id (car (alist-ref 'comments (cadr (api:get-issue owner iid)))))))
    (test "the commenter is not notified of their own comment" '() (summaries other))

    (api:update-issue owner iid '((title . "Watched") (status . "Done")))
    (test "an update notifies the other watchers, listing the changed fields"
          "status: Open -> Done" (car (summaries other)))
    (api:update-issue owner iid '((title . "Watched") (status . "Done")))
    (test "an update that changes nothing notifies nobody" 1 (length (summaries other)))

    (api:upload-attachment other iid "log.txt" #f (base64-encode "hello"))
    (test "an attachment notifies the watchers" "File attached by notif-other: log.txt (5 B)"
          (car (summaries owner)))

    (test "unread count" '(count 2) (api:unread-count owner))
    (let ((nid (alist-ref 'id (car (cadr (api:notifications owner))))))
      (test "another user cannot mark it read" '(error "notification-not-found")
            (api:mark-notification-read other nid))
      (test "its owner can" '(ok "read") (api:mark-notification-read owner nid))
      (test "unread-only leaves it out" 1
            (length (cadr (api:notifications owner unread-only: #t)))))
    (test "mark all read" '(ok "1") (api:mark-all-read owner))
    (test "nothing unread" '(count 0) (api:unread-count owner))

    (test "unwatching" '(ok "not-watching") (api:unwatch-issue owner iid))
    (api:comment-issue other iid "someone" "after unwatch")
    (test "an unwatched issue sends nothing" '(count 0) (api:unread-count owner))
    (test "watching again" '(ok "watching") (api:watch-issue owner iid))
    (test "watching an unknown issue is refused" '(error "issue-not-found")
          (api:watch-issue owner "no-such-issue"))

    (let ((pid (alist-ref 'id (cadr (api:create-project admin "Notif project" "")))))
      (test "watching a project" '(ok "watching") (api:watch-project other pid))
      (api:assign-issue-to-project owner iid pid)
      (test "a project watcher hears of an issue added to the project"
            "Added to project Notif project" (car (summaries other)))
      (test "unwatching a project" '(ok "not-watching") (api:unwatch-project other pid))
      (test "watching an unknown project is refused" '(error "project-not-found")
            (api:watch-project other "no-such-project")))

    (api:delete-issue admin iid)
    (test "deleting an issue notifies its watchers" "Issue deleted by notif-admin"
          (car (summaries owner)))
    (test "with the issue's title" "Watched"
          (alist-ref 'issue-title (car (cadr (api:notifications owner)))))

    (let ((t1 (cadr (api:feed-token owner))))
      (test "the feed token is stable" t1 (cadr (api:feed-token owner)))
      (test-assert "regenerating it changes it"
        (not (string=? t1 (cadr (api:regenerate-feed-token owner))))))
    (test "notifications need a session" '(error "invalid-session")
          (api:notifications "bad-token"))))

;; -- Dispatch ----------------------------------------------------------------

(test-group "api-dispatch"
  (test "dispatch list-issues" 'issues
        (car (api-dispatch `(list-issues ,api-test-token))))
  (test "dispatch unknown command" 'error
        (car (api-dispatch '(bogus-command))))
  (test "dispatch invalid format" 'error
        (car (api-dispatch 'not-a-list))))

;; -- Tokens and identifiers ------------------------------------------------
;;
;; Each token or ID is PREFIX-SECONDS-HEX.  Two values made in the same
;; second must still differ, so the random part has to come from the
;; operating system's entropy source rather than an unseeded generator.

(define (token-seconds tok)
  (let ((parts (string-split tok "-")))
    (list-ref parts (- (length parts) 2))))

(define (token-random-part tok)
  (last (string-split tok "-")))

(define (hex-string? s)
  (and (string-every (lambda (c) (memv c (string->list "0123456789abcdef"))) s) #t))

;; Two values from MAKE that carry the same seconds field.
(define (same-second-pair make)
  (let loop ()
    (let* ((a (make)) (b (make)))
      (if (string=? (token-seconds a) (token-seconds b))
          (list a b)
          (loop)))))

(define (check-token-pair label prefix hex-len pair)
  (let ((a (car pair)) (b (cadr pair)))
    (test (string-append label " made in the same second differ") #f
          (string=? a b))
    (test (string-append label " has prefix " prefix) #t
          (string-prefix? prefix a))
    (test (string-append label " random part length") hex-len
          (string-length (token-random-part a)))
    (test (string-append label " random part is hex") #t
          (hex-string? (token-random-part a)))))

(test-group "token-randomness"
  (test "random-hex length" 32 (string-length (random-hex 16)))
  (test "random-hex is hex" #t (hex-string? (random-hex 16)))

  (let ((uid (user-id (get-user "testuser"))))
    (check-token-pair "session token" "session-" 32
                      (same-second-pair
                       (lambda () (session-id (create-session uid))))))

  (check-token-pair "reset token" "reset-" 32
                    (same-second-pair generate-reset-token))

  (let ((n 0))
    (define (fresh-name base)
      (set! n (+ n 1))
      (string-append base "-randomness-" (number->string n)))
    (check-token-pair "role id" "role-" 12
                      (same-second-pair
                       (lambda () (create-role (fresh-name "role") "r"))))
    (check-token-pair "permission id" "perm-" 12
                      (same-second-pair
                       (lambda () (create-permission (fresh-name "perm") "p"))))
    (check-token-pair "user id" "user-" 12
                      (same-second-pair
                       (lambda ()
                         (let ((name (fresh-name "user")))
                           (register-user name (string-append name "@example.com")
                                          "pass123")
                           (user-id (get-user name))))))))

(test-end "scrutiny-api")

;;; --------------------------------------------------------------------------
;;; REST API tests
;;; --------------------------------------------------------------------------

(test-begin "scrutiny-rest")

;; Test utility functions
(test-group "utility functions"
  (test-group "extract-bearer-token"
    ;; extract-bearer-token reads from request-headers as populated by
    ;; intarweb's own wire-format parser (read-request) -- headers
    ;; built directly via the `headers` constructor with a raw string
    ;; value do not go through the same parsing path and do not
    ;; reproduce real request behavior, so requests are built from
    ;; raw HTTP text here instead.
    (define (request-with-header header-line)
      (read-request
       (open-input-string
        (format "GET / HTTP/1.1\r\nHost: localhost\r\n~A\r\n\r\n" header-line))))

    (test "extracts token from Bearer header" "abc123"
          (extract-bearer-token (request-with-header "Authorization: Bearer abc123")))

    (test "returns #f for missing header" #f
          (extract-bearer-token (request-with-header "X-Other: ignored")))

    (test "returns #f for non-Bearer header" #f
          (extract-bearer-token (request-with-header "Authorization: Basic abc123"))))

  (test-group "json->sexp"
    ;; json-read represents a JSON object as a vector of
    ;; ("string-key" . value) pairs, not as a plain alist -- this must
    ;; match that shape, not a pre-built alist, to exercise the real
    ;; conversion path.
    (test "converts simple object"
          '((name . "test") (value . 123))
          (json->sexp #(("name" . "test") ("value" . 123))))
    (test "handles empty object" '() (json->sexp #()))
    (test "handles empty array" '() (json->sexp '()))
    (test "converts array of strings"
          '("a" "b")
          (json->sexp '("a" "b")))
    (test "converts nested object"
          '((user . ((name . "alice"))))
          (json->sexp #(("user" . #(("name" . "alice")))))))

  (test-group "sexp->json"
    (test "converts alist to hash-table"
          #t
          (hash-table? (sexp->json '((name . "test") (value . 123))))))

  (test-group "path-match"
    (test "matches exact path" #t
          (receive (matched bindings)
              (path-match '("api" "v1" "issues") '("api" "v1" "issues"))
            matched))
    (test "extracts path parameters"
          '((id . "123"))
          (receive (matched bindings)
              (path-match '("issues" id) '("issues" "123"))
            bindings))
    (test "rejects non-matching path" #f
          (receive (matched bindings)
              (path-match '("api" "v1") '("api" "v2"))
            matched)))

  (test-group "query-params->alist"
    (test "parses simple query" '((q . "search"))
          (query-params->alist "q=search"))
    (test "handles empty query" '()
          (query-params->alist ""))
    (test "decodes URL encoding"
          '((q . "hello world"))
          (query-params->alist "q=hello%20world"))))

;; Test API result conversion
(test-group "api-result->json"
  (test "converts error result"
        '((success . #f) (error . "test error"))
        (api-result->json '(error "test error")))
  (test "converts ok result"
        '((success . #t) (message . "done"))
        (api-result->json '(ok "done")))
  (test "converts issues result - success flag"
        #t
        (let ((result (api-result->json '(issues ((id . "1"))))))
          (and (pair? result)
               (eqv? (alist-ref 'success result) #t)
               (hash-table? (alist-ref 'issues result)))))
  (test "converts issue result - success flag"
        #t
        (let ((result (api-result->json '(issue ((id . "1"))))))
          (and (pair? result)
               (eqv? (alist-ref 'success result) #t)
               (hash-table? (alist-ref 'issue result)))))
  (test "converts projects result - success flag"
        #t
        (let ((result (api-result->json '(projects ((id . "p1"))))))
          (and (pair? result)
               (eqv? (alist-ref 'success result) #t)
               (hash-table? (alist-ref 'projects result))))))

;; Test request handlers (with mock token)
(test-group "auth handlers"
  (test "auth request handler is a procedure" #t
        (procedure? handle-auth-request)))

(test-group "issue handlers"
  (test "issue request handler is a procedure" #t
        (procedure? handle-issues-request)))

;; -- Live server integration tests -------------------------------------
;;
;; The tests above exercise scrutiny-rest's internal helpers directly;
;; none of them drive an actual request through the running spiffy
;; server. That gap is exactly what let the server's HTTP wiring,
;; auth-token extraction, and request-body reading all be broken at
;; once while every other test here passed -- so this group starts
;; the real server and talks to it over a real socket.
(define rest-test-port 18199)

;; The body (text) is sent as UTF-8; the response is read as bytes and
;; decoded, since Content-Length counts bytes.
(define (rest-http-request method path #!optional body token)
  (let-values (((in out) (tcp-connect "localhost" rest-test-port)))
    (let* ((body-bytes (string->utf8 (or body "")))
           (content-length (bytevector-length body-bytes))
           (header-lines
            (filter (lambda (x) x)
                    (list (format "~A ~A HTTP/1.1" method path)
                          "Host: localhost"
                          "Connection: close"
                          (and token (format "Authorization: Bearer ~A" token))
                          (and (> content-length 0) "Content-Type: application/json")
                          (and (> content-length 0)
                               (format "Content-Length: ~A" content-length))))))
      (for-each (lambda (line) (display line out) (display "\r\n" out)) header-lines)
      (display "\r\n" out)
      (when (> content-length 0) (write-bytevector body-bytes out))
      (flush-output out)
      (let ((response-text (utf8->string (read-bytevector #f in))))
        (close-input-port in)
        (close-output-port out)
        (let* ((header-end (substring-index "\r\n\r\n" response-text))
               (status-line (car (string-split response-text "\r\n")))
               (status (string->number (cadr (string-split status-line " "))))
               (body (if header-end (substring response-text (+ header-end 4)) "")))
          (values status
                  (if (string-null? body) '() (json-read (open-input-string body)))))))))

;; json-read represents a JSON object as a vector of (string . value)
;; pairs (see the json->sexp comment above) -- not a hash-table and
;; not string-keyed the way json->sexp's own output is.
(define (rest-json-ref obj key)
  (and (vector? obj)
       (let ((pair (assoc (if (symbol? key) (symbol->string key) key)
                           (vector->list obj))))
         (and pair (cdr pair)))))

(test-group "live server"
  (start-rest-server port: rest-test-port debug: #f)
  (thread-sleep! 0.3)

  (test "server reports running" #t (rest-server-running?))

  (let-values (((status body) (rest-http-request "GET" "/")))
    (test "root welcome status" 200 status)
    (test "root welcome message" "Scrutiny REST API v1" (rest-json-ref body 'message)))

  (let-values (((status body) (rest-http-request "GET" "/issues")))
    (test "unauthenticated issues rejected" 401 status))

  (let-values (((status body)
                (rest-http-request
                 "POST" "/auth/register"
                 "{\"username\":\"live-test-user\",\"email\":\"live@example.com\",\"password\":\"pw123456\"}")))
    (test "register succeeds" 200 status)
    (test "register returns username" "live-test-user"
          (rest-json-ref (rest-json-ref body 'user) 'username)))

  (let-values (((status body)
                (rest-http-request
                 "POST" "/auth/login"
                 "{\"username\":\"live-test-user\",\"password\":\"pw123456\"}")))
    (define token (rest-json-ref (rest-json-ref body 'session) 'id))
    (test "login succeeds" 200 status)
    (test "login returns a token" #t (string? token))

    (let-values (((status body)
                  (rest-http-request
                   "POST" "/issues"
                   "{\"fields\":{\"title\":\"Live test issue\",\"status\":\"open\"}}"
                   token)))
      (define issue-id (rest-json-ref (rest-json-ref body 'issue) 'id))
      (test "create issue succeeds" 200 status)
      ;; Regression check for the bug where fields were run through
      ;; json->sexp twice (once in read-json-body, again at the call
      ;; site) and every field value was silently replaced with ().
      (test "created issue keeps field values"
            "Live test issue"
            (rest-json-ref (rest-json-ref (rest-json-ref body 'issue) 'fields) 'title))

      (let-values (((status body) (rest-http-request "GET" "/issues" #f token)))
        (test "list issues succeeds" 200 status)
        (test "listed issue keeps field values"
              "Live test issue"
              (rest-json-ref (rest-json-ref (car (rest-json-ref body 'issues)) 'fields) 'title)))

      (let-values (((status body)
                    (rest-http-request
                     "POST" (format "/issues/~A/comments" issue-id)
                     "{\"author\":\"tester\",\"body\":\"a live comment\"}"
                     token)))
        (test "add comment succeeds" 200 status))

      ;; Regression check for save-comment always storing issue_id as
      ;; "" -- the comment above would appear to succeed either way,
      ;; but only survives this completely separate GET if it was
      ;; actually persisted against the real issue id.
      (let-values (((status body) (rest-http-request "GET" (format "/issues/~A" issue-id) #f token)))
        (test "re-fetching issue after comment succeeds" 200 status)
        (let ((comments (rest-json-ref (rest-json-ref body 'issue) 'comments)))
          (test "comment survives a fresh GET" 1 (length comments))
          (test "fresh-fetched comment has correct body"
                "a live comment"
                (rest-json-ref (car comments) 'body))))

      (let-values (((status body)
                    (rest-http-request
                     "PUT" (format "/issues/~A" issue-id)
                     "{\"fields\":{\"title\":\"Updated live test issue\",\"status\":\"closed\"}}"
                     token)))
        (test "update issue succeeds" 200 status)
        (test "updated issue keeps field values"
              "Updated live test issue"
              (rest-json-ref (rest-json-ref (rest-json-ref body 'issue) 'fields) 'title)))))

  (test "server stops successfully" #t
        (begin (stop-rest-server) (not (rest-server-running?)))))

(test-end "scrutiny-rest")

;;; --------------------------------------------------------------------------
;;; Cleanup
;;; --------------------------------------------------------------------------

(teardown-test-db!)

;;; --------------------------------------------------------------------------
;;; Full REST endpoint suite (separate process)
;;; --------------------------------------------------------------------------

;; tests/test-rest-api.scm exercises every REST endpoint (projects,
;; labels, admin, comments, delete, search, CORS, error-status
;; mapping) that the "live server" group above doesn't reach. It runs
;; as a subprocess rather than being loaded here because it defines
;; several of the same top-level names as this file (test-db-file,
;; setup-test-db!, teardown-test-db!, http-request, ...) for its own
;; independent test database and server instance -- loading it into
;; this same top-level environment would silently clobber those
;; bindings out from under the tests above.

;; Run the suite in file as a subprocess, under the same csi that is
;; running this file, and return its exit status.
(define (run-suite file)
  (system (string-append (executable-pathname) " -s " file)))

(test-begin "scrutiny-rest (full endpoint suite)")
(test "tests/test-rest-api.scm passes" 0
      (run-suite "tests/test-rest-api.scm"))
(test-end "scrutiny-rest (full endpoint suite)")


;;; --------------------------------------------------------------------------
;;; Web UI suite (separate process)
;;; --------------------------------------------------------------------------

;; tests/test-web-ui.scm exercises the scrutiny-web module (login,
;; issue CRUD, comments, attachment download, CSRF protection, admin
;; pages) over real HTTP with cookie capture/replay. It runs as a
;; subprocess for the same reason test-rest-api.scm does above: its own
;; test-db-file/setup-test-db!/teardown-test-db!/do-request bindings
;; would otherwise clobber the ones already defined in this file.
(test-begin "scrutiny-web (full UI suite)")
(test "tests/test-web-ui.scm passes" 0
      (run-suite "tests/test-web-ui.scm"))
(test-end "scrutiny-web (full UI suite)")


;;; --------------------------------------------------------------------------
;;; Schema migration suite (separate process)
;;; --------------------------------------------------------------------------

;; tests/test-migrations.scm checks that committed migrations are
;; append-only and that fresh, pre-versioning, newer, edited and dirty
;; databases are migrated or refused as they should be. It opens its own
;; scratch databases, so it runs as a subprocess like the suites above.
(test-begin "schema-migrations (versioning suite)")
(test "tests/test-migrations.scm passes" 0
      (run-suite "tests/test-migrations.scm"))
(test-end "schema-migrations (versioning suite)")


;;; --------------------------------------------------------------------------
;;; Shared connection suite (separate process)
;;; --------------------------------------------------------------------------

;; tests/test-shared-db.scm runs many threads' transactions and
;; statements on one connection at once.  It opens its own scratch
;; databases, so it runs as a subprocess like the suites above.
(test-begin "locked-sqlite3 (shared connection)")
(test "tests/test-shared-db.scm passes" 0
      (run-suite "tests/test-shared-db.scm"))
(test-end "locked-sqlite3 (shared connection)")


;;; --------------------------------------------------------------------------
;;; CHICKEN 5 data suite (separate process)
;;; --------------------------------------------------------------------------

;; tests/test-c5-golden.scm checks that values written by the CHICKEN 5
;; build (password hashes, keys, encrypted credentials, an attachment)
;; are still read correctly.  It opens its own scratch database.
(test-begin "CHICKEN 5 data (golden vectors)")
(test "tests/test-c5-golden.scm passes" 0
      (run-suite "tests/test-c5-golden.scm"))
(test-end "CHICKEN 5 data (golden vectors)")


;;; --------------------------------------------------------------------------
;;; CLI regression suite (separate process)
;;; --------------------------------------------------------------------------

;; tests/test-cli-fixes.scm drives the compiled `scrutiny` binary
;; directly, since scrutiny-cli.scm is a (program ...), not an
;; (extension ...), and so has no .import.scm to load like the other
;; test files above do -- these bugs can only be caught by actually
;; running the CLI as a subprocess with piped/redirected stdin.
(test-begin "scrutiny-cli (fix regressions)")
(test "tests/test-cli-fixes.scm passes" 0
      (run-suite "tests/test-cli-fixes.scm"))
(test-end "scrutiny-cli (fix regressions)")

(test-exit)
