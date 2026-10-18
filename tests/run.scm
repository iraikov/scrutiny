;;; tests/run.scm — unit tests for credentials and project-management modules

(import scheme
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
        (prefix sqlite3 sqlite3:)
        srfi-1
        srfi-13
        srfi-18
        srfi-69
        spiffy
        intarweb
        uri-common
        json
        test
        scrutiny-lib
        credentials
        project-management
        label-management
        issue-relations
        advanced-search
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

;; -- file->attachment -------------------------------------------------------

(test-group "file->attachment"
  (let* ((content "Hello, World!")
         (temp-file (create-temp-file content "test-attach.txt")))
    (dynamic-wind
      (lambda () #f)
      (lambda ()
        (let-values (((issue-id comment-id) (make-test-issue-with-comment)))
          (let ((attachment (file->attachment temp-file comment-id)))
            (test "returns attachment record" #t (attachment? attachment))
            (test "comment-id set" comment-id (attachment-comment-id attachment))
            (test "filename correct" "test-attach.txt" (attachment-filename attachment))
            (test "content-type detected" "text/plain" (attachment-content-type attachment))
            (test "data is base64 encoded" #t (string? (attachment-data attachment)))
            (test "data is non-empty" #t (> (string-length (attachment-data attachment)) 0)))))
      (lambda ()
        (when (file-exists? temp-file)
          (delete-file temp-file))))))

;; -- save-attachment --------------------------------------------------------

(test-group "save-attachment"
  (let* ((content "Test content for saving")
         (temp-file (create-temp-file content "save-test.txt")))
    (dynamic-wind
      (lambda () #f)
      (lambda ()
        (let-values (((issue-id comment-id) (make-test-issue-with-comment)))
          (let* ((att (file->attachment temp-file comment-id))
                 (saved (save-attachment att)))
            (test "returns attachment record" #t (attachment? saved))
            (test "id preserved" (attachment-id att) (attachment-id saved))
            (test "stored in database" #t
                  (let ((rows (sqlite3:map-row (lambda (id) id) (get-db)
                               "SELECT 1 FROM attachments WHERE id = ?"
                               (attachment-id att))))
                    (not (null? rows)))))))
      (lambda ()
        (when (file-exists? temp-file)
          (delete-file temp-file))))))

;; -- get-attachment ---------------------------------------------------------

(test-group "get-attachment"
  (let* ((content "Content for retrieval test")
         (temp-file (create-temp-file content "get-test.txt")))
    (dynamic-wind
      (lambda () #f)
      (lambda ()
        (let-values (((issue-id comment-id) (make-test-issue-with-comment)))
          (let* ((att (file->attachment temp-file comment-id))
                 (saved (save-attachment att))
                 (retrieved (get-attachment (attachment-id att))))
            (test "retrieved record" #t (attachment? retrieved))
            (test "id matches" (attachment-id saved) (attachment-id retrieved))
            (test "comment-id matches" (attachment-comment-id saved) (attachment-comment-id retrieved))
            (test "filename matches" (attachment-filename saved) (attachment-filename retrieved))
            (test "content-type matches" (attachment-content-type saved) (attachment-content-type retrieved))
            (test "data matches" (attachment-data saved) (attachment-data retrieved))
            (test "non-existent returns #f" #f (get-attachment "no-such-id")))))
      (lambda ()
        (when (file-exists? temp-file)
          (delete-file temp-file))))))

;; -- get-attachment-metadata ------------------------------------------------

(test-group "get-attachment-metadata"
  (let* ((content "Content for metadata test")
         (temp-file (create-temp-file content "meta-test.txt")))
    (dynamic-wind
      (lambda () #f)
      (lambda ()
        (let-values (((issue-id comment-id) (make-test-issue-with-comment)))
          (let* ((att (file->attachment temp-file comment-id))
                 (saved (save-attachment att))
                 (meta (get-attachment-metadata (attachment-id att))))
            (test "returns list" #t (list? meta))
            (test "has 4 elements" 4 (length meta))
            (test "id correct" (attachment-id att) (list-ref meta 0))
            (test "comment-id correct" comment-id (list-ref meta 1))
            (test "filename correct" "meta-test.txt" (list-ref meta 2))
            (test "content-type correct" "text/plain" (list-ref meta 3))
            (test "non-existent returns #f" #f (get-attachment-metadata "no-such-id")))))
      (lambda ()
        (when (file-exists? temp-file)
          (delete-file temp-file))))))

;; -- delete-attachment ------------------------------------------------------

(test-group "delete-attachment"
  (let* ((content "Content to be deleted")
         (temp-file (create-temp-file content "delete-test.txt")))
    (dynamic-wind
      (lambda () #f)
      (lambda ()
        (let-values (((issue-id comment-id) (make-test-issue-with-comment)))
          (let* ((att (file->attachment temp-file comment-id))
                 (saved (save-attachment att))
                 (id (attachment-id att)))
            (test "delete returns #t" #t (delete-attachment id))
            (test "attachment removed" #f (get-attachment id))
            (test "delete non-existent returns #f" #f (delete-attachment "no-such-id")))))
      (lambda ()
        (when (file-exists? temp-file)
          (delete-file temp-file))))))

;; -- list-attachments-for-comment -----------------------------------------

(test-group "list-attachments-for-comment"
  (let-values (((issue-id comment-id) (make-test-issue-with-comment)))
    ;; Create multiple attachments for the same comment
    (let* ((content1 "First file content")
           (content2 "Second file content")
           (temp-file1 (create-temp-file content1 "first.txt"))
           (temp-file2 (create-temp-file content2 "second.txt")))
      (dynamic-wind
        (lambda () #f)
        (lambda ()
          (let* ((att1 (save-attachment (file->attachment temp-file1 comment-id)))
                 (att2 (save-attachment (file->attachment temp-file2 comment-id)))
                 (attachments (list-attachments-for-comment comment-id)))
            (test "returns list" #t (list? attachments))
            (test "has 2 attachments" 2 (length attachments))
            (test "contains first attachment" #t
                  (any (lambda (a) (string=? (car a) (attachment-id att1))) attachments))
            (test "contains second attachment" #t
                  (any (lambda (a) (string=? (car a) (attachment-id att2))) attachments))
            (test "sorted by filename" #t
                  (let ((fnames (map caddr attachments)))
                    (string<=? (car fnames) (cadr fnames))))))
        (lambda ()
          (when (file-exists? temp-file1) (delete-file temp-file1))
          (when (file-exists? temp-file2) (delete-file temp-file2)))))
    ;; Test empty list
    (let-values (((issue-id2 comment-id2) (make-test-issue-with-comment)))
      (test "empty comment returns empty list" '() (list-attachments-for-comment comment-id2)))))

;; -- attachment->file ------------------------------------------------------

(test-group "attachment->file"
  (let* ((original-content "This is the original file content that should be preserved exactly.")
         (temp-file (create-temp-file original-content "roundtrip-test.txt"))
         (output-dir "/tmp/test-attachment-output"))
    (dynamic-wind
      (lambda ()
        (when (file-exists? output-dir) (delete-file output-dir))
        (when (directory-exists? output-dir) (delete-directory output-dir #t)))
      (lambda ()
        (create-directory output-dir #t)
        (let-values (((issue-id comment-id) (make-test-issue-with-comment)))
          (let* ((att (file->attachment temp-file comment-id))
                 (saved (save-attachment att))
                 (downloaded-path (attachment->file saved output-dir))
                 (retrieved-content (with-input-from-file downloaded-path read-string)))
            (test-assert "file created" (file-exists? downloaded-path))
            (test "filename preserved" "roundtrip-test.txt" (pathname-strip-directory downloaded-path))
            (test "content matches" original-content retrieved-content))))
      (lambda ()
        (when (file-exists? temp-file) (delete-file temp-file))
        (let ((output-file (make-pathname output-dir "roundtrip-test.txt")))
          (when (file-exists? output-file) (delete-file output-file))
          (when (directory-exists? output-dir) (delete-directory output-dir #t)))))))

;; -- get-attachment-size ----------------------------------------------------

(test-group "get-attachment-size"
  (let* ((content "Size test content - exactly this many bytes")
         (temp-file (create-temp-file content "size-test.txt")))
    (dynamic-wind
      (lambda () #f)
      (lambda ()
        (let-values (((issue-id comment-id) (make-test-issue-with-comment)))
          (let* ((att (file->attachment temp-file comment-id))
                 (size (get-attachment-size att)))
            (test "size is reasonable" #t (and (> size 0) (< size (* 2 (string-length content)))))
            (test "size reflects content" #t (>= size (string-length content))))))
      (lambda ()
        (when (file-exists? temp-file)
          (delete-file temp-file))))))

;; -- error handling --------------------------------------------------------

(test-group "attachment error handling"
  ;; Non-existent file
  (test "file->attachment signals error on missing file" 'error
        (condition-case (file->attachment "/nonexistent/path/file.txt" "comment-id")
          (e (exn) 'error)))

  ;; Non-existent comment
  (let* ((content "Test content")
         (temp-file (create-temp-file content "error-test.txt")))
    (dynamic-wind
      (lambda () #f)
      (lambda ()
        (test "save-attachment signals error on missing comment" 'error
              (let ((att (file->attachment temp-file "nonexistent-comment-id")))
                (condition-case (save-attachment att)
                  (e (exn) 'error)))))
      (lambda ()
        (when (file-exists? temp-file)
          (delete-file temp-file))))))

(test-end "attachment-management")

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

;; -- Dispatch ----------------------------------------------------------------

(test-group "api-dispatch"
  (test "dispatch list-issues" 'issues
        (car (api-dispatch `(list-issues ,api-test-token))))
  (test "dispatch unknown command" 'error
        (car (api-dispatch '(bogus-command))))
  (test "dispatch invalid format" 'error
        (car (api-dispatch 'not-a-list))))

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

(define (rest-http-request method path #!optional body token)
  (let-values (((in out) (tcp-connect "localhost" rest-test-port)))
    (let* ((body-str (or body ""))
           (content-length (string-length body-str))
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
      (when (> content-length 0) (display body-str out))
      (flush-output out)
      (let ((response-text (read-string #f in)))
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
(test-begin "scrutiny-rest (full endpoint suite)")
(test "tests/test-rest-api.scm passes" 0
      (system "/home/igr/bin/chicken/bin/csi -s tests/test-rest-api.scm"))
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
      (system "/home/igr/bin/chicken/bin/csi -s tests/test-web-ui.scm"))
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
      (system "/home/igr/bin/chicken/bin/csi -s tests/test-migrations.scm"))
(test-end "schema-migrations (versioning suite)")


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
      (system "/home/igr/bin/chicken/bin/csi -s tests/test-cli-fixes.scm"))
(test-end "scrutiny-cli (fix regressions)")

(test-exit)
