;; project-management.scm
(module project-management
        (
         ;; Project record
         make-project
         project?
         project-id
         project-name
         project-description
         project-owner
         project-members
         project-repository-uri
         project-repository-type
         project-repository-credentials

         ;; Database initialisation
         init-project-db

         ;; Project CRUD operations
         create-project
         get-project
         get-project-with-credentials
         get-encrypted-credentials
         update-project
         delete-project
         list-projects

         ;; Project membership operations
         add-project-member
         remove-project-member
         get-project-members
         get-user-projects

         ;; Issue-project operations
         assign-issue-to-project
         unassign-issue-from-project
         get-project-issues
         get-issue-projects

         ;; Repository activity
         get-project-activity

         ;; Credential rotation
         rotate-project-credentials
         rotate-all-credentials

         ;; Project statistics
         get-project-stats
         )

        (import scheme
                (chicken base)
                (chicken file)
                (chicken time)
                (chicken format)
                (chicken string)
                (chicken process)
                (chicken process-context)
                (chicken io)
                srfi-1
                srfi-13
                srfi-69
                (prefix sqlite3 sqlite3:)
                scrutiny-lib
                credentials
                )


;;; Project record

(define-record-type project
  (make-project id name description owner members
                repository-uri repository-type repository-credentials)
  project?
  (id                    project-id)
  (name                  project-name)
  (description           project-description)
  (owner                 project-owner)
  (members               project-members)
  (repository-uri        project-repository-uri)
  (repository-type       project-repository-type)
  (repository-credentials project-repository-credentials))


;;; Database schema

(define (init-project-db db)
  (sqlite3:execute db "
    CREATE TABLE IF NOT EXISTS projects (
      id                     TEXT PRIMARY KEY,
      name                   TEXT UNIQUE,
      description            TEXT,
      owner_id               TEXT,
      created_timestamp      INTEGER,
      repository_uri         TEXT,
      repository_type        TEXT,
      repository_credentials TEXT,
      encryption_key         TEXT
    );")

  (sqlite3:execute db "
    CREATE TABLE IF NOT EXISTS project_members (
      project_id TEXT,
      user_id    TEXT,
      role       TEXT,
      PRIMARY KEY (project_id, user_id)
    );")

  (sqlite3:execute db "
    CREATE TABLE IF NOT EXISTS project_issues (
      project_id      TEXT,
      issue_id        TEXT,
      added_timestamp INTEGER,
      PRIMARY KEY (project_id, issue_id)
    );")

  (sqlite3:execute db "
    CREATE INDEX IF NOT EXISTS idx_project_issues_project
    ON project_issues (project_id);")

  (sqlite3:execute db "
    CREATE INDEX IF NOT EXISTS idx_project_issues_issue
    ON project_issues (issue_id);")

  (init-credential-db db)
  db)


;;; CRUD

(define (create-project name description owner-id
                        #!optional
                        (repository-uri "")
                        (repository-type "")
                        (repository-credentials ""))
  (ensure-db)
  (let* ((id          (string-append "proj-" (generate-id)))
         (ts          (current-seconds))
         (has-repo?   (not (string=? repository-credentials "")))
         (project-key (if has-repo? (generate-project-key) ""))
         (enc-crds    (if has-repo?
                          (encrypt-project-credentials repository-credentials project-key)
                          "")))
    (sqlite3:execute (get-db) "
      INSERT INTO projects
        (id, name, description, owner_id, created_timestamp,
         repository_uri, repository_type, repository_credentials,
         encryption_key)
      VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)"
      id name description owner-id ts
      repository-uri repository-type enc-crds project-key)
    (when has-repo?
      (grant-user-access-to-project-credentials id owner-id))
    (make-project id name description owner-id '()
                  repository-uri repository-type repository-credentials)))

;; Return project without decrypting credentials.
(define (get-project id)
  (ensure-db)
  (let ((rows (sqlite3:map-row
               (lambda row row)
               (get-db) "
               SELECT id, name, description, owner_id,
                      repository_uri, repository_type
               FROM projects
               WHERE id = ?"
               id)))
    (if (null? rows)
        #f
        (let* ((result  (car rows))
               (members (get-project-members id)))
          (make-project (list-ref result 0)
                        (list-ref result 1)
                        (list-ref result 2)
                        (list-ref result 3)
                        members
                        (list-ref result 4)
                        (list-ref result 5)
                        "")))))

;; Return the raw encrypted credentials string for a project.
(define (get-encrypted-credentials project-id)
  (let ((rows (sqlite3:map-row
               (lambda (val) val)
               (get-db) "
               SELECT repository_credentials FROM projects WHERE id = ?"
               project-id)))
    (and (pair? rows) (car rows))))

;; Return project with credentials decrypted using user's password.
(define (get-project-with-credentials pid user-id user-password)
  (let ((p (get-project pid)))
    (if (not p)
        #f
        (let* ((enc-crds (get-encrypted-credentials pid))
               (dec-crds (if (or (not enc-crds) (string=? enc-crds ""))
                             ""
                             (let ((pk (get-user-project-key pid user-id user-password)))
                               (decrypt-project-credentials enc-crds pk)))))
          (make-project (project-id p) (project-name p) (project-description p)
                        (project-owner p) (project-members p)
                        (project-repository-uri p) (project-repository-type p)
                        dec-crds)))))

(define (update-project project)
  (ensure-db)
  (let* ((existing-key (get-project-key (project-id project)))
         (new-crds     (project-repository-credentials project))
         (enc-crds     (if (or (not new-crds) (string=? new-crds ""))
                           ""
                           (encrypt-project-credentials new-crds existing-key))))
    (sqlite3:execute (get-db) "
      UPDATE projects
      SET name = ?, description = ?, owner_id = ?,
          repository_uri = ?, repository_type = ?,
          repository_credentials = ?
      WHERE id = ?"
      (project-name project)
      (project-description project)
      (project-owner project)
      (project-repository-uri project)
      (project-repository-type project)
      enc-crds
      (project-id project)))
  project)

(define (delete-project id)
  (ensure-db)
  (sqlite3:execute (get-db)
    "DELETE FROM project_key_access WHERE project_id = ?" id)
  (sqlite3:execute (get-db)
    "DELETE FROM project_members WHERE project_id = ?" id)
  (sqlite3:execute (get-db)
    "DELETE FROM project_issues WHERE project_id = ?" id)
  (sqlite3:execute (get-db)
    "DELETE FROM projects WHERE id = ?" id))

(define (list-projects)
  (ensure-db)
  (sqlite3:map-row
   (lambda row
     (let ((id (list-ref row 0)))
       (make-project id
                     (list-ref row 1)
                     (list-ref row 2)
                     (list-ref row 3)
                     (get-project-members id)
                     (list-ref row 4)
                     (list-ref row 5)
                     "")))
   (get-db) "
     SELECT id, name, description, owner_id,
            repository_uri, repository_type
     FROM projects
     ORDER BY name"))


;;; Membership

(define (add-project-member project-id user-id role)
  (ensure-db)
  (sqlite3:execute (get-db) "
    INSERT OR REPLACE INTO project_members (project_id, user_id, role)
    VALUES (?, ?, ?)"
    project-id user-id role))

(define (remove-project-member project-id user-id)
  (ensure-db)
  (sqlite3:execute (get-db) "
    DELETE FROM project_members
    WHERE project_id = ? AND user_id = ?"
    project-id user-id))

(define (get-project-members project-id)
  (ensure-db)
  (sqlite3:map-row
   (lambda row (list (car row) (cadr row)))
   (get-db) "
     SELECT user_id, role
     FROM project_members
     WHERE project_id = ?"
   project-id))

(define (get-user-projects user-id)
  (ensure-db)
  (sqlite3:map-row
   (lambda row
     (let ((id (list-ref row 0)))
       (make-project id
                     (list-ref row 1)
                     (list-ref row 2)
                     (list-ref row 3)
                     (get-project-members id)
                     (list-ref row 4)
                     (list-ref row 5)
                     "")))
   (get-db) "
     SELECT p.id, p.name, p.description, p.owner_id,
            p.repository_uri, p.repository_type
     FROM projects p
     LEFT JOIN project_members pm ON p.id = pm.project_id
     WHERE pm.user_id = ? OR p.owner_id = ?
     GROUP BY p.id
     ORDER BY p.name"
   user-id user-id))


;;; Issue-project associations

(define (assign-issue-to-project issue-id project-id)
  (ensure-db)
  (sqlite3:execute (get-db) "
    INSERT OR IGNORE INTO project_issues (project_id, issue_id, added_timestamp)
    VALUES (?, ?, ?)"
    project-id issue-id (current-seconds)))

(define (unassign-issue-from-project issue-id project-id)
  (ensure-db)
  (sqlite3:execute (get-db) "
    DELETE FROM project_issues
    WHERE project_id = ? AND issue_id = ?"
    project-id issue-id))

(define (get-project-issues project-id)
  (ensure-db)
  (let ((ids (sqlite3:map-row
              (lambda (val) val)
              (get-db) "
               SELECT issue_id
               FROM project_issues
               WHERE project_id = ?
               ORDER BY added_timestamp DESC"
              project-id)))
    (filter-map get-issue ids)))

(define (get-issue-projects issue-id)
  (ensure-db)
  (let ((ids (sqlite3:map-row
              (lambda (val) val)
              (get-db) "
               SELECT project_id
               FROM project_issues
               WHERE issue_id = ?"
              issue-id)))
    (filter-map get-project ids)))


;;; Repository activity

(define (get-project-activity project-id user-id user-password #!optional (max-entries 50))
  (let ((project (get-project-with-credentials project-id user-id user-password)))
    (if (not project)
        '()
        (let ((repo-uri  (project-repository-uri project))
              (repo-type (project-repository-type project))
              (repo-crds (project-repository-credentials project)))
          (if (or (not repo-uri) (string=? repo-uri ""))
              '()
              (case (string->symbol (string-downcase repo-type))
                ((git)
                 (get-git-activity repo-uri repo-crds max-entries))
                ((svn)
                 (get-svn-activity repo-uri repo-crds max-entries))
                (else
                 (error 'get-project-activity
                        (format "Unsupported repository type: ~A" repo-type)))))))))

(define (get-git-activity repo-uri credentials max-entries)
  (let* ((temp-dir  (create-temporary-directory))
         (auth-uri  (if (and credentials (not (string=? credentials "")))
                        (let* ((parts (string-split repo-uri "//"))
                               (prefix (if (null? parts) repo-uri (car parts)))
                               (rest   (if (>= (length parts) 2) (cadr parts) "")))
                          (string-append prefix "//" credentials "@" rest))
                        repo-uri))
         (cmd-clone (format "git clone --depth ~A ~A ~A 2>/dev/null"
                            (+ max-entries 5) auth-uri temp-dir))
         (cmd-log   (format "git -C ~A log -n ~A --pretty=format:\"%h|%an|%ad|%s\""
                            temp-dir max-entries))
         (cleanup   (lambda () (system (format "rm -rf ~A" temp-dir)))))
    (let ((clone-status (car (process-output cmd-clone))))
      (if (not (zero? clone-status))
          (begin (cleanup) '())
          (let* ((log-result (process-output cmd-log))
                 (output     (if (zero? (car log-result)) (cadr log-result) "")))
            (cleanup)
            (if (string=? output "")
                '()
                (map (lambda (line)
                       (let ((parts (string-split line "|")))
                         (if (>= (length parts) 4)
                             `((commit  . ,(list-ref parts 0))
                               (author  . ,(list-ref parts 1))
                               (date    . ,(list-ref parts 2))
                               (message . ,(list-ref parts 3)))
                             `((commit  . "unknown")
                               (author  . "unknown")
                               (date    . "unknown")
                               (message . ,line)))))
                     (string-split output "\n"))))))))

(define (get-svn-activity repo-uri credentials max-entries)
  (let* ((cmd-log
          (if (and credentials (not (string=? credentials "")))
              (let* ((cred-parts (string-split credentials ":"))
                     (username   (car cred-parts))
                     (password   (if (>= (length cred-parts) 2) (cadr cred-parts) "")))
                (format "svn log -l ~A --username ~A --password ~A ~A"
                        max-entries username password repo-uri))
              (format "svn log -l ~A ~A" max-entries repo-uri)))
         (result (process-output cmd-log)))
    (if (not (zero? (car result)))
        '()
        (let ((output (cadr result)))
          (if (string=? output "")
              '()
              (let* ((sep      "------------------------------------------------------------")
                     (entries  (string-split output sep))
                     (entries  (filter (lambda (e)
                                         (not (or (string=? e "")
                                                  (string=? e "\n"))))
                                       entries)))
                (map (lambda (entry)
                       (let* ((lines   (filter (lambda (l) (not (string=? l "")))
                                               (string-split entry "\n")))
                              (header  (if (pair? lines) (car lines) ""))
                              (msg     (string-join (if (pair? lines) (cdr lines) '()) "\n"))
                              (hparts  (string-split header "|")))
                         (if (>= (length hparts) 3)
                             `((commit  . ,(string-trim-both (list-ref hparts 0)))
                               (author  . ,(string-trim-both (list-ref hparts 1)))
                               (date    . ,(string-trim-both (list-ref hparts 2)))
                               (message . ,msg))
                             `((commit  . "unknown")
                               (author  . "unknown")
                               (date    . "unknown")
                               (message . ,entry)))))
                     entries)))))))

(define (process-output cmd)
  (let* ((port   (open-input-pipe cmd))
         (output (let loop ((lines '()) (line (read-line port)))
                   (if (eof-object? line)
                       (string-join (reverse lines) "\n")
                       (loop (cons line lines) (read-line port)))))
         (status (close-input-pipe port)))
    (list status output)))


;;; Credential rotation

(define (rotate-project-credentials project-id)
  (ensure-db)
  (let* ((enc-crds    (get-encrypted-credentials project-id))
         (old-key     (get-project-key project-id)))
    (if (or (not enc-crds) (string=? enc-crds ""))
        (get-project project-id)
        (let* ((dec-crds  (decrypt-project-credentials enc-crds old-key))
               (new-key   (generate-project-key))
               (new-enc   (encrypt-project-credentials dec-crds new-key)))
          (sqlite3:execute (get-db) "
            UPDATE projects
            SET repository_credentials = ?, encryption_key = ?
            WHERE id = ?"
            new-enc new-key project-id)
          ;; Re-wrap the new key for every user who previously had access.
          (let ((user-ids (sqlite3:map-row
                           (lambda (val) val)
                           (get-db) "
                            SELECT user_id FROM project_key_access
                            WHERE project_id = ?"
                           project-id)))
            (for-each
             (lambda (uid)
               (let ((enc-new-key (encrypt-project-key-for-user new-key uid)))
                 (sqlite3:execute (get-db) "
                   UPDATE project_key_access
                   SET encrypted_project_key = ?
                   WHERE project_id = ? AND user_id = ?"
                   enc-new-key project-id uid)))
             user-ids))
          (get-project project-id)))))

(define (rotate-all-credentials)
  (ensure-db)
  (let ((ids (sqlite3:map-row
              (lambda (val) val)
              (get-db) "
               SELECT id FROM projects
               WHERE repository_credentials IS NOT NULL
                 AND repository_credentials != ''")))
    (for-each rotate-project-credentials ids)))


;;; Project statistics

(define (get-project-stats project-id)
  (ensure-db)
  (let ((issues (get-project-issues project-id)))
    (let loop ((issues issues)
               (total 0)
               (comments 0)
               (status-map   (make-hash-table))
               (priority-map (make-hash-table)))
      (if (null? issues)
          `((total          . ,total)
            (comments        . ,comments)
            (status-counts   . ,(hash-table->alist status-map))
            (priority-counts . ,(hash-table->alist priority-map)))
          (let* ((issue         (car issues))
                 (fields        (issue-fields issue))
                 (status        (or (alist-ref 'status fields) "Unknown"))
                 (priority      (or (alist-ref 'priority fields) "Unknown"))
                 (comment-count (length (issue-comments issue))))
            (hash-table-set! status-map status
              (+ 1 (hash-table-ref/default status-map status 0)))
            (hash-table-set! priority-map priority
              (+ 1 (hash-table-ref/default priority-map priority 0)))
            (loop (cdr issues)
                  (+ total 1)
                  (+ comments comment-count)
                  status-map
                  priority-map))))))

)
