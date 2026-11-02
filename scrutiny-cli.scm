#!/usr/bin/env csi -script

;; Scrutiny CLI - Command-line interface for the Scrutiny issue tracker
;;
;; Usage: scrutiny-cli.scm <command> [options]
;;
;; Commands:
;;   list                  List all issues
;;   view <id>             View an issue
;;   create                Create a new issue
;;   update <id>           Update an issue
;;   comment <id> <text>   Add a comment to an issue
;;   delete <id>           Delete an issue
;;   attach-file <issue-id> <path> [comment-id]
;;                         Attach a file to an issue or one of its comments
;;   issue-attachments <id> List the files attached to an issue
;;   help                  Show this help message (lists every command)

(import scheme
        (scheme base)
        (chicken base)
        (chicken condition)
        (chicken file)
        (chicken format)
        (chicken process-context)
        (chicken string)
        (chicken io)
        (chicken process)
        (chicken time)
        (chicken time posix)
        (chicken random)
        srfi-1
        srfi-13
        json
        (prefix locked-sqlite3 sqlite3:)
         scrutiny-lib
         auth-interface
         local-auth-provider
         session-interface
         db-session-provider
         project-management
         label-management
         issue-relations
         advanced-search
         scrutiny-api
         schema-migrations)

(define (prompt text)
  (printf "~A: " text)
  (flush-output)
  (read-line))

(define (prompt-multiline text)
  (printf "~A (end with a line containing only '.'): \n" text)
  (let loop ((lines '())
             (line (read-line)))
    (if (equal? line ".")
        (string-join (reverse lines) "\n")
        (loop (cons line lines) (read-line)))))

(define (format-timestamp timestamp)
  (seconds->string timestamp "%Y-%m-%d %H:%M:%S"))


;; Session file location
(define *session-file* (make-parameter 
                        (string-append (or (get-environment-variable "HOME") ".")
                                      "/.scrutiny-session")))

;; Save session token to file
(define (save-session-token token)
  (with-output-to-file (*session-file*)
    (lambda () (write token))))

;; Load session token from file
(define (load-session-token)
  (if (file-exists? (*session-file*))
      (with-input-from-file (*session-file*)
        (lambda () (read)))
      #f))

;; Delete session file
(define (delete-session-file)
  (when (file-exists? (*session-file*))
    (delete-file (*session-file*))))

;; Auto-refresh session if close to expiration
(define (maybe-refresh-session)
  (let ((token (load-session-token)))
    (when token
      (let ((session (validate-session token)))
        (when session
          (let ((now (current-seconds))
                (expires (session-expires session)))
            (when (< (- expires now) (* 60 60 1))
              (let ((refreshed-session (refresh-session token)))
                (when refreshed-session
                  (save-session-token (session-id refreshed-session)))))))))))

;; Check if an API result is an error and print it; return #t if error
(define (api-error? result)
  (and (pair? result) (eq? (car result) 'error)))

(define (print-api-error result)
  (if (and (pair? (cdr result)) (string? (cadr result)))
      (printf "~A\n" (cadr result))
      (printf "Error: ~A\n" (cdr result))))

;; Extract the data portion from an ok result: (tag data) -> data
(define (api-data result)
  (if (and (pair? result) (> (length result) 1))
      (cadr result)
      '()))

;; Extract alist value safely
(define (alist-get key alist #!optional default)
  (let ((v (alist-ref key alist)))
    (if v v (or default ""))))


;;; ============================================================
;;; Formatting helpers
;;; ============================================================

(define (format-issue-row a)
  (let* ((id (alist-get 'id a))
         (fields (alist-get 'fields a))
         (title (alist-get 'title fields))
         (status (alist-get 'status fields))
         (comments (alist-get 'comments a))
         (comment-count (if (list? comments) (length comments) 0)))
    (printf "~A | ~A | ~A | ~A\n"
            (string-pad-right (if (> (string-length id) 23)
                                  (string-append (substring id 0 19) "...")
                                  id)
                              23)
            (string-pad-right (if (> (string-length title) 22)
                                (string-append (substring title 0 19) "...")
                                title)
                            22)
            (string-pad-right status 10)
            comment-count)))

(define (format-issue-table alist)
  (printf "ID                      | Title                  | Status     | Comments\n")
  (printf "------------------------+------------------------+------------+----------\n")
  (for-each format-issue-row alist))

;; "  bytes.bin (256 B) [id]" lines for a list of attachment alists.
(define (print-attachment-lines atts indent)
  (for-each (lambda (att)
              (printf "~A~A (~A) [~A]\n" indent
                      (alist-get 'filename att)
                      (format-file-size (alist-get 'size att))
                      (alist-get 'id att)))
            atts))

;; a is the issue alist; atts, the attachments of the issue.
(define (format-issue-detail a #!optional (atts '()))
  (let ((id (alist-get 'id a))
        (timestamp (alist-get 'timestamp a))
        (fields (alist-get 'fields a))
        (comments (alist-get 'comments a))
        (issue-atts (filter (lambda (att) (not (alist-ref 'comment-id att))) atts)))
    (printf "Issue ID: ~A\n" id)
    (printf "Created: ~A\n\n" (format-timestamp timestamp))
    (for-each
     (lambda (field)
       (printf "~A: ~A\n" (car field) (cdr field)))
     fields)
    (unless (null? issue-atts)
      (printf "\nAttachments:\n")
      (print-attachment-lines issue-atts "  "))
    (printf "\nComments:\n")
    (if (or (null? comments) (not (list? comments)))
        (printf "  No comments.\n")
        (let loop ((cs comments) (i 1))
          (if (null? cs)
              (void)
              (let ((c (car cs)))
                (printf "  ~A. ~A (~A) - ~A\n"
                        i
                        (alist-get 'author c)
                        (format-timestamp (alist-get 'timestamp c))
                        (alist-get 'body c))
                (printf "     Comment ID: ~A\n" (alist-get 'id c))
                (print-attachment-lines (or (alist-get 'attachments c) '()) "     File: ")
                (loop (cdr cs) (+ i 1))))))))

(define (format-project-row a)
  (let* ((pid (alist-get 'id a))
         (name (alist-get 'name a))
         (owner (alist-get 'owner a))
         (issues (or (alist-get 'issues a) 0)))
    (printf "~A | ~A | ~A | ~A\n"
            (string-pad-right pid 23)
            (string-pad-right name 24)
            (string-pad-right owner 24)
            issues)))

(define (format-project-table alist)
  (printf "ID                      | Name                    | Owner                   | Issues\n")
  (printf "------------------------+-------------------------+-------------------------+--------\n")
  (for-each format-project-row alist))

(define (format-project-detail a)
  (printf "Project ID: ~A\n" (alist-get 'id a))
  (printf "Name: ~A\n" (alist-get 'name a))
  (printf "Description: ~A\n" (alist-get 'description a))
  (let ((owner-id (alist-get 'owner a)))
    (printf "Owner: ~A\n" owner-id))
  (printf "\nMembers:\n")
  (let ((members (alist-get 'members a)))
    (if (or (null? members) (not (list? members)))
        (printf "  No additional members.\n")
        (for-each
         (lambda (m)
           (printf "  - ~A (~A)\n" (car m) (cadr m)))
         members))))

(define (format-label-row a)
  (printf "~A | ~A | ~A | ~A\n"
          (string-pad-right (alist-get 'id a) 23)
          (string-pad-right (alist-get 'name a) 24)
          (string-pad-right (alist-get 'color a) 10)
          (alist-get 'project-id a)))

(define (format-label-table alist)
  (printf "ID                      | Name                    | Color      | Project\n")
  (printf "------------------------+-------------------------+------------+-------------------------\n")
  (for-each format-label-row alist))

(define (format-relation-row a issue-id)
  (let* ((rel-id (alist-get 'id a))
         (source (alist-get 'source-id a))
         (target (alist-get 'target-id a))
         (rtype (alist-get 'type a))
         (is-source? (string=? source issue-id)))
    (printf "~A | ~A | ~A | ~A\n"
            (string-pad-right rel-id 23)
            (string-pad-right
             (if is-source?
                 (string-append source " (this)")
                 source)
             23)
            (string-pad-right rtype 14)
            (if is-source?
                target
                (string-append target " (this)")))))

(define (format-relation-table alist issue-id)
  (printf "ID                      | Source                 | Relation      | Target\n")
  (printf "------------------------+------------------------+---------------+------------------------\n")
  (for-each (lambda (r) (format-relation-row r issue-id)) alist))

(define (format-attachment-row a)
  (let ((id (alist-get 'id a))
        (filename (alist-get 'filename a))
        (content-type (alist-get 'content-type a)))
    (printf "~A | ~A | ~A | ~A\n"
            (string-pad-right (if (> (string-length id) 23)
                                  (string-append (substring id 0 20) "...")
                                  id)
                              23)
            (string-pad-right (if (> (string-length filename) 24)
                                  (string-append (substring filename 0 21) "...")
                                  filename)
                            24)
            (string-pad-right (if (> (string-length content-type) 21)
                                (string-append (substring content-type 0 18) "...")
                                content-type)
                            21)
            (format-file-size (alist-get 'size a)))))

(define (format-attachment-table alist)
  (printf "ID                      | Filename                 | Content Type          | Size\n")
  (printf "------------------------+--------------------------+-----------------------+----------\n")
  (for-each format-attachment-row alist))


;;; ============================================================
;;; CLI commands
;;; ============================================================

(define (cmd-list)
  (let ((token (load-session-token)))
    (if token
        (let ((result (api:list-issues token)))
          (cond
           ((api-error? result) (print-api-error result))
           ((null? (api-data result))
            (printf "No issues found.\n"))
           (else
            (format-issue-table (api-data result))))
          (print-unread-count token))
        (printf "Not logged in. Please login first with 'login' command.\n"))))


(define (cmd-view id)
  (let ((token (load-session-token)))
    (if token
        (let ((result (api:get-issue token id)))
          (cond
           ((api-error? result) (print-api-error result))
           (else
            (let ((atts (api:issue-attachments token id)))
              (format-issue-detail (api-data result)
                                   (if (api-error? atts) '() (api-data atts)))))))
        (printf "Not logged in. Please login first with 'login' command.\n"))))


(define (cmd-create)
  (let ((token (load-session-token)))
    (if token
        (let* ((title (prompt "Title"))
               (description (prompt-multiline "Description"))
               (status "Open")
               (priority (prompt "Priority (High/Medium/Low)"))
               (session (validate-session token))
               (user-id (session-user-id session))
               (projects (get-user-projects user-id)))
          (unless (null? projects)
            (printf "\nYour projects:\n")
            (for-each
             (lambda (project)
               (printf "  - ~A: ~A\n" (project-id project) (project-name project)))
             projects))
          (let* ((fields `((title . ,title)
                           (description . ,description)
                           (status . ,status)
                           (priority . ,priority)))
                 (result (api:create-issue token fields)))
            (cond
             ((api-error? result) (print-api-error result))
             (else
              (let ((issue-id (alist-get 'id (api-data result))))
                (printf "\nAssign to a project? (y/n) ")
                (flush-output)
                (let ((response (read-line)))
                  (when (string-ci=? response "y")
                    (let ((pid (prompt "Project ID")))
                      (let ((r2 (api:assign-issue-to-project token issue-id pid)))
                        (if (api-error? r2)
                            (print-api-error r2)
                            (printf "Issue assigned to project.\n"))))))
                (printf "Issue created with ID: ~A\n" issue-id)))
             ))
          )
        (printf "Not logged in. Please login first with 'login' command.\n"))
    ))


(define (cmd-update id)
  (let ((token (load-session-token)))
    (if token
        (let* ((result (api:get-issue token id)))
          (if (api-error? result)
              (print-api-error result)
              (let* ((issue-data (api-data result))
                     (current-fields (alist-get 'fields issue-data))
                     (session (validate-session token))
                     (user-id (session-user-id session))
                     (projects (get-user-projects user-id))
                     (title (prompt (string-append "Title [" (alist-get 'title current-fields) "]")))
                     (description (prompt-multiline
                                   (string-append "Description ["
                                                  (alist-get 'description current-fields)
                                                  "]")))
                     (status (prompt (string-append "Status ["
                                                    (alist-get 'status current-fields)
                                                    "]")))
                     (priority (prompt (string-append "Priority ["
                                                      (alist-get 'priority current-fields)
                                                      "]")))
                     (current-project (alist-ref 'project-id current-fields))
                     (project-prompt (if current-project
                                         (string-append "Project ID [" current-project "]")
                                         "Project ID (optional, press Enter to skip)"))
                     (project-id (begin
                                   (unless (null? projects)
                                     (printf "\nYour projects:\n")
                                     (for-each
                                      (lambda (project)
                                        (printf "  - ~A: ~A\n" (project-id project) (project-name project)))
                                      projects))
                                   (prompt project-prompt)))
                     (fields `((title . ,(if (string=? title "")
                                             (alist-get 'title current-fields)
                                             title))
                               (description . ,(if (string=? description "")
                                                  (alist-get 'description current-fields)
                                                  description))
                               (status . ,(if (string=? status "")
                                             (alist-get 'status current-fields)
                                             status))
                               (priority . ,(if (string=? priority "")
                                               (alist-get 'priority current-fields)
                                               priority))
                               ,@(if (and (string=? project-id "") (not current-project))
                                    '()
                                    `((project-id . ,(if (string=? project-id "")
                                                        current-project
                                                        project-id))))))
                     (r2 (api:update-issue token id fields)))
                (if (api-error? r2)
                    (print-api-error r2)
                    (printf "Issue updated: ~A\n" id)))))
        (printf "Not logged in. Please login first with 'login' command.\n"))))


(define (cmd-comment id text)
  (let ((token (load-session-token)))
    (if token
        (let* ((author (prompt "Your name"))
               (body (or text (prompt-multiline "Comment")))
               (result (api:comment-issue token id author body)))
          (if (api-error? result)
              (print-api-error result)
              (printf "Comment ~A added to issue ~A\n" (cadr result) id)))
        (printf "Not logged in. Please login first with 'login' command.\n"))))


(define (cmd-delete id)
  (let ((token (load-session-token)))
    (if token
        (let ((result (api:get-issue token id)))
          (if (api-error? result)
              (print-api-error result)
              (begin
                (printf "Are you sure you want to delete issue ~A? (y/n) " id)
                (flush-output)
                (let ((response (read-line)))
                  (if (string-ci=? response "y")
                      (let ((r2 (api:delete-issue token id)))
                        (if (api-error? r2)
                            (print-api-error r2)
                            (printf "Issue deleted: ~A\n" id)))
                      (printf "Deletion cancelled.\n"))))))
        (printf "Not logged in. Please login first with 'login' command.\n"))))


;;; Authentication commands

(define (cmd-register)
  (let ((username (prompt "Username"))
        (email (prompt "Email"))
        (password (prompt-password "Password: ")))
    (let ((result (api:register username email password)))
      (if (api-error? result)
          (print-api-error result)
          (printf "User registered: ~A\n"
                  (alist-get 'username (api-data result)))))))

(define (cmd-login)
  (let* ((username (prompt "Username"))
         (password (prompt-password "Password: "))
         (ttl (* 60 60 24 7))
         (result (api:login username password ttl)))
    (if (api-error? result)
        (print-api-error result)
        (let ((sess (api-data result)))
          (save-session-token (alist-get 'id sess))
          (printf "Logged in as: ~A\n" (alist-get 'username sess))
          (printf "Session valid until: ~A\n"
                  (seconds->string (alist-get 'expires sess) "%Y-%m-%d %H:%M:%S"))))))

(define (cmd-logout)
  (let ((token (load-session-token)))
    (if token
        (begin
          (api:logout token)
          (delete-session-file)
          (printf "Logged out successfully\n"))
        (printf "No active session\n"))))

(define (cmd-session-status)
  (let ((token (load-session-token)))
    (if token
        (let ((result (api:session-status token)))
          (if (api-error? result)
              (print-api-error result)
              (let ((sess (api-data result)))
                (printf "Logged in as: ~A\n" (alist-get 'username sess))
                (printf "Session created: ~A\n"
                        (seconds->string (alist-get 'created sess) "%Y-%m-%d %H:%M:%S"))
                (printf "Session expires: ~A\n"
                        (seconds->string (alist-get 'expires sess) "%Y-%m-%d %H:%M:%S")))))
        (printf "No active session\n"))))

(define (cmd-register-admin)
  (let ((token (load-session-token)))
    (if (or
         (= 0 (sqlite3:first-result (get-db) "SELECT COUNT(*) FROM users"))
         (and token
              (let ((result (api:session-status token)))
                (not (api-error? result)))
              (with-user-session token "manage_users" #t)))
        (let* ((username (prompt "Admin username"))
               (email (prompt "Admin email"))
               (password (prompt-password "Admin password: "))
               (result (if token
                           (api:register-admin token username email password)
                           (api:register username email password))))
          (if (api-error? result)
              (print-api-error result)
              ;; api:register-admin already assigns "admin" itself when
              ;; token is present; assign-role-to-user is idempotent
              ;; (INSERT OR IGNORE), so calling it unconditionally here
              ;; is harmless for that branch and is what actually grants
              ;; the role on the bootstrap (token = #f, zero-users)
              ;; branch, which otherwise falls through to plain
              ;; api:register and would leave the new user with only
              ;; the default "user" role despite the "Admin user
              ;; created" confirmation message below.
              (let ((user-data (api-data result)))
                (assign-role-to-user (alist-get 'id user-data) "admin")
                (printf "Admin user created: ~A\n"
                        (alist-get 'username user-data)))))
        (printf "Permission denied: You must be an admin to create new admins\n"))))


;;; Role/permission commands

(define (cmd-list-roles)
  (let ((token (load-session-token)))
    (if token
        (let ((result (api:list-roles token)))
          (if (api-error? result)
              (print-api-error result)
              (let ((roles (api-data result)))
                (if (null? roles)
                    (printf "No roles defined.\n")
                    (begin
                      (printf "ID                      | Name\n")
                      (printf "------------------------+----------------------\n")
                      (for-each
                       (lambda (role)
                         (printf "~A | ~A\n"
                                 (string-pad-right (car role) 23)
                                 (string-pad-right (cadr role) 20)))
                       roles))))))
        (printf "Not logged in. Please login first with 'login' command.\n"))))

(define (cmd-list-permissions)
  (let ((token (load-session-token)))
    (if token
        (let ((result (api:list-permissions token)))
          (if (api-error? result)
              (print-api-error result)
              (let ((perms (api-data result)))
                (if (null? perms)
                    (printf "No permissions defined.\n")
                    (begin
                      (printf "ID                      | Name\n")
                      (printf "------------------------+----------------------\n")
                      (for-each
                       (lambda (perm)
                         (printf "~A | ~A\n"
                                 (string-pad-right (car perm) 23)
                                 (string-pad-right (cadr perm) 20)))
                       perms))))))
        (printf "Not logged in. Please login first with 'login' command.\n"))))

(define (cmd-create-role)
  (let ((token (load-session-token)))
    (if token
        (let* ((name (prompt "Role name"))
               (description (prompt "Role description"))
               (result (api:create-role token name description)))
          (if (api-error? result)
              (print-api-error result)
              (printf "Role created: ~A\n" name)))
        (printf "Not logged in. Please login first with 'login' command.\n"))))

(define (cmd-create-permission)
  (let ((token (load-session-token)))
    (if token
        (let* ((name (prompt "Permission name"))
               (description (prompt "Permission description"))
               (result (api:create-permission token name description)))
          (if (api-error? result)
              (print-api-error result)
              (printf "Permission created: ~A\n" name)))
        (printf "Not logged in. Please login first with 'login' command.\n"))))

(define (cmd-assign-permission)
  (let ((token (load-session-token)))
    (if token
        (let* ((role-name (prompt "Role name"))
               (permission-name (prompt "Permission name"))
               (result (api:assign-permission token role-name permission-name)))
          (if (api-error? result)
              (print-api-error result)
              (printf "Permission ~A assigned to role ~A\n" permission-name role-name)))
        (printf "Not logged in. Please login first with 'login' command.\n"))))

(define (cmd-assign-role)
  (let ((token (load-session-token)))
    (if token
        (let* ((username (prompt "Username"))
               (role-name (prompt "Role name"))
               (result (api:assign-role token username role-name)))
          (if (api-error? result)
              (print-api-error result)
              (printf "Role ~A assigned to user ~A\n" role-name username)))
        (printf "Not logged in. Please login first with 'login' command.\n"))))

(define (cmd-list-user-roles)
  (let ((token (load-session-token)))
    (if token
        (let* ((username (prompt "Username"))
               (result (api:user-roles token username)))
          (if (api-error? result)
              (print-api-error result)
              (let ((roles (api-data result)))
                (if (null? roles)
                    (printf "User ~A has no roles assigned.\n" username)
                    (begin
                      (printf "Roles for user ~A:\n" username)
                      (for-each
                       (lambda (role)
                         (printf "  - ~A\n" role))
                       roles))))))
        (printf "Not logged in. Please login first with 'login' command.\n"))))

(define (cmd-list-user-permissions)
  (let ((token (load-session-token)))
    (if token
        (let* ((username (prompt "Username"))
               (result (api:user-permissions token username)))
          (if (api-error? result)
              (print-api-error result)
              (let ((perms (api-data result)))
                (if (null? perms)
                    (printf "User ~A has no permissions.\n" username)
                    (begin
                      (printf "Permissions for user ~A:\n" username)
                      (for-each
                       (lambda (perm)
                         (printf "  - ~A\n" perm))
                       perms))))))
        (printf "Not logged in. Please login first with 'login' command.\n"))))

(define (cmd-request-reset)
  (let* ((username-or-email (prompt "Username or email"))
         (result (api:request-reset username-or-email)))
    (if (api-error? result)
        (print-api-error result)
        (let ((tok (cadr result))
              (user-data (caddr result)))
          (printf "Password reset token for ~A:\n~A\n"
                  (alist-get 'username user-data) tok)
          (printf "This token will expire in 24 hours.\n")))))

(define (cmd-reset-password)
  (let* ((token (prompt "Reset token"))
         (new-password (prompt-password "New password: "))
         (confirm-password (prompt-password "Confirm password: ")))
    (if (string=? new-password confirm-password)
        (let ((result (api:reset-password token new-password)))
          (if (api-error? result)
              (print-api-error result)
              (printf "Password reset successfully for ~A.\n"
                      (alist-get 'username (api-data result)))))
        (printf "Passwords do not match.\n"))))


;;; Project commands

(define (cmd-create-project)
  (let ((token (load-session-token)))
    (if token
        (let* ((name (prompt "Project name"))
               (description (prompt-multiline "Project description"))
               (add-repo (begin
                           (printf "Add source code repository? (y/n) ")
                           (flush-output)
                           (string-ci=? (read-line) "y")))
               (repo-uri (if add-repo (prompt "Repository URI (e.g., https://github.com/user/repo)") ""))
               (repo-type (if (and add-repo (not (string=? repo-uri "")))
                             (begin
                               (printf "Repository type (git/svn): ")
                               (flush-output)
                               (read-line))
                             ""))
               (repo-needs-auth (if (and add-repo
                                         (not (string=? repo-uri "")))
                                    (begin
                                      (printf "Does this repository require authentication? (y/n) ")
                                      (flush-output)
                                      (string-ci=? (read-line) "y"))
                                    #f))
               (repo-creds (if repo-needs-auth
                               (prompt "Repository credentials (username:password)")
                               ""))
               (result (api:create-project token name description
                                            repo-uri repo-type repo-creds)))
          (if (api-error? result)
              (print-api-error result)
              (printf "Project created: ~A (~A)\n"
                      (alist-get 'name (api-data result))
                      (alist-get 'id (api-data result)))))
        (printf "Not logged in. Please login first with 'login' command.\n"))))

(define (cmd-list-projects)
  (let ((token (load-session-token)))
    (if token
        (let ((result (api:list-projects token)))
          (if (api-error? result)
              (print-api-error result)
              (let ((projects (api-data result)))
                (if (null? projects)
                    (printf "No projects found.\n")
                    (begin
                      (printf "ID                      | Name                    | Owner                   | Issues\n")
                      (printf "------------------------+-------------------------+-------------------------+--------\n")
                      (for-each
                       (lambda (p)
                         (let* ((pid (alist-get 'id p))
                                (owner-id (alist-get 'owner p))
                                (owner (get-user owner-id))
                                (owner-name (if owner (user-username owner) "Unknown"))
                                (issues (get-project-issues pid))
                                (issue-count (length issues)))
                           (printf "~A | ~A | ~A | ~A\n"
                                   (string-pad-right pid 23)
                                   (string-pad-right (alist-get 'name p) 24)
                                   (string-pad-right owner-name 24)
                                   issue-count)))
                       projects))))))
        (printf "Not logged in. Please login first with 'login' command.\n"))))

(define (cmd-view-project id)
  (let ((token (load-session-token)))
    (if token
        (let ((result (api:get-project token id)))
          (if (api-error? result)
              (print-api-error result)
              (let ((p (api-data result)))
                (format-project-detail p)
                (let ((owner (get-user (alist-get 'owner p))))
                  (printf "Owner: ~A\n"
                          (if owner (user-username owner) "Unknown")))
                (printf "\nIssues:\n")
                (let ((issues (get-project-issues (alist-get 'id p))))
                  (if (null? issues)
                      (printf "  No issues assigned to this project.\n")
                      (for-each
                       (lambda (issue)
                         (printf "  - ~A: ~A\n"
                                 (issue-id issue)
                                 (or (alist-ref 'title (issue-fields issue)) "")))
                       issues))))))
        (printf "Not logged in. Please login first with 'login' command.\n"))))

(define (cmd-add-project-member)
  (let ((token (load-session-token)))
    (if token
        (let* ((project-id (prompt "Project ID"))
               (username (prompt "Username"))
               (role (prompt "Role (member/manager)"))
               (result (api:add-project-member token project-id username role)))
          (if (api-error? result)
              (print-api-error result)
              (printf "Added ~A to project ~A with role ~A\n"
                       username project-id role)))
        (printf "Not logged in. Please login first with 'login' command.\n"))))

(define (cmd-assign-issue)
  (let ((token (load-session-token)))
    (if token
        (let* ((issue-id (prompt "Issue ID"))
               (project-id (prompt "Project ID"))
               (result (api:assign-issue-to-project token issue-id project-id)))
          (if (api-error? result)
              (print-api-error result)
              (printf "Issue ~A assigned to project ~A\n" issue-id project-id)))
        (printf "Not logged in. Please login first with 'login' command.\n"))))

(define (cmd-unassign-issue)
  (let ((token (load-session-token)))
    (if token
        (let* ((issue-id (prompt "Issue ID"))
               (project-id (prompt "Project ID"))
               (result (api:unassign-issue-from-project token issue-id project-id)))
          (if (api-error? result)
              (print-api-error result)
              (printf "Issue ~A removed from project ~A\n" issue-id project-id)))
        (printf "Not logged in. Please login first with 'login' command.\n"))))

(define (cmd-list-project-issues)
  (let ((token (load-session-token)))
    (if token
        (let* ((project-id (prompt "Project ID"))
               (result (api:list-project-issues token project-id)))
          (if (api-error? result)
              (print-api-error result)
              (let ((issues (api-data result)))
                (if (null? issues)
                    (printf "No issues found in project ~A.\n" project-id)
                    (begin
                      (printf "Project ID: ~A\n\n" project-id)
                      (format-issue-table issues))))))
        (printf "Not logged in. Please login first with 'login' command.\n"))))

(define (cmd-list-issue-projects)
  (let ((token (load-session-token)))
    (if token
        (let* ((issue-id (prompt "Issue ID"))
               (result (api:list-issue-projects token issue-id)))
          (if (api-error? result)
              (print-api-error result)
              (let ((projects (api-data result)))
                (if (null? projects)
                    (printf "Issue ~A does not belong to any projects.\n" issue-id)
                    (begin
                      (printf "Projects for issue: ~A\n\n" issue-id)
                      (printf "ID                      | Name                    | Owner\n")
                      (printf "------------------------+-------------------------+-------------------------\n")
                      (for-each
                       (lambda (p)
                         (let ((owner (get-user (alist-get 'owner p))))
                           (printf "~A | ~A | ~A\n"
                                   (string-pad-right (alist-get 'id p) 23)
                                   (string-pad-right (alist-get 'name p) 24)
                                   (string-pad-right (if owner (user-username owner) "Unknown") 24))))
                       projects))))))
        (printf "Not logged in. Please login first with 'login' command.\n"))))

(define (cmd-project-stats)
  (let ((token (load-session-token)))
    (if token
        (let* ((project-id (prompt "Project ID"))
               (result (api:project-stats token project-id)))
          (if (api-error? result)
              (print-api-error result)
              (let* ((stats (api-data result))
                     (project (get-project project-id))
                     (pname (if project (project-name project) project-id)))
                (printf "Statistics for project: ~A\n\n" pname)
                (printf "Total issues: ~A\n" (alist-ref 'total stats))
                (printf "Total comments: ~A\n\n" (alist-ref 'comments stats))
                (printf "Issues by status:\n")
                (for-each
                 (lambda (sc)
                   (printf "  ~A: ~A\n" (car sc) (cdr sc)))
                 (alist-ref 'status-counts stats))
                (printf "\nIssues by priority:\n")
                (for-each
                 (lambda (pc)
                   (printf "  ~A: ~A\n" (car pc) (cdr pc)))
                 (alist-ref 'priority-counts stats)))))
        (printf "Not logged in. Please login first with 'login' command.\n"))))

(define (cmd-update-project-repository)
  (let ((token (load-session-token)))
    (if token
        (let* ((pid (prompt "Project ID"))
               (project (get-project pid)))
          (if (not project)
              (printf "Project not found: ~A\n" pid)
              (let* ((current-uri (project-repository-uri project))
                     (current-type (project-repository-type project))
                     (prompt-with-default
                      (lambda (text default)
                        (printf "~A [~A]: " text default)
                        (flush-output)
                        (let ((input (read-line)))
                          (if (string=? input "") default input))))
                     (repo-uri (prompt-with-default "Repository URI"
                                                   (if current-uri current-uri "")))
                     (repo-type (prompt-with-default "Repository type (git/svn)"
                                                    (if current-type current-type "")))
                     (update-creds (begin
                                    (printf "Update credentials? (y/n) ")
                                    (flush-output)
                                    (string-ci=? (read-line) "y")))
                     (repo-creds (if update-creds
                                    (prompt "Repository credentials (username:password)")
                                    (project-repository-credentials project)))
                     (result (api:update-project-repo token pid repo-uri repo-type repo-creds)))
                (if (api-error? result)
                    (print-api-error result)
                    (printf "Project repository information updated.\n")))))
        (printf "Not logged in. Please login first with 'login' command.\n"))))

(define (cmd-project-activity)
  (let ((token (load-session-token)))
    (if token
        (let* ((project-id (prompt "Project ID"))
               (max-entries (begin
                               (printf "Maximum number of entries [10]: ")
                               (flush-output)
                               (let ((input (read-line)))
                                 (if (string=? input "")
                                     10
                                     (string->number input)))))
               (password (prompt-password "Password for repository access: "))
               (result (api:project-activity token project-id password max-entries)))
          (if (api-error? result)
              (print-api-error result)
              (let ((activity (api-data result)))
                (if (null? activity)
                    (printf "No activity found or unable to access repository.\n")
                    (begin
                      (printf "Recent activity:\n\n")
                      (printf "Commit      | Author            | Date              | Message\n")
                      (printf "------------+-------------------+-------------------+------------------\n")
                      (for-each
                       (lambda (entry)
                         (let ((commit (or (alist-ref 'commit entry) ""))
                               (author (or (alist-ref 'author entry) ""))
                               (date (or (alist-ref 'date entry) ""))
                               (message (or (alist-ref 'message entry) "")))
                           (printf "~A | ~A | ~A | ~A\n"
                                   (string-pad-right (if (> (string-length commit) 10)
                                                         (substring commit 0 10)
                                                         commit)
                                                    10)
                                   (string-pad-right (if (> (string-length author) 17)
                                                         (string-append (substring author 0 14) "...")
                                                         author)
                                                    17)
                                   (string-pad-right (if (> (string-length date) 17)
                                                         (substring date 0 17)
                                                         date)
                                                    17)
                                   (if (> (string-length message) 40)
                                       (string-append (substring message 0 37) "...")
                                       message))))
                       activity))))))
        (printf "Not logged in. Please login first with 'login' command.\n"))))

(define (cmd-my-projects)
  (let ((token (load-session-token)))
    (if token
        (let* ((result (api:my-projects token)))
          (if (api-error? result)
              (print-api-error result)
              (let* ((projects (api-data result))
                     (session (validate-session token))
                     (user-id (session-user-id session)))
                (if (null? projects)
                    (printf "You are not a member of any projects.\n")
                    (begin
                      (printf "Your projects:\n\n")
                      (printf "ID                      | Name                    | Role              | Issues\n")
                      (printf "------------------------+-------------------------+-------------------+--------\n")
                      (for-each
                       (lambda (p)
                         (let* ((pid (alist-get 'id p))
                                (issues (get-project-issues pid))
                                (issue-count (length issues))
                                (role (if (string=? (alist-get 'owner p) user-id)
                                         "Owner"
                                         (let ((member (find (lambda (m) (string=? (car m) user-id))
                                                              (alist-get 'members p))))
                                           (if member (cadr member) "Member")))))
                           (printf "~A | ~A | ~A | ~A\n"
                                   (string-pad-right pid 23)
                                   (string-pad-right (alist-get 'name p) 24)
                                   (string-pad-right role 18)
                                   issue-count)))
                       projects))))))
        (printf "Not logged in. Please login first with 'login' command.\n"))))

(define (cmd-my-issues)
  (let ((token (load-session-token)))
    (if token
        (let ((result (api:my-issues token)))
          (if (api-error? result)
              (print-api-error result)
              (let ((issues (api-data result)))
                (if (null? issues)
                    (printf "No issues found in your projects.\n")
                    (begin
                      (printf "Issues in your projects:\n\n")
                      (printf "ID                 | Project            | Title              | Status\n")
                      (printf "-------------------+--------------------+--------------------+------------\n")
                      (for-each
                       (lambda (a)
                         (let* ((id (alist-get 'id a))
                                (fields (alist-get 'fields a))
                                (title (alist-get 'title fields))
                                (status (alist-get 'status fields))
                                (pid (alist-ref 'project-id fields))
                                (project (if pid (get-project pid) #f))
                                (project-name (if project (project-name project) "Unknown")))
                           (printf "~A | ~A | ~A | ~A\n"
                                   (string-pad-right (if (> (string-length id) 18)
                                                       (string-append (substring id 0 15) "...")
                                                       id)
                                                   18)
                                   (string-pad-right (if (> (string-length project-name) 18)
                                                       (string-append (substring project-name 0 15) "...")
                                                       project-name)
                                                   18)
                                   (string-pad-right (if (> (string-length title) 18)
                                                       (string-append (substring title 0 15) "...")
                                                       title)
                                                   18)
                                   (string-pad-right status 10))))
                       issues))))))
        (printf "Not logged in. Please login first with 'login' command.\n"))))


;;; Label commands

(define (cmd-create-label)
  (let ((token (load-session-token)))
    (if token
        (let* ((name (prompt "Label name"))
               (color (prompt "Color (e.g. #ff0000)"))
               (pid (prompt "Project ID (leave blank for global)"))
               (result (api:create-label token name color pid)))
          (if (api-error? result)
              (print-api-error result)
              (printf "Label created: ~A (~A)\n"
                      (alist-get 'name (api-data result))
                      (alist-get 'id (api-data result)))))
        (printf "Not logged in. Please login first with 'login' command.\n"))))

(define (cmd-list-labels)
  (let ((token (load-session-token)))
    (if token
        (let* ((filter-input (prompt "Filter by project ID (leave blank for all)"))
               (pid (if (string=? filter-input "") #f filter-input))
               (result (api:list-labels token pid)))
          (if (api-error? result)
              (print-api-error result)
              (let ((labels (api-data result)))
                (if (null? labels)
                    (printf "No labels found.\n")
                    (format-label-table labels)))))
        (printf "Not logged in. Please login first with 'login' command.\n"))))

(define (cmd-delete-label id)
  (let ((token (load-session-token)))
    (if token
        (let ((lbl (get-label id)))
          (if (not lbl)
              (printf "Label not found: ~A\n" id)
              (begin
                (printf "Are you sure you want to delete label '~A'? (y/n) "
                        (label-name lbl))
                (flush-output)
                (let ((response (read-line)))
                  (if (string-ci=? response "y")
                      (let ((result (api:delete-label token id)))
                        (if (api-error? result)
                            (print-api-error result)
                            (printf "Label deleted: ~A\n" id)))
                      (printf "Deletion cancelled.\n"))))))
        (printf "Not logged in. Please login first with 'login' command.\n"))))

(define (cmd-label-issue)
  (let ((token (load-session-token)))
    (if token
        (let* ((iid (prompt "Issue ID"))
               (lid (prompt "Label ID"))
               (result (api:label-issue token iid lid)))
          (if (api-error? result)
              (print-api-error result)
              (printf "Label added to issue ~A\n" iid)))
        (printf "Not logged in. Please login first with 'login' command.\n"))))

(define (cmd-unlabel-issue)
  (let ((token (load-session-token)))
    (if token
        (let* ((iid (prompt "Issue ID"))
               (lid (prompt "Label ID"))
               (result (api:unlabel-issue token iid lid)))
          (if (api-error? result)
              (print-api-error result)
              (printf "Label removed from issue ~A\n" iid)))
        (printf "Not logged in. Please login first with 'login' command.\n"))))

(define (cmd-issue-labels id)
  (let ((token (load-session-token)))
    (if token
        (let ((result (api:issue-labels token id)))
          (if (api-error? result)
              (print-api-error result)
              (let ((labels (api-data result)))
                (if (null? labels)
                    (printf "Issue ~A has no labels.\n" id)
                    (begin
                      (printf "Labels for issue ~A:\n" id)
                      (for-each
                       (lambda (a)
                         (printf "  ~A  ~A  ~A\n"
                                 (alist-get 'id a)
                                 (alist-get 'name a)
                                 (alist-get 'color a)))
                       labels))))))
        (printf "Not logged in. Please login first with 'login' command.\n"))))

(define (cmd-label-issues id)
  (let ((token (load-session-token)))
    (if token
        (let ((result (api:label-issues token id)))
          (if (api-error? result)
              (print-api-error result)
              (let ((issue-ids (api-data result)))
                (if (null? issue-ids)
                    (printf "No issues with this label.\n")
                    (begin
                      (printf "Issues with this label:\n\n")
                      (printf "ID                      | Title                   | Status\n")
                      (printf "------------------------+-------------------------+------------\n")
                      (for-each
                       (lambda (iid)
                         (let ((issue (get-issue iid)))
                           (when issue
                             (let* ((fields (issue-fields issue))
                                    (title (or (alist-ref 'title fields) ""))
                                    (status (or (alist-ref 'status fields) "")))
                               (printf "~A | ~A | ~A\n"
                                       (string-pad-right iid 23)
                                       (string-pad-right
                                        (if (> (string-length title) 24)
                                            (string-append (substring title 0 21) "...")
                                            title)
                                        24)
                                       (string-pad-right status 10))))))
                       issue-ids))))))
        (printf "Not logged in. Please login first with 'login' command.\n"))))


;;; Relation commands

(define valid-relation-types
  '("blocks" "blocked-by" "depends-on" "depended-by" 
    "duplicates" "duplicated-by" "relates-to"))

(define (cmd-add-relation)
  (let ((token (load-session-token)))
    (if token
        (let* ((source-id (prompt "Source issue ID"))
               (target-id (prompt "Target issue ID")))
          (printf "\nValid relation types:\n")
          (for-each
           (lambda (t) (printf "  - ~A\n" t))
           valid-relation-types)
          (let ((type-str (prompt "\nRelation type")))
            (if (member type-str valid-relation-types)
                (let ((result (api:add-relation token source-id target-id type-str)))
                  (if (api-error? result)
                      (print-api-error result)
                      (printf "Relation added: ~A ~A ~A\n"
                              source-id type-str target-id)))
                (printf "Invalid relation type: ~A\n" type-str))))
        (printf "Not logged in. Please login first with 'login' command.\n"))))

(define (cmd-remove-relation)
  (let ((token (load-session-token)))
    (if token
        (let* ((relation-id (prompt "Relation ID")))
          (printf "Are you sure you want to delete relation ~A? (y/n) " relation-id)
          (flush-output)
          (let ((response (read-line)))
            (if (string-ci=? response "y")
                (let ((result (api:remove-relation token relation-id)))
                  (if (api-error? result)
                      (print-api-error result)
                      (printf "Relation removed: ~A\n" relation-id)))
                (printf "Deletion cancelled.\n"))))
        (printf "Not logged in. Please login first with 'login' command.\n"))))

(define (cmd-issue-relations id)
  (let ((token (load-session-token)))
    (if token
        (let ((result (api:issue-relations token id)))
          (if (api-error? result)
              (print-api-error result)
              (let ((rels (api-data result)))
                (if (null? rels)
                    (printf "Issue ~A has no relations.\n" id)
                    (format-relation-table rels id)))))
        (printf "Not logged in. Please login first with 'login' command.\n"))))


;;; Search commands

(define (cmd-search query-string)
  (let ((token (load-session-token)))
    (if token
        (let ((result (api:search-issues token query-string)))
          (if (api-error? result)
              (print-api-error result)
              (let ((issues (api-data result)))
                (if (null? issues)
                    (printf "No issues found matching the search criteria.\n")
                    (begin
                      (printf "Found ~A issue(s):\n\n" (length issues))
                      (format-issue-table issues))))))
        (printf "Not logged in. Please login first with 'login' command.\n"))))

(define (cmd-search-interactive)
  (let ((token (load-session-token)))
    (if token
        (begin
          (printf "\nAdvanced Search\n")
          (printf "===============\n\n")
          (printf "Search operators:\n")
          (printf "  :  equals (e.g., status:open)\n")
           (printf "  ~~  contains (e.g., title~~bug)\n")
          (printf "  ^  starts with (e.g., title^feat)\n")
          (printf "  $  ends with\n")
          (printf "  >  greater than (e.g., created>2024-01-01)\n")
          (printf "  <  less than\n")
          (printf "  >= greater than or equal\n")
          (printf "  <= less than or equal\n\n")
          (printf "Searchable fields:\n")
          (printf "  title, description, status, priority, assignee\n")
          (printf "  project (by ID or name), label (by ID or name), created (timestamp)\n")
          (printf "  Or use free text to search in title and description\n\n")
          (printf "Examples:\n")
          (printf "  'status:open priority:high'\n")
          (printf "  'project:myproject status:closed'\n")
           (printf "  'title~~crash created>1700000000'\n")
          (printf "  'label:bug'\n\n")
          (let ((query (prompt "Enter search query (or press Enter to cancel)")))
            (if (string=? query "")
                (printf "Search cancelled.\n")
                (cmd-search query))))
        (printf "Not logged in. Please login first with 'login' command.\n"))))


;;; Attachment commands
;;
;; Each takes its arguments from the command line and prompts only for
;; those that are missing.

;; The n-th argument, or the answer to prompting with label.
(define (arg-or-prompt args n label)
  (if (> (length args) n) (list-ref args n) (prompt label)))

(define (with-token proc)
  (let ((token (load-session-token)))
    (if token
        (proc token)
        (printf "Not logged in. Please login first with 'login' command.\n"))))

(define (print-attachment a)
  (printf "  Attachment ID: ~A\n" (alist-get 'id a))
  (printf "  Issue ID: ~A\n" (alist-get 'issue-id a))
  (when (alist-ref 'comment-id a)
    (printf "  Comment ID: ~A\n" (alist-ref 'comment-id a)))
  (printf "  Filename: ~A\n" (alist-get 'filename a))
  (printf "  Content type: ~A\n" (alist-get 'content-type a))
  (printf "  Size: ~A\n" (format-file-size (alist-get 'size a)))
  (printf "  SHA-256: ~A\n" (alist-get 'sha256 a))
  (when (alist-ref 'uploader a)
    (printf "  Added by: ~A\n" (alist-ref 'uploader a)))
  (printf "  Added: ~A\n" (format-timestamp (alist-get 'created-at a))))

;; attach-file <issue-id> <path> [comment-id]
(define (cmd-attach-file args)
  (with-token
   (lambda (token)
     (let* ((issue-id (arg-or-prompt args 0 "Issue ID"))
            (filepath (arg-or-prompt args 1 "File path"))
            (comment-id (and (> (length args) 2) (list-ref args 2)))
            (result (if comment-id
                        (api:attach-file token issue-id filepath comment-id)
                        (api:attach-file token issue-id filepath))))
       (if (api-error? result)
           (print-api-error result)
           (begin
             (printf "File attached successfully.\n")
             (print-attachment (api-data result))))))))

(define (cmd-view-attachment id)
  (with-token
   (lambda (token)
     (let ((result (api:attachment-info token id)))
       (if (api-error? result)
           (print-api-error result)
           (print-attachment (api-data result)))))))

;; download-attachment <id> [output-path]; the output path defaults to the
;; current directory, under the attachment's file name.
(define (cmd-download-attachment args)
  (with-token
   (lambda (token)
     (let* ((attachment-id (arg-or-prompt args 0 "Attachment ID"))
            (output-path (if (> (length args) 1) (list-ref args 1) "."))
            (result (api:download-attachment token attachment-id output-path)))
       (if (api-error? result)
           (print-api-error result)
           (printf "Attachment saved to: ~A\n" (cadr result)))))))

(define (print-attachment-list result empty-message heading)
  (if (api-error? result)
      (print-api-error result)
      (let ((attachments (api-data result)))
        (if (null? attachments)
            (printf "~A\n" empty-message)
            (begin
              (printf "~A\n\n" heading)
              (format-attachment-table attachments))))))

(define (cmd-issue-attachments args)
  (with-token
   (lambda (token)
     (let ((issue-id (arg-or-prompt args 0 "Issue ID")))
       (print-attachment-list (api:issue-attachments token issue-id)
                              (format "No attachments found for issue ~A" issue-id)
                              (format "Attachments for issue ~A:" issue-id))))))

(define (cmd-comment-attachments args)
  (with-token
   (lambda (token)
     (let ((comment-id (arg-or-prompt args 0 "Comment ID")))
       (print-attachment-list (api:comment-attachments token comment-id)
                              (format "No attachments found for comment ~A" comment-id)
                              (format "Attachments for comment ~A:" comment-id))))))

(define (cmd-delete-attachment id)
  (with-token
   (lambda (token)
     (let ((result (api:attachment-info token id)))
       (if (api-error? result)
           (print-api-error result)
           (begin
             (printf "Are you sure you want to delete attachment '~A'? (y/n) "
                     (alist-get 'filename (api-data result)))
             (flush-output)
             (let ((response (read-line)))
               (if (and (string? response) (string-ci=? (string-trim-both response) "y"))
                   (let ((r2 (api:delete-attachment token id)))
                     (if (api-error? r2)
                         (print-api-error r2)
                         (printf "Attachment deleted: ~A\n" id)))
                   (printf "Deletion cancelled.\n")))))))))


;;; Notification commands

(define (print-unread-count token)
  (let ((result (api:unread-count token)))
    (when (and (not (api-error? result)) (> (cadr result) 0))
      (printf "\n~A unread notification~A (see 'notifications')\n"
              (cadr result) (if (= (cadr result) 1) "" "s")))))

;; One notification: unread marker, time and issue title, then the
;; change and the notification's id.
(define (format-notification n)
  (printf "~A ~A  ~A\n    ~A\n    [~A]\n"
          (if (alist-ref 'read n) " " "*")
          (format-timestamp (alist-get 'created-at n))
          (alist-get 'issue-title n)
          (alist-get 'summary n)
          (alist-get 'id n)))

;; notifications [all]: unread notifications, or all with "all".
(define (cmd-notifications args)
  (with-token
   (lambda (token)
     (let* ((all (and (pair? args) (string=? (car args) "all")))
            (result (api:notifications token unread-only: (not all) limit: 100)))
       (cond ((api-error? result) (print-api-error result))
             ((null? (api-data result))
              (printf (if all "No notifications.\n" "No unread notifications.\n")))
             (else (for-each format-notification (api-data result))))))))

(define (cmd-mark-read args)
  (with-token
   (lambda (token)
     (let ((result (api:mark-notification-read token (arg-or-prompt args 0 "Notification ID"))))
       (if (api-error? result)
           (print-api-error result)
           (printf "Marked read.\n"))))))

(define (cmd-mark-all-read)
  (with-token
   (lambda (token)
     (let ((result (api:mark-all-read token)))
       (if (api-error? result)
           (print-api-error result)
           (printf "Marked ~A notification(s) read.\n" (cadr result)))))))

;; Run the API call (proc token id) on the first argument and print message.
(define (watch-command args label proc message)
  (with-token
   (lambda (token)
     (let* ((id (arg-or-prompt args 0 label))
            (result (proc token id)))
       (if (api-error? result)
           (print-api-error result)
           (printf message id))))))

(define (cmd-watchers args)
  (with-token
   (lambda (token)
     (let* ((id (arg-or-prompt args 0 "Issue ID"))
            (result (api:issue-watchers token id)))
       (cond ((api-error? result) (print-api-error result))
             ((null? (api-data result)) (printf "Nobody watches issue ~A.\n" id))
             (else (printf "Watching issue ~A: ~A\n" id
                           (string-intersperse (api-data result) ", "))))))))

;; feed-url [regenerate]: the Atom feed addresses of the logged-in user.
;; They are relative to the web server unless SCRUTINY_WEB_URL names it.
(define (cmd-feed-url args)
  (with-token
   (lambda (token)
     (let ((result (if (and (pair? args) (string=? (car args) "regenerate"))
                       (api:regenerate-feed-token token)
                       (api:feed-token token)))
           (base (or (get-environment-variable "SCRUTINY_WEB_URL") "")))
       (if (api-error? result)
           (print-api-error result)
           (let ((prefix (string-append base "/feeds/" (cadr result))))
             (printf "Notifications: ~A/notifications.atom\n" prefix)
             (printf "One issue:     ~A/issues/<issue-id>.atom\n" prefix)
             (printf "Anyone with these addresses can read the feeds; 'feed-url regenerate' replaces them.\n")))))))


;;; Help

(define (show-help)
  (printf "Scrutiny CLI - Command-line interface for the Scrutiny issue tracker\n\n")
  (printf "Usage: scrutiny-cli.scm <command> [options]\n\n")
  (printf "Issue commands:\n")
  (printf "  list                  List all issues\n")
  (printf "  view <id>             View an issue\n")
  (printf "  create                Create a new issue\n")
  (printf "  update <id>           Update an issue\n")
  (printf "  comment <id> [text]   Add a comment to an issue\n")
  (printf "  delete <id>           Delete an issue\n")
  (printf "  search [query]        Search issues (interactive if no query)\n")
  (printf "\nUser commands:\n")
  (printf "  login                 Login and create a session\n")
  (printf "  logout                Logout and terminate the session\n")
  (printf "  session               Show current session status\n")
  (printf "  request-reset         Request password reset token\n")
  (printf "  reset-password        Password reset with reset token\n")
  (printf "  register              Register a new user\n")
  (printf "  register-admin        Create administrator\n")
  (printf "\nRole and permission commands:\n")
  (printf "  roles                 List all roles\n")
  (printf "  permissions           List all permissions\n")
  (printf "  create-role           Create a new role\n")
  (printf "  create-permission     Create a new permission\n")
  (printf "  assign-permission     Assign a permission to a role\n")
  (printf "  assign-role           Assign a role to a user\n")
  (printf "  user-roles            List a user's roles\n")
  (printf "  user-permissions      List a user's permissions\n")
  (printf "\nProject commands:\n")
  (printf "  projects              List all projects\n")
  (printf "  my-projects           List your projects\n")
  (printf "  my-issues             List your issues across projects\n")
  (printf "  create-project        Create a new project\n")
  (printf "  view-project <id>     View project details\n")
  (printf "  add-project-member    Add a member to a project\n")
  (printf "  assign-issue          Assign an issue to a project\n")
  (printf "  unassign-issue        Remove an issue from a project\n")
  (printf "  project-issues        List all issues in a project\n")
  (printf "  issue-projects        List all projects an issue belongs to\n")
  (printf "  project-stats         Show statistics for a project\n")
  (printf "  update-project-repo   Update project repository information\n")
  (printf "  project-activity      Show recent activity from the project repository\n")
  (printf "\nLabel commands:\n")
  (printf "  create-label          Create a new label\n")
  (printf "  labels                List all labels (optionally filtered by project)\n")
  (printf "  delete-label <id>     Delete a label\n")
  (printf "  label-issue           Add a label to an issue\n")
  (printf "  unlabel-issue         Remove a label from an issue\n")
  (printf "  issue-labels <id>     List labels on an issue\n")
  (printf "  label-issues <id>     List issues with a given label\n")
  (printf "\nRelation commands:\n")
  (printf "  add-relation          Add a relation between two issues\n")
  (printf "  remove-relation       Remove a relation by ID\n")
  (printf "  issue-relations <id>  List relations for an issue\n")
  (printf "\nAttachment commands:\n")
  (printf "  attach-file <issue-id> <path> [comment-id]\n")
  (printf "                        Attach a file to an issue or one of its comments\n")
  (printf "  issue-attachments <id> List the files attached to an issue\n")
  (printf "  comment-attachments <id> List the files attached to a comment\n")
  (printf "  view-attachment <id>  View attachment details\n")
  (printf "  download-attachment <id> [path]\n")
  (printf "                        Save an attachment (default: current directory)\n")
  (printf "  delete-attachment <id> Delete an attachment\n")
  (printf "\nDatabase commands (file defaults to scrutiny.db):\n")
  (printf "  db-status [file]      Show the schema version and pending migrations\n")
  (printf "  db-migrate [file]     Back up if needed, apply pending migrations, exit\n")
  (printf "  db-backup [file]      Write a backup copy of the database\n")
  (printf "  db-verify [file]      Compare the schema with its recorded version\n")
  (printf "\nNotification commands:\n")
  (printf "  notifications [all]   List unread (or all) notifications\n")
  (printf "  mark-read <id>        Mark a notification read\n")
  (printf "  mark-all-read         Mark every notification read\n")
  (printf "  watch <issue-id>      Be notified of changes to an issue\n")
  (printf "  unwatch <issue-id>    Stop being notified of an issue\n")
  (printf "  watchers <issue-id>   List who watches an issue\n")
  (printf "  watch-project <id>    Be notified of issues created in or added to a project\n")
  (printf "  unwatch-project <id>  Stop watching a project\n")
  (printf "  feed-url [regenerate] Show (or replace) your Atom feed addresses\n")
  (printf "\nGeneral commands:\n")
  (printf "  help                  Show this help message\n"))

;;; Initialize authentication
(define (init-auth)
  (let ((auth-provider (create-local-auth-provider (get-db))))
    (set-auth-provider! auth-provider)))

;; Initialize session management
(define (init-session)
  (let ((session-provider (create-db-session-provider (get-db))))
    (set-session-provider! session-provider)))

;;; Database commands
;;
;; These open the database file themselves, before the usual startup
;; migrates it, so that its state can be inspected first.

(define (migration-error-message e)
  ((condition-property-accessor 'exn 'message) e))

;; Run thunk; on a schema migration error print its message and exit 1.
(define (exit-on-migration-error thunk)
  (condition-case (thunk)
    (e (schema-migration)
       (printf "Error: ~a\n" (migration-error-message e))
       (exit 1))))

(define (cmd-db command args)
  (let* ((file (if (null? args) (*db-file*) (car args)))
         (open (lambda ()
                 (unless (or (string=? command "db-migrate") (file-exists? file))
                   (printf "Error: no database at ~a\n" file)
                   (exit 1))
                 (sqlite3:open-database file))))
    (cond
     ((string=? command "db-status")
      (let ((db (open)))
        (printf "Database: ~a\n" file)
        (printf "Schema:   ~a\n" (schema-status->string (database-status db)))
        (printf "Latest:   ~a\n" latest-version)))
     ((string=? command "db-migrate")
      (let ((db (open)))
        (exit-on-migration-error
         (lambda ()
           (let ((v (migrate-db! db db-file: file
                                 report: (lambda (msg) (printf "~a\n" msg)))))
             (printf "database ~a migrated to version ~a\n" file v))))))
     ((string=? command "db-backup")
      (let ((db (open)))
        (printf "backup written to ~a\n" (backup-db! db file))))
     ((string=? command "db-verify")
      (let* ((db (open))
             (st (database-status db)))
        (if (status-legacy? st)
            (begin
              (printf "Error: ~a; run db-migrate to adopt it\n"
                      (schema-status->string st))
              (exit 1))
            (let ((diff (verify-schema db)))
              (if (null? diff)
                  (printf "schema matches version ~a\n" (applied-version db))
                  (begin
                    (printf "schema differs from version ~a:\n" (applied-version db))
                    (for-each (lambda (d) (printf "  ~a\n" d)) diff)
                    (exit 1))))))))))

(define db-commands '("db-status" "db-migrate" "db-backup" "db-verify"))

;;; Main function

(define (main args)
  (if (and (pair? args) (member (car args) db-commands))
      (cmd-db (car args) (cdr args))
      (run-command args)))

(define (run-command args)

  (exit-on-migration-error ensure-db)

  (init-auth)
  (init-session)
  (init-project-db (get-db))
  (init-label-db (get-db))
  (init-relation-db (get-db))
  (init-search-db (get-db))
  
  (maybe-refresh-session)
  
  (if (null? args)
      (show-help)
      (let* ((command (car args))
             (args (cdr args)))
        (case (string->symbol command)
          ((list)     (cmd-list))
          ((view)     (if (null? args)
                          (printf "Error: view command requires an issue ID\n")
                          (cmd-view (car args))))
          ((create) (cmd-create))
          ((update) (if (null? args)
                        (printf "Error: update command requires an issue ID\n")
                        (cmd-update (car args))))
          ((comment) (if (null? args)
                         (printf "Error: comment command requires an issue ID\n")
                         (cmd-comment (car args) (if (null? (cdr args)) #f (cadr args)))))
           ((delete) (if (null? args)
                         (printf "Error: delete command requires an issue ID\n")
                         (cmd-delete (car args))))
           ((search) (if (null? args)
                         (cmd-search-interactive)
                         (cmd-search (string-join args " "))))
           
           ;; Project management
          ((projects)           (cmd-list-projects))
          ((my-projects)        (cmd-my-projects))
          ((my-issues)          (cmd-my-issues))
          ((create-project)     (cmd-create-project))
          ((view-project)       (if (null? args)
                                  (printf "Error: view-project command requires a project ID\n")
                                  (cmd-view-project (car args))))
          ((add-project-member) (cmd-add-project-member))
          ((assign-issue)       (cmd-assign-issue))
          ((unassign-issue)     (cmd-unassign-issue))
          ((project-issues)     (cmd-list-project-issues))
          ((issue-projects)     (cmd-list-issue-projects))
          ((project-stats)      (cmd-project-stats))
          ((update-project-repo)    (cmd-update-project-repository))
          ((project-activity)       (cmd-project-activity))
          
          ;; user and session management
          ((register)       (cmd-register))
          ((register-admin) (cmd-register-admin))
          ((login)          (cmd-login))
          ((logout)         (cmd-logout))
          ((session)        (cmd-session-status))
          ((request-reset)  (cmd-request-reset))
          ((reset-password) (cmd-reset-password))
          
          ;; role management commands
          ((roles)               (cmd-list-roles))
          ((permissions)         (cmd-list-permissions))
          ((create-role)         (cmd-create-role))
          ((create-permission)   (cmd-create-permission))
          ((assign-permission)   (cmd-assign-permission))
          ((assign-role)         (cmd-assign-role))
          ((user-roles)          (cmd-list-user-roles))
          ((user-permissions)    (cmd-list-user-permissions))
           ;; label management
           ((create-label)  (cmd-create-label))
           ((labels)        (cmd-list-labels))
           ((delete-label)  (if (null? args)
                                (printf "Error: delete-label requires a label ID\n")
                                (cmd-delete-label (car args))))
           ((label-issue)   (cmd-label-issue))
           ((unlabel-issue) (cmd-unlabel-issue))
           ((issue-labels)  (if (null? args)
                                (printf "Error: issue-labels requires an issue ID\n")
                                (cmd-issue-labels (car args))))
           ((label-issues)  (if (null? args)
                                (printf "Error: label-issues requires a label ID\n")
                                (cmd-label-issues (car args))))
           ;; relation management
           ((add-relation)     (cmd-add-relation))
           ((remove-relation)  (cmd-remove-relation))
           ((issue-relations)  (if (null? args)
                                   (printf "Error: issue-relations requires an issue ID\n")
                                   (cmd-issue-relations (car args))))
           
           ;; attachment management
           ((attach-file)      (cmd-attach-file args))
           ((issue-attachments) (cmd-issue-attachments args))
           ((notifications)    (cmd-notifications args))
           ((mark-read)        (cmd-mark-read args))
           ((mark-all-read)    (cmd-mark-all-read))
           ((watch)            (watch-command args "Issue ID" api:watch-issue
                                              "Watching issue ~A.\n"))
           ((unwatch)          (watch-command args "Issue ID" api:unwatch-issue
                                              "No longer watching issue ~A.\n"))
           ((watchers)         (cmd-watchers args))
           ((watch-project)    (watch-command args "Project ID" api:watch-project
                                              "Watching project ~A.\n"))
           ((unwatch-project)  (watch-command args "Project ID" api:unwatch-project
                                              "No longer watching project ~A.\n"))
           ((feed-url)         (cmd-feed-url args))
           ((view-attachment)  (if (null? args)
                                   (printf "Error: view-attachment requires an attachment ID\n")
                                   (cmd-view-attachment (car args))))
           ((download-attachment) (cmd-download-attachment args))
           ((comment-attachments) (cmd-comment-attachments args))
           ((delete-attachment)  (if (null? args)
                                     (printf "Error: delete-attachment requires an attachment ID\n")
                                     (cmd-delete-attachment (car args))))

            ((help) (show-help))
           (else (printf "Unknown command: ~A\n\n" command)
                 (show-help))))))

;; Run the main function with command-line arguments
(main (command-line-arguments))
