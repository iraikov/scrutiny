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
;;   help                  Show this help message

(import scheme 
        (chicken base)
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
        (prefix sqlite3 sqlite3:)
         scrutiny-lib
         auth-interface
         local-auth-provider
         session-interface
         db-session-provider
         project-management
         label-management
         issue-relations
         advanced-search)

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

;; Initialize session management
(define (init-session)
  (let ((session-provider (create-db-session-provider (get-db))))
    (set-session-provider! session-provider)))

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
          ;; If session will expire in less than 1 hour, refresh it
          (let ((now (current-seconds))
                (expires (session-expires session)))
            (when (< (- expires now) (* 60 60 1))
              (let ((refreshed-session (refresh-session token)))
                (when refreshed-session
                  (save-session-token (session-id refreshed-session)))))))))))


;; CLI commands

(define (cmd-list)
  (let ((token (load-session-token)))
    (if token
        ;; Attempt to use session
        (with-user-session
         token "list_issues"
         (let ((issues (list-issues)))
           (if (null? issues)
               (printf "No issues found.\n")
               (begin
                 (printf "ID                      | Title                  | Status     | Comments\n")
                 (printf "------------------------+------------------------+------------+----------\n")
                 (for-each 
                  (lambda (issue)
                    (let* ((id (issue-id issue))
                           (fields (issue-fields issue))
                           (title (or (alist-ref 'title fields) ""))
                           (status (or (alist-ref 'status fields) ""))
                           (comment-count (length (issue-comments issue))))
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
                  issues)))))
        (printf "Not logged in. Please login first with 'login' command.\n"))))


(define (cmd-view id)
  (let ((token (load-session-token)))
    (if token
        ;; Attempt to use session
        (with-user-session
         token "view_issue"
         (let ((issue (get-issue id)))
           (if issue
               (begin
                 (printf "Issue ID: ~A\n" (issue-id issue))
                 (printf "Created: ~A\n\n" (format-timestamp (issue-timestamp issue)))
                 
                 (for-each 
                  (lambda (field)
                    (printf "~A: ~A\n" (car field) (cdr field)))
                  (issue-fields issue))
                 
                 (printf "\nComments:\n")
                 (if (null? (issue-comments issue))
                     (printf "  No comments.\n")
                     (let loop ((comments (issue-comments issue))
                                (i 1))
                       (if (null? comments)
                           (void)
                           (let ((comment (car comments)))
                             (printf "  ~A. ~A (~A) - ~A\n" 
                                     i 
                                     (comment-author comment) 
                                     (format-timestamp (comment-timestamp comment))
                                     (comment-body comment))
                             (loop (cdr comments) (+ i 1)))))))
               (printf "Issue not found: ~A\n" id))))
        (printf "Not logged in. Please login first with 'login' command.\n"))))
        
        
(define (cmd-create)
  (let ((token (load-session-token)))
    (if token
        ;; Attempt to use session
        (with-user-session
         token "create_issue"
         (let* ((title (prompt "Title"))
                (description (prompt-multiline "Description"))
                (status "Open")
                (priority (prompt "Priority (High/Medium/Low)"))
                
                ;; Show available projects
                (session (validate-session token))
                (user-id (session-user-id session))
                (projects (get-user-projects user-id)))
           
           ;; Display available projects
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
                  (id (generate-id))
                  (timestamp (current-seconds))
                  (issue (make-issue id timestamp fields '())))
             
             ;; Save the issue
             (save-issue issue)
             
             ;; Ask if user wants to assign to a project
             (printf "\nAssign to a project? (y/n) ")
             (flush-output)
             (let ((response (read-line)))
               (when (string-ci=? response "y")
                 (let ((project-id (prompt "Project ID")))
                   (let ((project (get-project project-id)))
                     (if project
                         (begin
                           (assign-issue-to-project id project-id)
                           (printf "Issue assigned to project: ~A\n" (project-name project)))
                         (printf "Project not found. Issue created without project assignment.\n"))))))
             
             (printf "Issue created with ID: ~A\n" id))))
        (printf "Not logged in. Please login first with 'login' command.\n"))))


;; Update issue information
(define (cmd-update id)
  (let ((token (load-session-token)))
    (if token
        ;; Attempt to use session
        (with-user-session
         token "update_issue"
         (let ((issue (get-issue id)))
           (if issue
               (let* (
                      ;; Obtain available projects
                      (session (validate-session token))
                      (user-id (session-user-id session))
                      (projects (get-user-projects user-id))
                      ;; Obtain current fields
                      (current-fields (issue-fields issue))
                      ;; Query for updated field values
                      (title (prompt (string-append "Title [" (or (alist-ref 'title current-fields) "") "]")))
                      (description (prompt-multiline 
                                    (string-append "Description [" 
                                                   (or (alist-ref 'description current-fields) "") 
                                                   "]")))
                      (status (prompt (string-append "Status [" 
                                                     (or (alist-ref 'status current-fields) "") 
                                                     "]")))
                      (priority (prompt (string-append "Priority [" 
                                                       (or (alist-ref 'priority current-fields) "") 
                                                       "]")))
                      (current-project (alist-ref 'project-id current-fields))
                      
                      (project-prompt (if current-project
                                          (string-append "Project ID [" current-project "]")
                                          "Project ID (optional, press Enter to skip)"))
                      (project-id (begin
                                    ;; Display available projects
                                    (unless (null? projects)
                                      (printf "\nYour projects:\n")
                                      (for-each
                                       (lambda (project)
                                         (printf "  - ~A: ~A\n" (project-id project) (project-name project)))
                                       projects))
                                    (prompt project-prompt)))
                      (fields `((title . ,(if (string=? title "") 
                                            (alist-ref 'title current-fields)
                                            title))
                               (description . ,(if (string=? description "") 
                                                 (alist-ref 'description current-fields)
                                                 description))
                               (status . ,(if (string=? status "") 
                                            (alist-ref 'status current-fields)
                                            status))
                               (priority . ,(if (string=? priority "") 
                                              (alist-ref 'priority current-fields)
                                              priority))
                               ,@(if (and (string=? project-id "") (not current-project))
                                    '()
                                    `((project-id . ,(if (string=? project-id "")
                                                       current-project
                                                       project-id))))))
                      (updated-issue (make-issue id 
                                               (issue-timestamp issue)
                                               fields
                                               (issue-comments issue))))
                 
                 (save-issue updated-issue)
                 (printf "Issue updated: ~A\n" id))
               (printf "Issue not found: ~A\n" id))))
        (printf "Not logged in. Please login first with 'login' command.\n"))))


(define (cmd-comment id text)
  (let ((token (load-session-token)))
    (if token
        ;; Attempt to use session
        (with-user-session
         token "comment_issue"
         (let ((issue (get-issue id)))
           (if issue
               (let* ((author (prompt "Your name"))
                      (body (or text (prompt-multiline "Comment")))
                      (comment-id (generate-id))
                      (timestamp (current-seconds))
                      (comment (make-comment comment-id author timestamp body '() '()))
                      (updated-comments (append (issue-comments issue) (list comment)))
                      (updated-issue (make-issue id 
                                                 (issue-timestamp issue)
                                                 (issue-fields issue)
                                                 updated-comments)))
                 (save-issue updated-issue)
                 (printf "Comment added to issue: ~A\n" id))
               (printf "Issue not found: ~A\n" id))))
        (printf "Not logged in. Please login first with 'login' command.\n"))))

(define (cmd-delete id)
  (let ((token (load-session-token)))
    (if token
        ;; Attempt to use session
        (with-user-session
         token "delete_issue"
         (let ((issue (get-issue id)))
           (if issue
               (begin
                 (printf "Are you sure you want to delete issue ~A? (y/n) " id)
                 (flush-output)
                 (let ((response (read-line)))
                   (if (string-ci=? response "y")
                       (begin
                         (delete-issue id)
                         (printf "Issue deleted: ~A\n" id))
                       (printf "Deletion cancelled.\n"))))
               (printf "Issue not found: ~A\n" id))))
        (printf "Not logged in. Please login first with 'login' command.\n"))))

;; Initialize authentication
(define (init-auth)
  (let ((auth-provider (create-local-auth-provider (get-db))))
    (set-auth-provider! auth-provider)))

;; User authentication
(define (cmd-register)
  (let ((username (prompt "Username"))
        (email (prompt "Email"))
        (password (prompt-password "Password: ")))
    (let ((user (register-user username email password)))
      (printf "User registered: ~A\n" (user-username user)))))

;; Login command that stores the session
(define (cmd-login)
  (let* ((username (prompt "Username"))
         (password (prompt-password "Password: "))
         ;; One week default session lifetime
         (ttl (* 60 60 24 7)) 
         (session (login-user username password ttl)))
    (if session
        (begin
          (save-session-token (session-id session))
          (let ((user (get-user (session-user-id session))))
            (printf "Logged in as: ~A\n" (user-username user))
            (printf "Session valid until: ~A\n" 
                    (seconds->string (session-expires session) "%Y-%m-%d %H:%M:%S"))))
        (printf "Invalid username or password\n"))))

;; Logout command
(define (cmd-logout)
  (let ((token (load-session-token)))
    (if token
        (begin
          (invalidate-session token)
          (delete-session-file)
          (printf "Logged out successfully\n"))
        (printf "No active session\n"))))

;; Session status command
(define (cmd-session-status)
  (let ((token (load-session-token)))
    (if token
        (let ((session (validate-session token)))
          (if session
              (let ((user (get-user (session-user-id session))))
                (printf "Logged in as: ~A\n" (user-username user))
                (printf "Session created: ~A\n" 
                        (seconds->string (session-created session) "%Y-%m-%d %H:%M:%S"))
                (printf "Session expires: ~A\n" 
                        (seconds->string (session-expires session) "%Y-%m-%d %H:%M:%S")))
              (printf "Session expired or invalid\n")))
        (printf "No active session\n"))))

;; Create administrator
(define (cmd-register-admin)
  (let ((token (load-session-token)))
    (if (or 
         ;; No users in system yet
         (= 0 (sqlite3:first-result (get-db) "SELECT COUNT(*) FROM users"))
         ;; Or current user has admin privileges
         (and token
              (with-user-session token "manage_users"
                #t)))
        ;; Create admin user
        (let* ((username (prompt "Admin username"))
               (email (prompt "Admin email"))
               (password (prompt-password "Admin password: "))
               (user (register-user username email password)))
          ;; Make user an admin
          (assign-role-to-user (user-id user) "admin")
          (printf "Admin user created: ~A\n" (user-username user)))
        (printf "Permission denied: You must be an admin to create new admins\n"))))

;; Command to list all roles
(define (cmd-list-roles)
  (let ((token (load-session-token)))
    (if token
        (with-user-session token "manage_users"
          (let ((roles (sqlite3:map-row
                       (lambda row
                         (list (car row) (cadr row)))
                       (get-db) "SELECT id, name FROM roles")))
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
                   roles)))))
        (printf "Not logged in. Please login first with 'login' command.\n"))))

;; Command to list all permissions
(define (cmd-list-permissions)
  (let ((token (load-session-token)))
    (if token
        (with-user-session token "manage_users"
          (let ((permissions (sqlite3:map-row
                             (lambda row
                               (list (car row) (cadr row)))
                             (get-db) "SELECT id, name FROM permissions")))
            (if (null? permissions)
                (printf "No permissions defined.\n")
                (begin
                  (printf "ID                      | Name\n")
                  (printf "------------------------+----------------------\n")
                  (for-each
                   (lambda (perm)
                     (printf "~A | ~A\n"
                             (string-pad-right (car perm) 23)
                             (string-pad-right (cadr perm) 20)))
                   permissions)))))
        (printf "Not logged in. Please login first with 'login' command.\n"))))

;; Command to create a new role
(define (cmd-create-role)
  (let ((token (load-session-token)))
    (if token
        (with-user-session token "manage_users"
          (let* ((name (prompt "Role name"))
                 (description (prompt "Role description")))
            (create-role name description)
            (printf "Role created: ~A\n" name)))
        (printf "Not logged in. Please login first with 'login' command.\n"))))

;; Command to create a new permission
(define (cmd-create-permission)
  (let ((token (load-session-token)))
    (if token
        (with-user-session token "manage_users"
          (let* ((name (prompt "Permission name"))
                 (description (prompt "Permission description")))
            (create-permission name description)
            (printf "Permission created: ~A\n" name)))
        (printf "Not logged in. Please login first with 'login' command.\n"))))

;; Command to assign a permission to a role
(define (cmd-assign-permission)
  (let ((token (load-session-token)))
    (if token
        (with-user-session token "manage_users"
          (let* ((role-name (prompt "Role name"))
                 (permission-name (prompt "Permission name")))
            (if (assign-permission-to-role role-name permission-name)
                (printf "Permission ~A assigned to role ~A\n" permission-name role-name)
                (printf "Role or permission not found\n"))))
        (printf "Not logged in. Please login first with 'login' command.\n"))))

;; Command to assign a role to a user
(define (cmd-assign-role)
  (let ((token (load-session-token)))
    (if token
        (with-user-session token "manage_users"
          (let* ((username (prompt "Username"))
                 (role-name (prompt "Role name"))
                 (user (get-user username)))
            (if user
                (if (assign-role-to-user (user-id user) role-name)
                    (printf "Role ~A assigned to user ~A\n" role-name username)
                    (printf "Role not found\n"))
                (printf "User not found\n"))))
        (printf "Not logged in. Please login first with 'login' command.\n"))))

;; Command to list a user's roles
(define (cmd-list-user-roles)
  (let ((token (load-session-token)))
    (if token
        (with-user-session token "manage_users"
          (let* ((username (prompt "Username"))
                 (user (get-user username)))
            (if user
                (let ((roles (get-user-roles (user-id user))))
                  (if (null? roles)
                      (printf "User ~A has no roles assigned.\n" username)
                      (begin
                        (printf "Roles for user ~A:\n" username)
                        (for-each
                         (lambda (role)
                           (printf "  - ~A\n" role))
                         roles))))
                (printf "User not found\n"))))
        (printf "Not logged in. Please login first with 'login' command.\n"))))

;; Command to list a user's permissions
(define (cmd-list-user-permissions)
  (let ((token (load-session-token)))
    (if token
        (with-user-session token "manage_users"
          (let* ((username (prompt "Username"))
                 (user (get-user username)))
            (if user
                (let ((permissions (get-user-permissions (user-id user))))
                  (if (null? permissions)
                      (printf "User ~A has no permissions.\n" username)
                      (begin
                        (printf "Permissions for user ~A:\n" username)
                        (for-each
                         (lambda (perm)
                           (printf "  - ~A\n" perm))
                         permissions))))
                (printf "User not found\n"))))
        (printf "Not logged in. Please login first with 'login' command.\n"))))

;; Command to request a password reset
(define (cmd-request-reset)
  (let* ((auth-provider (current-auth-provider))
         (username-or-email (prompt "Username or email"))
         (result (call-with-values 
                     (lambda () ((auth-provider-request-password-reset auth-provider)
                                 username-or-email))
                  list)))
    (if (car result)
        (let ((token (car result))
              (user (cadr result)))
          ;; For CLI, we can just display the token
          (printf "Password reset token for ~A:\n~A\n" 
                  (user-username user) token)
          ;; In a real system, we would send by email as well
          ;; (send-reset-email user token)
          (printf "This token will expire in 24 hours.\n"))
        (printf "User not found with that username or email.\n"))))

;; Command to reset password using a token
(define (cmd-reset-password)
  (let* ((auth-provider (current-auth-provider))
         (token (prompt "Reset token"))
         (new-password (prompt-password "New password: "))
         (confirm-password (prompt-password "Confirm password: ")))
    (if (string=? new-password confirm-password)
        (let ((user ((auth-provider-reset-password-with-token auth-provider)
                     token new-password)))
          (if user
              (printf "Password reset successfully for ~A.\n" 
                      (user-username user))
              (printf "Invalid or expired token.\n")))
        (printf "Passwords do not match.\n"))))

;; Command to create a project
(define (cmd-create-project)
  (let ((token (load-session-token)))
    (if token
        (with-user-session token "create_project"
          (let* ((name (prompt "Project name"))
                 (description (prompt-multiline "Project description"))
                 (session (validate-session token))
                 (user-id (session-user-id session))

                 ;; Ask for repository info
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
                                          (not (string=? repo-uri ""))
                                          (not (string=? repo-type "")))
                                     (begin
                                       (printf "Does this repository require authentication? (y/n) ")
                                       (flush-output)
                                       (string-ci=? (read-line) "y"))
                                     #f))
                 (repo-creds (if repo-needs-auth
                                (prompt "Repository credentials (username:password)")
                                ""))
                 
                 (project (create-project name description user-id
                                          repo-uri repo-type repo-creds)))
            (printf "Project created: ~A (~A)\n" 
                    (project-name project) 
                    (project-id project))))
        (printf "Not logged in. Please login first with 'login' command.\n"))))

;; Command to list all projects
(define (cmd-list-projects)
  (let ((token (load-session-token)))
    (if token
        (with-user-session token "list_projects"
          (let ((projects (list-projects)))
            (if (null? projects)
                (printf "No projects found.\n")
                (begin
                  (printf "ID                      | Name                    | Owner                   | Issues\n")
                  (printf "------------------------+-------------------------+-------------------------+--------\n")
                  (for-each 
                   (lambda (project)
                     (let* ((project-id (project-id project))
                            (issues (get-project-issues project-id))
                            (issue-count (length issues))
                            (owner (get-user (project-owner project)))
                            (owner-name (if owner (user-username owner) "Unknown")))
                       (printf "~A | ~A | ~A | ~A\n"
                               (string-pad-right (project-id project) 23)
                               (string-pad-right (project-name project) 24)
                               (string-pad-right owner-name 24)
                               issue-count)))
                   projects)))))
        (printf "Not logged in. Please login first with 'login' command.\n"))))

;; Command to view a project
(define (cmd-view-project id)
  (let ((token (load-session-token)))
    (if token
        (with-user-session token "view_project"
          (let ((project (get-project id)))
            (if project
                (begin
                  (printf "Project ID: ~A\n" (project-id project))
                  (printf "Name: ~A\n" (project-name project))
                  (printf "Description: ~A\n" (project-description project))
                  
                  (let ((owner (get-user (project-owner project))))
                    (printf "Owner: ~A\n" 
                            (if owner (user-username owner) "Unknown")))
                  
                  (printf "\nMembers:\n")
                  (let ((members (project-members project)))
                    (if (null? members)
                        (printf "  No additional members.\n")
                        (for-each
                         (lambda (member)
                           (let ((user (get-user (car member))))
                             (printf "  - ~A (~A)\n" 
                                     (if user (user-username user) "Unknown")
                                     (cadr member))))
                         members)))
                  
                  (printf "\nIssues:\n")
                  (let ((issues (get-project-issues (project-id project))))
                    (if (null? issues)
                        (printf "  No issues assigned to this project.\n")
                        (for-each
                         (lambda (issue)
                           (printf "  - ~A: ~A\n" 
                                   (issue-id issue)
                                   (or (alist-ref 'title (issue-fields issue)) "")))
                         issues))))
                (printf "Project not found: ~A\n" id))))
        (printf "Not logged in. Please login first with 'login' command.\n"))))

;; Command to add a member to a project
(define (cmd-add-project-member)
  (let ((token (load-session-token)))
    (if token
        (with-user-session token "manage_projects"
          (let* ((project-id (prompt "Project ID"))
                 (username (prompt "Username"))
                 (role (prompt "Role (member/manager)"))
                 (project (get-project project-id))
                 (user (get-user username)))
            (if (and project user)
                (begin
                  (add-project-member project-id (user-id user) role)
                  (printf "Added ~A to project ~A with role ~A\n" 
                          username (project-name project) role))
                (printf "Project or user not found\n"))))
        (printf "Not logged in. Please login first with 'login' command.\n"))))

;; Command to assign an issue to a project
(define (cmd-assign-issue)
  (let ((token (load-session-token)))
    (if token
        (with-user-session token "update_issue"
          (let* ((issue-id (prompt "Issue ID"))
                 (project-id (prompt "Project ID"))
                 (issue (get-issue issue-id))
                 (project (get-project project-id)))
            (if (and issue project)
                (begin
                  (assign-issue-to-project issue-id project-id)
                  (printf "Issue ~A assigned to project ~A\n" 
                          issue-id (project-name project)))
                (printf "Issue or project not found\n"))))
        (printf "Not logged in. Please login first with 'login' command.\n"))))

;; Command to remove an issue from a project
(define (cmd-unassign-issue)
  (let ((token (load-session-token)))
    (if token
        (with-user-session token "update_issue"
          (let* ((issue-id (prompt "Issue ID"))
                 (project-id (prompt "Project ID"))
                 (issue (get-issue issue-id))
                 (project (get-project project-id)))
            (if (and issue project)
                (begin
                  (unassign-issue-from-project issue-id project-id)
                  (printf "Issue ~A removed from project ~A\n" 
                          issue-id (project-name project)))
                (printf "Issue or project not found\n"))))
        (printf "Not logged in. Please login first with 'login' command.\n"))))

;; Command to list issues in a project
(define (cmd-list-project-issues)
  (let ((token (load-session-token)))
    (if token
        (with-user-session token "list_issues"
          (let* ((project-id (prompt "Project ID"))
                 (project (get-project project-id)))
            (if project
                (let ((issues (get-project-issues project-id)))
                  (if (null? issues)
                      (printf "No issues found in project ~A.\n" (project-name project))
                      (begin
                        (printf "Project: ~A\n\n" (project-name project))
                        (printf "ID                      | Title                   | Status     | Comments\n")
                        (printf "------------------------+-------------------------+------------+----------\n")
                        (for-each 
                         (lambda (issue)
                           (let* ((id (issue-id issue))
                                  (fields (issue-fields issue))
                                  (title (or (alist-ref 'title fields) ""))
                                  (status (or (alist-ref 'status fields) ""))
                                  (comment-count (length (issue-comments issue))))
                             (printf "~A | ~A | ~A | ~A\n"
                                     (string-pad-right (if (> (string-length id) 23)
                                                         (string-append (substring id 0 20) "...")
                                                         id)
                                                     23)
                                     (string-pad-right (if (> (string-length title) 24)
                                                         (string-append (substring title 0 21) "...")
                                                         title)
                                                     24)
                                     (string-pad-right status 10)
                                     comment-count)))
                         issues))))
                (printf "Project not found: ~A\n" project-id))))
        (printf "Not logged in. Please login first with 'login' command.\n"))))

;; Command to show project statistics
(define (cmd-project-stats)
  (let ((token (load-session-token)))
    (if token
        (with-user-session token "view_project"
          (let* ((project-id (prompt "Project ID"))
                 (project (get-project project-id)))
            (if project
                (let ((stats (get-project-stats project-id)))
                  (printf "Statistics for project: ~A\n\n" (project-name project))
                  (printf "Total issues: ~A\n" (alist-ref 'total stats))
                  (printf "Total comments: ~A\n\n" (alist-ref 'comments stats))
                  
                  (printf "Issues by status:\n")
                  (for-each
                   (lambda (status-count)
                     (printf "  ~A: ~A\n" (car status-count) (cdr status-count)))
                   (alist-ref 'status-counts stats))
                  
                  (printf "\nIssues by priority:\n")
                  (for-each
                   (lambda (priority-count)
                     (printf "  ~A: ~A\n" (car priority-count) (cdr priority-count)))
                   (alist-ref 'priority-counts stats)))
                (printf "Project not found: ~A\n" project-id))))
        (printf "Not logged in. Please login first with 'login' command.\n"))))

;; Command to update project repository info
(define (cmd-update-project-repository)
  (let ((token (load-session-token)))
    (if token
        (with-user-session token "manage_projects"
          (let* ((pid (prompt "Project ID"))
                 (project (get-project pid)))
            (if project
                (let* ((current-uri (project-repository-uri project))
                       (current-type (project-repository-type project))
                       (current-has-creds (not (string=? (project-repository-credentials project) "")))
                       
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
                       
                       (updated-project (make-project 
                                         (project-id project)
                                         (project-name project)
                                         (project-description project)
                                         (project-owner project)
                                         (project-members project)
                                         repo-uri
                                         repo-type
                                         repo-creds)))
                  
                  (update-project updated-project)
                  (printf "Project repository information updated.\n"))
                (printf "Project not found: ~A\n" pid))))
        (printf "Not logged in. Please login first with 'login' command.\n"))))

;; Command to show project repository activity
(define (cmd-project-activity)
  (let ((token (load-session-token)))
    (if token
        (with-user-session token "view_project"
          (let* ((project-id  (prompt "Project ID"))
                 (project     (get-project project-id))
                 (max-entries (begin
                                (printf "Maximum number of entries [10]: ")
                                (flush-output)
                                (let ((input (read-line)))
                                  (if (string=? input "")
                                      10
                                      (string->number input)))))
                 (session     (validate-session token))
                 (user-id     (session-user-id session)))
            (if project
                (let ((repo-uri (project-repository-uri project)))
                  (if (or (not repo-uri) (string=? repo-uri ""))
                      (printf "Project does not have a repository configured.\n")
                      (let* ((password (prompt-password "Password for repository access: "))
                             (activity (get-project-activity project-id user-id password max-entries)))
                        (if (null? activity)
                            (printf "No activity found or unable to access repository.\n")
                            (begin
                              (printf "Recent activity for ~A:\n\n" (project-name project))
                              (printf "Commit      | Author            | Date              | Message\n")
                              (printf "------------+-------------------+-------------------+------------------\n")
                              (for-each
                               (lambda (entry)
                                 (let ((commit  (or (alist-ref 'commit entry) ""))
                                       (author  (or (alist-ref 'author entry) ""))
                                       (date    (or (alist-ref 'date entry) ""))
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
                (printf "Project not found: ~A\n" project-id))))
        (printf "Not logged in. Please login first with 'login' command.\n"))))
  
;; Command to list projects an issue belongs to
(define (cmd-list-issue-projects)
  (let ((token (load-session-token)))
    (if token
        (with-user-session token "view_issue"
          (let* ((issue-id (prompt "Issue ID"))
                 (issue (get-issue issue-id)))
            (if issue
                (let ((projects (get-issue-projects issue-id)))
                  (if (null? projects)
                      (printf "Issue ~A does not belong to any projects.\n" issue-id)
                      (begin
                        (printf "Projects for issue: ~A\n\n" issue-id)
                        (printf "ID                      | Name                    | Owner\n")
                        (printf "------------------------+-------------------------+-------------------------\n")
                        (for-each 
                         (lambda (project)
                           (let* ((owner (get-user (project-owner project)))
                                  (owner-name (if owner (user-username owner) "Unknown")))
                             (printf "~A | ~A | ~A\n"
                                     (string-pad-right (project-id project) 23)
                                     (string-pad-right (project-name project) 24)
                                     (string-pad-right owner-name 24))))
                         projects))))
                (printf "Issue not found: ~A\n" issue-id))))
        (printf "Not logged in. Please login first with 'login' command.\n"))))

;; Command to list user's projects
(define (cmd-my-projects)
  (let ((token (load-session-token)))
    (if token
        (with-user-session token "list_projects"
          (let* ((session (validate-session token))
                 (user-id (session-user-id session))
                 (projects (get-user-projects user-id)))
            (if (null? projects)
                (printf "You are not a member of any projects.\n")
                (begin
                  (printf "Your projects:\n\n")
                  (printf "ID                      | Name                    | Role              | Issues\n")
                  (printf "------------------------+-------------------------+-------------------+--------\n")
                  (for-each 
                   (lambda (project)
                     (let* ((project-id (project-id project))
                            (issues (get-project-issues project-id))
                            (issue-count (length issues))
                            (role (if (string=? (project-owner project) user-id)
                                     "Owner"
                                     (let ((member (find (lambda (m) (string=? (car m) user-id))
                                                       (project-members project))))
                                       (if member (cadr member) "Member")))))
                       (printf "~A | ~A | ~A | ~A\n"
                               (string-pad-right (project-id project) 23)
                               (string-pad-right (project-name project) 24)
                               (string-pad-right role 18)
                               issue-count)))
                   projects)))))
        (printf "Not logged in. Please login first with 'login' command.\n"))))

;; Add command to list user issues across projects
(define (cmd-my-issues)
  (let ((token (load-session-token)))
    (if token
        (with-user-session token "list_issues"
          (let* ((session (validate-session token))
                 (user-id (session-user-id session))
                 (user (get-user user-id))
                 (user-projects (get-user-projects user-id))
                 (project-ids (map project-id user-projects))
                 (all-issues (list-issues))
                 (my-issues (filter 
                            (lambda (issue)
                              (let ((project-field (assoc 'project-id (issue-fields issue))))
                                (and project-field
                                     (member (cdr project-field) project-ids))))
                            all-issues)))
            (if (null? my-issues)
                (printf "No issues found in your projects.\n")
                (begin
                  (printf "Issues in your projects:\n\n")
                  (printf "ID                 | Project            | Title              | Status\n")
                  (printf "-------------------+--------------------+--------------------+------------\n")
                  (for-each 
                   (lambda (issue)
                     (let* ((id (issue-id issue))
                            (fields (issue-fields issue))
                            (title (or (alist-ref 'title fields) ""))
                            (status (or (alist-ref 'status fields) ""))
                            (project-id (alist-ref 'project-id fields))
                            (project (get-project project-id))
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
                   my-issues)))))
        (printf "Not logged in. Please login first with 'login' command.\n"))))

;;; Label management commands

(define (cmd-create-label)
  (let ((token (load-session-token)))
    (if token
        (with-user-session token "manage_projects"
          (let* ((name  (prompt "Label name"))
                 (color (prompt "Color (e.g. #ff0000)"))
                 (pid   (prompt "Project ID (leave blank for global)")))
            (let ((lbl (create-label name color pid)))
              (printf "Label created: ~A (~A)\n"
                      (label-name lbl) (label-id lbl)))))
        (printf "Not logged in. Please login first with 'login' command.\n"))))

(define (cmd-list-labels)
  (let ((token (load-session-token)))
    (if token
        (with-user-session token "list_issues"
          (let* ((filter-input (prompt "Filter by project ID (leave blank for all)"))
                 (pid          (if (string=? filter-input "") #f filter-input))
                 (labels       (list-labels pid)))
            (if (null? labels)
                (printf "No labels found.\n")
                (begin
                  (printf "ID                      | Name                    | Color      | Project\n")
                  (printf "------------------------+-------------------------+------------+-------------------------\n")
                  (for-each
                   (lambda (lbl)
                     (printf "~A | ~A | ~A | ~A\n"
                             (string-pad-right (label-id lbl) 23)
                             (string-pad-right (label-name lbl) 24)
                             (string-pad-right (label-color lbl) 10)
                             (label-project-id lbl)))
                   labels)))))
        (printf "Not logged in. Please login first with 'login' command.\n"))))

(define (cmd-delete-label id)
  (let ((token (load-session-token)))
    (if token
        (with-user-session token "manage_projects"
          (let ((lbl (get-label id)))
            (if lbl
                (begin
                  (printf "Are you sure you want to delete label '~A'? (y/n) "
                          (label-name lbl))
                  (flush-output)
                  (let ((response (read-line)))
                    (if (string-ci=? response "y")
                        (begin
                          (delete-label id)
                          (printf "Label deleted: ~A\n" id))
                        (printf "Deletion cancelled.\n"))))
                (printf "Label not found: ~A\n" id))))
        (printf "Not logged in. Please login first with 'login' command.\n"))))

(define (cmd-label-issue)
  (let ((token (load-session-token)))
    (if token
        (with-user-session token "update_issue"
          (let* ((iid (prompt "Issue ID"))
                 (lid (prompt "Label ID"))
                 (issue (get-issue iid))
                 (lbl   (get-label lid)))
            (if (and issue lbl)
                (begin
                  (add-label-to-issue iid lid)
                  (printf "Label '~A' added to issue ~A\n" (label-name lbl) iid))
                (printf "Issue or label not found\n"))))
        (printf "Not logged in. Please login first with 'login' command.\n"))))

(define (cmd-unlabel-issue)
  (let ((token (load-session-token)))
    (if token
        (with-user-session token "update_issue"
          (let* ((iid (prompt "Issue ID"))
                 (lid (prompt "Label ID"))
                 (issue (get-issue iid))
                 (lbl   (get-label lid)))
            (if (and issue lbl)
                (begin
                  (remove-label-from-issue iid lid)
                  (printf "Label '~A' removed from issue ~A\n" (label-name lbl) iid))
                (printf "Issue or label not found\n"))))
        (printf "Not logged in. Please login first with 'login' command.\n"))))

(define (cmd-issue-labels id)
  (let ((token (load-session-token)))
    (if token
        (with-user-session token "view_issue"
          (let ((issue (get-issue id)))
            (if issue
                (let ((labels (get-issue-labels id)))
                  (if (null? labels)
                      (printf "Issue ~A has no labels.\n" id)
                      (begin
                        (printf "Labels for issue ~A:\n" id)
                        (for-each
                         (lambda (lbl)
                           (printf "  ~A  ~A  ~A\n"
                                   (label-id lbl)
                                   (label-name lbl)
                                   (label-color lbl)))
                         labels))))
                (printf "Issue not found: ~A\n" id))))
        (printf "Not logged in. Please login first with 'login' command.\n"))))

(define (cmd-label-issues id)
  (let ((token (load-session-token)))
    (if token
        (with-user-session token "list_issues"
          (let ((lbl (get-label id)))
            (if lbl
                (let ((iids (get-issues-for-label id)))
                  (if (null? iids)
                      (printf "No issues with label '~A'.\n" (label-name lbl))
                      (begin
                        (printf "Issues with label '~A':\n\n" (label-name lbl))
                        (printf "ID                      | Title                   | Status\n")
                        (printf "------------------------+-------------------------+------------\n")
                        (for-each
                         (lambda (iid)
                           (let ((issue (get-issue iid)))
                             (when issue
                               (let* ((fields (issue-fields issue))
                                      (title  (or (alist-ref 'title fields) ""))
                                      (status (or (alist-ref 'status fields) "")))
                                 (printf "~A | ~A | ~A\n"
                                         (string-pad-right iid 23)
                                         (string-pad-right
                                          (if (> (string-length title) 24)
                                              (string-append (substring title 0 21) "...")
                                              title)
                                          24)
                                         (string-pad-right status 10))))))
                         iids))))
                (printf "Label not found: ~A\n" id))))
        (printf "Not logged in. Please login first with 'login' command.\n"))))

;;; Issue relation commands

(define valid-relation-types
  '("blocks" "blocked-by" "depends-on" "depended-by" 
    "duplicates" "duplicated-by" "relates-to"))

(define (cmd-add-relation)
  (let ((token (load-session-token)))
    (if token
        (with-user-session token "update_issue"
          (let* ((source-id (prompt "Source issue ID"))
                 (target-id (prompt "Target issue ID"))
                 (source-issue (get-issue source-id))
                 (target-issue (get-issue target-id)))
            (if (and source-issue target-issue)
                (begin
                  (printf "\nValid relation types:\n")
                  (for-each
                   (lambda (t) (printf "  - ~A\n" t))
                   valid-relation-types)
                  (let ((type-str (prompt "\nRelation type")))
                    (if (member type-str valid-relation-types)
                        (let ((rt (string->relation-type type-str)))
                          (add-relation source-id target-id rt)
                          (printf "Relation added: ~A ~A ~A\n" 
                                  source-id type-str target-id))
                        (printf "Invalid relation type: ~A\n" type-str))))
                (printf "Issue not found.\n"))))
        (printf "Not logged in. Please login first with 'login' command.\n"))))

(define (cmd-remove-relation)
  (let ((token (load-session-token)))
    (if token
        (with-user-session token "update_issue"
          (let* ((relation-id (prompt "Relation ID")))
            (printf "Are you sure you want to delete relation ~A? (y/n) " relation-id)
            (flush-output)
            (let ((response (read-line)))
              (if (string-ci=? response "y")
                  (begin
                    (remove-relation relation-id)
                    (printf "Relation removed: ~A\n" relation-id))
                  (printf "Deletion cancelled.\n")))))
        (printf "Not logged in. Please login first with 'login' command.\n"))))

(define (cmd-issue-relations id)
  (let ((token (load-session-token)))
    (if token
        (with-user-session token "view_issue"
          (let ((issue (get-issue id)))
            (if issue
                (let ((relations (get-issue-relations id)))
                  (if (null? relations)
                      (printf "Issue ~A has no relations.\n" id)
                      (begin
                        (printf "Relations for issue ~A:\n\n" id)
                        (printf "ID                      | Source                 | Relation      | Target\n")
                        (printf "------------------------+------------------------+---------------+------------------------\n")
                        (for-each
                         (lambda (rel)
                           (let* ((rel-id (issue-relation-id rel))
                                  (source (issue-relation-source-id rel))
                                  (target (issue-relation-target-id rel))
                                  (rtype (relation-type->string (issue-relation-type rel)))
                                  (is-source? (string=? source id)))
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
                         relations))))
                (printf "Issue not found: ~A\n" id))))
        (printf "Not logged in. Please login first with 'login' command.\n"))))

;;; Advanced search commands

(define (cmd-search query-string)
  (let ((token (load-session-token)))
    (if token
        (with-user-session token "list_issues"
          (let* ((criteria (parse-search-query query-string))
                 (issues (search-issues query-string)))
            (if (null? issues)
                (printf "No issues found matching the search criteria.\n")
                (begin
                  (printf "Found ~A issue(s):\n\n" (length issues))
                  (printf "ID                      | Title                   | Status     | Comments\n")
                  (printf "------------------------+------------------------+------------+----------\n")
                  (for-each 
                   (lambda (issue)
                     (let* ((id (issue-id issue))
                            (fields (issue-fields issue))
                            (title (or (alist-ref 'title fields) ""))
                            (status (or (alist-ref 'status fields) ""))
                            (comment-count (length (issue-comments issue))))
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
                   issues)))))
        (printf "Not logged in. Please login first with 'login' command.\n"))))

;; Interactive search command with prompts
(define (cmd-search-interactive)
  (let ((token (load-session-token)))
    (if token
        (with-user-session token "list_issues"
          (printf "\nAdvanced Search\n")
          (printf "===============\n\n")
          (printf "Search operators:\n")
          (printf "  :  equals (e.g., status:open)\n")
          (printf "  ~~ contains (e.g., title~~bug)\n")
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
                (cmd-search query)))))
        (printf "Not logged in. Please login first with 'login' command.\n")))

;;; Attachment management commands

;; Command to attach a file to a comment
(define (cmd-attach-file)
  (let ((token (load-session-token)))
    (if token
        (with-user-session token "comment_issue"
          (let* ((comment-id (prompt "Comment ID"))
                 (filepath (prompt "File path")))
            (if (not (file-exists? filepath))
                (printf "File not found: ~A\n" filepath)
                (let ((comment-exists
                       (not (null? (sqlite3:map-row
                                    (lambda (val) val)
                                    (get-db) "SELECT 1 FROM comments WHERE id = ?"
                                    comment-id)))))
                  (if (not comment-exists)
                      (printf "Comment not found: ~A\n" comment-id)
                      (begin
                        (printf "Attaching file: ~A...\n" filepath)
                        (let ((attachment (file->attachment filepath comment-id)))
                          (save-attachment attachment)
                          (printf "File attached successfully.\n")
                          (printf "  Attachment ID: ~A\n" (attachment-id attachment))
                          (printf "  Filename: ~A\n" (attachment-filename attachment))
                          (printf "  Content type: ~A\n" (attachment-content-type attachment))
                          (printf "  Size: ~A\n"
                                  (format-file-size (get-attachment-size attachment))))))))))
        (printf "Not logged in. Please login first with 'login' command.\n"))))

;; Command to view attachment details
(define (cmd-view-attachment id)
  (let ((token (load-session-token)))
    (if token
        (with-user-session token "view_issue"
          (let ((attachment (get-attachment id)))
            (if attachment
                (begin
                  (printf "Attachment ID: ~A\n" (attachment-id attachment))
                  (printf "Comment ID: ~A\n" (attachment-comment-id attachment))
                  (printf "Filename: ~A\n" (attachment-filename attachment))
                  (printf "Content type: ~A\n" (attachment-content-type attachment))
                  (printf "Size: ~A\n" (format-file-size (get-attachment-size attachment))))
                (printf "Attachment not found: ~A\n" id))))
        (printf "Not logged in. Please login first with 'login' command.\n"))))

;; Command to download an attachment
(define (cmd-download-attachment)
  (let ((token (load-session-token)))
    (if token
        (with-user-session token "view_issue"
          (let* ((attachment-id (prompt "Attachment ID"))
                 (output-path (prompt "Output path (directory or file)"))
                 (attachment (get-attachment attachment-id)))
            (if attachment
                (let ((full-path (attachment->file attachment output-path)))
                  (printf "Attachment saved to: ~A\n" full-path))
                (printf "Attachment not found: ~A\n" attachment-id))))
        (printf "Not logged in. Please login first with 'login' command.\n"))))

;; Command to list attachments for a comment
(define (cmd-comment-attachments)
  (let ((token (load-session-token)))
    (if token
        (with-user-session token "view_issue"
          (let* ((comment-id (prompt "Comment ID"))
                 (attachments (list-attachments-for-comment comment-id)))
            (if (null? attachments)
                (printf "No attachments found for comment ~A\n" comment-id)
                (begin
                  (printf "Attachments for comment ~A:\n\n" comment-id)
                  (printf "ID                      | Filename                | Content Type         | Size\n")
                  (printf "------------------------+-------------------------+----------------------+----------\n")
                  (for-each
                   (lambda (att)
                     (let* ((id (car att))
                            (cid (cadr att))
                            (filename (caddr att))
                            (content-type (cadddr att))
                            (full-att (get-attachment id))
                            (size (if full-att
                                     (format-file-size (get-attachment-size full-att))
                                     "Unknown")))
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
                               size)))
                   attachments)))))
        (printf "Not logged in. Please login first with 'login' command.\n"))))

;; Command to delete an attachment
(define (cmd-delete-attachment id)
  (let ((token (load-session-token)))
    (if token
        (with-user-session token "update_issue"
          (let ((attachment (get-attachment id)))
            (if attachment
                (begin
                  (printf "Are you sure you want to delete attachment '~A'? (y/n) "
                          (attachment-filename attachment))
                  (flush-output)
                  (let ((response (read-line)))
                    (if (string-ci=? response "y")
                        (begin
                          (delete-attachment id)
                          (printf "Attachment deleted: ~A\n" id))
                        (printf "Deletion cancelled.\n"))))
                (printf "Attachment not found: ~A\n" id))))
        (printf "Not logged in. Please login first with 'login' command.\n"))))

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
  (printf "  attach-file           Attach a file to a comment\n")
  (printf "  view-attachment <id>  View attachment details\n")
  (printf "  download-attachment   Download an attachment to a file\n")
  (printf "  comment-attachments   List attachments for a comment\n")
  (printf "  delete-attachment <id> Delete an attachment\n")
  (printf "\nGeneral commands:\n")
  (printf "  help                  Show this help message\n"))

;; Main function
(define (main args)

  (ensure-db)

  (init-auth)  ; Initialize authentication
  (init-session) ; Initialize session management
  (init-project-db (get-db))
  (init-label-db (get-db))
  (init-relation-db (get-db))
  (init-search-db (get-db))
  
  ;; Auto-refresh session when commands are run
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
           ((attach-file)      (cmd-attach-file))
           ((view-attachment)  (if (null? args)
                                   (printf "Error: view-attachment requires an attachment ID\n")
                                   (cmd-view-attachment (car args))))
           ((download-attachment) (cmd-download-attachment))
           ((comment-attachments) (cmd-comment-attachments))
           ((delete-attachment)  (if (null? args)
                                     (printf "Error: delete-attachment requires an attachment ID\n")
                                     (cmd-delete-attachment (car args))))

           ((help) (show-help))
          (else (printf "Unknown command: ~A\n\n" command)
                (show-help))))))

;; Run the main function with command-line arguments
(main (command-line-arguments))
