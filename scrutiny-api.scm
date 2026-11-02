;; scrutiny-api.scm
;;
;; API layer for the Scrutiny issue tracker.
;;
;; This module provides a functional interface to all scrutiny
;; functionality.  Both the CLI and the future REST server route
;; through this layer.
;;
;; Conventions:
;;   - Every authenticated function takes a session token as its first
;;     argument.
;;   - Results are returned as s-expressions: tagged lists like
;;     (issues (alist ...)) or (error "message").
;;   - Exceptions from permission checks / session validation are caught
;;     and returned as (error reason) instead of thrown.
;;   - The four password-handling functions (register, login, reset-password,
;;     project-activity) accept cleartext passwords; transport security is
;;     the caller's responsibility (TLS for REST).

(module scrutiny-api
        (
         ;; Serialization helpers
         issue->alist
         comment->alist
         project->alist
         label->alist
         issue-relation->alist
         attachment->alist
         attachment-metadata->alist
         user->alist
         session->alist

         ;; Issue API
         api:list-issues
         api:get-issue
         api:create-issue
         api:update-issue
         api:comment-issue
         api:delete-issue
         api:search-issues

         ;; Auth API
         api:register
         api:register-admin
         api:login
         api:logout
         api:session-status
         api:request-reset
         api:reset-password

         ;; Role/permission API
         api:list-roles
         api:list-permissions
         api:create-role
         api:create-permission
         api:assign-permission
         api:assign-role
         api:user-roles
         api:user-permissions
         api:list-users

         ;; Project API
         api:list-projects
         api:my-projects
         api:my-issues
         api:create-project
         api:get-project
         api:add-project-member
         api:assign-issue-to-project
         api:unassign-issue-from-project
         api:list-project-issues
         api:list-issue-projects
         api:project-stats
         api:update-project-repo
         api:project-activity

         ;; Label API
         api:create-label
         api:list-labels
         api:delete-label
         api:label-issue
         api:unlabel-issue
         api:issue-labels
         api:label-issues

         ;; Relation API
         api:add-relation
         api:remove-relation
         api:issue-relations

         ;; Attachment API
         api:attach-file
         api:upload-attachment
         api:issue-attachments
         api:comment-attachments
         api:attachment-info
         api:attachment-content
         api:get-attachment
         api:download-attachment
         api:delete-attachment

         ;; Notification API
         notification->alist
         api:notifications
         api:unread-count
         api:mark-notification-read
         api:mark-all-read
         api:watch-issue
         api:unwatch-issue
         api:issue-watchers
         api:watch-project
         api:unwatch-project
         api:feed-token
         api:regenerate-feed-token

         ;; Dispatch
         api-dispatch
         )

(import scheme
        (scheme base)
        (chicken base)
        (chicken condition)
        (chicken time)
        (chicken format)
        (chicken string)
        (chicken file)
        (chicken pathname)
        (chicken bytevector)
        srfi-1
        base64
        (prefix locked-sqlite3 sqlite3:)
        scrutiny-lib
        auth-interface
        session-interface
        local-auth-provider
        db-session-provider
        project-management
        label-management
        issue-relations
        advanced-search
        notifications)


;;; ============================================================
;;; Serialization helpers
;;; ============================================================

(define (issue->alist isu)
  `((id . ,(issue-id isu))
    (timestamp . ,(issue-timestamp isu))
    (fields . ,(issue-fields isu))
    (comments . ,(map comment->alist (issue-comments isu)))))

(define (comment->alist c)
  `((id . ,(comment-id c))
    (author . ,(comment-author c))
    (timestamp . ,(comment-timestamp c))
    (body . ,(comment-body c))
    (replies . ,(map comment->alist (comment-replies c)))
    (attachments . ,(map attachment->alist (comment-attachments c)))))

(define (project->alist proj)
  `((id . ,(project-id proj))
    (name . ,(project-name proj))
    (description . ,(project-description proj))
    (owner . ,(project-owner proj))
    (members . ,(project-members proj))
    (repository-uri . ,(project-repository-uri proj))
    (repository-type . ,(project-repository-type proj))))

(define (label->alist lbl)
  `((id . ,(label-id lbl))
    (name . ,(label-name lbl))
    (color . ,(label-color lbl))
    (project-id . ,(label-project-id lbl))))

(define (issue-relation->alist rel)
  `((id . ,(issue-relation-id rel))
    (source-id . ,(issue-relation-source-id rel))
    (target-id . ,(issue-relation-target-id rel))
    (type . ,(relation-type->string (issue-relation-type rel)))
    (created-timestamp . ,(issue-relation-created-timestamp rel))))

;; An attachment's metadata; never its data, which can be large.
(define (attachment->alist att)
  `((id . ,(attachment-id att))
    (issue-id . ,(attachment-issue-id att))
    (comment-id . ,(attachment-comment-id att))
    (filename . ,(attachment-filename att))
    (content-type . ,(attachment-content-type att))
    (size . ,(attachment-size att))
    (sha256 . ,(attachment-sha256 att))
    (uploader-id . ,(attachment-uploader-id att))
    (uploader . ,(let ((usr (and (attachment-uploader-id att)
                                 (current-auth-provider)
                                 (get-user (attachment-uploader-id att)))))
                   (and usr (user-username usr))))
    (created-at . ,(attachment-created-at att))))

;; Metadata plus the data, base64 encoded, for clients that take JSON.
(define (attachment-metadata->alist att)
  (append (attachment->alist att)
          (if (attachment-data att)
              `((data . ,(base64-encode (latin1->string (attachment-data att)))))
              '())))

(define (user->alist usr)
  `((id . ,(user-id usr))
    (username . ,(user-username usr))
    (email . ,(user-email usr))
    (roles . ,(user-roles usr))))

(define (session->alist sess)
  `((id . ,(session-id sess))
    (user-id . ,(session-user-id sess))
    (created . ,(session-created sess))
    (expires . ,(session-expires sess))
    (data . ,(session-data sess))))


;;; ============================================================
;;; Error-handling macro
;;; ============================================================

;; Wrap a body so that any exception is caught and returned as
;; (error message).  Normal return value is returned as-is.
(define-syntax with-api-error-handling
  (syntax-rules ()
    ((_ body ...)
     (condition-case
      (begin body ...)
      (e (exn)
       (let ((acc (condition-property-accessor 'exn 'message
                                               (lambda () "unknown error"))))
         `(error ,(acc e))))))))

;; Validate a token and check a permission, returning either the user
;; record or (error reason).
(define (check-session token permission)
  (condition-case
   (let* ((sess (validate-session token)))
     (if (not sess)
         '(error "invalid-session")
         (let ((usr (get-user (session-user-id sess))))
           (if (not usr)
               '(error "user-not-found")
               (if (check-permission usr permission)
                   usr
                   '(error "permission-denied"))))))
   (e (exn)
    (let ((acc (condition-property-accessor 'exn 'message
                                           (lambda () "session error"))))
      `(error ,(acc e))))))

;; Like check-session but returns the user record or throws -- for use
;; inside with-api-error-handling where we want the error to propagate.
(define (require-session token permission)
  (let ((sess (validate-session token)))
    (unless sess
      (error "invalid-session"))
    (let ((usr (get-user (session-user-id sess))))
      (unless usr
        (error "user-not-found"))
      (unless (check-permission usr permission)
        (error "permission-denied"))
      usr)))


;;; ============================================================
;;; Event helpers
;;; ============================================================

;; The user name for a user id, or #f.
(define (username-of uid)
  (let ((usr (and uid (current-auth-provider) (get-user uid))))
    (and usr (user-username usr))))

(define (notification->alist n)
  (let ((ev (notification-event n)))
    `((id . ,(notification-id n))
      (type . ,(event-type->string (event-kind ev)))
      (issue-id . ,(event-issue-id ev))
      (issue-title . ,(event-issue-title ev))
      (project-id . ,(event-project-id ev))
      (summary . ,(event-summary ev))
      (actor . ,(username-of (event-actor-id ev)))
      (created-at . ,(notification-created-at n))
      (read . ,(and (notification-read-at n) #t)))))

;; text cut to at most n characters, on one line.
(define (one-line text n)
  (let ((flat (string-translate (or text "") "\r\n\t" "   ")))
    (if (> (string-length flat) n)
        (string-append (substring flat 0 (- n 3)) "...")
        flat)))

(define (field-text v)
  (cond ((not v) "")
        ((string? v) v)
        (else (->string v))))

;; The fields that differ between two field alists, as a list of
;; ((field . name) (old . text) (new . text)).
(define (field-changes old new)
  (filter-map (lambda (key)
                (let ((before (field-text (alist-ref key old)))
                      (after (field-text (alist-ref key new))))
                  (and (not (string=? before after))
                       `((field . ,(symbol->string key)) (old . ,before) (new . ,after)))))
              (delete-duplicates (append (map car old) (map car new)))))

(define (changes-summary changes)
  (string-intersperse
   (map (lambda (c)
          (string-append (alist-ref 'field c) ": " (one-line (alist-ref 'old c) 40)
                         " -> " (one-line (alist-ref 'new c) 40)))
        changes)
   "; "))


;;; ============================================================
;;; Issue API
;;; ============================================================

(define (api:list-issues token)
  (with-api-error-handling
   (require-session token "list_issues")
   (let ((issues (list-issues)))
     `(issues ,(map issue->alist issues)))))

(define (api:get-issue token id)
  (with-api-error-handling
   (require-session token "view_issue")
   (let ((issue (get-issue id)))
     (if issue
         `(issue ,(issue->alist issue))
         '(error "issue-not-found")))))

(define (api:create-issue token fields-alist)
  (with-api-error-handling
   (let* ((usr (require-session token "create_issue"))
          (id (generate-id))
          (ts (current-seconds))
          (issue (make-issue id ts fields-alist '())))
     (save-issue issue)
     (set-issue-creator! id (user-id usr))
     (auto-watch-issue! id (user-id usr) "creator")
     (record-event! (issue-created) id (user-id usr)
                    (string-append "Issue created by " (user-username usr)))
     `(issue ,(issue->alist issue)))))

(define (api:update-issue token id fields-alist)
  (with-api-error-handling
   (let ((usr (require-session token "update_issue"))
         (issue (get-issue id)))
     (unless issue
       (error "issue-not-found"))
     (let ((updated (make-issue id
                                (issue-timestamp issue)
                                fields-alist
                                (issue-comments issue)))
           (changes (field-changes (issue-fields issue) fields-alist)))
       (save-issue updated)
       (unless (null? changes)
         (record-event! (issue-updated) id (user-id usr) (changes-summary changes)
                        data: `((changes . ,changes))))
       `(issue ,(issue->alist updated))))))

(define (api:comment-issue token id author body)
  (with-api-error-handling
   (let ((usr (require-session token "comment_issue"))
         (issue (get-issue id)))
     (unless issue
       (error "issue-not-found"))
     (let* ((cid (generate-id))
            (ts (current-seconds))
            (c (make-comment cid author ts body '() '()))
            (updated-comments (append (issue-comments issue) (list c)))
            (updated (make-issue id
                                 (issue-timestamp issue)
                                 (issue-fields issue)
                                 updated-comments)))
       (save-issue updated)
       (set-comment-author-id! cid (user-id usr))
       (auto-watch-issue! id (user-id usr) "commenter")
       (record-event! (issue-commented) id (user-id usr)
                      (string-append "Comment by " (user-username usr) ": " (one-line body 80))
                      data: `((comment-id . ,cid)))
       `(ok ,cid)))))

(define (api:delete-issue token id)
  (with-api-error-handling
   (let ((usr (require-session token "delete_issue"))
         (issue (get-issue id)))
     (unless issue
       (error "issue-not-found"))
     (record-event! (issue-deleted) id (user-id usr)
                    (string-append "Issue deleted by " (user-username usr)))
     (delete-issue id)
     '(ok "deleted"))))

(define (api:search-issues token query-string)
  (with-api-error-handling
   (require-session token "list_issues")
   (let ((issues (search-issues query-string)))
     `(issues ,(map issue->alist issues)))))


;;; ============================================================
;;; Auth API
;;; ============================================================

(define (api:register username email password)
  (with-api-error-handling
   (let ((usr (register-user username email password)))
     `(user ,(user->alist usr)))))

(define (api:register-admin token username email password)
  (with-api-error-handling
   (require-session token "manage_users")
   (let ((usr (register-user username email password)))
     (assign-role-to-user (user-id usr) "admin")
     `(user ,(user->alist usr)))))

(define (api:login username password ttl)
  (with-api-error-handling
   (let ((sess (login-user username password ttl)))
     (if sess
         (let ((usr (get-user (session-user-id sess))))
           `(session ,(append (session->alist sess)
                              `((username . ,(if usr (user-username usr) "unknown"))))))
         '(error "invalid-credentials")))))

(define (api:logout token)
  (with-api-error-handling
   (let ((sess (validate-session token)))
     (when sess
       (invalidate-session token))
     '(ok "logged-out"))))

(define (api:session-status token)
  (with-api-error-handling
   (let ((sess (validate-session token)))
     (if sess
         (let ((usr (get-user (session-user-id sess))))
           `(session ,(append (session->alist sess)
                              `((username . ,(if usr (user-username usr) "unknown"))))))
         '(error "invalid-session")))))

;; client-address, when given, is the network address of the requester.
;; Requests from one address are limited to reset-attempt-limit per
;; reset-attempt-window; every request counts, found user or not, so the
;; limit also slows down probing for user names.
(define (api:request-reset username-or-email #!optional client-address)
  (with-api-error-handling
   (if (and client-address (not (check-rate-limit client-address)))
       '(error "too-many-requests")
       (begin
         (when client-address (record-reset-attempt! client-address))
         (let-values (((tok usr) ((auth-provider-request-password-reset
                                   (current-auth-provider))
                                  username-or-email)))
           (if tok
               `(reset-token ,tok ,(user->alist usr))
               '(error "user-not-found")))))))

(define (api:reset-password reset-token new-password)
  (with-api-error-handling
   (let ((usr ((auth-provider-reset-password-with-token
                (current-auth-provider))
               reset-token new-password)))
     (if usr
         `(user ,(user->alist usr))
         '(error "invalid-or-expired-token")))))


;;; ============================================================
;;; Role/permission API
;;; ============================================================

(define (api:list-roles token)
  (with-api-error-handling
   (require-session token "manage_users")
   (let ((roles (sqlite3:map-row
                 (lambda row (list (car row) (cadr row)))
                 (get-db) "SELECT id, name FROM roles")))
     `(roles ,roles))))

(define (api:list-permissions token)
  (with-api-error-handling
   (require-session token "manage_users")
   (let ((perms (sqlite3:map-row
                 (lambda row (list (car row) (cadr row)))
                 (get-db) "SELECT id, name FROM permissions")))
     `(permissions ,perms))))

(define (api:create-role token name description)
  (with-api-error-handling
   (require-session token "manage_users")
   (create-role name description)
   `(ok ,name)))

(define (api:create-permission token name description)
  (with-api-error-handling
   (require-session token "manage_users")
   (create-permission name description)
   `(ok ,name)))

(define (api:assign-permission token role-name perm-name)
  (with-api-error-handling
   (require-session token "manage_users")
   (if (assign-permission-to-role role-name perm-name)
       `(ok ,(string-append perm-name " -> " role-name))
       '(error "role-or-permission-not-found"))))

(define (api:assign-role token username role-name)
  (with-api-error-handling
   (require-session token "manage_users")
   (let ((usr (get-user username)))
     (unless usr
       (error "user-not-found"))
     (if (assign-role-to-user (user-id usr) role-name)
         `(ok ,(string-append role-name " -> " username))
         '(error "role-not-found")))))

(define (api:user-roles token username)
  (with-api-error-handling
   (require-session token "manage_users")
   (let ((usr (get-user username)))
     (unless usr
       (error "user-not-found"))
     (let ((roles (get-user-roles (user-id usr))))
       `(roles ,roles)))))

(define (api:user-permissions token username)
  (with-api-error-handling
   (require-session token "manage_users")
   (let ((usr (get-user username)))
     (unless usr
       (error "user-not-found"))
     (let ((perms (get-user-permissions (user-id usr))))
       `(permissions ,perms)))))

(define (api:list-users token)
  (with-api-error-handling
   (require-session token "manage_users")
   (let ((rows (list-users)))
     `(users ,(map (lambda (row)
                     `((id . ,(car row))
                       (username . ,(cadr row))
                       (email . ,(caddr row))))
                   rows)))))


;;; ============================================================
;;; Project API
;;; ============================================================

(define (api:list-projects token)
  (with-api-error-handling
   (require-session token "list_projects")
   (let ((projects (list-projects)))
     `(projects ,(map project->alist projects)))))

(define (api:my-projects token)
  (with-api-error-handling
   (let ((sess (validate-session token)))
     (unless sess
       (error "invalid-session"))
     (let ((projects (get-user-projects (session-user-id sess))))
       `(projects ,(map project->alist projects))))))

(define (api:my-issues token)
  (with-api-error-handling
   (let ((sess (validate-session token)))
     (unless sess
       (error "invalid-session"))
     (let* ((uid (session-user-id sess))
            (projects (get-user-projects uid))
            (project-ids (map project-id projects))
            (all-issues (list-issues)))
       (require-session token "list_issues")
       (let ((my-issues
              (filter (lambda (issue)
                        (let ((pid (alist-ref 'project-id (issue-fields issue))))
                          (and pid (member pid project-ids))))
                      all-issues)))
         `(issues ,(map issue->alist my-issues)))))))

(define (api:create-project token name description
                            #!optional (repo-uri "") (repo-type "")
                            (repo-creds ""))
  (with-api-error-handling
   (require-session token "create_project")
   (let* ((sess (validate-session token))
          (uid (session-user-id sess))
          (proj (create-project name description uid
                                repo-uri repo-type repo-creds)))
     `(project ,(project->alist proj)))))

(define (api:get-project token id)
  (with-api-error-handling
   (require-session token "view_project")
   (let ((proj (get-project id)))
     (if proj
         `(project ,(project->alist proj))
         '(error "project-not-found")))))

(define (api:add-project-member token project-id username role)
  (with-api-error-handling
   (require-session token "manage_projects")
   (let ((proj (get-project project-id))
         (usr (get-user username)))
     (unless proj
       (error "project-not-found"))
     (unless usr
       (error "user-not-found"))
     (add-project-member project-id (user-id usr) role)
     `(ok ,(string-append username " -> " (project-name proj))))))

(define (api:assign-issue-to-project token issue-id project-id)
  (with-api-error-handling
   (let ((usr (require-session token "update_issue"))
         (issue (get-issue issue-id))
         (proj (get-project project-id)))
     (unless issue
       (error "issue-not-found"))
     (unless proj
       (error "project-not-found"))
     (assign-issue-to-project issue-id project-id)
     (record-event! (issue-added-to-project) issue-id (user-id usr)
                    (string-append "Added to project " (project-name proj))
                    project-id: project-id)
     `(ok ,(string-append issue-id " -> " (project-name proj))))))

(define (api:unassign-issue-from-project token issue-id project-id)
  (with-api-error-handling
   (require-session token "update_issue")
   (let ((issue (get-issue issue-id))
         (proj (get-project project-id)))
     (unless issue
       (error "issue-not-found"))
     (unless proj
       (error "project-not-found"))
     (unassign-issue-from-project issue-id project-id)
     `(ok ,(string-append issue-id " removed from " (project-name proj))))))

(define (api:list-project-issues token project-id)
  (with-api-error-handling
   (require-session token "list_issues")
   (let ((proj (get-project project-id)))
     (unless proj
       (error "project-not-found"))
     (let ((issues (get-project-issues project-id)))
       `(issues ,(map issue->alist issues))))))

(define (api:list-issue-projects token issue-id)
  (with-api-error-handling
   (require-session token "view_issue")
   (let ((issue (get-issue issue-id)))
     (unless issue
       (error "issue-not-found"))
     (let ((projects (get-issue-projects issue-id)))
       `(projects ,(map project->alist projects))))))

(define (api:project-stats token project-id)
  (with-api-error-handling
   (require-session token "view_project")
   (let ((proj (get-project project-id)))
     (unless proj
       (error "project-not-found"))
     (let ((stats (get-project-stats project-id)))
       `(stats ,stats)))))

(define (api:update-project-repo token project-id
                                   repo-uri repo-type repo-creds)
  (with-api-error-handling
   (require-session token "manage_projects")
   (let ((proj (get-project project-id)))
     (unless proj
       (error "project-not-found"))
     (let ((updated (make-project (project-id proj)
                                  (project-name proj)
                                  (project-description proj)
                                  (project-owner proj)
                                  (project-members proj)
                                  repo-uri repo-type repo-creds)))
       (update-project updated)
       `(project ,(project->alist (get-project project-id)))))))

(define (api:project-activity token project-id password max-entries)
  (with-api-error-handling
   (require-session token "view_project")
   (let* ((sess (validate-session token))
          (uid (session-user-id sess))
          (proj (get-project project-id)))
     (unless proj
       (error "project-not-found"))
     (let ((activity (get-project-activity project-id uid password max-entries)))
       `(activity ,activity)))))


;;; ============================================================
;;; Label API
;;; ============================================================

(define (api:create-label token name color #!optional (pid ""))
  (with-api-error-handling
   (require-session token "manage_projects")
   (let ((lbl (create-label name color pid)))
     `(label ,(label->alist lbl)))))

(define (api:list-labels token #!optional (pid #f))
  (with-api-error-handling
   (require-session token "list_issues")
   (let ((labels (list-labels pid)))
     `(labels ,(map label->alist labels)))))

(define (api:delete-label token id)
  (with-api-error-handling
   (require-session token "manage_projects")
   (let ((lbl (get-label id)))
     (unless lbl
       (error "label-not-found"))
     (delete-label id)
     '(ok "deleted"))))

(define (api:label-issue token issue-id label-id)
  (with-api-error-handling
   (require-session token "update_issue")
   (let ((issue (get-issue issue-id))
         (lbl (get-label label-id)))
     (unless issue
       (error "issue-not-found"))
     (unless lbl
       (error "label-not-found"))
     (add-label-to-issue issue-id label-id)
     `(ok ,(string-append (label-name lbl) " -> " issue-id)))))

(define (api:unlabel-issue token issue-id label-id)
  (with-api-error-handling
   (require-session token "update_issue")
   (let ((issue (get-issue issue-id))
         (lbl (get-label label-id)))
     (unless issue
       (error "issue-not-found"))
     (unless lbl
       (error "label-not-found"))
     (remove-label-from-issue issue-id label-id)
     `(ok ,(string-append (label-name lbl) " removed from " issue-id)))))

(define (api:issue-labels token issue-id)
  (with-api-error-handling
   (require-session token "view_issue")
   (let ((issue (get-issue issue-id)))
     (unless issue
       (error "issue-not-found"))
     (let ((labels (get-issue-labels issue-id)))
       `(labels ,(map label->alist labels))))))

(define (api:label-issues token label-id)
  (with-api-error-handling
   (require-session token "list_issues")
   (let ((lbl (get-label label-id)))
     (unless lbl
       (error "label-not-found"))
     (let ((issue-ids (get-issues-for-label label-id)))
       `(issues ,issue-ids)))))


;;; ============================================================
;;; Relation API
;;; ============================================================

(define (api:add-relation token source-id target-id type-str)
  (with-api-error-handling
   (require-session token "update_issue")
   (let ((src (get-issue source-id))
         (tgt (get-issue target-id)))
     (unless src
       (error "source-issue-not-found"))
     (unless tgt
       (error "target-issue-not-found"))
     (let ((rt (string->relation-type type-str)))
       (let ((rel (add-relation source-id target-id rt)))
         `(relation ,(issue-relation->alist rel)))))))

(define (api:remove-relation token relation-id)
  (with-api-error-handling
   (require-session token "update_issue")
   (remove-relation relation-id)
   '(ok "removed")))

(define (api:issue-relations token issue-id)
  (with-api-error-handling
   (require-session token "view_issue")
   (let ((issue (get-issue issue-id)))
     (unless issue
       (error "issue-not-found"))
     (let ((rels (get-issue-relations issue-id)))
       `(relations ,(map issue-relation->alist rels))))))


;;; ============================================================
;;; Attachment API
;;; ============================================================

;; Store an attachment made by make (a procedure of the uploader's id)
;; and return its metadata.
(define (save-new-attachment token make)
  (let* ((usr (require-session token "comment_issue"))
         (att (make (user-id usr))))
    (save-attachment att)
    (auto-watch-issue! (attachment-issue-id att) (user-id usr) "uploader")
    (record-event! (attachment-added) (attachment-issue-id att) (user-id usr)
                   (string-append "File attached by " (user-username usr) ": "
                                  (attachment-filename att)
                                  " (" (format-file-size (attachment-size att)) ")")
                   data: `((attachment-id . ,(attachment-id att))))
    `(attachment ,(attachment->alist att))))

;; Attach a file sent as base64 data to an issue, or to one of its
;; comments when comment-id is given.  content-type may be #f, in which
;; case it is guessed from the file name.
(define (api:upload-attachment token issue-id filename content-type data-base64
                               #!optional comment-id)
  (with-api-error-handling
   (unless (and (string? filename) (string? data-base64))
     (error "invalid-attachment"))
   (save-new-attachment
    token
    (lambda (uploader)
      (bytes->attachment issue-id filename content-type
                         (string->latin1 (base64-decode data-base64))
                         comment-id: comment-id uploader-id: uploader)))))

;; Attach the local file at filepath.  For the CLI, which runs where its
;; files are; the REST and web front ends never expose this, since there
;; the path would name a file on the server.
(define (api:attach-file token issue-id filepath #!optional comment-id)
  (with-api-error-handling
   (unless (and (file-exists? filepath) (not (directory-exists? filepath)))
     (error "file-not-found"))
   (save-new-attachment
    token
    (lambda (uploader)
      (file->attachment filepath issue-id comment-id: comment-id uploader-id: uploader)))))

(define (api:issue-attachments token issue-id)
  (with-api-error-handling
   (require-session token "view_issue")
   (unless (get-issue issue-id)
     (error "issue-not-found"))
   `(attachments ,(map attachment->alist (list-attachments-for-issue issue-id)))))

(define (api:comment-attachments token comment-id)
  (with-api-error-handling
   (require-session token "view_issue")
   `(attachments ,(map attachment->alist (list-attachments-for-comment comment-id)))))

;; Metadata of one attachment.
(define (api:attachment-info token attachment-id)
  (with-api-error-handling
   (require-session token "view_issue")
   (let ((att (get-attachment-metadata attachment-id)))
     (if att
         `(attachment ,(attachment->alist att))
         '(error "attachment-not-found")))))

;; Metadata and raw bytes (a bytevector) of one attachment, for downloads:
;; (attachment-content metadata-alist bytevector).
(define (api:attachment-content token attachment-id)
  (with-api-error-handling
   (require-session token "view_issue")
   (let ((att (get-attachment attachment-id)))
     (if att
         `(attachment-content ,(attachment->alist att) ,(attachment-data att))
         '(error "attachment-not-found")))))

;; Metadata plus base64 data of one attachment.
(define (api:get-attachment token attachment-id)
  (with-api-error-handling
   (require-session token "view_issue")
   (let ((att (get-attachment attachment-id)))
     (if att
         `(attachment ,(attachment-metadata->alist att))
         '(error "attachment-not-found")))))

;; Write an attachment to the local path output-path (CLI only, like
;; api:attach-file).
(define (api:download-attachment token attachment-id output-path #!key (overwrite #f))
  (with-api-error-handling
   (require-session token "view_issue")
   (let ((att (get-attachment attachment-id)))
     (unless att
       (error "attachment-not-found"))
     `(ok ,(attachment->file att output-path overwrite: overwrite)))))

;; Delete an attachment.  Its uploader may delete it; anyone else needs
;; the delete_issue permission.
(define (api:delete-attachment token attachment-id)
  (with-api-error-handling
   (let* ((usr (require-session token "view_issue"))
          (att (get-attachment-metadata attachment-id)))
     (unless att
       (error "attachment-not-found"))
     (unless (or (equal? (attachment-uploader-id att) (user-id usr))
                 (check-permission usr "delete_issue"))
       (error "permission-denied"))
     (delete-attachment attachment-id)
     '(ok "deleted"))))


;;; ============================================================
;;; Notification API
;;; ============================================================

;; The caller's notifications, newest first.
(define (api:notifications token #!key (unread-only #f) (limit #f))
  (with-api-error-handling
   (let ((usr (require-session token "view_issue")))
     `(notifications ,(map notification->alist
                           (user-notifications (user-id usr)
                                               unread-only: unread-only limit: limit))))))

(define (api:unread-count token)
  (with-api-error-handling
   (let ((usr (require-session token "view_issue")))
     `(count ,(unread-count (user-id usr))))))

(define (api:mark-notification-read token notification-id)
  (with-api-error-handling
   (let ((usr (require-session token "view_issue")))
     (if (mark-notification-read! (user-id usr) notification-id)
         '(ok "read")
         '(error "notification-not-found")))))

(define (api:mark-all-read token)
  (with-api-error-handling
   (let ((usr (require-session token "view_issue")))
     `(ok ,(number->string (mark-all-read! (user-id usr)))))))

(define (require-issue id)
  (unless (get-issue id)
    (error "issue-not-found")))

(define (api:watch-issue token issue-id)
  (with-api-error-handling
   (let ((usr (require-session token "view_issue")))
     (require-issue issue-id)
     (watch-issue! issue-id (user-id usr))
     '(ok "watching"))))

(define (api:unwatch-issue token issue-id)
  (with-api-error-handling
   (let ((usr (require-session token "view_issue")))
     (require-issue issue-id)
     (unwatch-issue! issue-id (user-id usr))
     '(ok "not-watching"))))

;; The user names of an issue's watchers.
(define (api:issue-watchers token issue-id)
  (with-api-error-handling
   (require-session token "view_issue")
   (require-issue issue-id)
   `(watchers ,(filter-map username-of (issue-watchers issue-id)))))

(define (api:watch-project token project-id)
  (with-api-error-handling
   (let ((usr (require-session token "view_issue")))
     (unless (get-project project-id)
       (error "project-not-found"))
     (watch-project! project-id (user-id usr))
     '(ok "watching"))))

(define (api:unwatch-project token project-id)
  (with-api-error-handling
   (let ((usr (require-session token "view_issue")))
     (unless (get-project project-id)
       (error "project-not-found"))
     (unwatch-project! project-id (user-id usr))
     '(ok "not-watching"))))

;; The caller's secret token for Atom feed URLs.
(define (api:feed-token token)
  (with-api-error-handling
   (let ((usr (require-session token "view_issue")))
     `(feed-token ,(feed-token (user-id usr))))))

;; Replace the caller's feed token; feed URLs with the old one stop working.
(define (api:regenerate-feed-token token)
  (with-api-error-handling
   (let ((usr (require-session token "view_issue")))
     `(feed-token ,(regenerate-feed-token! (user-id usr))))))


;;; ============================================================
;;; Dispatch
;;; ============================================================

;; Dispatch on a command s-expression.
;; The command is a list whose car is a symbol naming the API function
;; (without the api: prefix), and whose cdr is the argument list.
;;
;; Example: (api-dispatch '(list-issues "session-token"))
;;          => (issues ((id . "1") ...))
;;
;; Returns the result s-expression, or (error "unknown-command" . sym).

(define (api-dispatch command)
  (condition-case
   (if (and (pair? command) (symbol? (car command)))
       (let ((sym (car command))
             (args (cdr command)))
         (case sym
           ;; Issues
           ((list-issues)        (apply api:list-issues args))
           ((get-issue)          (apply api:get-issue args))
           ((create-issue)       (apply api:create-issue args))
           ((update-issue)       (apply api:update-issue args))
           ((comment-issue)      (apply api:comment-issue args))
           ((delete-issue)       (apply api:delete-issue args))
           ((search-issues)      (apply api:search-issues args))
           ;; Auth
           ((register)           (apply api:register args))
           ((register-admin)     (apply api:register-admin args))
           ((login)              (apply api:login args))
           ((logout)             (apply api:logout args))
           ((session-status)     (apply api:session-status args))
           ((request-reset)      (apply api:request-reset args))
           ((reset-password)     (apply api:reset-password args))
           ;; Roles
           ((list-roles)         (apply api:list-roles args))
           ((list-permissions)   (apply api:list-permissions args))
           ((create-role)        (apply api:create-role args))
           ((create-permission)  (apply api:create-permission args))
           ((assign-permission)  (apply api:assign-permission args))
           ((assign-role)        (apply api:assign-role args))
           ((user-roles)         (apply api:user-roles args))
           ((user-permissions)   (apply api:user-permissions args))
           ((list-users)         (apply api:list-users args))
           ;; Projects
           ((list-projects)          (apply api:list-projects args))
           ((my-projects)            (apply api:my-projects args))
           ((my-issues)              (apply api:my-issues args))
           ((create-project)         (apply api:create-project args))
           ((get-project)            (apply api:get-project args))
           ((add-project-member)     (apply api:add-project-member args))
           ((assign-issue-to-project)(apply api:assign-issue-to-project args))
           ((unassign-issue-from-project)(apply api:unassign-issue-from-project args))
           ((list-project-issues)    (apply api:list-project-issues args))
           ((list-issue-projects)   (apply api:list-issue-projects args))
           ((project-stats)         (apply api:project-stats args))
           ((update-project-repo)   (apply api:update-project-repo args))
           ((project-activity)       (apply api:project-activity args))
           ;; Labels
           ((create-label)       (apply api:create-label args))
           ((list-labels)        (apply api:list-labels args))
           ((delete-label)       (apply api:delete-label args))
           ((label-issue)        (apply api:label-issue args))
           ((unlabel-issue)      (apply api:unlabel-issue args))
           ((issue-labels)       (apply api:issue-labels args))
           ((label-issues)       (apply api:label-issues args))
           ;; Relations
           ((add-relation)       (apply api:add-relation args))
           ((remove-relation)    (apply api:remove-relation args))
           ((issue-relations)    (apply api:issue-relations args))
           ;; Attachments
           ((attach-file)             (apply api:attach-file args))
           ((upload-attachment)        (apply api:upload-attachment args))
           ((notifications)            (apply api:notifications args))
           ((unread-count)             (apply api:unread-count args))
           ((mark-notification-read)   (apply api:mark-notification-read args))
           ((mark-all-read)            (apply api:mark-all-read args))
           ((watch-issue)              (apply api:watch-issue args))
           ((unwatch-issue)            (apply api:unwatch-issue args))
           ((issue-watchers)           (apply api:issue-watchers args))
           ((watch-project)            (apply api:watch-project args))
           ((unwatch-project)          (apply api:unwatch-project args))
           ((feed-token)               (apply api:feed-token args))
           ((regenerate-feed-token)    (apply api:regenerate-feed-token args))
           ((issue-attachments)        (apply api:issue-attachments args))
           ((attachment-info)          (apply api:attachment-info args))
           ((attachment-content)       (apply api:attachment-content args))
           ((get-attachment)           (apply api:get-attachment args))
           ((download-attachment)      (apply api:download-attachment args))
           ((comment-attachments)      (apply api:comment-attachments args))
           ((delete-attachment)        (apply api:delete-attachment args))
            (else
             `(error "unknown-command" ,sym))))
       '(error "invalid-command-format"))
   (e (exn)
    (let ((acc (condition-property-accessor 'exn 'message
                                           (lambda () "dispatch error"))))
      `(error ,(acc e))))))

)
