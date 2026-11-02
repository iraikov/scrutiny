;; scrutiny-web.scm
;;
;; Browser-based web UI for the Scrutiny issue tracker, built on the
;; `awful' framework.  Routed through the `scrutiny-api' 
;; s-expression API layer, the same convention `scrutiny-rest.scm' follows.
;;
;; Session bridging: scrutiny's own session is an opaque Bearer token,
;; independent of HTTP.  Awful's session is cookie-based (via the
;; `http-session' egg).  On login, scrutiny's token is stored inside
;; awful's session value (`$session-set! 'token ...'); every protected
;; page reads it back out via `require-web-session'.
;;
;; Copyright 2026 Ivan Raikov.

(module scrutiny-web
        (;; Server control
         start-web-server
         stop-web-server
         web-server-running?

         ;; Configuration parameters
         web-server-port
         web-server-debug
         )

(import scheme
        (scheme base)
        (chicken base)
        (chicken condition)
        (chicken time)
        (chicken format)
        (chicken string)
        srfi-1
        srfi-13
        srfi-18
        matchable
        base64
        (chicken bytevector)
        (chicken time posix)
        intarweb
        spiffy
        spiffy-cookies
        http-session
        awful
        scrutiny-lib
        scrutiny-api
        auth-interface
        session-interface
        local-auth-provider
        db-session-provider
        project-management
        label-management
        issue-relations
        advanced-search
        multipart-form
        notifications)


;;; ============================================================
;;; Configuration
;;; ============================================================

(define web-server-port (make-parameter 8081))
(define web-server-debug (make-parameter #f))

;; Server state
(define *web-server-thread* #f)

;; Session/cookie hardening: HttpOnly always; Secure is left off here
;; because this module stands up plain HTTP (no TLS termination) --
;; add secure: #t once this is deployed behind TLS.
(enable-session #t)
(session-cookie-setter
 (lambda (sid) (set-cookie! (session-cookie-name) sid http-only: #t)))


;;; ============================================================
;;; Path matching (REST-style URLs via awful's procedure-path support)
;;; ============================================================

(define (path-segments path) (string-split path "/"))

(define (issue-detail-matcher path)
  (match (path-segments path)
    (("issues" id) (list id))
    (_ #f)))

(define (issue-edit-matcher path)
  (match (path-segments path)
    (("issues" id "edit") (list id))
    (_ #f)))

(define (issue-delete-matcher path)
  (match (path-segments path)
    (("issues" id "delete") (list id))
    (_ #f)))

(define (issue-comments-matcher path)
  (match (path-segments path)
    (("issues" id "comments") (list id))
    (_ #f)))

(define (attachment-download-matcher path)
  (match (path-segments path)
    (("attachments" id) (list id))
    (_ #f)))

(define (issue-attachments-matcher path)
  (match (path-segments path)
    (("issues" id "attachments") (list id))
    (_ #f)))

(define (attachment-delete-matcher path)
  (match (path-segments path)
    (("attachments" id "delete") (list id))
    (_ #f)))

(define (issue-watch-matcher path)
  (match (path-segments path)
    (("issues" id "watch") (list id))
    (_ #f)))

(define (issue-unwatch-matcher path)
  (match (path-segments path)
    (("issues" id "unwatch") (list id))
    (_ #f)))

(define (notification-read-matcher path)
  (match (path-segments path)
    (("notifications" id "read") (list id))
    (_ #f)))

(define (notifications-feed-matcher path)
  (match (path-segments path)
    (("feeds" token "notifications.atom") (list token))
    (_ #f)))

(define (issue-feed-matcher path)
  (match (path-segments path)
    (("feeds" token "issues" file)
     (and (string-suffix? ".atom" file)
          (list token (substring file 0 (- (string-length file) 5)))))
    (_ #f)))

(define (admin-user-roles-matcher path)
  (match (path-segments path)
    (("admin" "users" username "roles") (list username))
    (_ #f)))

(define (admin-assign-role-matcher path)
  (match (path-segments path)
    (("admin" "users" username "assign-role") (list username))
    (_ #f)))


;;; ============================================================
;;; Session / CSRF helpers
;;; ============================================================

(define (require-web-session thunk)
  (let ((token ($session 'token)))
    (if (not token)
        (redirect-to "/login")
        (thunk token))))

(define (generate-csrf-token)
  (string-append "csrf-" (number->string (current-seconds)) "-" (random-hex 16)))

(define (require-web-session-post thunk)
  (require-web-session
   (lambda (token)
     (let ((expected ($session 'csrf-token))
           (submitted ($ 'csrf_token)))
       (if (and expected submitted (string=? expected submitted))
           (thunk token)
           (render-error-page "invalid-request"))))))

;; The parts of the current request when it is multipart/form-data, else
;; #f.  The body is read here, directly from the request port; it is
;; limited to an attachment of (max-attachment-size) plus room for the
;; other fields.
(define (multipart-request-parts)
  (let* ((req (current-request))
         (headers (request-headers req))
         (type (header-value 'content-type headers))
         (boundary (header-param 'boundary 'content-type headers))
         (len (header-value 'content-length headers)))
    (and (eq? type 'multipart/form-data)
         boundary
         (integer? len)
         (read-multipart-body (request-port req) boundary len
                              max-length: (+ (max-attachment-size) 65536)))))

;; Like require-web-session-post, for forms sent as multipart/form-data:
;; thunk receives the session token and the request's parts, and the
;; CSRF token is taken from the parts.  Falls back to the urlencoded form
;; when the request is not multipart, with parts '().
(define (require-web-session-form thunk)
  (require-web-session
   (lambda (token)
     (let ((parts (condition-case (multipart-request-parts)
                    (e (exn) 'invalid))))
       (cond ((eq? parts 'invalid) (render-error-page "invalid-request"))
             ((not parts) (require-web-session-post (lambda (token) (thunk token '()))))
             (else
              (let ((expected ($session 'csrf-token))
                    (submitted (multipart-field parts "csrf_token")))
                (if (and expected submitted (string=? expected submitted))
                    (thunk token parts)
                    (render-error-page "invalid-request")))))))))

(define (render-error-page msg)
  `(div (@ (class "error"))
        ,(cond ((string=? msg "permission-denied")
                "You do not have permission to perform this action.")
               ((string=? msg "invalid-request")
                "Invalid request.")
               ((string-suffix? "not-found" msg)
                "The requested item was not found.")
               ((string=? msg "attachment-too-large")
                (string-append "The file is larger than the limit of "
                               (format-file-size (max-attachment-size)) "."))
               (else (string-append "Error: " msg)))))

(define (dispatch-api-result result on-success)
  (if (and (pair? result) (eq? (car result) 'error))
      (let ((msg (cadr result)))
        (if (string=? msg "invalid-session")
            (begin ($session-set! 'token #f) (redirect-to "/login"))
            (render-error-page msg)))
      (on-success result)))


;;; ============================================================
;;; HTML rendering helpers
;;; ============================================================

(define (csrf-field)
  `(input (@ (type "hidden") (name "csrf_token")
             (value ,(or ($session 'csrf-token) "")))))

;; The number of unread notifications of the logged-in user, or 0.
(define (unread-notifications)
  (let* ((token ($session 'token))
         (result (and token (api:unread-count token))))
    (if (and (pair? result) (eq? (car result) 'count)) (cadr result) 0)))

(define (nav-bar)
  `(div (@ (class "nav"))
        (a (@ (href "/issues")) "Issues") " "
        (a (@ (href "/issues/new")) "New Issue") " "
        (a (@ (href "/notifications"))
           ,(string-append "Notifications (" (number->string (unread-notifications)) ")")) " "
        (a (@ (href "/admin/users")) "Admin") " "
        (a (@ (href "/admin/roles")) "Roles") " "
        (form (@ (action "/logout") (method "post") (style "display:inline"))
              ,(csrf-field)
              (input (@ (type "submit") (value "Logout"))))))

(define status-options '("Open" "In Progress" "Resolved" "Closed"))
(define priority-options '("Low" "Medium" "High" "Critical"))

(define (select-options options selected)
  (map (lambda (opt)
         `(option (@ (value ,opt) ,@(if (equal? opt selected) '((selected "selected")) '()))
                  ,opt))
       options))

(define (field-value fields key default)
  (or (alist-ref key fields) default))

(define (issue-fields-from-request)
  `((title . ,(or ($ 'title) ""))
    (status . ,(or ($ 'status) "Open"))
    (priority . ,(or ($ 'priority) "Medium"))
    (description . ,(or ($ 'description) ""))))

(define (render-issue-form action title status priority description submit-label error-msg)
  `(div
    (h1 ,submit-label)
    ,(nav-bar)
    ,(if error-msg `(div (@ (class "error")) ,error-msg) '())
    (form (@ (action ,action) (method "post"))
          ,(csrf-field)
          (div (label "Title: ") (input (@ (type "text") (name "title") (value ,title))))
          (div (label "Status: ")
               (select (@ (name "status")) ,@(select-options status-options status)))
          (div (label "Priority: ")
               (select (@ (name "priority")) ,@(select-options priority-options priority)))
          (div (label "Description: ") (br)
               (textarea (@ (name "description") (rows "6") (cols "60")) ,description))
          (div (input (@ (type "submit") (value ,submit-label)))))))

(define (render-issues-list issues)
  `(div
    ,(nav-bar)
    (h1 "Issues")
    ,(if (null? issues)
         `(p "No issues yet.")
         `(table (@ (border "1"))
           (tr (th "ID") (th "Title") (th "Status") (th "Priority"))
           ,@(map (lambda (isu)
                    (let* ((id (alist-ref 'id isu))
                           (fields (alist-ref 'fields isu)))
                      `(tr (td (a (@ (href ,(string-append "/issues/" id))) ,id))
                           (td ,(field-value fields 'title ""))
                           (td ,(field-value fields 'status ""))
                           (td ,(field-value fields 'priority "")))))
                  issues)))))

;; A link to an attachment, with its size.
(define (attachment-link a)
  `(span (a (@ (href ,(string-append "/attachments/" (alist-ref 'id a))))
            ,(alist-ref 'filename a))
         " (" ,(format-file-size (alist-ref 'size a)) ")"))

(define (render-comment token c)
  (let ((author (alist-ref 'author c))
        (body (alist-ref 'body c))
        (replies (or (alist-ref 'replies c) '()))
        (atts (or (alist-ref 'attachments c) '())))
    `(div (@ (class "comment") (style "margin-left:1em;border-left:1px solid #ccc;padding-left:0.5em"))
          (p (b ,(or author "")))
          (p ,(or body ""))
          ,(if (null? atts)
               '()
               `(p "Attachments: " ,@(map (lambda (a) `(,(attachment-link a) " ")) atts)))
          ,@(map (lambda (r) (render-comment token r)) replies))))

;; Every attachment of the issue, with who added it and when, a delete
;; button for each, and a form to attach another file.
(define (render-attachments id atts)
  `(div (@ (class "attachments"))
        (h2 "Attachments")
        ,(if (null? atts)
             '(p "No attachments.")
             `(table (@ (border "1"))
                (tr (th "File") (th "Added by") (th "Added") (th ""))
                ,@(map (lambda (a)
                         `(tr (td ,(attachment-link a))
                              (td ,(or (alist-ref 'uploader a) ""))
                              (td ,(seconds->string (alist-ref 'created-at a) "%Y-%m-%d %H:%M"))
                              (td (form (@ (action ,(string-append "/attachments/"
                                                                  (alist-ref 'id a) "/delete"))
                                           (method "post") (style "display:inline"))
                                        ,(csrf-field)
                                        (input (@ (type "submit") (value "Delete")))))))
                       atts)))
        (form (@ (action ,(string-append "/issues/" id "/attachments")) (method "post")
                 (enctype "multipart/form-data"))
              ,(csrf-field)
              (input (@ (type "file") (name "file")))
              " "
              (input (@ (type "submit") (value "Attach file"))))))

(define (render-watching id watchers)
  (let ((me ($session 'username)))
    `(p "Watching: " ,(if (null? watchers) "nobody" (string-intersperse watchers ", ")) " "
        (form (@ (action ,(string-append "/issues/" id
                                         (if (member me watchers) "/unwatch" "/watch")))
                 (method "post") (style "display:inline"))
              ,(csrf-field)
              (input (@ (type "submit")
                        (value ,(if (member me watchers) "Unwatch" "Watch"))))))))

(define (render-issue-detail token isu labels id #!optional (atts '()) (watchers '()))
  (let* ((fields (alist-ref 'fields isu))
         (title (field-value fields 'title ""))
         (status (field-value fields 'status ""))
         (priority (field-value fields 'priority ""))
         (description (field-value fields 'description ""))
         (comments (or (alist-ref 'comments isu) '())))
    `(div
      ,(nav-bar)
      (h1 ,title)
      (p "Status: " ,status " | Priority: " ,priority)
      (p ,description)
      (p ,@(map (lambda (l) `(span (@ (class "label")
                                       (style "background:#eee;border:1px solid #999;padding:0 4px;margin-right:4px"))
                                    ,(alist-ref 'name l)))
                labels))
      (p (a (@ (href ,(string-append "/issues/" id "/edit"))) "Edit") " "
         (form (@ (action ,(string-append "/issues/" id "/delete")) (method "post")
                  (style "display:inline"))
               ,(csrf-field)
               (input (@ (type "submit") (value "Delete")))))
      ,(render-watching id watchers)
      ,(render-attachments id atts)
      (h2 "Comments")
      ,@(map (lambda (c) (render-comment token c)) comments)
      (h3 "Add comment")
      (form (@ (action ,(string-append "/issues/" id "/comments")) (method "post")
               (enctype "multipart/form-data"))
            ,(csrf-field)
            (textarea (@ (name "body") (rows "4") (cols "60")) "")
            (div (label "Attach a file: ") (input (@ (type "file") (name "file"))))
            (div (input (@ (type "submit") (value "Add Comment"))))))))

(define (render-login-page error-msg)
  `(div (@ (class "login"))
        (h1 "Scrutiny Login")
        ,(if error-msg `(div (@ (class "error")) ,error-msg) '())
        (form (@ (action "/login") (method "post"))
              (div (label "Username: ") (input (@ (type "text") (name "username"))))
              (div (label "Password: ") (input (@ (type "password") (name "password"))))
              (div (input (@ (type "submit") (value "Login")))))))

(define (render-users-table users)
  `(div
    ,(nav-bar)
    (h1 "Users")
    (p (a (@ (href "/admin/users/new")) "New User"))
    (table (@ (border "1"))
     (tr (th "Username") (th "Email") (th ""))
     ,@(map (lambda (u)
              (let ((username (alist-ref 'username u)))
                `(tr (td ,username)
                     (td ,(alist-ref 'email u))
                     (td (a (@ (href ,(string-append "/admin/users/" username "/roles"))) "Roles")))))
            users))))

(define (render-new-user-form error-msg)
  `(div
    ,(nav-bar)
    (h1 "New User")
    ,(if error-msg `(div (@ (class "error")) ,error-msg) '())
    (form (@ (action "/admin/users/new") (method "post"))
          ,(csrf-field)
          (div (label "Username: ") (input (@ (type "text") (name "username"))))
          (div (label "Email: ") (input (@ (type "text") (name "email"))))
          (div (label "Password: ") (input (@ (type "password") (name "password"))))
          (div (input (@ (type "submit") (value "Create")))))))

(define (render-user-roles username roles all-roles)
  `(div
    ,(nav-bar)
    (h1 "Roles for " ,username)
    (ul ,@(map (lambda (r) `(li ,r)) roles))
    (form (@ (action ,(string-append "/admin/users/" username "/assign-role")) (method "post"))
          ,(csrf-field)
          (select (@ (name "role"))
                  ,@(map (lambda (r) `(option (@ (value ,(cadr r))) ,(cadr r))) all-roles))
          (input (@ (type "submit") (value "Assign Role"))))))

(define (render-roles-permissions roles perms)
  `(div
    ,(nav-bar)
    (h1 "Roles and Permissions")
    (h2 "Roles")
    (ul ,@(map (lambda (r) `(li ,(cadr r))) roles))
    (h2 "Permissions")
    (ul ,@(map (lambda (p) `(li ,(cadr p))) perms))))


;;; ============================================================
;;; Auth pages
;;; ============================================================

(define-page "/login"
  (lambda () (render-login-page ($ 'error)))
  title: "Login"
  no-session: #t
  method: '(GET))

(define-page "/login"
  (lambda ()
    (let ((username ($ 'username))
          (password ($ 'password)))
      (let ((result (api:login (or username "") (or password "") 86400)))
        (if (and (pair? result) (eq? (car result) 'session))
            (let ((sess (cadr result)))
              ($session-set! (list (cons 'token (alist-ref 'id sess))
                                    (cons 'username (or username ""))
                                    (cons 'csrf-token (generate-csrf-token))))
              (redirect-to "/issues"))
            (render-login-page "Invalid username or password.")))))
  use-session: #t
  method: '(POST))

(define-page "/logout"
  (lambda ()
    (require-web-session-post
     (lambda (token)
       (api:logout token)
       ;; session-destroy! removes the sid from http-session's store
       ;; entirely; any $session-set!/session-set! on this sid after
       ;; that point raises "Invalid session ID" (get-session-item's
       ;; default error?  is #t), so this must be the last thing done
       ;; with the session -- no separate ($session-set! 'token #f).
       (session-destroy! (sid))
       (redirect-to "/login"))))
  use-session: #t
  method: '(POST))


;;; ============================================================
;;; Issue pages
;;; ============================================================

(define-page "/issues"
  (lambda ()
    (require-web-session
     (lambda (token)
       (dispatch-api-result
        (api:list-issues token)
        (lambda (result) (render-issues-list (cadr result)))))))
  title: "Issues"
  use-session: #t
  method: '(GET))

(define-page "/issues/new"
  (lambda ()
    (require-web-session
     (lambda (token)
       (render-issue-form "/issues" "" "Open" "Medium" "" "Create Issue" #f))))
  title: "New Issue"
  use-session: #t
  method: '(GET))

(define-page "/issues"
  (lambda ()
    (require-web-session-post
     (lambda (token)
       (let ((title ($ 'title)))
         (if (or (not title) (string-null? (string-trim-both title)))
             (render-issue-form "/issues" (or title "") (or ($ 'status) "Open")
                                 (or ($ 'priority) "Medium") (or ($ 'description) "")
                                 "Create Issue" "Title is required.")
             (dispatch-api-result
              (api:create-issue token (issue-fields-from-request))
              (lambda (result)
                (redirect-to (string-append "/issues/" (alist-ref 'id (cadr result)))))))))))
  use-session: #t
  method: '(POST))

(define-page issue-detail-matcher
  (lambda (id)
    (require-web-session
     (lambda (token)
       (dispatch-api-result
        (api:get-issue token id)
        (lambda (issue-result)
          (dispatch-api-result
           (api:issue-labels token id)
           (lambda (labels-result)
             (dispatch-api-result
              (api:issue-attachments token id)
              (lambda (atts-result)
                (dispatch-api-result
                 (api:issue-watchers token id)
                 (lambda (watchers-result)
                   (render-issue-detail token (cadr issue-result) (cadr labels-result) id
                                        (cadr atts-result) (cadr watchers-result)))))))))))))
  use-session: #t
  method: '(GET))

(define-page issue-edit-matcher
  (lambda (id)
    (require-web-session
     (lambda (token)
       (dispatch-api-result
        (api:get-issue token id)
        (lambda (result)
          (let* ((isu (cadr result))
                 (fields (alist-ref 'fields isu)))
            (render-issue-form (string-append "/issues/" id "/edit")
                                (field-value fields 'title "")
                                (field-value fields 'status "Open")
                                (field-value fields 'priority "Medium")
                                (field-value fields 'description "")
                                "Update Issue" #f)))))))
  use-session: #t
  method: '(GET))

(define-page issue-edit-matcher
  (lambda (id)
    (require-web-session-post
     (lambda (token)
       (let ((title ($ 'title)))
         (if (or (not title) (string-null? (string-trim-both title)))
             (render-issue-form (string-append "/issues/" id "/edit") (or title "")
                                 (or ($ 'status) "Open") (or ($ 'priority) "Medium")
                                 (or ($ 'description) "") "Update Issue" "Title is required.")
             (dispatch-api-result
              (api:update-issue token id (issue-fields-from-request))
              (lambda (result) (redirect-to (string-append "/issues/" id)))))))))
  use-session: #t
  method: '(POST))

(define-page issue-delete-matcher
  (lambda (id)
    (require-web-session-post
     (lambda (token)
       (dispatch-api-result
        (api:delete-issue token id)
        (lambda (result) (redirect-to "/issues"))))))
  use-session: #t
  method: '(POST))

;; Attach the file part of a form to issue id (and comment-id, when
;; given), then continue with on-success.
(define (upload-part token id file comment-id on-success)
  (dispatch-api-result
   (api:upload-attachment token id
                          (multipart-part-filename file)
                          (multipart-part-content-type file)
                          (base64-encode (latin1->string (multipart-part-data file)))
                          comment-id)
   (lambda (result) (on-success))))

(define (too-large? file)
  (and file (> (bytevector-length (multipart-part-data file)) (max-attachment-size))))

;; A comment, optionally with a file.  The form is multipart so that it
;; can carry the file; a urlencoded post (no file) is accepted too.
(define-page issue-comments-matcher
  (lambda (id)
    (require-web-session-form
     (lambda (token parts)
       (let ((body (if (null? parts) ($ 'body) (multipart-field parts "body")))
             (file (and (pair? parts) (multipart-file parts "file")))
             (username (or ($session 'username) ""))
             (back (lambda () (redirect-to (string-append "/issues/" id)))))
         (cond ((too-large? file) (render-error-page "attachment-too-large"))
               ((or (not body) (string-null? (string-trim-both body))) (back))
               (else
                (dispatch-api-result
                 (api:comment-issue token id username body)
                 (lambda (result)
                   (if file
                       (upload-part token id file (cadr result) back)
                       (back))))))))))
  use-session: #t
  method: '(POST))

;; A file attached to the issue itself.
(define-page issue-attachments-matcher
  (lambda (id)
    (require-web-session-form
     (lambda (token parts)
       (let ((file (and (pair? parts) (multipart-file parts "file")))
             (back (lambda () (redirect-to (string-append "/issues/" id)))))
         (cond ((not file) (back))
               ((too-large? file) (render-error-page "attachment-too-large"))
               (else (upload-part token id file #f back)))))))
  use-session: #t
  method: '(POST))

(define-page attachment-delete-matcher
  (lambda (id)
    (require-web-session-post
     (lambda (token)
       (dispatch-api-result
        (api:attachment-info token id)
        (lambda (info)
          (let ((issue-id (alist-ref 'issue-id (cadr info))))
            (dispatch-api-result
             (api:delete-attachment token id)
             (lambda (result) (redirect-to (string-append "/issues/" issue-id))))))))))
  use-session: #t
  method: '(POST))

(define-page attachment-download-matcher
  (lambda (id)
    (require-web-session
     (lambda (token)
       (dispatch-api-result
        (api:attachment-content token id)
        (lambda (result)
          (let* ((meta (cadr result))
                 (bytes (caddr result))
                 (ct (alist-ref 'content-type meta))
                 (filename (safe-attachment-filename (alist-ref 'filename meta))))
            ;; The file's bytes cannot go through awful's page output,
            ;; which writes text; a page that returns a procedure sends
            ;; its own response.  nosniff keeps a browser from rendering,
            ;; say, an uploaded HTML file as a page of this site.
            (lambda ()
              (with-headers
               `((content-type ,ct)
                 (content-disposition ,(vector 'attachment (list (cons 'filename filename))))
                 (x-content-type-options "nosniff")
                 (content-length ,(bytevector-length bytes)))
               (lambda ()
                 (write-logged-response)
                 (unless (eq? 'HEAD (request-method (current-request)))
                   (write-bytevector bytes (response-port (current-response))))
                 (finish-response-body (current-response)))))))))))
  no-template: #t
  use-session: #t
  method: '(GET))


;;; ============================================================
;;; Admin pages
;;; ============================================================

;;; ============================================================
;;; Watching and notifications
;;; ============================================================

(define-page issue-watch-matcher
  (lambda (id)
    (require-web-session-post
     (lambda (token)
       (dispatch-api-result (api:watch-issue token id)
                            (lambda (r) (redirect-to (string-append "/issues/" id)))))))
  use-session: #t
  method: '(POST))

(define-page issue-unwatch-matcher
  (lambda (id)
    (require-web-session-post
     (lambda (token)
       (dispatch-api-result (api:unwatch-issue token id)
                            (lambda (r) (redirect-to (string-append "/issues/" id)))))))
  use-session: #t
  method: '(POST))

;; Where the web interface is served, for links in feeds: the base-url
;; given to start-web-server, or else the scheme-less host of the request.
(define *web-base-url* #f)

(define (base-url)
  (or *web-base-url*
      (let ((host (header-value 'host (request-headers (current-request)))))
        (if (pair? host)
            (string-append "http://" (car host)
                           (if (cdr host) (string-append ":" (number->string (cdr host))) ""))
            "http://localhost"))))

(define (render-notification n)
  `(tr (td ,(if (alist-ref 'read n) "" "*"))
       (td (a (@ (href ,(string-append "/issues/" (alist-ref 'issue-id n))))
              ,(alist-ref 'issue-title n)))
       (td ,(alist-ref 'summary n))
       (td ,(or (alist-ref 'actor n) ""))
       (td ,(seconds->string (alist-ref 'created-at n) "%Y-%m-%d %H:%M"))
       (td ,(if (alist-ref 'read n)
                ""
                `(form (@ (action ,(string-append "/notifications/" (alist-ref 'id n) "/read"))
                          (method "post") (style "display:inline"))
                       ,(csrf-field)
                       (input (@ (type "submit") (value "Mark read"))))))))

(define (render-notifications-page ns feed-token)
  (let ((feed-base (string-append (base-url) "/feeds/" feed-token)))
    `(div
      ,(nav-bar)
      (h1 "Notifications")
      ,(if (null? ns)
           '(p "No notifications.")
           `(div
             (form (@ (action "/notifications/read-all") (method "post"))
                   ,(csrf-field)
                   (input (@ (type "submit") (value "Mark all read"))))
             (table (@ (border "1"))
                    (tr (th "") (th "Issue") (th "Change") (th "By") (th "When") (th ""))
                    ,@(map render-notification ns))))
      (h2 "Feeds")
      (p "These Atom feed addresses contain a secret token: anyone who has one can read "
         "the feed.  Make a new token to stop the old addresses working.")
      (ul (li "Your notifications: "
              (a (@ (href ,(string-append feed-base "/notifications.atom"))
                    (type "application/atom+xml"))
                 ,(string-append feed-base "/notifications.atom")))
          (li "One issue: " ,(string-append feed-base "/issues/<issue-id>.atom")))
      (form (@ (action "/notifications/feed-token") (method "post"))
            ,(csrf-field)
            (input (@ (type "submit") (value "Make a new feed token")))))))

(define-page "/notifications"
  (lambda ()
    (require-web-session
     (lambda (token)
       (dispatch-api-result
        (api:notifications token limit: 200)
        (lambda (ns)
          (dispatch-api-result
           (api:feed-token token)
           (lambda (ft) (render-notifications-page (cadr ns) (cadr ft)))))))))
  use-session: #t
  method: '(GET))

(define-page notification-read-matcher
  (lambda (id)
    (require-web-session-post
     (lambda (token)
       (dispatch-api-result (api:mark-notification-read token id)
                            (lambda (r) (redirect-to "/notifications"))))))
  use-session: #t
  method: '(POST))

(define-page "/notifications/read-all"
  (lambda ()
    (require-web-session-post
     (lambda (token)
       (dispatch-api-result (api:mark-all-read token)
                            (lambda (r) (redirect-to "/notifications"))))))
  use-session: #t
  method: '(POST))

(define-page "/notifications/feed-token"
  (lambda ()
    (require-web-session-post
     (lambda (token)
       (dispatch-api-result (api:regenerate-feed-token token)
                            (lambda (r) (redirect-to "/notifications"))))))
  use-session: #t
  method: '(POST))

;; Atom feeds.  A feed reader cannot log in, so the token in the URL
;; stands for the user; an unknown token, or an issue the user may not
;; see, is answered with 404 Not Found.

(define (atom-response xml)
  (awful-response-headers '((content-type "application/atom+xml; charset=utf-8")))
  `(literal ,xml))

(define (not-found-response)
  (current-response (update-response (current-response) status: 'not-found))
  "Not found")

(define (user-name-of uid)
  (let ((usr (and uid (get-user uid))))
    (and usr (user-username usr))))

(define-page notifications-feed-matcher
  (lambda (token)
    (let ((uid (feed-token-user token)))
      (if (not uid)
          (not-found-response)
          (atom-response
           (notifications->atom (user-notifications uid limit: 100)
                                (base-url)
                                (string-append (base-url) "/feeds/" token "/notifications.atom")
                                actor-name: user-name-of)))))
  no-template: #t
  no-session: #t
  method: '(GET))

(define-page issue-feed-matcher
  (lambda (token issue-id)
    (let* ((uid (feed-token-user token))
           (usr (and uid (get-user uid)))
           (isu (get-issue issue-id)))
      (if (not (and usr isu (check-permission usr "view_issue")))
          (not-found-response)
          (atom-response
           (events->atom (issue-events issue-id limit: 100) issue-id (base-url)
                         (string-append (base-url) "/feeds/" token "/issues/" issue-id ".atom")
                         title: (string-append "Scrutiny: "
                                               (or (alist-ref 'title (issue-fields isu)) issue-id))
                         actor-name: user-name-of)))))
  no-template: #t
  no-session: #t
  method: '(GET))


(define-page "/admin/users"
  (lambda ()
    (require-web-session
     (lambda (token)
       (dispatch-api-result
        (api:list-users token)
        (lambda (result) (render-users-table (cadr result)))))))
  title: "Admin: Users"
  use-session: #t
  method: '(GET))

(define-page "/admin/users/new"
  (lambda ()
    (require-web-session
     (lambda (token) (render-new-user-form #f))))
  title: "New User"
  use-session: #t
  method: '(GET))

(define-page "/admin/users/new"
  (lambda ()
    (require-web-session-post
     (lambda (token)
       (let ((username ($ 'username))
             (email ($ 'email))
             (password ($ 'password)))
         (if (or (not username) (string-null? username)
                 (not email) (string-null? email)
                 (not password) (string-null? password))
             (render-new-user-form "All fields are required.")
             (dispatch-api-result
              (api:register-admin token username email password)
              (lambda (result) (redirect-to "/admin/users"))))))))
  use-session: #t
  method: '(POST))

(define-page admin-user-roles-matcher
  (lambda (username)
    (require-web-session
     (lambda (token)
       (dispatch-api-result
        (api:user-roles token username)
        (lambda (roles-result)
          (dispatch-api-result
           (api:list-roles token)
           (lambda (all-roles-result)
             (render-user-roles username (cadr roles-result) (cadr all-roles-result)))))))))
  use-session: #t
  method: '(GET))

(define-page admin-assign-role-matcher
  (lambda (username)
    (require-web-session-post
     (lambda (token)
       (let ((role ($ 'role)))
         (dispatch-api-result
          (api:assign-role token username role)
          (lambda (result) (redirect-to (string-append "/admin/users/" username "/roles"))))))))
  use-session: #t
  method: '(POST))

(define-page "/admin/roles"
  (lambda ()
    (require-web-session
     (lambda (token)
       (dispatch-api-result
        (api:list-roles token)
        (lambda (roles-result)
          (dispatch-api-result
           (api:list-permissions token)
           (lambda (perms-result)
             (render-roles-permissions (cadr roles-result) (cadr perms-result)))))))))
  title: "Admin: Roles"
  use-session: #t
  method: '(GET))


;;; ============================================================
;;; Bootstrap and server lifecycle
;;; ============================================================

(define (init-auth)
  (let ((auth-provider (create-local-auth-provider (get-db))))
    (set-auth-provider! auth-provider)))

(define (init-session)
  (let ((session-provider (create-db-session-provider (get-db))))
    (set-session-provider! session-provider)))

;; base-url is the address the server is reached at, such as
;; "https://tracker.example.org", used for links in Atom feeds; by default
;; it is taken from each request's Host header.
(define (start-web-server #!key (port (web-server-port)) (debug (web-server-debug))
                          (base-url #f))
  "Start the Scrutiny web UI server on the specified port."
  (web-server-port port)
  (web-server-debug debug)
  (set! *web-base-url* base-url)

  (ensure-db)
  (init-auth)
  (init-session)
  (init-project-db (get-db))
  (init-label-db (get-db))
  (init-relation-db (get-db))
  (init-search-db (get-db))

  (when debug
    (access-log (current-error-port)))

  ;; Pages are already registered at module-load time via the
  ;; top-level define-page forms above; awful-start (the only public,
  ;; exported entry point for wiring dispatch. register-root-dir-handler
  ;; itself is internal, not exported) registers the dispatcher and
  ;; then blocks in accept-loop, exactly analogous to spiffy's
  ;; start-server in scrutiny-rest.scm.
  (set! *web-server-thread*
    (thread-start!
     (make-thread
      (lambda () (awful-start (lambda () #t) port: port))
      "web-server")))

  (printf "Scrutiny Web UI server started on port ~A~%" port)
  #t)

(define (stop-web-server)
  "Stop the Scrutiny web UI server."
  (when *web-server-thread*
    (thread-terminate! *web-server-thread*)
    (set! *web-server-thread* #f)
    (printf "Scrutiny Web UI server stopped~%"))
  #t)

(define (web-server-running?)
  "Check if the web UI server is currently running."
  (and *web-server-thread*
       (thread? *web-server-thread*)
       (not (memq (thread-state *web-server-thread*) '(dead terminated)))))

)
