;; scrutiny-rest.scm
;;
;; REST API module for the Scrutiny issue tracker.
;;
;; Provides an HTTP REST interface over the scrutiny-api layer.
;; Uses spiffy + intarweb for HTTP handling.
;;
;; Copyright 2025 Ivan Raikov.

(module scrutiny-rest
        (;; Server control
         start-rest-server
         stop-rest-server
         rest-server-running?

         ;; Configuration parameters
         rest-server-port
         rest-server-debug

         ;; Utility functions (exported for testing)
         extract-bearer-token
         json->sexp
         sexp->json
         path-match
         query-params->alist
         api-result->json

         ;; Request handlers
         handle-auth-request
         handle-issues-request
         handle-projects-request
         handle-labels-request
         handle-relations-request
         handle-attachments-request
         handle-admin-request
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
        (chicken io)
        (chicken port)
        (chicken bytevector)
        (only (chicken tcp) tcp-listen tcp-close)
        srfi-1
        srfi-13
        srfi-18
        srfi-69
        datatype
        matchable
        json
        (prefix sqlite3 sqlite3:)
        spiffy
        intarweb
        uri-common
        uri-generic
        scrutiny-lib
        scrutiny-api
        auth-interface
        session-interface)


;;; ============================================================
;;; Configuration
;;; ============================================================

(define rest-server-port (make-parameter 8080))
(define rest-server-debug (make-parameter #f))

;; Server state
(define *rest-server-thread* #f)
(define *rest-server-running* #f)
;; The server's TCP listener, kept so that stop-rest-server can close it;
;; terminating the server thread alone leaves the port bound.
(define *rest-listener* #f)


;;; ============================================================
;;; JSON output helpers
;;; ============================================================

;; Convert data to JSON string
(define (json-write->string data)
  (with-output-to-string
    (lambda () 
      (define (convert x)
        (cond ((null? x) x)
              ((pair? x)
               (if (and (pair? (car x)) (symbol? (caar x)))
                   ;; It's an alist, convert to hash-table
                   (alist->hash-table x)
                   ;; It's a list, convert elements
                   (map convert x)))
              ((vector? x) (list->vector (map convert (vector->list x))))
              (else x)))
      (json-write (convert data)))))

;; Convert condition to string for logging
(define (condition->string c)
  (with-output-to-string
    (lambda () (handle-exceptions exn (display "error in condition->string") (display c)))))


;;; ============================================================
;;; JSON / S-expression conversion
;;; ============================================================

;; Convert json-read's output to a plain s-expression.
;;
;; The json egg represents a JSON object as a *vector* of
;; ("string-key" . value) pairs -- never a list/alist, and vectors
;; are never used for arrays (JSON arrays come through as ordinary
;; lists), so vector-ness alone identifies an object. Keys are
;; converted to symbols to match this codebase's (alist-ref 'field
;; ...) convention; values keep their native type (JSON strings are
;; already Scheme strings here, not symbols).
(define (json->sexp json)
  (cond ((null? json) '())
        ((vector? json)
         (map (lambda (p) (cons (string->symbol (car p)) (json->sexp (cdr p))))
              (vector->list json)))
        ((pair? json) (map json->sexp json))
        ((string? json) json)
        ((number? json) json)
        ((boolean? json) json)
        (else json)))

;; Convert s-expression to JSON-compatible structure (hash-tables)
(define (sexp->json sexp)
  (cond ((null? sexp) '())
        ((pair? sexp)
         (if (and (pair? (car sexp)) (symbol? (caar sexp)))
             ;; Alist - convert to hash-table
             (alist->hash-table
              (map (lambda (p) (cons (car p) (sexp->json (cdr p)))) sexp))
             ;; Regular list - convert elements
             (map sexp->json sexp)))
        ((string? sexp) sexp)
        ((number? sexp) sexp)
        ((boolean? sexp) sexp)
        ((symbol? sexp) (symbol->string sexp))
        (else sexp)))

;; Convert API result (tagged s-expression) to JSON response
(define (api-result->json result)
  (cond ((null? result) '())
        ((not (pair? result)) result)
        ((eq? (car result) 'error)
         `((success . #f) (error . ,(cadr result))))
        ((eq? (car result) 'ok)
         `((success . #t) (message . ,(cadr result))))
        ((eq? (car result) 'issues)
         `((success . #t) (issues . ,(sexp->json (cadr result)))))
        ((eq? (car result) 'issue)
         `((success . #t) (issue . ,(sexp->json (cadr result)))))
        ((eq? (car result) 'projects)
         `((success . #t) (projects . ,(sexp->json (cadr result)))))
        ((eq? (car result) 'project)
         `((success . #t) (project . ,(sexp->json (cadr result)))))
        ((eq? (car result) 'labels)
         `((success . #t) (labels . ,(sexp->json (cadr result)))))
        ((eq? (car result) 'label)
         `((success . #t) (label . ,(sexp->json (cadr result)))))
        ((eq? (car result) 'relations)
         `((success . #t) (relations . ,(sexp->json (cadr result)))))
        ((eq? (car result) 'relation)
         `((success . #t) (relation . ,(sexp->json (cadr result)))))
        ((eq? (car result) 'attachment)
         `((success . #t) (attachment . ,(sexp->json (cadr result)))))
        ((eq? (car result) 'attachments)
         `((success . #t) (attachments . ,(sexp->json (cadr result)))))
        ((eq? (car result) 'user)
         `((success . #t) (user . ,(sexp->json (cadr result)))))
        ((eq? (car result) 'session)
         `((success . #t) (session . ,(sexp->json (cadr result)))))
        ((eq? (car result) 'roles)
         `((success . #t) (roles . ,(sexp->json (cadr result)))))
        ((eq? (car result) 'permissions)
         `((success . #t) (permissions . ,(sexp->json (cadr result)))))
        ((eq? (car result) 'stats)
         `((success . #t) (stats . ,(sexp->json (cadr result)))))
        ((eq? (car result) 'activity)
         `((success . #t) (activity . ,(sexp->json (cadr result)))))
        ((eq? (car result) 'notifications)
         `((success . #t) (notifications . ,(sexp->json (cadr result)))))
        ((eq? (car result) 'count)
         `((success . #t) (count . ,(cadr result))))
        ((eq? (car result) 'watchers)
         `((success . #t) (watchers . ,(sexp->json (cadr result)))))
        ((eq? (car result) 'feed-token)
         `((success . #t) (feed_token . ,(cadr result))))
        ((eq? (car result) 'reset-token)
         `((success . #t) (token . ,(cadr result)) (user . ,(sexp->json (caddr result)))))
        (else
         `((success . #t) (data . ,(sexp->json result))))))


;;; ============================================================
;;; Request utilities
;;; ============================================================

;; Extract Bearer token from Authorization header.
;;
;; intarweb parses "Authorization: Bearer <token>" as an RFC 2617
;; challenge: header-value only returns the scheme symbol ('bearer),
;; never the token itself. header-params recovers the token, but
;; intarweb stores it as a lowercased attribute-name symbol -- safe
;; here because session tokens (see generate-token in
;; db-session-provider.scm) are always lowercase hyphenated
;; alphanumerics, so no information is lost.
(define (extract-bearer-token req)
  (condition-case
   (let ((headers (request-headers req)))
     (if (eq? (header-value 'authorization headers) 'bearer)
         (let ((params (header-params 'authorization headers)))
           (if (and (pair? params) (pair? (car params)))
               (symbol->string (caar params))
               #f))
         #f))
   (e () #f)))

;; Parse query string into alist
(define (query-params->alist query-string)
  (if (or (not query-string) (string-null? query-string))
      '()
      (map (lambda (param)
             (let ((parts (string-split param "=")))
               (cons (string->symbol (car parts))
                     (if (> (length parts) 1)
                          (uri-decode-string (cadr parts))
                         ""))))
           (string-split query-string "&"))))

;; Match path against pattern, extracting parameters
;; Pattern: list of symbols and strings, e.g.: '("api" "v1" "issues" id)
;; Path: list of path components
;; Returns: (values matched? bindings) where bindings is an alist
(define (path-match pattern path)
  (let loop ((p pattern) (s path) (bindings '()))
    (cond ((and (null? p) (null? s))
           (values #t bindings))
          ((null? p)
           (values #f '()))
          ((null? s)
           (values #f '()))
          ((symbol? (car p))
           ;; Capture path component as symbol binding
           (loop (cdr p) (cdr s) (cons (cons (car p) (car s)) bindings)))
          ((string=? (car p) (car s))
           ;; Literal match
           (loop (cdr p) (cdr s) bindings))
          (else
           (values #f '())))))

;; Read JSON body from request.
;;
;; intarweb already parses content-length into a number and
;; content-type into a symbol (or #(symbol params) when a charset is
;; present) -- no utf8->string/string->number conversion is needed
;; or correct here.
(define (read-json-body req)
  (condition-case
   (let* ((headers (request-headers req))
          (content-type (header-value 'content-type headers))
          (ct-symbol (if (vector? content-type) (vector-ref content-type 0) content-type))
          (content-length (header-value 'content-length headers)))
     (if (and (eq? ct-symbol 'application/json)
              content-length (integer? content-length) (> content-length 0))
         ;; content-length counts bytes, so the body is read as bytes
         ;; and then decoded; read-string would count characters.
         (let ((bytes (read-bytevector content-length (request-port req))))
           (if (eof-object? bytes)
               '()
               (json->sexp (json-read (open-input-string (utf8->string bytes))))))
         '()))
   (e () '())))


;;; ============================================================
;;; Response helpers
;;;
;;; Each helper returns a plain (status headers body) list, where
;;; headers is an alist of (name value) entries -- the shape
;;; intarweb's `headers` constructor (used internally by spiffy's
;;; send-response) requires; a dotted-pair alist is rejected.
;;; content-length is intentionally omitted: send-response computes
;;; and prepends it itself.
;;; ============================================================

;; Create JSON response
(define (json-response data #!optional (status 200))
  (list status
        (list (list 'content-type 'application/json))
        (json-write->string data)))

;; Create error response
(define (error-response message #!optional (status 400))
  (json-response `((success . #f) (error . ,message)) status))

;; Create success response
(define (success-response data #!optional (status 200))
  (json-response `((success . #t) (data . ,data)) status))

;; The largest request body accepted: an attachment of
;; (max-attachment-size) bytes, base64 encoded, plus room for the rest of
;; the JSON.
(define (max-request-body-size)
  (+ (* 4 (quotient (+ (max-attachment-size) 2) 3)) 65536))

(define (request-too-large? req)
  (let ((len (header-value 'content-length (request-headers req))))
    (and (integer? len) (> len (max-request-body-size)))))

;; Convert API result to HTTP response
(define (api-result->response result)
  (let ((json-data (api-result->json result)))
    (if (and (pair? result) (eq? (car result) 'error))
        ;; Every not-found error from scrutiny-api.scm is named
        ;; "<thing>-not-found" (issue-not-found, project-not-found,
        ;; user-not-found, ...) -- "not-found" is a suffix of that
        ;; message, never a prefix, so string-prefix? here never
        ;; matched anything and every not-found case fell through to
        ;; the generic 400 below.
        (let ((status (cond ((string=? (cadr result) "invalid-session") 401)
                            ((string=? (cadr result) "permission-denied") 403)
                            ((string=? (cadr result) "too-many-requests") 429)
                            ((string=? (cadr result) "attachment-too-large") 413)
                            ((string-suffix? "not-found" (cadr result)) 404)
                            (else 400))))
          (json-response json-data status))
        (json-response json-data 200))))


;;; ============================================================
;;; Authentication handlers
;;; ============================================================

(define (handle-auth-request method path-components query-params body)
  (match (list method path-components)
    ;; POST endpoints
    (`(POST ("auth" "register"))
     (match (list (alist-ref 'username body)
                  (alist-ref 'email body)
                  (alist-ref 'password body))
       (((? string? user) (? string? email) (? string? pass))
        (api-result->response (api:register user email pass)))
       (_ (error-response "Missing required fields: username, email, password" 400))))

    (`(POST ("auth" "login"))
     (match (list (alist-ref 'username body)
                  (alist-ref 'password body))
       (((? string? user) (? string? pass))
        (api-result->response
         (api:login user pass (or (alist-ref 'ttl body) (* 60 60 24)))))
       (_ (error-response "Missing required fields: username, password" 400))))

    (`(POST ("auth" "logout"))
     (let ((token (alist-ref 'token body)))
       (if token
           (api-result->response (api:logout token))
           (error-response "Missing token" 400))))

    (`(POST ("auth" "reset-request"))
     (let ((target (or (alist-ref 'username body)
                       (alist-ref 'email body))))
       (if target
           (api-result->response (api:request-reset target (remote-address)))
           (error-response "Missing required field: username or email" 400))))

    (`(POST ("auth" "reset-password"))
     (match (list (alist-ref 'token body)
                  (alist-ref 'new_password body))
       (((? string? tok) (? string? new-pass))
        (api-result->response (api:reset-password tok new-pass)))
       (_ (error-response "Missing required fields: token, new_password" 400))))

    ;; GET endpoints
    (`(GET ("auth" "session"))
     (let ((token (alist-ref 'token query-params)))
       (if token
           (api-result->response (api:session-status token))
           (error-response "Missing token parameter" 400))))

    ;; Method/path fallbacks
    (`(POST ,_) (error-response "Unknown auth endpoint" 404))
    (`(GET ,_)  (error-response "Unknown auth endpoint" 404))
    (`(,_ ,_)   (error-response "Method not allowed" 405))))


;;; ============================================================
;;; Issue handlers
;;; ============================================================

(define (handle-issues-request method path-components query-params body token)
  (match (list method path-components)
    ;; GET endpoints
    (`(GET ("issues"))
     (let ((search-query (alist-ref 'q query-params)))
       (api-result->response
        (if search-query
            (api:search-issues token search-query)
            (api:list-issues token)))))

    (`(GET ("issues" ,id))
     (api-result->response (api:get-issue token id)))

    (`(GET ("issues" ,id "labels"))
     (api-result->response (api:issue-labels token id)))

    (`(GET ("issues" ,id "relations"))
     (api-result->response (api:issue-relations token id)))

    ;; POST endpoints
    (`(POST ("issues"))
     ;; `body` (and so `fields`) is already the result of json->sexp,
     ;; applied once in read-json-body -- re-applying it here treated
     ;; the already-converted alist as raw json-read output and
     ;; silently dropped every field value.
     (let ((fields (alist-ref 'fields body)))
       (if fields
           (api-result->response
            (api:create-issue token fields))
           (error-response "Missing required field: fields" 400))))

    (`(PUT ("issues" ,id "watch"))
     (api-result->response (api:watch-issue token id)))

    (`(DELETE ("issues" ,id "watch"))
     (api-result->response (api:unwatch-issue token id)))

    (`(GET ("issues" ,id "watchers"))
     (api-result->response (api:issue-watchers token id)))

    (`(GET ("issues" ,id "attachments"))
     (api-result->response (api:issue-attachments token id)))

    (`(POST ("issues" ,id "attachments"))
     (upload-attachment-request token id body))

    (`(POST ("issues" ,id "comments"))
     (match (list (alist-ref 'author body)
                  (alist-ref 'body body))
       (((? string? author) (? string? body-text))
        (api-result->response
         (api:comment-issue token id author body-text)))
       (_ (error-response "Missing required fields: author, body" 400))))

    (`(POST ("issues" ,id "labels"))
     (let ((label-id (alist-ref 'label_id body)))
       (if label-id
           (api-result->response (api:label-issue token id label-id))
           (error-response "Missing required field: label_id" 400))))

    (`(POST ("issues" ,id "relations"))
     (match (list (alist-ref 'target_id body)
                  (alist-ref 'type body))
       (((? string? target-id) (? string? type))
        (api-result->response
         (api:add-relation token id target-id type)))
       (_ (error-response "Missing required fields: target_id, type" 400))))

    ;; PUT endpoints
    (`(PUT ("issues" ,id))
     ;; see the POST /issues handler above -- fields is already converted.
     (let ((fields (alist-ref 'fields body)))
       (if fields
           (api-result->response
            (api:update-issue token id fields))
           (error-response "Missing required field: fields" 400))))

    ;; DELETE endpoints
    (`(DELETE ("issues" ,id))
     (api-result->response (api:delete-issue token id)))

    (`(DELETE ("issues" ,id "labels" ,label-id))
     (api-result->response (api:unlabel-issue token id label-id)))

    ;; Fallbacks
    (`(,m ,_) (error-response "Unknown endpoint" 404))))


;;; ============================================================
;;; Project handlers
;;; ============================================================

(define (handle-projects-request method path-components query-params body token)
  (match (list method path-components)
    ;; GET endpoints
    (`(GET ("projects"))
     (api-result->response (api:list-projects token)))

    (`(GET ("projects" "my-projects"))
     (api-result->response (api:my-projects token)))

    (`(GET ("projects" "my-issues"))
     (api-result->response (api:my-issues token)))

    (`(PUT ("projects" ,id "watch"))
     (api-result->response (api:watch-project token id)))

    (`(DELETE ("projects" ,id "watch"))
     (api-result->response (api:unwatch-project token id)))

    (`(GET ("projects" ,id))
     (api-result->response (api:get-project token id)))

    (`(GET ("projects" ,id "issues"))
     (api-result->response (api:list-project-issues token id)))

    (`(GET ("projects" ,id "stats"))
     (api-result->response (api:project-stats token id)))

    ;; POST endpoints
    (`(POST ("projects"))
     (match (list (alist-ref 'name body)
                  (alist-ref 'description body))
       (((? string? name) (? string? desc))
        (api-result->response
         (api:create-project token name desc
                             (or (alist-ref 'repository_uri body) "")
                             (or (alist-ref 'repository_type body) "")
                             (or (alist-ref 'repository_credentials body) ""))))
       (_ (error-response "Missing required fields: name, description" 400))))

    (`(POST ("projects" ,id "members"))
     (match (list (alist-ref 'username body)
                  (alist-ref 'role body))
       (((? string? username) (? string? role))
        (api-result->response
         (api:add-project-member token id username role)))
       (_ (error-response "Missing required fields: username, role" 400))))

    (`(POST ("projects" ,id "issues"))
     (let ((issue-id (alist-ref 'issue_id body)))
       (if issue-id
           (api-result->response
            (api:assign-issue-to-project token issue-id id))
           (error-response "Missing required field: issue_id" 400))))

    (`(POST ("projects" ,id "activity"))
     (let ((password (alist-ref 'password body))
           (max-entries (or (alist-ref 'max_entries body) 10)))
       (if password
           (api-result->response
            (api:project-activity token id password max-entries))
           (error-response "Missing required field: password" 400))))

    ;; PUT endpoints
    (`(PUT ("projects" ,id "repo"))
     (match (list (alist-ref 'repository_uri body)
                  (alist-ref 'repository_type body))
       (((? string? repo-uri) (? string? repo-type))
        (api-result->response
         (api:update-project-repo token id repo-uri repo-type
                                  (or (alist-ref 'repository_credentials body) ""))))
       (_ (error-response "Missing required fields: repository_uri, repository_type" 400))))

    ;; DELETE endpoints
    (`(DELETE ("projects" ,id "issues" ,issue-id))
     (api-result->response
      (api:unassign-issue-from-project token issue-id id)))

    ;; Fallback
    (`(,m ,_) (error-response "Unknown endpoint" 404))))


;;; ============================================================
;;; Label handlers
;;; ============================================================

(define (handle-labels-request method path-components query-params body token)
  (match (list method path-components)
    ;; GET endpoints
    (`(GET ("labels"))
     (api-result->response
      (api:list-labels token (alist-ref 'project_id query-params))))

    (`(GET ("labels" ,id "issues"))
     (api-result->response (api:label-issues token id)))

    ;; POST endpoints
    (`(POST ("labels"))
     (match (list (alist-ref 'name body)
                  (alist-ref 'color body))
       (((? string? name) (? string? color))
        (api-result->response
         (api:create-label token name color
                           (or (alist-ref 'project_id body) ""))))
       (_ (error-response "Missing required fields: name, color" 400))))

    ;; DELETE endpoints
    (`(DELETE ("labels" ,id))
     (api-result->response (api:delete-label token id)))

    ;; Fallback
    (`(,m ,_) (error-response "Unknown endpoint" 404))))


;;; ============================================================
;;; Relation handlers
;;; ============================================================

(define (handle-relations-request method path-components body token)
  (match (list method path-components)
    (`(DELETE ("relations" ,id))
     (api-result->response (api:remove-relation token id)))
    (`(,m ,_) (error-response "Unknown endpoint" 404))))


;;; ============================================================
;;; Attachment handlers
;;; ============================================================

;; The bytes of an attachment, sent as a download.  The file name is the
;; stored (already safe) one; nosniff stops browsers from rendering, say,
;; an HTML upload as a page of this site.
(define (attachment-content-response result)
  (match result
    (`(attachment-content ,meta ,data)
     (list 200
           (list (list 'content-type
                       (string->symbol (or (alist-ref 'content-type meta)
                                           "application/octet-stream")))
                 (list 'content-disposition
                       (vector 'attachment
                               (list (cons 'filename
                                           (safe-attachment-filename
                                            (alist-ref 'filename meta))))))
                 (list 'x-content-type-options "nosniff"))
           data))
    (_ (api-result->response result))))

;; POST /issues/:id/attachments -- body {filename, data (base64),
;; content_type?, comment_id?}.
(define (upload-attachment-request token issue-id body)
  (match (list (alist-ref 'filename body) (alist-ref 'data body))
    (((? string? filename) (? string? data))
     (api-result->response
      (api:upload-attachment token issue-id filename
                             (alist-ref 'content_type body)
                             data
                             (alist-ref 'comment_id body))))
    (_ (error-response "Missing required fields: filename, data" 400))))

(define (handle-attachments-request method path-components query-params body token)
  (match (list method path-components)
    (`(GET ("attachments" ,id))
     (api-result->response
      (if (equal? (alist-ref 'include query-params) "data")
          (api:get-attachment token id)
          (api:attachment-info token id))))

    (`(GET ("attachments" ,id "content"))
     (attachment-content-response (api:attachment-content token id)))

    (`(DELETE ("attachments" ,id))
     (api-result->response (api:delete-attachment token id)))

    (`(,m ,_) (error-response "Unknown endpoint" 404))))

;; GET /notifications?unread=1&limit=N, GET /notifications/count,
;; POST /notifications/:id/read, POST /notifications/read-all
(define (handle-notifications-request method path-components query-params token)
  (match (list method path-components)
    (`(GET ("notifications"))
     (let ((limit (alist-ref 'limit query-params)))
       (api-result->response
        (api:notifications token
                           unread-only: (member (alist-ref 'unread query-params) '("1" "true"))
                           limit: (and limit (string->number limit))))))
    (`(GET ("notifications" "count"))
     (api-result->response (api:unread-count token)))
    (`(POST ("notifications" "read-all"))
     (api-result->response (api:mark-all-read token)))
    (`(POST ("notifications" ,id "read"))
     (api-result->response (api:mark-notification-read token id)))
    (`(,m ,_) (error-response "Unknown endpoint" 404))))

;; GET /me/feed-token, POST /me/feed-token (make a new one)
(define (handle-me-request method path-components token)
  (match (list method path-components)
    (`(GET ("me" "feed-token"))
     (api-result->response (api:feed-token token)))
    (`(POST ("me" "feed-token"))
     (api-result->response (api:regenerate-feed-token token)))
    (`(,m ,_) (error-response "Unknown endpoint" 404))))

(define (handle-comments-request method path-components token)
  (match (list method path-components)
    (`(GET ("comments" ,id "attachments"))
     (api-result->response (api:comment-attachments token id)))
    (`(,m ,_) (error-response "Unknown endpoint" 404))))


;;; ============================================================
;;; Admin handlers
;;; ============================================================

(define (handle-admin-request method path-components body token)
  (match (list method path-components)
    ;; GET endpoints
    (`(GET ("admin" "roles"))
     (api-result->response (api:list-roles token)))

    (`(GET ("admin" "permissions"))
     (api-result->response (api:list-permissions token)))

    (`(GET ("admin" "users" ,username "roles"))
     (api-result->response (api:user-roles token username)))

    (`(GET ("admin" "users" ,username "permissions"))
     (api-result->response (api:user-permissions token username)))

    ;; POST endpoints
    (`(POST ("admin" "register-admin"))
     (match (list (alist-ref 'username body)
                  (alist-ref 'email body)
                  (alist-ref 'password body))
       (((? string? user) (? string? email) (? string? pass))
        (api-result->response
         (api:register-admin token user email pass)))
       (_ (error-response "Missing required fields: username, email, password" 400))))

    (`(POST ("admin" "roles"))
     (let ((name (alist-ref 'name body)))
       (if name
           (api-result->response
            (api:create-role token name (or (alist-ref 'description body) "")))
           (error-response "Missing required field: name" 400))))

    (`(POST ("admin" "permissions"))
     (let ((name (alist-ref 'name body)))
       (if name
           (api-result->response
            (api:create-permission token name (or (alist-ref 'description body) "")))
           (error-response "Missing required field: name" 400))))

    (`(POST ("admin" "assign-permission"))
     (match (list (alist-ref 'role_name body)
                  (alist-ref 'permission_name body))
       (((? string? role-name) (? string? perm-name))
        (api-result->response
         (api:assign-permission token role-name perm-name)))
       (_ (error-response "Missing required fields: role_name, permission_name" 400))))

    (`(POST ("admin" "assign-role"))
     (match (list (alist-ref 'username body)
                  (alist-ref 'role_name body))
       (((? string? username) (? string? role-name))
        (api-result->response
         (api:assign-role token username role-name)))
       (_ (error-response "Missing required fields: username, role_name" 400))))

    ;; Fallback
    (`(,m ,_) (error-response "Unknown endpoint" 404))))


;;; ============================================================
;;; Main request dispatcher
;;; ============================================================

;; Route a parsed request to the appropriate handler. Returns a
;; (status headers body) list -- see "Response helpers" above.
;;
;; `path` is a uri-common#uri-path list: a leading '/ symbol marking
;; an absolute path, followed by string components. A bare "/"
;; request comes through as (/ "") -- a single empty-string
;; component, not an empty list -- so that is treated as root too.
(define (dispatch-rest-request method path query-params body token)
  (let* ((path-parts0 (if (and (pair? path) (eq? (car path) '/))
                          (cdr path)
                          path))
         (path-parts (if (equal? path-parts0 '(""))
                          '()
                          path-parts0)))

    ;; Remove "api" and "v1" prefix if present
    (let ((components
           (if (and (>= (length path-parts) 2)
                    (string=? (car path-parts) "api")
                    (string=? (cadr path-parts) "v1"))
               (cddr path-parts)
               path-parts)))

      (if (null? components)
          (json-response '((success . #t) (message . "Scrutiny REST API v1")))

          (let ((category (car components)))
            (case (string->symbol category)
              ((auth)
               (handle-auth-request method components query-params body))

              ((issues)
               (if token
                   (handle-issues-request method components query-params body token)
                   (error-response "Authentication required" 401)))

              ((projects)
               (if token
                   (handle-projects-request method components query-params body token)
                   (error-response "Authentication required" 401)))

              ((labels)
               (if token
                   (handle-labels-request method components query-params body token)
                   (error-response "Authentication required" 401)))

              ((relations)
               (if token
                   (handle-relations-request method components body token)
                   (error-response "Authentication required" 401)))

              ((attachments)
               (if token
                   (handle-attachments-request method components query-params body token)
                   (error-response "Authentication required" 401)))

              ((notifications)
               (if token
                   (handle-notifications-request method components query-params token)
                   (error-response "Authentication required" 401)))

              ((me)
               (if token
                   (handle-me-request method components token)
                   (error-response "Authentication required" 401)))

              ((comments)
               (if token
                   (handle-comments-request method components token)
                   (error-response "Authentication required" 401)))

              ((admin)
               (if token
                   (handle-admin-request method components body token)
                   (error-response "Authentication required" 401)))

              (else
               (error-response "Unknown endpoint category" 404))))))))

;; vhost-map entry point. `continue` is spiffy's fallback continuation
;; (invoked for spiffy's default static-file handling); the REST API
;; owns every request, so it is never called here. The request is
;; read from spiffy's (current-request) parameter -- vhost-map
;; handlers are not passed the request directly -- and the response
;; is written via send-response, since spiffy handlers communicate by
;; side effect, not by returning a value.
(define (rest-vhost-handler continue)
  (let* ((req (current-request))
         (method (request-method req))
         (uri (request-uri req))
         ;; request-uri returns a uri-common URI record. Both
         ;; uri-common and uri-generic export a `uri-path`/`uri-query`
         ;; binding with incompatible record expectations, and
         ;; uri-generic's shadows uri-common's on unqualified use
         ;; (import order) -- so these must be module-qualified, or
         ;; they raise "bad argument type" on every real request.
         ;; uri-common#uri-query also already returns a parsed
         ;; (symbol . decoded-value) alist, not a raw query string.
         (path (uri-common#uri-path uri))
         (path-str (string-join (if (and (pair? path) (eq? (car path) '/)) (cdr path) path) "/"))
         (query-params (uri-common#uri-query uri))
         (too-large (request-too-large? req))
         (body (if too-large '() (read-json-body req)))
         (token (extract-bearer-token req)))

    (when (rest-server-debug)
      (fprintf (current-error-port) "~A ~A~%" method path-str))

    (let ((result
           (cond
            ;; The body is left unread, so the connection is closed after
            ;; the reply rather than reused.
            (too-large (let ((r (error-response "attachment-too-large" 413)))
                         (list (car r)
                               (cons (list 'connection '(close)) (cadr r))
                               (caddr r))))
            ((eq? method 'OPTIONS)
               ;; CORS preflight
               (list 200
                     (list (list 'access-control-allow-origin "*")
                           (list 'access-control-allow-methods "GET, POST, PUT, DELETE, OPTIONS")
                           (list 'access-control-allow-headers "Content-Type, Authorization"))
                     ""))
            (else
               (condition-case
                (dispatch-rest-request method path query-params body token)
                (e (exn)
                   (let ((msg (condition->string e)))
                     (when (rest-server-debug)
                       (printf "Error: ~A~%" msg))
                     (error-response "Internal server error" 500))))))))
      (if (bytevector? (caddr result))
          (send-bytes-response (car result) (cadr result) (caddr result))
          (send-response code: (car result)
                         headers: (cadr result)
                         body: (caddr result))))))

;; Send a response of code with headers whose body is bytes, a
;; bytevector.  send-response takes only a string body, which it writes
;; as text.
(define (send-bytes-response code headers bytes)
  (parameterize ((current-response (update-response (current-response) code: code)))
    (with-headers (cons (list 'content-length (bytevector-length bytes)) headers)
      (lambda ()
        (write-logged-response)
        (unless (eq? 'HEAD (request-method (current-request)))
          (write-bytevector bytes (response-port (current-response))))
        (finish-response-body (current-response))))))


;;; ============================================================
;;; Server control
;;; ============================================================

;; max-attachment-size sets the largest attachment, in bytes, that this
;; server accepts; it defaults to the library's (max-attachment-size).
(define (start-rest-server #!key (port (rest-server-port)) (debug (rest-server-debug))
                           (max-attachment-size (max-attachment-size)))
  "Start the REST API server on the specified port."
  (rest-server-port port)
  (rest-server-debug debug)

  ;; spiffy's start-server has no "pass a handler" mode -- it only
  ;; accepts port/bind-address/listen/accept/addresses keywords.
  ;; Requests are routed through vhost-map instead, spiffy's actual
  ;; extension point for handling arbitrary (non-static-file) requests.
  (vhost-map `((".*" . ,rest-vhost-handler)))
  (server-port port)

  ;; Configure access log if debug mode
  (when debug
    (access-log (current-error-port)))

  ;; Start server in a thread
  (set! *rest-server-thread*
    (thread-start!
     (make-thread
      (lambda ()
        (set! *rest-server-running* #t)
        (parameterize ((scrutiny-lib#max-attachment-size max-attachment-size))
        (start-server port: port
                      listen: (lambda (port backlog address)
                                (let ((l (tcp-listen port backlog address)))
                                  (set! *rest-listener* l)
                                  l)))))
      "rest-server")))

  (printf "Scrutiny REST API server started on port ~A~%" port)
  #t)

(define (stop-rest-server)
  "Stop the REST API server."
  (when *rest-server-thread*
    (thread-terminate! *rest-server-thread*)
    (set! *rest-server-thread* #f)
    (when *rest-listener*
      (tcp-close *rest-listener*)
      (set! *rest-listener* #f))
    (set! *rest-server-running* #f)
    (printf "Scrutiny REST API server stopped~%"))
  #t)

(define (rest-server-running?)
  "Check if the REST server is currently running."
  ;; The server thread spends nearly all its time blocked in accept()
  ;; waiting for a connection, not in the 'running state -- checking
  ;; for 'running specifically means this reports #f while the server
  ;; is actively serving requests. 'dead/'terminated are the only
  ;; states that actually mean the thread has stopped.
  (and *rest-server-thread*
       (thread? *rest-server-thread*)
       (not (memq (thread-state *rest-server-thread*) '(dead terminated)))))

)
