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
        (chicken base)
        (chicken condition)
        (chicken time)
        (chicken format)
        (chicken string)
        (chicken file)
        (chicken pathname)
        (chicken io)
        (chicken port)
        srfi-1
        srfi-13
        srfi-18
        srfi-69
        r6rs.bytevectors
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

;; Convert a JSON object (alist from json-read) to s-expression alist
(define (json->sexp json)
  (cond ((null? json) '())
        ((pair? json)
         (if (and (pair? (car json)) (symbol? (caar json)))
             ;; Already an alist with symbol keys
             (map (lambda (p) (cons (car p) (json->sexp (cdr p)))) json)
             ;; Regular list
             (map json->sexp json)))
        ((vector? json)
         (map json->sexp (vector->list json)))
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
        ((eq? (car result) 'reset-token)
         `((success . #t) (token . ,(cadr result)) (user . ,(sexp->json (caddr result)))))
        (else
         `((success . #t) (data . ,(sexp->json result))))))


;;; ============================================================
;;; Request utilities
;;; ============================================================

;; Extract Bearer token from Authorization header
(define (extract-bearer-token req)
  (condition-case
   (let ((auth-header (header-value 'authorization (request-headers req))))
     (if auth-header
         (let ((str (if (string? auth-header)
                        auth-header
                        (utf8->string auth-header))))
           (if (string-prefix? "Bearer " str)
               (string-trim-both (string-drop str 7))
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

;; Read JSON body from request
(define (read-json-body req)
  (condition-case
   (let ((content-type (header-value 'content-type (request-headers req))))
     (if (and content-type
              (string-contains (if (string? content-type)
                                   content-type
                                   (utf8->string content-type))
                              "application/json"))
         (let* ((content-length
                 (or (condition-case
                      (string->number
                       (utf8->string
                        (header-value 'content-length (request-headers req))))
                      (e () 0))
                     0))
                (body (if (> content-length 0)
                          (read-string content-length (request-port req))
                          "")))
           (if (string-null? body)
               '()
               (json->sexp (json-read (open-input-string body)))))
         '()))
   (e () '())))


;;; ============================================================
;;; Response helpers
;;; ============================================================

;; Create JSON response
(define (json-response data #!optional (status 200))
  (let ((json-string (json-write->string data)))
    (values
     (list (cons 'content-type "application/json")
           (cons 'content-length (string-length json-string)))
     json-string)))

;; Create error response
(define (error-response message #!optional (status 400))
  (json-response `((success . #f) (error . ,message)) status))

;; Create success response
(define (success-response data #!optional (status 200))
  (json-response `((success . #t) (data . ,data)) status))

;; Convert API result to HTTP response
(define (api-result->response result)
  (let ((json-data (api-result->json result)))
    (if (and (pair? result) (eq? (car result) 'error))
        (let ((status (cond ((string=? (cadr result) "invalid-session") 401)
                            ((string=? (cadr result) "permission-denied") 403)
                            ((string-prefix? "not-found" (cadr result)) 404)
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
           (api-result->response (api:request-reset target))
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
     (let ((fields (alist-ref 'fields body)))
       (if fields
           (api-result->response
            (api:create-issue token (json->sexp fields)))
           (error-response "Missing required field: fields" 400))))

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
     (let ((fields (alist-ref 'fields body)))
       (if fields
           (api-result->response
            (api:update-issue token id (json->sexp fields)))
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

(define (handle-attachments-request method path-components body token)
  (match (list method path-components)
    ;; GET endpoints
    (`(GET ("attachments" ,id))
     (api-result->response (api:get-attachment token id)))

    ;; POST endpoints
    (`(POST ("attachments"))
     (match (list (alist-ref 'comment_id body)
                  (alist-ref 'filepath body))
       (((? string? comment-id) (? string? filepath))
        (api-result->response
         (api:attach-file token comment-id filepath)))
       (_ (error-response "Missing required fields: comment_id, filepath" 400))))

    (`(POST ("attachments" ,id "download"))
     (let ((output-path (alist-ref 'output_path body)))
       (if output-path
           (api-result->response
            (api:download-attachment token id output-path))
           (error-response "Missing required field: output_path" 400))))

    ;; DELETE endpoints
    (`(DELETE ("attachments" ,id))
     (api-result->response (api:delete-attachment token id)))

    ;; Fallback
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

(define (rest-request-handler req)
  (let* ((method (request-method req))
         (uri (request-uri req))
         (path (uri-path uri))
         (path-str (string-join path "/"))
         (query-string (uri-query uri))
         (query-params (query-params->alist query-string))
         (body (read-json-body req))
         (token (extract-bearer-token req)))

    (when (rest-server-debug)
      (printf "~A ~A~%" method path-str))

    ;; Handle CORS preflight
    (if (eq? method 'OPTIONS)
        (values
         (list (cons 'access-control-allow-origin "*")
               (cons 'access-control-allow-methods "GET, POST, PUT, DELETE, OPTIONS")
               (cons 'access-control-allow-headers "Content-Type, Authorization"))
         "")

        ;; Route to appropriate handler
        (condition-case
         (let ((path-parts (if (and (pair? path) (string=? (car path) ""))
                              (cdr path)
                              path)))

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
                          (handle-attachments-request method components body token)
                          (error-response "Authentication required" 401)))

                     ((admin)
                      (if token
                          (handle-admin-request method components body token)
                          (error-response "Authentication required" 401)))

                     (else
                      (error-response "Unknown endpoint category" 404)))))))

         (e (exn)
            (let ((msg (condition->string e)))
              (when (rest-server-debug)
                (printf "Error: ~A~%" msg))
              (error-response "Internal server error" 500)))))))


;;; ============================================================
;;; Server control
;;; ============================================================

(define (start-rest-server #!key (port (rest-server-port)) (debug (rest-server-debug)))
  "Start the REST API server on the specified port."
  (rest-server-port port)
  (rest-server-debug debug)

  ;; Set up spiffy handler
  (root-path "/tmp")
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
        (start-server rest-request-handler))
      "rest-server")))

  (printf "Scrutiny REST API server started on port ~A~%" port)
  #t)

(define (stop-rest-server)
  "Stop the REST API server."
  (when *rest-server-thread*
    (thread-terminate! *rest-server-thread*)
    (set! *rest-server-thread* #f)
    (set! *rest-server-running* #f)
    (printf "Scrutiny REST API server stopped~%"))
  #t)

(define (rest-server-running?)
  "Check if the REST server is currently running."
  (and *rest-server-thread*
       (thread? *rest-server-thread*)
       (eq? (thread-state *rest-server-thread*) 'running)))

)
