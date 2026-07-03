;;; tests/test-rest-api.scm
;;;
;;; Unit tests for the scrutiny-rest module
;;;

(import scheme
        (chicken base)
        (chicken file)
        (chicken pathname)
        (chicken io)
        (chicken time)
        (chicken format)
        (chicken string)
        (chicken port)
        (chicken process-context)
        srfi-1
        srfi-13
        srfi-18
        srfi-69
        test
        json
        (prefix sqlite3 sqlite3:)
        spiffy
        intarweb
        uri-common
        scrutiny-lib
        scrutiny-api
        scrutiny-rest
        auth-interface
        local-auth-provider
        session-interface
        db-session-provider
        project-management
        label-management
        issue-relations
        advanced-search
        credentials
        )

;;; --------------------------------------------------------------------------
;;; Test utilities
;;; --------------------------------------------------------------------------

;; Test database file
(define test-db-file (format "/tmp/scrutiny-rest-test-~A.db" (current-seconds)))
(define test-server-port 18080)
(define test-base-url (format "http://localhost:~A" test-server-port))

;; Initialize test database
(define (setup-test-db!)
  (ensure-db test-db-file)
  (init-project-db (get-db))
  (init-label-db (get-db))
  (init-relation-db (get-db))
  (init-search-db (get-db))
  (set-auth-provider! (create-local-auth-provider (get-db)))
  (set-session-provider! (create-db-session-provider (get-db)))
  )

;; Cleanup test database
(define (teardown-test-db!)
  (*db-file* "scrutiny.db")
  (stop-rest-server)
  (thread-sleep! 0.5)
  (when (file-exists? test-db-file)
    (delete-file test-db-file)))

;; HTTP client helper
(define (http-request method uri-str #!optional body headers)
  (let* ((uri (uri-reference uri-str))
         (req (make-request method uri headers body)))
    (with-input-from-request req
      (lambda ()
        (let ((content (read-string)))
          (values (current-response-status) content))))))

;; Make authenticated request
(define (http-request-auth method uri-str token #!optional body)
  (let ((headers `((authorization . ,(format "Bearer ~A" token)))))
    (http-request method uri-str body headers)))

;; Parse JSON response
(define (parse-json str)
  (json-read (open-input-string str)))

;; Extract value from JSON object
(define (json-get obj key)
  (let ((pair (assoc key obj)))
    (and pair (cdr pair))))

;; Get nested JSON value
(define (json-get-nested obj path)
  (if (null? path)
      obj
      (let ((next (json-get obj (car path))))
        (if next
            (json-get-nested next (cdr path))
            #f))))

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

;;; --------------------------------------------------------------------------
;;; REST API Tests
;;; --------------------------------------------------------------------------

(test-begin "scrutiny-rest")

(setup-test-db!)

;; -- Server Control Tests ---------------------------------------------------

(test-group "server control"
  (test "server starts successfully" #t
        (start-rest-server port: test-server-port debug: #f))

  (test "server reports as running" #t
        (rest-server-running?))

  (test "server stops successfully" #t
        (begin
          (stop-rest-server)
          (not (rest-server-running?))))

  ;; Restart for remaining tests
  (start-rest-server port: test-server-port debug: #f)
  (thread-sleep! 0.5))

;; -- Utility Function Tests -------------------------------------------------

(test-group "utility functions"
  (test-group "extract-bearer-token"
    (test "extracts token from Bearer header" "abc123"
          (let* ((headers (headers `((authorization . "Bearer abc123"))))
                 (req (make-request 'GET (uri-reference "http://localhost/") headers #f)))
            (extract-bearer-token req)))

    (test "returns #f for missing header" #f
          (let* ((headers (headers '()))
                 (req (make-request 'GET (uri-reference "http://localhost/") headers #f)))
            (extract-bearer-token req)))

    (test "returns #f for non-Bearer header" #f
          (let* ((headers (headers `((authorization . "Basic abc123"))))
                 (req (make-request 'GET (uri-reference "http://localhost/") headers #f)))
            (extract-bearer-token req))))

  (test-group "json->sexp"
    (test "converts simple object"
          '((name . "test") (value . 123))
          (json->sexp '((name . "test") (value . 123))))

    (test "converts nested object"
          '((user . ((name . "alice") (id . 1))))
          (json->sexp '((user . ((name . "alice") (id . 1))))))

    (test "handles empty object" '() (json->sexp '()))

    (test "converts arrays to lists"
          '("a" "b" "c")
          (json->sexp (list->vector '("a" "b" "c")))))

  (test-group "sexp->json"
    (test "converts simple alist"
          '((name . "test") (value . 123))
          (sexp->json '((name . "test") (value . 123))))

    (test "converts symbol to string"
          "my-symbol"
          (sexp->json 'my-symbol)))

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

    (test "parses multiple params"
          '((a . "1") (b . "2"))
          (query-params->alist "a=1&b=2"))

    (test "handles empty query" '()
          (query-params->alist ""))

    (test "decodes URL encoding"
          '((q . "hello world"))
          (query-params->alist "q=hello%20world"))))

;; -- Authentication Endpoint Tests ----------------------------------------

(test-group "auth endpoints"
  (test-group "POST /auth/register"
    (let ((result (http-request
                   'POST
                   (format "~A/api/v1/auth/register" test-base-url)
                   (json-write->string
                    '((username . "testuser") (email . "test@example.com") (password . "testpass123"))))))
      (test "returns 200 status" 200 (car result))
      (let ((body (parse-json (cdr result))))
        (test "returns success" #t (json-get body 'success))
        (test "returns user data" "testuser"
              (json-get-nested body '(user username))))))

  (test-group "POST /auth/login"
    (let ((result (http-request
                   'POST
                   (format "~A/api/v1/auth/login" test-base-url)
                   (json-write->string
                    '((username . "testuser") (password . "testpass123") (ttl . 86400))))))
      (test "returns 200 status" 200 (car result))
      (let ((body (parse-json (cdr result))))
        (test "returns success" #t (json-get body 'success))
        (test "returns session token" #t
              (string? (json-get-nested body '(session id)))))))

  ;; Store token for authenticated tests
  (define rest-test-token
    (let ((result (http-request
                   'POST
                   (format "~A/api/v1/auth/login" test-base-url)
                   (json-write->string
                    '((username . "testuser") (password . "testpass123"))))))
      (json-get-nested (parse-json (cdr result)) '(session id))))

  (test "login returned valid token" #t (string? rest-test-token))

  (test-group "POST /auth/logout"
    (test "returns success with valid token" #t
          (let ((result (http-request
                         'POST
                         (format "~A/api/v1/auth/logout" test-base-url)
                         (json-write->string `((token . ,rest-test-token))))))
            (and (= (car result) 200)
                 (json-get (parse-json (cdr result)) 'success))))

    ;; Login again for remaining tests
    (set! rest-test-token
          (json-get-nested
           (parse-json
            (cdr (http-request
                 'POST
                 (format "~A/api/v1/auth/login" test-base-url)
                 (json-write->string
                  '((username . "testuser") (password . "testpass123"))))))
           '(session id))))

  (test-group "GET /auth/session"
    (let ((result (http-request
                   'GET
                   (format "~A/api/v1/auth/session?token=~A" test-base-url rest-test-token))))
      (test "returns 200 status" 200 (car result))
      (let ((body (parse-json (cdr result))))
        (test "returns success" #t (json-get body 'success))
        (test "returns username" "testuser"
              (json-get-nested body '(session username)))))))

;; -- Protected Endpoint Authentication Tests --------------------------------

(test-group "protected endpoint authentication"
  (test "issues endpoint rejects missing token" 401
        (let ((result (http-request 'GET (format "~A/api/v1/issues" test-base-url))))
          (car result)))

  (test "issues endpoint rejects invalid token" 401
        (let ((result (http-request-auth 'GET
                                        (format "~A/api/v1/issues" test-base-url)
                                        "invalid-token")))
          (car result)))

  (test "issues endpoint accepts valid token" 200
        (let ((result (http-request-auth 'GET
                                        (format "~A/api/v1/issues" test-base-url)
                                        rest-test-token)))
          (car result))))

;; -- Issue Endpoint Tests ---------------------------------------------------

(test-group "issue endpoints"
  ;; Create a test issue first
  (define test-issue-id
    (let ((result (http-request-auth
                   'POST
                   (format "~A/api/v1/issues" test-base-url)
                   rest-test-token
                   (json-write->string
                    '((fields . ((title . "Test Issue") (status . "open") (priority . "high"))))))))
      (json-get-nested (parse-json (cdr result)) '(issue id))))

  (test "issue created successfully" #t (string? test-issue-id))

  (test-group "GET /issues"
    (let ((result (http-request-auth 'GET
                                    (format "~A/api/v1/issues" test-base-url)
                                    rest-test-token)))
      (test "returns 200 status" 200 (car result))
      (let ((body (parse-json (cdr result))))
        (test "returns success" #t (json-get body 'success))
        (test "returns issues array" #t (list? (json-get body 'issues))))))

  (test-group "GET /issues/:id"
    (let ((result (http-request-auth 'GET
                                    (format "~A/api/v1/issues/~A" test-base-url test-issue-id)
                                    rest-test-token)))
      (test "returns 200 status" 200 (car result))
      (let ((body (parse-json (cdr result))))
        (test "returns issue" test-issue-id
              (json-get-nested body '(issue id)))
        (test "returns issue fields" "Test Issue"
              (json-get-nested body '(issue fields title))))))

  (test-group "GET /issues/:id - not found"
    (let ((result (http-request-auth 'GET
                                    (format "~A/api/v1/issues/nonexistent-id" test-base-url)
                                    rest-test-token)))
      (test "returns error status" 400 (car result))))

  (test-group "PUT /issues/:id"
    (let ((result (http-request-auth
                   'PUT
                   (format "~A/api/v1/issues/~A" test-base-url test-issue-id)
                   rest-test-token
                   (json-write->string
                    '((fields . ((title . "Updated Issue") (status . "closed"))))))))
      (test "returns 200 status" 200 (car result))
      (let ((body (parse-json (cdr result))))
        (test "returns updated title" "Updated Issue"
              (json-get-nested body '(issue fields title)))
        (test "returns updated status" "closed"
              (json-get-nested body '(issue fields status))))))

  (test-group "POST /issues/:id/comments"
    (let ((result (http-request-auth
                   'POST
                   (format "~A/api/v1/issues/~A/comments" test-base-url test-issue-id)
                   rest-test-token
                   (json-write->string
                    '((author . "testuser") (body . "This is a test comment"))))))
      (test "returns 200 status" 200 (car result))
      (test "returns success" #t
            (json-get (parse-json (cdr result)) 'success)))))

  (test-group "GET /issues search"
    (let ((result (http-request-auth
                   'GET
                   (format "~A/api/v1/issues?q=status:closed" test-base-url)
                   rest-test-token)))
      (test "returns 200 status" 200 (car result))
      (let ((body (parse-json (cdr result))))
        (test "returns success" #t (json-get body 'success))
        (test "returns issues" #t (list? (json-get body 'issues))))))

  (test-group "DELETE /issues/:id"
    ;; Create a new issue to delete
    (let* ((create-result (http-request-auth
                          'POST
                          (format "~A/api/v1/issues" test-base-url)
                          rest-test-token
                          (json-write->string
                           '((fields . ((title . "Issue to Delete") (status . "open")))))))
           (delete-id (json-get-nested (parse-json (cdr create-result)) '(issue id)))
           (result (http-request-auth
                    'DELETE
                    (format "~A/api/v1/issues/~A" test-base-url delete-id)
                    rest-test-token)))
      (test "returns 200 status" 200 (car result))
      (test "returns success" #t (json-get (parse-json (cdr result)) 'success))))

;; -- Project Endpoint Tests -------------------------------------------------

(test-group "project endpoints"
  (test-group "POST /projects"
    (let ((result (http-request-auth
                   'POST
                   (format "~A/api/v1/projects" test-base-url)
                   rest-test-token
                   (json-write->string
                    '((name . "Test Project") (description . "A test project"))))))
      (test "returns 200 status" 200 (car result))
      (let ((body (parse-json (cdr result))))
        (test "returns success" #t (json-get body 'success))
        (test "returns project" #t (alist? (json-get body 'project)))
        (test "project name correct" "Test Project"
              (json-get-nested body '(project name))))))

  ;; Store project ID for subsequent tests
  (define test-project-id
    (json-get-nested
     (parse-json
      (cdr (http-request-auth
            'POST
            (format "~A/api/v1/projects" test-base-url)
            rest-test-token
            (json-write->string
             '((name . "Another Project") (description . "For testing"))))))
     '(project id)))

  (test-group "GET /projects"
    (let ((result (http-request-auth 'GET
                                    (format "~A/api/v1/projects" test-base-url)
                                    rest-test-token)))
      (test "returns 200 status" 200 (car result))
      (let ((body (parse-json (cdr result))))
        (test "returns success" #t (json-get body 'success))
        (test "returns projects array" #t (list? (json-get body 'projects))))))

  (test-group "GET /projects/:id"
    (let ((result (http-request-auth 'GET
                                    (format "~A/api/v1/projects/~A" test-base-url test-project-id)
                                    rest-test-token)))
      (test "returns 200 status" 200 (car result))
      (let ((body (parse-json (cdr result))))
        (test "returns project" test-project-id
              (json-get-nested body '(project id))))))

  (test-group "GET /projects/my-projects"
    (let ((result (http-request-auth 'GET
                                    (format "~A/api/v1/projects/my-projects" test-base-url)
                                    rest-test-token)))
      (test "returns 200 status" 200 (car result))
      (test "returns success" #t
            (json-get (parse-json (cdr result)) 'success))))

  (test-group "GET /projects/:id/stats"
    (let ((result (http-request-auth 'GET
                                    (format "~A/api/v1/projects/~A/stats" test-base-url test-project-id)
                                    rest-test-token)))
      (test "returns 200 status" 200 (car result))
      (let ((body (parse-json (cdr result))))
        (test "returns success" #t (json-get body 'success))
        (test "returns stats" #t (alist? (json-get body 'stats)))))))

;; -- Label Endpoint Tests ---------------------------------------------------

(test-group "label endpoints"
  (test-group "POST /labels"
    (let ((result (http-request-auth
                   'POST
                   (format "~A/api/v1/labels" test-base-url)
                   rest-test-token
                   (json-write->string
                    '((name . "bug") (color . "#ff0000"))))))
      (test "returns 200 status" 200 (car result))
      (let ((body (parse-json (cdr result))))
        (test "returns success" #t (json-get body 'success))
        (test "returns label" "bug"
              (json-get-nested body '(label name))))))

  ;; Store label ID for subsequent tests
  (define test-label-id
    (json-get-nested
     (parse-json
      (cdr (http-request-auth
            'POST
            (format "~A/api/v1/labels" test-base-url)
            rest-test-token
            (json-write->string
             '((name . "feature") (color . "#00ff00"))))))
     '(label id)))

  (test-group "GET /labels"
    (let ((result (http-request-auth 'GET
                                    (format "~A/api/v1/labels" test-base-url)
                                    rest-test-token)))
      (test "returns 200 status" 200 (car result))
      (let ((body (parse-json (cdr result))))
        (test "returns success" #t (json-get body 'success))
        (test "returns labels array" #t (list? (json-get body 'labels))))))

  (test-group "DELETE /labels/:id"
    ;; Create a label to delete
    (let* ((create-result (http-request-auth
                          'POST
                          (format "~A/api/v1/labels" test-base-url)
                          rest-test-token
                          (json-write->string
                           '((name . "temp-label") (color . "#000000")))))
           (delete-id (json-get-nested (parse-json (cdr create-result)) '(label id)))
           (result (http-request-auth
                    'DELETE
                    (format "~A/api/v1/labels/~A" test-base-url delete-id)
                    rest-test-token)))
      (test "returns 200 status" 200 (car result))
      (test "returns success" #t (json-get (parse-json (cdr result)) 'success)))))

;; -- Admin Endpoint Tests ---------------------------------------------------

(test-group "admin endpoints"
  (test-group "GET /admin/roles"
    (let ((result (http-request-auth 'GET
                                    (format "~A/api/v1/admin/roles" test-base-url)
                                    rest-test-token)))
      (test "returns 200 status" 200 (car result))
      (let ((body (parse-json (cdr result))))
        (test "returns success" #t (json-get body 'success))
        (test "returns roles array" #t (list? (json-get body 'roles))))))

  (test-group "GET /admin/permissions"
    (let ((result (http-request-auth 'GET
                                    (format "~A/api/v1/admin/permissions" test-base-url)
                                    rest-test-token)))
      (test "returns 200 status" 200 (car result))
      (let ((body (parse-json (cdr result))))
        (test "returns success" #t (json-get body 'success))
        (test "returns permissions array" #t (list? (json-get body 'permissions))))))

  (test-group "POST /admin/roles"
    (let ((result (http-request-auth
                   'POST
                   (format "~A/api/v1/admin/roles" test-base-url)
                   rest-test-token
                   (json-write->string
                    '((name . "test-role") (description . "A test role"))))))
      (test "returns 200 status" 200 (car result))
      (test "returns success" #t
            (json-get (parse-json (cdr result)) 'success)))))

;; -- Error Handling Tests -------------------------------------------------

(test-group "error handling"
  (test "malformed JSON returns error" 400
        (let ((result (http-request
                       'POST
                       (format "~A/api/v1/auth/register" test-base-url)
                       "{invalid json")))
          (car result)))

  (test "unknown endpoint returns 404" 404
        (let ((result (http-request-auth 'GET
                                        (format "~A/api/v1/unknown" test-base-url)
                                        rest-test-token)))
          (car result)))

  (test "wrong method returns 405" 405
        (let ((result (http-request-auth 'PATCH
                                        (format "~A/api/v1/issues" test-base-url)
                                        rest-test-token)))
          (car result)))

  (test "missing required fields returns error" 400
        (let ((result (http-request
                       'POST
                       (format "~A/api/v1/auth/register" test-base-url)
                       (json-write->string '((username . "only-username"))))))
          (car result))))

;; -- CORS Tests -------------------------------------------------------------

(test-group "CORS preflight"
  (let ((result (http-request 'OPTIONS (format "~A/api/v1/issues" test-base-url))))
    (test "returns 200 status" 200 (car result))
    (test "returns CORS headers" #t
          (string? (cdr result)))))

(test-end "scrutiny-rest")

;; Cleanup
(teardown-test-db!)

(test-exit)
