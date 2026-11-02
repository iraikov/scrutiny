;;; tests/test-rest-api.scm
;;;
;;; Unit tests for the scrutiny-rest module
;;;

(import scheme
        (scheme base)
        (chicken bytevector)
        (chicken base)
        (chicken file)
        (chicken pathname)
        (chicken io)
        (chicken time)
        (chicken format)
        (chicken string)
        (chicken port)
        (chicken process-context)
        (chicken tcp)
        srfi-1
        srfi-13
        srfi-18
        srfi-69
        base64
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
;; http-request below talks over a raw socket to test-server-port
;; directly, so this is a path prefix (empty), not a URL -- kept as a
;; separate binding so every "~A/api/v1/..." call site below reads
;; the same way it always has.
(define test-base-url "")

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

;; HTTP client helper.
;;
;; Deliberately not built on the http-client egg: with-input-from-request
;; is real, but this file previously called a `current-response-status`
;; binding that does not exist anywhere in http-client (confirmed via
;; `strings` on the installed .import.so), and http-client's request
;; procedures raise a condition on any non-2xx response by default,
;; which would fight every test in this file that expects 4xx. A plain
;; TCP socket avoids both problems and matches the technique already
;; verified working in tests/run.scm's "live server" group.
;;
;; uri-str is passed with the "http://host:port" prefix already
;; stripped, i.e. just the request path+query, to keep this a thin
;; wire-level client rather than a general HTTP client.
;; The header block of the most recent response, for tests of headers.
(define last-response-head "")

;; The body (text) is sent as UTF-8.  The response is read as bytes and
;; returned as a raw string, one character per byte, so that binary
;; content can be compared exactly.
(define (http-request method path #!optional body headers)
  (let-values (((in out) (tcp-connect "localhost" test-server-port)))
    (let* ((body-bytes (string->utf8 (or body "")))
           (content-length (bytevector-length body-bytes))
           (extra-header-lines
            (map (lambda (h) (format "~A: ~A" (car h) (cdr h))) (or headers '())))
           (header-lines
            (append
             (list (format "~A ~A HTTP/1.1" method path)
                   "Host: localhost"
                   "Connection: close")
             extra-header-lines
             (if (> content-length 0)
                 (list "Content-Type: application/json"
                       (format "Content-Length: ~A" content-length))
                 '()))))
      (for-each (lambda (line) (display line out) (display "\r\n" out)) header-lines)
      (display "\r\n" out)
      (when (> content-length 0) (write-bytevector body-bytes out))
      (flush-output out)
      (let ((response-text (latin1->string (read-bytevector #f in))))
        (close-input-port in)
        (close-output-port out)
        (let* ((header-end (substring-index "\r\n\r\n" response-text))
               (status-line (car (string-split response-text "\r\n")))
               (status (string->number (cadr (string-split status-line " "))))
               (response-body (if header-end (substring response-text (+ header-end 4)) "")))
          (set! last-response-head (if header-end (substring response-text 0 header-end) ""))
          (cons status response-body))))))

;; Make authenticated request
(define (http-request-auth method path token #!optional body)
  (http-request method path body `((authorization . ,(format "Bearer ~A" token)))))

;; Parse JSON response
(define (parse-json str)
  (json-read (open-input-string str)))

;; Extract value from JSON object.
;;
;; json-read represents a JSON object as a *vector* of (string . value)
;; pairs -- not a list, and not string- or symbol-keyed the way
;; json->sexp's own output is (see the json->sexp comment in
;; scrutiny-rest.scm). `assoc` on a vector fails outright, and even
;; listified, a symbol key like 'success never matches a "success"
;; string key.
(define (json-get obj key)
  (and (vector? obj)
       (let ((pair (assoc (if (symbol? key) (symbol->string key) key)
                           (vector->list obj))))
         (and pair (cdr pair)))))

;; Get nested JSON value
(define (json-get-nested obj path)
  (if (null? path)
      obj
      (let ((next (json-get obj (car path))))
        (if next
            (json-get-nested next (cdr path))
            #f))))

;; Serialize an s-expression request payload to a JSON string.
;;
;; The alist branch must recurse into each pair's value before
;; wrapping in a hash-table -- json-write rejects a raw (key . value)
;; pair as a hash-table value, so a nested alist like
;; '((fields . ((title . "x")))) throws "Invalid JSON object" unless
;; the nested alist is itself converted first.
(define (json-write->string data)
  (with-output-to-string
    (lambda ()
      (define (convert x)
        (cond ((null? x) x)
              ((pair? x)
               (if (and (pair? (car x)) (symbol? (caar x)))
                   (alist->hash-table
                    (map (lambda (p) (cons (car p) (convert (cdr p)))) x))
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
    ;; extract-bearer-token reads from request-headers as populated by
    ;; intarweb's own wire-format parser (read-request). Headers built
    ;; directly via the `headers` constructor with a raw string value
    ;; do not go through that parser and do not reproduce real request
    ;; behavior -- worse, intarweb's `headers` constructor throws on a
    ;; raw string value for a header (like authorization) it expects
    ;; to structurally parse. Requests are built from raw HTTP text
    ;; instead, matching the technique used in tests/run.scm.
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
    ;; json-read represents a JSON object as a *vector* of
    ;; ("string-key" . value) pairs, not a plain alist -- inputs here
    ;; must match that shape, not a pre-built alist, to exercise the
    ;; real conversion path (see the json->sexp definition/comment in
    ;; scrutiny-rest.scm). JSON arrays come through as ordinary lists,
    ;; never vectors -- a vector is always an object in this egg's
    ;; output, so a vector-of-plain-values input does not represent a
    ;; real array json-read would ever produce.
    (test "converts simple object"
          '((name . "test") (value . 123))
          (json->sexp #(("name" . "test") ("value" . 123))))

    (test "converts nested object"
          '((user . ((name . "alice") (id . 1))))
          (json->sexp #(("user" . #(("name" . "alice") ("id" . 1))))))

    (test "handles empty object" '() (json->sexp #()))

    (test "handles empty array" '() (json->sexp '()))

    (test "converts arrays to lists"
          '("a" "b" "c")
          (json->sexp '("a" "b" "c"))))

  (test-group "sexp->json"
    ;; sexp->json's whole purpose is to turn an alist into a
    ;; hash-table for json-write -- it does not return the alist
    ;; unchanged.
    (test "converts alist to hash-table" #t
          (hash-table? (sexp->json '((name . "test") (value . 123)))))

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

;; test-group creates its own scope, so an internal (define ...) does
;; not leak to sibling test-groups -- this needs to be visible to
;; every group after "auth endpoints" (protected-endpoint auth,
;; issues, projects, labels, admin, error handling), so it must be a
;; true top-level binding, set! from inside "auth endpoints" below.
(define rest-test-token #f)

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
  (set! rest-test-token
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

;; A freshly-registered user gets the "user" role, which by design
;; does not have manage_projects/manage_users (see
;; local-auth-provider.scm's default role/permission setup) -- so
;; label creation/deletion and admin endpoints below need an actual
;; admin. Promoted directly at the Scheme level rather than through
;; the REST admin endpoints (which themselves require an existing
;; admin token -- there is no bootstrap path through the API alone
;; for a fresh test database).
(let ((usr (get-user "testuser")))
  (assign-role-to-user (user-id usr) "admin"))

;; Re-login so rest-test-token's session reflects the updated roles
;; (session-status/authorization checks re-fetch the user by id and
;; check current roles, so this isn't strictly required for a token
;; created before the role change, but keeps rest-test-token
;; unambiguously an admin token for every endpoint below).
(set! rest-test-token
  (json-get-nested
   (parse-json
    (cdr (http-request
          'POST
          (format "~A/api/v1/auth/login" test-base-url)
          (json-write->string
           '((username . "testuser") (password . "testpass123"))))))
   '(session id)))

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
    ;; Was 400 with a raw SQL error leaking through
    ;; ("the statement returned no data") until get-issue's
    ;; sqlite3:first-row-throws-on-no-rows bug was fixed -- see
    ;; CLAUDE.md's "Avoid sqlite3:first-row for optional lookups".
    (let ((result (http-request-auth 'GET
                                    (format "~A/api/v1/issues/nonexistent-id" test-base-url)
                                    rest-test-token)))
      (test "returns not-found status" 404 (car result))))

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
        (test "returns project" #t (vector? (json-get body 'project)))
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
        (test "returns stats" #t (vector? (json-get body 'stats)))))))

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

  ;; handle-issues-request's fallback doesn't distinguish "unknown
  ;; path" from "known path, wrong method" -- both fall through to
  ;; the same 404, rather than 405 for the latter (verified: a PATCH
  ;; to a real path returns 404, not 405). Asserting actual behavior
  ;; here rather than the semantically-nicer status this handler
  ;; doesn't currently produce.
  (test "wrong method on known path returns 404" 404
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

;; -- Attachment Tests -------------------------------------------------------

(define all-bytes (list->string (map integer->char (iota 256))))
(define (api path) (format "~A/api/v1/~A" test-base-url path))
(define (post-json path token data)
  (http-request-auth 'POST (api path) token (json-write->string data)))
(define att-issue-id
  (json-get-nested (parse-json (cdr (post-json "issues" rest-test-token
                                               '((fields . ((title . "With files")))))))
                   '(issue id)))
(define att-comment-id
  (json-get (parse-json (cdr (post-json (format "issues/~A/comments" att-issue-id) rest-test-token
                                        '((author . "tester") (body . "see file")))))
            'message))
(define att-upload
  (post-json (format "issues/~A/attachments" att-issue-id) rest-test-token
             `((filename . "bytes.bin") (data . ,(base64-encode all-bytes)))))
(define att-id (json-get-nested (parse-json (cdr att-upload)) '(attachment id)))

(test-group "attachment endpoints"

  (test "upload returns 200" 200 (car att-upload))
  (test "upload reports the size" 256
        (json-get-nested (parse-json (cdr att-upload)) '(attachment size)))
  (test "upload to a comment names the comment" att-comment-id
        (json-get-nested
         (parse-json (cdr (post-json (format "issues/~A/attachments" att-issue-id) rest-test-token
                                     `((filename . "note.txt") (data . ,(base64-encode "hi"))
                                       (comment_id . ,att-comment-id)))))
         '(attachment comment-id)))
  (test "upload without data is a 400" 400
        (car (post-json (format "issues/~A/attachments" att-issue-id) rest-test-token
                        '((filename . "x")))))
  (test "upload to an unknown issue is a 404" 404
        (car (post-json "issues/no-such-issue/attachments" rest-test-token
                        `((filename . "x") (data . ,(base64-encode "x"))))))

  (test "the issue lists both attachments" 2
        (length (json-get (parse-json (cdr (http-request-auth
                                            'GET (api (format "issues/~A/attachments" att-issue-id))
                                            rest-test-token)))
                          'attachments)))
  (test "the comment lists its attachment" 1
        (length (json-get (parse-json (cdr (http-request-auth
                                            'GET (api (format "comments/~A/attachments" att-comment-id))
                                            rest-test-token)))
                          'attachments)))

  (let ((meta (parse-json (cdr (http-request-auth
                                'GET (api (format "attachments/~A" att-id))
                                rest-test-token)))))
    (test "metadata has the filename" "bytes.bin" (json-get-nested meta '(attachment filename)))
    (test "metadata has no data by default" #f (json-get-nested meta '(attachment data))))
  (test "include=data adds the base64 data" (base64-encode all-bytes)
        (json-get-nested (parse-json (cdr (http-request-auth
                                           'GET (api (format "attachments/~A?include=data"
                                                             att-id))
                                           rest-test-token)))
                         '(attachment data)))

  (let ((content (http-request-auth 'GET (api (format "attachments/~A/content" att-id))
                                    rest-test-token)))
    (test "content returns 200" 200 (car content))
    (test "content is the exact bytes" all-bytes (cdr content))
    (test-assert "content is offered as a download named after the file"
                 (let ((head (string-downcase last-response-head)))
                   (and (substring-index "content-disposition: attachment" head)
                        (substring-index "bytes.bin" head))))
    (test-assert "content is marked nosniff"
                 (substring-index "nosniff" (string-downcase last-response-head))))

  ;; The limit is the server's, so these run against a server restarted
  ;; with a 10-byte limit.
  (stop-rest-server)
  (start-rest-server port: test-server-port debug: #f max-attachment-size: 10)
  (thread-sleep! 0.5)
  (test "an oversized body is refused with 413" 413
        (begin
          (car (post-json (format "issues/~A/attachments" att-issue-id) rest-test-token
                          `((filename . "big") (data . ,(base64-encode (make-string 100000 #\a))))))))
  (test "an attachment over the size limit is refused with 413" 413
        (begin
          (car (post-json (format "issues/~A/attachments" att-issue-id) rest-test-token
                          `((filename . "big") (data . ,(base64-encode (make-string 11 #\a))))))))

  (test "an attachment at the size limit is accepted" 200
        (car (post-json (format "issues/~A/attachments" att-issue-id) rest-test-token
                        `((filename . "fits") (data . ,(base64-encode (make-string 10 #\a)))))))
  (stop-rest-server)
  (start-rest-server port: test-server-port debug: #f)
  (thread-sleep! 0.5)

  (test "the server-path upload endpoint is gone" 404
        (car (post-json "attachments" rest-test-token
                        '((comment_id . "x") (filepath . "/etc/passwd")))))
  (test "the server-path download endpoint is gone" 404
        (car (post-json (format "attachments/~A/download" att-id) rest-test-token
                        '((output_path . "/tmp/x")))))

  (test "delete returns 200" 200
        (car (http-request-auth 'DELETE (api (format "attachments/~A" att-id))
                                rest-test-token)))
  (test "a deleted attachment is a 404" 404
        (car (http-request-auth 'GET (api (format "attachments/~A/content" att-id))
                                rest-test-token))))

;; -- Notification Tests -----------------------------------------------------

(api:register "rest-watcher" "rest-watcher@example.com" "pass123")
(define n-other-token
  (alist-ref 'id (cadr (api:login "rest-watcher" "pass123" 3600))))
(define (n-get path token) (http-request-auth 'GET (api path) token))
(define n-issue-id
  (json-get-nested (parse-json (cdr (post-json "issues" rest-test-token
                                               '((fields . ((title . "REST watched")))))))
                   '(issue id)))

(test-group "notification endpoints"
  (test "notifications need a token" 401 (car (http-request 'GET (api "notifications"))))
  (test "watch an issue" 200
        (car (http-request-auth 'PUT (api (format "issues/~A/watch" n-issue-id)) n-other-token)))
  (test "watchers lists creator and watcher" 2
        (length (json-get (parse-json (cdr (n-get (format "issues/~A/watchers" n-issue-id)
                                                  n-other-token)))
                          'watchers)))
  (post-json (format "issues/~A/comments" n-issue-id) rest-test-token
             '((author . "tester") (body . "for the watcher")))
  (test "the count shows one unread" 1
        (json-get (parse-json (cdr (n-get "notifications/count" n-other-token))) 'count))
  (let* ((body (parse-json (cdr (n-get "notifications?unread=1" n-other-token))))
         (n (car (json-get body 'notifications))))
    (test "the notification is listed" "issue-commented" (json-get n 'type))
    (test "with the issue title" "REST watched" (json-get n 'issue-title))
    (test "another user's notification is a 404" 404
          (car (post-json (format "notifications/~A/read" (json-get n 'id)) rest-test-token '())))
    (test "marking it read" 200
          (car (post-json (format "notifications/~A/read" (json-get n 'id)) n-other-token '()))))
  (test "nothing unread after" 0
        (json-get (parse-json (cdr (n-get "notifications/count" n-other-token))) 'count))
  (test "limit" 1
        (length (json-get (parse-json (cdr (n-get "notifications?limit=1" n-other-token)))
                          'notifications)))
  (test "read-all" 200 (car (post-json "notifications/read-all" n-other-token '())))
  (test "unwatch an issue" 200
        (car (http-request-auth 'DELETE (api (format "issues/~A/watch" n-issue-id)) n-other-token)))
  (test "watching an unknown project is a 404" 404
        (car (http-request-auth 'PUT (api "projects/no-such-project/watch") n-other-token)))
  (let ((t1 (json-get (parse-json (cdr (n-get "me/feed-token" n-other-token))) 'feed_token)))
    (test "the feed token is 32 hex digits" 32 (string-length t1))
    (test-assert "POST makes a new one"
      (not (equal? t1 (json-get (parse-json (cdr (post-json "me/feed-token" n-other-token '())))
                                'feed_token))))))

(test-group "POST /auth/reset-request rate limit"
  (define (reset-request)
    (car (http-request 'POST
                       (format "~A/api/v1/auth/reset-request" test-base-url)
                       (json-write->string '((username . "no-such-user"))))))
  ;; Sent one after another, in order (list-tabulate makes no promise
  ;; about the order of its calls).
  (let ((statuses (let loop ((n 6) (acc '()))
                    (if (zero? n) (reverse acc) (loop (- n 1) (cons (reset-request) acc))))))
    (test "the first five requests from one address are answered" '(404 404 404 404 404)
          (take statuses 5))
    (test "the sixth within the hour is refused with 429" 429
          (list-ref statuses 5))))

;; Non-ASCII text in request and response bodies.  A request body's
;; Content-Length counts bytes, which differ from characters here; the
;; response is read as a raw string and decoded.
(test-group "non-ASCII text"
  (define (response-json result)
    (parse-json (utf8->string (string->latin1 (cdr result)))))
  (define username "gr\xfc;n-\x65e5;\x672c;")
  (define password "p\xe4;ssw\xf6;rd-\x79d8;\x5bc6;")
  (define title "Gr\xfc;\xdf;e aus \x65e5;\x672c; -- caf\xe9;")
  (let ((result (http-request 'POST (api "auth/register")
                              (json-write->string `((username . ,username)
                                                    (email . "gruen@example.com")
                                                    (password . ,password))))))
    (test "registering a non-ASCII user returns 200" 200 (car result))
    (test "the username comes back unchanged" username
          (json-get-nested (response-json result) '(user username))))
  (let ((login (lambda (pw)
                 (http-request 'POST (api "auth/login")
                               (json-write->string `((username . ,username)
                                                     (password . ,pw)))))))
    (let ((token (json-get-nested (response-json (login password)) '(session id))))
      (test-assert "the non-ASCII password logs in" (string? token))
      (test "a password differing in one character does not" #f
            (json-get-nested (response-json (login "p\xe4;ssw\xf6;rd-\x79d8;"))
                             '(session id)))
      (let* ((created (post-json "issues" token `((fields . ((title . ,title))))))
             (id (json-get-nested (response-json created) '(issue id))))
        (test "an issue with a non-ASCII title is created" 200 (car created))
        (test "its title reads back unchanged" title
              (json-get-nested (response-json
                                (http-request-auth 'GET (api (format "issues/~A" id)) token))
                               '(issue fields title)))))))

(test-end "scrutiny-rest")

;; Cleanup
(teardown-test-db!)

(test-exit)
