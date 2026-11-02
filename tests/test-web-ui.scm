;;; tests/test-web-ui.scm
;;;
;;; Unit tests for the scrutiny-web module (browser UI over awful).
;;;
;;; Run as an isolated csi subprocess from tests/run.scm, following the
;;; same precedent as tests/test-rest-api.scm -- this file defines its
;;; own test-db-file/setup/teardown/http helpers that would otherwise
;;; clobber tests/run.scm's top-level bindings if loaded inline.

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
        (chicken tcp)
        srfi-1
        srfi-13
        srfi-18
        test
        base64
        scrutiny-lib
        scrutiny-api
        notifications
        scrutiny-web
        auth-interface
        local-auth-provider
        session-interface
        db-session-provider
        project-management
        label-management
        issue-relations
        advanced-search
        )

;;; --------------------------------------------------------------------------
;;; Test setup
;;; --------------------------------------------------------------------------

(define test-db-file (format "/tmp/scrutiny-web-test-~A.db" (current-seconds)))
(define web-test-port 18280)

(define (setup-test-db!)
  (ensure-db test-db-file)
  (init-project-db (get-db))
  (init-label-db (get-db))
  (init-relation-db (get-db))
  (init-search-db (get-db))
  (set-auth-provider! (create-local-auth-provider (get-db)))
  (set-session-provider! (create-db-session-provider (get-db))))

(define (teardown-test-db!)
  (*db-file* "scrutiny.db")
  (stop-web-server)
  (thread-sleep! 0.5)
  (when (file-exists? test-db-file)
    (delete-file test-db-file)))

;;; --------------------------------------------------------------------------
;;; Raw-socket HTTP client with cookie capture/replay and form encoding
;;; --------------------------------------------------------------------------

(define hex-digits "0123456789ABCDEF")

(define (byte->hex n)
  (string (string-ref hex-digits (quotient n 16))
          (string-ref hex-digits (remainder n 16))))

;; The UTF-8 encoding of text s, as a raw string (one character per
;; byte), the form request bodies are built in.
(define (utf8-raw s) (latin1->string (string->utf8 s)))

(define (form-urlencode-pairs pairs)
  ;; Minimal application/x-www-form-urlencoded encoder: ASCII letters
  ;; and digits are kept, every other byte of the UTF-8 text is escaped.
  (define (enc s)
    (with-output-to-string
      (lambda ()
        (string-for-each
         (lambda (c)
           (let ((n (char->integer c)))
             (cond ((or (<= 48 n 57) (<= 65 n 90) (<= 97 n 122))
                    (write-char c))
                   ((char=? c #\space) (write-char #\+))
                   (else (display "%") (display (byte->hex n))))))
         (utf8-raw s)))))
  (string-intersperse
   (map (lambda (p) (string-append (enc (car p)) "=" (enc (cdr p)))) pairs)
   "&"))

;; body is a raw string, one character per byte (a multipart body mixes
;; form text with file bytes).  The response is read as bytes and
;; returned as a raw string too, so that binary content can be compared
;; exactly.
(define (web-http-request method path #!optional body cookie
                          (content-type "application/x-www-form-urlencoded"))
  (let-values (((in out) (tcp-connect "localhost" web-test-port)))
    (let* ((body-bytes (string->latin1 (or body "")))
           (content-length (bytevector-length body-bytes))
           (header-lines
            (filter (lambda (x) x)
                    (list (format "~A ~A HTTP/1.1" method path)
                          "Host: localhost"
                          "Connection: close"
                          (and cookie (format "Cookie: ~A" cookie))
                          (and (> content-length 0)
                               (string-append "Content-Type: " content-type))
                          (and (> content-length 0)
                               (format "Content-Length: ~A" content-length))))))
      (for-each (lambda (line) (display line out) (display "\r\n" out)) header-lines)
      (display "\r\n" out)
      (when (> content-length 0) (write-bytevector body-bytes out))
      (flush-output out)
      (let ((response-text (latin1->string (read-bytevector #f in))))
        (close-input-port in)
        (close-output-port out)
        (let* ((header-end (substring-index "\r\n\r\n" response-text))
               (headers-text (if header-end (substring response-text 0 header-end) ""))
               (status-line (car (string-split response-text "\r\n")))
               (status (string->number (cadr (string-split status-line " "))))
               (resp-body (if header-end (substring response-text (+ header-end 4)) "")))
          (values status headers-text resp-body))))))

(define (parse-headers headers-text)
  (filter-map
   (lambda (line)
     (let ((idx (substring-index ":" line)))
       (and idx
            (cons (string-trim-both (substring line 0 idx))
                  (string-trim-both (substring line (+ idx 1)))))))
   (cdr (string-split headers-text "\r\n"))))

(define (header-ref headers name)
  (let ((pair (find (lambda (p) (string-ci=? (car p) name)) headers)))
    (and pair (cdr pair))))

;; A request result: (status location cookie-value headers body)
(define (do-request method path #!optional body cookie
                    (content-type "application/x-www-form-urlencoded"))
  (let-values (((status headers-text resp-body)
                (web-http-request method path body cookie content-type)))
    (let* ((headers (parse-headers headers-text))
           (location (header-ref headers "Location"))
           (set-cookie-raw (header-ref headers "Set-Cookie"))
           (set-cookie (and set-cookie-raw
                            (let ((semi (substring-index ";" set-cookie-raw)))
                              (if semi (substring set-cookie-raw 0 semi) set-cookie-raw)))))
      (list status location set-cookie headers resp-body))))

(define (result-status r) (list-ref r 0))
(define (result-location r) (list-ref r 1))
(define (result-cookie r) (list-ref r 2))
(define (result-headers r) (list-ref r 3))
(define (result-body r) (list-ref r 4))
(define (result-header r name) (header-ref (result-headers r) name))

(define (path-last-segment path)
  (last (string-split path "/")))

;; A multipart/form-data body with the given ordinary fields, (name .
;; value), and files, (name filename content-type data).  Names, values
;; and file names are text, sent as UTF-8; data is a raw string, sent as
;; the bytes it stands for.  Returns the body (a raw string) and its
;; Content-Type header value.
(define multipart-boundary "scrutiny-test-boundary-7MA4YWxkTrZu0gW")

(define (multipart-encode fields files)
  (values
   (string-append
    (apply string-append
           (map (lambda (f)
                  (string-append "--" multipart-boundary "\r\n"
                                 "Content-Disposition: form-data; name=\"" (utf8-raw (car f)) "\"\r\n\r\n"
                                 (utf8-raw (cdr f)) "\r\n"))
                fields))
    (apply string-append
           (map (lambda (f)
                  (string-append "--" multipart-boundary "\r\n"
                                 "Content-Disposition: form-data; name=\"" (utf8-raw (car f))
                                 "\"; filename=\"" (utf8-raw (cadr f)) "\"\r\n"
                                 "Content-Type: " (caddr f) "\r\n\r\n"
                                 (cadddr f) "\r\n"))
                files))
    "--" multipart-boundary "--\r\n")
   (string-append "multipart/form-data; boundary=" multipart-boundary)))

(define (post-multipart path fields files cookie)
  (let-values (((body content-type) (multipart-encode fields files)))
    (do-request "POST" path body cookie content-type)))

(define (extract-csrf-token html)
  (let ((idx (substring-index "name=\"csrf_token\"" html)))
    (and idx
         (let ((val-idx (substring-index "value=\"" html idx)))
           (and val-idx
                (let* ((start (+ val-idx (string-length "value=\"")))
                       (end (substring-index "\"" html start)))
                  (and end (substring html start end))))))))

;;; --------------------------------------------------------------------------
;;; Fixtures
;;; --------------------------------------------------------------------------

(define admin-username "webadmin")
(define admin-password "webadminpass123")
(define plain-username "webuser")
(define plain-password "webuserpass123")

(define (seed-users!)
  ;; A freshly-registered user only gets the default "user" role --
  ;; there is no bootstrap path through the API alone for a fresh test
  ;; database (api:register-admin itself requires an existing admin
  ;; token). Promote the designated admin user directly at the Scheme
  ;; level, following the same pattern tests/test-rest-api.scm uses.
  (api:register admin-username "webadmin@example.com" admin-password)
  (api:register plain-username "webuser@example.com" plain-password)
  (let ((usr (get-user admin-username)))
    (assign-role-to-user (user-id usr) "admin")))

;;; --------------------------------------------------------------------------
;;; Tests
;;; --------------------------------------------------------------------------

(setup-test-db!)
(seed-users!)
(start-web-server port: web-test-port debug: #f)
(thread-sleep! 0.3)

(test-begin "scrutiny-web")

(test "server reports running" #t (web-server-running?))

;; 1. Unauthenticated redirect
(let ((r (do-request "GET" "/issues")))
  (test "unauthenticated /issues redirects" 302 (result-status r))
  (test "unauthenticated /issues redirects to /login" "/login" (result-location r)))

;; 2. Login sets cookie
(define admin-cookie #f)
(let* ((r1 (do-request "GET" "/login"))
       (body (form-urlencode-pairs `(("username" . ,admin-username) ("password" . ,admin-password))))
       (r2 (do-request "POST" "/login" body)))
  (test "login POST does not error" #t (< (result-status r2) 400))
  (test-assert "login sets a cookie" (result-cookie r2))
  (set! admin-cookie (result-cookie r2)))

;; 3. Authenticated access works
(let ((r (do-request "GET" "/issues" #f admin-cookie)))
  (test-assert "authenticated /issues is not a redirect" (< (result-status r) 300)))

;; helper: GET a page and scrape its csrf token, using the given cookie
(define (csrf-for path cookie)
  (extract-csrf-token (result-body (do-request "GET" path #f cookie))))

;; 4. Issue CRUD round-trip with independent re-fetch
(define created-issue-id #f)
(let* ((csrf (csrf-for "/issues/new" admin-cookie))
       (body (form-urlencode-pairs
              `(("title" . "Test Issue One") ("status" . "Open")
                ("priority" . "High") ("description" . "First test issue")
                ("csrf_token" . ,csrf))))
       (r (do-request "POST" "/issues" body admin-cookie)))
  (test-assert "create issue redirects" (result-location r))
  (set! created-issue-id (path-last-segment (result-location r))))

(let ((r (do-request "GET" (string-append "/issues/" created-issue-id) #f admin-cookie)))
  (test-assert "created issue title appears on independent re-fetch"
    (substring-index "Test Issue One" (result-body r))))

;; 5. Comment persists across a fresh GET
(let* ((path (string-append "/issues/" created-issue-id))
       (csrf (csrf-for path admin-cookie))
       (body (form-urlencode-pairs `(("body" . "A distinctive comment body")
                                      ("csrf_token" . ,csrf))))
       (post-r (do-request "POST" (string-append path "/comments") body admin-cookie))
       (get-r (do-request "GET" path #f admin-cookie)))
  (test-assert "comment persists across a fresh GET"
    (substring-index "A distinctive comment body" (result-body get-r))))

;; 5a. Non-ASCII text through an urlencoded form and a multipart form.
;; Pages are read as raw strings, so text is looked for as its UTF-8
;; bytes.
(test-group "non-ASCII text"
 (let* ((title "Gr\xfc;\xdf;e aus \x65e5;\x672c; -- caf\xe9;")
       (comment "\x8a55;\x8ad6; -- r\xe9;sum\xe9; na\xef;ve")
       (filename "voil\xe0; \x6587;\x66f8;.txt")
       (csrf (csrf-for "/issues/new" admin-cookie))
       (r (do-request "POST" "/issues"
                      (form-urlencode-pairs
                       `(("title" . ,title) ("status" . "Open") ("priority" . "Low")
                         ("description" . "") ("csrf_token" . ,csrf)))
                      admin-cookie))
       (iid (path-last-segment (result-location r)))
       (path (string-append "/issues/" iid)))
  (test-assert "a non-ASCII title from a form is shown unchanged"
    (substring-index (utf8-raw title) (result-body (do-request "GET" path #f admin-cookie))))
  (post-multipart (string-append path "/comments")
                  `(("csrf_token" . ,(csrf-for path admin-cookie)) ("body" . ,comment))
                  `(("file" ,filename "text/plain" "x"))
                  admin-cookie)
  (let ((page (result-body (do-request "GET" path #f admin-cookie))))
    (test-assert "a non-ASCII comment from a multipart form is shown unchanged"
      (substring-index (utf8-raw comment) page))
    (test-assert "the non-ASCII file name is shown unchanged"
      (substring-index (utf8-raw filename) page)))))

;; 5b. CSRF negative test: missing token is rejected, and the state is unchanged
(let* ((path (string-append "/issues/" created-issue-id))
       (body (form-urlencode-pairs `(("body" . "Should never appear"))))
       (post-r (do-request "POST" (string-append path "/comments") body admin-cookie))
       (get-r (do-request "GET" path #f admin-cookie)))
  (test-assert "missing csrf token is rejected"
    (substring-index "Invalid request" (result-body post-r)))
  (test-assert "comment with missing csrf token was not persisted"
    (not (substring-index "Should never appear" (result-body get-r)))))

;; 6. Edit and delete
(let* ((edit-path (string-append "/issues/" created-issue-id "/edit"))
       (csrf (csrf-for edit-path admin-cookie))
       (body (form-urlencode-pairs
              `(("title" . "Updated Issue Title") ("status" . "Resolved")
                ("priority" . "Low") ("description" . "Updated description")
                ("csrf_token" . ,csrf))))
       (post-r (do-request "POST" edit-path body admin-cookie))
       (get-r (do-request "GET" (string-append "/issues/" created-issue-id) #f admin-cookie)))
  (test-assert "edited issue shows updated title"
    (substring-index "Updated Issue Title" (result-body get-r))))

(let* ((view-path (string-append "/issues/" created-issue-id))
       (delete-path (string-append view-path "/delete"))
       (csrf (csrf-for view-path admin-cookie))
       (body (form-urlencode-pairs `(("csrf_token" . ,csrf))))
       (post-r (do-request "POST" delete-path body admin-cookie))
       (get-r (do-request "GET" view-path #f admin-cookie)))
  (test-assert "deleted issue no longer shows its title on re-fetch"
    (not (substring-index "Updated Issue Title" (result-body get-r)))))

;; 7. Attachments: upload with a comment and on their own, list,
;; download, delete
(define all-bytes (list->string (map integer->char (iota 256))))

(let* ((admin-session (api:login admin-username admin-password 60))
       (admin-token (alist-ref 'id (cadr admin-session)))
       (issue-r (let* ((csrf (csrf-for "/issues/new" admin-cookie))
                       (body (form-urlencode-pairs
                              `(("title" . "Attachment Host Issue") ("status" . "Open")
                                ("priority" . "Medium") ("description" . "")
                                ("csrf_token" . ,csrf)))))
                  (do-request "POST" "/issues" body admin-cookie)))
       (iid (path-last-segment (result-location issue-r)))
       (view-path (string-append "/issues/" iid))
       (attachments (lambda ()
                      (cadr (api:issue-attachments admin-token iid)))))

  (let* ((csrf (csrf-for view-path admin-cookie))
         (r (post-multipart (string-append view-path "/comments")
                            `(("csrf_token" . ,csrf) ("body" . "comment with a file"))
                            `(("file" "bytes.bin" "application/octet-stream" ,all-bytes))
                            admin-cookie)))
    (test "a comment with a file redirects back to the issue" 302 (result-status r)))

  (let ((page (result-body (do-request "GET" view-path #f admin-cookie))))
    (test-assert "the comment is shown" (substring-index "comment with a file" page))
    (test-assert "its file is linked" (substring-index "bytes.bin" page))
    (test-assert "with its size" (substring-index "256 B" page)))

  (let* ((att (car (attachments)))
         (r (do-request "GET" (string-append "/attachments/" (alist-ref 'id att)) #f admin-cookie)))
    (test "the uploaded file belongs to the comment" #t (string? (alist-ref 'comment-id att)))
    (test "the uploader is the logged-in user" admin-username (alist-ref 'uploader att))
    (test "attachment download returns 200" 200 (result-status r))
    (test-assert "attachment content-disposition forces download"
      (let ((cd (result-header r "Content-Disposition")))
        (and cd (substring-index "attachment" cd))))
    (test "attachment download is marked nosniff" "nosniff"
          (result-header r "X-Content-Type-Options"))
    (test "attachment body round-trips byte for byte" all-bytes (result-body r)))

  (let* ((csrf (csrf-for view-path admin-cookie))
         (r (post-multipart (string-append view-path "/attachments")
                            `(("csrf_token" . ,csrf))
                            `(("file" "notes.txt" "text/plain" "issue-level notes"))
                            admin-cookie)))
    (test "a file attached to the issue redirects back" 302 (result-status r))
    (test "the issue now has two attachments" 2 (length (attachments)))
    (test-assert "the issue-level file has no comment"
      (find (lambda (a) (and (equal? (alist-ref 'filename a) "notes.txt")
                             (not (alist-ref 'comment-id a))))
            (attachments))))

  (let ((r (post-multipart (string-append view-path "/attachments")
                           '()
                           `(("file" "sneaky.txt" "text/plain" "no csrf"))
                           admin-cookie)))
    (test-assert "an upload without a CSRF token is rejected"
      (substring-index "Invalid request" (result-body r)))
    (test "and stores nothing" 2 (length (attachments))))

  (let* ((victim (car (attachments)))
         (csrf (csrf-for view-path admin-cookie))
         (r (do-request "POST" (string-append "/attachments/" (alist-ref 'id victim) "/delete")
                        (form-urlencode-pairs `(("csrf_token" . ,csrf)))
                        admin-cookie)))
    (test "deleting an attachment redirects to its issue" 302 (result-status r))
    (test "and removes it" 1 (length (attachments)))))

;; 8. Admin page rejects non-admin
(define plain-cookie #f)
(let* ((body (form-urlencode-pairs `(("username" . ,plain-username) ("password" . ,plain-password))))
       (r (do-request "POST" "/login" body)))
  (set! plain-cookie (result-cookie r)))

;; Each login gets its own CSRF token, with 128 random bits after the time.
(let ((admin-csrf (csrf-for "/issues/new" admin-cookie))
      (plain-csrf (csrf-for "/issues/new" plain-cookie)))
  (test "two logins get different csrf tokens" #f
        (string=? admin-csrf plain-csrf))
  (test "csrf token has prefix csrf-" #t (string-prefix? "csrf-" plain-csrf))
  (test "csrf token random part is 32 hex digits" 32
        (string-length (last (string-split plain-csrf "-")))))

(let ((r (do-request "GET" "/admin/users" #f plain-cookie)))
  (test-assert "non-admin sees permission-denied on /admin/users"
    (substring-index "do not have permission" (result-body r)))
  (test-assert "non-admin does not see the admin roster"
    (not (substring-index admin-username (result-body r)))))

;; 9. Admin list-users / assign-role flow
(let ((r (do-request "GET" "/admin/users" #f admin-cookie)))
  (test-assert "admin sees the plain user in the roster"
    (substring-index plain-username (result-body r))))

(let* ((roles-path (string-append "/admin/users/" plain-username "/roles"))
       (csrf (csrf-for roles-path admin-cookie))
       (assign-path (string-append "/admin/users/" plain-username "/assign-role"))
       (body (form-urlencode-pairs `(("role" . "admin") ("csrf_token" . ,csrf))))
       (post-r (do-request "POST" assign-path body admin-cookie))
       (get-r (do-request "GET" roles-path #f admin-cookie)))
  ;; Search for the role rendered as its own <li>, not just any
  ;; occurrence of "admin" -- the nav bar's /admin/users and
  ;; /admin/roles links already contain that substring on every page,
  ;; which would make a bare substring check pass unconditionally.
  (test-assert "assigned admin role now appears for the plain user"
    (substring-index "<li>admin</li>" (result-body get-r))))

;; 10. Notifications, watching and feeds: the plain user comments on the
;; admin's issue, and the admin is notified
(let* ((admin-token (alist-ref 'id (cadr (api:login admin-username admin-password 60))))
       (issue-r (let* ((csrf (csrf-for "/issues/new" admin-cookie))
                       (body (form-urlencode-pairs
                              `(("title" . "Notify Admin Issue") ("status" . "Open")
                                ("priority" . "Medium") ("description" . "")
                                ("csrf_token" . ,csrf)))))
                  (do-request "POST" "/issues" body admin-cookie)))
       (iid (path-last-segment (result-location issue-r)))
       (view-path (string-append "/issues/" iid)))
  (mark-all-read! (user-id (get-user admin-username)))
  (let ((csrf (csrf-for view-path plain-cookie)))
    (post-multipart (string-append view-path "/comments")
                    `(("csrf_token" . ,csrf) ("body" . "a note for the admin"))
                    '()
                    plain-cookie))

  (test-assert "the nav bar shows the unread count"
    (substring-index "Notifications (1)" (result-body (do-request "GET" "/issues" #f admin-cookie))))
  (let ((page (result-body (do-request "GET" "/notifications" #f admin-cookie))))
    (test-assert "the notifications page lists the comment"
      (substring-index "a note for the admin" page))
    (test-assert "and links to the issue" (substring-index view-path page))
    (test-assert "and shows the feed address" (substring-index "/notifications.atom" page)))

  (let* ((nid (alist-ref 'id (car (cadr (api:notifications admin-token)))))
         (csrf (csrf-for "/notifications" admin-cookie))
         (r (do-request "POST" (string-append "/notifications/" nid "/read")
                        (form-urlencode-pairs `(("csrf_token" . ,csrf))) admin-cookie)))
    (test "marking read redirects to the list" 302 (result-status r))
    (test-assert "and clears the count"
      (substring-index "Notifications (0)"
                       (result-body (do-request "GET" "/issues" #f admin-cookie)))))

  (test-assert "the commenter sees an Unwatch button"
    (substring-index "value=\"Unwatch\"" (result-body (do-request "GET" view-path #f plain-cookie))))
  (let* ((csrf (csrf-for view-path plain-cookie))
         (r (do-request "POST" (string-append view-path "/unwatch")
                        (form-urlencode-pairs `(("csrf_token" . ,csrf))) plain-cookie)))
    (test "unwatching redirects to the issue" 302 (result-status r))
    (test-assert "and the button becomes Watch"
      (substring-index "value=\"Watch\"" (result-body (do-request "GET" view-path #f plain-cookie)))))

  (let* ((token (cadr (api:feed-token admin-token)))
         (feed (do-request "GET" (string-append "/feeds/" token "/notifications.atom") #f #f))
         (issue-feed (do-request "GET" (string-append "/feeds/" token "/issues/" iid ".atom") #f #f)))
    (test "the notifications feed needs no login" 200 (result-status feed))
    (test-assert "it is served as Atom"
      (substring-index "application/atom+xml" (or (result-header feed "Content-Type") "")))
    (test-assert "it holds the comment"
      (substring-index "a note for the admin" (result-body feed)))
    (test "the issue feed" 200 (result-status issue-feed))
    (test-assert "holds the issue's events"
      (substring-index "<entry>" (result-body issue-feed)))
    (test "an unknown token is not found" 404
          (result-status (do-request "GET" "/feeds/not-a-token/notifications.atom" #f #f)))
    (test "an unknown issue is not found" 404
          (result-status (do-request "GET" (string-append "/feeds/" token "/issues/nope.atom")
                                     #f #f)))))

;; 10. Logout invalidates the bridge
(let* ((logout-csrf (csrf-for "/issues" admin-cookie))
       (body (form-urlencode-pairs `(("csrf_token" . ,logout-csrf))))
       (post-r (do-request "POST" "/logout" body admin-cookie))
       (get-r (do-request "GET" "/issues" #f admin-cookie)))
  (test "logout redirects" 302 (result-status post-r))
  (test "stale cookie after logout redirects to /login" 302 (result-status get-r))
  (test "stale cookie after logout points at /login" "/login" (result-location get-r)))

(test "server stops successfully" #t
      (begin (stop-web-server) (not (web-server-running?))))

(test-end "scrutiny-web")

(teardown-test-db!)

(test-exit)
