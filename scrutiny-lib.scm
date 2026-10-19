
;; Issue tracker library.
;;
;; Copyright 2025 Ivan Raikov.
;;
;; This program is free software: you can redistribute it and/or
;; modify it under the terms of the Lesser GNU General Public License as
;; published by the Free Software Foundation, either version 3 of the
;; License, or (at your option) any later version.
;;
;; This program is distributed in the hope that it will be useful, but
;; WITHOUT ANY WARRANTY; without even the implied warranty of
;; MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the GNU
;; General Public License for more details.
;;
;; A full copy of the GPL license can be found at

;; <http://www.gnu.org/licenses/>.
;;


(module scrutiny-lib
	
        (
         ;; Database initialization
         init-db ensure-db get-db *db-file*
         
         ;; Data conversion helpers
         json->fields fields->json
         json->attachments attachments->json
         
         ;; Issue CRUD operations
         save-issue get-issue delete-issue list-issues
         set-issue-creator! issue-creator
         
         ;; Comment operations
         save-comment get-comments-for-issue get-replies-for-comment
         set-comment-author-id! comment-author-id
         
         ;; Attachment operations
         make-attachment attachment?
         bytes->attachment file->attachment attachment->file
         save-attachment get-attachment get-attachment-metadata delete-attachment
         list-attachments-for-issue list-attachments-for-comment
         attachment-id attachment-issue-id attachment-comment-id
         attachment-filename attachment-content-type attachment-size
         attachment-sha256 attachment-uploader-id attachment-created-at
         attachment-data
         max-attachment-size safe-attachment-filename
         guess-content-type get-attachment-size
         format-file-size
         
         ;; Base types
         instance-config? make-instance-config 
         instance-config-name instance-config-home-path instance-config-field-defs
         
         issue? make-issue
         issue-id issue-timestamp issue-fields issue-comments
         
         comment? make-comment
         comment-id comment-author comment-timestamp comment-body comment-replies
         comment-attachments

         field-def? make-field-def
         field-def-name field-def-default field-def-type field-def-predicate field-def-filter
         
         field-type? field-type
         FieldText FieldSelect FieldMultiSelect FieldFile

         generate-id

         ;; Authentication
         set-auth-provider! current-auth-provider
         register-user authenticate-user get-user check-permission
         with-authenticated-user

         ;; Session management
         set-session-provider! current-session-provider
         create-session validate-session invalidate-session refresh-session
         login-user with-session with-user-session
         
         )


        
(import scheme (chicken base) (chicken string) (chicken format)
        (chicken time) (chicken port) (chicken random)
        (chicken file) (chicken pathname) (chicken io) (chicken blob)
        datatype json
        (prefix (only srfi-1 fold any every filter) list.)
        srfi-13
        srfi-69
        base64
        message-digest
        sha2
        sql-null
        (prefix sqlite3 sqlite3:)
        (only schema-migrations migrate-db!)
        auth-interface
        session-interface
        )


(define-record-type instance-config
  (make-instance-config name home-path field-defs )
  instance-config?
  (name        instance-config-name) 
  (home-path   instance-config-home-path) 
  (field-defs  instance-config-field-defs) 
  )


(define-record-type issue
  (make-issue id timestamp fields comments)
  issue?
  (id          issue-id) 
  (timestamp   issue-timestamp) 
  (fields      issue-fields) 
  (comments    issue-comments) 
  )


(define-record-type comment
  (make-comment id author timestamp body replies attachments)
  comment?
  (id          comment-id) 
  (author      comment-author) 
  (timestamp   comment-timestamp) 
  (body        comment-body) 
  (replies     comment-replies) 
  (attachments comment-attachments) 
  )

;; Attachment record.  An attachment is a file of an issue, attached to
;; the issue itself (comment-id #f) or to one of its comments.  data is a
;; blob of the file's bytes, or #f in records read without it.
(define-record-type attachment
  (make-attachment id issue-id comment-id filename content-type size sha256
                   uploader-id created-at data)
  attachment?
  (id           attachment-id)
  (issue-id     attachment-issue-id)
  (comment-id   attachment-comment-id)
  (filename     attachment-filename)
  (content-type attachment-content-type)
  (size         attachment-size)
  (sha256       attachment-sha256)
  (uploader-id  attachment-uploader-id)
  (created-at   attachment-created-at)
  (data         attachment-data)
  )


(define-record-type field-def
  (make-field-def name default type predicate filter)
  field-def?
  (name        field-def-name) 
  (default     field-def-default) 
  (type        field-def-type) 
  (predicate   field-def-predicate) 
  (filter      field-def-filter) 
  )


(define-datatype field-type field-type?
  (FieldText (s string?))
  (FieldSelect (choices pair?))
  (FieldMultiSelect (choices pair?))
  (FieldFile)
  )

;; A new identifier: the current time in seconds and 48 random bits from
;; the operating system, e.g. "1792367927-9ac2760064a0".  The random part
;; keeps identifiers made in the same second, in the same or in different
;; processes, apart.
(define (generate-id)
  (let ((bytes (random-bytes (make-blob 6))))
    (string-append
     (number->string (current-seconds))
     "-"
     (apply string-append
            (map (lambda (i)
                   (let ((h (number->string (char->integer (string-ref (blob->string bytes) i)) 16)))
                     (if (= (string-length h) 1) (string-append "0" h) h)))
                 '(0 1 2 3 4 5))))))


(define (alist-extend k v lst #!key (cmp eqv?) (extend cons) (initial list))
  (let loop ((lst lst))
    (cond ((null? lst)
           (list (cons k (initial v))))
          ((not (pair? lst))
           (error 'alist-extend "bad argument type" lst))
          (else
           (let ((a (car lst)))
             (cond ((not (pair? a))
                    (error 'alist-extend "bad argument type" a))
                   ((cmp k (car a))
                    (let ((u (cdr a)))
                      (cons (cons k (extend v u)) (cdr lst))))
                   (else
                    (cons a (loop (cdr lst))))))))))



(define (group-by foldf get-key seq  #!key (cmp eqv?))
  (let* ((groups (foldf (lambda (obj ax)
                          (alist-extend (get-key obj) obj ax cmp: cmp))
                        '() seq)))
    groups))

;; Session provider configuration
(define current-session-provider (make-parameter #f))

(define (set-session-provider! provider)
  (unless (session-provider? provider)
    (error 'set-session-provider! "Not a valid session provider"))
  (current-session-provider provider))

;; Session management functions
(define (create-session user-id #!optional ttl data)
  (unless (current-session-provider)
    (error 'create-session "No session provider configured"))
  (if ttl
      (if data
          ((session-provider-create (current-session-provider)) user-id ttl data)
          ((session-provider-create (current-session-provider)) user-id ttl))
      ((session-provider-create (current-session-provider)) user-id)))

(define (validate-session token)
  (unless (current-session-provider)
    (error 'validate-session "No session provider configured"))
  ((session-provider-validate (current-session-provider)) token))

(define (invalidate-session token)
  (unless (current-session-provider)
    (error 'invalidate-session "No session provider configured"))
  ((session-provider-invalidate (current-session-provider)) token))

(define (refresh-session token #!optional ttl)
  (unless (current-session-provider)
    (error 'refresh-session "No session provider configured"))
  (if ttl
      ((session-provider-refresh (current-session-provider)) token ttl)
      ((session-provider-refresh (current-session-provider)) token)))

;; Login function that creates a session
(define (login-user username password #!optional (ttl #f))
  (let ((user (authenticate-user username password)))
    (and user
         (create-session (user-id user) ttl))))

;; Session middleware
(define-syntax with-session
  (syntax-rules ()
    ((_ token body ...)
     (let ((session (validate-session token)))
       (if session
           (begin body ...)
           (error 'with-session "Invalid or expired session"))))))

(define-syntax with-user-session
  (syntax-rules ()
    ((_ token required-permission body ...)
     (let ((session (validate-session token)))
       (if session
           (let ((user (get-user (session-user-id session))))
             (if (and user (check-permission user required-permission))
                 (begin body ...)
                 (error 'with-user-session "Permission denied")))
           (error 'with-user-session "Invalid or expired session"))))))

;; Authentication provider configuration
(define current-auth-provider (make-parameter #f))

(define (set-auth-provider! provider)
  (unless (auth-provider? provider)
    (error 'set-auth-provider! "Not a valid auth provider"))
  (current-auth-provider provider))

;; Authentication utility functions
(define (register-user username email password . metadata)
  (unless (current-auth-provider)
    (error 'register-user "No authentication provider configured"))
  (apply (auth-provider-register (current-auth-provider))
         (list username email password 
               (if (null? metadata) '() (car metadata)))))

(define (authenticate-user username password)
  (unless (current-auth-provider)
    (error 'authenticate-user "No authentication provider configured"))
  ((auth-provider-authenticate (current-auth-provider)) username password))

(define (get-user id-or-username)
  (unless (current-auth-provider)
    (error 'get-user "No authentication provider configured"))
  ((auth-provider-get-user (current-auth-provider)) id-or-username))

(define (check-permission user permission)
  (unless (current-auth-provider)
    (error 'check-permission "No authentication provider configured"))
  ((auth-provider-check-permission (current-auth-provider)) user permission))

;; Authentication middleware for secure operations
(define-syntax with-authenticated-user
  (syntax-rules ()
    ((_ username password required-permission body ...)
     (let ((user (authenticate-user username password)))
       (if (and user (check-permission user required-permission))
           (begin body ...)
           (error 'with-authenticated-user 
                  "Authentication failed or permission denied"))))))

;; Database setup
(define *db-file* (make-parameter "scrutiny.db"))
(define *db* (make-parameter #f))

;; Open db-file and bring its schema up to the latest migration (see
;; schema-migrations.scm and docs/SCHEMA.md).
(define (init-db db-file)
  (let ((db (sqlite3:open-database db-file)))
    (migrate-db! db db-file: db-file
                 report: (lambda (msg)
                           (display msg (current-error-port))
                           (newline (current-error-port))))
    db))

(define (get-db)
  (*db*))

(define (ensure-db . rest)
  (let-optionals rest ((db-file #f))
     (if db-file (*db-file* db-file))
     (if (not (*db*))
         (*db* (init-db (*db-file*))))
     ))

;; Helper functions for data conversion

(define (json->fields json-str)
  (map (lambda (x)
         `(,(string->symbol (car x)) . ,(cdr x)))
       (vector->list
        (with-input-from-string json-str
          (lambda () (json-read)))))
  )

(define (fields->json fields)
  (with-output-to-string
    (lambda () (json-write (alist->hash-table fields)))))

(define (json->attachments json-str)
  (with-input-from-string json-str
    (lambda () (json-read))))

(define (attachments->json attachments)
  (with-output-to-string
    (lambda () (json-write attachments))))

;; CRUD operations for issues

(define (save-issue issue . rest)
  (let-optionals rest ((db-file #f))
  (ensure-db db-file)
  (let* ((id (issue-id issue))
         (timestamp (issue-timestamp issue))
         (fields (fields->json (issue-fields issue))))
    ;; An upsert rather than INSERT OR REPLACE, which would delete the row
    ;; and lose the columns this does not write, such as created_by.
    (sqlite3:execute (*db*) "
      INSERT INTO issues (id, timestamp, fields) VALUES (?, ?, ?)
      ON CONFLICT(id) DO UPDATE SET timestamp = excluded.timestamp,
                                    fields = excluded.fields"
      id timestamp fields)
    
    ;; Save comments
    (for-each (lambda (x) (save-comment x id)) (issue-comments issue))
    
    issue))
  )

(define (get-issue id . rest)
  (let-optionals rest ((db-file #f))
  (ensure-db db-file)
  ;; sqlite3:first-row throws when no row matches -- zero rows is a
  ;; valid, expected outcome for a lookup by id, so sqlite3:map-row +
  ;; (null? rows) is used instead (see CLAUDE.md, "Avoid
  ;; sqlite3:first-row for optional lookups").
  (let* ((rows (sqlite3:map-row
                (lambda row row)
                (*db*) "
                SELECT id, timestamp, fields
                FROM issues
                WHERE id = ?"
                id))
         (result (if (null? rows) #f (car rows))))
    (if result
        (let* ((id (car result))
               (timestamp (cadr result))
               (fields (json->fields (caddr result)))
               (comments (get-comments-for-issue id)))
          (make-issue id timestamp fields comments))
        #f)))
  )

;; Record user-id as the creator of the issue with the given id.
(define (set-issue-creator! id user-id)
  (ensure-db)
  (sqlite3:execute (*db*) "UPDATE issues SET created_by = ? WHERE id = ?" user-id id))

;; The id of the user who created the issue, or #f when unknown.
(define (issue-creator id)
  (ensure-db)
  (let ((rows (sqlite3:map-row (lambda (v) v) (*db*)
                               "SELECT created_by FROM issues WHERE id = ?" id)))
    (and (pair? rows) (not (sql-null? (car rows))) (car rows))))

;; Record user-id as the author of the comment with the given id.
(define (set-comment-author-id! id user-id)
  (ensure-db)
  (sqlite3:execute (*db*) "UPDATE comments SET author_id = ? WHERE id = ?" user-id id))

;; The id of the user who wrote the comment, or #f when unknown.
(define (comment-author-id id)
  (ensure-db)
  (let ((rows (sqlite3:map-row (lambda (v) v) (*db*)
                               "SELECT author_id FROM comments WHERE id = ?" id)))
    (and (pair? rows) (not (sql-null? (car rows))) (car rows))))

;; Delete an issue together with everything that belongs to it: its
;; attachments, comments, labels, relations, project links and watchers.
;; Its events and notifications are kept, so people can still read what
;; happened to it.
(define (delete-issue id)
  (ensure-db)
  (sqlite3:with-transaction
   (*db*)
   (lambda ()
     (for-each (lambda (sql) (sqlite3:execute (*db*) sql id))
               '("DELETE FROM attachments WHERE issue_id = ?"
                 "DELETE FROM comments WHERE issue_id = ?"
                 "DELETE FROM issue_labels WHERE issue_id = ?"
                 "DELETE FROM project_issues WHERE issue_id = ?"
                 "DELETE FROM issue_watchers WHERE issue_id = ?"
                 "DELETE FROM issues WHERE id = ?"))
     (sqlite3:execute (*db*)
                      "DELETE FROM issue_relations WHERE source_id = ? OR target_id = ?"
                      id id)
     #t)))

(define (list-issues . rest)
  (let-optionals rest ((db-file #f))
  (ensure-db db-file)
  (sqlite3:map-row
   (lambda row
     (let* ((id (car row))
            (timestamp (cadr row))
            (fields (json->fields (caddr row)))
            (comments (get-comments-for-issue id)))
       (make-issue id timestamp fields comments)))
   (*db*) "SELECT id, timestamp, fields
                 FROM issues
                 ORDER BY timestamp DESC"))
  )

;; Comment related functions

;; issue-id must be the id of the issue this comment (or, for a
;; recursive reply, its ultimate top-level comment) belongs to --
;; without it, issue_id was previously always stored as "", which
;; meant get-comments-for-issue's "WHERE issue_id = ?" could never
;; match a real id and comments silently vanished on any fresh reload.
(define (save-comment comment issue-id)
  (ensure-db)
  (let* ((id (comment-id comment))
         (author (comment-author comment))
         (timestamp (comment-timestamp comment))
         (body (comment-body comment))
         ;; comments.attachments is a legacy column; attachments live in
         ;; the attachments table.
         (attachments "[]")
         ;; '() is not a valid sqlite3 bind value (blob/number/boolean/
         ;; string/sql-null only) -- (sql-null) is, and unlike "" it
         ;; actually satisfies get-comments-for-issue's
         ;; "parent_id IS NULL" for top-level comments ("" is not NULL
         ;; in SQL, so that query would otherwise never match a
         ;; freshly-saved top-level comment).
         (parent-id (if (null? (comment-replies comment))
                      (sql-null)
                      (comment-id (car (comment-replies comment))))))
    ;; An upsert, so that re-saving a comment keeps its author_id.
    (sqlite3:execute (*db*) "
      INSERT INTO comments
      (id, issue_id, parent_id, author, timestamp, body, attachments)
      VALUES (?, ?, ?, ?, ?, ?, ?)
      ON CONFLICT(id) DO UPDATE SET
        issue_id = excluded.issue_id, parent_id = excluded.parent_id,
        author = excluded.author, timestamp = excluded.timestamp,
        body = excluded.body, attachments = excluded.attachments"
      id issue-id parent-id author timestamp body attachments)

    ;; Save replies recursively -- replies belong to the same issue.
    (for-each (lambda (r) (save-comment r issue-id)) (comment-replies comment))

    comment))

(define (get-comments-for-issue issue-id)
  (ensure-db)
  (sqlite3:map-row
   (lambda row
     (let* ((id (car row))
            (author (cadr row))
            (timestamp (caddr row))
            (body (cadddr row))
            (attachments (list-attachments-for-comment id))
            (replies (get-replies-for-comment id)))
       (make-comment id author timestamp body replies attachments)))
   (*db*) "SELECT id, author, timestamp, body, attachments
                 FROM comments
                 WHERE issue_id = ? AND parent_id IS NULL
                 ORDER BY timestamp ASC"
   issue-id))

(define (get-replies-for-comment comment-id)
  (ensure-db)
  (sqlite3:map-row
   (lambda row
     (let* ((id (car row))
            (author (cadr row))
            (timestamp (caddr row))
            (body (cadddr row))
            (attachments (list-attachments-for-comment id))
            (replies (get-replies-for-comment id)))
       (make-comment id author timestamp body replies attachments)))
   (*db*) "SELECT id, author, timestamp, body, attachments
                  FROM comments
                  WHERE parent_id = ?
                  ORDER BY timestamp ASC"
                  comment-id))

;; Attachment CRUD operations

;; Common content type mappings
(define *content-types*
  '(("txt"  . "text/plain")
    ("html" . "text/html")
    ("htm"  . "text/html")
    ("css"  . "text/css")
    ("js"   . "text/javascript")
    ("json" . "application/json")
    ("xml"  . "application/xml")
    ("pdf"  . "application/pdf")
    ("doc"  . "application/msword")
    ("docx" . "application/vnd.openxmlformats-officedocument.wordprocessingml.document")
    ("xls"  . "application/vnd.ms-excel")
    ("xlsx" . "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet")
    ("ppt"  . "application/vnd.ms-powerpoint")
    ("pptx" . "application/vnd.openxmlformats-officedocument.presentationml.presentation")
    ("zip"  . "application/zip")
    ("gz"   . "application/gzip")
    ("tar"  . "application/x-tar")
    ("rar"  . "application/vnd.rar")
    ("7z"   . "application/x-7z-compressed")
    ("png"  . "image/png")
    ("jpg"  . "image/jpeg")
    ("jpeg" . "image/jpeg")
    ("gif"  . "image/gif")
    ("bmp"  . "image/bmp")
    ("svg"  . "image/svg+xml")
    ("ico"  . "image/x-icon")
    ("mp3"  . "audio/mpeg")
    ("wav"  . "audio/wav")
    ("ogg"  . "audio/ogg")
    ("mp4"  . "video/mp4")
    ("avi"  . "video/x-msvideo")
    ("mov"  . "video/quicktime")
    ("wmv"  . "video/x-ms-wmv")
    ("mkv"  . "video/x-matroska")
    ("webm" . "video/webm")
    ("py"   . "text/x-python")
    ("c"    . "text/x-c")
    ("h"    . "text/x-c")
    ("cpp"  . "text/x-c++")
    ("hpp"  . "text/x-c++")
    ("java" . "text/x-java")
    ("rb"   . "text/x-ruby")
    ("go"   . "text/x-go")
    ("rs"   . "text/x-rust")
    ("sh"   . "text/x-shellscript")
    ("scm"  . "text/x-scheme")
    ("ss"   . "text/x-scheme")
    ))

;; Guess content type from filename extension
(define (guess-content-type filename)
  (let* ((ext (pathname-extension filename))
         (type (and ext (assoc (string-downcase ext) *content-types*))))
    (if type
        (cdr type)
        "application/octet-stream")))

;; The largest attachment, in bytes, that save-attachment accepts.
(define max-attachment-size (make-parameter (* 10 1024 1024)))

;; Signal an error whose message is tag (e.g. "attachment-too-large"), so
;; that the API layer reports it as (error tag).
(define (attachment-error location tag . args)
  (apply error location tag args))

(define (null->false x) (if (sql-null? x) #f x))
(define (false->null x) (or x (sql-null)))

;; A file name that is safe to store and to offer in a download: no
;; directory part, no control characters, quotes or slashes, and never
;; empty, "." or "..".
(define (safe-attachment-filename name)
  (let* ((base (pathname-strip-directory (string-translate name "\\" "/")))
         (clean (list->string
                 (list.filter (lambda (c)
                                (and (char>=? c #\space)
                                     (not (char=? c #\delete))
                                     (not (memv c '(#\" #\/ #\\)))))
                              (string->list base))))
         (trimmed (string-trim-both clean)))
    (if (or (string-null? trimmed) (member trimmed '("." "..")))
        "attachment"
        trimmed)))

(define (bytes-sha256 bytes)
  (message-digest-blob (sha256-primitive) bytes))

;; Make an attachment of issue-id holding bytes (a blob or a string).
;; When comment-id is given the file belongs to that comment of the
;; issue; uploader-id names the user adding it.
(define (bytes->attachment issue-id filename content-type bytes
                           #!key (comment-id #f) (uploader-id #f) (id #f))
  (let ((data (if (string? bytes) (string->blob bytes) bytes))
        (name (safe-attachment-filename filename)))
    (make-attachment (or id (generate-id))
                     issue-id
                     comment-id
                     name
                     (or content-type (guess-content-type name))
                     (blob-size data)
                     (bytes-sha256 data)
                     uploader-id
                     (current-seconds)
                     data)))

;; Read the file at filepath into an attachment of issue-id.
(define (file->attachment filepath issue-id
                          #!key (comment-id #f) (uploader-id #f) (id #f))
  (unless (and (file-exists? filepath) (not (directory-exists? filepath)))
    (error 'file->attachment "File not found" filepath))
  (let ((bytes (call-with-input-file filepath
                 (lambda (port) (or (read-string #f port) ""))
                 #:binary)))
    (bytes->attachment issue-id filepath #f bytes
                       comment-id: comment-id uploader-id: uploader-id id: id)))

(define (row-exists? sql . args)
  (not (null? (apply sqlite3:map-row (lambda (val) val) (*db*) sql args))))

;; Store a new attachment.  The issue must exist and, when the attachment
;; names a comment, that comment must belong to the issue.  Files larger
;; than (max-attachment-size) are refused.
(define (save-attachment att)
  (ensure-db)
  (unless (row-exists? "SELECT 1 FROM issues WHERE id = ?" (attachment-issue-id att))
    (attachment-error 'save-attachment "issue-not-found" (attachment-issue-id att)))
  (when (and (attachment-comment-id att)
             (not (row-exists? "SELECT 1 FROM comments WHERE id = ? AND issue_id = ?"
                               (attachment-comment-id att) (attachment-issue-id att))))
    (attachment-error 'save-attachment "comment-not-found" (attachment-comment-id att)))
  (when (> (attachment-size att) (max-attachment-size))
    (attachment-error 'save-attachment "attachment-too-large"
                      (attachment-size att) (max-attachment-size)))
  (sqlite3:execute (*db*) "
    INSERT INTO attachments
      (id, issue_id, comment_id, filename, content_type, size, sha256,
       uploader_id, created_at, data)
    VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)"
    (attachment-id att)
    (attachment-issue-id att)
    (false->null (attachment-comment-id att))
    (attachment-filename att)
    (attachment-content-type att)
    (attachment-size att)
    (attachment-sha256 att)
    (false->null (attachment-uploader-id att))
    (attachment-created-at att)
    (attachment-data att))
  att)

(define attachment-metadata-columns
  "id, issue_id, comment_id, filename, content_type, size, sha256, uploader_id, created_at")

;; An attachment record from a row of attachment-metadata-columns,
;; followed by data when present.
(define (row->attachment id issue-id comment-id filename content-type size sha256
                         uploader-id created-at #!optional (data #f))
  (make-attachment id issue-id (null->false comment-id) filename content-type
                   size sha256 (null->false uploader-id) created-at data))

(define (first-or-false rows) (if (null? rows) #f (car rows)))

;; The attachment with the given id, including its data, or #f.
(define (get-attachment id)
  (ensure-db)
  (first-or-false
   (sqlite3:map-row row->attachment (*db*)
                    (string-append "SELECT " attachment-metadata-columns
                                   ", data FROM attachments WHERE id = ?")
                    id)))

;; The attachment with the given id without its data, or #f.
(define (get-attachment-metadata id)
  (ensure-db)
  (first-or-false
   (sqlite3:map-row row->attachment (*db*)
                    (string-append "SELECT " attachment-metadata-columns
                                   " FROM attachments WHERE id = ?")
                    id)))

;; Delete the attachment with the given id; #t when it existed.
(define (delete-attachment id)
  (ensure-db)
  (and (row-exists? "SELECT 1 FROM attachments WHERE id = ?" id)
       (begin
         (sqlite3:execute (*db*) "DELETE FROM attachments WHERE id = ?" id)
         #t)))

;; Every attachment of an issue, on the issue itself or on one of its
;; comments, oldest first, without data.
(define (list-attachments-for-issue issue-id)
  (ensure-db)
  (sqlite3:map-row row->attachment (*db*)
                   (string-append "SELECT " attachment-metadata-columns
                                  " FROM attachments WHERE issue_id = ?"
                                  " ORDER BY created_at, filename")
                   issue-id))

;; The attachments of one comment, oldest first, without data.
(define (list-attachments-for-comment comment-id)
  (ensure-db)
  (sqlite3:map-row row->attachment (*db*)
                   (string-append "SELECT " attachment-metadata-columns
                                  " FROM attachments WHERE comment_id = ?"
                                  " ORDER BY created_at, filename")
                   comment-id))

;; Write the data of att (which must include it) to output-path.  When
;; output-path is a directory the file is named after the attachment.  An
;; existing file is replaced only when overwrite is true.  Returns the
;; path written.
(define (attachment->file att output-path #!key (overwrite #f))
  (let ((full-path (if (directory-exists? output-path)
                       (make-pathname output-path
                                      (safe-attachment-filename (attachment-filename att)))
                       output-path)))
    (when (and (file-exists? full-path) (not overwrite))
      (error 'attachment->file "file-exists" full-path))
    (let ((dir (pathname-directory full-path)))
      (when dir (create-directory dir #t)))
    (call-with-output-file full-path
      (lambda (port) (write-string (blob->string (attachment-data att)) #f port))
      #:binary)
    full-path))

(define (get-attachment-size att)
  (attachment-size att))

;; A size in bytes for people to read: "512 B", "1.5 KB", "3.0 MB".
(define (format-file-size bytes)
  (define (one-decimal x unit)
    (let ((tenths (inexact->exact (round (* x 10)))))
      (string-append (number->string (quotient tenths 10)) "."
                     (number->string (remainder tenths 10)) " " unit)))
  (cond ((< bytes 1024) (string-append (number->string bytes) " B"))
        ((< bytes (* 1024 1024)) (one-decimal (/ bytes 1024) "KB"))
        ((< bytes (* 1024 1024 1024)) (one-decimal (/ bytes (* 1024 1024)) "MB"))
        (else (one-decimal (/ bytes (* 1024 1024 1024)) "GB"))))

)
