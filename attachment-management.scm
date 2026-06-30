;; Attachment management module for Scrutiny issue tracker
;;
;; Provides functions for handling file attachments to comments.
;; Files are stored as base64-encoded strings in the database,
;; allowing binary data to be represented as text for SQLite storage.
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

(module attachment-management

 (
  ;; Attachment record
  attachment? make-attachment
  attachment-id
  attachment-comment-id
  attachment-filename
  attachment-content-type
  attachment-data

  ;; Database initialization
  init-attachment-db

  ;; CRUD operations
  save-attachment
  get-attachment
  delete-attachment
  list-attachments-for-comment
  get-attachment-metadata

  ;; File utilities
  file->attachment
  attachment->file
  get-attachment-size

  ;; Content type detection
  guess-content-type
  )

 (import scheme (chicken base) (chicken string) (chicken format)
         (chicken file) (chicken port) (chicken time)
         (chicken blob) (chicken bitwise)
         srfi-1
         srfi-13
         srfi-69
         base64
         (prefix sqlite3 sqlite3:)
         scrutiny-lib
         )

;; Attachment record
;; id: string - unique identifier
;; comment-id: string - ID of the parent comment
;; filename: string - original filename
;; content-type: string - MIME type
;; data: string - base64-encoded file content
(define-record-type attachment
  (make-attachment id comment-id filename content-type data)
  attachment?
  (id           attachment-id)
  (comment-id   attachment-comment-id)
  (filename     attachment-filename)
  (content-type attachment-content-type)
  (data         attachment-data)
  )

;; Initialize attachment-related database tables
;; (called automatically by scrutiny-lib's init-db, but can be called manually)
(define (init-attachment-db db)
  (sqlite3:execute db "
    CREATE TABLE IF NOT EXISTS attachments (
      id TEXT PRIMARY KEY,
      comment_id TEXT NOT NULL,
      filename TEXT NOT NULL,
      content_type TEXT,
      data TEXT NOT NULL,
      created_at INTEGER DEFAULT (strftime('%s', 'now')),
      FOREIGN KEY(comment_id) REFERENCES comments(id) ON DELETE CASCADE
    );")

  ;; Create index for faster lookups by comment
  (sqlite3:execute db "
    CREATE INDEX IF NOT EXISTS idx_attachments_comment_id
    ON attachments(comment_id);")
  )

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
    ("flv"  . "video/x-flv")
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

;; Read a file and create an attachment record
;; Returns an attachment record ready to be saved
(define (file->attachment filepath comment-id #!optional (attachment-id #f))
  (unless (file-exists? filepath)
    (error 'file->attachment "File not found" filepath))

  (let* ((filename (pathname-strip-directory filepath))
         (content-type (guess-content-type filename))
         (data (with-input-from-file filepath
                 (lambda ()
                   ;; Read binary data and encode as base64
                   (let ((port (current-input-port))
                         (chunks '()))
                     (let loop ((chunk (read-string 4096 port)))
                       (if (eof-object? chunk)
                           (base64-encode (string-concatenate (reverse chunks)))
                           (begin
                             (set! chunks (cons chunk chunks))
                             (loop (read-string 4096 port)))))))))
         (id (or attachment-id (generate-id))))
    (make-attachment id comment-id filename content-type data)))

;; Save an attachment to the database
(define (save-attachment attachment)
  (let ((db (get-db)))
    (unless db
      (error 'save-attachment "Database not initialized"))

    ;; Ensure the comment exists
    (let ((comment-exists
           (not (null? (sqlite3:map-row
                        (lambda (val) val)
                        db "SELECT 1 FROM comments WHERE id = ?"
                        (attachment-comment-id attachment))))))

      (unless comment-exists
        (error 'save-attachment "Comment not found"
               (attachment-comment-id attachment)))

      ;; Insert or replace the attachment
      (sqlite3:execute db "
        INSERT OR REPLACE INTO attachments
        (id, comment_id, filename, content_type, data)
        VALUES (?, ?, ?, ?, ?)"
        (attachment-id attachment)
        (attachment-comment-id attachment)
        (attachment-filename attachment)
        (attachment-content-type attachment)
        (attachment-data attachment))

      attachment)))

;; Retrieve an attachment from the database
(define (get-attachment attachment-id)
  (let ((db (get-db)))
    (unless db
      (error 'get-attachment "Database not initialized"))

    (let ((rows (sqlite3:map-row
                 (lambda (id comment-id filename content-type data)
                   (make-attachment id comment-id filename content-type data))
                 db "
                 SELECT id, comment_id, filename, content_type, data
                 FROM attachments
                 WHERE id = ?"
                 attachment-id)))
      (if (null? rows)
          #f
          (car rows)))))

;; Get attachment metadata without the data (for listing)
(define (get-attachment-metadata attachment-id)
  (let ((db (get-db)))
    (unless db
      (error 'get-attachment-metadata "Database not initialized"))

    (let ((rows (sqlite3:map-row
                 (lambda (id comment-id filename content-type)
                   (list id comment-id filename content-type))
                 db "
                 SELECT id, comment_id, filename, content_type
                 FROM attachments
                 WHERE id = ?"
                 attachment-id)))
      (if (null? rows)
          #f
          (car rows)))))

;; Delete an attachment from the database
(define (delete-attachment attachment-id)
  (let ((db (get-db)))
    (unless db
      (error 'delete-attachment "Database not initialized"))

    (let ((attachment (get-attachment attachment-id)))
      (if attachment
          (begin
            (sqlite3:execute db "
              DELETE FROM attachments
              WHERE id = ?"
              attachment-id)
            #t)
          #f))))

;; List all attachments for a comment
;; Returns a list of (id comment-id filename content-type) tuples
(define (list-attachments-for-comment comment-id)
  (let ((db (get-db)))
    (unless db
      (error 'list-attachments-for-comment "Database not initialized"))

    (sqlite3:map-row
     (lambda (id cid filename content-type)
       (list id cid filename content-type))
     db "
     SELECT id, comment_id, filename, content_type
     FROM attachments
     WHERE comment_id = ?
     ORDER BY filename"
     comment-id)))

;; Write attachment data to a file
;; Returns the full path written
(define (attachment->file attachment output-path)
  (let* ((data (attachment-data attachment))
         (decoded (base64-decode data))
         (full-path (if (directory-exists? output-path)
                        (make-pathname output-path (attachment-filename attachment))
                        output-path)))

    ;; Ensure directory exists
    (let ((dir (pathname-directory full-path)))
      (when dir
        (create-directory dir #t)))

    ;; Write decoded data
    (with-output-to-file full-path
      (lambda ()
        (write-string decoded)))

    full-path))

;; Get the decoded size of an attachment in bytes
(define (get-attachment-size attachment)
  (let ((data (attachment-data attachment)))
    ;; Base64 encoding is ~4/3 the size of original
    ;; More precisely: ceiling(n/3) * 4, where n is original size
    (inexact->exact
     (floor (* 0.75 (string-length data))))))

;; Format file size for human-readable display
(define (format-file-size bytes)
  (cond ((< bytes 1024)
         (format "~A B" bytes))
        ((< bytes (* 1024 1024))
         (format "~,1f KB" (/ bytes 1024.0)))
        ((< bytes (* 1024 1024 1024))
         (format "~,1f MB" (/ bytes (* 1024.0 1024.0))))
        (else
         (format "~,1f GB" (/ bytes (* 1024.0 1024.0 1024.0))))))

)