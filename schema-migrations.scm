;; schema-migrations.scm
;;
;; Versioned, forward-only schema migrations for the Scrutiny SQLite
;; database.
;;
;; The migrations are the files migrations/NNNN_name.sql.  They are
;; read when this module is compiled and integrated inside it, so an
;; installed Scrutiny always knows exactly which schema versions it
;; understands.  A change to the schema is always a new migrations
;; file with the next number.
;;
;; Each database records the migrations applied to it in the table
;; _scrutiny_migrations, one row per version with the SHA-384 checksum
;; of the file that was run.  migrate-db! compares that record with
;; the embedded migrations and then:
;;
;;   * applies the missing ones in ascending order, each inside its own
;;     BEGIN IMMEDIATE transaction together with its bookkeeping row, after
;;     taking a backup of a file-backed database that already holds data;
;;
;;   * refuses a database that records a version this build does not know
;;     (the database is newer than the code), a version whose checksum
;;     differs from the embedded file (a committed migration was edited),
;;     or a failed migration (the database is dirty).
;;
;; A database created before versioning has tables but no bookkeeping
;; table.  It is adopted at the highest version whose schema shape (tables,
;; columns and indices) it matches exactly, and migrated forward from
;; there.  A database of any other shape is refused with a description of
;; the differences.
;;
;; PRAGMA user_version mirrors the latest applied version so that the
;; version can be read with the sqlite3 shell alone.
;;
;; Migrations may call two SQL functions that SQLite lacks and that this
;; module defines on every database it migrates:
;;
;;   scrutiny_unbase64(text)  the bytes a base64 string encodes, as a BLOB
;;   scrutiny_sha256(blob)    the SHA-256 of a BLOB, as lowercase hex
;;
;; Committed migrations depend on them, so their meaning never changes.

(module schema-migrations
        (
         ;; Embedded migrations
         migration?
         migration-version
         migration-description
         migration-sql
         migration-checksum
         migrations
         latest-version
         migration-lock-line

         ;; Schema status
         schema-status
         schema-status?
         status-empty
         status-legacy
         status-up-to-date
         status-behind
         status-ahead
         status-dirty
         status-edited
         database-status
         status-empty?
         status-legacy?
         schema-status->string
         applied-version

         ;; Migration errors
         migration-error
         migration-error?
         version-missing
         version-mismatch
         dirty-migration
         execute-failed
         legacy-shape-mismatch
         migration-error->string
         migration-condition?
         migration-condition-error

         ;; Operations
         migrate-db!
         backup-db!
         schema-shape
         verify-schema
         execute-script!
         )

        (import scheme
                (scheme base)
                (chicken base)
                (chicken bytevector)
                (chicken condition)
                (chicken file)
                (chicken pathname)
                (chicken sort)
                (chicken string)
                (chicken time)
                (chicken time posix)
                srfi-1
                srfi-13
                datatype
                matchable
                message-digest
                sha2
                base64
                sql-null
                (prefix locked-sqlite3 sqlite3:))

        (import-for-syntax (chicken file)
                           (chicken io)
                           (chicken irregex)
                           (chicken pathname)
                           (chicken sort))


;;; Embedded migrations

;; Expands to a quoted list of (version description sql) entries, one per
;; file NNNN_name.sql in the migrations directory, read at compile time
;; and sorted by version.  The description is the name with underscores
;; turned into spaces.
(define-syntax embedded-migrations
  (er-macro-transformer
   (lambda (x r c)
     (let* ((dir   "migrations")
            (files (sort (let loop ((fs (directory dir)) (acc '()))
                           (cond ((null? fs) acc)
                                 ((irregex-match "[0-9]{4}_[a-z0-9_]+\\.sql" (car fs))
                                  (loop (cdr fs) (cons (car fs) acc)))
                                 (else (loop (cdr fs) acc))))
                         string<?))
            (entry (lambda (f)
                     (list (string->number (substring f 0 4))
                           (list->string
                            (map (lambda (ch) (if (char=? ch #\_) #\space ch))
                                 (string->list
                                  (substring f 5 (- (string-length f) 4)))))
                           (call-with-input-file (make-pathname dir f)
                             (lambda (p) (read-string #f p)))))))
       `(,(r 'quote) ,(map entry files))))))

(define-record-type migration
  (make-migration version description sql checksum)
  migration?
  (version     migration-version)
  (description migration-description)
  (sql         migration-sql)
  (checksum    migration-checksum))

(define (sql-checksum sql)
  (message-digest-string (sha384-primitive) sql))

(define migrations
  (map (match-lambda
         ((version description sql)
          (make-migration version description sql (sql-checksum sql))))
       (embedded-migrations)))

(define latest-version
  (fold (lambda (m acc) (max (migration-version m) acc)) 0 migrations))

(define (find-migration version)
  (find (lambda (m) (= (migration-version m) version)) migrations))

;; The line migrations.lock holds for a migration: "NNNN description sha384".
(define (migration-lock-line m)
  (string-append (string-pad (number->string (migration-version m)) 4 #\0)
                 " " (migration-description m)
                 " " (migration-checksum m)))


;;; Schema status and migration errors

(define-datatype schema-status schema-status?
  (status-empty)                       ; no tables at all
  (status-legacy)                      ; tables, but no bookkeeping table
  (status-up-to-date (version integer?))
  (status-behind     (version integer?) (pending list?))
  (status-ahead      (version integer?))   ; records a version unknown here
  (status-dirty      (version integer?))   ; records a failed migration
  (status-edited     (version integer?)))  ; checksum differs from the file

(define-datatype migration-error migration-error?
  (version-missing       (version integer?))
  (version-mismatch      (version integer?))
  (dirty-migration       (version integer?))
  (execute-failed        (version integer?) (message string?))
  (legacy-shape-mismatch (diff list?)))

(define (schema-status->string st)
  (cases schema-status st
    (status-empty () "empty database")
    (status-legacy () "unversioned database created before schema versioning")
    (status-up-to-date (v)
      (string-append "up to date at version " (number->string v)))
    (status-behind (v pending)
      (string-append "at version " (number->string v)
                     ", pending: "
                     (string-intersperse
                      (map (lambda (m)
                             (string-append (number->string (migration-version m))
                                            " " (migration-description m)))
                           pending)
                      ", ")))
    (status-ahead (v)
      (string-append "database records version " (number->string v)
                     ", which this build of Scrutiny does not know (latest "
                     (number->string latest-version) "); use a newer build"))
    (status-dirty (v)
      (string-append "migration " (number->string v)
                     " is recorded as failed; restore a backup"))
    (status-edited (v)
      (string-append "migration " (number->string v)
                     " differs from the one applied to this database"))))

(define (migration-error->string err)
  (cases migration-error err
    (version-missing (v)
      (schema-status->string (status-ahead v)))
    (version-mismatch (v)
      (schema-status->string (status-edited v)))
    (dirty-migration (v)
      (schema-status->string (status-dirty v)))
    (execute-failed (v msg)
      (string-append "migration " (number->string v) " failed: " msg))
    (legacy-shape-mismatch (diff)
      (string-append "unversioned database matches no known schema version:\n  "
                     (string-intersperse diff "\n  ")))))

;; Signal err as a condition that is both an ordinary exn, so existing
;; handlers print its message, and a schema-migration condition carrying
;; the migration-error value.
(define (raise-migration-error err)
  (abort (make-composite-condition
          (make-property-condition 'exn
                                   'location 'migrate-db!
                                   'message (migration-error->string err)
                                   'arguments '())
          (make-property-condition 'schema-migration 'error err))))

(define migration-condition? (condition-predicate 'schema-migration))
(define migration-condition-error
  (condition-property-accessor 'schema-migration 'error))


;;; Database inspection

(define bookkeeping-table "_scrutiny_migrations")

(define (user-tables db)
  (sqlite3:map-row (lambda (name) name) db
                   "SELECT name FROM sqlite_master
                    WHERE type = 'table' AND name NOT LIKE 'sqlite_%'
                      AND name <> ? ORDER BY name"
                   bookkeeping-table))

(define (has-bookkeeping? db)
  (not (null? (sqlite3:map-row (lambda (name) name) db
                               "SELECT name FROM sqlite_master
                                WHERE type = 'table' AND name = ?"
                               bookkeeping-table))))

(define (create-bookkeeping! db)
  (sqlite3:execute db (string-append "
    CREATE TABLE IF NOT EXISTS " bookkeeping-table " (
      version        INTEGER PRIMARY KEY,
      description    TEXT NOT NULL,
      installed_on   INTEGER NOT NULL,
      success        INTEGER NOT NULL,
      checksum       TEXT NOT NULL,
      execution_time INTEGER NOT NULL
    );")))

;; Applied migrations as a list of (version checksum success?).
(define (applied-rows db)
  (if (has-bookkeeping? db)
      (sqlite3:map-row (lambda (v c s) (list v c (not (eqv? s 0)))) db
                       (string-append "SELECT version, checksum, success FROM "
                                      bookkeeping-table " ORDER BY version"))
      '()))

(define (applied-version db)
  (fold (lambda (row acc) (max (car row) acc)) 0 (applied-rows db)))

(define (database-status db)
  (if (not (has-bookkeeping? db))
      (if (null? (user-tables db)) (status-empty) (status-legacy))
      (let* ((rows    (applied-rows db))
             (current (fold (lambda (row acc) (max (car row) acc)) 0 rows))
             (failed  (find (lambda (row) (not (third row))) rows))
             (unknown (find (lambda (row) (not (find-migration (car row)))) rows))
             (edited  (find (lambda (row)
                              (let ((m (find-migration (car row))))
                                (and m (not (string=? (cadr row)
                                                      (migration-checksum m))))))
                            rows)))
        (cond (failed  (status-dirty (car failed)))
              (unknown (status-ahead (fold (lambda (row acc) (max (car row) acc)) 0
                                           (filter (lambda (row)
                                                     (not (find-migration (car row))))
                                                   rows))))
              (edited  (status-edited (car edited)))
              (else
               (let ((pending (remove (lambda (m) (assv (migration-version m) rows))
                                      migrations)))
                 (if (null? pending)
                     (status-up-to-date current)
                     (status-behind current pending))))))))


;;; Schema shape

;; A comparable description of the schema: an alist of
;; (table . columns) entries, each column (name type notnull default pk),
;; followed by (index name table columns) entries.  SQLite's automatic
;; indices and the bookkeeping table are left out.
(define (schema-shape db)
  (define (null->false x) (if (sql-null? x) #f x))
  (let ((tables (map (lambda (t)
                       (cons t (sqlite3:map-row
                                (lambda (cid name type notnull dflt pk)
                                  (list name type notnull (null->false dflt) pk))
                                db (string-append "PRAGMA table_info(\"" t "\")"))))
                     (user-tables db)))
        (indices (sqlite3:map-row
                  (lambda (name table)
                    (list 'index name table
                          (sqlite3:map-row (lambda (seqno cid col) col) db
                                           (string-append "PRAGMA index_info(\""
                                                          name "\")"))))
                  db
                  "SELECT name, tbl_name FROM sqlite_master
                   WHERE type = 'index' AND name NOT LIKE 'sqlite_autoindex_%'
                   ORDER BY name")))
    (append tables indices)))

;; Differences between an expected and an actual shape, as readable
;; strings; empty when they are the same.
(define (shape-diff expected actual)
  (define (key entry) (if (eq? (car entry) 'index) (cadr entry) (car entry)))
  (define (label entry)
    (if (eq? (car entry) 'index)
        (string-append "index " (cadr entry))
        (string-append "table " (car entry))))
  (define (columns entry)
    (string-intersperse
     (map (match-lambda
            ((name type notnull dflt pk)
             (string-append name " " type
                            (if (eqv? notnull 1) " NOT NULL" "")
                            (if dflt (string-append " DEFAULT " dflt) "")
                            (if (eqv? pk 0) "" " PK"))))
          (cdr entry))
     ", "))
  (define (describe entry)
    (if (eq? (car entry) 'index)
        (string-append "(" (string-intersperse (cadddr entry) ", ")
                       ") on " (caddr entry))
        (string-append "(" (columns entry) ")")))
  (define (lookup entry shape)
    (find (lambda (e) (and (eq? (eq? (car e) 'index) (eq? (car entry) 'index))
                           (string=? (key e) (key entry))))
          shape))
  (append
   (filter-map (lambda (e)
                 (let ((a (lookup e actual)))
                   (cond ((not a) (string-append "missing " (label e)))
                         ((equal? a e) #f)
                         (else (string-append (label e) ": expected " (describe e)
                                              ", found " (describe a))))))
               expected)
   (filter-map (lambda (a)
                 (and (not (lookup a expected))
                      (string-append "unexpected " (label a))))
               actual)))

;; The shape produced by applying migrations 1..version to an empty
;; in-memory database.
(define (shape-at version)
  (let ((mem (sqlite3:open-database ":memory:")))
    (register-migration-functions! mem)
    (for-each (lambda (m)
                (when (<= (migration-version m) version)
                  (execute-script! mem (migration-sql m))))
              migrations)
    (schema-shape mem)))

;; Differences between db and the schema the migrations it records
;; produce; empty when db is exactly as its recorded version describes.
(define (verify-schema db)
  (shape-diff (shape-at (applied-version db)) (schema-shape db)))


;;; Running migrations

;; Define the SQL functions migrations may use (see the module comment).
(define (register-migration-functions! db)
  (sqlite3:define-function db "scrutiny_unbase64" 1
                           (lambda (s) (string->latin1 (base64-decode s))))
  (sqlite3:define-function db "scrutiny_sha256" 1
                           (lambda (b)
                             (message-digest-bytevector (sha256-primitive)
                                                        (if (string? b) (string->utf8 b) b)))))

;; sql with its leading whitespace and SQL comments removed.
(define (skip-blanks sql)
  (let loop ((s (string-trim sql)))
    (cond ((string-prefix? "--" s)
           (let ((nl (string-index s #\newline)))
             (if nl (loop (string-trim (substring s (+ nl 1)))) "")))
          ((string-prefix? "/*" s)
           (let ((end (string-contains s "*/")))
             (if end (loop (string-trim (substring s (+ end 2)))) "")))
          (else s))))

;; Run every statement in sql, one at a time.  Each statement is
;; finalized after it runs.  When a statement fails, finalizing it
;; signals the same failure again; that second signal is ignored, and the
;; original error is re-signalled after the statement is finalized, so
;; that callers see exactly one error.
(define (execute-script! db sql)
  (let loop ((rest (skip-blanks sql)))
    (unless (string-null? rest)
      (let-values (((stmt tail) (sqlite3:prepare db rest)))
        (handle-exceptions e
            (begin (handle-exceptions ignored #f (sqlite3:finalize! stmt))
                   (abort e))
          (sqlite3:execute stmt))
        (sqlite3:finalize! stmt)
        (loop (skip-blanks tail))))))

(define (exn-message e)
  (if ((condition-predicate 'exn) e)
      ((condition-property-accessor 'exn 'message) e)
      "unknown error"))

;; Run thunk inside BEGIN IMMEDIATE ... COMMIT; roll back and re-signal on
;; any error.  The IMMEDIATE lock keeps two processes from migrating the
;; same database at once, and the database lock keeps other threads off
;; the connection meanwhile.
(define (with-write-lock db thunk)
  (sqlite3:call-with-db-lock
   (lambda ()
     (sqlite3:execute db "BEGIN IMMEDIATE TRANSACTION;")
     (handle-exceptions e
         (begin (sqlite3:execute db "ROLLBACK TRANSACTION;")
                (abort e))
       (let ((result (thunk)))
         (sqlite3:execute db "COMMIT TRANSACTION;")
         result)))))

(define (record-migration! db m elapsed)
  (sqlite3:execute db (string-append "INSERT INTO " bookkeeping-table "
      (version, description, installed_on, success, checksum, execution_time)
      VALUES (?, ?, ?, 1, ?, ?)")
                   (migration-version m) (migration-description m)
                   (current-seconds) (migration-checksum m) elapsed)
  (sqlite3:execute db (string-append "PRAGMA user_version = "
                                     (number->string (migration-version m)))))

(define (already-applied? db m)
  (not (null? (sqlite3:map-row (lambda (v) v) db
                               (string-append "SELECT version FROM " bookkeeping-table
                                              " WHERE version = ?")
                               (migration-version m)))))

(define (apply-migration! db m)
  (handle-exceptions e
      (if (migration-condition? e)
          (abort e)
          (raise-migration-error
           (execute-failed (migration-version m) (exn-message e))))
    (with-write-lock
     db
     (lambda ()
       ;; Another process may have applied it while this one waited.
       (unless (already-applied? db m)
         (let ((start (current-process-milliseconds)))
           (execute-script! db (migration-sql m))
           (record-migration! db m (inexact->exact
                                    (round (- (current-process-milliseconds) start))))))))))

;; Bring an unversioned database under version control at the highest
;; version whose shape it matches, recording every migration up to that
;; version as applied.
(define (adopt-legacy! db)
  (let* ((actual  (schema-shape db))
         (matched (find (lambda (v) (null? (shape-diff (shape-at v) actual)))
                        (reverse (map migration-version migrations)))))
    (if (not matched)
        (raise-migration-error
         (legacy-shape-mismatch
          (shape-diff (shape-at (migration-version (car migrations))) actual)))
        (with-write-lock
         db
         (lambda ()
           (create-bookkeeping! db)
           (for-each (lambda (m)
                       (when (and (<= (migration-version m) matched)
                                  (not (already-applied? db m)))
                         (record-migration! db m 0)))
                     migrations)
           matched)))))

(define (file-backed? db-file)
  (and db-file
       (not (string=? db-file ""))
       (not (string=? db-file ":memory:"))
       (not (string-prefix? "file::memory:" db-file))))

;; Copy db to "<db-file>.backup-<UTC time>-v<version>" with VACUUM INTO and
;; keep only the `keep` newest backups of that file.  Returns the backup's
;; path, or #f when db-file does not name a file.
(define (backup-db! db db-file #!key (keep 5))
  (and (file-backed? db-file)
       (let* ((stamp  (time->string (seconds->utc-time (current-seconds))
                                    "%Y%m%dT%H%M%SZ"))
              (prefix (string-append (pathname-strip-directory db-file) ".backup-"))
              (target (string-append db-file ".backup-" stamp
                                     "-v" (number->string (applied-version db))))
              (dir    (or (pathname-directory db-file) ".")))
         (unless (file-exists? target)
           (sqlite3:execute db "VACUUM INTO ?" target))
         (let ((old (all-but-first
                     keep
                     (sort (filter (lambda (f) (string-prefix? prefix f))
                                   (directory dir))
                           string>?))))
           (for-each (lambda (f) (delete-file* (make-pathname dir f))) old))
         target)))

;; The elements of lst after its first n.
(define (all-but-first n lst)
  (if (> (length lst) n) (drop lst n) '()))

;; Applies the pending embedded migrations to db, in order of version.
;;
;; An empty database gets the bookkeeping table and then every
;; migration.  An unversioned database is first adopted at the highest
;; version whose schema it matches.  Each migration runs in its own
;; transaction, so a failed migration leaves db at the version before it.
;;
;; Arguments:
;;   db       an open sqlite3 database.
;;   db-file  the file db was opened from, where backups are written;
;;            #f or an in-memory name means no backup is possible.
;;   backup   when true, a database that already holds tables is copied
;;            with backup-db! before anything is changed.
;;   report   #f, or a procedure called with a one-line message for each
;;            adoption, backup and applied migration.  Nothing is reported
;;            while a new, empty database is set up.
;;   target   the last version to apply; defaults to latest-version.
;;
;; Returns the version db is at afterwards.
;;
;; Raises a schema-migration condition, without changing db, if db
;; records a version this build does not know, records a migration whose
;; checksum differs from the embedded one, records a failed migration, or
;; is unversioned with a schema that matches no version.  Also raises one
;; when a migration fails.
(define (migrate-db! db #!key (db-file #f) (backup #t) (report #f)
                     (target latest-version))
  (sqlite3:set-busy-handler! db (sqlite3:make-busy-timeout 10000))
  (register-migration-functions! db)
  (let* ((initial (database-status db))
         (empty?  (status-empty? initial)))
    (define (say . parts)
      (when (and report (not empty?))
        (report (apply string-append parts))))
    (define (backup-first!)
      (when (and backup (not empty?))
        (let ((bkup-copy (backup-db! db db-file)))
          (when bkup-copy (say "backed up " db-file " to " bkup-copy)))))
    (cases schema-status initial
      (status-empty ()
        (create-bookkeeping! db))
      (status-legacy ()
        (backup-first!)
        (say "adopted unversioned database at version "
             (number->string (adopt-legacy! db))))
      (else #f))
    ;; Read the status again: creating the bookkeeping table or adopting
    ;; an unversioned database changes it.
    (let ((st (database-status db)))
      (cases schema-status st
        (status-up-to-date (v) v)
        (status-behind (v pending)
          ;; An adopted database was already backed up before adoption.
          (unless (status-legacy? initial) (backup-first!))
          (for-each (lambda (m)
                      (when (<= (migration-version m) target)
                        (apply-migration! db m)
                        (say "applied migration " (number->string (migration-version m))
                             " " (migration-description m))))
                    pending)
          (applied-version db))
        (status-ahead (v) (raise-migration-error (version-missing v)))
        (status-edited (v) (raise-migration-error (version-mismatch v)))
        (status-dirty (v) (raise-migration-error (dirty-migration v)))
        (else (error 'migrate-db! "unexpected schema status"
                     (schema-status->string st)))))))

(define (status-empty? st)
  (cases schema-status st (status-empty () #t) (else #f)))

(define (status-legacy? st)
  (cases schema-status st (status-legacy () #t) (else #f)))

)
