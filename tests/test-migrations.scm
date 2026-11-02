;;; tests/test-migrations.scm -- schema versioning and migration tests
;;;
;;; Checks that committed migrations are append-only, that fresh,
;;; pre-versioning and partly migrated databases all reach the latest
;;; version with the expected shape and data, and that newer, edited,
;;; dirty and unrecognised databases are refused.

(import scheme
        (scheme base)
        (chicken base)
        (chicken bytevector)
        (chicken condition)
        (chicken file)
        (chicken io)
        (chicken pathname)
        (chicken string)
        (chicken time)
        srfi-1
        srfi-13
        datatype
        sql-null
        test
        schema-migrations
        (prefix sqlite3 sqlite3:))

(define test-dir
  (string-append "/tmp/scrutiny-migrate-test-" (number->string (current-seconds))))
(create-directory test-dir #t)

(define counter 0)
(define (fresh-file)
  (set! counter (+ counter 1))
  (make-pathname test-dir (string-append "db" (number->string counter) ".db")))

(define (read-file path)
  (call-with-input-file path (lambda (p) (read-string #f p))))

;; Open a new database file loaded with the given fixture.
(define (fixture-db name)
  (let* ((file (fresh-file))
         (db   (sqlite3:open-database file)))
    (execute-script! db (read-file (make-pathname "tests/fixtures" name)))
    (values db file)))

(define (scalar db sql . args)
  (let ((rows (apply sqlite3:map-row (lambda (v) v) db sql args)))
    (if (null? rows) #f (car rows))))

(define (columns db table)
  (sqlite3:map-row (lambda row (list-ref row 1)) db
                   (string-append "PRAGMA table_info(" table ")")))

;; The migration-error a thunk signals, or #f when it signals none.
(define (migration-error-of thunk)
  (condition-case (begin (thunk) #f)
    (e (schema-migration) (migration-condition-error e))))

(define (error-tag err)
  (and err
       (cases migration-error err
         (version-missing (v) (list 'version-missing v))
         (version-mismatch (v) (list 'version-mismatch v))
         (dirty-migration (v) (list 'dirty v))
         (execute-failed (v msg) (list 'execute-failed v))
         (legacy-shape-mismatch (diff) (list 'legacy-shape-mismatch (pair? diff))))))

(define (backups-of file)
  (filter (lambda (f) (string-prefix? (string-append (pathname-strip-directory file)
                                                     ".backup-")
                                      f))
          (directory test-dir)))


;;; Append-only migrations

(test-begin "migrations are append-only")

(define locked
  (filter (lambda (l) (not (or (string-null? l) (string-prefix? "#" l))))
          (call-with-input-file "migrations.lock" read-lines)))
(define current (map migration-lock-line migrations))

(test "committed migrations were not edited or removed" locked
      (take current (min (length locked) (length current))))

(let ((unlocked (drop current (min (length locked) (length current)))))
  (unless (null? unlocked)
    (print "Append these lines to migrations.lock:")
    (for-each print unlocked))
  (test-assert "every migration has a line in migrations.lock" (null? unlocked)))

;; Adding a migration makes this fail on purpose: when the new migration
;; changes existing rows, add an upgrade fixture and a test for it below,
;; then raise the number.
(test-assert "latest migration has been checked for an upgrade fixture"
             (= latest-version 5))

(test-end "migrations are append-only")


;;; Fresh database

(test-begin "fresh database")

(let* ((file (fresh-file))
       (db   (sqlite3:open-database file)))
  (test "migrates to the latest version" latest-version (migrate-db! db db-file: file))
  (test "has the shape of its version" '() (verify-schema db))
  (test "records one row per migration" (length migrations)
        (scalar db "SELECT count(*) FROM _scrutiny_migrations"))
  (test "user_version mirrors the version" latest-version
        (scalar db "PRAGMA user_version"))
  (test "rerunning is a no-op" latest-version (migrate-db! db db-file: file))
  (test "no backup of an empty database" '() (backups-of file)))

(test-end "fresh database")


;;; Pre-versioning databases

(test-begin "pre-versioning databases")

(let-values (((db file) (fixture-db "legacy_0001.sql")))
  (test "a baseline database is seen as unversioned"
        "unversioned database created before schema versioning"
        (schema-status->string (database-status db)))
  (test "migrates to the latest version" latest-version (migrate-db! db db-file: file))
  (test "has the shape of its version" '() (verify-schema db))
  (test "projects gains the repository columns"
        '("id" "name" "description" "owner_id" "created_timestamp"
          "repository_uri" "repository_type" "repository_credentials" "encryption_key")
        (columns db "projects"))
  (test "project rows are kept" "Alpha" (scalar db "SELECT name FROM projects WHERE id = 'p1'"))
  (test "attachment rows are kept, decoded to bytes" "hello"
        (latin1->string (scalar db "SELECT data FROM attachments WHERE id = 'a1'")))
  (test-assert "attachments get a created_at time"
               (integer? (scalar db "SELECT created_at FROM attachments WHERE id = 'a1'")))
  (test "a backup is taken first" 1 (length (backups-of file)))
  (let ((old (sqlite3:open-database
              (make-pathname test-dir (car (backups-of file))))))
    (test "the backup holds the old schema" 5 (length (columns old "projects")))))

(let-values (((db file) (fixture-db "unversioned_0002.sql")))
  (test "a database from just before versioning is adopted at its version"
        latest-version (migrate-db! db db-file: file))
  (test "the migrations up to its version are recorded, not rerun" 0
        (scalar db "SELECT sum(execution_time) FROM _scrutiny_migrations
                    WHERE version <= 2"))
  (test-assert "later migrations are applied to it"
               (member "reset_attempts"
                       (sqlite3:map-row (lambda (n) n) db
                                        "SELECT name FROM sqlite_master WHERE type = 'table'")))
  (test "its rows are kept" "Alpha" (scalar db "SELECT name FROM projects WHERE id = 'p1'")))

(test-end "pre-versioning databases")


;;; Upgrades of databases holding data

(test-begin "upgrades")

;; A new database migrated to version, then loaded with the fixture.
(define (database-at version fixture)
  (let* ((file (fresh-file))
         (db   (sqlite3:open-database file)))
    (migrate-db! db db-file: file target: version)
    (execute-script! db (read-file (make-pathname "tests/fixtures" fixture)))
    (values db file)))

(define (attachment-column db id column)
  (scalar db (string-append "SELECT " column " FROM attachments WHERE id = ?") id))

(let-values (((db file) (database-at 3 "at_0003.sql")))
  (test "a database at 0003 migrates to the latest version" latest-version
        (migrate-db! db db-file: file))
  (test "its schema has the shape of its version" '() (verify-schema db))
  (test "base64 data is decoded to the exact bytes"
        (list->string (map integer->char (iota 256)))
        (latin1->string (attachment-column db "a1" "data")))
  (test "size is the decoded length" 256 (attachment-column db "a1" "size"))
  (test "sha256 is the digest of the bytes"
        "40aff2e9d2d8922e47afd4648e6967497158785fbd1da870e7110266bf944880"
        (attachment-column db "a1" "sha256"))
  (test "issue_id is the issue of the comment" "i1" (attachment-column db "a1" "issue_id"))
  (test "comment_id is kept" "c1" (attachment-column db "a1" "comment_id"))
  (test "uploader_id is the user named as the comment's author" "u1"
        (attachment-column db "a1" "uploader_id"))
  (test "created_at is kept" 1700000003 (attachment-column db "a1" "created_at"))
  (test "an empty file has size 0" 0 (attachment-column db "a2" "size"))
  (test "and the digest of no bytes"
        "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
        (attachment-column db "a2" "sha256"))
  (test "an author matching no user leaves uploader_id empty" #t
        (sql-null? (attachment-column db "a2" "uploader_id")))
  (test "a missing content type becomes application/octet-stream"
        "application/octet-stream" (attachment-column db "a2" "content_type")))

(let-values (((db file) (database-at 3 "at_0003.sql")))
  (sqlite3:execute db "DELETE FROM comments WHERE id = 'c2'")
  (test "an attachment whose comment is gone makes 0004 fail" '(execute-failed 4)
        (error-tag (migration-error-of (lambda () (migrate-db! db db-file: file)))))
  (test "and roll back, keeping the attachment as it was" "empty.txt"
        (attachment-column db "a2" "filename"))
  (test "at version 3" 3 (applied-version db)))

(let-values (((db file) (database-at 4 "at_0004.sql")))
  (test "a database at 0004 migrates to the latest version" latest-version
        (migrate-db! db db-file: file))
  (test "its schema has the shape of its version" '() (verify-schema db))
  (test "a comment by a user gets that user's id" "u1"
        (scalar db "SELECT author_id FROM comments WHERE id = 'c1'"))
  (test "a comment by an unknown name gets none" #t
        (sql-null? (scalar db "SELECT author_id FROM comments WHERE id = 'c3'")))
  (test "a commenter watches the issue once, however many comments"
        '(("i1" "u1" 1 "commenter" 1700000001))
        (sqlite3:map-row list db "SELECT issue_id, user_id, watching, reason, created_at
                                  FROM issue_watchers"))
  (test "older issues have no creator" #t
        (sql-null? (scalar db "SELECT created_by FROM issues WHERE id = 'i1'"))))

(test-end "upgrades")


;;; Refusals

(test-begin "refusals")

(define (migrated-db)
  (let* ((file (fresh-file))
         (db   (sqlite3:open-database file)))
    (migrate-db! db db-file: file)
    db))

(let ((db (migrated-db)))
  (sqlite3:execute db "INSERT INTO _scrutiny_migrations VALUES (99, 'future', 0, 1, 'x', 0)")
  (test "a newer database is refused" '(version-missing 99)
        (error-tag (migration-error-of (lambda () (migrate-db! db))))))

(let ((db (migrated-db)))
  (sqlite3:execute db "UPDATE _scrutiny_migrations SET checksum = 'x' WHERE version = 1")
  (test "an edited migration is refused" '(version-mismatch 1)
        (error-tag (migration-error-of (lambda () (migrate-db! db))))))

(let ((db (migrated-db)))
  (sqlite3:execute db "UPDATE _scrutiny_migrations SET success = 0 WHERE version = 2")
  (test "a dirty database is refused" '(dirty 2)
        (error-tag (migration-error-of (lambda () (migrate-db! db))))))

(let ((db (sqlite3:open-database (fresh-file))))
  (sqlite3:execute db "CREATE TABLE issues (id TEXT PRIMARY KEY)")
  (test "an unversioned database of unknown shape is refused"
        '(legacy-shape-mismatch #t)
        (error-tag (migration-error-of (lambda () (migrate-db! db))))))

(let-values (((db file) (fixture-db "legacy_0001.sql")))
  (sqlite3:execute db "INSERT INTO attachments VALUES ('a2', 'c1', 'empty.bin', NULL, NULL)")
  (test "a migration that fails is reported with its version" '(execute-failed 2)
        (error-tag (migration-error-of (lambda () (migrate-db! db db-file: file)))))
  (test "and rolled back, leaving the database at the previous version" 1
        (applied-version db))
  (test "with its old columns" 5 (length (columns db "projects"))))

(test-end "refusals")


;;; Backups

(test-begin "backups")

(let* ((file (fresh-file))
       (db   (sqlite3:open-database file)))
  (migrate-db! db db-file: file)
  (for-each (lambda (i)
              (with-output-to-file
                  (string-append file ".backup-2000010" (number->string i) "T000000Z-v1")
                (lambda () (display ""))))
            '(1 2 3 4 5 6))
  (let ((target (backup-db! db file)))
    (test-assert "a backup file is written" (file-exists? target))
    (test "only the five newest backups are kept" 5 (length (backups-of file)))
    (test-assert "the new backup is among them"
                 (member (pathname-strip-directory target) (backups-of file)))
    (test "the backup opens at the same version" latest-version
          (applied-version (sqlite3:open-database target)))))

(test "an in-memory database is not backed up" #f
      (backup-db! (sqlite3:open-database ":memory:") ":memory:"))

(test-end "backups")

(delete-directory test-dir #t)

(test-exit)
