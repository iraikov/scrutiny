;; issue-relations.scm
(module issue-relations
        (
         ;; Relation-type ADT
         relation-type?
         blocks
         blocked-by
         depends-on
         depended-by
         duplicates
         duplicated-by
         relates-to
         relation-type->string
         string->relation-type

         ;; Issue-relation record
         make-issue-relation
         issue-relation?
         issue-relation-id
         issue-relation-source-id
         issue-relation-target-id
         issue-relation-type
         issue-relation-created-timestamp

         ;; Database initialisation
         init-relation-db

         ;; CRUD operations
         add-relation
         remove-relation
         get-relations-by-source
         get-relations-by-target
         get-issue-relations
         delete-issue-relations
         )

        (import scheme
                (chicken base)
                (chicken time)
                srfi-1
                datatype
                (prefix sqlite3 sqlite3:)
                scrutiny-lib
                )


;;; Relation-type algebraic datatype

(define-datatype relation-type relation-type?
  (blocks)
  (blocked-by)
  (depends-on)
  (depended-by)
  (duplicates)
  (duplicated-by)
  (relates-to))

(define (relation-type->string rt)
  (cases relation-type rt
    (blocks        () "blocks")
    (blocked-by    () "blocked-by")
    (depends-on    () "depends-on")
    (depended-by   () "depended-by")
    (duplicates    () "duplicates")
    (duplicated-by () "duplicated-by")
    (relates-to    () "relates-to")))

(define (string->relation-type s)
  (cond ((string=? s "blocks")        (blocks))
        ((string=? s "blocked-by")    (blocked-by))
        ((string=? s "depends-on")    (depends-on))
        ((string=? s "depended-by")   (depended-by))
        ((string=? s "duplicates")    (duplicates))
        ((string=? s "duplicated-by") (duplicated-by))
        ((string=? s "relates-to")    (relates-to))
        (else (error "string->relation-type: unknown type" s))))


;;; Issue-relation record

(define-record-type issue-relation
  (make-issue-relation id source-id target-id type created-timestamp)
  issue-relation?
  (id                issue-relation-id)
  (source-id         issue-relation-source-id)
  (target-id         issue-relation-target-id)
  (type              issue-relation-type)
  (created-timestamp issue-relation-created-timestamp))


;;; Database schema

(define (init-relation-db db)
  (sqlite3:execute db "
    CREATE TABLE IF NOT EXISTS issue_relations (
      id                TEXT PRIMARY KEY,
      source_id         TEXT NOT NULL,
      target_id         TEXT NOT NULL,
      type              TEXT NOT NULL,
      created_timestamp INTEGER NOT NULL
    );")

  (sqlite3:execute db "
    CREATE INDEX IF NOT EXISTS idx_issue_relations_source
    ON issue_relations (source_id);")

  (sqlite3:execute db "
    CREATE INDEX IF NOT EXISTS idx_issue_relations_target
    ON issue_relations (target_id);")

  db)


;;; Helpers

(define (row->relation row)
  (make-issue-relation
   (list-ref row 0)
   (list-ref row 1)
   (list-ref row 2)
   (string->relation-type (list-ref row 3))
   (list-ref row 4)))


;;; Operations

(define (add-relation sid tid rt)
  (ensure-db)
  (let* ((id  (string-append "rel-" (generate-id)))
         (ts  (current-seconds))
         (rts (relation-type->string rt)))
    (sqlite3:execute (get-db) "
      INSERT INTO issue_relations (id, source_id, target_id, type, created_timestamp)
      VALUES (?, ?, ?, ?, ?)"
      id sid tid rts ts)
    (make-issue-relation id sid tid rt ts)))

(define (remove-relation id)
  (ensure-db)
  (sqlite3:execute (get-db)
    "DELETE FROM issue_relations WHERE id = ?" id))

(define (get-relations-by-source sid)
  (ensure-db)
  (sqlite3:map-row
   (lambda row (row->relation row))
   (get-db) "
    SELECT id, source_id, target_id, type, created_timestamp
    FROM issue_relations
    WHERE source_id = ?
    ORDER BY created_timestamp"
   sid))

(define (get-relations-by-target tid)
  (ensure-db)
  (sqlite3:map-row
   (lambda row (row->relation row))
   (get-db) "
    SELECT id, source_id, target_id, type, created_timestamp
    FROM issue_relations
    WHERE target_id = ?
    ORDER BY created_timestamp"
   tid))

(define (get-issue-relations iid)
  (ensure-db)
  (sqlite3:map-row
   (lambda row (row->relation row))
   (get-db) "
    SELECT id, source_id, target_id, type, created_timestamp
    FROM issue_relations
    WHERE source_id = ? OR target_id = ?
    ORDER BY created_timestamp"
   iid iid))

(define (delete-issue-relations iid)
  (ensure-db)
  (sqlite3:execute (get-db) "
    DELETE FROM issue_relations
    WHERE source_id = ? OR target_id = ?"
    iid iid))

)
