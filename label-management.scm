;; label-management.scm
(module label-management
        (
         ;; Label record
         make-label
         label?
         label-id
         label-name
         label-color
         label-project-id

         ;; Database initialisation
         init-label-db

         ;; Label CRUD operations
         create-label
         get-label
         update-label
         delete-label
         list-labels

         ;; Issue-label association operations
         add-label-to-issue
         remove-label-from-issue
         get-issue-labels
         get-issues-for-label
         )

        (import scheme
                (chicken base)
                (chicken time)
                srfi-1
                (prefix sqlite3 sqlite3:)
                scrutiny-lib
                )


;;; Label record

(define-record-type label
  (make-label id name color project-id)
  label?
  (id         label-id)
  (name       label-name)
  (color      label-color)
  (project-id label-project-id))


;;; Database schema

(define (init-label-db db)
  (sqlite3:execute db "
    CREATE TABLE IF NOT EXISTS labels (
      id         TEXT PRIMARY KEY,
      name       TEXT NOT NULL,
      color      TEXT NOT NULL DEFAULT '#808080',
      project_id TEXT NOT NULL DEFAULT '',
      UNIQUE (name, project_id)
    );")

  (sqlite3:execute db "
    CREATE TABLE IF NOT EXISTS issue_labels (
      issue_id TEXT NOT NULL,
      label_id TEXT NOT NULL,
      PRIMARY KEY (issue_id, label_id),
      FOREIGN KEY(label_id) REFERENCES labels(id)
    );")

  (sqlite3:execute db "
    CREATE INDEX IF NOT EXISTS idx_issue_labels_issue
    ON issue_labels (issue_id);")

  (sqlite3:execute db "
    CREATE INDEX IF NOT EXISTS idx_issue_labels_label
    ON issue_labels (label_id);")

  db)


;;; CRUD

(define (create-label name color #!optional (pid ""))
  (ensure-db)
  (let ((id (string-append "lbl-" (generate-id))))
    (sqlite3:execute (get-db) "
      INSERT INTO labels (id, name, color, project_id)
      VALUES (?, ?, ?, ?)"
      id name color pid)
    (make-label id name color pid)))

(define (get-label id)
  (ensure-db)
  (let ((rows (sqlite3:map-row
               (lambda row row)
               (get-db) "
               SELECT id, name, color, project_id
               FROM labels
               WHERE id = ?"
               id)))
    (if (null? rows)
        #f
        (let ((r (car rows)))
          (make-label (list-ref r 0)
                      (list-ref r 1)
                      (list-ref r 2)
                      (list-ref r 3))))))

(define (update-label lbl)
  (ensure-db)
  (sqlite3:execute (get-db) "
    UPDATE labels
    SET name = ?, color = ?, project_id = ?
    WHERE id = ?"
    (label-name lbl)
    (label-color lbl)
    (label-project-id lbl)
    (label-id lbl))
  lbl)

(define (delete-label id)
  (ensure-db)
  (sqlite3:execute (get-db)
    "DELETE FROM issue_labels WHERE label_id = ?" id)
  (sqlite3:execute (get-db)
    "DELETE FROM labels WHERE id = ?" id))

(define (list-labels #!optional (pid #f))
  (ensure-db)
  (if pid
      (sqlite3:map-row
       (lambda row
         (make-label (list-ref row 0)
                     (list-ref row 1)
                     (list-ref row 2)
                     (list-ref row 3)))
       (get-db) "
         SELECT id, name, color, project_id
         FROM labels
         WHERE project_id = ?
         ORDER BY name"
       pid)
      (sqlite3:map-row
       (lambda row
         (make-label (list-ref row 0)
                     (list-ref row 1)
                     (list-ref row 2)
                     (list-ref row 3)))
       (get-db) "
         SELECT id, name, color, project_id
         FROM labels
         ORDER BY name")))


;;; Issue-label associations

(define (add-label-to-issue iid lid)
  (ensure-db)
  (sqlite3:execute (get-db) "
    INSERT OR IGNORE INTO issue_labels (issue_id, label_id)
    VALUES (?, ?)"
    iid lid))

(define (remove-label-from-issue iid lid)
  (ensure-db)
  (sqlite3:execute (get-db) "
    DELETE FROM issue_labels
    WHERE issue_id = ? AND label_id = ?"
    iid lid))

(define (get-issue-labels iid)
  (ensure-db)
  (let ((ids (sqlite3:map-row
              (lambda (val) val)
              (get-db) "
               SELECT label_id
               FROM issue_labels
               WHERE issue_id = ?"
              iid)))
    (filter-map get-label ids)))

(define (get-issues-for-label lid)
  (ensure-db)
  (sqlite3:map-row
   (lambda (val) val)
   (get-db) "
    SELECT issue_id
    FROM issue_labels
    WHERE label_id = ?"
   lid))

)
