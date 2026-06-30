;; advanced-search.scm - Advanced search functionality for Scrutiny issue tracker
(module advanced-search
        (
         ;; Search query types
         search-criterion?
         make-search-criterion
         search-criterion-field
         search-criterion-value
         search-criterion-operator

         ;; Query parsing
         parse-search-query
         search-query->sql

         ;; Search operations
         search-issues
         search-issues-by-field

         ;; Database initialization
         init-search-db
         )

        (import scheme
                (chicken base)
                (chicken string)
                (chicken format)
                srfi-1
                srfi-13
                (prefix sqlite3 sqlite3:)
                scrutiny-lib
                label-management
                project-management
                )


;;; Search criterion record

(define-record-type search-criterion
  (make-search-criterion field value operator)
  search-criterion?
  (field    search-criterion-field)
  (value    search-criterion-value)
  (operator search-criterion-operator))


;;; Operator definitions

(define valid-operators
  '(equals contains starts-with ends-with gt lt gte lte before after))

(define (valid-operator? op)
  (member op valid-operators))


;;; Query parsing

;; Parse a single search term like "status:open" or "title~bug"
;; Operators:
;;   :  - equals (default)
;;   ~  - contains
;;   ^  - starts-with
;;   $  - ends-with
;;   >  - greater than (gt)
;;   <  - less than (lt)
;;   >= - greater than or equal (gte)
;;   <= - less than or equal (lte)
(define (parse-search-term term)
  (cond
    ;; Check for >= operator
    ((string-contains term ">=")
     => (lambda (pos)
          (let ((field (string->symbol (string-trim-both (substring term 0 pos))))
                (value (string-trim-both (substring term (+ pos 2)))))
            (make-search-criterion field value 'gte))))
    ;; Check for <= operator
    ((string-contains term "<=")
     => (lambda (pos)
          (let ((field (string->symbol (string-trim-both (substring term 0 pos))))
                (value (string-trim-both (substring term (+ pos 2)))))
            (make-search-criterion field value 'lte))))
    ;; Check for > operator
    ((string-contains term ">")
     => (lambda (pos)
          (let ((field (string->symbol (string-trim-both (substring term 0 pos))))
                (value (string-trim-both (substring term (+ pos 1)))))
            (make-search-criterion field value 'gt))))
    ;; Check for < operator
    ((string-contains term "<")
     => (lambda (pos)
          (let ((field (string->symbol (string-trim-both (substring term 0 pos))))
                (value (string-trim-both (substring term (+ pos 1)))))
            (make-search-criterion field value 'lt))))
    ;; Check for ~ operator (contains)
    ((string-contains term "~")
     => (lambda (pos)
          (let ((field (string->symbol (string-trim-both (substring term 0 pos))))
                (value (string-trim-both (substring term (+ pos 1)))))
            (make-search-criterion field value 'contains))))
    ;; Check for ^ operator (starts-with)
    ((string-contains term "^")
     => (lambda (pos)
          (let ((field (string->symbol (string-trim-both (substring term 0 pos))))
                (value (string-trim-both (substring term (+ pos 1)))))
            (make-search-criterion field value 'starts-with))))
    ;; Check for $ operator (ends-with)
    ((string-contains term "$")
     => (lambda (pos)
          (let ((field (string->symbol (string-trim-both (substring term 0 pos))))
                (value (string-trim-both (substring term (+ pos 1)))))
            (make-search-criterion field value 'ends-with))))
    ;; Check for : operator (equals, default)
    ((string-contains term ":")
     => (lambda (pos)
          (let ((field (string->symbol (string-trim-both (substring term 0 pos))))
                (value (string-trim-both (substring term (+ pos 1)))))
            (make-search-criterion field value 'equals))))
    ;; No operator - treat as free text search in title and description
    (else
     (make-search-criterion 'text term 'contains))))

;; Parse a full search query string
;; Example: "project:foo status:open priority:high"
;; Example: "title~bug created>2024-01-01"
(define (parse-search-query query-string)
  (if (or (not query-string) (string=? query-string ""))
      '()
      (let ((terms (filter (lambda (s) (not (string=? s "")))
                           (string-split query-string))))
        (map parse-search-term terms))))


;;; SQL generation helpers

;; Escape special LIKE characters
(define (escape-like-pattern pattern)
  (string-translate* pattern '(("%" . "\\%") ("_" . "\\_") ("\\" . "\\\\"))))

;; Handle project criterion - searches via project_issues table
(define (handle-project-criterion op value)
  (case op
    ((equals)
     (values "EXISTS (SELECT 1 FROM project_issues WHERE project_issues.issue_id = issues.id AND project_issues.project_id = ?)"
             (list value)))
    ((contains)
     (values "EXISTS (SELECT 1 FROM project_issues pi JOIN projects p ON pi.project_id = p.id WHERE pi.issue_id = issues.id AND p.name LIKE ? ESCAPE '\')"
             (list (format "%~~~a%%" (escape-like-pattern value)))))
    (else
     (values "EXISTS (SELECT 1 FROM project_issues WHERE project_issues.issue_id = issues.id AND project_issues.project_id = ?)"
             (list value)))))

;; Handle label criterion - searches via issue_labels table
(define (handle-label-criterion op value)
  (case op
    ((equals)
     (values "EXISTS (SELECT 1 FROM issue_labels WHERE issue_labels.issue_id = issues.id AND issue_labels.label_id = ?)"
             (list value)))
    ((contains)
     (values "EXISTS (SELECT 1 FROM issue_labels il JOIN labels l ON il.label_id = l.id WHERE il.issue_id = issues.id AND l.name LIKE ? ESCAPE '\')"
             (list (format "%~~~a%%" (escape-like-pattern value)))))
    (else
     (values "EXISTS (SELECT 1 FROM issue_labels WHERE issue_labels.issue_id = issues.id AND issue_labels.label_id = ?)"
             (list value)))))

;; Map field names to their JSON path in the fields column
(define (field->json-path field)
  (case field
    ((text) #f)  ; Special case - searched across multiple fields
    ((title description status priority assignee project-id) field)
    (else field)))  ; Custom fields

;; Generate SQL condition for a search criterion
;; Returns (sql-fragment . params) pair
(define (criterion->sql-condition criterion)
  (let ((field (search-criterion-field criterion))
        (value (search-criterion-value criterion))
        (op (search-criterion-operator criterion)))
    (cond
      ;; Special fields that need special handling
      ((eq? field 'project)
       (handle-project-criterion op value))
      ((eq? field 'label)
       (handle-label-criterion op value))
      ;; Text search across title and description
      ((eq? field 'text)
       (values "(json_extract(fields, '$.title') LIKE ? ESCAPE '\' OR json_extract(fields, '$.description') LIKE ? ESCAPE '\')"
               (list (format "%~~~a%%" (escape-like-pattern value))
                     (format "%~~~a%%" (escape-like-pattern value)))))
      ;; Numeric comparisons for timestamp
      ((eq? field 'created)
       (case op
         ((gt after) (values "timestamp > ?" (list (string->number value))))
         ((lt before) (values "timestamp < ?" (list (string->number value))))
         ((gte) (values "timestamp >= ?" (list (string->number value))))
         ((lte) (values "timestamp <= ?" (list (string->number value))))
         ((equals) (values "timestamp = ?" (list (string->number value))))
         (else (values "timestamp = ?" (list (string->number value))))))
      ;; Field comparisons using JSON
      (else
       (let ((json-path (format "$.~a" field)))
         (case op
           ((equals)
            (values (format "json_extract(fields, '~a') = ?" json-path)
                    (list value)))
           ((contains)
            (values (format "json_extract(fields, '~a') LIKE ? ESCAPE '\'" json-path)
                    (list (format "%~~~a%%" (escape-like-pattern value)))))
           ((starts-with)
            (values (format "json_extract(fields, '~a') LIKE ? ESCAPE '\'" json-path)
                    (list (format "~a%%" (escape-like-pattern value)))))
           ((ends-with)
            (values (format "json_extract(fields, '~a') LIKE ? ESCAPE '\'" json-path)
                    (list (format "%%~a" (escape-like-pattern value)))))
           ((gt)
            (values (format "json_extract(fields, '~a') > ?" json-path)
                    (list value)))
           ((lt)
            (values (format "json_extract(fields, '~a') < ?" json-path)
                    (list value)))
           ((gte)
            (values (format "json_extract(fields, '~a') >= ?" json-path)
                    (list value)))
           ((lte)
            (values (format "json_extract(fields, '~a') <= ?" json-path)
                    (list value)))
           (else
            (values (format "json_extract(fields, '~a') = ?" json-path)
                    (list value))))))))
  )

;; Build complete SQL from search criteria
;; Returns (sql . params)
(define (search-query->sql criteria)
  (if (null? criteria)
      (values "SELECT id, timestamp, fields FROM issues ORDER BY timestamp DESC" '())
      (let ((conditions '())
            (params '()))
        (for-each
         (lambda (criterion)
           (let-values (((sql p) (criterion->sql-condition criterion)))
             (set! conditions (cons sql conditions))
             (set! params (append params p))))
         criteria)
        (let ((where-clause (string-join (reverse conditions) " AND ")))
          (values (format "SELECT id, timestamp, fields FROM issues WHERE ~a ORDER BY timestamp DESC"
                          where-clause)
                  params)))))


;;; Search operations

;; Initialize search database (adds indices for performance)
(define (init-search-db db)
  ;; Add index on timestamp for efficient sorting
  (sqlite3:execute db "CREATE INDEX IF NOT EXISTS idx_issues_timestamp ON issues (timestamp);")
  db)

;; Search by parsed criteria
(define (search-issues-by-criteria criteria)
  (let-values (((sql params) (search-query->sql criteria)))
    (apply sqlite3:map-row
     (lambda row
       (let* ((id (car row))
              (timestamp (cadr row))
              (fields (json->fields (caddr row)))
              (comments (get-comments-for-issue id)))
         (make-issue id timestamp fields comments)))
     (get-db) sql params)))

;; Execute a search query and return matching issues
(define (search-issues query-string)
  (ensure-db)
  (let* ((criteria (parse-search-query query-string))
         (result (search-issues-by-criteria criteria)))
    result))

;; Search by a single field value (convenience function)
(define (search-issues-by-field field value #!optional (operator 'equals))
  (search-issues-by-criteria
   (list (make-search-criterion field value operator))))


;;; Utility functions

;; Get available search fields
(define (search-fields)
  '((title       . "Issue title")
    (description . "Issue description")
    (status      . "Issue status")
    (priority    . "Issue priority")
    (assignee    . "Assigned user")
    (project-id  . "Project ID")
    (project     . "Project name or ID")
    (label       . "Label name or ID")
    (created     . "Creation timestamp")
    (text        . "Free text in title/description")))

;; Format search criteria for display
(define (format-search-criterion criterion)
  (let ((op-str (case (search-criterion-operator criterion)
                  ((equals)      ":")
                  ((contains)    "~")
                  ((starts-with) "^")
                  ((ends-with)   "$")
                  ((gt)          ">")
                  ((lt)          "<")
                  ((gte)         ">=")
                  ((lte)         "<=")
                  (else          ":"))))
    (format "~a~a~a"
            (search-criterion-field criterion)
            op-str
            (search-criterion-value criterion))))
)
