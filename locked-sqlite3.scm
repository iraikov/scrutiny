;; locked-sqlite3.scm
;;
;; The sqlite3 egg's interface, with every statement and transaction run
;; under one lock, so that threads can share a database connection.
;;
;; The web and REST servers handle each request in its own thread, and
;; all of them use the same connection.  A connection has at most one
;; open transaction, and every statement run on it while a transaction
;; is open becomes part of that transaction.  The lock therefore keeps
;; other threads off the connection for the whole of a transaction, and
;; for the length of each statement outside one.
;;
;; The lock is recursive: a thread that holds it may take it again, so a
;; row callback may run further queries, and a transaction may call code
;; that starts its own.  A transaction started inside another one in the
;; same thread becomes a savepoint, which commits or rolls back on its
;; own, inside the outer transaction.
;;
;; Modules import this one in place of the sqlite3 egg, with the same
;; prefix.  Statements that are prepared and stepped by hand (prepare,
;; step!) are not locked; run them inside call-with-db-lock.

(module locked-sqlite3

        (
         call-with-db-lock
         execute update first-result first-row
         fold-row for-each-row map-row
         with-transaction
         )

        (import scheme (scheme base) (chicken base) (chicken module)
                (chicken condition)
                srfi-18
                (prefix sqlite3 sqlite3:))

        (reexport (except sqlite3
                          execute update first-result first-row
                          fold-row for-each-row map-row
                          with-transaction))


(define db-mutex (make-mutex 'shared-database))

;; Call thunk while holding the database lock and return its result.
;; The lock is released however thunk exits: by returning, by raising an
;; exception, or by a jump out through a continuation.  A thread that
;; already holds the lock calls thunk directly.
(define (call-with-db-lock thunk)
  (if (eq? (mutex-state db-mutex) (current-thread))
      (thunk)
      ;; Catching and re-raising here makes an exception unwind through
      ;; dynamic-wind, which releases the lock, even when nothing above
      ;; catches it and the thread dies.
      (handle-exceptions e (abort e)
        (dynamic-wind
         (lambda () (mutex-lock! db-mutex))
         thunk
         (lambda () (mutex-unlock! db-mutex))))))

(define (execute db-or-stmt . params)
  (call-with-db-lock (lambda () (apply sqlite3:execute db-or-stmt params))))

(define (update db-or-stmt . params)
  (call-with-db-lock (lambda () (apply sqlite3:update db-or-stmt params))))

(define (first-result db-or-stmt . params)
  (call-with-db-lock (lambda () (apply sqlite3:first-result db-or-stmt params))))

(define (first-row db-or-stmt . params)
  (call-with-db-lock (lambda () (apply sqlite3:first-row db-or-stmt params))))

(define (fold-row proc init db-or-stmt . params)
  (call-with-db-lock (lambda () (apply sqlite3:fold-row proc init db-or-stmt params))))

(define (for-each-row proc db-or-stmt . params)
  (call-with-db-lock (lambda () (apply sqlite3:for-each-row proc db-or-stmt params))))

(define (map-row proc db-or-stmt . params)
  (call-with-db-lock (lambda () (apply sqlite3:map-row proc db-or-stmt params))))

;; Number of savepoints made so far; each gets a name of its own.
(define savepoint-count 0)

;; Run thunk between the statement start and the statements in finish,
;; or those in undo when thunk returns #f or raises an exception.  The
;; exception is raised again after undo.  undo is skipped when SQLite
;; has already ended the transaction itself.  Returns thunk's result.
(define (run-transaction db thunk start finish undo)
  (define (run-all sqls)
    (for-each (lambda (sql) (sqlite3:execute db sql)) sqls))
  (sqlite3:execute db start)
  (handle-exceptions e
      (begin
        (unless (sqlite3:auto-committing? db) (run-all undo))
        (abort e))
    (let ((result (thunk)))
      (run-all (if result finish undo))
      result)))

;; Call thunk inside a transaction on db, holding the database lock
;; throughout.  The transaction commits if thunk returns a true value and
;; rolls back if it returns #f or raises an exception, which is then
;; raised again.  If committing fails, the transaction is rolled back.
;;
;; type is deferred, immediate or exclusive, as in SQLite's BEGIN.  When
;; this thread already has a transaction open on db, thunk runs in a
;; savepoint inside it instead, and type is ignored.
;;
;; Returns the value of thunk.
(define (with-transaction db thunk #!optional (type 'deferred))
  (unless (memq type '(deferred immediate exclusive))
    (error 'with-transaction
           "bad argument: expected deferred, immediate or exclusive" type))
  (call-with-db-lock
   (lambda ()
     (if (sqlite3:auto-committing? db)
         (run-transaction db thunk
                          (string-append "BEGIN " (symbol->string type) " TRANSACTION;")
                          '("COMMIT TRANSACTION;")
                          '("ROLLBACK TRANSACTION;"))
         (begin
           (set! savepoint-count (+ savepoint-count 1))
           (let ((name (string-append "sp" (number->string savepoint-count))))
             (run-transaction db thunk
                              (string-append "SAVEPOINT " name ";")
                              (list (string-append "RELEASE " name ";"))
                              (list (string-append "ROLLBACK TO " name ";")
                                    (string-append "RELEASE " name ";")))))))))

)
