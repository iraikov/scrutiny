;;; tests/test-shared-db.scm -- threads sharing one database connection
;;;
;;; Checks that many threads can run transactions and plain statements
;;; on one SQLite connection at the same time: no transaction is refused
;;; because another one is open, a statement from one thread never joins
;;; another thread's transaction, nested transactions commit and roll
;;; back on their own, and an error releases the lock.  Each transaction
;;; yields to the other threads while it is open, so they interleave on
;;; every run.

(import scheme
        (scheme base)
        (chicken base)
        (chicken condition)
        (chicken file)
        (chicken format)
        (chicken time)
        srfi-1
        srfi-18
        test
        (prefix locked-sqlite3 sqlite3:)
        scrutiny-lib
        notifications)

(define test-db-file
  (format "/tmp/scrutiny-shared-db-test-~A.db" (current-seconds)))

;; A separate database for the library's own tables.
(define lib-db-file
  (format "/tmp/scrutiny-shared-db-lib-~A.db" (current-seconds)))

(define conn (sqlite3:open-database test-db-file))
;; A scratch database need not wait for each commit to reach the disk.
(sqlite3:execute conn "PRAGMA synchronous = OFF")
(sqlite3:execute conn "CREATE TABLE t (who TEXT, n INTEGER)")

(define (clear!) (sqlite3:execute conn "DELETE FROM t"))

(define (count-rows)
  (car (sqlite3:map-row (lambda (n) n) conn "SELECT COUNT(*) FROM t")))

(define (whos)
  (sqlite3:map-row (lambda (w) w) conn "SELECT who FROM t ORDER BY who"))

;; The message of condition e, or a description of e if it has none.
(define (error-text e)
  (if ((condition-predicate 'exn) e)
      ((condition-property-accessor 'exn 'message) e)
      (format "~S" e)))

;; Start a thread running thunk.
(define (spawn thunk) (thread-start! (make-thread thunk)))

;; Wait, letting other threads run, until (ready?) is true or five
;; seconds have passed.
(define (wait-until ready?)
  (let ((deadline (+ (current-process-milliseconds) 5000)))
    (let loop ()
      (unless (or (ready?) (> (current-process-milliseconds) deadline))
        (thread-yield!)
        (loop)))))


(test-begin "shared connection")

(test-group "concurrent transactions"
  (clear!)
  (let* ((threads 20)
         (rounds 25)
         (errors '())
         (workers
          (map (lambda (k)
                 (spawn
                  (lambda ()
                    (do ((i 0 (+ i 1))) ((= i rounds))
                      (handle-exceptions e
                          (set! errors (cons (error-text e) errors))
                        (sqlite3:with-transaction
                         conn
                         (lambda ()
                           (sqlite3:execute conn "INSERT INTO t VALUES (?, ?)" "w" k)
                           (thread-yield!)
                           (sqlite3:execute conn "INSERT INTO t VALUES (?, ?)" "w" i)
                           #t)))))))
               (iota threads))))
    (for-each thread-join! workers)
    (test "no transaction fails" '() (delete-duplicates errors))
    (test "every row is stored" (* threads rounds 2) (count-rows))))

(test-group "plain statements do not join another thread's transaction"
  (clear!)
  (let* ((open? #f)
         (writer
          (spawn
           (lambda ()
             (sqlite3:with-transaction
              conn
              (lambda ()
                (sqlite3:execute conn "INSERT INTO t VALUES ('rolled-back', 0)")
                (set! open? #t)
                (thread-sleep! 0.05)
                #f))))))
    (wait-until (lambda () open?))
    (sqlite3:execute conn "INSERT INTO t VALUES ('plain', 0)")
    (thread-join! writer)
    (test "the plain insert survives the other thread's rollback"
          '("plain") (whos))))

(test-group "nested transactions"
  (clear!)
  (sqlite3:with-transaction
   conn
   (lambda ()
     (sqlite3:execute conn "INSERT INTO t VALUES ('outer', 0)")
     (sqlite3:with-transaction
      conn
      (lambda ()
        (sqlite3:execute conn "INSERT INTO t VALUES ('kept', 0)")
        #t))
     (sqlite3:with-transaction
      conn
      (lambda ()
        (sqlite3:execute conn "INSERT INTO t VALUES ('declined', 0)")
        #f))
     (handle-exceptions e #f
       (sqlite3:with-transaction
        conn
        (lambda ()
          (sqlite3:execute conn "INSERT INTO t VALUES ('failed', 0)")
          (error "inner failure"))))
     #t))
  (test "only the inner transactions that succeed are kept"
        '("kept" "outer") (whos))
  (test "the connection is out of its transaction"
        #t (sqlite3:auto-committing? conn)))

(test-group "an error releases the lock"
  (clear!)
  (test "the error reaches the caller" "boom"
        (handle-exceptions e (error-text e)
          (sqlite3:with-transaction
           conn
           (lambda ()
             (sqlite3:execute conn "INSERT INTO t VALUES ('lost', 0)")
             (error "boom")))))
  (let ((other (spawn
                (lambda ()
                  (sqlite3:with-transaction
                   conn
                   (lambda ()
                     (sqlite3:execute conn "INSERT INTO t VALUES ('next', 0)")
                     #t))
                  'done))))
    (test "another thread can then run a transaction"
          'done (thread-join! other 5 'timed-out)))
  (test "the failed transaction was rolled back" '("next") (whos)))

(test-group "library transactions wait for an open transaction"
  (ensure-db lib-db-file)
  ;; Start a thread that opens a transaction on the library's connection
  ;; and keeps it open for a moment; return once it is open.
  (define (hold-transaction)
    (let* ((open? #f)
           (holder
            (spawn
             (lambda ()
               (sqlite3:with-transaction
                (get-db)
                (lambda ()
                  (set! open? #t)
                  (thread-sleep! 0.05)
                  #t))))))
      (wait-until (lambda () open?))
      holder))
  (define (finish thread)
    (handle-exceptions e #f (thread-join! thread)))
  (let* ((iss (make-issue (generate-id) (current-seconds)
                          '((title . "Shared") (status . "open")) '()))
         (iid (issue-id iss)))
    (save-issue iss)
    (let ((holder (hold-transaction)))
      (test "record-event! succeeds" #t
            (handle-exceptions e (error-text e)
              (and (record-event! (issue-created) iid #f "created") #t)))
      (finish holder))
    (let ((holder (hold-transaction)))
      (test "delete-issue succeeds" #t
            (handle-exceptions e (error-text e)
              (delete-issue iid)))
      (finish holder))
    (test "the issue is gone" #f (get-issue iid))))

(test-end "shared connection")

(for-each (lambda (f) (when (file-exists? f) (delete-file f)))
          (list test-db-file lib-db-file))

(test-exit)
