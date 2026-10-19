;; notifications.scm
;;
;; Events and notifications: a record of each change to an issue, and of
;; the users who should be notified about it, with Atom feeds of both.
;;
;; An event is a single change: an issue created, updated, commented
;; on, given an attachment, added to a project, or deleted.  Recording
;; an event gives each interested user a notification, which stays
;; unread until that user reads it.  The users interested in an issue
;; are its watchers; those interested in a project are its watchers,
;; who are notified about issues created in it or added to it.  Users
;; are not notified of a change they made themselves.
;;
;; Notifications are stored, and so are read in the web interface, the
;; CLI and the REST API, and through Atom feeds.  Other ways of delivering
;; them, such as email or chat messages, are channels: objects registered
;; with register-notification-channel!, which are handed every new
;; notification.

(module notifications
        (
         ;; Event types
         event-type?
         issue-created issue-updated issue-commented
         attachment-added issue-added-to-project issue-deleted
         event-type->string string->event-type

         ;; Events and notifications
         event? event-id event-kind event-issue-id event-project-id
         event-actor-id event-issue-title event-summary event-data
         event-created-at
         notification? notification-id notification-user-id
         notification-event notification-created-at notification-read-at

         ;; Watching
         watch-issue! unwatch-issue! auto-watch-issue! issue-watchers
         watching-issue?
         watch-project! unwatch-project! project-watchers

         ;; Recording and reading
         record-event!
         user-notifications unread-count
         mark-notification-read! mark-all-read!
         issue-events

         ;; Feed tokens
         feed-token regenerate-feed-token! feed-token-user

         ;; Channels
         channel? channel-name channel-deliver!
         register-notification-channel! unregister-notification-channel!
         notification-channels

         ;; Atom feeds
         notifications->atom events->atom
         )

        (import scheme
                (chicken base)
                (chicken blob)
                (chicken condition)
                (chicken port)
                (chicken random)
                (chicken string)
                (chicken time)
                (chicken time posix)
                srfi-1
                srfi-13
                datatype
                matchable
                json
                sql-null
                sxml-transforms
                yasos
                (prefix sqlite3 sqlite3:)
                scrutiny-lib)


;;; Event types

(define-datatype event-type event-type?
  (issue-created)
  (issue-updated)
  (issue-commented)
  (attachment-added)
  (issue-added-to-project)
  (issue-deleted))

(define (event-type->string t)
  (cases event-type t
    (issue-created () "issue-created")
    (issue-updated () "issue-updated")
    (issue-commented () "issue-commented")
    (attachment-added () "attachment-added")
    (issue-added-to-project () "issue-added-to-project")
    (issue-deleted () "issue-deleted")))

(define (string->event-type s)
  (match s
    ("issue-created" (issue-created))
    ("issue-updated" (issue-updated))
    ("issue-commented" (issue-commented))
    ("attachment-added" (attachment-added))
    ("issue-added-to-project" (issue-added-to-project))
    ("issue-deleted" (issue-deleted))
    (_ (error 'string->event-type "unknown event type" s))))


;;; Records

;; One change to an issue.  kind is an event-type; title is the issue's
;; title when the change was made; data is an alist of details, such as
;; the fields an update changed.
(define-record-type event
  (make-event id kind issue-id project-id actor-id issue-title summary data created-at)
  event?
  (id          event-id)
  (kind        event-kind)
  (issue-id    event-issue-id)
  (project-id  event-project-id)
  (actor-id    event-actor-id)
  (issue-title event-issue-title)
  (summary     event-summary)
  (data        event-data)
  (created-at  event-created-at))

;; An event as seen by one user; read-at is #f until it has been read.
(define-record-type notification
  (make-notification id user-id event created-at read-at)
  notification?
  (id         notification-id)
  (user-id    notification-user-id)
  (event      notification-event)
  (created-at notification-created-at)
  (read-at    notification-read-at))

(define (null->false x) (if (sql-null? x) #f x))
(define (false->null x) (or x (sql-null)))

(define (db) (ensure-db) (get-db))

(define (column-values sql . args)
  (apply sqlite3:map-row (lambda (v) v) (db) sql args))


;;; Event data as JSON
;;
;; data is an alist whose values are strings, numbers, booleans, alists
;; or lists of these.  It is stored as a JSON object.

(define (data->json data)
  (define (convert x)
    (cond ((and (pair? x) (pair? (car x)) (symbol? (caar x)))
           (list->vector (map (lambda (p) (cons (symbol->string (car p)) (convert (cdr p)))) x)))
          ((list? x) (map convert x))
          ((symbol? x) (symbol->string x))
          (else x)))
  (with-output-to-string (lambda () (json-write (convert (if (null? data) '() data))))))

(define (json->data str)
  (define (convert x)
    (cond ((vector? x)
           (map (lambda (p) (cons (string->symbol (car p)) (convert (cdr p))))
                (vector->list x)))
          ((list? x) (map convert x))
          (else x)))
  (convert (with-input-from-string str json-read)))


;;; Watching

;; Make user-id watch the issue, also after an earlier unwatch.
(define (watch-issue! issue-id user-id)
  (sqlite3:execute (db) "
    INSERT INTO issue_watchers (issue_id, user_id, watching, reason, created_at)
    VALUES (?, ?, 1, 'manual', ?)
    ON CONFLICT(issue_id, user_id) DO UPDATE SET watching = 1"
    issue-id user-id (current-seconds)))

;; Stop user-id watching the issue.  The unwatch is remembered, so that
;; auto-watch-issue! does not undo it.
(define (unwatch-issue! issue-id user-id)
  (sqlite3:execute (db) "
    INSERT INTO issue_watchers (issue_id, user_id, watching, reason, created_at)
    VALUES (?, ?, 0, 'manual', ?)
    ON CONFLICT(issue_id, user_id) DO UPDATE SET watching = 0"
    issue-id user-id (current-seconds)))

;; Make user-id watch the issue because of what they did (reason is
;; "creator", "commenter" or "uploader"), unless they already watch it or
;; have unwatched it.
(define (auto-watch-issue! issue-id user-id reason)
  (when user-id
    (sqlite3:execute (db) "
      INSERT OR IGNORE INTO issue_watchers (issue_id, user_id, watching, reason, created_at)
      VALUES (?, ?, 1, ?, ?)"
      issue-id user-id reason (current-seconds))))

;; The ids of the users watching the issue.
(define (issue-watchers issue-id)
  (column-values "SELECT user_id FROM issue_watchers
                  WHERE issue_id = ? AND watching = 1 ORDER BY created_at, rowid"
                 issue-id))

(define (watching-issue? issue-id user-id)
  (and (member user-id (issue-watchers issue-id)) #t))

(define (watch-project! project-id user-id)
  (sqlite3:execute (db) "
    INSERT OR IGNORE INTO project_watchers (project_id, user_id, created_at)
    VALUES (?, ?, ?)"
    project-id user-id (current-seconds)))

(define (unwatch-project! project-id user-id)
  (sqlite3:execute (db) "DELETE FROM project_watchers WHERE project_id = ? AND user_id = ?"
                   project-id user-id))

;; The ids of the users watching the project.
(define (project-watchers project-id)
  (column-values "SELECT user_id FROM project_watchers WHERE project_id = ?
                  ORDER BY created_at, rowid"
                 project-id))


;;; Channels
;;
;; A channel delivers notifications somewhere outside Scrutiny.  It is a
;; Yasos object answering channel? with #t and implementing:
;;
;;   (channel-name channel)                  a short name, such as "email"
;;   (channel-deliver! channel notification) deliver one new notification

(define-predicate channel?)
(define-operation (channel-name channel))
(define-operation (channel-deliver! channel notification))

(define *channels* '())

;; Hand every new notification to channel as well.
(define (register-notification-channel! channel)
  (unless (channel? channel)
    (error 'register-notification-channel! "not a notification channel" channel))
  (set! *channels* (append *channels* (list channel))))

(define (unregister-notification-channel! channel)
  (set! *channels* (remove (lambda (c) (eq? c channel)) *channels*)))

(define (notification-channels) *channels*)

;; A channel's failure is reported on the error port and does not stop
;; the change being recorded or the other channels.
(define (deliver-to-channels! notifications)
  (for-each
   (lambda (channel)
     (for-each
      (lambda (n)
        (condition-case (channel-deliver! channel n)
          (e (exn)
             (let ((port (current-error-port)))
               (display "notification channel " port)
               (display (channel-name channel) port)
               (display ": " port)
               (display ((condition-property-accessor 'exn 'message) e) port)
               (newline port)))))
      notifications))
   *channels*))


;;; Recording events

;; The users to notify of an event: issue watchers for changes to an
;; issue, and project watchers when an issue appears in a project, never
;; including the actor.
(define (recipients kind issue-id project-id actor-id)
  (let ((users
         (cases event-type kind
           (issue-created ()
             (append (column-values "SELECT pw.user_id FROM project_watchers pw
                                     JOIN project_issues pi ON pi.project_id = pw.project_id
                                     WHERE pi.issue_id = ?"
                                    issue-id)
                     (if project-id (project-watchers project-id) '())))
           (issue-added-to-project ()
             (if project-id (project-watchers project-id) '()))
           (else (issue-watchers issue-id)))))
    (delete-duplicates (remove (lambda (u) (equal? u actor-id)) users))))

(define (current-issue-title issue-id)
  (let ((isu (get-issue issue-id)))
    (or (and isu (let ((t (alist-ref 'title (issue-fields isu))))
                   (and (string? t) t)))
        issue-id)))

;; Record an event and notify the users it concerns.
;;
;; kind is an event-type, issue-id the issue changed, actor-id the user
;; who changed it (#f when unknown), and summary a one-line description
;; of the change.  data is an alist of details; project-id names the
;; project for issue-added-to-project, or a project an issue is created
;; in; title overrides the issue's current title (for an issue about to
;; be deleted, pass its title).
;;
;; The event and its notifications are stored in one transaction; the new
;; notifications are then handed to every registered channel.  Returns the
;; event.
(define (record-event! kind issue-id actor-id summary
                       #!key (data '()) (project-id #f) (title #f))
  (let* ((now (current-seconds))
         (ev (make-event (generate-id) kind issue-id project-id actor-id
                         (or title (current-issue-title issue-id))
                         summary data now))
         (users (recipients kind issue-id project-id actor-id))
         (notes (map (lambda (u) (make-notification (generate-id) u ev now #f)) users)))
    (sqlite3:with-transaction
     (db)
     (lambda ()
       (sqlite3:execute (db) "
         INSERT INTO events
           (id, type, issue_id, project_id, actor_id, issue_title, summary, data, created_at)
         VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)"
         (event-id ev) (event-type->string kind) issue-id (false->null project-id)
         (false->null actor-id) (event-issue-title ev) summary (data->json data) now)
       (for-each (lambda (n)
                   (sqlite3:execute (db) "
                     INSERT INTO notifications (id, user_id, event_id, created_at)
                     VALUES (?, ?, ?, ?)"
                     (notification-id n) (notification-user-id n) (event-id ev) now))
                 notes)
       #t))
    (deliver-to-channels! notes)
    ev))


;;; Reading

(define event-columns
  "e.id, e.type, e.issue_id, e.project_id, e.actor_id, e.issue_title, e.summary, e.data, e.created_at")

(define (row->event id type issue-id project-id actor-id title summary data created-at)
  (make-event id (string->event-type type) issue-id (null->false project-id)
              (null->false actor-id) title summary (json->data data) created-at))

;; The notifications of user-id, newest first.  unread-only leaves out
;; those already read; limit, when given, is the most to return.
(define (user-notifications user-id #!key (unread-only #f) (limit #f))
  (apply sqlite3:map-row
         (lambda (nid nuser ncreated nread . ev)
           (make-notification nid nuser (apply row->event ev) ncreated (null->false nread)))
         (db)
         (string-append "SELECT n.id, n.user_id, n.created_at, n.read_at, " event-columns
                        " FROM notifications n JOIN events e ON e.id = n.event_id"
                        " WHERE n.user_id = ?"
                        (if unread-only " AND n.read_at IS NULL" "")
                        " ORDER BY n.created_at DESC, n.rowid DESC"
                        (if limit " LIMIT ?" ""))
         (if limit (list user-id limit) (list user-id))))

(define (unread-count user-id)
  (car (column-values "SELECT count(*) FROM notifications WHERE user_id = ? AND read_at IS NULL"
                      user-id)))

;; Mark one of user-id's notifications read.  Returns #t when user-id has
;; a notification with that id, #f otherwise.
(define (mark-notification-read! user-id id)
  (and (pair? (column-values "SELECT 1 FROM notifications WHERE id = ? AND user_id = ?"
                             id user-id))
       (begin
         (sqlite3:execute (db) "UPDATE notifications SET read_at = ?
                                WHERE id = ? AND user_id = ? AND read_at IS NULL"
                          (current-seconds) id user-id)
         #t)))

;; Mark all of user-id's notifications read; returns how many were unread.
(define (mark-all-read! user-id)
  (let ((n (unread-count user-id)))
    (sqlite3:execute (db) "UPDATE notifications SET read_at = ?
                           WHERE user_id = ? AND read_at IS NULL"
                     (current-seconds) user-id)
    n))

;; The events of an issue, newest first.
(define (issue-events issue-id #!key (limit #f))
  (apply sqlite3:map-row row->event (db)
         (string-append "SELECT " event-columns " FROM events e WHERE e.issue_id = ?"
                        " ORDER BY e.created_at DESC, e.rowid DESC"
                        (if limit " LIMIT ?" ""))
         (if limit (list issue-id limit) (list issue-id))))


;;; Feed tokens
;;
;; A feed reader cannot log in, so a feed URL carries a secret token that
;; stands for its user.  Each user has one; regenerating it makes the old
;; URLs stop working.

(define (random-hex n)
  (let ((bytes (blob->string (random-bytes (make-blob n)))))
    (apply string-append
           (map (lambda (c)
                  (let ((h (number->string (char->integer c) 16)))
                    (if (= (string-length h) 1) (string-append "0" h) h)))
                (string->list bytes)))))

;; The feed token of user-id, made on first use.
(define (feed-token user-id)
  (let ((rows (column-values "SELECT token FROM feed_tokens WHERE user_id = ?" user-id)))
    (if (pair? rows)
        (car rows)
        (regenerate-feed-token! user-id))))

;; Give user-id a new feed token and return it.
(define (regenerate-feed-token! user-id)
  (let ((token (random-hex 16)))
    (sqlite3:execute (db) "
      INSERT INTO feed_tokens (user_id, token, created_at) VALUES (?, ?, ?)
      ON CONFLICT(user_id) DO UPDATE SET token = excluded.token,
                                         created_at = excluded.created_at"
      user-id token (current-seconds))
    token))

;; The id of the user whose feed token this is, or #f.
(define (feed-token-user token)
  (let ((rows (column-values "SELECT user_id FROM feed_tokens WHERE token = ?" token)))
    (and (pair? rows) (car rows))))


;;; Atom feeds (RFC 4287)
;;
;; base-url is where the web interface is served, such as
;; "https://tracker.example.org"; entries link to its issue pages.  An
;; entry's id is the issue page URL with the event's id as fragment, which
;; stays the same however often the feed is read.  actor-name maps a user
;; id (or #f) to the name shown as the entry's author.

(define (rfc3339 seconds)
  (time->string (seconds->utc-time seconds) "%Y-%m-%dT%H:%M:%SZ"))

(define (issue-url base-url issue-id)
  (string-append base-url "/issues/" issue-id))

(define (event-entry base-url actor-name ev)
  `(entry
    (id ,(string-append (issue-url base-url (event-issue-id ev)) "#event-" (event-id ev)))
    (title ,(string-append (event-issue-title ev) ": " (event-summary ev)))
    (updated ,(rfc3339 (event-created-at ev)))
    (author (name ,(or (actor-name (event-actor-id ev)) "Scrutiny")))
    (link (@ (rel "alternate") (href ,(issue-url base-url (event-issue-id ev)))))
    (category (@ (term ,(event-type->string (event-kind ev)))))
    (summary ,(event-summary ev))))

(define (atom-feed id title self-url alternate-url events base-url actor-name)
  (with-output-to-string
    (lambda ()
      (display "<?xml version=\"1.0\" encoding=\"utf-8\"?>\n")
      (SRV:send-reply
       (pre-post-order
        `(feed (@ (xmlns "http://www.w3.org/2005/Atom"))
               (id ,id)
               (title ,title)
               (updated ,(rfc3339 (if (null? events)
                                      (current-seconds)
                                      (apply max (map event-created-at events)))))
               (link (@ (rel "self") (href ,self-url)))
               (link (@ (rel "alternate") (href ,alternate-url)))
               (generator "Scrutiny")
               ,@(map (lambda (ev) (event-entry base-url actor-name ev)) events))
        universal-conversion-rules)))))

;; An Atom feed of the notifications ns of one user.  self-url is the
;; feed's own URL.
(define (notifications->atom ns base-url self-url
                             #!key (title "Scrutiny notifications") (actor-name (lambda (id) #f)))
  (atom-feed (string-append base-url "/notifications") title self-url
             (string-append base-url "/notifications")
             (map notification-event ns) base-url actor-name))

;; An Atom feed of the events evs of one issue.
(define (events->atom evs issue-id base-url self-url
                      #!key (title #f) (actor-name (lambda (id) #f)))
  (atom-feed (issue-url base-url issue-id)
             (or title (string-append "Scrutiny issue " issue-id))
             self-url (issue-url base-url issue-id) evs base-url actor-name))

)
