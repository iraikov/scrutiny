;; multipart-form.scm
;;
;; Parsing of multipart/form-data request bodies (RFC 7578, using the
;; multipart syntax of RFC 2046), the format browsers use to submit forms
;; that include files.
;;
;; A body is a sequence of parts separated by a boundary line,
;; "--<boundary>", and closed by "--<boundary>--".  Each part has a block
;; of headers, a blank line, and its content; the CRLF before the next
;; boundary line belongs to the boundary, not to the content.  The
;; Content-Disposition header of each part names the form field and, for
;; a file, the file's name:
;;
;;   --xyz
;;   Content-Disposition: form-data; name="comment"
;;
;;   Looks good
;;   --xyz
;;   Content-Disposition: form-data; name="file"; filename="a.png"
;;   Content-Type: image/png
;;
;;   <bytes>
;;   --xyz--
;;
;; The parser is written in a combinator style:
;; A parser is a procedure from the remaining input to (list value rest),
;; or #f when the input does not start with what it parses; each grammar
;; rule below is one such parser, following the ABNF quoted above it.
;;
;; The body is bytes.  The parsers read it as a raw string, one character
;; per byte (see binary-utils.scm), so that the content of a part is
;; taken byte for byte; the input of the parsers is a position in that
;; string.  A part's content is taken by searching for the next
;; delimiter.  Field names, file names and the values of ordinary fields
;; are then decoded from UTF-8, the encoding browsers use for forms.

(module multipart-form
        (
         multipart-part?
         multipart-part-name
         multipart-part-filename
         multipart-part-content-type
         multipart-part-data
         parse-multipart-body
         read-multipart-body
         multipart-field
         multipart-file
         )

        (import scheme
                (scheme base)
                (chicken base)
                (chicken bytevector)
                (chicken io)
                (chicken string)
                srfi-1
                srfi-13
                srfi-14
                matchable
                binary-utils)


;; One part of a form: the field name, the file name (#f for an ordinary
;; field), the part's content type (#f when not given) and its content as
;; a bytevector.
(define-record-type multipart-part
  (make-multipart-part name filename content-type data)
  multipart-part?
  (name         multipart-part-name)
  (filename     multipart-part-filename)
  (content-type multipart-part-content-type)
  (data         multipart-part-data))


;;; Input

;; The input of a parser: a string and the position of the next
;; character to read.
(define (make-input str) (cons str 0))
(define (input-string in) (car in))
(define (input-position in) (cdr in))
(define (input-end? in) (>= (cdr in) (string-length (car in))))
(define (input-char in) (string-ref (car in) (cdr in)))
(define (input-advance in n) (cons (car in) (+ (cdr in) n)))


;;; Parser combinators

;; One character satisfying pred?.
(define (char-if pred?)
  (lambda (in)
    (and (not (input-end? in))
         (pred? (input-char in))
         (list (input-char in) (input-advance in 1)))))

;; The literal string lit.
(define (lit str)
  (lambda (in)
    (let ((end (+ (input-position in) (string-length str))))
      (and (<= end (string-length (input-string in)))
           (string=? str (substring (input-string in) (input-position in) end))
           (list str (input-advance in (string-length str)))))))

;; Zero or more characters satisfying pred?, as a string.
(define (many pred?)
  (lambda (in)
    (let loop ((j (input-position in)))
      (if (and (< j (string-length (input-string in)))
               (pred? (string-ref (input-string in) j)))
          (loop (+ j 1))
          (list (substring (input-string in) (input-position in) j)
                (cons (input-string in) j))))))

;; One or more characters satisfying pred?, as a string.
(define (many1 pred?)
  (lambda (in)
    (match ((many pred?) in)
      (("" rst) #f)
      (result result))))

;; Zero or more results of the parser f, as a list.
(define (consume f)
  (lambda (in)
    (let loop ((lst (list)) (rst in))
      (match (f rst)
        ((a rst) (loop (cons a lst) rst))
        (else (list (reverse lst) rst))))))

;; The parsers ps one after another; the value is the list of their values.
(define (seq . ps)
  (lambda (in)
    (let loop ((ps ps) (vals '()) (rst in))
      (if (null? ps)
          (list (reverse vals) rst)
          (match ((car ps) rst)
            ((v rst) (loop (cdr ps) (cons v vals) rst))
            (else #f))))))

;; The first of the parsers ps that succeeds.
(define (alt . ps)
  (lambda (in) (any (lambda (p) (p in)) ps)))

;; The parser p with its value transformed by f; fails when f returns #f.
(define (using p f)
  (lambda (in)
    (match (p in)
      ((v rst) (let ((r (f v))) (and r (list r rst))))
      (else #f))))

;; Everything up to the next occurrence of the string stop, which is
;; left unread.
(define (until stop)
  (lambda (in)
    (let ((j (substring-index stop (input-string in) (input-position in))))
      (and j (list (substring (input-string in) (input-position in) j)
                   (cons (input-string in) j))))))


;;; Character classes (RFC 2045, section 5.1; RFC 5234, appendix B.1)

;; token := 1*<any CHAR except SPACE, CTLs, or tspecials>
;; tspecials := "(" / ")" / "<" / ">" / "@" / "," / ";" / ":" / "\" /
;;              <"> / "/" / "[" / "]" / "?" / "="
(define char-set:token
  (char-set-difference (ucs-range->char-set 33 127)
                       (string->char-set "()<>@,;:\\\"/[]?=")))

(define (token-char? c) (char-set-contains? char-set:token c))
(define (wsp-char? c) (memv c '(#\space #\tab)))
(define (field-name-char? c) (and (char>? c #\space) (char<? c #\delete) (not (char=? c #\:))))

(define crlf (lit "\r\n"))
(define wsp (many wsp-char?))


;;; Header parameters (RFC 2045, section 5.1; RFC 2183)

;;  quoted-string := DQUOTE *( qdtext / quoted-pair ) DQUOTE
;;  qdtext        := <any CHAR except DQUOTE and "\">
;;  quoted-pair   := "\" CHAR
(define quoted-string
  (using (seq (lit "\"")
              (consume (alt (using (seq (lit "\\") (char-if char?)) cadr)
                            (char-if (lambda (c) (not (memv c '(#\" #\\)))))))
              (lit "\""))
         (lambda (v) (list->string (cadr v)))))

;;  parameter := attribute "=" value
;;  attribute := token
;;  value     := token / quoted-string
(define parameter
  (using (seq (many1 token-char?) (lit "=") (alt quoted-string (many1 token-char?)))
         (match-lambda ((attribute _ value) (cons (string-downcase attribute) value)))))

;;  disposition := disposition-type *( ";" parameter )
;;
;; The value is the parameters, as an alist of (lowercase-attribute . value).
(define disposition
  (using (seq (many1 token-char?) (consume (seq wsp (lit ";") wsp parameter)))
         (match-lambda ((type params) (map cadddr params)))))

(define (disposition-parameters value)
  (match (disposition (make-input value))
    ((params rst) params)
    (else '())))


;;; Parts (RFC 2046, section 5.1.1)

;;  header := field-name ":" *WSP field-value CRLF
;;
;; The value is (lowercase-field-name . field-value).
(define header
  (using (seq (many1 field-name-char?) (lit ":") wsp (until "\r\n") crlf)
         (match-lambda ((name _ _ value _)
                        (cons (string-downcase name) (string-trim-right value wsp-char?))))))

;;  body-part := *header CRLF content
;;  content   := *OCTET, up to the next delimiter
;;
;; Fails for a part whose Content-Disposition names no field.
(define (body-part delimiter)
  (using (seq (consume header) crlf (until delimiter))
         (match-lambda ((headers _ content) (headers->part headers content)))))

(define (headers->part headers content)
  (let* ((params (disposition-parameters
                  (or (alist-ref "content-disposition" headers string=?) "")))
         (text (lambda (raw) (and raw (raw->text raw))))
         (name (alist-ref "name" params string=?)))
    (and name
         (make-multipart-part (text name)
                              (text (alist-ref "filename" params string=?))
                              (text (alist-ref "content-type" headers string=?))
                              (string->latin1 content)))))

;;  multipart-body    := [preamble CRLF] dash-boundary transport-padding CRLF
;;                       body-part *encapsulation
;;                       close-delimiter transport-padding [CRLF epilogue]
;;  dash-boundary     := "--" boundary
;;  delimiter         := CRLF dash-boundary
;;  close-delimiter   := delimiter "--"
;;  encapsulation     := delimiter transport-padding CRLF body-part
;;  transport-padding := *LWSP-char
;;
;; Also accepts a body with no parts, "--boundary--".  Whatever follows
;; the close delimiter (the epilogue) is ignored.
(define (multipart-body boundary)
  (let* ((dash-boundary   (lit (string-append "--" boundary)))
         (delimiter       (string-append "\r\n--" boundary))
         (close-delimiter (lit (string-append delimiter "--")))
         (part            (body-part delimiter))
         (first-boundary  (alt dash-boundary
                               (seq (until delimiter) (lit delimiter))))
         (encapsulation   (using (seq (lit delimiter) wsp crlf part) cadddr)))
    (alt (using (seq dash-boundary (lit "--"))
                (lambda (v) '()))
         (using (seq first-boundary wsp crlf part (consume encapsulation) close-delimiter)
                (match-lambda ((_ _ _ first others _) (cons first others)))))))


;;; Entry points

;; The parts of body, a multipart/form-data body delimited by boundary.
;; body is a bytevector, or a string, which is taken as text and read as
;; its UTF-8 encoding.  Signals an error with message
;; "malformed-multipart" when body does not have that form.
(define (parse-multipart-body body boundary)
  (let ((raw (latin1->string (if (string? body) (string->utf8 body) body))))
    (match ((multipart-body boundary) (make-input raw))
      ((parts rst) parts)
      (else (error 'parse-multipart-body "malformed-multipart")))))

;; Read a multipart/form-data body of content-length bytes from port and
;; parse it.  Signals "multipart-too-large" when content-length exceeds
;; max-length, without reading the body.
(define (read-multipart-body port boundary content-length #!key (max-length #f))
  (when (and max-length (> content-length max-length))
    (error 'read-multipart-body "multipart-too-large" content-length max-length))
  (let ((body (read-bytevector content-length port)))
    (if (or (eof-object? body) (< (bytevector-length body) content-length))
        (error 'read-multipart-body "malformed-multipart" "body shorter than its Content-Length")
        (parse-multipart-body body boundary))))


;;; Lookup

;; The value of the ordinary (non-file) field name, as text, or #f.
(define (multipart-field parts name)
  (let ((part (find (lambda (p) (and (string=? (multipart-part-name p) name)
                                     (not (multipart-part-filename p))))
                    parts)))
    (and part (utf8->string (multipart-part-data part)))))

;; The file submitted in field name, or #f.  A file input left empty is
;; sent with an empty file name, and counts as no file.
(define (multipart-file parts name)
  (find (lambda (p) (and (string=? (multipart-part-name p) name)
                         (multipart-part-filename p)
                         (not (string-null? (multipart-part-filename p)))))
        parts))

)
