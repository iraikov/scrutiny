;; multipart-form.scm
;;
;; Parsing of multipart/form-data request bodies (RFC 7578), the format
;; browsers use to submit forms that include files.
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
;; Content is kept byte for byte, so binary files pass through unchanged.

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
                (chicken base)
                (chicken condition)
                (chicken io)
                (chicken string)
                srfi-1
                srfi-13)


;; One part of a form: the field name, the file name (#f for an ordinary
;; field), the part's content type (#f when not given) and its content as
;; a byte string.
(define-record-type multipart-part
  (make-multipart-part name filename content-type data)
  multipart-part?
  (name         multipart-part-name)
  (filename     multipart-part-filename)
  (content-type multipart-part-content-type)
  (data         multipart-part-data))

(define (malformed what)
  (error 'parse-multipart-body "malformed-multipart" what))


;;; Header parameters

;; Parse the parameters after a header's first value, as in
;; `form-data; name="a"; filename="b \"c\".txt"`, into an alist of
;; (lowercase-name . value).  Values may be tokens or quoted strings with
;; backslash escapes.
(define (header-parameters s)
  (let ((len (string-length s)))
    (define (skip-spaces i)
      (if (and (< i len) (memv (string-ref s i) '(#\space #\tab))) (skip-spaces (+ i 1)) i))
    (define (read-token i stops)
      (let loop ((j i))
        (if (and (< j len) (not (memv (string-ref s j) stops)))
            (loop (+ j 1))
            (values (string-trim-both (substring s i j)) j))))
    (define (read-quoted i)               ; i is just after the opening quote
      (let loop ((j i) (acc '()))
        (cond ((>= j len) (malformed "unterminated quoted string"))
              ((char=? (string-ref s j) #\\)
               (if (< (+ j 1) len)
                   (loop (+ j 2) (cons (string-ref s (+ j 1)) acc))
                   (malformed "dangling escape")))
              ((char=? (string-ref s j) #\") (values (list->string (reverse acc)) (+ j 1)))
              (else (loop (+ j 1) (cons (string-ref s j) acc))))))
    ;; Skip the first value (e.g. "form-data") up to the first ';'.
    (let-values (((first i) (read-token 0 '(#\;))))
      (let loop ((i i) (acc '()))
        (let ((i (skip-spaces i)))
          (cond ((>= i len) (reverse acc))
                ((char=? (string-ref s i) #\;) (loop (+ i 1) acc))
                (else
                 (let-values (((name j) (read-token i '(#\= #\;))))
                   (if (and (< j len) (char=? (string-ref s j) #\=))
                       (let ((k (skip-spaces (+ j 1))))
                         (if (and (< k len) (char=? (string-ref s k) #\"))
                             (let-values (((value m) (read-quoted (+ k 1))))
                               (loop m (cons (cons (string-downcase name) value) acc)))
                             (let-values (((value m) (read-token k '(#\;))))
                               (loop m (cons (cons (string-downcase name) value) acc)))))
                       (loop j (cons (cons (string-downcase name) "") acc)))))))))))


;;; Parts

;; The headers of a part, from the text between its boundary line and the
;; blank line, as an alist of (lowercase-name . value).
(define (parse-part-headers text)
  (filter-map (lambda (line)
                (let ((colon (string-index line #\:)))
                  (and colon
                       (cons (string-downcase (string-trim-both (substring line 0 colon)))
                             (string-trim-both (substring line (+ colon 1)))))))
              (string-split text "\r\n")))

(define (make-part headers data)
  (let* ((disposition (or (alist-ref "content-disposition" headers string=?)
                          (malformed "part without Content-Disposition")))
         (params (header-parameters disposition))
         (name (or (alist-ref "name" params string=?)
                   (malformed "part without a field name"))))
    (make-multipart-part name
                         (alist-ref "filename" params string=?)
                         (alist-ref "content-type" headers string=?)
                         data)))

;; The parts of body, a multipart/form-data body delimited by boundary.
;; Signals an error with message "malformed-multipart" when body does not
;; have that form.
(define (parse-multipart-body body boundary)
  (let* ((delimiter (string-append "--" boundary))
         (separator (string-append "\r\n" delimiter))
         (len (string-length body))
         (start (cond ((string-prefix? delimiter body) 0)
                      ((substring-index separator body)
                       => (lambda (i) (+ i 2)))       ; skip a preamble
                      (else (malformed "no boundary")))))
    ;; i is the index just after a delimiter.
    (let loop ((i (+ start (string-length delimiter))) (parts '()))
      (cond ((string-prefix? "--" (substring body i (min len (+ i 2))))
             (reverse parts))
            ((not (string-prefix? "\r\n" (substring body i (min len (+ i 2)))))
             (malformed "boundary not followed by a line break"))
            (else
             (let* ((head-start (+ i 2))
                    (head-end (or (substring-index "\r\n\r\n" body head-start)
                                  (malformed "part headers not terminated")))
                    (data-start (+ head-end 4))
                    (data-end (or (substring-index separator body data-start)
                                  (malformed "missing closing boundary")))
                    (part (make-part (parse-part-headers
                                      (substring body head-start head-end))
                                     (substring body data-start data-end))))
               (loop (+ data-end (string-length separator)) (cons part parts))))))))

;; Read a multipart/form-data body of content-length bytes from port and
;; parse it.  Signals "multipart-too-large" when content-length exceeds
;; max-length, without reading the body.
(define (read-multipart-body port boundary content-length #!key (max-length #f))
  (when (and max-length (> content-length max-length))
    (error 'read-multipart-body "multipart-too-large" content-length max-length))
  (let ((body (read-string content-length port)))
    (if (or (eof-object? body) (< (string-length body) content-length))
        (malformed "body shorter than its Content-Length")
        (parse-multipart-body body boundary))))


;;; Lookup

;; The value of the ordinary (non-file) field name, or #f.
(define (multipart-field parts name)
  (let ((part (find (lambda (p) (and (string=? (multipart-part-name p) name)
                                     (not (multipart-part-filename p))))
                    parts)))
    (and part (multipart-part-data part))))

;; The file submitted in field name, or #f.  A file input left empty is
;; sent with an empty file name, and counts as no file.
(define (multipart-file parts name)
  (find (lambda (p) (and (string=? (multipart-part-name p) name)
                         (multipart-part-filename p)
                         (not (string-null? (multipart-part-filename p)))))
        parts))

)
