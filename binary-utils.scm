;; binary-utils.scm
;;
;; Conversions between text, bytes and the "raw strings" that some eggs
;; still use for binary data.
;;
;; Scrutiny handles three kinds of value:
;;
;;   text        a string of Unicode characters (names, comments, passwords);
;;   bytes       a bytevector (attachment contents, keys, random data);
;;   raw string  a string whose characters are all below 256, one per byte.
;;
;; Raw strings are what the base64 and pbkdf2 eggs consume and produce:
;; they read each character as one byte.  They are used only at the
;; boundary with those eggs; core (chicken bytevector) converts between
;; bytes and raw strings with string->latin1 and latin1->string.
;;
;; Text must not be handed to those eggs directly: a character above 255
;; does not fit in a byte.  text->raw first encodes text as UTF-8, which is
;; also how the CHICKEN 5 build of Scrutiny saw every string, so values
;; derived from text (password hashes, for one) stay the same.

(module binary-utils
        (
         random-bytevector
         bytevector->hex
         text->raw
         raw->text
         )

        (import scheme
                (scheme base)
                (chicken base)
                (chicken bytevector)
                (chicken random))


;; N bytes from the operating system's entropy source.
(define (random-bytevector n)
  (let ((bv (make-bytevector n)))
    (random-bytes bv)
    bv))

;; The bytes of bv as lowercase hex digits, two per byte.
(define (bytevector->hex bv)
  (let loop ((i (- (bytevector-length bv) 1)) (digits '()))
    (if (< i 0)
        (apply string-append digits)
        (let ((h (number->string (bytevector-u8-ref bv i) 16)))
          (loop (- i 1)
                (cons (if (= (string-length h) 1) (string-append "0" h) h)
                      digits))))))

;; The UTF-8 encoding of text s, as a raw string.
(define (text->raw s)
  (latin1->string (string->utf8 s)))

;; The text whose UTF-8 encoding is the raw string r.
(define (raw->text r)
  (utf8->string (string->latin1 r)))

)
