// Copyright (C) 2026 close2.
// Use of this source code is governed by an MIT-style license that can be
// found in the LICENSE file.

/** TLS alert level: warning (1). */
ALERT-LEVEL-WARNING ::= 1
/** TLS alert level: fatal (2). */
ALERT-LEVEL-FATAL ::= 2

/** TLS alert description: close_notify (0). */
ALERT-CLOSE-NOTIFY ::= 0
/** TLS alert description: unexpected_message (10). */
ALERT-UNEXPECTED-MESSAGE ::= 10
/** TLS alert description: bad_record_mac (20). */
ALERT-BAD-RECORD-MAC ::= 20
/** TLS alert description: record_overflow (22). */
ALERT-RECORD-OVERFLOW ::= 22
/** TLS alert description: handshake_failure (40). */
ALERT-HANDSHAKE-FAILURE ::= 40
/** TLS alert description: bad_certificate (42). */
ALERT-BAD-CERTIFICATE ::= 42
/** TLS alert description: unsupported_certificate (43). */
ALERT-UNSUPPORTED-CERTIFICATE ::= 43
/** TLS alert description: certificate_expired (45). */
ALERT-CERTIFICATE-EXPIRED ::= 45
/** TLS alert description: illegal_parameter (47). */
ALERT-ILLEGAL-PARAMETER ::= 47
/** TLS alert description: unknown_ca (48). */
ALERT-UNKNOWN-CA ::= 48
/** TLS alert description: access_denied (49). */
ALERT-ACCESS-DENIED ::= 49
/** TLS alert description: decode_error (50). */
ALERT-DECODE-ERROR ::= 50
/** TLS alert description: decrypt_error (51). */
ALERT-DECRYPT-ERROR ::= 51
/** TLS alert description: protocol_version (70). */
ALERT-PROTOCOL-VERSION ::= 70
/** TLS alert description: internal_error (80). */
ALERT-INTERNAL-ERROR ::= 80
/** TLS alert description: inappropriate_fallback (86). */
ALERT-INAPPROPRIATE-FALLBACK ::= 86
/** TLS alert description: user_canceled (90). */
ALERT-USER-CANCELED ::= 90
/** TLS alert description: missing_extension (109). */
ALERT-MISSING-EXTENSION ::= 109
/** TLS alert description: unsupported_extension (110). */
ALERT-UNSUPPORTED-EXTENSION ::= 110
/** TLS alert description: unrecognized_name (112). */
ALERT-UNRECOGNIZED-NAME ::= 112
/** TLS alert description: certificate_required (116). */
ALERT-CERTIFICATE-REQUIRED ::= 116
/** TLS alert description: no_application_protocol (120). */
ALERT-NO-APPLICATION-PROTOCOL ::= 120

/**
Exception thrown on TLS 1.3 protocol errors or received TLS alerts.
*/
class TlsAlertException:
  /** Alert severity ($ALERT-LEVEL-WARNING or $ALERT-LEVEL-FATAL). */
  level/int
  /** RFC 8446 alert description code. */
  description/int
  /** Human-readable diagnostic message. */
  message/string
  /** Whether this exception originated from an alert sent by the peer. */
  from-peer/bool

  constructor --.level --.description --.message --.from-peer=false:

  constructor.fatal description/int message/string --from-peer/bool=false:
    level = ALERT-LEVEL-FATAL
    this.description = description
    this.message = message
    this.from-peer = from-peer

  stringify -> string:
    origin := from-peer ? "peer alert" : "tls alert"
    return "$origin($description): $message"
