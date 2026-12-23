// Copyright (C) 2026 close2.
// Use of this source code is governed by an MIT-style license that can be
// found in the LICENSE file.

/**
TLS 1.3 protocol constants shared by all modules of this package.

All constants are re-exported by `tls13`. Alert codes live in `alert.toit`.
*/

// ---------------------------------------------------------------------------
// Record layer (RFC 8446 Section 5).

/** TLS record content type `change_cipher_spec` (20). */
RECORD-TYPE-CHANGE-CIPHER-SPEC ::= 20
/** TLS record content type `alert` (21). */
RECORD-TYPE-ALERT ::= 21
/** TLS record content type `handshake` (22). */
RECORD-TYPE-HANDSHAKE ::= 22
/** TLS record content type `application_data` (23). */
RECORD-TYPE-APPLICATION-DATA ::= 23

/** Legacy record version `0x0301` (accepted in the first plaintext `ClientHello` record). */
LEGACY-VERSION-TLS10 ::= 0x0301
/** Legacy record version `0x0303` (written in every record). */
LEGACY-VERSION-TLS12 ::= 0x0303

/** Maximum TLS 1.3 record plaintext length (RFC 8446 Section 5.1). */
MAX-PLAINTEXT-SIZE ::= 16384
/** Maximum TLS 1.3 AEAD ciphertext payload length (`2^14 + 256`, RFC 8446 Section 5.2). */
MAX-CIPHERTEXT-SIZE ::= 16384 + 256
/** Default outgoing plaintext chunk per TLS record on embedded targets. */
DEFAULT-WRITE-RECORD-SIZE ::= 2048
/** 5-byte TLS record header size. */
RECORD-HEADER-SIZE ::= 5

/** AES-GCM per-key record threshold before triggering automatic `KeyUpdate` (RFC 8446 Section 5.5). */
AEAD-KEY-UPDATE-THRESHOLD ::= 1 << 24
/** Hard AES-GCM per-key sequence cap for sent records (`< 2^24.5`, RFC 8446 Section 5.5). */
AEAD-HARD-SEQUENCE-LIMIT ::= 23_700_000

// ---------------------------------------------------------------------------
// Handshake (RFC 8446 Section 4).

/** Handshake message type `hello_request` (TLS 1.2 only). */
HS-HELLO-REQUEST ::= 0
/** Handshake message type `client_hello`. */
HS-CLIENT-HELLO ::= 1
/** Handshake message type `server_hello` (also used by `HelloRetryRequest`). */
HS-SERVER-HELLO ::= 2
/** Handshake message type `new_session_ticket`. */
HS-NEW-SESSION-TICKET ::= 4
/** Handshake message type `encrypted_extensions`. */
HS-ENCRYPTED-EXTENSIONS ::= 8
/** Handshake message type `certificate`. */
HS-CERTIFICATE ::= 11
/** Handshake message type `server_key_exchange` (TLS 1.2 only). */
HS-SERVER-KEY-EXCHANGE ::= 12
/** Handshake message type `certificate_request`. */
HS-CERTIFICATE-REQUEST ::= 13
/** Handshake message type `server_hello_done` (TLS 1.2 only). */
HS-SERVER-HELLO-DONE ::= 14
/** Handshake message type `certificate_verify`. */
HS-CERTIFICATE-VERIFY ::= 15
/** Handshake message type `client_key_exchange` (TLS 1.2 only). */
HS-CLIENT-KEY-EXCHANGE ::= 16
/** Handshake message type `finished`. */
HS-FINISHED ::= 20
/** Handshake message type `key_update`. */
HS-KEY-UPDATE ::= 24

/** Protocol version TLS 1.2 (`legacy_version`). */
TLS-VERSION-12 ::= 0x0303
/** Protocol version TLS 1.3. */
TLS-VERSION-13 ::= 0x0304

/** NamedGroup `secp256r1`. */
GROUP-SECP256R1 ::= 0x0017
/** NamedGroup `secp384r1`. */
GROUP-SECP384R1 ::= 0x0018
/** NamedGroup `secp521r1`. */
GROUP-SECP521R1 ::= 0x0019

/** All ECDHE groups implemented by this package. */
SUPPORTED-GROUPS ::= [GROUP-SECP256R1, GROUP-SECP384R1, GROUP-SECP521R1]

/** SignatureScheme `ecdsa_secp256r1_sha256`. */
SIGNATURE-ECDSA-SECP256R1-SHA256 ::= 0x0403
/** SignatureScheme `ecdsa_secp384r1_sha384`. */
SIGNATURE-ECDSA-SECP384R1-SHA384 ::= 0x0503
/** SignatureScheme `ecdsa_secp521r1_sha512`. */
SIGNATURE-ECDSA-SECP521R1-SHA512 ::= 0x0603
/** SignatureScheme `rsa_pss_rsae_sha256`. */
SIGNATURE-RSA-PSS-RSAE-SHA256 ::= 0x0804
/** SignatureScheme `rsa_pss_rsae_sha384`. */
SIGNATURE-RSA-PSS-RSAE-SHA384 ::= 0x0805
/** SignatureScheme `rsa_pss_rsae_sha512`. */
SIGNATURE-RSA-PSS-RSAE-SHA512 ::= 0x0806
/** SignatureScheme `rsa_pkcs1_sha256` (certificate signatures only). */
SIGNATURE-RSA-PKCS1-SHA256 ::= 0x0401
/** SignatureScheme `rsa_pkcs1_sha384` (certificate signatures only). */
SIGNATURE-RSA-PKCS1-SHA384 ::= 0x0501
/** SignatureScheme `rsa_pkcs1_sha512` (certificate signatures only). */
SIGNATURE-RSA-PKCS1-SHA512 ::= 0x0601

/** Signature schemes accepted in `CertificateVerify` by the client. */
SUPPORTED-SIGNATURE-SCHEMES ::= [
  SIGNATURE-ECDSA-SECP256R1-SHA256,
  SIGNATURE-ECDSA-SECP384R1-SHA384,
  SIGNATURE-ECDSA-SECP521R1-SHA512,
  SIGNATURE-RSA-PSS-RSAE-SHA256,
  SIGNATURE-RSA-PSS-RSAE-SHA384,
  SIGNATURE-RSA-PSS-RSAE-SHA512,
]

/** Signature schemes accepted in X.509 chain signatures (`signature_algorithms_cert`). */
SUPPORTED-CERTIFICATE-SIGNATURE-SCHEMES ::= [
  SIGNATURE-ECDSA-SECP256R1-SHA256,
  SIGNATURE-ECDSA-SECP384R1-SHA384,
  SIGNATURE-ECDSA-SECP521R1-SHA512,
  SIGNATURE-RSA-PSS-RSAE-SHA256,
  SIGNATURE-RSA-PSS-RSAE-SHA384,
  SIGNATURE-RSA-PSS-RSAE-SHA512,
  SIGNATURE-RSA-PKCS1-SHA256,
  SIGNATURE-RSA-PKCS1-SHA384,
  SIGNATURE-RSA-PKCS1-SHA512,
]

/** PSK key exchange mode `psk_ke` (RFC 8446 Section 4.2.9). */
PSK-KE ::= 0
/** PSK key exchange mode `psk_dhe_ke` (RFC 8446 Section 4.2.9). */
PSK-DHE-KE ::= 1

/** Extension `server_name` (RFC 6066). */
EXT-SERVER-NAME ::= 0x0000
/** Extension `max_fragment_length` (RFC 6066). */
EXT-MAX-FRAGMENT-LENGTH ::= 0x0001
/** Extension `supported_groups`. */
EXT-SUPPORTED-GROUPS ::= 0x000a
/** Extension `ec_point_formats` (RFC 8422, TLS 1.2 only). */
EXT-EC-POINT-FORMATS ::= 0x000b
/** Extension `signature_algorithms`. */
EXT-SIGNATURE-ALGORITHMS ::= 0x000d
/** Extension `application_layer_protocol_negotiation` (RFC 7301). */
EXT-ALPN ::= 0x0010
/** Extension `extended_master_secret` (RFC 7627, TLS 1.2 only). */
EXT-EXTENDED-MASTER-SECRET ::= 0x0017
/** Extension `record_size_limit` (RFC 8449). */
EXT-RECORD-SIZE-LIMIT ::= 0x001c
/** Extension `pre_shared_key`. */
EXT-PRE-SHARED-KEY ::= 0x0029
/** Extension `supported_versions`. */
EXT-SUPPORTED-VERSIONS ::= 0x002b
/** Extension `cookie`. */
EXT-COOKIE ::= 0x002c
/** Extension `psk_key_exchange_modes`. */
EXT-PSK-KEY-EXCHANGE-MODES ::= 0x002d
/** Extension `signature_algorithms_cert`. */
EXT-SIGNATURE-ALGORITHMS-CERT ::= 0x0032
/** Extension `key_share`. */
EXT-KEY-SHARE ::= 0x0033
/** Extension `renegotiation_info` (RFC 5746, TLS 1.2 only). */
EXT-RENEGOTIATION-INFO ::= 0xff01

// ---------------------------------------------------------------------------
// Hard bounds on untrusted input.

/** Maximum accepted `ClientHello` body size. */
MAX-CLIENT-HELLO-SIZE ::= 16384
/** Maximum number of extensions accepted in a `ClientHello`. */
MAX-CLIENT-HELLO-EXTENSIONS ::= 64
/** Maximum `cipher_suites` vector size in a `ClientHello`. */
MAX-CIPHER-SUITES-BYTES ::= 1024
/** Maximum number of `key_share` entries in a `ClientHello`. */
MAX-KEY-SHARES ::= 32
/** Maximum SNI host name length. */
MAX-SNI-HOST-LEN ::= 255
/** Maximum ALPN protocol name length (RFC 7301). */
MAX-ALPN-PROTO-LEN ::= 255
/** Maximum number of PSK identities retained from a `ClientHello`. */
MAX-RETAINED-PSK-CANDIDATES ::= 2
/** Maximum accepted `NewSessionTicket` body size. */
MAX-NEW-SESSION-TICKET-SIZE ::= 8192
/** Maximum `NewSessionTicket` lifetime (7 days, RFC 8446 Section 4.6.1). */
MAX-SESSION-TICKET-LIFETIME-S ::= 604_800
/** Maximum accepted `ServerHello` size. */
MAX-SERVER-HELLO-SIZE ::= 8192
/** Maximum accepted `EncryptedExtensions` size. */
MAX-ENCRYPTED-EXTENSIONS-SIZE ::= 4096
/** Maximum accepted `CertificateRequest` size. */
MAX-CERTIFICATE-REQUEST-SIZE ::= 4096
/** Maximum accepted `CertificateVerify` size. */
MAX-CERTIFICATE-VERIFY-SIZE ::= 2048
/** Maximum accepted TLS 1.2 `ServerKeyExchange` size. */
MAX-SERVER-KEY-EXCHANGE-SIZE ::= 2048
/** Maximum X.509 certificates allowed in a peer `Certificate` chain. */
MAX-CERT-CHAIN-LENGTH ::= 8

/**
Whether $error is a resource or scheduling error that must propagate instead of
  being converted into a protocol failure (for example "bad certificate").
*/
is-unrecoverable-error error/any -> bool:
  return error == "ALLOCATION_FAILED"
      or error == "OUT_OF_MEMORY"
      or error == "MALLOC_FAILED"
      or error == DEADLINE-EXCEEDED-ERROR
      or error == "CANCELED"
