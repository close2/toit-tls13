// Copyright (C) 2026 close2.
// Use of this source code is governed by an MIT-style license that can be
// found in the LICENSE file.

import crypto.ec show EcKey
import crypto.rsa show RsaKey
import crypto.sha show Sha256
import expect show *
import host.directory
import host.file
import host.pipe

import tls13 show
    ALERT-BAD-CERTIFICATE
    ALERT-CERTIFICATE-EXPIRED
    ALERT-UNKNOWN-CA
    ALERT-UNSUPPORTED-CERTIFICATE
    ParsedX509Certificate
    TlsAlertException
    TrustAnchor
    WEB-PKI-TRUST-ANCHORS
    parse-pem-certificates
    verify-certificate-chain
    verify-rsa-pss
import tls13.rsa-pss show sign-rsa-pss

main:
  tmp := directory.mkdtemp "/tmp/tls13-x509-test-"
  try:
    expect WEB-PKI-TRUST-ANCHORS.size >= 25
    test-rsa-pss tmp
    test-rsa-pss-sign tmp
    test-x509-chains tmp
    test-security-regressions tmp
    print "x509-rsa-pss-test: ALL PASSED"
  finally:
    catch: directory.rmdir tmp --recursive

test-rsa-pss-sign tmp/string -> none:
  msg := ByteArray 77: (it * 13 + 5) & 0xff
  msg-path := "$tmp/sign-msg.bin"
  sig-path := "$tmp/sign-sig.bin"
  file.write-contents msg --path=msg-path
  ["2048", "3072", "4096"].do: | bits/string |
    p1 := "$tmp/sign-$(bits)-p1.pem"
    p8 := "$tmp/sign-$(bits)-p8.pem"
    pub-pem := "$tmp/sign-$(bits)-pub.pem"
    pub-der := "$tmp/sign-$(bits)-pub.der"
    pipe.backticks ["openssl", "genpkey", "-algorithm", "RSA", "-pkeyopt", "rsa_keygen_bits:$bits", "-out", p8]
    pipe.backticks ["openssl", "rsa", "-in", p8, "-traditional", "-out", p1]
    pipe.backticks ["openssl", "pkey", "-in", p8, "-pubout", "-out", pub-pem]
    pipe.backticks ["openssl", "pkey", "-in", p8, "-pubout", "-outform", "DER", "-out", pub-der]
    spki-der := file.read-contents pub-der
    [p1, p8].do: | key-path/string |
      key := RsaKey.parse-private (file.read-contents key-path)
      [["sha256", 256], ["sha384", 384], ["sha512", 512]].do: | spec/List |
        alg := spec[0] as string
        hash-bits := spec[1] as int
        sig := sign-rsa-pss key.der msg --hash-bits=hash-bits
        expect-equals ((int.parse bits) / 8) sig.size
        expect (verify-rsa-pss spki-der msg sig --hash-bits=hash-bits)
        // Salted: two signatures of the same message differ.
        expect-not-equals sig (sign-rsa-pss key.der msg --hash-bits=hash-bits)
        file.write-contents sig --path=sig-path
        out := pipe.backticks [
          "openssl", "pkeyutl", "-verify", "-in", msg-path, "-sigfile", sig-path,
          "-pubin", "-inkey", pub-pem, "-rawin", "-digest", alg,
          "-pkeyopt", "rsa_padding_mode:pss",
          "-pkeyopt", "rsa_pss_saltlen:digest",
        ]
        expect (out.contains "Signature Verified Successfully")

  // Malformed keys are rejected.
  expect-throw-prefix_ "INVALID_RSA_PRIVATE_KEY": sign-rsa-pss #[0x30, 0x00] msg --hash-bits=256

expect-throw-prefix_ prefix/string [block] -> none:
  e := catch block
  expect (e is string and (e as string).starts-with prefix)

test-rsa-pss tmp/string -> none:
  ["2048", "4096"].do: | bits/string |
    priv := "$tmp/rsa-$(bits)-priv.pem"
    pub := "$tmp/rsa-$(bits)-pub.der"
    msg-path := "$tmp/msg.bin"
    sig-path := "$tmp/sig.bin"

    pipe.backticks ["openssl", "genpkey", "-algorithm", "RSA", "-pkeyopt", "rsa_keygen_bits:$bits", "-out", priv]
    pipe.backticks ["openssl", "pkey", "-in", priv, "-pubout", "-outform", "DER", "-out", pub]
    spki-der := file.read-contents pub

    msg := ByteArray 140: (it * 7 + 3) & 0xff
    file.write-contents msg --path=msg-path

    [["sha256", 256], ["sha384", 384], ["sha512", 512]].do: | spec/List |
      alg := spec[0] as string
      hash-bits := spec[1] as int
      pipe.backticks [
        "openssl", "pkeyutl", "-sign", "-in", msg-path, "-inkey", priv,
        "-rawin", "-digest", alg,
        "-pkeyopt", "rsa_padding_mode:pss",
        "-pkeyopt", "rsa_pss_saltlen:digest",
        "-out", sig-path,
      ]
      sig := file.read-contents sig-path
      expect (verify-rsa-pss spki-der msg sig --hash-bits=hash-bits)

      bad-sig := sig.copy
      bad-sig[bad-sig.size - 2] ^= 0x01
      expect-not (verify-rsa-pss spki-der msg bad-sig --hash-bits=hash-bits)

      bad-msg := msg.copy
      bad-msg[0] ^= 0x80
      expect-not (verify-rsa-pss spki-der bad-msg sig --hash-bits=hash-bits)

      // Wrong signature lengths.
      expect-not (verify-rsa-pss spki-der msg sig[..sig.size - 1] --hash-bits=hash-bits)
      expect-not (verify-rsa-pss spki-der msg (sig + #[0x00]) --hash-bits=hash-bits)

      // s >= n (all-0xff has the same byte length as n and is strictly > n).
      expect-not (verify-rsa-pss spki-der msg (ByteArray sig.size: 0xff) --hash-bits=hash-bits)

    // Structured salt-length mismatch: sign with saltlen=20 (SHA-256 has hLen=32).
    pipe.backticks [
      "openssl", "pkeyutl", "-sign", "-in", msg-path, "-inkey", priv,
      "-rawin", "-digest", "sha256",
      "-pkeyopt", "rsa_padding_mode:pss",
      "-pkeyopt", "rsa_pss_saltlen:20",
      "-out", sig-path,
    ]
    sig-s20 := file.read-contents sig-path
    // Default TLS 1.3 verification requires saltlen == hLen (32) -> must reject.
    expect-not (verify-rsa-pss spki-der msg sig-s20 --hash-bits=256)
    // Explicit salt-length=20 accepts the same signature, proving only saltlen differed.
    expect (verify-rsa-pss spki-der msg sig-s20 --hash-bits=256 --salt-length=20)
    // Explicit wrong salt-length=16 rejects it.
    expect-not (verify-rsa-pss spki-der msg sig-s20 --hash-bits=256 --salt-length=16)

test-x509-chains tmp/string -> none:
  // Generate Root CA (RSA-4096), Intermediate CA (EC P-384), and Leaf (EC P-256).
  root-key := "$tmp/root.key"
  root-cert := "$tmp/root.pem"
  int-key := "$tmp/int.key"
  int-csr := "$tmp/int.csr"
  int-cert := "$tmp/int.pem"
  int-ext := "$tmp/int.ext"
  leaf-key := "$tmp/leaf.key"
  leaf-csr := "$tmp/leaf.csr"
  leaf-cert := "$tmp/leaf.pem"
  leaf-ext := "$tmp/leaf.ext"

  pipe.backticks ["openssl", "genpkey", "-algorithm", "RSA", "-pkeyopt", "rsa_keygen_bits:4096", "-out", root-key]
  pipe.backticks [
    "openssl", "req", "-x509", "-new", "-key", root-key, "-sha256",
    "-days", "365", "-subj", "/CN=Test Root CA",
    "-addext", "basicConstraints=critical,CA:TRUE",
    "-addext", "keyUsage=critical,keyCertSign,cRLSign",
    "-out", root-cert,
  ]

  pipe.backticks ["openssl", "ecparam", "-name", "secp384r1", "-genkey", "-noout", "-out", int-key]
  pipe.backticks ["openssl", "req", "-new", "-key", int-key, "-subj", "/CN=Test Intermediate CA", "-out", int-csr]
  file.write-contents "basicConstraints=critical,CA:TRUE,pathlen:0\nkeyUsage=critical,keyCertSign,cRLSign\n" --path=int-ext
  pipe.backticks [
    "openssl", "x509", "-req", "-in", int-csr, "-CA", root-cert, "-CAkey", root-key,
    "-CAcreateserial", "-out", int-cert, "-days", "30", "-sha256", "-extfile", int-ext,
  ]

  pipe.backticks ["openssl", "ecparam", "-name", "secp256r1", "-genkey", "-noout", "-out", leaf-key]
  pipe.backticks ["openssl", "req", "-new", "-key", leaf-key, "-subj", "/CN=api.example.com", "-out", leaf-csr]
  file.write-contents "basicConstraints=critical,CA:FALSE\nkeyUsage=critical,digitalSignature\nextendedKeyUsage=serverAuth\nsubjectAltName=DNS:api.example.com,DNS:*.wild.example.com,IP:127.0.0.1\n" --path=leaf-ext
  pipe.backticks [
    "openssl", "x509", "-req", "-in", leaf-csr, "-CA", int-cert, "-CAkey", int-key,
    "-CAcreateserial", "-out", leaf-cert, "-days", "10", "-sha384", "-extfile", leaf-ext,
  ]

  root-pem := (file.read-contents root-cert).to-string
  int-pem := (file.read-contents int-cert).to-string
  leaf-pem := (file.read-contents leaf-cert).to-string

  anchors := TrustAnchor.list-from-pem root-pem
  leaf-der := (parse-pem-certificates leaf-pem).first as ByteArray
  int-der := (parse-pem-certificates int-pem).first as ByteArray
  chain := [leaf-der, int-der]

  now := Time.now.s-since-epoch
  spki := verify-certificate-chain chain
      --server-name="api.example.com"
      --trust-roots=anchors
      --now-epoch-s=now
  expect spki.size == 91

  // Wildcard + IP SAN matching.
  verify-certificate-chain chain --server-name="foo.wild.example.com" --trust-roots=anchors --now-epoch-s=now
  verify-certificate-chain chain --server-name="127.0.0.1" --trust-roots=anchors --now-epoch-s=now

  // Reject multi-label wildcard and wrong host.
  expect-alert ALERT-BAD-CERTIFICATE:
    verify-certificate-chain chain --server-name="a.b.wild.example.com" --trust-roots=anchors --now-epoch-s=now
  expect-alert ALERT-BAD-CERTIFICATE:
    verify-certificate-chain chain --server-name="evil.example.com" --trust-roots=anchors --now-epoch-s=now

  // Reject expired and not-yet-valid timestamps.
  expect-alert ALERT-CERTIFICATE-EXPIRED:
    verify-certificate-chain chain --server-name="api.example.com" --trust-roots=anchors --now-epoch-s=(now + 365 * 86400)
  expect-alert ALERT-CERTIFICATE-EXPIRED:
    verify-certificate-chain chain --server-name="api.example.com" --trust-roots=anchors --now-epoch-s=(now - 86400)

  // Reject missing CA anchor.
  expect-alert ALERT-UNKNOWN-CA:
    verify-certificate-chain [leaf-der] --server-name="api.example.com" --trust-roots=anchors --now-epoch-s=now

  // SPKI pin acceptance and rejection.
  h := Sha256
  h.add spki
  pin := h.get
  verify-certificate-chain [leaf-der] --server-name="api.example.com" --trust-roots=[] --spki-pins=[pin] --now-epoch-s=now
  bad-pin := pin.copy
  bad-pin[0] ^= 0xff
  expect-alert ALERT-UNKNOWN-CA:
    verify-certificate-chain [leaf-der] --server-name="api.example.com" --trust-roots=[] --spki-pins=[bad-pin] --now-epoch-s=now

  // Reject non-CA intermediate (leaf signed by non-CA leaf).
  bad-leaf-csr := "$tmp/badleaf.csr"
  bad-leaf-cert := "$tmp/badleaf.pem"
  pipe.backticks ["openssl", "req", "-new", "-key", int-key, "-subj", "/CN=bad.example.com", "-out", bad-leaf-csr]
  file.write-contents "basicConstraints=critical,CA:FALSE\nkeyUsage=critical,digitalSignature\nsubjectAltName=DNS:bad.example.com\n" --path=leaf-ext
  pipe.backticks [
    "openssl", "x509", "-req", "-in", bad-leaf-csr, "-CA", leaf-cert, "-CAkey", leaf-key,
    "-CAcreateserial", "-out", bad-leaf-cert, "-days", "5", "-sha256", "-extfile", leaf-ext,
  ]
  bad-leaf-der := (parse-pem-certificates (file.read-contents bad-leaf-cert).to-string).first as ByteArray
  // The certificate is newer than $now, and may only be valid from the next second on.
  now = Time.now.s-since-epoch
  expect-alert ALERT-BAD-CERTIFICATE:
    verify-certificate-chain [bad-leaf-der, leaf-der, int-der] --server-name="bad.example.com" --trust-roots=anchors --now-epoch-s=now

  // Reject unknown critical extension.
  crit-csr := "$tmp/crit.csr"
  crit-cert := "$tmp/crit.pem"
  crit-ext := "$tmp/crit.ext"
  pipe.backticks ["openssl", "req", "-new", "-key", leaf-key, "-subj", "/CN=crit.example.com", "-out", crit-csr]
  file.write-contents "subjectAltName=DNS:crit.example.com\n1.2.3.4.5.6.7=critical,ASN1:UTF8String:boom\n" --path=crit-ext
  pipe.backticks [
    "openssl", "x509", "-req", "-in", crit-csr, "-CA", int-cert, "-CAkey", int-key,
    "-CAcreateserial", "-out", crit-cert, "-days", "5", "-sha256", "-extfile", crit-ext,
  ]
  crit-der := (parse-pem-certificates (file.read-contents crit-cert).to-string).first as ByteArray
  expect-alert ALERT-UNSUPPORTED-CERTIFICATE:
    ParsedX509Certificate.parse crit-der

test-security-regressions tmp/string -> none:
  // TLS-03: Reject >33-bit RSA exponent, sub-2048-bit modulus, and handle 2049-bit odd-byte RSA quickly.
  rsa2049-priv := "$tmp/rsa2049-priv.pem"
  rsa2049-pub := "$tmp/rsa2049-pub.der"
  msg2049 := "$tmp/msg2049.bin"
  sig2049 := "$tmp/sig2049.bin"
  pipe.backticks ["openssl", "genpkey", "-algorithm", "RSA", "-pkeyopt", "rsa_keygen_bits:2049", "-out", rsa2049-priv]
  pipe.backticks ["openssl", "pkey", "-in", rsa2049-priv, "-pubout", "-outform", "DER", "-out", rsa2049-pub]
  spki2049 := file.read-contents rsa2049-pub
  m2049 := "test-2049".to-byte-array
  file.write-contents m2049 --path=msg2049
  pipe.backticks [
    "openssl", "pkeyutl", "-sign", "-in", msg2049, "-inkey", rsa2049-priv,
    "-rawin", "-digest", "sha256",
    "-pkeyopt", "rsa_padding_mode:pss", "-pkeyopt", "rsa_pss_saltlen:digest",
    "-out", sig2049,
  ]
  t0 := Time.monotonic-us
  expect (verify-rsa-pss spki2049 m2049 (file.read-contents sig2049) --hash-bits=256)
  elapsed-ms := (Time.monotonic-us - t0) / 1000
  expect elapsed-ms < 2000

  // 2047-bit RSA rejected.
  rsa2047-priv := "$tmp/rsa2047-priv.pem"
  rsa2047-pub := "$tmp/rsa2047-pub.der"
  pipe.backticks ["openssl", "genpkey", "-algorithm", "RSA", "-pkeyopt", "rsa_keygen_bits:2047", "-out", rsa2047-priv]
  pipe.backticks ["openssl", "pkey", "-in", rsa2047-priv, "-pubout", "-outform", "DER", "-out", rsa2047-pub]
  expect-not (verify-rsa-pss (file.read-contents rsa2047-pub) m2049 (ByteArray 256) --hash-bits=256)

  // >33-bit RSA public exponent rejected in SPKI.
  bad-exp-spki := build-rsa-spki (ByteArray 256: it == 0 ? 0x81 : (it == 255 ? 0x01 : 0x55)) #[0x01, 0x00, 0x00, 0x00, 0x01]
  // 0x0100000001 fits in 33 bits; 0x0200000001 exceeds 33 bits.
  too-big-exp-spki := build-rsa-spki (ByteArray 256: it == 0 ? 0x81 : (it == 255 ? 0x01 : 0x55)) #[0x02, 0x00, 0x00, 0x00, 0x01]
  expect-not (verify-rsa-pss too-big-exp-spki m2049 (ByteArray 256) --hash-bits=256)
  expect-not (verify-rsa-pss bad-exp-spki m2049 (ByteArray 256) --hash-bits=256)

  // TLS-04: id-RSASSA-PSS SPKI rejected for TLS 1.3 rsa_pss_rsae_* (allow-pss-spki=false), accepted when allowed.
  pss-priv := "$tmp/rsapss-priv.pem"
  pss-pub := "$tmp/rsapss-pub.der"
  pss-sig := "$tmp/rsapss-sig.bin"
  pipe.backticks [
    "openssl", "genpkey", "-algorithm", "RSA-PSS",
    "-pkeyopt", "rsa_keygen_bits:2048",
    "-pkeyopt", "rsa_pss_keygen_md:sha256",
    "-pkeyopt", "rsa_pss_keygen_mgf1_md:sha256",
    "-pkeyopt", "rsa_pss_keygen_saltlen:32",
    "-out", pss-priv,
  ]
  pipe.backticks ["openssl", "pkey", "-in", pss-priv, "-pubout", "-outform", "DER", "-out", pss-pub]
  pipe.backticks [
    "openssl", "pkeyutl", "-sign", "-in", msg2049, "-inkey", pss-priv,
    "-rawin", "-digest", "sha256",
    "-pkeyopt", "rsa_padding_mode:pss", "-pkeyopt", "rsa_pss_saltlen:32",
    "-out", pss-sig,
  ]
  pss-spki := file.read-contents pss-pub
  pss-sig-bytes := file.read-contents pss-sig
  expect-not (verify-rsa-pss pss-spki m2049 pss-sig-bytes --hash-bits=256)
  expect (verify-rsa-pss pss-spki m2049 pss-sig-bytes --hash-bits=256 --allow-pss-spki=true)
  expect-not (verify-rsa-pss pss-spki m2049 pss-sig-bytes --hash-bits=384 --allow-pss-spki=true)

  // TLS-01, TLS-02, TLS-04, TLS-08, TLS-09: X.509 chain & parsing regressions.
  root-key := "$tmp/reg-root.key"
  root-cert := "$tmp/reg-root.pem"
  pipe.backticks ["openssl", "ecparam", "-name", "secp384r1", "-genkey", "-noout", "-out", root-key]
  pipe.backticks [
    "openssl", "req", "-x509", "-new", "-key", root-key, "-sha384",
    "-days", "365", "-subj", "/CN=Reg Root CA",
    "-addext", "basicConstraints=critical,CA:TRUE",
    "-addext", "keyUsage=critical,keyCertSign,cRLSign",
    "-out", root-cert,
  ]
  anchors := TrustAnchor.list-from-pem (file.read-contents root-cert).to-string

  // Valid intermediate CA + leaf.
  int-key := "$tmp/reg-int.key"
  int-csr := "$tmp/reg-int.csr"
  int-cert := "$tmp/reg-int.pem"
  int-ext := "$tmp/reg-int.ext"
  pipe.backticks ["openssl", "ecparam", "-name", "secp256r1", "-genkey", "-noout", "-out", int-key]
  pipe.backticks ["openssl", "req", "-new", "-key", int-key, "-subj", "/CN=Reg Int CA", "-out", int-csr]
  file.write-contents "basicConstraints=critical,CA:TRUE\nkeyUsage=critical,keyCertSign\nextendedKeyUsage=serverAuth\n" --path=int-ext
  pipe.backticks [
    "openssl", "x509", "-req", "-in", int-csr, "-CA", root-cert, "-CAkey", root-key,
    "-CAcreateserial", "-out", int-cert, "-days", "30", "-sha384", "-extfile", int-ext,
  ]
  int-der := (parse-pem-certificates (file.read-contents int-cert).to-string).first as ByteArray

  leaf-key := "$tmp/reg-leaf.key"
  leaf-csr := "$tmp/reg-leaf.csr"
  leaf-cert := "$tmp/reg-leaf.pem"
  leaf-ext := "$tmp/reg-leaf.ext"
  pipe.backticks ["openssl", "ecparam", "-name", "secp256r1", "-genkey", "-noout", "-out", leaf-key]
  pipe.backticks ["openssl", "req", "-new", "-key", leaf-key, "-subj", "/CN=reg.example.com", "-out", leaf-csr]
  file.write-contents "basicConstraints=critical,CA:FALSE\nkeyUsage=critical,digitalSignature\nextendedKeyUsage=serverAuth\nsubjectAltName=DNS:reg.example.com\n" --path=leaf-ext
  pipe.backticks [
    "openssl", "x509", "-req", "-in", leaf-csr, "-CA", int-cert, "-CAkey", int-key,
    "-CAcreateserial", "-out", leaf-cert, "-days", "10", "-sha256", "-extfile", leaf-ext,
  ]
  leaf-der := (parse-pem-certificates (file.read-contents leaf-cert).to-string).first as ByteArray

  // TLS-01: Unsynchronized clock fails closed by default; opt-in allows valid cert, still rejects old cert.
  expect-alert ALERT-CERTIFICATE-EXPIRED:
    verify-certificate-chain [leaf-der, int-der] --server-name="reg.example.com" --trust-roots=anchors --system-clock-s=1000
  verify-certificate-chain [leaf-der, int-der] --server-name="reg.example.com" --trust-roots=anchors --system-clock-s=1000 --allow-unsynced-clock=true

  old-leaf-der := resign-leaf-with-validity leaf-der "230101000000Z" "240101000000Z" (file.read-contents int-key)
  expect-alert ALERT-CERTIFICATE-EXPIRED:
    verify-certificate-chain [old-leaf-der, int-der] --server-name="reg.example.com" --trust-roots=anchors --system-clock-s=1000 --allow-unsynced-clock=true

  // TLS-09: Intermediate SPKI pin with trust-roots=[] and root TrustAnchor SPKI pin with root omitted from chain.
  int-parsed := ParsedX509Certificate.parse int-der
  verify-certificate-chain [leaf-der, int-der] --server-name="reg.example.com" --trust-roots=[] --spki-pins=[int-parsed.spki-sha256]
  root-h := Sha256
  root-h.add (anchors.first as TrustAnchor).spki-der
  verify-certificate-chain [leaf-der, int-der] --server-name="reg.example.com" --trust-roots=anchors --spki-pins=[root-h.get]

  // TLS-02: Intermediate CA with emailProtection EKU only -> ALERT-BAD-CERTIFICATE.
  email-int-cert := "$tmp/email-int.pem"
  file.write-contents "basicConstraints=critical,CA:TRUE\nkeyUsage=critical,keyCertSign\nextendedKeyUsage=emailProtection\n" --path=int-ext
  pipe.backticks [
    "openssl", "x509", "-req", "-in", int-csr, "-CA", root-cert, "-CAkey", root-key,
    "-CAcreateserial", "-out", email-int-cert, "-days", "30", "-sha384", "-extfile", int-ext,
  ]
  email-int-der := (parse-pem-certificates (file.read-contents email-int-cert).to-string).first as ByteArray
  expect-alert ALERT-BAD-CERTIFICATE:
    verify-certificate-chain [leaf-der, email-int-der] --server-name="reg.example.com" --trust-roots=anchors

  // TLS-02: Non-critical NameConstraints -> ALERT-UNSUPPORTED-CERTIFICATE.
  nc-cert := "$tmp/nc.pem"
  nc-ext := "$tmp/nc.ext"
  file.write-contents "basicConstraints=critical,CA:FALSE\nsubjectAltName=DNS:reg.example.com\nnameConstraints=permitted;DNS:.example.com\n" --path=nc-ext
  pipe.backticks [
    "openssl", "x509", "-req", "-in", leaf-csr, "-CA", int-cert, "-CAkey", int-key,
    "-CAcreateserial", "-out", nc-cert, "-days", "10", "-sha256", "-extfile", nc-ext,
  ]
  nc-der := (parse-pem-certificates (file.read-contents nc-cert).to-string).first as ByteArray
  expect-alert ALERT-UNSUPPORTED-CERTIFICATE:
    ParsedX509Certificate.parse nc-der

  // TLS-04: Non-NIST curve (secp256k1) CA rejected & 1024-bit RSA CA rejected.
  k1-key := "$tmp/k1.key"
  k1-cert := "$tmp/k1.pem"
  pipe.backticks ["openssl", "ecparam", "-name", "secp256k1", "-genkey", "-noout", "-out", k1-key]
  pipe.backticks [
    "openssl", "req", "-x509", "-new", "-key", k1-key, "-sha256",
    "-days", "30", "-subj", "/CN=secp256k1 Root",
    "-addext", "basicConstraints=critical,CA:TRUE",
    "-addext", "keyUsage=critical,keyCertSign",
    "-out", k1-cert,
  ]
  k1-anchors := TrustAnchor.list-from-pem (file.read-contents k1-cert).to-string
  k1-leaf := "$tmp/k1-leaf.pem"
  pipe.backticks [
    "openssl", "x509", "-req", "-in", leaf-csr, "-CA", k1-cert, "-CAkey", k1-key,
    "-CAcreateserial", "-out", k1-leaf, "-days", "10", "-sha256", "-extfile", leaf-ext,
  ]
  k1-leaf-der := (parse-pem-certificates (file.read-contents k1-leaf).to-string).first as ByteArray
  expect-alert ALERT-UNKNOWN-CA:
    verify-certificate-chain [k1-leaf-der] --server-name="reg.example.com" --trust-roots=k1-anchors

  rsa1024-key := "$tmp/rsa1024.key"
  rsa1024-cert := "$tmp/rsa1024.pem"
  pipe.backticks ["openssl", "genpkey", "-algorithm", "RSA", "-pkeyopt", "rsa_keygen_bits:1024", "-out", rsa1024-key]
  pipe.backticks [
    "openssl", "req", "-x509", "-new", "-key", rsa1024-key, "-sha256",
    "-days", "30", "-subj", "/CN=RSA1024 Root",
    "-addext", "basicConstraints=critical,CA:TRUE",
    "-addext", "keyUsage=critical,keyCertSign",
    "-out", rsa1024-cert,
  ]
  rsa1024-anchors := TrustAnchor.list-from-pem (file.read-contents rsa1024-cert).to-string
  rsa1024-leaf := "$tmp/rsa1024-leaf.pem"
  pipe.backticks [
    "openssl", "x509", "-req", "-in", leaf-csr, "-CA", rsa1024-cert, "-CAkey", rsa1024-key,
    "-CAcreateserial", "-out", rsa1024-leaf, "-days", "10", "-sha256", "-extfile", leaf-ext,
  ]
  rsa1024-leaf-der := (parse-pem-certificates (file.read-contents rsa1024-leaf).to-string).first as ByteArray
  expect-alert ALERT-UNKNOWN-CA:
    verify-certificate-chain [rsa1024-leaf-der] --server-name="reg.example.com" --trust-roots=rsa1024-anchors

  // TLS-08: CN-only cert without SAN rejected, wildcard server-name rejected, invalid KeyUsage & invalid date rejected.
  cn-only-cert := "$tmp/cn-only.pem"
  cn-only-ext := "$tmp/cn-only.ext"
  file.write-contents "basicConstraints=critical,CA:FALSE\nkeyUsage=critical,digitalSignature\n" --path=cn-only-ext
  pipe.backticks [
    "openssl", "x509", "-req", "-in", leaf-csr, "-CA", int-cert, "-CAkey", int-key,
    "-CAcreateserial", "-out", cn-only-cert, "-days", "10", "-sha256", "-extfile", cn-only-ext,
  ]
  cn-only-der := (parse-pem-certificates (file.read-contents cn-only-cert).to-string).first as ByteArray
  expect-alert ALERT-BAD-CERTIFICATE:
    verify-certificate-chain [cn-only-der, int-der] --server-name="reg.example.com" --trust-roots=anchors

  expect-alert ALERT-BAD-CERTIFICATE:
    verify-certificate-chain [leaf-der, int-der] --server-name="*.example.com" --trust-roots=anchors

  // Invalid Feb 30 date inside UTCTime -> ALERT-BAD-CERTIFICATE.
  bad-date-der := replace-bytes leaf-der "20" "30" // safe via helper below
  bad-date-der = resign-leaf-with-validity leaf-der "250230000000Z" "270228000000Z" (file.read-contents int-key)
  expect-alert ALERT-BAD-CERTIFICATE:
    ParsedX509Certificate.parse bad-date-der

  // Invalid KeyUsage padding bits: BIT STRING #[0x03, 0x02, 0x07, 0x84] (OID 55 1d 0f + OCTET STRING 04 04 03 02 07 84).
  bad-ku-der := replace-bytes leaf-der #[0x55, 0x1d, 0x0f, 0x01, 0x01, 0xff, 0x04, 0x04, 0x03, 0x02, 0x07, 0x80] #[0x55, 0x1d, 0x0f, 0x01, 0x01, 0xff, 0x04, 0x04, 0x03, 0x02, 0x07, 0x84]
  expect-alert ALERT-BAD-CERTIFICATE:
    ParsedX509Certificate.parse bad-ku-der

build-rsa-spki n/ByteArray e/ByteArray -> ByteArray:
  n-tlv := der-int n
  e-tlv := der-int e
  pk-seq := der-tlv 0x30 (n-tlv + e-tlv)
  alg-id := #[0x30, 0x0d, 0x06, 0x09, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x01, 0x05, 0x00]
  bit-str := der-tlv 0x03 (#[0x00] + pk-seq)
  return der-tlv 0x30 (alg-id + bit-str)

der-int unsigned/ByteArray -> ByteArray:
  val := (unsigned[0] & 0x80) != 0 ? (#[0x00] + unsigned) : unsigned
  return der-tlv 0x02 val

der-tlv tag/int val/ByteArray -> ByteArray:
  len := val.size
  hdr/ByteArray := ?
  if len < 0x80:
    hdr = #[tag, len]
  else if len <= 0xff:
    hdr = #[tag, 0x81, len]
  else:
    hdr = #[tag, 0x82, (len >> 8) & 0xff, len & 0xff]
  return hdr + val

resign-leaf-with-validity leaf-der/ByteArray not-before-utc/string not-after-utc/string ca-key-pem/ByteArray -> ByteArray:
  parsed := ParsedX509Certificate.parse leaf-der
  tbs := parsed.tbs-der.copy
  // Locate first two UTCTime (0x17 0x0d <13 bytes>) occurrences in tbs.
  count := 0
  for i := 0; i + 15 <= tbs.size; i++:
    if tbs[i] == 0x17 and tbs[i + 1] == 0x0d and tbs[i + 14] == 'Z':
      rep := count == 0 ? not-before-utc.to-byte-array : not-after-utc.to-byte-array
      tbs.replace (i + 2) rep
      count++
      if count == 2: break
  expect-equals 2 count
  ca-key := EcKey.parse-private ca-key-pem
  sig := ca-key.sign tbs --hash=EcKey.SHA-256
  sig-alg := #[0x30, 0x0a, 0x06, 0x08, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x04, 0x03, 0x02]
  sig-bits := der-tlv 0x03 (#[0x00] + sig)
  return der-tlv 0x30 (tbs + sig-alg + sig-bits)

replace-bytes src/ByteArray needle/any replacement/any -> ByteArray:
  n := needle is string ? (needle as string).to-byte-array : needle as ByteArray
  r := replacement is string ? (replacement as string).to-byte-array : replacement as ByteArray
  out := src.copy
  for i := 0; i + n.size <= out.size; i++:
    match := true
    n.size.repeat:
      if out[i + it] != n[it]: match = false
    if match:
      out.replace i r
      return out
  return out

expect-alert expected-desc/int [block] -> none:
  err := catch: block.call
  expect-not-null err
  expect (err is TlsAlertException)
  expect-equals expected-desc (err as TlsAlertException).description
