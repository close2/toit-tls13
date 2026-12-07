// Copyright (C) 2026 close2.
// Use of this source code is governed by an MIT-style license that can be
// found in the LICENSE file.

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

main:
  tmp := directory.mkdtemp "/tmp/tls13-x509-test-"
  try:
    expect WEB-PKI-TRUST-ANCHORS.size >= 25
    test-rsa-pss tmp
    test-x509-chains tmp
    print "x509-rsa-pss-test: ALL PASSED"
  finally:
    catch: directory.rmdir tmp --recursive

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

expect-alert expected-desc/int [block] -> none:
  err := catch: block.call
  expect-not-null err
  expect (err is TlsAlertException)
  expect-equals expected-desc (err as TlsAlertException).description
