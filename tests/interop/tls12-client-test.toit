// Copyright (C) 2026 close2.
// Use of this source code is governed by an MIT-style license that can be
// found in the LICENSE file.

/**
Interoperability tests of the TLS 1.2 client fallback against `openssl s_server`.
*/

import expect show *
import host.directory
import host.file
import host.os
import host.pipe
import monitor
import net

import tls13 show
    ALERT-BAD-CERTIFICATE
    ClientConfig
    GROUP-SECP256R1
    GROUP-SECP384R1
    GROUP-SECP521R1
    Socket
    TLS-ECDHE-ECDSA-WITH-AES-128-GCM-SHA256
    TLS-ECDHE-ECDSA-WITH-AES-256-GCM-SHA384
    TLS-ECDHE-ECDSA-WITH-CHACHA20-POLY1305-SHA256
    TLS-ECDHE-RSA-WITH-AES-128-GCM-SHA256
    TLS-ECDHE-RSA-WITH-AES-256-GCM-SHA384
    TLS-ECDHE-RSA-WITH-CHACHA20-POLY1305-SHA256
    TLS-VERSION-12
    TLS-VERSION-13
    Tls12CipherSuite
    Tls12Config
    TlsAlertException
    TrustAnchor

main:
  tmp := directory.mkdtemp "/tmp/tls12-client-test-"
  network := net.open
  try:
    ec256 := generate-ca-signed-cert tmp "ec256" ["-algorithm", "EC", "-pkeyopt", "ec_paramgen_curve:prime256v1"]
    ec384 := generate-ca-signed-cert tmp "ec384" ["-algorithm", "EC", "-pkeyopt", "ec_paramgen_curve:secp384r1"]
    rsa := generate-ca-signed-cert tmp "rsa" ["-algorithm", "RSA", "-pkeyopt", "rsa_keygen_bits:2048"]

    // Every cipher suite.
    test-suite network ec256 "ECDHE-ECDSA-AES128-GCM-SHA256" TLS-ECDHE-ECDSA-WITH-AES-128-GCM-SHA256
    test-suite network ec384 "ECDHE-ECDSA-AES256-GCM-SHA384" TLS-ECDHE-ECDSA-WITH-AES-256-GCM-SHA384
    test-suite network ec256 "ECDHE-ECDSA-CHACHA20-POLY1305" TLS-ECDHE-ECDSA-WITH-CHACHA20-POLY1305-SHA256
    test-suite network rsa "ECDHE-RSA-AES128-GCM-SHA256" TLS-ECDHE-RSA-WITH-AES-128-GCM-SHA256
    test-suite network rsa "ECDHE-RSA-AES256-GCM-SHA384" TLS-ECDHE-RSA-WITH-AES-256-GCM-SHA384
    test-suite network rsa "ECDHE-RSA-CHACHA20-POLY1305" TLS-ECDHE-RSA-WITH-CHACHA20-POLY1305-SHA256

    // ServerKeyExchange signature schemes.
    ["RSA+SHA256", "RSA+SHA384", "RSA+SHA512", "rsa_pss_rsae_sha256", "rsa_pss_rsae_sha512"].do: | sigalg |
      test-server network rsa ["-sigalgs", sigalg] --name="sigalg $sigalg"
    // In TLS 1.2 the ECDSA hash is not bound to the curve.
    ["ECDSA+SHA256", "ECDSA+SHA384", "ECDSA+SHA512"].do: | sigalg |
      test-server network ec384 ["-sigalgs", sigalg] --name="sigalg $sigalg (P-384 key)"

    // ECDHE groups. The client's TLS 1.3 key share is for P-256, so the other
    // groups need a fresh key pair.
    test-server network ec256 ["-groups", "P-384"] --name="group P-384"
    test-server network ec256 ["-groups", "P-521"] --name="group P-521"
    test-server network ec256 ["-groups", "P-384"] --name="group P-384 not offered"
        --config=(ClientConfig --trust-roots=ec256.anchors --preferred-groups=[GROUP-SECP256R1, GROUP-SECP521R1])
        --expect-failure

    // Without the extended master secret.
    no-ems-conf := "$tmp/no-ems.cnf"
    file.write-contents --path=no-ems-conf """
      openssl_conf = openssl_init
      [openssl_init]
      ssl_conf = ssl_sect
      [ssl_sect]
      system_default = system_default_sect
      [system_default_sect]
      Options = -ExtendedMasterSecret
      """
    test-server network ec256 [] --name="no extended master secret" --openssl-conf=no-ems-conf
    test-server network ec256 [] --name="extended master secret required" --openssl-conf=no-ems-conf
        --config=(ClientConfig --trust-roots=ec256.anchors --tls12-config=(Tls12Config --require-extended-master-secret))
        --expect-failure

    // A CertificateRequest is answered with an empty Certificate.
    test-server network ec256 ["-verify", "1"] --name="certificate request"

    // A TLS 1.3-capable server still negotiates TLS 1.3.
    test-server network ec256 [] --name="TLS 1.3 preferred" --tls13

    // TLS 1.2 disabled.
    test-server network ec256 [] --name="TLS 1.2 disabled"
        --config=(ClientConfig --trust-roots=ec256.anchors --no-tls12)
        --expect-failure

    // Certificate validation still applies.
    test-server network ec256 [] --name="wrong host name"
        --server-name="wrong.example.com"
        --expect-alert=ALERT-BAD-CERTIFICATE
    test-server network ec256 [] --name="untrusted certificate"
        --config=(ClientConfig --trust-roots=rsa.anchors)
        --expect-failure

    // Suites must match the certificate.
    test-server network rsa ["-cipher", "ECDHE-RSA-AES128-GCM-SHA256"] --name="only ECDSA suites offered"
        --config=(ClientConfig --trust-roots=rsa.anchors --tls12-config=(Tls12Config --cipher-suites=[TLS-ECDHE-ECDSA-WITH-AES-128-GCM-SHA256]))
        --expect-failure

    print "tls12-client-test: ALL PASSED"
  finally:
    network.close
    catch: directory.rmdir tmp --recursive

class Credentials:
  cert-path/string
  key-path/string
  anchors/List

  constructor .cert-path .key-path .anchors:

generate-ca-signed-cert tmp/string prefix/string alg-args/List -> Credentials:
  ca-key := "$tmp/$(prefix)-ca.key"
  ca-cert := "$tmp/$(prefix)-ca.pem"
  key := "$tmp/$(prefix).key"
  csr := "$tmp/$(prefix).csr"
  cert := "$tmp/$(prefix).pem"
  ext := "$tmp/$(prefix).ext"

  pipe.backticks ["openssl", "ecparam", "-name", "secp384r1", "-genkey", "-noout", "-out", ca-key]
  pipe.backticks [
    "openssl", "req", "-x509", "-new", "-key", ca-key, "-sha384",
    "-days", "7", "-subj", "/CN=$prefix Root CA",
    "-addext", "basicConstraints=critical,CA:TRUE",
    "-addext", "keyUsage=critical,keyCertSign,cRLSign",
    "-out", ca-cert,
  ]
  pipe.backticks (["openssl", "genpkey"] + alg-args + ["-out", key])
  pipe.backticks ["openssl", "req", "-new", "-key", key, "-subj", "/CN=localhost", "-out", csr]
  file.write-contents "basicConstraints=critical,CA:FALSE\nkeyUsage=critical,digitalSignature\nextendedKeyUsage=serverAuth\nsubjectAltName=DNS:localhost,IP:127.0.0.1\n" --path=ext
  pipe.backticks [
    "openssl", "x509", "-req", "-in", csr, "-CA", ca-cert, "-CAkey", ca-key,
    "-CAcreateserial", "-out", cert, "-days", "5", "-sha384", "-extfile", ext,
  ]
  anchors := TrustAnchor.list-from-pem (file.read-contents ca-cert).to-string
  return Credentials cert key anchors

test-suite network/net.Client creds/Credentials openssl-cipher/string suite/Tls12CipherSuite -> none:
  test-server network creds ["-cipher", openssl-cipher] --name=suite.name --expected-suite=suite

/**
Starts `openssl s_server -www` with the $creds and $extra-args, connects, and
  fetches the status page.
*/
test-server network/net.Client creds/Credentials extra-args/List
    --name/string
    --config/ClientConfig=(ClientConfig --trust-roots=creds.anchors)
    --server-name/string="localhost"
    --tls13/bool=false
    --openssl-conf/string?=null
    --expected-suite/Tls12CipherSuite?=null
    --expect-failure/bool=false
    --expect-alert/int?=null:
  // Let s_server pick a free port: probing for one first races with other
  // sockets in the ephemeral port range.
  args := [
    "openssl", "s_server",
    "-accept", "127.0.0.1:0",
    "-cert", creds.cert-path,
    "-key", creds.key-path,
    tls13 ? "-tls1_3" : "-tls1_2",
    "-www",
  ] + extra-args
  env := openssl-conf ? {"OPENSSL_CONF": openssl-conf} : null
  proc := pipe.fork "openssl" args
      --environment=env
      --create-stdin=true
      --create-stdout=true
      --create-stderr=true
  // `s_server` prints "ACCEPT 127.0.0.1:<port>" once it is ready for connections.
  ready := monitor.Latch
  task::
    output := ""
    while chunk := proc.stdout.in.read:
      if not ready.has-value:
        output += chunk.to-string-non-throwing
        start := output.index-of "ACCEPT 127.0.0.1:"
        end := start < 0 ? -1 : output.index-of "\n" start
        if end > 0: ready.set (int.parse output[start + 17..end].trim)
    if not ready.has-value: ready.set null
  errors := ""
  task::
    while chunk := proc.stderr.in.read: errors += chunk.to-string-non-throwing

  try:
    port := with-timeout --ms=10_000: ready.get
    if not port: throw "$name: s_server did not start: $errors"
    raw := network.tcp-connect "127.0.0.1" port

    sock := Socket.client raw --server-name=server-name --config=config
    try:
      err := catch:
        sock.handshake
        sock.out.write "GET / HTTP/1.0\r\n\r\n"
        reply := sock.in.read-all.to-string-non-throwing
        expected-version := tls13 ? "TLSv1.3" : "TLSv1.2"
        if not reply.contains "Protocol  : $expected-version":
          throw "unexpected reply: $reply[..min 400 reply.size]"
        expect-equals (tls13 ? TLS-VERSION-13 : TLS-VERSION-12) sock.protocol-version
        if expected-suite:
          expect-equals expected-suite.id sock.tls12-cipher-suite.id
      if expect-alert:
        expect (err is TlsAlertException)
        expect-equals expect-alert (err as TlsAlertException).description
      else if expect-failure:
        expect-not-null err
      else if err:
        throw "$name: $err"
      print "ok: $name$(err ? " (failed as expected: $err)" : "")"
    finally:
      sock.close
  finally:
    catch: proc.kill --wait --hard-after-ms=0
