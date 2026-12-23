// Copyright (C) 2026 close2.
// Use of this source code is governed by an MIT-style license that can be
// found in the LICENSE file.

/**
Helpers for interoperability tests against `openssl s_server`.
*/

import expect show *
import host.file
import host.pipe
import monitor
import net

import tls13 show
    ClientConfig
    Socket
    TLS-VERSION-12
    TLS-VERSION-13
    Tls12CipherSuite
    TlsAlertException
    TrustAnchor

class Credentials:
  cert-path/string
  key-path/string
  anchors/List
  /** The root CA certificate. */
  ca-path/string

  constructor .cert-path .key-path .anchors --.ca-path:

/**
Generates a key with the $alg-args and a certificate for it, signed by a new
  P-384 root CA, or by an intermediate CA under it if $intermediate is true.

The certificate file contains the leaf followed by the intermediate.
*/
generate-ca-signed-cert tmp/string prefix/string alg-args/List
    --extended-key-usage/string="serverAuth"
    --intermediate/bool=false -> Credentials:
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
  issuer-cert := ca-cert
  issuer-key := ca-key
  if intermediate:
    issuer-cert = "$tmp/$(prefix)-int.pem"
    issuer-key = "$tmp/$(prefix)-int.key"
    int-csr := "$tmp/$(prefix)-int.csr"
    int-ext := "$tmp/$(prefix)-int.ext"
    pipe.backticks ["openssl", "ecparam", "-name", "prime256v1", "-genkey", "-noout", "-out", issuer-key]
    pipe.backticks ["openssl", "req", "-new", "-key", issuer-key, "-subj", "/CN=$prefix Intermediate CA", "-out", int-csr]
    file.write-contents "basicConstraints=critical,CA:TRUE,pathlen:0\nkeyUsage=critical,keyCertSign,cRLSign\n" --path=int-ext
    pipe.backticks [
      "openssl", "x509", "-req", "-in", int-csr, "-CA", ca-cert, "-CAkey", ca-key,
      "-CAcreateserial", "-out", issuer-cert, "-days", "6", "-sha384", "-extfile", int-ext,
    ]
  pipe.backticks (["openssl", "genpkey"] + alg-args + ["-out", key])
  pipe.backticks ["openssl", "req", "-new", "-key", key, "-subj", "/CN=localhost", "-out", csr]
  file.write-contents "basicConstraints=critical,CA:FALSE\nkeyUsage=critical,digitalSignature\nextendedKeyUsage=$extended-key-usage\nsubjectAltName=DNS:localhost,IP:127.0.0.1\n" --path=ext
  pipe.backticks [
    "openssl", "x509", "-req", "-in", csr, "-CA", issuer-cert, "-CAkey", issuer-key,
    "-CAcreateserial", "-out", cert, "-days", "5", "-sha384", "-extfile", ext,
  ]
  if intermediate:
    file.write-contents --path=cert ((file.read-contents cert) + (file.read-contents issuer-cert))
  anchors := TrustAnchor.list-from-pem (file.read-contents ca-cert).to-string
  return Credentials cert key anchors --ca-path=ca-cert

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
    --expect-alert/int?=null
    --expect-reply/string?=null:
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
        if expect-reply and not reply.contains expect-reply:
          throw "reply doesn't contain '$expect-reply': $reply[..min 400 reply.size]"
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
