// Copyright (C) 2026 close2.
// Use of this source code is governed by an MIT-style license that can be
// found in the LICENSE file.

/**
Interoperability tests of client certificates (mutual TLS) against
  `openssl s_server`, in TLS 1.3 and TLS 1.2.
*/

import host.directory
import host.file
import net

import tls13 show
    ClientCertificate
    ClientConfig
    Tls12Config
    TLS-ECDHE-ECDSA-WITH-AES-256-GCM-SHA384

import .s-server

main:
  tmp := directory.mkdtemp "/tmp/tls13-client-cert-test-"
  network := net.open
  try:
    server := generate-ca-signed-cert tmp "server" ["-algorithm", "EC", "-pkeyopt", "ec_paramgen_curve:prime256v1"]
    clients := {
      "P-256": generate-client tmp "c256" ["-algorithm", "EC", "-pkeyopt", "ec_paramgen_curve:prime256v1"],
      "P-384": generate-client tmp "c384" ["-algorithm", "EC", "-pkeyopt", "ec_paramgen_curve:secp384r1"],
      "P-521": generate-client tmp "c521" ["-algorithm", "EC", "-pkeyopt", "ec_paramgen_curve:secp521r1"],
      "RSA-2048": generate-client tmp "rsa2048" ["-algorithm", "RSA", "-pkeyopt", "rsa_keygen_bits:2048"],
      "RSA-3072": generate-client tmp "rsa3072" ["-algorithm", "RSA", "-pkeyopt", "rsa_keygen_bits:3072"],
    }
    // A client certificate issued by an intermediate CA: the client sends the chain.
    chained := generate-client tmp "chained" ["-algorithm", "EC", "-pkeyopt", "ec_paramgen_curve:prime256v1"] --intermediate

    [true, false].do: | tls13 |
      version := tls13 ? "TLS 1.3" : "TLS 1.2"
      clients.do: | name/string creds/Credentials |
        test-mtls network server creds --name="$version $name" --tls13=tls13
      test-mtls network server chained --name="$version chain with intermediate" --tls13=tls13

      // The server requires a certificate, but the client has none.
      test-server network server (require-client-cert-args clients["P-256"]) --name="$version no client certificate"
          --tls13=tls13
          --expect-failure
      // The server only accepts schemes the key can't produce: the client
      // sends no certificate, and a server that only asks for one continues.
      test-server network server ["-verify", "1", "-CAfile", clients["RSA-2048"].ca-path, "-client_sigalgs", "ECDSA+SHA256"]
          --name="$version unusable scheme"
          --config=(config server clients["RSA-2048"])
          --tls13=tls13
          --expect-reply="no client certificate available"

    // TLS 1.2 RSA keys: PKCS#1 v1.5 if accepted, RSA-PSS otherwise.
    rsa := clients["RSA-2048"]
    test-mtls network server rsa ["-client_sigalgs", "RSA+SHA256"] --name="TLS 1.2 RSA PKCS#1"
    test-mtls network server rsa ["-client_sigalgs", "rsa_pss_rsae_sha256"] --name="TLS 1.2 RSA-PSS"
    // The signature may use another hash than the cipher suite.
    test-mtls network server rsa ["-cipher", "ECDHE-ECDSA-AES256-GCM-SHA384"] --name="TLS 1.2 SHA-384 suite"
    test-mtls network server rsa ["-cipher", "ECDHE-ECDSA-AES256-GCM-SHA384", "-client_sigalgs", "RSA+SHA256"]
        --name="TLS 1.2 SHA-384 suite, only SHA-256 accepted"
    test-mtls network server clients["P-384"] ["-cipher", "ECDHE-ECDSA-AES128-GCM-SHA256", "-client_sigalgs", "ECDSA+SHA384"]
        --name="TLS 1.2 SHA-256 suite, only SHA-384 accepted"
    // The client has no transcript with SHA-512.
    test-mtls network server rsa ["-client_sigalgs", "RSA+SHA512"]
        --name="TLS 1.2 only SHA-512 accepted"
        --expect-failure
    // In TLS 1.3, the ECDSA hash is bound to the curve.
    test-mtls network server clients["P-384"] ["-client_sigalgs", "ECDSA+SHA256"] --name="TLS 1.3 P-384, only SHA-256 accepted"
        --tls13
        --expect-failure

    print "client-certificate-test: ALL PASSED"
  finally:
    network.close
    catch: directory.rmdir tmp --recursive

generate-client tmp/string prefix/string alg-args/List --intermediate/bool=false -> Credentials:
  return generate-ca-signed-cert tmp prefix alg-args --extended-key-usage="clientAuth" --intermediate=intermediate

require-client-cert-args client/Credentials -> List:
  return ["-Verify", "1", "-verify_return_error", "-CAfile", client.ca-path]

config server/Credentials client/Credentials --tls12-config/Tls12Config?=null -> ClientConfig:
  certificate := ClientCertificate.from-pem
      --pem-chain=(file.read-contents client.cert-path).to-string
      --private-key=(file.read-contents client.key-path)
  return ClientConfig --trust-roots=server.anchors --client-certificate=certificate --tls12-config=tls12-config

test-mtls network/net.Client server/Credentials client/Credentials extra-args/List=[]
    --name/string
    --tls13/bool=false
    --expect-failure/bool=false:
  test-server network server ((require-client-cert-args client) + extra-args)
      --name=name
      --config=(config server client)
      --tls13=tls13
      --expect-failure=expect-failure
      --expect-reply=(expect-failure ? null : "Client certificate")
