// Copyright (C) 2026 close2.
// Use of this source code is governed by an MIT-style license that can be
// found in the LICENSE file.

/**
Interoperability tests of the TLS 1.2 client fallback against `openssl s_server`.
*/

import expect show *
import host.directory
import host.file
import net

import tls13 show
    ALERT-BAD-CERTIFICATE
    ClientConfig
    GROUP-SECP256R1
    GROUP-SECP384R1
    GROUP-SECP521R1
    TLS-ECDHE-ECDSA-WITH-AES-128-GCM-SHA256
    TLS-ECDHE-ECDSA-WITH-AES-256-GCM-SHA384
    TLS-ECDHE-ECDSA-WITH-CHACHA20-POLY1305-SHA256
    TLS-ECDHE-RSA-WITH-AES-128-GCM-SHA256
    TLS-ECDHE-RSA-WITH-AES-256-GCM-SHA384
    TLS-ECDHE-RSA-WITH-CHACHA20-POLY1305-SHA256
    Tls12Config

import .s-server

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
