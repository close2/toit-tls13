// Copyright (C) 2026 close2.
// Use of this source code is governed by an MIT-style license that can be
// found in the LICENSE file.

import crypto.sha show Sha256
import expect show *
import host.directory
import host.file
import host.pipe
import monitor
import net

import tls13 show
    CertificateChain
    ClientConfig
    ClientSessionTicket
    ServerConfig
    ServerSocket
    Socket
    TLS-AES-128-GCM-SHA256
    TLS-AES-256-GCM-SHA384
    TlsAlertException
    TrustAnchor
    open-client-socket

main:
  tmp := directory.mkdtemp "/tmp/tls13-client-test-"
  network := net.open
  try:
    test-pure-toit-loopback-and-hrr tmp network
    test-openssl-server-variants tmp network
    test-live-cloudflare network
    print "client-handshake-test: ALL PASSED"
  finally:
    network.close
    catch: directory.rmdir tmp --recursive

generate-ca-signed-cert
    tmp/string
    prefix/string
    alg-args/List
    cn/string
    san/string -> List:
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
  pipe.backticks ["openssl", "req", "-new", "-key", key, "-subj", "/CN=$cn", "-out", csr]
  file.write-contents "basicConstraints=critical,CA:FALSE\nkeyUsage=critical,digitalSignature\nextendedKeyUsage=serverAuth\nsubjectAltName=$san\n" --path=ext
  pipe.backticks [
    "openssl", "x509", "-req", "-in", csr, "-CA", ca-cert, "-CAkey", ca-key,
    "-CAcreateserial", "-out", cert, "-days", "5", "-sha384", "-extfile", ext,
  ]
  return [ca-cert, cert, key]

test-pure-toit-loopback-and-hrr tmp/string network/net.Client -> none:
  files := generate-ca-signed-cert tmp "loop" ["-algorithm", "EC", "-pkeyopt", "ec_paramgen_curve:secp384r1"] "localhost" "DNS:localhost,IP:127.0.0.1"
  ca-pem := (file.read-contents (files[0] as string)).to-string
  cert-pem := (file.read-contents (files[1] as string)).to-string
  key-pem := file.read-contents (files[2] as string)
  anchors := TrustAnchor.list-from-pem ca-pem

  chain := CertificateChain.from-pem --pem-chain=cert-pem --private-key=key-pem
  srv-cfg := ServerConfig --certificate=chain --alpn-protocols=["http/1.1"]
  raw-listener := network.tcp-listen 0
  port := raw-listener.local-address.port
  tls-server := ServerSocket raw-listener srv-cfg

  srv-task := task::
    while sock := tls-server.accept:
      task::
        try:
          buf := sock.in.read-all
          sock.out.write "ECHO:"
          sock.out.write buf
          sock.close
        finally:
          catch: sock.close

  try:
    issued-ticket/ClientSessionTicket? := null
    ticket-latch := monitor.Latch
    cli-cfg := ClientConfig
        --trust-roots=anchors
        --alpn-protocols=["http/1.1"]
        --on-session-ticket=(:: | t/ClientSessionTicket |
          if not issued-ticket:
            issued-ticket = t
            ticket-latch.set true
        )

    // Connection 1: client starts with secp256r1 -> HRR -> secp384r1 + 32 KB bulk transfer.
    raw1 := network.tcp-connect "127.0.0.1" port
    c1 := open-client-socket raw1 --server-name="localhost" --config=cli-cfg
    c1.handshake
    expect-equals "http/1.1" c1.alpn-protocol
    expect-not c1.session-resumed

    payload := ByteArray 32_768: (it * 31 + 7) & 0xff
    c1.out.write payload
    c1.out.close
    resp := c1.in.read-all
    ticket-latch.get
    c1.close
    expect-equals "ECHO:" resp[..5].to-string
    expect-equals payload resp[5..]
    expect-not-null issued-ticket

    // Connection 2: resume using PSK NewSessionTicket.
    res-cfg := ClientConfig
        --trust-roots=anchors
        --alpn-protocols=["http/1.1"]
        --session-ticket=issued-ticket
    raw2 := network.tcp-connect "127.0.0.1" port
    c2 := open-client-socket raw2 --server-name="localhost" --config=res-cfg
    c2.handshake
    expect c2.session-resumed
    c2.out.write "resumed-ok"
    c2.out.close
    expect-equals "ECHO:resumed-ok" c2.in.read-all.to-string
    c2.close
  finally:
    tls-server.close
    srv-task.cancel

test-openssl-server-variants tmp/string network/net.Client -> none:
  variants := [
    ["p256", ["-algorithm", "EC", "-pkeyopt", "ec_paramgen_curve:prime256v1"]],
    ["p384", ["-algorithm", "EC", "-pkeyopt", "ec_paramgen_curve:secp384r1"]],
    ["rsa2048", ["-algorithm", "RSA", "-pkeyopt", "rsa_keygen_bits:2048"]],
  ]

  variants.do: | v/List |
    name := v[0] as string
    alg := v[1] as List
    files := generate-ca-signed-cert tmp name alg "localhost" "DNS:localhost,IP:127.0.0.1"
    ca-pem := (file.read-contents (files[0] as string)).to-string
    cert-path := files[1] as string
    key-path := files[2] as string
    anchors := TrustAnchor.list-from-pem ca-pem

    probe-sock := network.tcp-listen 0
    port := probe-sock.local-address.port
    probe-sock.close

    proc := pipe.fork "openssl" [
      "openssl", "s_server",
      "-accept", "127.0.0.1:$port",
      "-cert", cert-path,
      "-key", key-path,
      "-tls1_3",
      "-www",
    ] --create-stdin=true --create-stdout=true --create-stderr=true

    task::
      while proc.stdout.in.read: null
    task::
      while proc.stderr.in.read: null

    try:
      raw/any := null
      20.repeat:
        if not raw:
          err := catch: raw = network.tcp-connect "127.0.0.1" port
          if err: sleep --ms=50
      expect-not-null raw

      // Test 1: Full handshake with CA TrustAnchor.
      issued/ClientSessionTicket? := null
      ticket-latch := monitor.Latch
      cfg := ClientConfig
          --trust-roots=anchors
          --on-session-ticket=(:: | t/ClientSessionTicket |
            if not issued:
              issued = t
              ticket-latch.set true
          )
      sock := Socket.client raw --server-name="localhost" --config=cfg
      sock.handshake
      sock.out.write "GET / HTTP/1.0\r\n\r\n"
      reply := sock.in.read-all.to-string-non-throwing
      expect (reply.contains "TLSv1.3")
      sock.close

      // Test 2: PSK resumption against openssl s_server if a ticket was issued.
      if ticket-latch.has-value or (catch: with-timeout (Duration --ms=200): ticket-latch.get) == null:
        raw2 := network.tcp-connect "127.0.0.1" port
        sock2 := Socket.client raw2 --server-name="localhost" --config=(ClientConfig --trust-roots=anchors --session-ticket=issued)
        sock2.handshake
        expect sock2.session-resumed
        sock2.out.write "GET / HTTP/1.0\r\n\r\n"
        reply2 := sock2.in.read-all.to-string-non-throwing
        expect (reply2.contains "TLSv1.3")
        sock2.close

      // Test 3: SPKI pinning pass + mismatch rejection.
      h := Sha256
      pub-der := pipe.backticks ["openssl", "x509", "-in", cert-path, "-pubkey", "-noout"]
      pub-pem-path := "$tmp/$(name)-pub.pem"
      pub-der-path := "$tmp/$(name)-pub.der"
      file.write-contents pub-der --path=pub-pem-path
      pipe.backticks ["openssl", "pkey", "-pubin", "-in", pub-pem-path, "-outform", "DER", "-out", pub-der-path]
      spki-bytes := file.read-contents pub-der-path
      h.add spki-bytes
      pin := h.get

      raw3 := network.tcp-connect "127.0.0.1" port
      sock3 := Socket.client raw3 --server-name="localhost" --config=(ClientConfig --trust-roots=[] --spki-pins=[pin])
      sock3.handshake
      sock3.close

      bad-pin := pin.copy
      bad-pin[0] ^= 0xff
      raw4 := network.tcp-connect "127.0.0.1" port
      sock4 := Socket.client raw4 --server-name="localhost" --config=(ClientConfig --trust-roots=[] --spki-pins=[bad-pin])
      pin-err := catch: sock4.handshake
      expect-not-null pin-err
      expect (pin-err is TlsAlertException)
      sock4.close
    finally:
      catch: proc.kill --wait --hard-after-ms=0

test-live-cloudflare network/net.Client -> none:
  raw/any := null
  err := catch:
    with-timeout (Duration --s=5):
      raw = network.tcp-connect "iot-cert.hexe.monster" 443
  if err or not raw:
    print "skipping live Cloudflare test (connect failed: $err)"
    return

  sock := Socket.client raw --server-name="iot-cert.hexe.monster"
  try:
    sock.handshake
    expect (sock.cipher-suite.id == TLS-AES-128-GCM-SHA256.id or sock.cipher-suite.id == TLS-AES-256-GCM-SHA384.id)
    sock.out.write "GET / HTTP/1.1\r\nHost: iot-cert.hexe.monster\r\nConnection: close\r\n\r\n"
    first := sock.in.read
    expect-not-null first
    expect ((first as ByteArray).to-string.starts-with "HTTP/1.1 ")
  finally:
    sock.close
