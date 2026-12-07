// Copyright (C) 2026 close2.
// Use of this source code is governed by an MIT-style license that can be
// found in the LICENSE file.

import crypto.hmac
import crypto.sha
import expect show *

import ..src.cipher-suite
import ..src.constant-time
import ..src.key-schedule

hex-to-bytes hex/string -> ByteArray:
  out := ByteArray (hex.size / 2)
  out.size.repeat:
    out[it] = int.parse hex[it * 2 .. it * 2 + 2] --radix=16
  return out

bytes-to-hex bytes/ByteArray -> string:
  out := ""
  bytes.do:
    s := it.to-string --radix=16
    if s.size == 1: out += "0"
    out += s
  return out

test-constant-time-equals:
  expect (constant-time-equals #[1, 2, 3] #[1, 2, 3])
  expect (constant-time-equals #[] #[])
  expect-not (constant-time-equals #[1, 2, 3] #[1, 2, 4])
  expect-not (constant-time-equals #[1, 2, 3] #[1, 2])
  expect-not (constant-time-equals #[0] #[])

test-rfc8448-section3-1rtt:
  ks := KeySchedule TLS-AES-128-GCM-SHA256

  early := ks.derive-early-secret
  expect-equals
      "33ad0a1c607ec03b09e6cd9893680ce210adf300aa1f2660e1b22e10f170f92a"
      (bytes-to-hex early)

  ecdhe-shared := hex-to-bytes "8bd4054fb55b9d63fdfbacf9f04b9f0d35e6d63f537563efd46272900f89492d"
  sh-hash := hex-to-bytes "860c06edc07858ee8e78f0e7428c58edd6b43f2ca3e6e95f02ed063cf0e1cad8"

  hs-secrets := ks.derive-handshake-secrets
      --early-secret=early
      --shared-secret=ecdhe-shared
      --server-hello-transcript-hash=sh-hash

  expect-equals
      "1dc826e93606aa6fdc0aadc12f741b01046aa6b99f691ed221a9f0ca043fbeac"
      (bytes-to-hex hs-secrets.handshake-secret)
  expect-equals
      "b3eddb126e067f35a780b3abf45e2d8f3b1a950738f52e9600746a0e27a55a21"
      (bytes-to-hex hs-secrets.client-traffic-secret)
  expect-equals
      "b67b7d690cc16c4e75e54213cb2d37b4e9c912bcded9105d42befd59d391ad38"
      (bytes-to-hex hs-secrets.server-traffic-secret)

  s-hs-keys := ks.derive-traffic-keys hs-secrets.server-traffic-secret
  expect-equals "3fce516009c21727d0f2e4e86ee403bc" (bytes-to-hex s-hs-keys.key)
  expect-equals "5d313eb2671276ee13000b30" (bytes-to-hex s-hs-keys.iv)

  c-hs-keys := ks.derive-traffic-keys hs-secrets.client-traffic-secret
  expect-equals "dbfaa693d1762c5b666af5d950258d01" (bytes-to-hex c-hs-keys.key)
  expect-equals "5bd3c71b836e0b76bb73265f" (bytes-to-hex c-hs-keys.iv)

  // RFC 8448 §3 Server Finished transcript hash -> application traffic secrets.
  sf-hash := hex-to-bytes "9608102a0f1ccc6db6250b7b7e417b1a000eaada3daae4777a7686c9ff83df13"
  app-secrets := ks.derive-application-secrets
      --handshake-secret=hs-secrets.handshake-secret
      --server-finished-transcript-hash=sf-hash
  expect-equals
      "18df06843d13a08bf2a449844c5f8a478001bc4d4c627984d5a41da8d0402919"
      (bytes-to-hex app-secrets.master-secret)
  expect-equals
      "9e40646ce79a7f9dc05af8889bce6552875afa0b06df0087f792ebb7c17504a5"
      (bytes-to-hex app-secrets.client-traffic-secret)
  expect-equals
      "a11af9f05531f856ad47116b45a950328204b4f44bfb6b3a4b4f1f3fcb631643"
      (bytes-to-hex app-secrets.server-traffic-secret)

  // Client Finished transcript hash -> resumption_master_secret.
  cf-hash := hex-to-bytes "14111b3b77be6cc5129e0470b18c4be2a8ef7560f6be61e121388f9e536d544c"
  res-master := ks.derive-resumption-master-secret
      --master-secret=app-secrets.master-secret
      --client-finished-transcript-hash=cf-hash
  expect-equals
      "d0b17709609d9b8e2bff5aea33407027e17967690839b98b1e4cc7eba80e96ed"
      (bytes-to-hex res-master)

test-hrr-transcript-replacement:
  // Verifies RFC 8446 §4.4.1 synthetic message_hash replacement:
  // Hash(#[254, 0, 0, hash_len] || Hash(CH1) || HRR || CH2)
  ks := KeySchedule TLS-AES-256-GCM-SHA384
  ch1 := #[1, 0, 0, 4, 0xaa, 0xbb, 0xcc, 0xdd]
  hrr := #[2, 0, 0, 4, 0x11, 0x22, 0x33, 0x44]
  ch2 := #[1, 0, 0, 4, 0xee, 0xff, 0x00, 0x11]

  ks.add-transcript ch1
  ch1-digest := ks.transcript-hash
  expect-equals 48 ch1-digest.size

  ks.replace-for-hello-retry-request
  ks.add-transcript hrr
  ks.add-transcript ch2
  actual := ks.transcript-hash

  ref := sha.Sha384
  ref.add #[254, 0, 0, 48]
  ref.add ch1-digest
  ref.add hrr
  ref.add ch2
  expect-equals ref.get actual

test-sha384-schedule-and-key-update:
  ks := KeySchedule TLS-AES-256-GCM-SHA384
  early := ks.derive-early-secret
  expect-equals
      "7ee8206f5570023e6dc7519eb1073bc4e791ad37b5c382aa10ba18e2357e716971f9362f2c2fe2a76bfd78dfec4ea9b5"
      (bytes-to-hex early)

  psk := ByteArray 48: 0x42
  early-psk := ks.derive-early-secret --psk=psk
  binder-key := ks.derive-binder-key early-psk
  expect-equals 48 binder-key.size

  // KeyUpdate must derive independent next-generation secret and traffic keys.
  next := ks.derive-next-application-secret binder-key
  expect-equals 48 next.size
  expect-not-equals binder-key next
  k0 := ks.derive-traffic-keys binder-key
  k1 := ks.derive-traffic-keys next
  expect-equals 32 k0.key.size
  expect-equals 12 k0.iv.size
  expect-not-equals k0.key k1.key

  // Verify Finished MAC matches direct HMAC(HKDF-Expand-Label(secret, "finished", "", 48), hash).
  msg-hash := sha.sha384 "sample transcript"
  verify-data := ks.compute-finished-verify-data --base-key=binder-key --transcript-hash=msg-hash
  finished-key := hkdf-expand-label TLS-AES-256-GCM-SHA384 binder-key "finished" #[] 48
  mac := hmac.HmacSha384 finished-key
  mac.add msg-hash
  expect-equals mac.get verify-data

  // Verify KeySchedule.from-hasher produces identical transcript hash.
  h := sha.Sha384
  h.add "prefix"
  ks-seeded := KeySchedule.from-hasher TLS-AES-256-GCM-SHA384 h
  expect-equals (sha.sha384 "prefix") ks-seeded.transcript-hash

main:
  test-constant-time-equals
  test-rfc8448-section3-1rtt
  test-hrr-transcript-replacement
  test-sha384-schedule-and-key-update
  print "key-schedule-test: ALL PASSED"
