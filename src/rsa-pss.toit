// Copyright (C) 2026 close2.
// Use of this source code is governed by an MIT-style license that can be
// found in the LICENSE file.

import bignum
import crypto.sha show Sha256 Sha384 Sha512
import encoding.hex

import .constant-time show constant-time-equals
import .constants show is-unrecoverable-error
import .der

/** Largest accepted RSA public exponent (`2^17 + 1`); bounds verification cost. */
MAX-RSA-PUBLIC-EXPONENT ::= 0x2_0001

/** Parsed `RSASSA-PSS-params` (RFC 4055 Section 3.1). */
class PssParams:
  /** Hash (and MGF1 hash) size in bits: 256, 384, or 512. */
  hash-bits/int
  /** Declared salt length in bytes. */
  salt-length/int

  constructor .hash-bits .salt-length:

pss-hash-oid-to-bits_ oid/ByteArray -> int:
  if oid == OID-SHA256: return 256
  if oid == OID-SHA384: return 384
  if oid == OID-SHA512: return 512
  return -1

/**
Parses DER-encoded `RSASSA-PSS-params` (RFC 4055 Section 3.1).
Returns `null` on invalid or unsupported parameters.
*/
parse-rsassa-pss-params params-der/ByteArray -> PssParams?:
  hash-bits := -1
  mgf1-hash-bits := -1
  salt-len := 20
  ok := true
  err := catch --unwind=(: is-unrecoverable-error it):
    r := DerReader params-der
    seq := r.read-child 0x30
    if r.has-more: throw "TRAILING"

    // [0] hashAlgorithm
    if seq.has-more and seq.peek-tag == 0xa0:
      w0 := seq.read-child 0xa0
      ha-seq := w0.read-child 0x30
      ha-oid := ha-seq.read-oid
      if ha-seq.has-more:
        if ha-seq.read-raw-tlv != DER-NULL or ha-seq.has-more:
          throw "INVALID_HASH_PARAMS"
      hash-bits = pss-hash-oid-to-bits_ ha-oid
      if hash-bits < 0: throw "UNSUPPORTED_HASH"
      if w0.has-more: throw "TRAILING"

    // [1] maskGenAlgorithm
    if seq.has-more and seq.peek-tag == 0xa1:
      w1 := seq.read-child 0xa1
      mgf-seq := w1.read-child 0x30
      mgf-oid := mgf-seq.read-oid
      if mgf-oid != OID-MGF1: throw "UNSUPPORTED_MGF"
      mgf-ha := mgf-seq.read-child 0x30
      mgf-ha-oid := mgf-ha.read-oid
      if mgf-ha.has-more:
        if mgf-ha.read-raw-tlv != DER-NULL or mgf-ha.has-more:
          throw "INVALID_MGF_HASH_PARAMS"
      mgf1-hash-bits = pss-hash-oid-to-bits_ mgf-ha-oid
      if mgf1-hash-bits < 0: throw "UNSUPPORTED_MGF_HASH"
      if mgf-seq.has-more or w1.has-more: throw "TRAILING"

    // [2] saltLength
    if seq.has-more and seq.peek-tag == 0xa2:
      w2 := seq.read-child 0xa2
      sb := w2.read-integer-bytes
      if w2.has-more or sb.size > 2: throw "INVALID_SALT_LENGTH"
      salt-len = 0
      sb.do: salt-len = (salt-len << 8) | it

    // [3] trailerField
    if seq.has-more and seq.peek-tag == 0xa3:
      w3 := seq.read-child 0xa3
      tb := w3.read-integer-bytes
      if w3.has-more or tb.size != 1 or tb[0] != 1: throw "INVALID_TRAILER_FIELD"

    if seq.has-more: throw "TRAILING"
    if hash-bits < 0 or mgf1-hash-bits != hash-bits:
      ok = false
  if err or not ok: return null
  return PssParams hash-bits salt-len

/** Parsed RSA public key `(n, e)` extracted from an X.509 `SubjectPublicKeyInfo`. */
class RsaPublicKey:
  modulus/ByteArray
  exponent/ByteArray
  mod-bits/int

  constructor .modulus .exponent:
    top := modulus[0]
    if top == 0: throw "RSA_UNNORMALIZED_MODULUS"
    bit-len := (modulus.size - 1) * 8
    tmp := top
    while tmp > 0:
      bit-len++
      tmp >>= 1
    mod-bits = bit-len

  static from-spki
      spki-der/ByteArray
      --allow-pss-spki/bool=false
      --expected-hash-bits/int?=null
      --expected-salt-length/int?=null -> RsaPublicKey?:
    rsa-key/RsaPublicKey? := null
    err := catch --unwind=(: is-unrecoverable-error it):
      root := DerReader spki-der
      seq := root.read-child 0x30
      if root.has-more: throw "TRAILING"
      alg := seq.read-child 0x30
      oid := alg.read-oid
      if oid == OID-RSA-ENCRYPTION:
        if alg.has-more:
          if alg.read-raw-tlv != DER-NULL or alg.has-more:
            throw "INVALID_RSA_PARAMS"
      else if oid == OID-RSASSA-PSS and allow-pss-spki:
        if alg.has-more:
          params-raw := alg.read-raw-tlv 0x30
          if alg.has-more: throw "TRAILING"
          pss := parse-rsassa-pss-params params-raw
          if not pss or expected-hash-bits == null or pss.hash-bits != expected-hash-bits:
            throw "RSA_PSS_PARAM_MISMATCH"
          if expected-salt-length != null and pss.salt-length > expected-salt-length:
            throw "RSA_PSS_SALT_TOO_SMALL"
      else:
        throw "NOT_RSA"
      spki-bits := seq.read-bit-string-bytes
      if seq.has-more: throw "TRAILING"

      pk-root := DerReader spki-bits
      pk-seq := pk-root.read-child 0x30
      if pk-root.has-more: throw "TRAILING"
      n := pk-seq.read-integer-bytes
      e := pk-seq.read-integer-bytes
      if pk-seq.has-more: throw "TRAILING"

      // Restrict to RSA-2048 .. RSA-4096 with odd modulus and odd 3 <= e <= 2^17 + 1.
      if n.size < 256 or n.size > 512: throw "RSA_UNSUPPORTED_SIZE"
      if (n[n.size - 1] & 1) == 0: throw "RSA_EVEN_MODULUS"
      if e.is-empty or e.size > 3: throw "RSA_EXPONENT_TOO_LARGE"
      e-value := 0
      e.do: e-value = (e-value << 8) | it
      if e-value > MAX-RSA-PUBLIC-EXPONENT: throw "RSA_EXPONENT_TOO_LARGE"
      if (e-value & 1) == 0: throw "RSA_EVEN_EXPONENT"
      if e-value < 3: throw "RSA_EXPONENT_TOO_SMALL"

      candidate := RsaPublicKey n e
      if candidate.mod-bits < 2048 or candidate.mod-bits > 4096:
        throw "RSA_UNSUPPORTED_SIZE"
      rsa-key = candidate
    if err: return null
    return rsa-key

/**
Verifies an RFC 8017 `RSASSA-PSS` signature over raw $message using $spki-der.

Supports SHA-256 (`hash-bits == 256`), SHA-384 (`384`), and SHA-512 (`512`).
Returns `false` if the key, parameters, signature, or digest verification fail.
*/
verify-rsa-pss
    spki-der/ByteArray
    message/ByteArray
    signature/ByteArray
    --hash-bits/int
    --salt-length/int?=null
    --allow-pss-spki/bool=false -> bool:
  h-len := hash-byte-length_ hash-bits
  if h-len < 0: return false
  s-len := salt-length != null ? salt-length : h-len
  if s-len < 0: return false

  key := RsaPublicKey.from-spki spki-der
      --allow-pss-spki=allow-pss-spki
      --expected-hash-bits=hash-bits
      --expected-salt-length=s-len
  if not key: return false
  if signature.size != key.modulus.size: return false

  // Verify 0 <= s < n (RFC 8017 Section 5.2.2).
  if (compare-big-endian_ signature key.modulus) >= 0: return false

  em := rsa-mod-pow_ signature key.exponent key.modulus
  em-bits := key.mod-bits - 1
  em-len := (em-bits + 7) >> 3
  // Note: When key.mod-bits - 1 is divisible by 8, em[0] must be 0x00 and em-len == n.size - 1.
  em-offset := em.size - em-len
  if em-offset == 1 and em[0] != 0: return false
  if em-offset > 1: return false
  em-view := em-offset == 0 ? em : em[em-offset..]

  return emsa-pss-verify_ message em-view em-bits hash-bits h-len s-len

/**
Computes `EMSA-PSS-VERIFY(M, EM, emBits)` per RFC 8017 Section 9.1.2.
*/
emsa-pss-verify_
    message/ByteArray
    em/ByteArray
    em-bits/int
    hash-bits/int
    h-len/int
    s-len/int -> bool:
  em-len := em.size
  if em-len < h-len + s-len + 2: return false
  if em[em-len - 1] != 0xbc: return false

  masked-db-len := em-len - h-len - 1
  unused-bits := 8 * em-len - em-bits
  top-mask := unused-bits == 0 ? 0xff : (0xff >> unused-bits)
  if (em[0] & (0xff ^ top-mask)) != 0: return false

  h := hash-bytes_ hash-bits message
  db-mask := mgf1_ em[masked-db-len .. em-len - 1] masked-db-len hash-bits h-len

  db := ByteArray masked-db-len
  masked-db-len.repeat:
    db[it] = em[it] ^ db-mask[it]
  db[0] &= top-mask

  zero-prefix := masked-db-len - s-len - 1
  zero-prefix.repeat:
    if db[it] != 0: return false
  if db[zero-prefix] != 0x01: return false

  salt := db[zero-prefix + 1..]
  m-prime := ByteArray (8 + h-len + s-len)
  m-prime.replace 8 h
  m-prime.replace (8 + h-len) salt
  h-prime := hash-bytes_ hash-bits m-prime

  return constant-time-equals em[masked-db-len .. em-len - 1] h-prime

mgf1_ seed/ByteArray mask-len/int hash-bits/int h-len/int -> ByteArray:
  out := ByteArray mask-len
  offset := 0
  counter := 0
  counter-buf := ByteArray (seed.size + 4)
  counter-buf.replace 0 seed
  while offset < mask-len:
    counter-buf[seed.size] = (counter >> 24) & 0xff
    counter-buf[seed.size + 1] = (counter >> 16) & 0xff
    counter-buf[seed.size + 2] = (counter >> 8) & 0xff
    counter-buf[seed.size + 3] = counter & 0xff
    digest := hash-bytes_ hash-bits counter-buf
    take := min h-len (mask-len - offset)
    out.replace offset digest[..take]
    offset += take
    counter++
  return out

hash-byte-length_ hash-bits/int -> int:
  if hash-bits == 256: return 32
  if hash-bits == 384: return 48
  if hash-bits == 512: return 64
  return -1

hash-bytes_ hash-bits/int data/ByteArray -> ByteArray:
  if hash-bits == 256:
    h := Sha256
    h.add data
    return h.get
  if hash-bits == 384:
    h := Sha384
    h.add data
    return h.get
  if hash-bits == 512:
    h := Sha512
    h.add data
    return h.get
  throw "UNSUPPORTED_HASH_BITS: $hash-bits"

compare-big-endian_ a/ByteArray b/ByteArray -> int:
  if a.size != b.size: return a.size < b.size ? -1 : 1
  a.size.repeat:
    if a[it] != b[it]: return a[it] < b[it] ? -1 : 1
  return 0

/**
Computes `base^exp mod modulus` with the SDK's mbedTLS-backed `bignum` primitive,
  returning a big-endian result left-padded to `modulus.size` bytes.
*/
rsa-mod-pow_ base/ByteArray exp/ByteArray modulus/ByteArray -> ByteArray:
  result := bignum.mod-exp
      bignum.Bignum.with-bytes false base
      bignum.Bignum.with-bytes false exp
      bignum.Bignum.with-bytes false modulus
  // `stringify` is "0x" followed by the even-length hex of the magnitude.
  raw := hex.decode result.stringify[2..]
  start := 0
  while start < raw.size and raw[start] == 0: start++
  significant := raw.size - start
  if significant > modulus.size: throw "RSA_MODEXP_OVERFLOW"
  out := ByteArray modulus.size
  out.replace (modulus.size - significant) raw start raw.size
  return out
