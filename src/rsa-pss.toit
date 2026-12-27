// Copyright (C) 2026 close2.
// Use of this source code is governed by an MIT-style license that can be
// found in the LICENSE file.

import bignum
import crypto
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
  result := bignum.mod-exp (bn_ base) (bn_ exp) (bn_ modulus)
  return bn-to-bytes_ result modulus.size

bn_ bytes/ByteArray -> bignum.Bignum:
  return bignum.Bignum.with-bytes false bytes

/** Encodes the non-negative $value as $size big-endian bytes. */
bn-to-bytes_ value/bignum.Bignum size/int -> ByteArray:
  // `stringify` is "0x" followed by the even-length hex of the magnitude.
  raw := hex.decode value.stringify[2..]
  start := 0
  while start < raw.size and raw[start] == 0: start++
  significant := raw.size - start
  if significant > size: throw "RSA_MODEXP_OVERFLOW"
  out := ByteArray size
  out.replace (size - significant) raw start raw.size
  return out

/**
Signs $message with `RSASSA-PSS` (RFC 8017 Section 8.1.1), using MGF1 with
  the same hash and a salt as long as the hash, as TLS 1.3 requires
  (RFC 8446 Section 4.2.3).

The $private-key-der is a PKCS#1 `RSAPrivateKey` or a PKCS#8
  `PrivateKeyInfo`, as in `crypto.rsa.RsaKey.der`.
*/
sign-rsa-pss private-key-der/ByteArray message/ByteArray --hash-bits/int -> ByteArray:
  if (hash-byte-length_ hash-bits) < 0: throw "UNSUPPORTED_HASH_BITS: $hash-bits"
  return sign-rsa-pss-digest private-key-der (hash-bytes_ hash-bits message) --hash-bits=hash-bits

/**
Variant of $sign-rsa-pss reusing a pre-parsed $key and its blinding state.
*/
sign-rsa-pss-with-key key/RsaPrivateKey message/ByteArray --hash-bits/int -> ByteArray:
  if (hash-byte-length_ hash-bits) < 0: throw "UNSUPPORTED_HASH_BITS: $hash-bits"
  return sign-rsa-pss-digest-with-key key (hash-bytes_ hash-bits message) --hash-bits=hash-bits

/**
Variant of $sign-rsa-pss that takes the $digest (`Hash(M)`) of the message.
*/
sign-rsa-pss-digest private-key-der/ByteArray digest/ByteArray --hash-bits/int -> ByteArray:
  h-len := hash-byte-length_ hash-bits
  if h-len < 0: throw "UNSUPPORTED_HASH_BITS: $hash-bits"
  if digest.size != h-len: throw "INVALID_ARGUMENT: digest size"
  key := RsaPrivateKey.parse private-key-der
  try:
    return sign-rsa-pss-digest-with-key key digest --hash-bits=hash-bits
  finally:
    key.clear

/**
Variant of $sign-rsa-pss-digest reusing a pre-parsed $key and its blinding state.
*/
sign-rsa-pss-digest-with-key key/RsaPrivateKey digest/ByteArray --hash-bits/int -> ByteArray:
  h-len := hash-byte-length_ hash-bits
  if h-len < 0: throw "UNSUPPORTED_HASH_BITS: $hash-bits"
  if digest.size != h-len: throw "INVALID_ARGUMENT: digest size"
  em := emsa-pss-encode_ digest (key.mod-bits - 1) hash-bits (crypto.random --size=h-len)
  m := ByteArray key.modulus.size
  m.replace (m.size - em.size) em
  return key.sign-raw m

/**
Computes `EMSA-PSS-ENCODE(M, emBits)` per RFC 8017 Section 9.1.1, given
  $m-hash, the hash of `M`.
*/
emsa-pss-encode_ m-hash/ByteArray em-bits/int hash-bits/int salt/ByteArray -> ByteArray:
  h-len := m-hash.size
  s-len := salt.size
  em-len := (em-bits + 7) >> 3
  if em-len < h-len + s-len + 2: throw "RSA_KEY_TOO_SMALL"
  m-prime := ByteArray (8 + h-len + s-len)
  m-prime.replace 8 m-hash
  m-prime.replace (8 + h-len) salt
  h := hash-bytes_ hash-bits m-prime

  db-len := em-len - h-len - 1
  db := ByteArray db-len
  db[db-len - s-len - 1] = 0x01
  db.replace (db-len - s-len) salt
  db-mask := mgf1_ h db-len hash-bits h-len
  db-len.repeat: db[it] ^= db-mask[it]
  unused-bits := 8 * em-len - em-bits
  db[0] &= 0xff >> unused-bits

  em := ByteArray em-len
  em.replace 0 db
  em.replace db-len h
  em[em-len - 1] = 0xbc
  return em

/**
An RSA private key with the CRT parameters of a PKCS#1 `RSAPrivateKey`
  (RFC 8017 Appendix A.1.2).
*/
class RsaPrivateKey:
  static MAX-BLINDING-USES_ ::= 32

  modulus/ByteArray
  exponent/ByteArray
  p/ByteArray
  q/ByteArray
  dp/ByteArray
  dq/ByteArray
  q-inv/ByteArray
  mod-bits/int

  vf_/bignum.Bignum? := null
  vi_/bignum.Bignum? := null
  blinding-uses_/int := 0

  constructor --.modulus --.exponent --.p --.q --.dp --.dq --.q-inv:
    mod-bits = (RsaPublicKey modulus exponent).mod-bits

  static parse der/ByteArray -> RsaPrivateKey:
    key/RsaPrivateKey? := null
    err := catch --unwind=(: is-unrecoverable-error it):
      seq := read-sequence_ der
      version := seq.read-integer-bytes
      if seq.peek-tag == 0x30:
        // PKCS#8 PrivateKeyInfo (RFC 5208 Section 5) wrapping an RSAPrivateKey.
        if version != #[0]: throw "UNSUPPORTED_PKCS8_VERSION"
        alg := seq.read-child 0x30
        if alg.read-oid != OID-RSA-ENCRYPTION: throw "NOT_RSA"
        if alg.has-more:
          if alg.read-raw-tlv != DER-NULL or alg.has-more:
            throw "INVALID_RSA_PARAMS"
        seq = read-sequence_ (seq.read-value 0x04)
        version = seq.read-integer-bytes
      // Only two-prime keys (version 0) are supported.
      if version != #[0]: throw "UNSUPPORTED_RSA_KEY_VERSION"
      n := seq.read-integer-bytes.copy
      e := seq.read-integer-bytes.copy
      seq.skip 0x02  // The private exponent; the CRT parameters are used instead.
      p := seq.read-integer-bytes.copy
      q := seq.read-integer-bytes.copy
      dp := seq.read-integer-bytes.copy
      dq := seq.read-integer-bytes.copy
      q-inv := seq.read-integer-bytes.copy
      if seq.has-more: throw "TRAILING"

      if n.size < 256 or n.size > 512: throw "RSA_UNSUPPORTED_SIZE"
      if (n[n.size - 1] & 1) == 0: throw "RSA_EVEN_MODULUS"
      if e.is-empty or e.size > 3: throw "RSA_EXPONENT_TOO_LARGE"
      e-value := 0
      e.do: e-value = (e-value << 8) | it
      if e-value > MAX-RSA-PUBLIC-EXPONENT: throw "RSA_EXPONENT_TOO_LARGE"
      if (e-value & 1) == 0: throw "RSA_EVEN_EXPONENT"
      if e-value < 3: throw "RSA_EXPONENT_TOO_SMALL"

      if p.is-empty or (p[p.size - 1] & 1) == 0: throw "RSA_INVALID_PRIME"
      if q.is-empty or (q[q.size - 1] & 1) == 0: throw "RSA_INVALID_PRIME"
      p-bn := bn_ p
      q-bn := bn_ q
      if p-bn == 1 or q-bn == 1: throw "RSA_INVALID_PRIME"
      if p-bn * q-bn != (bn_ n): throw "RSA_PQ_MISMATCH"

      key = RsaPrivateKey
          --modulus=n
          --exponent=e
          --p=p
          --q=q
          --dp=dp
          --dq=dq
          --q-inv=q-inv
      if key.mod-bits < 2048 or key.mod-bits > 4096: throw "RSA_UNSUPPORTED_SIZE"
    if err: throw "INVALID_RSA_PRIVATE_KEY: $err"
    return key

  static read-sequence_ der/ByteArray -> DerReader:
    root := DerReader der
    seq := root.read-child 0x30
    if root.has-more: throw "TRAILING"
    return seq

  /**
  Zeroes all stored private key material and drops cached blinding values.
  */
  clear -> none:
    modulus.fill 0
    exponent.fill 0
    p.fill 0
    q.fill 0
    dp.fill 0
    dq.fill 0
    q-inv.fill 0
    vf_ = null
    vi_ = null
    blinding-uses_ = 0

  /**
  Computes `m^d mod n` for the $m-bytes (smaller than the modulus) with the
    CRT parameters.

  Like mbedTLS, this blinds both the base and the exponents against timing
    side channels, and checks the result with the public key before
    returning it, so that a fault never leaks the key.
  */
  sign-raw m-bytes/ByteArray -> ByteArray:
    n := bn_ modulus
    e := bn_ exponent
    p-bn := bn_ p
    q-bn := bn_ q
    m := bn_ m-bytes

    // Base blinding: sign m * r^e, then multiply the result by r^-1.
    pair := next-blinding-pair_ n e p-bn q-bn
    vf := pair[0] as bignum.Bignum
    r-inv := pair[1] as bignum.Bignum
    blinded := (m * vf) % n

    // Exponent blinding: d_p + k * (p - 1) gives the same result mod p.
    dp-blinded := (bn_ dp) + (bn_ (crypto.random --size=8)) * (p-bn - 1)
    dq-blinded := (bn_ dq) + (bn_ (crypto.random --size=8)) * (q-bn - 1)
    s1 := bignum.mod-exp (blinded % p-bn) dp-blinded p-bn
    s2 := bignum.mod-exp (blinded % q-bn) dq-blinded q-bn
    s := ((crt_ s1 s2) * r-inv) % n

    if not (bignum.mod-exp s e n) == m: throw "RSA_SIGNATURE_CHECK_FAILED"
    return bn-to-bytes_ s modulus.size

  next-blinding-pair_ n/bignum.Bignum e/bignum.Bignum p-bn/bignum.Bignum q-bn/bignum.Bignum -> List:
    if vf_ != null and vi_ != null and blinding-uses_ < MAX-BLINDING-USES_:
      vf := (vf_ * vf_) % n
      vi := (vi_ * vi_) % n
      if not vf == 0 and not vf == 1:
        vf_ = vf
        vi_ = vi
        blinding-uses_++
        return [vf, vi]

    r/bignum.Bignum := ?
    while true:
      r = (bn_ (crypto.random --size=modulus.size)) % n
      if not r == 0 and not r == 1 and not (r % p-bn) == 0 and not (r % q-bn) == 0:
        break
    vf := bignum.mod-exp r e n
    // r^-1 mod p is r^(p-2) mod p (Fermat), blinded with k*(p-1) so unblinded
    // secret primes are never passed as exponents to non-constant-time mod-exp.
    inv-exp-p := (p-bn - 2) + (bn_ (crypto.random --size=8)) * (p-bn - 1)
    inv-exp-q := (q-bn - 2) + (bn_ (crypto.random --size=8)) * (q-bn - 1)
    rp-inv := bignum.mod-exp (r % p-bn) inv-exp-p p-bn
    rq-inv := bignum.mod-exp (r % q-bn) inv-exp-q q-bn
    vi := crt_ rp-inv rq-inv
    if not ((r * vi) % n) == 1: throw "INVALID_RSA_CRT_PARAMS"
    vf_ = vf
    vi_ = vi
    blinding-uses_ = 1
    return [vf, vi]

  /** Combines $a (mod p) and $b (mod q) into the value mod n (Garner). */
  crt_ a/bignum.Bignum b/bignum.Bignum -> bignum.Bignum:
    p-bn := bn_ p
    // Both terms are in [0, p), so the sum is positive.
    diff := (a + p-bn - (b % p-bn)) % p-bn
    h := ((bn_ q-inv) * diff) % p-bn
    return b + h * (bn_ q)

/**
Whether the RSA private key $private-key-der belongs to the public key in
  $spki-der.
*/
rsa-private-key-matches-spki private-key-der/ByteArray spki-der/ByteArray -> bool:
  public := RsaPublicKey.from-spki spki-der
  if not public: return false
  private := RsaPrivateKey.parse private-key-der
  try:
    if private.modulus != public.modulus or private.exponent != public.exponent:
      return false
    probe := ByteArray public.modulus.size
    probe[probe.size - 1] = 2
    err := catch --unwind=(: is-unrecoverable-error it):
      private.sign-raw probe
    return err == null
  finally:
    private.clear
