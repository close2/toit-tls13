// Copyright (C) 2026 close2.
// Use of this source code is governed by an MIT-style license that can be
// found in the LICENSE file.

import crypto.sha show Sha256 Sha384 Sha512

import .constant-time show constant-time-equals

OID-RSA-ENCRYPTION_ ::= #[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x01]
OID-RSASSA-PSS_ ::= #[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x0a]
OID-MGF1_ ::= #[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x08]
OID-SHA256_ ::= #[0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x01]
OID-SHA384_ ::= #[0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x02]
OID-SHA512_ ::= #[0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x03]
DER-NULL_ ::= #[0x05, 0x00]

pss-hash-oid-to-bits_ oid/ByteArray -> int:
  if oid == OID-SHA256_: return 256
  if oid == OID-SHA384_: return 384
  if oid == OID-SHA512_: return 512
  return -1

/**
Parses DER-encoded `RSASSA-PSS-params` (RFC 4055 Section 3.1).
Returns `[hash-bits, salt-length]` or `null` on invalid/unsupported parameters.
*/
parse-rsassa-pss-params params-der/ByteArray -> List?:
  hash-bits := -1
  mgf1-hash-bits := -1
  salt-len := 20
  ok := true
  err := catch:
    r := DerReader params-der
    seq := r.read-child 0x30
    if r.has-more: throw "TRAILING"

    // [0] hashAlgorithm
    if seq.has-more and seq.peek-tag == 0xa0:
      w0 := seq.read-child 0xa0
      ha-seq := w0.read-child 0x30
      ha-oid := ha-seq.read-oid
      if ha-seq.has-more:
        if ha-seq.read-raw-tlv != DER-NULL_ or ha-seq.has-more:
          throw "INVALID_HASH_PARAMS"
      hash-bits = pss-hash-oid-to-bits_ ha-oid
      if hash-bits < 0: throw "UNSUPPORTED_HASH"
      if w0.has-more: throw "TRAILING"

    // [1] maskGenAlgorithm
    if seq.has-more and seq.peek-tag == 0xa1:
      w1 := seq.read-child 0xa1
      mgf-seq := w1.read-child 0x30
      mgf-oid := mgf-seq.read-oid
      if mgf-oid != OID-MGF1_: throw "UNSUPPORTED_MGF"
      mgf-ha := mgf-seq.read-child 0x30
      mgf-ha-oid := mgf-ha.read-oid
      if mgf-ha.has-more:
        if mgf-ha.read-raw-tlv != DER-NULL_ or mgf-ha.has-more:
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
  return [hash-bits, salt-len]

/**
Strict canonical definite-length ASN.1 DER cursor over an in-memory $ByteArray.
*/
class DerReader:
  bytes/ByteArray
  pos/int := 0
  end/int

  constructor .bytes --from/int=0 --to/int=bytes.size:
    pos = from
    end = to

  has-more -> bool:
    return pos < end

  peek-tag -> int:
    if pos >= end: throw "DER_EOF"
    return bytes[pos]

  /** Reads the next TLV, returning `[tag, value-from, value-to, tlv-from, tlv-to]`. */
  read-tlv expected-tag/int?=null -> List:
    if pos >= end: throw "DER_EOF"
    tlv-from := pos
    tag := bytes[pos++]
    if (tag & 0x1f) == 0x1f: throw "DER_UNSUPPORTED_HIGH_TAG"
    if expected-tag != null and tag != expected-tag:
      throw "DER_UNEXPECTED_TAG: expected $expected-tag got $tag"
    len := read-length_
    value-from := pos
    value-to := pos + len
    if value-to > end: throw "DER_TRUNCATED"
    pos = value-to
    return [tag, value-from, value-to, tlv-from, value-to]

  /** Reads a child sub-reader constrained to the next TLV's content. */
  read-child expected-tag/int?=null -> DerReader:
    tlv := read-tlv expected-tag
    return DerReader bytes --from=(tlv[1] as int) --to=(tlv[2] as int)

  /** Returns the raw bytes slice for the next TLV's value. */
  read-value expected-tag/int?=null -> ByteArray:
    tlv := read-tlv expected-tag
    return bytes[(tlv[1] as int)..(tlv[2] as int)]

  /** Returns the full raw TLV bytes (tag + length + value) of the next element. */
  read-raw-tlv expected-tag/int?=null -> ByteArray:
    tlv := read-tlv expected-tag
    return bytes[(tlv[3] as int)..(tlv[4] as int)]

  /** Reads a non-negative positive/unsigned big-endian integer slice (strips leading `0x00` pad). */
  read-integer-bytes -> ByteArray:
    raw := read-value 0x02
    if raw.is-empty: throw "DER_EMPTY_INTEGER"
    if (raw[0] & 0x80) != 0: throw "DER_NEGATIVE_INTEGER"
    if raw.size > 1 and raw[0] == 0x00 and (raw[1] & 0x80) == 0:
      throw "DER_NON_CANONICAL_INTEGER"
    if raw[0] == 0x00 and raw.size > 1:
      return raw[1..]
    return raw

  /** Reads a canonical OID content slice. */
  read-oid -> ByteArray:
    oid := read-value 0x06
    if oid.is-empty: throw "DER_EMPTY_OID"
    return oid

  /** Reads a canonical BIT STRING whose unused-bits byte is 0. */
  read-bit-string-bytes -> ByteArray:
    raw := read-value 0x03
    if raw.is-empty or raw[0] != 0: throw "DER_INVALID_BIT_STRING"
    return raw[1..]

  read-length_ -> int:
    if pos >= end: throw "DER_EOF"
    first := bytes[pos++]
    if first < 0x80: return first
    if first == 0x80: throw "DER_INDEFINITE_LENGTH"
    count := first & 0x7f
    if count > 4: throw "DER_LENGTH_TOO_LARGE"
    if pos + count > end: throw "DER_TRUNCATED"
    len := 0
    count.repeat:
      b := bytes[pos++]
      if it == 0 and b == 0: throw "DER_NON_CANONICAL_LENGTH"
      len = (len << 8) | b
    if len < 0x80: throw "DER_NON_CANONICAL_LENGTH"
    return len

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
    err := catch:
      root := DerReader spki-der
      seq := root.read-child 0x30
      if root.has-more: throw "TRAILING"
      alg := seq.read-child 0x30
      oid := alg.read-oid
      if oid == OID-RSA-ENCRYPTION_:
        if alg.has-more:
          if alg.read-raw-tlv != DER-NULL_ or alg.has-more:
            throw "INVALID_RSA_PARAMS"
      else if oid == OID-RSASSA-PSS_ and allow-pss-spki:
        if alg.has-more:
          params-raw := alg.read-raw-tlv 0x30
          if alg.has-more: throw "TRAILING"
          pss := parse-rsassa-pss-params params-raw
          if not pss or expected-hash-bits == null or (pss[0] as int) != expected-hash-bits:
            throw "RSA_PSS_PARAM_MISMATCH"
          if expected-salt-length != null and (pss[1] as int) > expected-salt-length:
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

      // Restrict to RSA-2048 .. RSA-4096 with odd modulus and odd e >= 3 (<= 33 bits).
      if n.size < 256 or n.size > 512: throw "RSA_UNSUPPORTED_SIZE"
      if (n[n.size - 1] & 1) == 0: throw "RSA_EVEN_MODULUS"
      if e.is-empty or e.size > 5 or (e.size == 5 and e[0] > 1):
        throw "RSA_EXPONENT_TOO_LARGE"
      if (e[e.size - 1] & 1) == 0: throw "RSA_EVEN_EXPONENT"
      if e.size == 1 and e[0] < 3: throw "RSA_EXPONENT_TOO_SMALL"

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

  // Verify 0 <= s < n before Montgomery reduction.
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
Computes `base^exp mod modulus` in 16-bit-limb Montgomery representation.
*/
rsa-mod-pow_ base/ByteArray exp/ByteArray modulus/ByteArray -> ByteArray:
  n := bytes-to-limbs16_ modulus
  k := n.size
  n0-inv := mont-inv16_ n[0]

  // Compute R mod n = 2^(16*k) mod n and R^2 mod n via Mont(2)^(16*k).
  r1 := compute-r-mod-n_ n
  mont-one := r1.copy
  two-r := add-mod-limbs16_ r1 r1 n
  r2 := mont-pow-int_ two-r (16 * k) n n0-inv mont-one

  x := bytes-to-limbs16_ base --pad-limbs=k
  t := List k 0
  x-mont := mont-mul_ x r2 n n0-inv t
  acc := mont-one.copy

  // Left-to-right binary exponentiation over exp bytes.
  started := false
  exp.do: | byte |
    for bit := 7; bit >= 0; bit--:
      if started:
        acc = mont-mul_ acc acc n n0-inv t
      if (byte & (1 << bit)) != 0:
        if not started:
          started = true
          acc = x-mont.copy
        else:
          acc = mont-mul_ acc x-mont n n0-inv t

  // Convert back out of Montgomery domain: mont_mul(acc, 1) = acc * R^-1 mod n.
  one := List k 0
  one[0] = 1
  res := mont-mul_ acc one n n0-inv t
  return limbs16-to-bytes_ res modulus.size

mont-pow-int_ base/List exp/int n/List n0-inv/int mont-one/List -> List:
  k := n.size
  t := List k 0
  acc := mont-one.copy
  cur := base.copy
  e := exp
  while e > 0:
    if (e & 1) != 0:
      acc = mont-mul_ acc cur n n0-inv t
    e >>= 1
    if e > 0:
      cur = mont-mul_ cur cur n n0-inv t
  return acc

compute-r-mod-n_ n/List -> List:
  k := n.size
  top-limb := n[k - 1] as int
  if top-limb <= 0: throw "RSA_UNNORMALIZED_MODULUS"
  top-bit := -1
  tmp := top-limb
  while tmp > 0:
    top-bit++
    tmp >>= 1
  cur := List k 0
  cur[k - 1] = 1 << top-bit
  if (compare-limbs16_ cur n) >= 0:
    sub-in-place_ cur n
  (16 - top-bit).repeat:
    cur = add-mod-limbs16_ cur cur n
  return cur

mont-inv16_ n0/int -> int:
  // Computes (-n0)^-1 mod 2^16 using Hensel lifting.
  inv := 1
  4.repeat:
    inv = (inv * (2 - n0 * inv)) & 0xffff
  return (-inv) & 0xffff

/**
Montgomery CIOS multiplication `(a * b * R^-1) mod n` using 16-bit limbs.
*/
mont-mul_ a/List b/List n/List n0-inv/int t/List -> List:
  k := n.size
  t.fill 0
  t-top := 0
  t-extra := 0

  for i := 0; i < k; i++:
    ai := a[i]
    carry := 0
    for j := 0; j < k; j++:
      prod := (t[j] as int) + ai * (b[j] as int) + carry
      t[j] = prod & 0xffff
      carry = prod >>> 16
    sum := t-top + carry
    t-top = sum & 0xffff
    t-extra = sum >>> 16

    m := ((t[0] as int) * n0-inv) & 0xffff
    prod0 := (t[0] as int) + m * (n[0] as int)
    carry = prod0 >>> 16
    for j := 1; j < k; j++:
      prod := (t[j] as int) + m * (n[j] as int) + carry
      t[j - 1] = prod & 0xffff
      carry = prod >>> 16
    sum2 := t-top + carry
    t[k - 1] = sum2 & 0xffff
    t-top = t-extra + (sum2 >>> 16)
    t-extra = 0

  out := t.copy
  if t-top > 0 or (compare-limbs16_ out n) >= 0:
    sub-in-place_ out n
  return out

add-mod-limbs16_ a/List b/List n/List -> List:
  k := n.size
  out := List k 0
  carry := 0
  for i := 0; i < k; i++:
    sum := (a[i] as int) + (b[i] as int) + carry
    out[i] = sum & 0xffff
    carry = sum >>> 16
  if carry > 0 or (compare-limbs16_ out n) >= 0:
    sub-in-place_ out n
  return out

compare-limbs16_ a/List b/List -> int:
  for i := a.size - 1; i >= 0; i--:
    ai := a[i] as int
    bi := b[i] as int
    if ai != bi: return ai < bi ? -1 : 1
  return 0

sub-in-place_ a/List b/List -> none:
  borrow := 0
  for i := 0; i < a.size; i++:
    diff := (a[i] as int) - (b[i] as int) - borrow
    if diff < 0:
      diff += 0x10000
      borrow = 1
    else:
      borrow = 0
    a[i] = diff

bytes-to-limbs16_ bytes/ByteArray --pad-limbs/int?=null -> List:
  limb-count := pad-limbs != null ? pad-limbs : ((bytes.size + 1) >> 1)
  limbs := List limb-count 0
  idx := 0
  pos := bytes.size
  while pos >= 2 and idx < limb-count:
    lo := bytes[pos - 1]
    hi := bytes[pos - 2]
    limbs[idx++] = (hi << 8) | lo
    pos -= 2
  if pos == 1 and idx < limb-count:
    limbs[idx] = bytes[0]
  return limbs

limbs16-to-bytes_ limbs/List byte-len/int -> ByteArray:
  out := ByteArray byte-len
  pos := byte-len
  limbs.do: | item |
    limb := item as int
    if pos >= 1:
      out[pos - 1] = limb & 0xff
      pos--
    if pos >= 1:
      out[pos - 1] = (limb >> 8) & 0xff
      pos--
  return out
