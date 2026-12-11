// Copyright (C) 2026 close2.
// Use of this source code is governed by an MIT-style license that can be
// found in the LICENSE file.

import crypto
import crypto.aes
import crypto.chacha20
import crypto.hmac
import crypto.sha
import io

/**
Typed AEAD cipher instance interface wrapping `AesGcm` or `ChaCha20Poly1305`.
*/
interface AeadContext:
  /** Starts an encryption or decryption message with optional $authenticated-data. */
  start --authenticated-data/io.Data="" -> none
  /** Processes a $ByteArray chunk (consumed internally by the underlying AEAD). */
  add data/ByteArray -> ByteArray
  /** Finishes encryption, returns trailing ciphertext + 16-byte tag, and closes. */
  finish -> ByteArray
  /** Verifies $verification-tag, returns trailing plaintext, and closes. */
  verify verification-tag/ByteArray -> ByteArray
  /** One-shot AEAD encryption returning ciphertext + 16-byte tag, then closes. */
  encrypt plaintext/io.Data --authenticated-data/io.Data="" -> ByteArray
  /** One-shot AEAD decryption verifying appended tag, then closes. */
  decrypt ciphertext/ByteArray --authenticated-data/io.Data="" -> ByteArray
  /** Releases underlying native cipher resources immediately. */
  close -> none

class AesGcmContext_ implements AeadContext:
  aead_/aes.AesGcm

  constructor .aead_:

  start --authenticated-data/io.Data="" -> none:
    aead_.start --authenticated-data=authenticated-data

  add data/ByteArray -> ByteArray:
    return aead_.add data

  finish -> ByteArray:
    return aead_.finish

  verify verification-tag/ByteArray -> ByteArray:
    return aead_.verify verification-tag

  encrypt plaintext/io.Data --authenticated-data/io.Data="" -> ByteArray:
    try:
      return aead_.encrypt plaintext --authenticated-data=authenticated-data
    finally:
      aead_.close

  decrypt ciphertext/ByteArray --authenticated-data/io.Data="" -> ByteArray:
    try:
      return aead_.decrypt ciphertext --authenticated-data=authenticated-data
    finally:
      aead_.close

  close -> none:
    aead_.close

class ChaCha20Poly1305Context_ implements AeadContext:
  aead_/chacha20.ChaCha20Poly1305

  constructor .aead_:

  start --authenticated-data/io.Data="" -> none:
    aead_.start --authenticated-data=authenticated-data

  add data/ByteArray -> ByteArray:
    return aead_.add data

  finish -> ByteArray:
    return aead_.finish

  verify verification-tag/ByteArray -> ByteArray:
    return aead_.verify verification-tag

  encrypt plaintext/io.Data --authenticated-data/io.Data="" -> ByteArray:
    try:
      return aead_.encrypt plaintext --authenticated-data=authenticated-data
    finally:
      aead_.close

  decrypt ciphertext/ByteArray --authenticated-data/io.Data="" -> ByteArray:
    try:
      return aead_.decrypt ciphertext --authenticated-data=authenticated-data
    finally:
      aead_.close

  close -> none:
    aead_.close

/**
Descriptor for a TLS 1.3 AEAD + hash cipher suite (RFC 8446 Appendix B.4).
*/
class CipherSuite:
  /** Wire 16-bit cipher suite identifier (for example `0x1302`). */
  id/int
  /** Standard IANA name (for example `"TLS_AES_256_GCM_SHA384"`). */
  name/string
  /** AEAD key length in bytes. */
  key-size/int
  /** AEAD nonce/IV length in bytes. */
  iv-size/int
  /** AEAD authentication tag length in bytes. */
  tag-size/int
  /** Transcript hash / HKDF digest length in bytes. */
  hash-size/int

  hasher-factory_/Lambda
  hmac-factory_/Lambda
  encryptor-factory_/Lambda
  decryptor-factory_/Lambda

  constructor
      --.id
      --.name
      --.key-size
      --.iv-size
      --.tag-size
      --.hash-size
      --hasher/Lambda
      --hmac/Lambda
      --encryptor/Lambda
      --decryptor/Lambda:
    hasher-factory_ = hasher
    hmac-factory_ = hmac
    encryptor-factory_ = encryptor
    decryptor-factory_ = decryptor

  /** Creates a fresh transcript hasher instance for this suite. */
  new-hasher -> crypto.Checksum:
    return hasher-factory_.call

  /** Creates a fresh HMAC instance keyed with $key for this suite. */
  new-hmac key/ByteArray -> crypto.Checksum:
    return hmac-factory_.call key

  /** Creates a fresh AEAD encryptor for $key and 12-byte $iv. */
  new-encryptor key/ByteArray iv/ByteArray -> AeadContext:
    return encryptor-factory_.call key iv

  /** Creates a fresh AEAD decryptor for $key and 12-byte $iv. */
  new-decryptor key/ByteArray iv/ByteArray -> AeadContext:
    return decryptor-factory_.call key iv

  stringify -> string:
    return name

/**
`TLS_AES_256_GCM_SHA384` (`0x1302`), the mandatory default suite.
*/
TLS-AES-256-GCM-SHA384 ::= CipherSuite
    --id=0x1302
    --name="TLS_AES_256_GCM_SHA384"
    --key-size=32
    --iv-size=12
    --tag-size=16
    --hash-size=48
    --hasher=(:: sha.Sha384)
    --hmac=(:: | key | hmac.HmacSha384 key)
    --encryptor=(:: | key iv | AesGcmContext_ (aes.AesGcm.encryptor key iv))
    --decryptor=(:: | key iv | AesGcmContext_ (aes.AesGcm.decryptor key iv))

/**
`TLS_AES_128_GCM_SHA256` (`0x1301`).
*/
TLS-AES-128-GCM-SHA256 ::= CipherSuite
    --id=0x1301
    --name="TLS_AES_128_GCM_SHA256"
    --key-size=16
    --iv-size=12
    --tag-size=16
    --hash-size=32
    --hasher=(:: sha.Sha256)
    --hmac=(:: | key | hmac.HmacSha256 key)
    --encryptor=(:: | key iv | AesGcmContext_ (aes.AesGcm.encryptor key iv))
    --decryptor=(:: | key iv | AesGcmContext_ (aes.AesGcm.decryptor key iv))

/**
`TLS_CHACHA20_POLY1305_SHA256` (`0x1303`).
*/
TLS-CHACHA20-POLY1305-SHA256 ::= CipherSuite
    --id=0x1303
    --name="TLS_CHACHA20_POLY1305_SHA256"
    --key-size=32
    --iv-size=12
    --tag-size=16
    --hash-size=32
    --hasher=(:: sha.Sha256)
    --hmac=(:: | key | hmac.HmacSha256 key)
    --encryptor=(:: | key iv | ChaCha20Poly1305Context_ (chacha20.ChaCha20Poly1305.encryptor key iv))
    --decryptor=(:: | key iv | ChaCha20Poly1305Context_ (chacha20.ChaCha20Poly1305.decryptor key iv))
