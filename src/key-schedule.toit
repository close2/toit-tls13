// Copyright (C) 2026 close2.
// Use of this source code is governed by an MIT-style license that can be
// found in the LICENSE file.

import crypto
import crypto.hkdf show hkdf-extract hkdf-expand
import io
import io show BIG-ENDIAN

import .cipher-suite

/**
Computes RFC 8446 Section 7.1 `HKDF-Expand-Label(Secret, Label, Context, Length)`.
*/
hkdf-expand-label
    suite/CipherSuite
    secret/ByteArray
    label/string
    context/ByteArray
    length/int -> ByteArray:
  full-label := "tls13 " + label
  info := ByteArray (2 + 1 + full-label.size + 1 + context.size)
  BIG-ENDIAN.put-uint16 info 0 length
  info[2] = full-label.size
  info.replace 3 full-label.to-byte-array
  c-offset := 3 + full-label.size
  info[c-offset] = context.size
  info.replace (c-offset + 1) context
  return hkdf-expand --prk=secret --info=info --size=length: suite.new-hmac it

/**
Computes RFC 8446 Section 7.1 `Derive-Secret(Secret, Label, Messages)`.

$transcript-hash must already be `Hash(Messages)` (for example `Hash("")` when
deriving `"derived"` or `"res binder"`).
*/
derive-secret
    suite/CipherSuite
    secret/ByteArray
    label/string
    transcript-hash/ByteArray -> ByteArray:
  return hkdf-expand-label suite secret label transcript-hash suite.hash-size

/**
Traffic keys derived from a single TLS 1.3 traffic secret.
*/
class DerivedTrafficKeys:
  /** AEAD key (`key_size` bytes). */
  key/ByteArray
  /** AEAD static IV (`iv_size` bytes). */
  iv/ByteArray

  constructor --.key --.iv:

/**
Handshake traffic secrets derived from `handshake_secret`.
*/
class HandshakeSecrets:
  /** `handshake_secret` PRK. */
  handshake-secret/ByteArray
  /** `client_handshake_traffic_secret`. */
  client-traffic-secret/ByteArray
  /** `server_handshake_traffic_secret`. */
  server-traffic-secret/ByteArray

  constructor
      --.handshake-secret
      --.client-traffic-secret
      --.server-traffic-secret:

  /** Zeroes all handshake secret buffers. */
  clear -> none:
    handshake-secret.fill 0
    client-traffic-secret.fill 0
    server-traffic-secret.fill 0

/**
Application traffic secrets derived from `master_secret`.
*/
class ApplicationSecrets:
  /** `master_secret` PRK. */
  master-secret/ByteArray
  /** `client_application_traffic_secret_0`. */
  client-traffic-secret/ByteArray
  /** `server_application_traffic_secret_0`. */
  server-traffic-secret/ByteArray

  constructor
      --.master-secret
      --.client-traffic-secret
      --.server-traffic-secret:

  /** Zeroes all application secret buffers (use on error paths only). */
  clear -> none:
    master-secret.fill 0
    client-traffic-secret.fill 0
    server-traffic-secret.fill 0

/**
Accumulates transcript hashes across one or more candidate $CipherSuite hash sizes
until suite selection finalizes the active $KeySchedule.
*/
class TranscriptCollector_:
  hashers_/Map := {:}  // hash-size -> crypto.Checksum

  constructor suites/List:
    suites.do: | item |
      suite := item as CipherSuite
      if not hashers_.contains suite.hash-size:
        hashers_[suite.hash-size] = suite.new-hasher

  add data/ByteArray from/int to/int -> none:
    hashers_.do: | _ hasher |
      hasher.add data from to

  snapshot-all -> Map:
    out := {:}
    hashers_.do: | size hasher |
      out[size] = hasher.clone.get
    return out

  /**
  Returns the hasher for $hash-size and releases all other candidate hashers.
  */
  take-hasher hash-size/int -> crypto.Checksum:
    hasher := remove-hasher hash-size
    close
    return hasher

  /** Returns the hasher for $hash-size. The other ones continue. */
  remove-hasher hash-size/int -> crypto.Checksum:
    hasher := hashers_[hash-size]
    hashers_.remove hash-size
    return hasher

  /** The sizes of the hashes that haven't been taken or released yet. */
  hash-sizes -> List:
    return hashers_.keys

  /** Releases all hashers that were not taken. */
  close -> none:
    hashers := hashers_
    hashers_ = {:}
    hashers.do: | _ hasher | release-hasher_ hasher

/**
Frees the native state of a $hasher whose result isn't needed.

A checksum has no `close`: its state is freed by `get`, or by a finalizer. The
  finalizer only runs after a garbage collection, and the native state doesn't
  count towards triggering one.
*/
release-hasher_ hasher/crypto.Checksum -> none:
  // Called during cleanup, so an error (out of memory) must not hide the
  // original one. The finalizer is still there in that case.
  catch: hasher.get

/**
Role-agnostic TLS 1.3 transcript hash and key schedule (RFC 8446 Section 7.1).
*/
class KeySchedule:
  suite/CipherSuite
  hasher_/crypto.Checksum? := ?
  empty-hash_/ByteArray
  zeros_/ByteArray

  constructor .suite:
    hasher_ = suite.new-hasher
    empty-hash_ = suite.new-hasher.get
    zeros_ = ByteArray suite.hash-size

  /**
  Constructs a key schedule seeded with an already-populated transcript $hasher_.
  */
  constructor.from-hasher .suite .hasher_:
    empty-hash_ = suite.new-hasher.get
    zeros_ = ByteArray suite.hash-size

  /** Feeds raw handshake message bytes into the running transcript hash. */
  add-transcript data/io.Data from/int=0 to/int=data.byte-size -> none:
    transcript_.add data from to

  /**
  Releases the running transcript hasher once the handshake is complete.

  Post-handshake derivations ($derive-next-application-secret and
    $derive-resumption-psk) do not need the transcript.
  */
  drop-transcript -> none:
    hasher := hasher_
    hasher_ = null
    if hasher: release-hasher_ hasher

  transcript_ -> crypto.Checksum:
    h := hasher_
    if not h: throw "TRANSCRIPT_DROPPED"
    return h

  /**
  Returns `Transcript-Hash` of all bytes fed so far without mutating the
  running hasher state.
  */
  transcript-hash -> ByteArray:
    return transcript_.clone.get

  /** Returns `Hash("")` for $suite. */
  empty-hash -> ByteArray:
    return empty-hash_

  /**
  Replaces the running transcript with synthetic `message_hash` for
  `HelloRetryRequest` (RFC 8446 Section 4.4.1):
  `Transcript-Hash(CH1 || HRR || ...) = Hash(#[254, 0, 0, Hash.len] || Hash(CH1) || HRR || ...)`.
  */
  replace-for-hello-retry-request -> none:
    ch1-hash := transcript_.get
    hasher_ = suite.new-hasher
    header := #[254, 0, 0, suite.hash-size]
    hasher_.add header
    hasher_.add ch1-hash

  /**
  Derives `early_secret = HKDF-Extract(0, psk or 0)`.
  */
  derive-early-secret --psk/ByteArray?=null -> ByteArray:
    ikm := psk or zeros_
    return hkdf-extract --ikm=ikm --salt=zeros_: suite.new-hmac it

  /**
  Derives `binder_key = Derive-Secret(early_secret, "res binder" | "ext binder", "")`.
  */
  derive-binder-key early-secret/ByteArray --external/bool=false -> ByteArray:
    label := external ? "ext binder" : "res binder"
    return derive-secret suite early-secret label empty-hash_

  /**
  Derives `handshake_secret`, `client_handshake_traffic_secret`, and
  `server_handshake_traffic_secret` from $early-secret, $shared-secret, and the
  transcript hash up through `ServerHello`.
  */
  derive-handshake-secrets
      --early-secret/ByteArray
      --shared-secret/ByteArray
      --server-hello-transcript-hash/ByteArray -> HandshakeSecrets:
    derived := derive-secret suite early-secret "derived" empty-hash_
    hs-secret := hkdf-extract --ikm=shared-secret --salt=derived: suite.new-hmac it
    derived.fill 0
    client-hs := derive-secret suite hs-secret "c hs traffic" server-hello-transcript-hash
    server-hs := derive-secret suite hs-secret "s hs traffic" server-hello-transcript-hash
    return HandshakeSecrets
        --handshake-secret=hs-secret
        --client-traffic-secret=client-hs
        --server-traffic-secret=server-hs

  /**
  Derives `master_secret`, `client_application_traffic_secret_0`, and
  `server_application_traffic_secret_0` from $handshake-secret and the
  transcript hash up through server `Finished`.
  */
  derive-application-secrets
      --handshake-secret/ByteArray
      --server-finished-transcript-hash/ByteArray -> ApplicationSecrets:
    derived := derive-secret suite handshake-secret "derived" empty-hash_
    master := hkdf-extract --ikm=zeros_ --salt=derived: suite.new-hmac it
    derived.fill 0
    client-app := derive-secret suite master "c ap traffic" server-finished-transcript-hash
    server-app := derive-secret suite master "s ap traffic" server-finished-transcript-hash
    return ApplicationSecrets
        --master-secret=master
        --client-traffic-secret=client-app
        --server-traffic-secret=server-app

  /**
  Derives `resumption_master_secret = Derive-Secret(master_secret, "res master", ClientHello...client Finished)`.
  */
  derive-resumption-master-secret
      --master-secret/ByteArray
      --client-finished-transcript-hash/ByteArray -> ByteArray:
    return derive-secret suite master-secret "res master" client-finished-transcript-hash

  /**
  Derives a ticket's `PSK = HKDF-Expand-Label(resumption_master_secret, "resumption", ticket_nonce, Hash.length)`.
  */
  derive-resumption-psk
      --resumption-master-secret/ByteArray
      --ticket-nonce/ByteArray -> ByteArray:
    return hkdf-expand-label suite resumption-master-secret "resumption" ticket-nonce suite.hash-size

  /**
  Derives the next-generation traffic secret for `KeyUpdate` (RFC 8446 Section 7.2):
  `application_traffic_secret_N+1 = HKDF-Expand-Label(current, "traffic upd", "", Hash.length)`.
  */
  derive-next-application-secret current-secret/ByteArray -> ByteArray:
    return hkdf-expand-label suite current-secret "traffic upd" #[] suite.hash-size

  /**
  Computes `Finished.verify_data` or PSK `binder`:
  `HMAC(finished_key, transcript_hash)` where `finished_key = HKDF-Expand-Label(base_key, "finished", "", Hash.length)`.
  */
  compute-finished-verify-data --base-key/ByteArray --transcript-hash/ByteArray -> ByteArray:
    finished-key := hkdf-expand-label suite base-key "finished" #[] suite.hash-size
    mac := suite.new-hmac finished-key
    mac.add transcript-hash
    finished-key.fill 0
    return mac.get

  /**
  Derives AEAD `key` and `iv` from a traffic secret (RFC 8446 Section 7.3).
  */
  derive-traffic-keys traffic-secret/ByteArray -> DerivedTrafficKeys:
    return derive-traffic-keys_ suite traffic-secret

derive-traffic-keys_ suite/CipherSuite traffic-secret/ByteArray -> DerivedTrafficKeys:
  key := hkdf-expand-label suite traffic-secret "key" #[] suite.key-size
  iv := hkdf-expand-label suite traffic-secret "iv" #[] suite.iv-size
  return DerivedTrafficKeys --key=key --iv=iv
