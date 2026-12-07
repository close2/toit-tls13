// Copyright (C) 2026 close2.
// Use of this source code is governed by an MIT-style license that can be
// found in the LICENSE file.

import io
import monitor
import net
import net.tcp

import .alert
import .cipher-suite
import .handshake-codec
import .key-schedule
import .record

/**
Completed handshake state handed off to $Socket.
*/
class HandshakeSession:
  suite/CipherSuite
  record-reader/RecordReader
  record-writer/RecordWriter
  key-schedule/KeySchedule
  read-secret/ByteArray
  write-secret/ByteArray
  alpn-protocol/string?
  server-name/string?
  session-resumed/bool

  constructor
      --.suite
      --.record-reader
      --.record-writer
      --.key-schedule
      --.read-secret
      --.write-secret
      --.alpn-protocol
      --.server-name
      --.session-resumed:

/**
TLS 1.3 socket implementing `net.tcp.Socket` over an underlying TCP socket.

The TLS 1.3 handshake runs lazily on the first `in.read`/`out.write` (or eagerly
via $handshake) so `ServerSocket.accept` never blocks on stalled clients.
*/
class Socket extends Object with io.CloseableInMixin io.CloseableOutMixin implements tcp.Socket:
  raw-socket_/tcp.Socket
  handshake-runner_/Lambda

  handshake-mutex_/monitor.Mutex := monitor.Mutex
  write-mutex_/monitor.Mutex := monitor.Mutex

  handshake-completed_/bool := false
  eof-before-handshake_/bool := false
  closed_/bool := false
  write-closed_/bool := false

  suite_/CipherSuite? := null
  record-reader_/RecordReader? := null
  record-writer_/RecordWriter? := null
  key-schedule_/KeySchedule? := null
  read-secret_/ByteArray? := null
  write-secret_/ByteArray? := null

  alpn-protocol_/string? := null
  server-name_/string? := null
  session-resumed_/bool := false

  active-record_/DecryptedRecord? := null
  handshake-frag-buffer_/ByteArray? := null

  /**
  Creates a TLS 1.3 socket wrapping $raw-socket_ with a custom $handshake-runner_
  returning $HandshakeSession? (`null` indicates clean EOF before `ClientHello`).
  */
  constructor.with-handshake .raw-socket_ .handshake-runner_:

  /** Negotiated ALPN protocol, or `null` if none was negotiated. */
  alpn-protocol -> string?:
    return alpn-protocol_

  /** SNI hostname offered by the peer, or `null` if none was sent. */
  server-name -> string?:
    return server-name_

  /** Whether this connection resumed a previous session via PSK. */
  session-resumed -> bool:
    return session-resumed_

  /**
  Explicitly completes the TLS 1.3 handshake if it has not completed yet.
  */
  handshake -> none:
    ensure-handshake_ --allow-empty-eof=false

  ensure-handshake_ --allow-empty-eof/bool -> bool:
    if handshake-completed_:
      return not eof-before-handshake_
    handshake-mutex_.do:
      if handshake-completed_:
        return not eof-before-handshake_
      if closed_:
        throw "CONNECTION_CLOSED"
      if allow-empty-eof and not raw-socket_.in.try-ensure-buffered 1:
        eof-before-handshake_ = true
        handshake-completed_ = true
        close-silent_
        return false

      prev-no-delay := raw-socket_.no-delay
      catch: raw-socket_.no-delay = true
      session/HandshakeSession? := null
      try:
        res := handshake-runner_.call raw-socket_
        if res: session = res as HandshakeSession
      finally: | is-exception _ |
        catch: raw-socket_.no-delay = prev-no-delay
        if is-exception:
          critical-do --no-respect-deadline:
            close-resources_

      if not session:
        eof-before-handshake_ = true
        handshake-completed_ = true
        close-silent_
        return false

      suite_ = session.suite
      record-reader_ = session.record-reader
      record-writer_ = session.record-writer
      key-schedule_ = session.key-schedule
      read-secret_ = session.read-secret
      write-secret_ = session.write-secret
      alpn-protocol_ = session.alpn-protocol
      server-name_ = session.server-name
      session-resumed_ = session.session-resumed
      handshake-completed_ = true
      return true
    return false

  /** Deprecated. Use $(in).read. */
  read -> ByteArray?:
    return read_

  read_ -> ByteArray?:
    if closed_ or eof-before-handshake_: return null
    if not ensure-handshake_ --allow-empty-eof=true:
      return null

    try:
      while true:
        if active-record_:
          slice := active-record_.next-slice
          if slice: return slice
          active-record_ = null

        rec := record-reader_.read-encrypted
        if not rec: return null

        if rec.content-type == RECORD-TYPE-APPLICATION-DATA:
          active-record_ = rec
          continue

        if rec.content-type == RECORD-TYPE-HANDSHAKE:
          handle-post-handshake-bytes_ rec.read-all
          continue

        throw (TlsAlertException.fatal ALERT-UNEXPECTED-MESSAGE "Unexpected content type $rec.content-type")
    finally: | is-exception exception |
      if is-exception:
        if exception is TlsAlertException and not (exception as TlsAlertException).from-peer:
          send-fatal-alert_ (exception as TlsAlertException).description
        critical-do --no-respect-deadline:
          close-resources_

  handle-post-handshake-bytes_ data/ByteArray -> none:
    if data.size == 0: return
    combined := handshake-frag-buffer_
        ? (combine-bytes_ handshake-frag-buffer_ data)
        : data
    handshake-frag-buffer_ = null

    pos := 0
    while pos + 4 <= combined.size:
      msg-type := combined[pos]
      body-len := (combined[pos + 1] << 16) | (combined[pos + 2] << 8) | combined[pos + 3]
      if pos + 4 + body-len > combined.size:
        break
      body := combined[pos + 4 .. pos + 4 + body-len]
      pos += 4 + body-len
      if msg-type == HS-KEY-UPDATE:
        handle-key-update_ body
      else:
        throw (TlsAlertException.fatal ALERT-UNEXPECTED-MESSAGE "Unexpected post-handshake message $msg-type")

    if pos < combined.size:
      handshake-frag-buffer_ = combined[pos..].copy

  handle-key-update_ body/ByteArray -> none:
    if body.size != 1:
      throw (TlsAlertException.fatal ALERT-DECODE-ERROR "Invalid KeyUpdate length")
    req := body[0]
    if req != 0 and req != 1:
      throw (TlsAlertException.fatal ALERT-ILLEGAL-PARAMETER "Invalid KeyUpdate request_update value")

    next-read := key-schedule_.derive-next-application-secret read-secret_
    read-secret_.fill 0
    read-secret_ = next-read
    record-reader_.set-read-keys (TrafficKeys.from-secret suite_ read-secret_)

    if req == 1 and not write-closed_ and not closed_:
      write-mutex_.do:
        if not write-closed_ and not closed_:
          ku := build-key-update --request-update=false
          record-writer_.write-encrypted ku --content-type=RECORD-TYPE-HANDSHAKE
          next-write := key-schedule_.derive-next-application-secret write-secret_
          write-secret_.fill 0
          write-secret_ = next-write
          record-writer_.set-write-keys (TrafficKeys.from-secret suite_ write-secret_)

  /** Deprecated. Use $(out).write. */
  write data/io.Data from/int=0 to/int=data.byte-size -> int:
    return try-write_ data from to

  try-write_ data/io.Data from/int to/int -> int:
    if closed_ or write-closed_: throw "CONNECTION_CLOSED"
    ensure-handshake_ --allow-empty-eof=false
    if to == from: return 0
    write-mutex_.do:
      if closed_ or write-closed_: throw "CONNECTION_CLOSED"
      return record-writer_.write-encrypted data from to --content-type=RECORD-TYPE-APPLICATION-DATA
    return 0

  close-reader_ -> none:
    active-record_ = null

  /** Deprecated. Use $(out).close. */
  close-write -> none:
    close-writer_

  close-writer_ -> none:
    if write-closed_: return
    write-closed_ = true
    if handshake-completed_ and record-writer_ and record-writer_.is-encrypted and not closed_:
      catch:
        write-mutex_.do:
          record-writer_.write-alert ALERT-LEVEL-WARNING ALERT-CLOSE-NOTIFY
    catch: raw-socket_.out.close

  close -> none:
    if closed_: return
    closed_ = true
    try:
      if handshake-completed_ and record-writer_ and record-writer_.is-encrypted and not write-closed_:
        write-closed_ = true
        catch:
          write-mutex_.do:
            record-writer_.write-alert ALERT-LEVEL-WARNING ALERT-CLOSE-NOTIFY
    finally:
      critical-do --no-respect-deadline:
        close-resources_

  send-fatal-alert_ description/int -> none:
    if closed_ or write-closed_ or not record-writer_: return
    catch:
      record-writer_.write-alert ALERT-LEVEL-FATAL description

  close-silent_ -> none:
    critical-do --no-respect-deadline:
      close-resources_

  close-resources_ -> none:
    closed_ = true
    write-closed_ = true
    active-record_ = null
    handshake-frag-buffer_ = null
    if record-writer_:
      record-writer_.close
      record-writer_ = null
    if record-reader_:
      record-reader_.close
      record-reader_ = null
    if read-secret_:
      read-secret_.fill 0
      read-secret_ = null
    if write-secret_:
      write-secret_.fill 0
      write-secret_ = null
    key-schedule_ = null
    catch: raw-socket_.close
    mark-reader-closed_
    mark-writer-closed_

  local-address -> net.SocketAddress:
    return raw-socket_.local-address

  peer-address -> net.SocketAddress:
    return raw-socket_.peer-address

  no-delay -> bool:
    return raw-socket_.no-delay

  no-delay= value/bool -> none:
    raw-socket_.no-delay = value

  mtu -> int:
    return raw-socket_.mtu

  static combine-bytes_ a/ByteArray b/ByteArray -> ByteArray:
    out := ByteArray (a.size + b.size)
    out.replace 0 a
    out.replace a.size b
    return out
