// Copyright (C) 2026 close2.
// Use of this source code is governed by an MIT-style license that can be
// found in the LICENSE file.

import io
import monitor
import net
import net.tcp

import .alert
import .cipher-suite
import .client show ClientConfig open-client-socket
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
  is-client/bool
  resumption-master-secret/ByteArray?
  new-session-ticket-handler/Lambda?

  constructor
      --.suite
      --.record-reader
      --.record-writer
      --.key-schedule
      --.read-secret
      --.write-secret
      --.alpn-protocol
      --.server-name
      --.session-resumed
      --.is-client=false
      --.resumption-master-secret=null
      --.new-session-ticket-handler=null:

/**
TLS 1.3 socket implementing `net.tcp.Socket` over an underlying TCP socket.

The TLS 1.3 handshake runs lazily on the first `in.read`/`out.write` (or eagerly
via $handshake) so `ServerSocket.accept` never blocks on stalled clients.
When `no-delay = false` is set, writes are coalesced up to 1024 bytes before
encrypting a TLS record, preventing per-token HTTP header record fragmentation.
*/
class Socket extends Object with io.CloseableInMixin io.CloseableOutMixin implements tcp.Socket:
  static CORK-SIZE_ ::= 1024

  raw-socket_/tcp.Socket
  handshake-runner_/Lambda

  handshake-mutex_/monitor.Mutex := monitor.Mutex
  write-mutex_/monitor.Mutex := monitor.Mutex

  handshake-completed_/bool := false
  eof-before-handshake_/bool := false
  peer-closed-cleanly_/bool := false
  closed_/bool := false
  write-closed_/bool := false

  suite_/CipherSuite? := null
  record-reader_/RecordReader? := null
  record-writer_/RecordWriter? := null
  key-schedule_/KeySchedule? := null
  read-secret_/ByteArray? := null
  write-secret_/ByteArray? := null
  is-client_/bool := false
  resumption-master-secret_/ByteArray? := null
  new-session-ticket-handler_/Lambda? := null

  alpn-protocol_/string? := null
  server-name_/string? := null
  session-resumed_/bool := false

  active-record_/DecryptedRecord? := null
  handshake-frag-buffer_/ByteArray? := null

  corked_/bool := false
  cork-buf_/ByteArray? := null
  cork-len_/int := 0

  /**
  Creates a TLS 1.3 socket wrapping $raw-socket_ with a custom $handshake-runner_
  taking `(raw-socket allow-empty-eof)` and returning $HandshakeSession?
  (`null` indicates clean EOF before `ClientHello`).
  */
  constructor.with-handshake .raw-socket_ .handshake-runner_:
    add-finalizer this:: this.close-silent_

  /**
  Creates a client TLS 1.3 socket over an already-connected TCP $raw-socket.

  Performs the TLS 1.3 handshake lazily on first `in.read`/`out.write` (or eagerly via $handshake).
  */
  constructor.client
      raw-socket/tcp.Socket
      --server-name/string=""
      --config/ClientConfig=ClientConfig:
    return open-client-socket raw-socket --server-name=server-name --config=config

  /** Negotiated cipher suite, or `null` before handshake completion. */
  cipher-suite -> CipherSuite?:
    return suite_

  /** Negotiated ALPN protocol, or `null` if none was negotiated. */
  alpn-protocol -> string?:
    return alpn-protocol_

  /** SNI hostname offered by the peer, or `null` if none was sent. */
  server-name -> string?:
    return server-name_

  /** Whether this connection resumed a previous session via PSK. */
  session-resumed -> bool:
    return session-resumed_

  /** Whether the peer cleanly terminated the stream with TLS `close_notify`. */
  received-close-notify -> bool:
    return peer-closed-cleanly_ or (record-reader_ != null and record-reader_.is-peer-closed)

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

      prev-no-delay := raw-socket_.no-delay
      catch: raw-socket_.no-delay = true
      session/HandshakeSession? := null
      try:
        res := handshake-runner_.call raw-socket_ allow-empty-eof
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
      is-client_ = session.is-client
      resumption-master-secret_ = session.resumption-master-secret
      new-session-ticket-handler_ = session.new-session-ticket-handler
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
        if not rec:
          if handshake-frag-buffer_:
            throw (TlsAlertException.fatal ALERT-UNEXPECTED-MESSAGE "Truncated post-handshake message before EOF")
          return null

        if rec.content-type == RECORD-TYPE-APPLICATION-DATA:
          if handshake-frag-buffer_:
            throw (TlsAlertException.fatal ALERT-UNEXPECTED-MESSAGE "Application data interleaved with handshake fragment")
          record-reader_.reset-control-record-count
          active-record_ = rec
          continue

        if rec.content-type == RECORD-TYPE-HANDSHAKE:
          record-reader_.note-control-record
          handle-post-handshake-bytes_ rec.read-all
          continue

        throw (TlsAlertException.fatal ALERT-UNEXPECTED-MESSAGE "Unexpected content type $rec.content-type")
    finally: | is-exception exception |
      if is-exception:
        exc := exception.value
        if exc is TlsAlertException and not (exc as TlsAlertException).from-peer:
          send-fatal-alert_ (exc as TlsAlertException).description
        critical-do --no-respect-deadline:
          close-resources_

  handle-post-handshake-bytes_ data/ByteArray -> none:
    if data.size == 0:
      throw (TlsAlertException.fatal ALERT-UNEXPECTED-MESSAGE "Empty post-handshake message")
    combined := handshake-frag-buffer_
        ? (combine-bytes_ handshake-frag-buffer_ data)
        : data
    handshake-frag-buffer_ = null

    cursor := 0
    while cursor < combined.size:
      avail := combined.size - cursor
      msg-type := combined[cursor]

      if msg-type == HS-KEY-UPDATE:
        if avail < 4:
          handshake-frag-buffer_ = combined[cursor..].copy
          return
        body-len := (combined[cursor + 1] << 16) | (combined[cursor + 2] << 8) | combined[cursor + 3]
        if body-len != 1:
          throw (TlsAlertException.fatal ALERT-DECODE-ERROR "Invalid KeyUpdate length $body-len")
        if avail < 5:
          handshake-frag-buffer_ = combined[cursor..].copy
          return
        if cursor != 0 or combined.size != 5:
          // RFC 8446 Section 5.1: KeyUpdate must align on a record boundary.
          throw (TlsAlertException.fatal ALERT-UNEXPECTED-MESSAGE "Trailing handshake bytes span KeyUpdate boundary")
        handle-key-update_ combined[cursor + 4]
        return

      if msg-type == HS-NEW-SESSION-TICKET and is-client_:
        if avail < 4:
          handshake-frag-buffer_ = combined[cursor..].copy
          return
        body-len := (combined[cursor + 1] << 16) | (combined[cursor + 2] << 8) | combined[cursor + 3]
        if body-len > MAX-NEW-SESSION-TICKET-SIZE:
          throw (TlsAlertException.fatal ALERT-DECODE-ERROR "NewSessionTicket exceeds maximum size $body-len")
        if avail < 4 + body-len:
          handshake-frag-buffer_ = combined[cursor..].copy
          return
        parsed := parse-new-session-ticket combined[cursor + 4 .. cursor + 4 + body-len]
        if parsed.lifetime-s > 0 and new-session-ticket-handler_ and resumption-master-secret_:
          psk := key-schedule_.derive-resumption-psk
              --resumption-master-secret=resumption-master-secret_
              --ticket-nonce=parsed.nonce
          new-session-ticket-handler_.call parsed suite_ psk
        cursor += 4 + body-len
        continue

      throw (TlsAlertException.fatal ALERT-UNEXPECTED-MESSAGE "Unexpected post-handshake message $msg-type")

  handle-key-update_ req/int -> none:
    if req != 0 and req != 1:
      throw (TlsAlertException.fatal ALERT-ILLEGAL-PARAMETER "Invalid KeyUpdate request_update value")

    next-read := key-schedule_.derive-next-application-secret read-secret_
    read-secret_.fill 0
    read-secret_ = next-read
    record-reader_.set-read-keys (TrafficKeys.from-secret suite_ read-secret_)

    if req == 1 and not write-closed_ and not closed_:
      write-mutex_.do:
        if not write-closed_ and not closed_:
          try:
            flush-corked-locked_
            ku := build-key-update --request-update=false
            write-encrypted-checked_ ku 0 ku.size --content-type=RECORD-TYPE-HANDSHAKE
            rotate-write-keys-locked_
          finally: | is-exception _ |
            if is-exception:
              critical-do --no-respect-deadline:
                close-resources_

  /** Deprecated. Use $(out).write. */
  write data/io.Data from/int=0 to/int=data.byte-size -> int:
    return try-write_ data from to

  try-write_ data/io.Data from/int to/int -> int:
    if closed_ or write-closed_: throw "CONNECTION_CLOSED"
    ensure-handshake_ --allow-empty-eof=false
    if to == from: return 0
    write-mutex_.do:
      if closed_ or write-closed_: throw "CONNECTION_CLOSED"
      try:
        if corked_:
          if not cork-buf_:
            cork-buf_ = ByteArray CORK-SIZE_
          pos := from
          while pos < to:
            space := CORK-SIZE_ - cork-len_
            take := min space (to - pos)
            data.write-to-byte-array cork-buf_ --at=cork-len_ pos (pos + take)
            cork-len_ += take
            pos += take
            if cork-len_ == CORK-SIZE_:
              write-encrypted-checked_ cork-buf_ 0 cork-len_
              cork-len_ = 0
          return to - from
        flush-corked-locked_
        return write-encrypted-checked_ data from to
      finally: | is-exception _ |
        if is-exception:
          critical-do --no-respect-deadline:
            close-resources_
    return 0

  flush-corked-locked_ -> none:
    if cork-len_ > 0 and cork-buf_:
      len := cork-len_
      cork-len_ = 0
      write-encrypted-checked_ cork-buf_ 0 len

  write-encrypted-checked_
      data/io.Data
      from/int
      to/int
      --content-type/int=RECORD-TYPE-APPLICATION-DATA -> int:
    if record-writer_.needs-key-update:
      ku := build-key-update --request-update=false
      record-writer_.write-encrypted ku --content-type=RECORD-TYPE-HANDSHAKE
      rotate-write-keys-locked_
    return record-writer_.write-encrypted data from to --content-type=content-type

  rotate-write-keys-locked_ -> none:
    next-write := key-schedule_.derive-next-application-secret write-secret_
    write-secret_.fill 0
    write-secret_ = next-write
    record-writer_.set-write-keys (TrafficKeys.from-secret suite_ write-secret_)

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
          flush-corked-locked_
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
            flush-corked-locked_
            record-writer_.write-alert ALERT-LEVEL-WARNING ALERT-CLOSE-NOTIFY
    finally:
      critical-do --no-respect-deadline:
        close-resources_

  send-fatal-alert_ description/int -> none:
    if closed_ or write-closed_ or not record-writer_: return
    catch:
      write-mutex_.do:
        if not closed_ and not write-closed_ and record-writer_:
          record-writer_.write-alert ALERT-LEVEL-FATAL description

  close-silent_ -> none:
    critical-do --no-respect-deadline:
      close-resources_

  close-resources_ -> none:
    remove-finalizer this
    closed_ = true
    write-closed_ = true
    corked_ = false
    cork-len_ = 0
    if cork-buf_:
      cork-buf_.fill 0
      cork-buf_ = null
    active-record_ = null
    if handshake-frag-buffer_:
      handshake-frag-buffer_.fill 0
      handshake-frag-buffer_ = null
    if record-writer_:
      record-writer_.close
      record-writer_ = null
    if record-reader_:
      if record-reader_.is-peer-closed: peer-closed-cleanly_ = true
      record-reader_.close
      record-reader_ = null
    if read-secret_:
      read-secret_.fill 0
      read-secret_ = null
    if write-secret_:
      write-secret_.fill 0
      write-secret_ = null
    if resumption-master-secret_:
      resumption-master-secret_.fill 0
      resumption-master-secret_ = null
    new-session-ticket-handler_ = null
    key-schedule_ = null
    catch: raw-socket_.close
    mark-reader-closed_
    mark-writer-closed_

  local-address -> net.SocketAddress:
    return raw-socket_.local-address

  peer-address -> net.SocketAddress:
    return raw-socket_.peer-address

  no-delay -> bool:
    return not corked_ and raw-socket_.no-delay

  no-delay= value/bool -> none:
    if not value:
      corked_ = true
      raw-socket_.no-delay = false
      return
    corked_ = false
    if handshake-completed_ and record-writer_ and record-writer_.is-encrypted and not write-closed_ and not closed_:
      write-mutex_.do:
        if not write-closed_ and not closed_:
          try:
            flush-corked-locked_
          finally: | is-exception _ |
            if is-exception:
              critical-do --no-respect-deadline:
                close-resources_
    raw-socket_.no-delay = true

  mtu -> int:
    return raw-socket_.mtu

  static combine-bytes_ a/ByteArray b/ByteArray -> ByteArray:
    out := ByteArray (a.size + b.size)
    out.replace 0 a
    out.replace a.size b
    return out
