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
import .constants
import .handshake-codec
import .key-schedule
import .record
import .tls12-client show Tls12CipherSuite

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
  /** The negotiated TLS 1.2 suite, or `null` for TLS 1.3 sessions. */
  tls12-suite/Tls12CipherSuite?

  constructor
      --.suite
      --.tls12-suite=null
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

When `no-delay = false` is set, writes are coalesced ("corked") up to 1024 bytes
  before encrypting a TLS record, preventing per-token HTTP header record
  fragmentation. Corked bytes are sent when the buffer fills, on `out.flush`
  (or $flush), when `no-delay` is set to `true`, or on close. Unlike Nagle's
  algorithm nothing flushes them on a timer, so call `out.flush` after the last
  write of a message.

`close`, `out.close` and fatal alerts are best effort: if the peer stopped
  reading, the `close_notify` or alert write is abandoned after
  $ALERT-WRITE-TIMEOUT and the TCP socket is closed anyway.

A read that is interrupted by a timeout or by canceling the task while it waits
  for data leaves the connection intact. If a part of a TLS record has already
  been received, or if the handshake or a write is interrupted, the connection
  is closed, since there is no way to continue.
*/
class Socket extends Object with io.CloseableInMixin implements tcp.Socket:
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
  tls12-suite_/Tls12CipherSuite? := null

  alpn-protocol_/string? := null
  server-name_/string? := null
  session-resumed_/bool := false

  active-record_/DecryptedRecord? := null
  handshake-frag-buffer_/ByteArray? := null

  // The `no-delay` value for the raw socket after the handshake. Only set during the handshake.
  no-delay-after-handshake_/bool? := null

  corked_/bool := false
  cork-buf_/ByteArray? := null
  cork-len_/int := 0

  out_/TlsWriter_? := null
  // Set while a task holds $write-mutex_, so the reader task can avoid blocking on it.
  write-busy_/bool := false
  // Set by the reader when the peer sent KeyUpdate(update_requested); the reply is
  // sent under $write-mutex_ before our next application data record.
  pending-key-update_/bool := false
  // Whether we asked the peer for new keys, and it hasn't switched to them yet.
  requested-key-update_/bool := false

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

  /**
  Negotiated cipher suite, or `null` before handshake completion.

  For TLS 1.2 connections this is the TLS 1.3 suite with the same AEAD and
    hash. Use $tls12-cipher-suite for the negotiated TLS 1.2 suite.
  */
  cipher-suite -> CipherSuite?:
    return suite_

  /** The negotiated TLS 1.2 cipher suite, or `null` for TLS 1.3 connections. */
  tls12-cipher-suite -> Tls12CipherSuite?:
    return tls12-suite_

  /**
  The negotiated protocol version ($TLS-VERSION-13 or $TLS-VERSION-12), or
    `null` before handshake completion.
  */
  protocol-version -> int?:
    if not suite_: return null
    return tls12-suite_ ? TLS-VERSION-12 : TLS-VERSION-13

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
  Writer for outgoing application data.

  Its `flush` sends any corked bytes (see the class documentation).
  */
  out -> io.CloseableWriter:
    if not out_: out_ = TlsWriter_ this
    return out_

  mark-writer-closed_ -> none:
    if out_: out_.mark-closed_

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

      no-delay-after-handshake_ = raw-socket_.no-delay
      catch: raw-socket_.no-delay = true
      session/HandshakeSession? := null
      try:
        res := handshake-runner_.call raw-socket_ allow-empty-eof
        if res: session = res as HandshakeSession
      finally: | is-exception _ |
        catch: raw-socket_.no-delay = no-delay-after-handshake_
        no-delay-after-handshake_ = null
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
      tls12-suite_ = session.tls12-suite
      handshake-completed_ = true
      if closed_:
        // Closed by another task. The handshake didn't notice, because it didn't
        // need the TCP socket anymore. Wipe the keys that were just installed.
        critical-do --no-respect-deadline:
          close-resources_
        throw "CONNECTION_CLOSED"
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
        interrupted := exc == DEADLINE-EXCEEDED-ERROR or exc == CANCELED-ERROR
        // Like for a TCP socket, giving up on waiting for data doesn't affect
        // the connection. In the middle of a record there is no way to resume.
        if not (interrupted and record-reader_ and record-reader_.is-resumable):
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

    if tls12-suite_:
      handle-tls12-post-handshake-bytes_ combined
      return

    cursor := 0
    while cursor < combined.size:
      avail := combined.size - cursor
      msg-type := combined[cursor]

      if msg-type == HS-KEY-UPDATE:
        if avail < 4:
          handshake-frag-buffer_ = combined[cursor..].copy
          return
        body-len := io.BIG-ENDIAN.uint24 combined (cursor + 1)
        if body-len != 1:
          throw (TlsAlertException.fatal ALERT-DECODE-ERROR "Invalid KeyUpdate length $body-len")
        if avail < 5:
          handshake-frag-buffer_ = combined[cursor..].copy
          return
        if cursor + 5 != combined.size:
          // RFC 8446 Section 5.1: nothing may follow a KeyUpdate in its record.
          throw (TlsAlertException.fatal ALERT-UNEXPECTED-MESSAGE "Trailing handshake bytes span KeyUpdate boundary")
        handle-key-update_ combined[cursor + 4]
        return

      if msg-type == HS-NEW-SESSION-TICKET and is-client_:
        if avail < 4:
          handshake-frag-buffer_ = combined[cursor..].copy
          return
        body-len := io.BIG-ENDIAN.uint24 combined (cursor + 1)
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
        // The first message was already counted with the record.
        if cursor < combined.size: record-reader_.note-control-record
        continue

      throw (TlsAlertException.fatal ALERT-UNEXPECTED-MESSAGE "Unexpected post-handshake message $msg-type")

  /**
  Handles TLS 1.2 handshake messages after the handshake.

  The only legal one for a client is `HelloRequest`, which we ignore since we
    don't renegotiate (RFC 5246 Section 7.4.1.1).
  */
  handle-tls12-post-handshake-bytes_ data/ByteArray -> none:
    cursor := 0
    while cursor < data.size:
      if data[cursor] != HS-HELLO-REQUEST or not is-client_:
        throw (TlsAlertException.fatal ALERT-UNEXPECTED-MESSAGE "Unexpected post-handshake message $data[cursor]")
      if data.size - cursor < 4:
        handshake-frag-buffer_ = data[cursor..].copy
        return
      if (io.BIG-ENDIAN.uint24 data (cursor + 1)) != 0:
        throw (TlsAlertException.fatal ALERT-DECODE-ERROR "Invalid HelloRequest length")
      cursor += 4

  handle-key-update_ req/int -> none:
    if req != 0 and req != 1:
      throw (TlsAlertException.fatal ALERT-ILLEGAL-PARAMETER "Invalid KeyUpdate request_update value")

    next-read := key-schedule_.derive-next-application-secret read-secret_
    read-secret_.fill 0
    read-secret_ = next-read
    requested-key-update_ = false
    record-reader_.set-read-keys (TrafficKeys.from-secret suite_ read-secret_)

    if req == 1 and not write-closed_ and not closed_:
      // RFC 8446 Section 4.6.3: reply before our next application data. The
      // reader task never takes the write mutex, so a stalled writer cannot
      // freeze the receive path.
      pending-key-update_ = true

  /** Deprecated. Use $(out).write. */
  write data/io.Data from/int=0 to/int=data.byte-size -> int:
    return try-write_ data from to

  try-write_ data/io.Data from/int to/int -> int:
    if closed_ or write-closed_: throw "CONNECTION_CLOSED"
    ensure-handshake_ --allow-empty-eof=false
    if eof-before-handshake_ or closed_ or write-closed_: throw "CONNECTION_CLOSED"
    if to == from: return 0
    with-write-lock_:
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
    unreachable

  /**
  Sends any bytes buffered while corked (`no-delay = false`) as a TLS record.

  Called by `out.flush`. Does nothing before the handshake or when nothing is buffered.
  */
  flush -> none:
    if closed_ or write-closed_ or not handshake-completed_ or cork-len_ == 0: return
    with-write-lock_:
      if closed_ or write-closed_ or not record-writer_: return
      try:
        flush-corked-locked_
      finally: | is-exception _ |
        if is-exception:
          critical-do --no-respect-deadline:
            close-resources_

  with-write-lock_ [block]:
    write-mutex_.do:
      write-busy_ = true
      try:
        return block.call
      finally:
        write-busy_ = false
    unreachable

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
    // A connection that only receives data doesn't get here. It continues with the old
    // keys, since the reader task must not block on a write.
    request-update := record-reader_.needs-key-update and not requested-key-update_
    if record-writer_.needs-key-update
        or ((pending-key-update_ or request-update) and content-type == RECORD-TYPE-APPLICATION-DATA):
      // Our own KeyUpdate also answers a pending peer request.
      pending-key-update_ = false
      if request-update: requested-key-update_ = true
      ku := build-key-update --request-update=request-update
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
    if handshake-completed_ and record-writer_ and record-writer_.is-encrypted and not closed_:
      send-close-notify_
    write-closed_ = true
    catch: raw-socket_.out.close

  close -> none:
    if closed_: return
    try:
      if handshake-completed_ and record-writer_ and record-writer_.is-encrypted and not write-closed_:
        send-close-notify_
    finally:
      closed_ = true
      write-closed_ = true
      critical-do --no-respect-deadline:
        close-resources_

  /**
  Flushes corked bytes and sends `close_notify`, giving up after
    $ALERT-WRITE-TIMEOUT (including the wait for a writer that is blocked
    because the peer stopped reading).
  */
  send-close-notify_ -> none:
    catch:
      with-timeout ALERT-WRITE-TIMEOUT:
        with-write-lock_:
          if not write-closed_ and not closed_ and record-writer_:
            write-closed_ = true
            flush-corked-locked_
            record-writer_.write-alert ALERT-LEVEL-WARNING ALERT-CLOSE-NOTIFY
    write-closed_ = true

  /**
  Sends a fatal alert from the reader task. Skipped when another task holds the
    write lock (the connection is torn down right after anyway), so the reader
    never waits for a blocked writer; the write itself is bounded by
    $ALERT-WRITE-TIMEOUT.
  */
  send-fatal-alert_ description/int -> none:
    if closed_ or write-closed_ or not record-writer_ or write-busy_: return
    catch:
      with-timeout ALERT-WRITE-TIMEOUT:
        with-write-lock_:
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
    pending-key-update_ = false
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
    if corked_: return false
    if no-delay-after-handshake_ != null: return no-delay-after-handshake_
    return raw-socket_.no-delay

  no-delay= value/bool -> none:
    if no-delay-after-handshake_ != null:
      // Nothing is corked yet, and the handshake itself wants its messages sent immediately.
      no-delay-after-handshake_ = value
      corked_ = not value
      return
    if not value:
      corked_ = true
      raw-socket_.no-delay = false
      return
    corked_ = false
    if handshake-completed_ and record-writer_ and record-writer_.is-encrypted and not write-closed_ and not closed_:
      with-write-lock_:
        if not write-closed_ and not closed_ and record-writer_:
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


/** `out` writer of a TLS $Socket whose $flush sends corked bytes. */
class TlsWriter_ extends io.CloseableWriter:
  socket_/Socket

  constructor .socket_:

  try-write_ data/io.Data from/int to/int -> int:
    return socket_.try-write_ data from to

  flush -> none:
    socket_.flush

  close_ -> none:
    socket_.close-writer_
