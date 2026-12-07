// Copyright (C) 2026 close2.
// Use of this source code is governed by an MIT-style license that can be
// found in the LICENSE file.

/**
Compares $a and $b in constant time with respect to their contents.

Returns `false` immediately if the lengths differ.
*/
constant-time-equals a/ByteArray b/ByteArray -> bool:
  if a.size != b.size: return false
  diff := 0
  a.size.repeat:
    diff |= a[it] ^ b[it]
  return diff == 0
