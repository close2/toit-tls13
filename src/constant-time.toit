// Copyright (C) 2026 close2.
// Use of this source code is governed by an MIT-style license that can be
// found in the LICENSE file.

import crypto.compare

/**
Compares $a and $b in constant time with respect to their contents.

Returns `false` immediately if the lengths differ.
*/
constant-time-equals a/ByteArray b/ByteArray -> bool:
  return compare.constant-time-equals a b
