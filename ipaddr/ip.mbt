// Copyright 2026 MoonBit Hackathon contributor
// Licensed under the Apache License, Version 2.0.

///|
/// A 128-bit unsigned integer stored as two 64-bit halves. IPv6 addresses
/// and CIDR boundaries use this type; IPv4 uses only the low 32 bits of `lo`.
pub struct U128 {
  hi : UInt64
  lo : UInt64
}

///|
pub fn U128::new(hi : UInt64, lo : UInt64) -> U128 {
  { hi, lo, }
}

///|
pub fn U128::zero() -> U128 {
  { hi: 0, lo: 0, }
}

///|
pub fn U128::max() -> U128 {
  { hi: 0xFFFFFFFFFFFFFFFF, lo: 0xFFFFFFFFFFFFFFFF, }
}

///|
pub fn u128_cmp(a : U128, b : U128) -> Int32 {
  if a.hi < b.hi {
    -1
  } else if a.hi > b.hi {
    1
  } else if a.lo < b.lo {
    -1
  } else if a.lo > b.lo {
    1
  } else {
    0
  }
}

///|
pub fn u128_eq(a : U128, b : U128) -> Bool {
  a.hi == b.hi && a.lo == b.lo
}

///|
/// `U128` is a value type, so equality, ordering and hashing are the
/// structural ones. Implementing the core traits (rather than only exporting
/// `u128_cmp` / `u128_eq`) lets a downstream package put addresses in a
/// `Map`/`Set`, sort them, and compare them with `==` and `<` directly.
pub impl Eq for U128 with fn equal(self, other) {
  self.hi == other.hi && self.lo == other.lo
}

///|
pub impl Compare for U128 with fn compare(self, other) {
  u128_cmp(self, other)
}

///|
pub impl Hash for U128 with fn hash(self) {
  self.hi.hash() * 31 + self.lo.hash()
}

///|
pub impl Hash for U128 with fn hash_combine(self, hasher) {
  hasher.combine_uint64(self.hi)
  hasher.combine_uint64(self.lo)
}

///|
/// Rendered as 32 lowercase hex digits, matching `u128_to_hex`.
pub impl Show for U128 with fn output(self, logger) {
  logger.write_string(u128_to_hex(self))
}

///|
pub fn u128_add_one(a : U128) -> U128 {
  if a.lo == 0xFFFFFFFFFFFFFFFF {
    { hi: a.hi + 1, lo: 0, }
  } else {
    { hi: a.hi, lo: a.lo + 1, }
  }
}

///|

///|
/// 128-bit addition with carry.
pub fn u128_add(a : U128, b : U128) -> U128 {
  let lo = a.lo + b.lo
  let carry : UInt64 = if lo < a.lo { 1 } else { 0 }
  { hi: a.hi + b.hi + carry, lo, }
}

///|
/// Predecessor, or None at zero.
pub fn u128_pred(a : U128) -> U128? {
  if u128_eq(a, U128::zero()) {
    None
  } else {
    Some(u128_sub_one(a))
  }
}

///|
/// Successor, or None at the maximum value.
pub fn u128_succ(a : U128) -> U128? {
  if u128_eq(a, U128::max()) {
    None
  } else {
    Some(u128_add_one(a))
  }
}

///|
pub fn u128_sub_one(a : U128) -> U128 {
  if a.lo == 0 {
    { hi: a.hi - 1, lo: 0xFFFFFFFFFFFFFFFF, }
  } else {
    { hi: a.hi, lo: a.lo - 1, }
  }
}

///|
pub fn u128_and(a : U128, b : U128) -> U128 {
  { hi: a.hi & b.hi, lo: a.lo & b.lo, }
}

///|
pub fn u128_or(a : U128, b : U128) -> U128 {
  { hi: a.hi | b.hi, lo: a.lo | b.lo, }
}

///|
pub fn u128_not(a : U128) -> U128 {
  { hi: a.hi ^ 0xFFFFFFFFFFFFFFFF, lo: a.lo ^ 0xFFFFFFFFFFFFFFFF, }
}

///|
/// Logical left shift by 0..127. Shift amounts outside that range are
/// clamped: non-positive amounts are identity, 128 and beyond yield zero.
/// MoonBit's dynamic shift is modulo the word width, so shifting a UInt64
/// by exactly 64 would silently become a no-op; the branches below avoid it.
pub fn u128_shl(a : U128, n : Int32) -> U128 {
  if n <= 0 {
    a
  } else if n >= 128 {
    U128::zero()
  } else if n < 64 {
    { hi: (a.hi << n) | (a.lo >> (64 - n)), lo: a.lo << n, }
  } else if n == 64 {
    { hi: a.lo, lo: 0, }
  } else {
    { hi: a.lo << (n - 64), lo: 0, }
  }
}

///|
/// Logical right shift by 0..127, clamped the same way as `u128_shl`.
pub fn u128_shr(a : U128, n : Int32) -> U128 {
  if n <= 0 {
    a
  } else if n >= 128 {
    U128::zero()
  } else if n < 64 {
    { hi: a.hi >> n, lo: (a.lo >> n) | (a.hi << (64 - n)), }
  } else if n == 64 {
    { hi: 0, lo: a.hi, }
  } else {
    { hi: 0, lo: a.hi >> (n - 64), }
  }
}

///|
/// Prefix mask: `prefix` leading ones followed by zeroes.
pub fn u128_prefix_mask(prefix : Int32) -> U128 {
  if prefix <= 0 {
    U128::zero()
  } else if prefix >= 128 {
    U128::max()
  } else {
    u128_shl(U128::max(), 128 - prefix)
  }
}

///|
fn hex_digit(n : UInt64) -> Char {
  let digits : Array[Char] = [
    '0', '1', '2', '3', '4', '5', '6', '7', '8', '9', 'a', 'b', 'c', 'd', 'e', 'f',
  ]
  digits[n.to_int()]
}

///|
fn u64_to_hex_fixed(v : UInt64) -> String {
  let mut out = ""
  for i = 0; i < 16; i = i + 1 {
    let shift = (15 - i) * 4
    out = out + hex_digit((v >> shift) & 15).to_string()
  }
  out
}

///|
pub fn u128_to_hex(a : U128) -> String {
  u64_to_hex_fixed(a.hi) + u64_to_hex_fixed(a.lo)
}

///|
/// IP address family.
///
/// Declared `pub(all)` so a downstream package can name `V4` / `V6` directly
/// when calling `network_complement` or matching on a result, instead of
/// having to route through `parse_ip_version`.
pub(all) enum IPVersion {
  V4
  V6
}

///|
pub impl Eq for IPVersion with fn equal(self, other) {
  match (self, other) {
    (V4, V4) => true
    (V6, V6) => true
    _ => false
  }
}

///|
/// V4 sorts before V6, matching `ip_cmp`.
pub impl Compare for IPVersion with fn compare(self, other) {
  match (self, other) {
    (V4, V4) => 0
    (V6, V6) => 0
    (V4, V6) => -1
    (V6, V4) => 1
  }
}

///|
pub impl Hash for IPVersion with fn hash(self) {
  match self {
    V4 => 0
    V6 => 1
  }
}

///|
pub impl Hash for IPVersion with fn hash_combine(self, hasher) {
  hasher.combine_int(
    match self {
      V4 => 0
      V6 => 1
    },
  )
}

///|
pub impl Show for IPVersion with fn output(self, logger) {
  logger.write_string(
    match self {
      V4 => "v4"
      V6 => "v6"
    },
  )
}

///|
/// An IP address in a uniform 128-bit representation. IPv4 carries `hi = 0`
/// and the dotted-quad value in the low 32 bits of `lo`; the `version` field
/// keeps the families distinct (IPv4 never equals an IPv4-mapped IPv6).
pub struct IPAddr {
  version : IPVersion
  value : U128
}

///|
pub impl Eq for IPAddr with fn equal(self, other) {
  ip_eq(self, other)
}

///|
pub impl Compare for IPAddr with fn compare(self, other) {
  ip_cmp(self, other)
}

///|
pub impl Hash for IPAddr with fn hash(self) {
  Hash::hash(self.version) * 31 + Hash::hash(self.value)
}

///|
pub impl Hash for IPAddr with fn hash_combine(self, hasher) {
  Hash::hash_combine(self.version, hasher)
  Hash::hash_combine(self.value, hasher)
}

///|
/// Canonical text form (`ip_to_string`).
pub impl Show for IPAddr with fn output(self, logger) {
  logger.write_string(ip_to_string(self))
}

///|
pub fn IPAddr::new(version : IPVersion, value : U128) -> IPAddr {
  { version, value, }
}

///|
/// Parse a family tag accepted by the CLI (`v4`/`4` or `v6`/`6`).
pub fn parse_ip_version(text : String) -> Result[IPVersion, String] {
  match text {
    "v4" | "4" => Ok(V4)
    "v6" | "6" => Ok(V6)
    _ => Err("version must be v4 or v6")
  }
}

///|
/// An IPv4-mapped IPv6 address has 80 zero bits followed by `ffff`.
pub fn u128_is_ipv4_mapped(value : U128) -> Bool {
  value.hi == 0 && value.lo >> 32 == 0xFFFF
}

///|
pub fn ip_is_ipv4_mapped(addr : IPAddr) -> Bool {
  match addr.version {
    V4 => false
    V6 => u128_is_ipv4_mapped(addr.value)
  }
}

///|
fn cmp_int(a : Int32, b : Int32) -> Int32 {
  if a < b {
    -1
  } else if a > b {
    1
  } else {
    0
  }
}

///|
/// Compare two addresses. Family is the primary key (V4 < V6), then value.
pub fn ip_cmp(a : IPAddr, b : IPAddr) -> Int32 {
  let va = match a.version {
    V4 => 0
    V6 => 1
  }
  let vb = match b.version {
    V4 => 0
    V6 => 1
  }
  let c = cmp_int(va, vb)
  if c != 0 {
    c
  } else {
    u128_cmp(a.value, b.value)
  }
}

///|
pub fn ip_eq(a : IPAddr, b : IPAddr) -> Bool {
  ip_cmp(a, b) == 0
}

///|
fn is_digit(ch : Char) -> Bool {
  ch >= '0' && ch <= '9'
}

///|
fn is_hex(ch : Char) -> Bool {
  is_digit(ch) || (ch >= 'a' && ch <= 'f') || (ch >= 'A' && ch <= 'F')
}

///|
fn hex_val(ch : Char) -> Int32 {
  if ch >= '0' && ch <= '9' {
    ch.to_int() - '0'.to_int()
  } else if ch >= 'a' && ch <= 'f' {
    ch.to_int() - 'a'.to_int() + 10
  } else {
    ch.to_int() - 'A'.to_int() + 10
  }
}

///|
/// Strict decimal octet: 1-3 digits, <= 255, no leading zero (Python rule).
fn parse_octet(view : StringView) -> Result[Int32, String] {
  let text = view.to_owned()
  if text.length() < 1 || text.length() > 3 {
    return Err("octet must have 1 to 3 digits")
  }
  let first = Int32::unsafe_to_char(text[0].to_int())
  if !is_digit(first) {
    return Err("octet contains a non-digit")
  }
  if first == '0' && text.length() > 1 {
    return Err("octet has a leading zero")
  }
  let mut value = 0
  for i = 0; i < text.length(); i = i + 1 {
    let ch = Int32::unsafe_to_char(text[i].to_int())
    if !is_digit(ch) {
      return Err("octet contains a non-digit")
    }
    value = value * 10 + (ch.to_int() - '0'.to_int())
  }
  if value > 255 {
    Err("octet exceeds 255")
  } else {
    Ok(value)
  }
}

///|
/// Parse a dotted-quad IPv4 address.
pub fn parse_ipv4(text : String) -> Result[IPAddr, String] {
  let parts = text.split(".").collect()
  if parts.length() != 4 {
    return Err("IPv4 address must have 4 octets")
  }
  let mut value : UInt64 = 0
  for part in parts {
    match parse_octet(part) {
      Err(e) => return Err(e)
      Ok(n) => value = (value << 8) | n.to_uint64()
    }
  }
  Ok(IPAddr::new(V4, U128::new(0, value)))
}

///|
fn parse_hex_group(view : StringView) -> Result[Int32, String] {
  let text = view.to_owned()
  if text.length() < 1 || text.length() > 4 {
    return Err("IPv6 group must have 1 to 4 hex digits")
  }
  let mut value = 0
  for i = 0; i < text.length(); i = i + 1 {
    let ch = Int32::unsafe_to_char(text[i].to_int())
    if !is_hex(ch) {
      return Err("IPv6 group contains a non-hex character")
    }
    value = value * 16 + hex_val(ch)
  }
  Ok(value)
}

///|
/// Split a StringView on a single separator, preserving empty fields.
/// An empty view yields an empty array (no fields).
fn split_view(text : String, separator : Char) -> Array[String] {
  let out : Array[String] = []
  if text.length() == 0 {
    return out
  }
  let mut current = ""
  for i = 0; i < text.length(); i = i + 1 {
    let ch = Int32::unsafe_to_char(text[i].to_int())
    if ch == separator {
      out.push(current)
      current = ""
    } else {
      current = current + ch.to_string()
    }
  }
  out.push(current)
  out
}

///|
fn count_double_colon(text : String) -> Int32 {
  let mut count = 0
  let mut i = 0
  while i + 1 < text.length() {
    let a = Int32::unsafe_to_char(text[i].to_int())
    let b = Int32::unsafe_to_char(text[i + 1].to_int())
    if a == ':' && b == ':' {
      count = count + 1
      i = i + 2
    } else {
      i = i + 1
    }
  }
  count
}

///|
fn find_double_colon(text : String) -> Int32 {
  let mut i = 0
  while i + 1 < text.length() {
    let a = Int32::unsafe_to_char(text[i].to_int())
    let b = Int32::unsafe_to_char(text[i + 1].to_int())
    if a == ':' && b == ':' {
      return i
    }
    i = i + 1
  }
  -1
}

///|
/// Encode up to eight 16-bit groups into a 128-bit value.
fn groups_to_u128(groups : Array[Int32]) -> U128 {
  let mut hi : UInt64 = 0
  for i = 0; i < 4; i = i + 1 {
    hi = (hi << 16) | groups[i].to_uint64()
  }
  let mut lo : UInt64 = 0
  for i = 4; i < 8; i = i + 1 {
    lo = (lo << 16) | groups[i].to_uint64()
  }
  U128::new(hi, lo)
}

///|
/// Parse a dotted quad embedded in IPv6; it occupies two 16-bit groups.
fn parse_embedded_v4(text : String) -> Result[(Int32, Int32), String] {
  match parse_ipv4(text) {
    Err(e) => Err(e)
    Ok(addr) => {
      let lo = addr.value.lo
      Ok(((lo >> 16).to_int(), (lo & 0xFFFF).to_int()))
    }
  }
}

///|
/// Parse one side of a `::`-separated IPv6 literal, appending groups to `out`.
/// Returns the number of 16-bit groups appended.
fn parse_side(
  view : String,
  out : Array[Int32],
  allow_last_embedded : Bool,
) -> Result[Int32, String] {
  let fields = split_view(view, ':')
  let mut group_count = 0
  for idx = 0; idx < fields.length(); idx = idx + 1 {
    let raw = fields[idx]
    if raw.contains(".") {
      if !allow_last_embedded || idx != fields.length() - 1 {
        return Err("embedded IPv4 must be the last group")
      }
      match parse_embedded_v4(raw) {
        Err(e) => return Err(e)
        Ok((g1, g2)) => {
          out.push(g1)
          out.push(g2)
          group_count = group_count + 2
        }
      }
    } else {
      match parse_hex_group(raw) {
        Err(e) => return Err(e)
        Ok(g) => {
          out.push(g)
          group_count = group_count + 1
        }
      }
    }
  }
  Ok(group_count)
}

///|
/// Parse an IPv6 literal, including `::` compression and trailing IPv4.
pub fn parse_ipv6(text : String) -> Result[IPAddr, String] {
  if text.length() == 0 {
    return Err("empty IPv6 address")
  }
  if count_double_colon(text) > 1 {
    return Err("IPv6 address contains more than one ::")
  }
  let pos = find_double_colon(text)
  let groups : Array[Int32] = []
  if pos >= 0 {
    let left_view = text[:pos].to_owned()
    let right_view = text[pos + 2:].to_owned()
    // Left side cannot carry an embedded IPv4 (it is not the final group).
    let lresult = parse_side(left_view, groups, false)
    let lc = match lresult {
      Err(e) => return Err(e)
      Ok(n) => n
    }
    let rresult = parse_side(right_view, groups, true)
    let rc = match rresult {
      Err(e) => return Err(e)
      Ok(n) => n
    }
    let explicit = lc + rc
    if explicit >= 8 {
      return Err(":: must compress at least one group")
    }
    let zeros = 8 - explicit
    let final_groups : Array[Int32] = []
    for i = 0; i < lc; i = i + 1 {
      final_groups.push(groups[i])
    }
    for k = 0; k < zeros; k = k + 1 {
      final_groups.push(0)
    }
    for i = lc; i < explicit; i = i + 1 {
      final_groups.push(groups[i])
    }
    Ok(IPAddr::new(V6, groups_to_u128(final_groups)))
  } else {
    let result = parse_side(text, groups, true)
    let count = match result {
      Err(e) => return Err(e)
      Ok(n) => n
    }
    if count != 8 {
      return Err(
        "IPv6 address must have exactly 8 groups (or 6 groups plus embedded IPv4)",
      )
    }
    Ok(IPAddr::new(V6, groups_to_u128(groups)))
  }
}

///|
/// Parse an IP address, dispatching on the presence of `:`.
pub fn parse_ip(text : String) -> Result[IPAddr, String] {
  if text.contains(":") {
    parse_ipv6(text)
  } else {
    parse_ipv4(text)
  }
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

///|
fn parse_ok(text : String) -> IPAddr {
  match parse_ip(text) {
    Ok(v) => v
    Err(_) => panic()
  }
}

///|
fn parse_err(text : String) -> Bool {
  match parse_ip(text) {
    Ok(_) => false
    Err(_) => true
  }
}

///|
test "IPv4 strict parsing" {
  inspect(parse_ok("0.0.0.0").value.lo.to_string(), content="0")
  inspect(
    parse_ok("255.255.255.255").value.lo.to_string(),
    content="4294967295",
  )
  inspect(parse_ok("192.168.1.1").value.lo.to_string(), content="3232235777")
  inspect(parse_err("1.2.3.04"), content="true")
  inspect(parse_err("01.2.3.4"), content="true")
  inspect(parse_err("1.2.3"), content="true")
  inspect(parse_err("1.2.3.4.5"), content="true")
  inspect(parse_err("256.0.0.1"), content="true")
  inspect(parse_err("1.2.3.-1"), content="true")
}

///|
test "IPv6 parsing matches Python ipaddress" {
  let cases = [
    ("::", "00000000000000000000000000000000"),
    ("::1", "00000000000000000000000000000001"),
    ("1::", "00010000000000000000000000000000"),
    ("1:2:3:4:5:6:7:8", "00010002000300040005000600070008"),
    (
      "0001:0002:0003:0004:0005:0006:0007:0008", "00010002000300040005000600070008",
    ),
    ("::ffff:192.0.2.1", "00000000000000000000ffffc0000201"),
    ("::ffff:c000:201", "00000000000000000000ffffc0000201"),
    ("::192.0.2.1", "000000000000000000000000c0000201"),
    ("1:2:3:4:5:6:192.0.2.1", "000100020003000400050006c0000201"),
    ("2001:db8::1", "20010db8000000000000000000000001"),
  ]
  for (text, expected) in cases {
    inspect(u128_to_hex(parse_ok(text).value), content=expected)
  }
}

///|
test "IPv6 malformed inputs are rejected" {
  let bad = [
    "1:2:3:4:5:6:7", "1:2:3:4:5:6:7:8::", "1:2:3:4:5:6:7::8", "1::2::3", "12345::",
    "gggg::", "1:2:3:4:5:6:7:00000", "::ffff:192.0.2.1:9", "1:2:3:4:5:6:7:192.0.2.1",
  ]
  for text in bad {
    inspect(parse_err(text), content="true")
  }
}

///|
test "families are distinct" {
  inspect(
    ip_eq(parse_ok("1.2.3.4"), parse_ok("::ffff:1.2.3.4")),
    content="false",
  )
  inspect(ip_cmp(parse_ok("1.2.3.4"), parse_ok("::1")) < 0, content="true")
}

///|
/// Render an IPv4 address in dotted-quad form.
pub fn ipv4_text(value : U128) -> String {
  let v = value.lo
  "\{((v >> 24) & 255).to_int()}.\{((v >> 16) & 255).to_int()}.\{((v >> 8) & 255).to_int()}.\{(v & 255).to_int()}"
}

///|
/// Render an IPv6 group in canonical lowercase hex (no leading zeroes).
fn group_hex(value : Int32) -> String {
  let mut out = ""
  let v = value
  if v == 0 {
    return "0"
  }
  let mut n = v
  while n > 0 {
    let d = n % 16
    out = "\{hex_digit(d.to_uint64()).to_string()}\{out}"
    n = n / 16
  }
  out
}

///|
/// Render an IPv6 address using RFC 5952 canonical form: longest run of
/// zero groups (length >= 2) is replaced by `::`, lowercase hex. An
/// IPv4-mapped address uses mixed notation (`::ffff:192.0.2.1`), matching
/// CPython `ipaddress` and RFC 4291 section 2.5.5.2.
pub fn ipv6_text(value : U128) -> String {
  if u128_is_ipv4_mapped(value) {
    return "::ffff:" + ipv4_text(U128::new(0, value.lo & 0xFFFFFFFF))
  }
  let groups : Array[Int32] = []
  for i = 0; i < 8; i = i + 1 {
    let shift = (7 - i) * 16
    groups.push(
      u128_and(u128_shr(value, shift), U128::new(0, 0xFFFF)).lo.to_int(),
    )
  }
  // Find the longest zero run.
  let mut best_start = -1
  let mut best_len = 0
  let mut i = 0
  while i < 8 {
    if groups[i] == 0 {
      let start = i
      while i < 8 && groups[i] == 0 {
        i = i + 1
      }
      let len = i - start
      if len > best_len {
        best_start = start
        best_len = len
      }
    } else {
      i = i + 1
    }
  }
  if best_len < 2 {
    best_start = -1
  }
  // Build the left and right sides of the compressed form separately.
  let left : Array[String] = []
  let right : Array[String] = []
  if best_start >= 0 {
    for j = 0; j < best_start; j = j + 1 {
      left.push(group_hex(groups[j]))
    }
    for j = best_start + best_len; j < 8; j = j + 1 {
      right.push(group_hex(groups[j]))
    }
  } else {
    for j = 0; j < 8; j = j + 1 {
      left.push(group_hex(groups[j]))
    }
  }
  let mut out = ""
  for j = 0; j < left.length(); j = j + 1 {
    if j > 0 {
      out = out + ":"
    }
    out = out + left[j]
  }
  if best_start >= 0 {
    out = out + "::"
  }
  for j = 0; j < right.length(); j = j + 1 {
    if j > 0 {
      out = out + ":"
    }
    out = out + right[j]
  }
  out
}

///|
/// Render an address in canonical form.
pub fn ip_to_string(addr : IPAddr) -> String {
  match addr.version {
    V4 => ipv4_text(addr.value)
    V6 => ipv6_text(addr.value)
  }
}

///|
test "IPv6 canonical rendering matches RFC 5952" {
  let cases = [
    ("::", "::"),
    ("::1", "::1"),
    ("2001:db8::1", "2001:db8::1"),
    ("1:0:0:2:0:0:3:4", "1::2:0:0:3:4"),
    ("1:0:0:2:0:0:0:4", "1:0:0:2::4"),
    ("0:0:1:0:0:0:0:1", "0:0:1::1"),
    ("::ffff:192.0.2.1", "::ffff:192.0.2.1"),
    ("0:0:0:0:0:ffff:c000:201", "::ffff:192.0.2.1"),
    ("::ffff:0.0.0.0", "::ffff:0.0.0.0"),
    ("::ffff:255.255.255.255", "::ffff:255.255.255.255"),
    ("::192.0.2.1", "::c000:201"),
  ]
  for (text, expected) in cases {
    inspect(ip_to_string(parse_ok(text)), content=expected)
  }
}

///|
test "IPv4-mapped detection and shift clamping" {
  inspect(ip_is_ipv4_mapped(parse_ok("::ffff:192.0.2.1")), content="true")
  inspect(ip_is_ipv4_mapped(parse_ok("::ffff:0:192.0.2.1")), content="false")
  inspect(ip_is_ipv4_mapped(parse_ok("192.0.2.1")), content="false")
  inspect(
    u128_to_hex(u128_shl(U128::new(0, 1), 128)),
    content="00000000000000000000000000000000",
  )
  inspect(
    u128_to_hex(u128_shl(U128::new(0, 1), -1)),
    content="00000000000000000000000000000001",
  )
  inspect(
    u128_to_hex(u128_shr(U128::max(), 128)),
    content="00000000000000000000000000000000",
  )
  inspect(
    u128_to_hex(u128_shr(U128::max(), -1)),
    content="ffffffffffffffffffffffffffffffff",
  )
}

///|
test "IPv4 canonical rendering" {
  inspect(ip_to_string(parse_ok("0.0.0.0")), content="0.0.0.0")
  inspect(ip_to_string(parse_ok("192.168.1.1")), content="192.168.1.1")
  inspect(ip_to_string(parse_ok("255.255.255.255")), content="255.255.255.255")
}

///|
/// The core types implement `Eq` / `Compare` / `Hash` / `Show` so a downstream
/// package can use `==`, `sort`, and `Map`/`Set` keys directly instead of
/// going through `u128_cmp` / `ip_eq`. `IPVersion` is `pub(all)` so callers can
/// name `V4` / `V6` when calling `network_complement`.
test "core types implement the standard traits" {
  let a = parse_ok("10.1.2.3")
  let b = parse_ok("10.1.2.3")
  inspect(a == b, content="true")
  inspect(a == parse_ok("10.1.2.4"), content="false")
  inspect(Compare::compare(a, b), content="0")
  inspect(Compare::compare(a, parse_ok("10.1.2.4")) < 0, content="true")
  inspect(Show::to_string(a), content="10.1.2.3")
  // V4 sorts before V6, matching ip_cmp.
  inspect(
    Compare::compare(parse_ok("255.255.255.255"), parse_ok("::")) < 0,
    content="true",
  )
  // Families stay distinct under Eq.
  inspect(parse_ok("1.2.3.4") == parse_ok("::ffff:1.2.3.4"), content="false")
  // Hash agrees with Eq, so addresses work as Map keys.
  let m : Map[IPAddr, Int32] = Map([])
  m[a] = 7
  inspect(m.get(b) == Some(7), content="true")
  inspect(m.get(parse_ok("10.1.2.4")) == None, content="true")
  // U128 and IPVersion traits.
  inspect(U128::new(0, 1) == U128::new(0, 1), content="true")
  inspect(
    Compare::compare(U128::new(0, 1), U128::new(1, 0)) < 0,
    content="true",
  )
  inspect(
    Show::to_string(U128::new(0, 255)),
    content="000000000000000000000000000000ff",
  )
  inspect(V4 == V4, content="true")
  inspect(V4 == V6, content="false")
  inspect(Show::to_string(V6), content="v6")
  // Sorting a mixed array uses the family-then-value order.
  let arr = [parse_ok("::1"), parse_ok("10.0.0.1")]
  arr.sort()
  inspect(Show::to_string(arr[0]), content="10.0.0.1")
}
