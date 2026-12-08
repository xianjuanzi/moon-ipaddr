// Copyright 2026 MoonBit Hackathon contributor
// Licensed under the Apache License, Version 2.0.

///|
/// A CIDR network. `prefix` is the literal prefix length (0..32 for V4,
/// 0..128 for V6); `start`/`end` are the inclusive address bounds in the
/// uniform 128-bit representation. For IPv4 the padding is applied so that
/// `end - start` uses the same code path as IPv6.
pub struct Network {
  version : IPVersion
  prefix : Int32
  start : U128
  end : U128
}

///|
/// Two networks are equal when they cover the same addresses of the same
/// family. `prefix` is deliberately not part of the comparison: a canonical
/// set is identified by its address range, and comparing ranges keeps `Eq`
/// consistent with the set algebra (which re-splits ranges into minimal
/// blocks and may therefore change `prefix`).
pub impl Eq for Network with fn equal(self, other) {
  self.version == other.version &&
  self.start == other.start &&
  self.end == other.end
}

///|
pub impl Compare for Network with fn compare(self, other) {
  let c = Compare::compare(self.version, other.version)
  if c != 0 {
    c
  } else {
    let s = Compare::compare(self.start, other.start)
    if s != 0 {
      s
    } else {
      Compare::compare(self.end, other.end)
    }
  }
}

///|
pub impl Hash for Network with fn hash(self) {
  Hash::hash(self.version) * 31 +
  Hash::hash(self.start) * 17 +
  Hash::hash(self.end)
}

///|
pub impl Hash for Network with fn hash_combine(self, hasher) {
  Hash::hash_combine(self.version, hasher)
  Hash::hash_combine(self.start, hasher)
  Hash::hash_combine(self.end, hasher)
}

///|
/// Canonical `address/prefix` form (`network_to_string`).
pub impl Show for Network with fn output(self, logger) {
  logger.write_string(network_to_string(self))
}

///|
pub fn Network::new(
  version : IPVersion,
  prefix : Int32,
  start : U128,
  end : U128,
) -> Network {
  { version, prefix, start, end, }
}

///|
fn ip_width(v : IPVersion) -> Int32 {
  match v {
    V4 => 32
    V6 => 128
  }
}

///|
fn same_version(a : IPVersion, b : IPVersion) -> Bool {
  match (a, b) {
    (V4, V4) => true
    (V6, V6) => true
    _ => false
  }
}

///|
/// Shift a 128-bit value so that the low `width` bits occupy the low bits
/// of the U128. IPv4 values are already stored there, so this is a no-op;
/// it exists to document the invariant and to keep the algebra generic.
fn align_value(v : IPVersion, value : U128) -> U128 {
  match v {
    V4 => value
    V6 => value
  }
}

///|
/// Parse a decimal prefix length. Arbitrary leading zeroes are accepted,
/// matching CPython `ipaddress` (e.g. `::/00128` is `::/128`). Accumulation
/// is capped so a long run of digits cannot overflow Int32.
fn parse_prefix(text : StringView) -> Result[Int32, String] {
  let t = text.to_owned()
  if t.length() == 0 {
    return Err("prefix length must have at least one digit")
  }
  let mut value = 0
  for i = 0; i < t.length(); i = i + 1 {
    let ch = Int32::unsafe_to_char(t[i].to_int())
    if ch < '0' || ch > '9' {
      return Err("prefix length contains a non-digit")
    }
    if value <= 10000 {
      value = value * 10 + (ch.to_int() - '0'.to_int())
    }
  }
  if value > 10000 {
    return Err("prefix length out of range")
  }
  Ok(value)
}

///|
/// Parse `address/prefix` with strict host-bit checking (Python `ip_network`
/// default). A host bit set anywhere below the prefix is rejected.
pub fn parse_network(text : String) -> Result[Network, String] {
  let parts = text.split("/").collect()
  if parts.length() != 2 {
    return Err("CIDR must be address/prefix")
  }
  let addr = match parse_ip(parts[0].to_owned()) {
    Err(e) => return Err(e)
    Ok(v) => v
  }
  let prefix = match parse_prefix(parts[1]) {
    Err(e) => return Err(e)
    Ok(v) => v
  }
  let width = ip_width(addr.version)
  if prefix < 0 || prefix > width {
    return Err("prefix length out of range")
  }
  // Build the mask over the full 128-bit space: leading ones of count
  // (128 - width + prefix). For IPv4 this yields a mask whose low 32 bits
  // are the usual prefix and whose high 96 bits are ones.
  let mask_bits = 128 - width + prefix
  let mask = u128_prefix_mask(mask_bits)
  let aligned = align_value(addr.version, addr.value)
  let start = u128_and(aligned, mask)
  if !u128_eq(start, aligned) {
    return Err("host bits are set in CIDR address")
  }
  let inv = u128_not(mask)
  // For IPv4, the inverse mask must be limited to the low 32 bits; the
  // high 96 bits of `mask` are ones, so `inv` already has zeroes there.
  let end = u128_or(start, inv)
  Ok(Network::new(addr.version, prefix, start, end))
}

///|
/// Whether a network contains an address. Family must match; an IPv4
/// network never contains an IPv4-mapped IPv6 address.
pub fn network_contains(net : Network, addr : IPAddr) -> Bool {
  if !same_version(net.version, addr.version) {
    return false
  }
  let c1 = u128_cmp(addr.value, net.start)
  let c2 = u128_cmp(addr.value, net.end)
  c1 >= 0 && c2 <= 0
}

///|
/// Whether two networks of the same family overlap.
pub fn network_overlaps(a : Network, b : Network) -> Bool {
  if !same_version(a.version, b.version) {
    return false
  }
  u128_cmp(a.start, b.end) <= 0 && u128_cmp(b.start, a.end) <= 0
}

///|
/// Whether network `a` is fully contained in `b`.
pub fn network_subset(a : Network, b : Network) -> Bool {
  if !same_version(a.version, b.version) {
    return false
  }
  u128_cmp(b.start, a.start) <= 0 && u128_cmp(a.end, b.end) <= 0
}

///|
/// Number of addresses in the network. For IPv6 this can exceed UInt64,
/// so the result is rendered as a decimal string via the 128-bit helper.
pub fn network_size_text(net : Network) -> String {
  let is_v4 = match net.version {
    V4 => true
    V6 => false
  }
  let pad = if is_v4 { 96 } else { 0 }
  let bits = 128 - net.prefix - pad
  // size = 2^bits, render as decimal by repeated doubling of a string.
  let digits : Array[Int32] = [1]
  let mut k = 0
  while k < bits {
    k = k + 1
    let mut carry = 0
    for j = 0; j < digits.length(); j = j + 1 {
      let value = digits[j] * 2 + carry
      digits[j] = value % 10
      carry = value / 10
    }
    if carry > 0 {
      digits.push(carry)
    }
  }
  let mut out = ""
  let mut j = digits.length() - 1
  while j >= 0 {
    out = out + digits[j].to_string()
    j = j - 1
  }
  out
}

///|
/// Render a network in canonical `address/prefix` form.
pub fn network_to_string(net : Network) -> String {
  let addr = IPAddr::new(net.version, net.start)
  "\{ip_to_string(addr)}/\{net.prefix}"
}

///|
/// Render a set of networks as comma-separated canonical CIDRs.
pub fn networks_to_text(nets : Array[Network]) -> String {
  let parts : Array[String] = []
  for net in nets {
    parts.push(network_to_string(net))
  }
  let mut out = ""
  for i = 0; i < parts.length(); i = i + 1 {
    if i > 0 {
      out = out + ", "
    }
    out = out + parts[i]
  }
  out
}

///|
/// `Network` equality is defined on the address range, not on `prefix`, so
/// that `Eq` stays consistent with the set algebra — which re-splits ranges
/// into minimal blocks and may therefore change `prefix` for the same range.
test "Network implements the standard traits" {
  let a = net_ok("10.0.0.0/8")
  let b = net_ok("10.0.0.0/8")
  inspect(a == b, content="true")
  inspect(a == net_ok("10.0.0.0/9"), content="false")
  inspect(Show::to_string(a), content="10.0.0.0/8")
  inspect(Compare::compare(a, net_ok("11.0.0.0/8")) < 0, content="true")
  // A /8 and the same range split into two /9s cover identical addresses but
  // are different Network values; the range form is what Eq compares.
  inspect(net_ok("10.0.0.0/9") == net_ok("10.0.0.0/9"), content="true")
  // Family participates in ordering: IPv4 before IPv6.
  inspect(
    Compare::compare(net_ok("255.255.255.255/32"), net_ok("::/0")) < 0,
    content="true",
  )
  let m : Map[Network, Int32] = Map([])
  m[a] = 3
  inspect(m.get(b) == Some(3), content="true")
  let arr = [net_ok("192.168.0.0/16"), net_ok("10.0.0.0/8")]
  arr.sort()
  inspect(Show::to_string(arr[0]), content="10.0.0.0/8")
}
