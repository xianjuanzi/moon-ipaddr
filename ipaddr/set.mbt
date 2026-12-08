// Copyright 2026 MoonBit Hackathon contributor
// Licensed under the Apache License, Version 2.0.

///|
/// A CLOSED interval `[lo, hi]` over the 128-bit address space. Closed
/// endpoints avoid representing 2^32 (IPv4 end) or 2^128 (IPv6 end), which
/// cannot fit in U128. Every interval belongs to exactly one IP family.
pub struct AddrInterval {
  version : IPVersion
  lo : U128
  hi : U128
}

///|
pub impl Eq for AddrInterval with fn equal(self, other) {
  self.version == other.version && self.lo == other.lo && self.hi == other.hi
}

///|
pub impl Compare for AddrInterval with fn compare(self, other) {
  interval_cmp(self, other)
}

///|
pub impl Hash for AddrInterval with fn hash(self) {
  Hash::hash(self.version) * 31 + Hash::hash(self.lo) * 17 + Hash::hash(self.hi)
}

///|
pub impl Hash for AddrInterval with fn hash_combine(self, hasher) {
  Hash::hash_combine(self.version, hasher)
  Hash::hash_combine(self.lo, hasher)
  Hash::hash_combine(self.hi, hasher)
}

///|
/// Rendered as `v4|lo-hi` in hex, which is unambiguous for debugging.
pub impl Show for AddrInterval with fn output(self, logger) {
  logger.write_string(
    "\{self.version} \{u128_to_hex(self.lo)}-\{u128_to_hex(self.hi)}",
  )
}

///|
pub fn AddrInterval::new(
  version : IPVersion,
  lo : U128,
  hi : U128,
) -> AddrInterval {
  { version, lo, hi, }
}

///|
fn same_family(a : IPVersion, b : IPVersion) -> Bool {
  match (a, b) {
    (V4, V4) => true
    (V6, V6) => true
    _ => false
  }
}

///|
fn version_rank(v : IPVersion) -> Int32 {
  match v {
    V4 => 0
    V6 => 1
  }
}

///|
fn interval_empty(iv : AddrInterval) -> Bool {
  u128_cmp(iv.lo, iv.hi) > 0
}

///|
fn interval_cmp(a : AddrInterval, b : AddrInterval) -> Int32 {
  let ra = version_rank(a.version)
  let rb = version_rank(b.version)
  if ra != rb {
    ra - rb
  } else {
    let c = u128_cmp(a.lo, b.lo)
    if c != 0 {
      c
    } else {
      u128_cmp(a.hi, b.hi)
    }
  }
}

///|
fn sort_intervals(xs : Array[AddrInterval]) -> Unit {
  for i = 1; i < xs.length(); i = i + 1 {
    let key = xs[i]
    let mut j = i - 1
    while j >= 0 && interval_cmp(xs[j], key) > 0 {
      xs[j + 1] = xs[j]
      j = j - 1
    }
    xs[j + 1] = key
  }
}

///|
/// Normalise: drop empty intervals, sort, and merge overlapping or adjacent
/// intervals of the same family.
pub fn normalise_intervals(xs : Array[AddrInterval]) -> Array[AddrInterval] {
  let cleaned : Array[AddrInterval] = []
  for iv in xs {
    if !interval_empty(iv) {
      cleaned.push(iv)
    }
  }
  sort_intervals(cleaned)
  let out : Array[AddrInterval] = []
  for iv in cleaned {
    if out.length() == 0 {
      out.push(iv)
    } else {
      let last = out[out.length() - 1]
      if !same_family(last.version, iv.version) {
        out.push(iv)
      } else if u128_cmp(iv.hi, last.hi) <= 0 {
        ()
      } else {
        let adjacent = match u128_succ(last.hi) {
          None => false
          Some(s) => u128_cmp(iv.lo, s) <= 0
        }
        if adjacent {
          out[out.length() - 1] = AddrInterval::new(
            last.version,
            last.lo,
            iv.hi,
          )
        } else {
          out.push(iv)
        }
      }
    }
  }
  out
}

///|
/// Convert a network to its closed interval.
pub fn network_interval(net : Network) -> AddrInterval {
  AddrInterval::new(net.version, net.start, net.end)
}

///|
/// Split closed intervals into the minimal set of aligned CIDR blocks.
pub fn intervals_to_networks(xs : Array[AddrInterval]) -> Array[Network] {
  let out : Array[Network] = []
  for iv in normalise_intervals(xs) {
    let width = match iv.version {
      V4 => 32
      V6 => 128
    }
    let mut cur = iv.lo
    // A whole-domain IPv6 interval is exactly ::/0 (2^128 cannot be stored).
    if u128_eq(cur, U128::zero()) && u128_eq(iv.hi, U128::max()) {
      out.push(Network::new(V6, 0, cur, iv.hi))
      continue
    }
    let mut finished = false
    while u128_cmp(cur, iv.hi) <= 0 && !finished {
      let mut p = 0
      let mut emitted = false
      while p <= width && !emitted {
        let host_bits = width - p
        let block_size = u128_shl(U128::new(0, 1), host_bits)
        let block_mask = u128_sub_one(block_size)
        let aligned = u128_and(cur, block_mask)
        if u128_eq(aligned, U128::zero()) {
          let block_hi = u128_add(cur, block_mask)
          if u128_cmp(block_hi, iv.hi) <= 0 {
            out.push(Network::new(iv.version, p, cur, block_hi))
            // A block ending at U128::max() has no successor. Stop instead
            // of wrapping to zero, which would loop forever and grow memory.
            match u128_succ(block_hi) {
              None => finished = true
              Some(next) => cur = next
            }
            emitted = true
          }
        }
        p = p + 1
      }
      if !emitted {
        panic()
      }
    }
  }
  out
}

///|
pub fn networks_to_intervals(nets : Array[Network]) -> Array[AddrInterval] {
  let parts : Array[AddrInterval] = []
  for net in nets {
    parts.push(network_interval(net))
  }
  normalise_intervals(parts)
}

///|
/// Union of two network sets, returned as canonical CIDR blocks.
pub fn network_union(a : Array[Network], b : Array[Network]) -> Array[Network] {
  let all = networks_to_intervals(a)
  for iv in networks_to_intervals(b) {
    all.push(iv)
  }
  intervals_to_networks(all)
}

///|
/// Intersection of two normalised interval arrays in O(|a| + |b|).
///
/// Both inputs must be sorted and pairwise disjoint — the shape
/// `normalise_intervals` produces. The two-pointer merge below relies on that
/// invariant; passing un-normalised input yields an incorrect result.
///
/// The previous implementation compared every pair of intervals, which is
/// O(|a| * |b|). Policy auditing intersects a rule against the union of all
/// earlier rules, so the quadratic form dominated large rule sets.
pub fn intervals_intersection(
  a : Array[AddrInterval],
  b : Array[AddrInterval],
) -> Array[AddrInterval] {
  let out : Array[AddrInterval] = []
  let mut i = 0
  let mut j = 0
  while i < a.length() && j < b.length() {
    let x = a[i]
    let y = b[j]
    let rx = version_rank(x.version)
    let ry = version_rank(y.version)
    if rx < ry {
      i = i + 1
    } else if rx > ry {
      j = j + 1
    } else {
      let lo = if u128_cmp(x.lo, y.lo) >= 0 { x.lo } else { y.lo }
      let hi = if u128_cmp(x.hi, y.hi) <= 0 { x.hi } else { y.hi }
      if u128_cmp(lo, hi) <= 0 {
        out.push(AddrInterval::new(x.version, lo, hi))
      }
      // The interval that ends first cannot overlap anything further along
      // the other array, because both arrays are disjoint and sorted.
      if u128_cmp(x.hi, y.hi) <= 0 {
        i = i + 1
      } else {
        j = j + 1
      }
    }
  }
  out
}

///|
/// Difference `a \ b` of two normalised interval arrays in O(|a| + |b|).
///
/// Both inputs must be sorted and pairwise disjoint, as produced by
/// `normalise_intervals`. Adjacent results are impossible: each emitted piece
/// is a sub-range of one interval of `a`, and distinct intervals of `a` are
/// never adjacent after normalisation.
pub fn intervals_difference(
  a : Array[AddrInterval],
  b : Array[AddrInterval],
) -> Array[AddrInterval] {
  let out : Array[AddrInterval] = []
  let mut j = 0
  for x in a {
    let rx = version_rank(x.version)
    // Permanently skip `b` intervals that cannot reach `x`: an earlier
    // family, or one that ends before `x` starts.
    while j < b.length() {
      let y = b[j]
      let ry = version_rank(y.version)
      if ry < rx || (ry == rx && u128_cmp(y.hi, x.lo) < 0) {
        j = j + 1
      } else {
        break
      }
    }
    let mut lo = x.lo
    let mut exhausted = false
    let mut k = j
    while k < b.length() {
      let y = b[k]
      if version_rank(y.version) != rx || u128_cmp(y.lo, x.hi) > 0 {
        break
      }
      // `y` covers part of `[lo, x.hi]`. Emit the gap before it, if any.
      if u128_cmp(y.lo, lo) > 0 {
        match u128_pred(y.lo) {
          Some(gap_hi) => out.push(AddrInterval::new(x.version, lo, gap_hi))
          None => ()
        }
      }
      match u128_succ(y.hi) {
        // `y.hi` is U128::max(): nothing after it survives.
        None => {
          exhausted = true
          break
        }
        Some(next_lo) =>
          if u128_cmp(next_lo, x.hi) > 0 {
            exhausted = true
            break
          } else {
            lo = next_lo
          }
      }
      k = k + 1
    }
    if !exhausted {
      out.push(AddrInterval::new(x.version, lo, x.hi))
    }
    // `b` intervals ending at or before `x.hi` cannot overlap any later
    // interval of `a`, which starts strictly after `x.hi`.
    while j < b.length() {
      let y = b[j]
      if version_rank(y.version) == rx && u128_cmp(y.hi, x.hi) <= 0 {
        j = j + 1
      } else {
        break
      }
    }
  }
  out
}

///|
/// Intersection of two network sets.
pub fn network_intersection(
  a : Array[Network],
  b : Array[Network],
) -> Array[Network] {
  intervals_to_networks(
    intervals_intersection(networks_to_intervals(a), networks_to_intervals(b)),
  )
}

///|
/// Difference A \ B as a canonical CIDR set.
pub fn network_difference(
  a : Array[Network],
  b : Array[Network],
) -> Array[Network] {
  intervals_to_networks(
    intervals_difference(networks_to_intervals(a), networks_to_intervals(b)),
  )
}

///|
/// Complement of a network set within its own family (the whole domain).
pub fn network_complement(
  a : Array[Network],
  version : IPVersion,
) -> Array[Network] {
  let whole = match version {
    V4 => Network::new(V4, 0, U128::zero(), U128::new(0, 0xFFFFFFFF))
    V6 => Network::new(V6, 0, U128::zero(), U128::max())
  }
  network_difference([whole], a)
}

///|
/// Whether any address belongs to both sets.
pub fn network_satisfiable(a : Array[Network], b : Array[Network]) -> Bool {
  network_intersection(a, b).length() > 0
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

///|
fn net_ok(text : String) -> Network {
  match parse_network(text) {
    Ok(v) => v
    Err(_) => panic()
  }
}

///|
fn net_err(text : String) -> Bool {
  match parse_network(text) {
    Ok(_) => false
    Err(_) => true
  }
}

///|
fn nets_text(nets : Array[Network]) -> String {
  let parts : Array[String] = []
  for net in nets {
    let tag = match net.version {
      V4 => "V4"
      V6 => "V6"
    }
    parts.push("\{tag}/\{net.prefix}/\{u128_to_hex(net.start)}")
  }
  let mut out = ""
  for i = 0; i < parts.length(); i = i + 1 {
    if i > 0 {
      out = out + " "
    }
    out = out + parts[i]
  }
  out
}

///|
test "CIDR parsing strictness matches ipaddress" {
  inspect(net_ok("192.168.0.0/24").prefix, content="24")
  inspect(net_ok("0.0.0.0/0").prefix, content="0")
  inspect(net_ok("::/0").prefix, content="0")
  inspect(net_ok("2001:db8::/32").prefix, content="32")
  inspect(net_err("192.168.0.1/24"), content="true")
  inspect(net_err("192.168.0.0/33"), content="true")
  inspect(net_err("::/129"), content="true")
  inspect(net_err("1.2.3.4/-1"), content="true")
  inspect(network_to_string(net_ok("1.2.3.0/024")), content="1.2.3.0/24")
  inspect(network_to_string(net_ok("::/00128")), content="::/128")
  inspect(
    network_to_string(net_ok("2001:db8::/00032")),
    content="2001:db8::/32",
  )
  inspect(net_err("::/000000000000000000129"), content="true")
  inspect(net_err("1.2.3.0/+24"), content="true")
}

///|
test "network contains and overlaps" {
  let n = net_ok("192.168.0.0/24")
  inspect(network_contains(n, parse_ok("192.168.0.0")), content="true")
  inspect(network_contains(n, parse_ok("192.168.0.255")), content="true")
  inspect(network_contains(n, parse_ok("192.168.1.0")), content="false")
  inspect(network_contains(n, parse_ok("::ffff:192.168.0.1")), content="false")
  inspect(network_overlaps(n, net_ok("192.168.0.128/25")), content="true")
  inspect(network_overlaps(n, net_ok("192.168.1.0/24")), content="false")
  inspect(network_subset(net_ok("192.168.0.128/25"), n), content="true")
  inspect(network_subset(n, net_ok("192.168.0.128/25")), content="false")
}

///|
test "network size" {
  inspect(network_size_text(net_ok("192.168.0.0/24")), content="256")
  inspect(network_size_text(net_ok("0.0.0.0/0")), content="4294967296")
  inspect(network_size_text(net_ok("192.168.0.1/32")), content="1")
  inspect(
    network_size_text(net_ok("::/0")),
    content="340282366920938463463374607431768211456",
  )
}

///|
test "summarise contiguous CIDRs" {
  let nets = [net_ok("192.168.0.0/25"), net_ok("192.168.0.128/25")]
  let sum = intervals_to_networks(networks_to_intervals(nets))
  inspect(nets_text(sum), content="V4/24/000000000000000000000000c0a80000")
}

///|
test "set union intersection difference" {
  let a = [net_ok("10.0.0.0/8")]
  let b = [net_ok("10.1.0.0/16")]
  let u = network_union(a, b)
  inspect(u.length(), content="1")
  let i = network_intersection(a, b)
  inspect(nets_text(i), content="V4/16/0000000000000000000000000a010000")
  let d = network_difference(a, b)
  // 10.0.0.0/8 minus 10.1.0.0/16 = 255 blocks of /16 collapsed to 8 blocks.
  inspect(d.length(), content="8")
  // 10.1.0.0/16 is wholly inside 10.0.0.0/8, so B \ A is empty.
  let d2 = network_difference(b, a)
  inspect(d2.length(), content="0")
}

///|
/// Regression: IPv6 /15 block splitting used to hit an out-of-range shift
/// (2^128) and exhaust memory. The whole-domain case is handled explicitly.
test "large IPv6 prefixes split into minimal blocks" {
  let n = net_ok("5228::/15")
  let sum = intervals_to_networks([network_interval(n)])
  inspect(sum.length(), content="1")
  inspect(sum[0].prefix, content="15")
  let whole = net_ok("::/0")
  let sub = net_ok("2001:db8::/32")
  let u = network_union([whole], [sub])
  inspect(u.length(), content="1")
  inspect(u[0].prefix, content="0")
}

///|
/// Regression: an interval ending at U128::max() has no successor. Wrapping
/// to zero used to loop forever and exhaust memory when splitting IPv6
/// complements (e.g. ::/0 minus 2001:db8::/32).
test "interval ending at U128 max terminates" {
  let hi = net_ok("8000::/1")
  let hi_sum = intervals_to_networks([network_interval(hi)])
  inspect(hi_sum.length(), content="1")
  inspect(hi_sum[0].prefix, content="1")
  let comp = network_complement([net_ok("2001:db8::/32")], V6)
  inspect(comp.length(), content="32")
  inspect(comp[comp.length() - 1].prefix, content="1")
}

///|
/// Regression: normalise must absorb an interval fully covered by a prior
/// one; otherwise union with ::/0 used to emit extra blocks.
test "normalise absorbs covered intervals" {
  let a = [net_ok("::/0")]
  let b = [net_ok("2001:db8::/32"), net_ok("::1/128")]
  let u = network_union(a, b)
  inspect(u.length(), content="1")
  inspect(network_size_text(u[0]) == network_size_text(a[0]), content="true")
}

///|
test "set algebra laws on CIDR blocks" {
  let a = [net_ok("10.0.0.0/8")]
  let b = [net_ok("10.1.0.0/16")]
  // idempotent
  inspect(network_union(a, a).length(), content="1")
  // empty intersection with disjoint set
  let c = [net_ok("192.168.0.0/16")]
  inspect(network_intersection(a, c).length(), content="0")
  inspect(network_satisfiable(a, c), content="false")
  // difference of subset is empty
  inspect(network_difference(b, a).length(), content="0")
  // complement of whole domain is empty
  let comp = network_complement([net_ok("0.0.0.0/0")], V4)
  inspect(comp.length(), content="0")
  // complement of empty set is whole domain
  let comp2 = network_complement([], V4)
  inspect(comp2.length(), content="1")
  inspect(comp2[0].prefix, content="0")
}

///|
test "AddrInterval implements the standard traits" {
  let a = AddrInterval::new(V4, U128::zero(), U128::new(0, 255))
  let b = AddrInterval::new(V4, U128::zero(), U128::new(0, 255))
  inspect(a == b, content="true")
  inspect(
    a == AddrInterval::new(V4, U128::zero(), U128::new(0, 254)),
    content="false",
  )
  inspect(Compare::compare(a, b), content="0")
  // V4 sorts before V6.
  inspect(
    Compare::compare(a, AddrInterval::new(V6, U128::zero(), U128::max())) < 0,
    content="true",
  )
  let m : Map[AddrInterval, Int32] = Map([])
  m[a] = 5
  inspect(m.get(b) == Some(5), content="true")
}
