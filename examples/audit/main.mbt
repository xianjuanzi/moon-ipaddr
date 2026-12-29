// Copyright 2026 MoonBit Hackathon contributor
// Licensed under the Apache License, Version 2.0.

///|
/// Minimal downstream example for `xianjuanzi/moon-ipaddr`.
///
/// It uses nothing but the package's public API, so it doubles as a
/// compile-time proof that the published surface is usable from outside the
/// module, and as a runnable sample of the two capabilities the library adds
/// on top of plain CIDR parsing: set algebra and ordered policy audit.
///
/// Run it with:
///
/// ```bash
/// moon run examples/audit
/// ```

///|
fn rules_of(text : String) -> Array[@ipaddr.Rule] {
  match @ipaddr.parse_rules(text) {
    Ok(v) => v
    Err(e) => {
      println("rule parse error: \{e}")
      panic()
    }
  }
}

///|
fn nets_of(text : String) -> Array[@ipaddr.Network] {
  let out : Array[@ipaddr.Network] = []
  for part in text.split(",").collect() {
    let t = part.to_owned()
    match @ipaddr.parse_network(t) {
      Ok(n) => out.push(n)
      Err(e) => {
        println("cidr parse error: \{t}: \{e}")
        panic()
      }
    }
  }
  out
}

///|
fn ip_of(text : String) -> @ipaddr.IPAddr {
  match @ipaddr.parse_ip(text) {
    Ok(v) => v
    Err(e) => {
      println("address parse error: \{text}: \{e}")
      panic()
    }
  }
}

///|
fn main {
  println("== 1. ordered allow/deny audit (first-match) ==")
  // First-match: the broad `allow 10.0.0.0/8` already owns everything below
  // it, so the DMZ deny and the jump-host allow inside it can never take
  // effect. The lab exception dies the same way under the lab deny. Only
  // rule[3] still owns address space, and its `impact` is what would be
  // decided differently if an operator deleted it.
  let policy = "allow 10.0.0.0/8 # corporate range\n" +
    "deny 10.1.0.0/16 # DMZ must stay blocked\n" +
    "allow 10.1.0.0/24 # jump hosts\n" +
    "deny 192.168.0.0/16 # lab network\n" +
    "allow 192.168.0.0/24 # lab exception\n"
  let rules = rules_of(policy)
  println(@ipaddr.policy_diagnose(rules, @ipaddr.V4))
  for a in @ipaddr.policy_audit(rules) {
    println(
      "rule[\{a.idx}] \{@ipaddr.action_text(a.action)} \"\{a.label}\" dead=\{a.dead}",
    )
    println("  shadowed = \{@ipaddr.networks_to_text(a.shadow)}")
    println("  owns     = \{@ipaddr.networks_to_text(a.owns)}")
    println("  impact   = \{@ipaddr.networks_to_text(a.impact)}")
  }
  println(
    "effective allow = \{@ipaddr.networks_to_text(@ipaddr.policy_allowed(rules))}",
  )
  println(
    "effective deny  = \{@ipaddr.networks_to_text(@ipaddr.policy_denied(rules))}",
  )
  println(
    "conflict zones  = \{@ipaddr.networks_to_text(@ipaddr.policy_conflicts(rules))}",
  )

  println("")
  println("== 2. CIDR set algebra ==")
  let a = nets_of("10.0.0.0/9,10.128.0.0/9")
  let b = nets_of("10.1.0.0/16")
  println("A          = \{@ipaddr.networks_to_text(a)}")
  println("B          = \{@ipaddr.networks_to_text(b)}")
  println(
    "A union B  = \{@ipaddr.networks_to_text(@ipaddr.network_union(a, b))}",
  )
  println(
    "A inter B  = \{@ipaddr.networks_to_text(@ipaddr.network_intersection(a, b))}",
  )
  println(
    "A minus B  = \{@ipaddr.networks_to_text(@ipaddr.network_difference(a, b))}",
  )
  let outside = @ipaddr.network_complement(a, @ipaddr.V4)
  println(
    "not A (v4) = \{outside.length()} blocks, first \{@ipaddr.network_to_string(outside[0])}, last \{@ipaddr.network_to_string(outside[outside.length() - 1])}",
  )
  println("relation   = \{@ipaddr.network_relation(a, b)}")
  println("size of B  = \{@ipaddr.network_size_text(b[0])} addresses")
  println(
    "10.1.2.3 in B = \{@ipaddr.network_contains(b[0], ip_of("10.1.2.3"))}",
  )

  println("")
  println("== 3. canonical rendering ==")
  for
    literal in [
      "2001:0db8:0000:0000:0000:0000:0000:0001", "::ffff:192.0.2.1", "::",
    ] {
    println("\{literal} -> \{@ipaddr.ip_to_string(ip_of(literal))}")
  }
  match @ipaddr.parse_ip("1.2.3.04") {
    Ok(v) => println("1.2.3.04 -> \{@ipaddr.ip_to_string(v)}")
    Err(e) => println("1.2.3.04 rejected: \{e}")
  }

  println("")
  println("== 4. composability: Eq / Compare / Hash / Show ==")
  let sorted = nets_of("192.168.0.0/24,10.0.0.0/8,172.16.0.0/12")
  sorted.sort()
  println("sorted   = \{@ipaddr.networks_to_text(sorted)}")
  let table : Map[@ipaddr.Network, Int32] = Map([])
  table[sorted[0]] = 1
  println("map hit  = \{table.get(sorted[0]) == Some(1)}")
  println("equal    = \{nets_of("10.0.0.0/8")[0] == nets_of("10.0.0.0/8")[0]}")
}
