// Copyright 2026 MoonBit Hackathon contributor
// Licensed under the Apache License, Version 2.0.

///|
/// Parse a comma-separated CIDR set. A single `-` denotes the empty set,
/// which lets the CLI exercise the empty-set relation semantics.
fn net_set(text : String) -> Result[Array[@ipaddr.Network], String] {
  if text == "-" {
    return Ok([])
  }
  let out : Array[@ipaddr.Network] = []
  for part in text.split(",").collect() {
    let t = part.to_owned()
    match @ipaddr.parse_network(t) {
      Ok(n) => out.push(n)
      Err(e) => return Err("invalid CIDR \{t}: \{e}")
    }
  }
  Ok(out)
}

///|
fn help() -> Unit {
  println("moon-ipaddr CLI")
  println(
    "  parse <address>               parse and canonicalise an IP address",
  )
  println("  cidr <address/prefix>         parse and canonicalise a CIDR")
  println("  check <address> <cidr>        membership test")
  println("  (a CIDR set is comma-separated; `-` means the empty set)")
  println("  union <cidr,cidr> <cidr,..>   union of two CIDR sets")
  println("  inter <cidr,cidr> <cidr,..>   intersection of two CIDR sets")
  println("  diff <cidr,cidr> <cidr,..>    difference A \\ B")
  println("  summary <cidr,cidr,..>        summarise a CIDR set")
  println(
    "  complement <cidr,..> <v4|v6>  complement within one address family",
  )
  println("  size <address/prefix>         number of addresses in a CIDR")
  println("  diagnose <cidr,cidr> <cidr,..> explain relation of two CIDR sets")
  println("  policy <v4|v6> <rule;rule;..> audit ordered allow/deny rules")
  println("    rule format: allow|deny <cidr,cidr>  (no prefix means allow)")
  println("  cases                         run two real-world policy audits")
  println("  demo                          run all operations")
}

///|
/// Parse a semicolon-separated ordered rule set from one CLI argument.
fn rule_set(text : String) -> Result[Array[@ipaddr.Rule], String] {
  @ipaddr.parse_rules(text.replace_all(old=";", new="\n"))
}

///|
/// Read rules from the remaining CLI arguments. Accept both
/// `policy v4 "allow 10.0.0.0/8;deny 10.1.0.0/16"` and the more natural
/// `policy v4 allow 10.0.0.0/8 deny 10.1.0.0/16`.
fn rule_set_args(
  argv : Array[String],
  start : Int32,
) -> Result[Array[@ipaddr.Rule], String] {
  let lines : Array[String] = []
  let mut i = start
  while i < argv.length() {
    let arg = argv[i]
    if arg == "allow" || arg == "deny" {
      if i + 1 >= argv.length() {
        return Err("action \{arg} has no CIDR set")
      }
      lines.push("\{arg} \{argv[i + 1]}")
      i = i + 2
    } else {
      for part in arg.split(";").collect() {
        lines.push(part.to_owned())
      }
      i = i + 1
    }
  }
  let mut text = ""
  for line in lines {
    text = text + line + "\n"
  }
  @ipaddr.parse_rules(text)
}

///|
/// Real-world case: a security-group policy where a broad allow rule
/// shadows two later deny rules, plus a valid deny that stays effective.
fn policy_cases() -> Unit {
  let v4 = match @ipaddr.parse_ip_version("v4") {
    Ok(v) => v
    Err(_) => return
  }
  let text = "allow 10.0.0.0/8;deny 10.1.0.0/16;allow 192.168.0.0/24;deny 192.168.0.128/25;deny 172.16.0.0/12"
  let rules = match rule_set(text) {
    Ok(v) => v
    Err(_) => return
  }
  println("== case 1: shadowed deny rules in a security group ==")
  println(@ipaddr.policy_diagnose(rules, v4))
  println(
    "rule[1] shadowed = \{@ipaddr.networks_to_text(@ipaddr.shadow_of(rules, 1))}",
  )
  println(
    "rule[3] shadowed = \{@ipaddr.networks_to_text(@ipaddr.shadow_of(rules, 3))}",
  )
  println(
    "rule[0] impact   = \{@ipaddr.networks_to_text(@ipaddr.rule_impact(rules, 0))}",
  )

  let text2 = "allow 203.0.113.0/24;deny 203.0.113.128/25;allow 203.0.113.128/26"
  let rules2 = match rule_set(text2) {
    Ok(v) => v
    Err(_) => return
  }
  println("")
  println("== case 2: allow/deny conflict and a dead allow ==")
  println(@ipaddr.policy_diagnose(rules2, v4))
  println("rule[1] dead = \{@ipaddr.is_dead_rule(rules2, 1)}")
}

///|
fn parse_demo_addr() -> @ipaddr.IPAddr {
  match @ipaddr.parse_ip("10.1.2.3") {
    Ok(v) => v
    Err(_) => panic()
  }
}

///|
fn demo() -> Unit {
  println("== moon-ipaddr demo ==")
  let a = match net_set("10.0.0.0/8,192.168.0.0/16") {
    Ok(v) => v
    Err(_) => return
  }
  let b = match net_set("10.1.0.0/16") {
    Ok(v) => v
    Err(_) => return
  }
  println("A        = \{@ipaddr.networks_to_text(a)}")
  println("B        = \{@ipaddr.networks_to_text(b)}")
  println("union    = \{@ipaddr.networks_to_text(@ipaddr.network_union(a, b))}")
  println(
    "inter    = \{@ipaddr.networks_to_text(@ipaddr.network_intersection(a, b))}",
  )
  println(
    "A minus B= \{@ipaddr.networks_to_text(@ipaddr.network_difference(a, b))}",
  )
  println(
    "contains 10.1.2.3 in B = \{@ipaddr.network_contains(b[0], parse_demo_addr())}",
  )
  println(@ipaddr.network_diagnose(a, b))
}

///|
fn main {
  let argv = @env.args()
  if argv.length() < 2 {
    help()
    return
  }
  match argv[1] {
    "help" => help()
    "parse" =>
      if argv.length() < 3 {
        help()
      } else {
        match @ipaddr.parse_ip(argv[2]) {
          Ok(v) => println(@ipaddr.ip_to_string(v))
          Err(e) => println("error: \{e}")
        }
      }
    "cidr" =>
      if argv.length() < 3 {
        help()
      } else {
        match @ipaddr.parse_network(argv[2]) {
          Ok(n) => println(@ipaddr.network_to_string(n))
          Err(e) => println("error: \{e}")
        }
      }
    "check" =>
      if argv.length() < 4 {
        help()
      } else {
        match (@ipaddr.parse_ip(argv[2]), @ipaddr.parse_network(argv[3])) {
          (Ok(addr), Ok(net)) =>
            println(
              "\{@ipaddr.ip_to_string(addr)} in \{@ipaddr.network_to_string(net)} = \{@ipaddr.network_contains(net, addr)}",
            )
          (Err(e), _) => println("error: \{e}")
          (_, Err(e)) => println("error: \{e}")
        }
      }
    "union" | "inter" | "diff" =>
      if argv.length() < 4 {
        help()
      } else {
        match (net_set(argv[2]), net_set(argv[3])) {
          (Ok(a), Ok(b)) => {
            let result = match argv[1] {
              "union" => @ipaddr.network_union(a, b)
              "inter" => @ipaddr.network_intersection(a, b)
              _ => @ipaddr.network_difference(a, b)
            }
            println(@ipaddr.networks_to_text(result))
          }
          (Err(e), _) => println("error: \{e}")
          (_, Err(e)) => println("error: \{e}")
        }
      }
    "summary" =>
      if argv.length() < 3 {
        help()
      } else {
        match net_set(argv[2]) {
          Ok(a) =>
            println(@ipaddr.networks_to_text(@ipaddr.network_union(a, [])))
          Err(e) => println("error: \{e}")
        }
      }
    "complement" =>
      if argv.length() < 4 {
        help()
      } else {
        match net_set(argv[2]) {
          Err(e) => println("error: \{e}")
          Ok(a) =>
            match @ipaddr.parse_ip_version(argv[3]) {
              Err(e) => println("error: \{e}")
              Ok(v) =>
                println(
                  @ipaddr.networks_to_text(@ipaddr.network_complement(a, v)),
                )
            }
        }
      }
    "size" =>
      if argv.length() < 3 {
        help()
      } else {
        match @ipaddr.parse_network(argv[2]) {
          Ok(n) => println(@ipaddr.network_size_text(n))
          Err(e) => println("error: \{e}")
        }
      }
    "diagnose" =>
      if argv.length() < 4 {
        help()
      } else {
        match (net_set(argv[2]), net_set(argv[3])) {
          (Ok(a), Ok(b)) => println(@ipaddr.network_diagnose(a, b))
          (Err(e), _) => println("error: \{e}")
          (_, Err(e)) => println("error: \{e}")
        }
      }
    "policy" =>
      if argv.length() < 4 {
        help()
      } else {
        match @ipaddr.parse_ip_version(argv[2]) {
          Err(e) => println("error: \{e}")
          Ok(v) =>
            match rule_set_args(argv, 3) {
              Err(e) => println("error: \{e}")
              Ok(rules) => {
                let mismatch = @ipaddr.policy_family_mismatch(rules, v)
                if mismatch >= 0 {
                  println(
                    "error: rule[\{mismatch}] contains a CIDR of a different address family than \{argv[2]}; audit IPv4 and IPv6 rules separately",
                  )
                } else {
                  println(@ipaddr.policy_diagnose(rules, v))
                  for i = 0; i < rules.length(); i = i + 1 {
                    println(
                      "rule[\{i}] shadow = \{@ipaddr.networks_to_text(@ipaddr.shadow_of(rules, i))} | dead = \{@ipaddr.is_dead_rule(rules, i)} | impact = \{@ipaddr.networks_to_text(@ipaddr.rule_impact(rules, i))}",
                    )
                  }
                }
              }
            }
        }
      }
    "cases" => policy_cases()
    "demo" => demo()
    _ => help()
  }
}
