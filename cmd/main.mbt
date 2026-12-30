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
  println("    a multi-line argument is read as a whole rule file:")
  println("      policy v4 \"$(cat rules.txt)\"")
  println("  cases                         run two real-world policy audits")
  println("  demo                          run all operations")
  println("  help | --help | -h            show this help")
  println("  version | --version           show the library version")
}

///|
/// Whether `arg` is a help request. Recognised anywhere in the argument
/// vector, so `parse --help` prints help instead of reporting that
/// `--help` is not a valid address.
fn wants_help(argv : Array[String]) -> Bool {
  for arg in argv {
    if arg == "--help" || arg == "-h" {
      return true
    }
  }
  false
}

///|
fn version_text() -> String {
  "moon-ipaddr 0.10.0 (MoonBit, Apache-2.0)"
}

///|
/// Parse a semicolon-separated ordered rule set from one CLI argument.
fn rule_set(text : String) -> Result[Array[@ipaddr.Rule], String] {
  @ipaddr.parse_rules(text.replace_all(old=";", new="\n"))
}

///|
/// Whether `text` spans several lines. A multi-line argument is already a
/// complete rule set in the line protocol, so it must be handed to
/// `parse_rules` verbatim.
fn is_multiline(text : String) -> Bool {
  text.contains("\n") || text.contains("\r")
}

///|
/// Read rules from the remaining CLI arguments. Accept all of:
///
/// - `policy v4 "allow 10.0.0.0/8;deny 10.1.0.0/16"` (semicolon separated),
/// - `policy v4 allow 10.0.0.0/8 deny 10.1.0.0/16` (action/CIDR pairs),
/// - `policy v4 "$(cat rules.txt)"` (a whole rule file as one argument).
///
/// The last form is why multi-line arguments bypass the `;` splitting: a
/// trailing `# label` may legitimately contain a semicolon, and splitting on
/// it would turn the rest of the label into a bogus CIDR.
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
    } else if is_multiline(arg) {
      lines.push(arg)
      i = i + 1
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
/// Whether `arg` looks like the script path a JavaScript host prepends to
/// the argument vector.
fn looks_like_script_path(arg : String) -> Bool {
  arg.has_suffix(".js") || arg.has_suffix(".mjs") || arg.has_suffix(".cjs")
}

///|
/// Normalise `@env.args()` into `[subcommand, args...]`.
///
/// The shape of the raw argument vector is backend-dependent: the wasm,
/// wasm-gc and native backends yield `[program, args...]`, while the js
/// backend yields `[node, script.js, args...]` because the runtime is
/// launched through an interpreter. Dispatching on `argv[1]` therefore made
/// every subcommand silently fall through to `help()` on the js backend —
/// the CLI looked present but did nothing. Drop leading entries that are the
/// program path or an interpreter's script path, so the first remaining
/// element is always the subcommand.
fn cli_args(raw : Array[String]) -> Array[String] {
  let out : Array[String] = []
  let mut i = 0
  while i < raw.length() {
    let arg = raw[i]
    if out.length() == 0 && (i == 0 || looks_like_script_path(arg)) {
      i = i + 1
      continue
    }
    out.push(arg)
    i = i + 1
  }
  out
}

///|
fn main {
  let argv = cli_args(@env.args())
  if argv.length() < 1 {
    help()
    return
  }
  match argv[0] {
    "help" => help()
    "version" | "--version" => println(version_text())
    _ => if wants_help(argv) { help() } else { dispatch(argv) }
  }
}

///|
fn dispatch(argv : Array[String]) -> Unit {
  match argv[0] {
    "parse" =>
      if argv.length() < 2 {
        help()
      } else {
        match @ipaddr.parse_ip(argv[1]) {
          Ok(v) => println(@ipaddr.ip_to_string(v))
          Err(e) => println("error: \{e}")
        }
      }
    "cidr" =>
      if argv.length() < 2 {
        help()
      } else {
        match @ipaddr.parse_network(argv[1]) {
          Ok(n) => println(@ipaddr.network_to_string(n))
          Err(e) => println("error: \{e}")
        }
      }
    "check" =>
      if argv.length() < 3 {
        help()
      } else {
        match (@ipaddr.parse_ip(argv[1]), @ipaddr.parse_network(argv[2])) {
          (Ok(addr), Ok(net)) =>
            println(
              "\{@ipaddr.ip_to_string(addr)} in \{@ipaddr.network_to_string(net)} = \{@ipaddr.network_contains(net, addr)}",
            )
          (Err(e), _) => println("error: \{e}")
          (_, Err(e)) => println("error: \{e}")
        }
      }
    "union" | "inter" | "diff" =>
      if argv.length() < 3 {
        help()
      } else {
        match (net_set(argv[1]), net_set(argv[2])) {
          (Ok(a), Ok(b)) => {
            let result = match argv[0] {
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
      if argv.length() < 2 {
        help()
      } else {
        match net_set(argv[1]) {
          Ok(a) =>
            println(@ipaddr.networks_to_text(@ipaddr.network_union(a, [])))
          Err(e) => println("error: \{e}")
        }
      }
    "complement" =>
      if argv.length() < 3 {
        help()
      } else {
        match net_set(argv[1]) {
          Err(e) => println("error: \{e}")
          Ok(a) =>
            match @ipaddr.parse_ip_version(argv[2]) {
              Err(e) => println("error: \{e}")
              Ok(v) =>
                println(
                  @ipaddr.networks_to_text(@ipaddr.network_complement(a, v)),
                )
            }
        }
      }
    "size" =>
      if argv.length() < 2 {
        help()
      } else {
        match @ipaddr.parse_network(argv[1]) {
          Ok(n) => println(@ipaddr.network_size_text(n))
          Err(e) => println("error: \{e}")
        }
      }
    "diagnose" =>
      if argv.length() < 3 {
        help()
      } else {
        match (net_set(argv[1]), net_set(argv[2])) {
          (Ok(a), Ok(b)) => println(@ipaddr.network_diagnose(a, b))
          (Err(e), _) => println("error: \{e}")
          (_, Err(e)) => println("error: \{e}")
        }
      }
    "policy" =>
      if argv.length() < 3 {
        help()
      } else {
        match @ipaddr.parse_ip_version(argv[1]) {
          Err(e) => println("error: \{e}")
          Ok(v) =>
            match rule_set_args(argv, 2) {
              Err(e) => println("error: \{e}")
              Ok(rules) => {
                let mismatch = @ipaddr.policy_family_mismatch(rules, v)
                if mismatch >= 0 {
                  println(
                    "error: rule[\{mismatch}] contains a CIDR of a different address family than \{argv[1]}; audit IPv4 and IPv6 rules separately",
                  )
                } else {
                  println(@ipaddr.policy_diagnose(rules, v))
                  for a in @ipaddr.policy_audit(rules) {
                    println(
                      "rule[\{a.idx}] shadow = \{@ipaddr.networks_to_text(a.shadow)} | dead = \{a.dead} | impact = \{@ipaddr.networks_to_text(a.impact)}",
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

///|
test "cli_args normalises backend-dependent argv shapes" {
  // wasm / wasm-gc / native: [program, args...]
  inspect(cli_args(["prog.wasm", "parse", "10.0.0.1"]).length(), content="2")
  inspect(cli_args(["prog.wasm", "parse", "10.0.0.1"])[0], content="parse")
  // js: [node, script.js, args...] -- both leading paths are dropped, so the
  // subcommand lands at index 0 exactly as on the other backends.
  let js = cli_args(["node.exe", "cmd.js", "policy", "v4"])
  inspect(js.length(), content="2")
  inspect(js[0], content="policy")
  inspect(js[1], content="v4")
  // Empty argv and program-only argv both yield no subcommand.
  inspect(cli_args([]).length(), content="0")
  inspect(cli_args(["prog.wasm"]).length(), content="0")
  // A real argument ending in .js after the subcommand is never dropped.
  let keep = cli_args(["node.exe", "cmd.js", "parse", "weird.js"])
  inspect(keep.length(), content="2")
  inspect(keep[1], content="weird.js")
}

///|
test "rule_set_args accepts a whole rule file as one argument" {
  // A multi-line argument is a complete rule set; a `;` inside a trailing
  // label must not be treated as a rule separator.
  let file = "allow 10.0.0.0/8 # corp; internal\ndeny 10.1.0.0/16 # DMZ\n"
  let rules = match rule_set_args([file], 0) {
    Ok(v) => v
    Err(e) => {
      println("unexpected: \{e}")
      panic()
    }
  }
  inspect(rules.length(), content="2")
  inspect(rules[0].label, content="corp; internal")
  inspect(@ipaddr.action_text(rules[1].action), content="deny")
}

///|
test "rule_set_args keeps the single-line forms working" {
  // Semicolon separated, one argument.
  let semi = match rule_set_args(["allow 10.0.0.0/8;deny 10.1.0.0/16"], 0) {
    Ok(v) => v
    Err(e) => {
      println("unexpected: \{e}")
      panic()
    }
  }
  inspect(semi.length(), content="2")
  // Action/CIDR pairs spread over several arguments.
  let pairs = match
    rule_set_args(["allow", "10.0.0.0/8", "deny", "10.1.0.0/16"], 0) {
    Ok(v) => v
    Err(e) => {
      println("unexpected: \{e}")
      panic()
    }
  }
  inspect(pairs.length(), content="2")
  inspect(@ipaddr.networks_to_text(pairs[1].set), content="10.1.0.0/16")
  // A dangling action is still an error rather than a silently dropped rule.
  match rule_set_args(["allow"], 0) {
    Err(e) => inspect(e, content="action allow has no CIDR set")
    Ok(_) => {
      println("expected an error for a dangling action")
      panic()
    }
  }
  // CRLF rule files survive the same path.
  let crlf = match
    rule_set_args(["allow 10.0.0.0/8 # corp\r\ndeny 10.1.0.0/16 # DMZ\r\n"], 0) {
    Ok(v) => v
    Err(e) => {
      println("unexpected: \{e}")
      panic()
    }
  }
  inspect(crlf.length(), content="2")
  inspect(crlf[1].label, content="DMZ")
}
