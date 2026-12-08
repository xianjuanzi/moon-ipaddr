// Copyright 2026 MoonBit Hackathon contributor
// Licensed under the Apache License, Version 2.0.

///|
/// Action of an ordered security-group / firewall rule.
pub enum PolicyAction {
  Allow
  Deny
}

///|
/// Canonical text of an action.
pub fn action_text(a : PolicyAction) -> String {
  match a {
    Allow => "allow"
    Deny => "deny"
  }
}

///|
/// Parse an action name.
pub fn parse_action(text : String) -> Result[PolicyAction, String] {
  match text {
    "allow" => Ok(Allow)
    "deny" => Ok(Deny)
    other => Err("unknown action: \{other} (expected allow or deny)")
  }
}

///|
fn action_eq(a : PolicyAction, b : PolicyAction) -> Bool {
  match (a, b) {
    (Allow, Allow) => true
    (Deny, Deny) => true
    _ => false
  }
}

///|
/// An ordered rule. Rules are evaluated first-match-wins: the first rule
/// whose CIDR set contains an address decides that address's action.
/// Later rules never observe an address already matched by an earlier one.
pub struct Rule {
  action : PolicyAction
  set : Array[Network]
  label : String
}

///|
pub fn Rule::new(
  action : PolicyAction,
  set : Array[Network],
  label : String,
) -> Rule {
  { action, set, label, }
}

///|
fn is_blank(ch : Char) -> Bool {
  ch == ' ' || ch == '\t' || ch == '\r'
}

///|
fn all_blank(text : String) -> Bool {
  for i = 0; i < text.length(); i = i + 1 {
    let ch = Int32::unsafe_to_char(text[i].to_int())
    if !is_blank(ch) {
      return false
    }
  }
  true
}

///|
/// Parse an ordered rule set from text. One rule per line:
///
///   allow 10.0.0.0/8
///   deny 10.1.0.0/16,192.168.0.0/16  # optional comment
///   172.16.0.0/12                     # no action prefix means allow
///
/// Blank lines and `#` comments are ignored. A CIDR set is comma-separated.
/// The bare-line and comment forms are the same line protocol used by the
/// MoonBit `ipset` CLI, so an existing ipset rule file can be consumed here
/// and upgraded with ordered allow/deny semantics without conversion.
pub fn parse_rules(text : String) -> Result[Array[Rule], String] {
  let out : Array[Rule] = []
  for raw in text.split("\n").collect() {
    let line = raw.split("#").collect()[0].to_owned()
    let tokens : Array[String] = []
    for piece in line.split(" ").collect() {
      let tok = piece.to_owned()
      if !all_blank(tok) {
        tokens.push(tok)
      }
    }
    if tokens.length() == 0 {
      continue
    }
    let mut action = Allow
    let mut begin = 0
    match tokens[0] {
      "allow" => begin = 1
      "deny" => {
        action = Deny
        begin = 1
      }
      _ => ()
    }
    if begin >= tokens.length() {
      return Err("rule has no CIDR set: \{line}")
    }
    // A rule names exactly one CIDR-set token. Extra whitespace-separated
    // tokens would otherwise be silently ignored, which is dangerous in a
    // security audit: a rule the operator believes exists would not be
    // checked. Accept multiple CIDRs only via comma separation (the ipset
    // line protocol), and reject the ambiguous form explicitly.
    if begin + 1 < tokens.length() {
      return Err(
        "rule has extra tokens: \{line} (separate multiple CIDRs with commas)",
      )
    }
    let set : Array[Network] = []
    for item in tokens[begin].split(",").collect() {
      let cidr = item.to_owned()
      match parse_network(cidr) {
        Ok(n) => set.push(n)
        Err(e) => return Err("invalid CIDR \{cidr}: \{e}")
      }
    }
    out.push(Rule::new(action, set, ""))
  }
  Ok(out)
}

///|
/// Union of all rules before index `idx`.
fn prior_set(rules : Array[Rule], idx : Int32) -> Array[Network] {
  let prior : Array[Network] = []
  for j = 0; j < idx; j = j + 1 {
    for n in rules[j].set {
      prior.push(n)
    }
  }
  network_union(prior, [])
}

///|
/// Portion of rule `idx` already claimed by an earlier rule. Under
/// first-match semantics this portion can never be decided by rule `idx`.
pub fn shadow_of(rules : Array[Rule], idx : Int32) -> Array[Network] {
  if idx < 0 || idx >= rules.length() {
    return []
  }
  network_intersection(rules[idx].set, prior_set(rules, idx))
}

///|
/// A rule is dead when every address it names is already matched earlier.
pub fn is_dead_rule(rules : Array[Rule], idx : Int32) -> Bool {
  if idx < 0 || idx >= rules.length() {
    return false
  }
  let shadow = shadow_of(rules, idx)
  shadow.length() > 0 &&
  network_difference(rules[idx].set, shadow).length() == 0
}

///|
/// Portion of rule `idx` that it actually decides under first-match
/// semantics: its own set minus every earlier rule.
pub fn owned_by(rules : Array[Rule], idx : Int32) -> Array[Network] {
  if idx < 0 || idx >= rules.length() {
    return []
  }
  network_difference(rules[idx].set, prior_set(rules, idx))
}

///|
/// A rule together with the addresses it effectively decides.
pub struct EffectiveRule {
  idx : Int32
  action : PolicyAction
  owns : Array[Network]
}

///|
/// Expand the ordered rule set into disjoint per-rule ownership blocks.
pub fn policy_effective(rules : Array[Rule]) -> Array[EffectiveRule] {
  let out : Array[EffectiveRule] = []
  for i = 0; i < rules.length(); i = i + 1 {
    let owns = owned_by(rules, i)
    if owns.length() > 0 {
      out.push({ idx: i, action: rules[i].action, owns, })
    }
  }
  out
}

///|
/// Final allowed address set under first-match semantics.
pub fn policy_allowed(rules : Array[Rule]) -> Array[Network] {
  let acc : Array[Network] = []
  for e in policy_effective(rules) {
    match e.action {
      Allow =>
        for n in e.owns {
          acc.push(n)
        }
      Deny => ()
    }
  }
  network_union(acc, [])
}

///|
/// Final denied address set under first-match semantics.
pub fn policy_denied(rules : Array[Rule]) -> Array[Network] {
  let acc : Array[Network] = []
  for e in policy_effective(rules) {
    match e.action {
      Deny =>
        for n in e.owns {
          acc.push(n)
        }
      Allow => ()
    }
  }
  network_union(acc, [])
}

///|
/// Addresses named by both an allow rule and a deny rule. In an unordered
/// set algebra these are merely overlaps; in an ordered policy they are the
/// zones where rule order changes the outcome.
pub fn policy_conflicts(rules : Array[Rule]) -> Array[Network] {
  let zones : Array[Network] = []
  for i = 0; i < rules.length(); i = i + 1 {
    for j = i + 1; j < rules.length(); j = j + 1 {
      if !action_eq(rules[i].action, rules[j].action) {
        for n in network_intersection(rules[i].set, rules[j].set) {
          zones.push(n)
        }
      }
    }
  }
  network_union(zones, [])
}

///|
/// Addresses whose final action would change if rule `idx` were removed.
/// Later rules with the same action do not count as a fallback, because
/// first-match stops at the earliest match.
pub fn rule_impact(rules : Array[Rule], idx : Int32) -> Array[Network] {
  if idx < 0 || idx >= rules.length() {
    return []
  }
  let mut remaining = owned_by(rules, idx)
  let changed : Array[Network] = []
  for j = idx + 1; j < rules.length(); j = j + 1 {
    if remaining.length() == 0 {
      break
    }
    let hit = network_intersection(remaining, rules[j].set)
    if !action_eq(rules[j].action, rules[idx].action) {
      for n in hit {
        changed.push(n)
      }
    }
    remaining = network_difference(remaining, rules[j].set)
  }
  // Anything left falls through to the implicit default (deny).
  match rules[idx].action {
    Allow =>
      for n in remaining {
        changed.push(n)
      }
    Deny => ()
  }
  network_union(changed, [])
}

///|
/// Index of the first rule whose address family differs from `version`,
/// or `-1` when every rule belongs to the requested family.
///
/// Real platforms evaluate IPv4 and IPv6 traffic separately (AWS NACL
/// documentation states this explicitly), so auditing a rule set that
/// mixes families under a single label would produce a misleading report.
pub fn policy_family_mismatch(
  rules : Array[Rule],
  version : IPVersion,
) -> Int32 {
  for i = 0; i < rules.length(); i = i + 1 {
    for n in rules[i].set {
      let same = match (n.version, version) {
        (V4, V4) => true
        (V6, V6) => true
        _ => false
      }
      if !same {
        return i
      }
    }
  }
  -1
}

///|
/// Human-readable ordered-policy audit report.
pub fn policy_diagnose(rules : Array[Rule], version : IPVersion) -> String {
  let v = match version {
    V4 => "v4"
    V6 => "v6"
  }
  let mut out = "== policy audit (first-match, \{v}) ==\n"
  out = out + "rules = \{rules.length()}\n"
  for i = 0; i < rules.length(); i = i + 1 {
    let tag = if is_dead_rule(rules, i) {
      "DEAD (fully shadowed)"
    } else {
      "active"
    }
    out = out +
      "[\{i}] \{action_text(rules[i].action)} \{networks_to_text(rules[i].set)} -> \{tag}\n"
  }
  out = out + "effective allow = \{networks_to_text(policy_allowed(rules))}\n"
  out = out + "effective deny  = \{networks_to_text(policy_denied(rules))}\n"
  out = out + "conflict zones = \{networks_to_text(policy_conflicts(rules))}\n"
  out = out + "default action = deny"
  out
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

///|
test "policy family mismatch detects cross-family rules" {
  let rules = match parse_rules("allow 10.0.0.0/8\ndeny 2001:db8::/32") {
    Ok(v) => v
    Err(_) => panic()
  }
  inspect(policy_family_mismatch(rules, V4), content="1")
  inspect(policy_family_mismatch(rules, V6), content="0")
  let pure = match parse_rules("allow 10.0.0.0/8\ndeny 10.1.0.0/16") {
    Ok(v) => v
    Err(_) => panic()
  }
  inspect(policy_family_mismatch(pure, V4), content="-1")
}

///|
test "parse_rules rejects extra tokens instead of silently dropping CIDRs" {
  match parse_rules("allow 10.0.0.0/8 192.168.0.0/16") {
    Err(_) => inspect(true, content="true")
    Ok(_) => inspect(false, content="true")
  }
  // Comma-separated form remains the single supported multi-CIDR syntax.
  match parse_rules("allow 10.0.0.0/8,192.168.0.0/16") {
    Ok(r) => inspect(r[0].set.length(), content="2")
    Err(_) => inspect(false, content="true")
  }
}

///|
test "parse_rules accepts ipset line protocol and allow/deny prefixes" {
  let text = "allow 10.0.0.0/8\n# a comment\ndeny 10.1.0.0/16,192.168.0.0/16\n172.16.0.0/12\n\n"
  let rules = match parse_rules(text) {
    Ok(v) => v
    Err(_) => panic()
  }
  inspect(rules.length(), content="3")
  match rules[0].action {
    Allow => inspect(true, content="true")
    _ => inspect(false, content="true")
  }
  match rules[1].action {
    Deny => inspect(true, content="true")
    _ => inspect(false, content="true")
  }
  inspect(rules[1].set.length(), content="2")
  // bare line defaults to allow, same as an ipset address list
  match rules[2].action {
    Allow => inspect(true, content="true")
    _ => inspect(false, content="true")
  }
}

///|
test "first-match ownership and dead rule detection" {
  let rules = [
    Rule::new(Allow, [net_ok("10.0.0.0/8")], ""),
    Rule::new(Deny, [net_ok("10.1.0.0/16")], ""),
  ]
  // rule 1 is entirely inside rule 0, so it can never be reached
  inspect(is_dead_rule(rules, 0), content="false")
  inspect(is_dead_rule(rules, 1), content="true")
  inspect(networks_to_text(shadow_of(rules, 1)), content="10.1.0.0/16")
  inspect(owned_by(rules, 1).length(), content="0")
  // effective allow is just the first rule
  inspect(networks_to_text(policy_allowed(rules)), content="10.0.0.0/8")
  inspect(policy_denied(rules).length(), content="0")
  // removing rule 0 changes the action on its whole /8
  inspect(networks_to_text(rule_impact(rules, 0)), content="10.0.0.0/8")
  // removing the dead rule changes nothing
  inspect(rule_impact(rules, 1).length(), content="0")
}

///|
test "conflict zones are ordered allow/deny overlaps" {
  let rules = [
    Rule::new(Allow, [net_ok("10.0.0.0/8")], ""),
    Rule::new(Deny, [net_ok("10.1.0.0/16")], ""),
    Rule::new(Allow, [net_ok("192.168.0.0/24")], ""),
  ]
  inspect(networks_to_text(policy_conflicts(rules)), content="10.1.0.0/16")
}

///|
test "first later match decides impact, not a same-action rule behind it" {
  let rules = [
    Rule::new(Allow, [net_ok("192.168.0.0/16")], ""),
    Rule::new(Allow, [net_ok("10.1.0.0/16")], ""),
    Rule::new(Deny, [net_ok("10.1.0.0/16")], ""),
  ]
  // the first later rule matching 10.1.0.0/16 is a deny, so removing rule 1
  // changes the outcome even though an allow rule also covers that block
  inspect(networks_to_text(rule_impact(rules, 1)), content="10.1.0.0/16")
  // a same-action rule as the first later match does act as a fallback
  let same = [
    Rule::new(Allow, [net_ok("192.168.0.0/16")], ""),
    Rule::new(Allow, [net_ok("10.1.0.0/16")], ""),
    Rule::new(Allow, [net_ok("10.1.0.0/16")], ""),
  ]
  inspect(rule_impact(same, 1).length(), content="0")
}
