// Copyright 2026 MoonBit Hackathon contributor
// Licensed under the Apache License, Version 2.0.

///|
/// Action of an ordered security-group / firewall rule.
pub enum PolicyAction {
  Allow
  Deny
}

///|
pub impl Eq for PolicyAction with fn equal(self, other) {
  action_eq(self, other)
}

///|
pub impl Compare for PolicyAction with fn compare(self, other) {
  match (self, other) {
    (Allow, Allow) => 0
    (Deny, Deny) => 0
    (Allow, Deny) => -1
    (Deny, Allow) => 1
  }
}

///|
pub impl Hash for PolicyAction with fn hash(self) {
  match self {
    Allow => 0
    Deny => 1
  }
}

///|
pub impl Hash for PolicyAction with fn hash_combine(self, hasher) {
  hasher.combine_int(
    match self {
      Allow => 0
      Deny => 1
    },
  )
}

///|
pub impl Show for PolicyAction with fn output(self, logger) {
  logger.write_string(action_text(self))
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
/// Split a line into whitespace-separated tokens. Space, tab and carriage
/// return all separate tokens, so a rule file saved with CRLF line endings
/// (the Windows default) or indented with tabs parses identically to one
/// saved with LF and spaces.
fn tokenize(line : String) -> Array[String] {
  let out : Array[String] = []
  let mut current = ""
  let mut has = false
  for i = 0; i < line.length(); i = i + 1 {
    let ch = Int32::unsafe_to_char(line[i].to_int())
    if is_blank(ch) {
      if has {
        out.push(current)
        current = ""
        has = false
      }
    } else {
      current = current + ch.to_string()
      has = true
    }
  }
  if has {
    out.push(current)
  }
  out
}

///|
/// Trim leading and trailing blanks from a comment body.
fn trim_blanks(text : String) -> String {
  let mut start = 0
  let mut stop = text.length()
  while start < stop && is_blank(Int32::unsafe_to_char(text[start].to_int())) {
    start = start + 1
  }
  while stop > start && is_blank(Int32::unsafe_to_char(text[stop - 1].to_int())) {
    stop = stop - 1
  }
  text[start:stop].to_owned()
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
///
/// A trailing `# ...` comment becomes the rule's `label` and is echoed in the
/// audit report, so an operator can map a reported dead rule back to the line
/// they wrote. CRLF line endings and tab indentation are accepted.
pub fn parse_rules(text : String) -> Result[Array[Rule], String] {
  let out : Array[Rule] = []
  for raw in text.split("\n").collect() {
    let pieces = raw.split("#").collect()
    let line = pieces[0].to_owned()
    let label = if pieces.length() > 1 {
      trim_blanks(pieces[1].to_owned())
    } else {
      ""
    }
    let tokens = tokenize(line)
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
    out.push(Rule::new(action, set, label))
  }
  Ok(out)
}

///|
/// Normalised intervals of every rule, computed once.
fn rule_intervals(rules : Array[Rule]) -> Array[Array[AddrInterval]] {
  let out : Array[Array[AddrInterval]] = []
  for r in rules {
    out.push(networks_to_intervals(r.set))
  }
  out
}

///|
/// An interval tagged with the action of the rule that first matches it.
priv struct TaggedInterval {
  iv : AddrInterval
  action : PolicyAction
}

///|
/// `a \ b` for tagged intervals; every survivor keeps its own action.
/// Both inputs must be sorted and pairwise disjoint, as produced by
/// `normalise_intervals` and `suffix_first_match`.
fn tagged_difference(
  a : Array[TaggedInterval],
  b : Array[AddrInterval],
) -> Array[TaggedInterval] {
  let out : Array[TaggedInterval] = []
  let mut j = 0
  for x in a {
    let rx = version_rank(x.iv.version)
    while j < b.length() {
      let y = b[j]
      let ry = version_rank(y.version)
      if ry < rx || (ry == rx && u128_cmp(y.hi, x.iv.lo) < 0) {
        j = j + 1
      } else {
        break
      }
    }
    let mut lo = x.iv.lo
    let mut exhausted = false
    let mut k = j
    while k < b.length() {
      let y = b[k]
      if version_rank(y.version) != rx || u128_cmp(y.lo, x.iv.hi) > 0 {
        break
      }
      if u128_cmp(y.lo, lo) > 0 {
        match u128_pred(y.lo) {
          Some(gap_hi) =>
            out.push({
              iv: AddrInterval::new(x.iv.version, lo, gap_hi),
              action: x.action,
            })
          None => ()
        }
      }
      match u128_succ(y.hi) {
        None => {
          exhausted = true
          break
        }
        Some(next_lo) =>
          if u128_cmp(next_lo, x.iv.hi) > 0 {
            exhausted = true
            break
          } else {
            lo = next_lo
          }
      }
      k = k + 1
    }
    if !exhausted {
      out.push({
        iv: AddrInterval::new(x.iv.version, lo, x.iv.hi),
        action: x.action,
      })
    }
    while j < b.length() {
      let y = b[j]
      if version_rank(y.version) == rx && u128_cmp(y.hi, x.iv.hi) <= 0 {
        j = j + 1
      } else {
        break
      }
    }
  }
  out
}

///|
/// Merge two sorted, pairwise-disjoint tagged arrays into one sorted array.
/// The inputs are disjoint from each other by construction, so no interval
/// needs to be split; this only interleaves them.
fn tagged_merge(
  a : Array[TaggedInterval],
  b : Array[TaggedInterval],
) -> Array[TaggedInterval] {
  let out : Array[TaggedInterval] = []
  let mut i = 0
  let mut j = 0
  while i < a.length() && j < b.length() {
    if interval_cmp(a[i].iv, b[j].iv) <= 0 {
      out.push(a[i])
      i = i + 1
    } else {
      out.push(b[j])
      j = j + 1
    }
  }
  while i < a.length() {
    out.push(a[i])
    i = i + 1
  }
  while j < b.length() {
    out.push(b[j])
    j = j + 1
  }
  out
}

///|
/// For every index `i`, the addresses covered by rules `[i, n)` tagged with
/// the action of the *first* rule in that range covering them.
///
/// This is the mirror image of `prefix_intervals`: walking backwards, rule
/// `j` claims its own addresses and the already-tagged tail loses them. With
/// this structure the "what happens if rule `i` is removed" question becomes
/// one linear scan of `suffix[i + 1]`, instead of walking every later rule.
fn suffix_first_match(
  per_rule : Array[Array[AddrInterval]],
  rules : Array[Rule],
) -> Array[Array[TaggedInterval]] {
  let n = per_rule.length()
  let out : Array[Array[TaggedInterval]] = []
  for i = 0; i <= n; i = i + 1 {
    out.push([])
  }
  let mut acc : Array[TaggedInterval] = []
  let mut j = n - 1
  while j >= 0 {
    let own : Array[TaggedInterval] = []
    for iv in per_rule[j] {
      own.push({ iv, action: rules[j].action, })
    }
    acc = tagged_merge(own, tagged_difference(acc, per_rule[j]))
    out[j] = acc
    j = j - 1
  }
  out
}

///|
/// Addresses of `owns` whose outcome changes when the owning rule is removed.
///
/// `tagged` is the first-match labelling of all later rules. Three cases
/// contribute: an address matched by a later rule of the opposite action; an
/// address matched by a later rule of the same action does not; and an
/// address no later rule matches falls through to the implicit default
/// (deny), so it changes only when the removed rule was an allow.
fn tagged_impact(
  owns : Array[AddrInterval],
  tagged : Array[TaggedInterval],
  action : PolicyAction,
) -> Array[AddrInterval] {
  let changed : Array[AddrInterval] = []
  let mut j = 0
  for x in owns {
    let rx = version_rank(x.version)
    while j < tagged.length() {
      let y = tagged[j]
      let ry = version_rank(y.iv.version)
      if ry < rx || (ry == rx && u128_cmp(y.iv.hi, x.lo) < 0) {
        j = j + 1
      } else {
        break
      }
    }
    let mut lo = x.lo
    let mut exhausted = false
    let mut k = j
    while k < tagged.length() {
      let y = tagged[k]
      if version_rank(y.iv.version) != rx || u128_cmp(y.iv.lo, x.hi) > 0 {
        break
      }
      if u128_cmp(y.iv.lo, lo) > 0 {
        // Nothing later matches this gap: it falls through to the default.
        match u128_pred(y.iv.lo) {
          Some(gap_hi) =>
            if action_eq(action, Allow) {
              changed.push(AddrInterval::new(x.version, lo, gap_hi))
            }
          None => ()
        }
      }
      let ov_lo = if u128_cmp(y.iv.lo, lo) > 0 { y.iv.lo } else { lo }
      let ov_hi = if u128_cmp(y.iv.hi, x.hi) < 0 { y.iv.hi } else { x.hi }
      if u128_cmp(ov_lo, ov_hi) <= 0 && !action_eq(y.action, action) {
        changed.push(AddrInterval::new(x.version, ov_lo, ov_hi))
      }
      match u128_succ(y.iv.hi) {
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
    if !exhausted && action_eq(action, Allow) {
      changed.push(AddrInterval::new(x.version, lo, x.hi))
    }
  }
  changed
}

///|
/// Cumulative union of all rules before each index, as normalised intervals.
///
/// `prefix[i]` is the union of rules `[0, i)`. Building it incrementally makes
/// each step a linear merge against the previous prefix instead of re-unioning
/// every earlier rule from scratch, which is what made auditing a large rule
/// set quadratic.
fn prefix_intervals(
  per_rule : Array[Array[AddrInterval]],
) -> Array[Array[AddrInterval]] {
  let out : Array[Array[AddrInterval]] = []
  let mut acc : Array[AddrInterval] = []
  out.push(acc)
  for ivs in per_rule {
    let next : Array[AddrInterval] = []
    for iv in acc {
      next.push(iv)
    }
    for iv in ivs {
      next.push(iv)
    }
    acc = normalise_intervals(next)
    out.push(acc)
  }
  out
}

///|
/// Portion of rule `idx` already claimed by an earlier rule. Under
/// first-match semantics this portion can never be decided by rule `idx`.
pub fn shadow_of(rules : Array[Rule], idx : Int32) -> Array[Network] {
  if idx < 0 || idx >= rules.length() {
    return []
  }
  intervals_to_networks(
    intervals_intersection(
      networks_to_intervals(rules[idx].set),
      prefix_intervals(rule_intervals(rules))[idx],
    ),
  )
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
  intervals_to_networks(
    intervals_difference(
      networks_to_intervals(rules[idx].set),
      prefix_intervals(rule_intervals(rules))[idx],
    ),
  )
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
  let per_rule = rule_intervals(rules)
  let prefix = prefix_intervals(per_rule)
  for i = 0; i < rules.length(); i = i + 1 {
    let owns = intervals_to_networks(
      intervals_difference(per_rule[i], prefix[i]),
    )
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
///
/// An address is a conflict zone exactly when it is covered by at least one
/// allow rule and at least one deny rule, so the result is the intersection
/// of the two per-action unions. The previous implementation compared every
/// pair of rules with differing actions, which is O(n^2) intersections; for
/// 800 mixed rules that pair loop dominated the audit. Grouping by action
/// first makes it a single linear merge.
pub fn policy_conflicts(rules : Array[Rule]) -> Array[Network] {
  let allow_iv : Array[AddrInterval] = []
  let deny_iv : Array[AddrInterval] = []
  for r in rules {
    let target = match r.action {
      Allow => allow_iv
      Deny => deny_iv
    }
    for iv in networks_to_intervals(r.set) {
      target.push(iv)
    }
  }
  intervals_to_networks(
    intervals_intersection(
      normalise_intervals(allow_iv),
      normalise_intervals(deny_iv),
    ),
  )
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
/// Per-rule audit record produced by `policy_audit`.
pub struct RuleAudit {
  idx : Int32
  action : PolicyAction
  label : String
  shadow : Array[Network]
  owns : Array[Network]
  dead : Bool
  impact : Array[Network]
}

///|
/// Audit every rule in one pass.
///
/// The per-rule helpers (`shadow_of`, `owned_by`, `rule_impact`) each rebuild
/// the prefix unions from scratch, so calling them in a loop over `n` rules is
/// quadratic. This function builds the prefix structure once and reuses it for
/// all rules, which is what the CLI and `policy_diagnose` use.
pub fn policy_audit(rules : Array[Rule]) -> Array[RuleAudit] {
  let per_rule = rule_intervals(rules)
  let prefix = prefix_intervals(per_rule)
  let suffix = suffix_first_match(per_rule, rules)
  let out : Array[RuleAudit] = []
  for i = 0; i < rules.length(); i = i + 1 {
    let shadow_iv = intervals_intersection(per_rule[i], prefix[i])
    let owns_iv = intervals_difference(per_rule[i], prefix[i])
    let changed = tagged_impact(owns_iv, suffix[i + 1], rules[i].action)
    out.push({
      idx: i,
      action: rules[i].action,
      label: rules[i].label,
      shadow: intervals_to_networks(shadow_iv),
      owns: intervals_to_networks(owns_iv),
      dead: shadow_iv.length() > 0 && owns_iv.length() == 0,
      impact: intervals_to_networks(changed),
    })
  }
  out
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
  for a in policy_audit(rules) {
    let tag = if a.dead { "DEAD (fully shadowed)" } else { "active" }
    let suffix = if a.label.length() > 0 { "  # \{a.label}" } else { "" }
    out = out +
      "[\{a.idx}] \{action_text(a.action)} \{networks_to_text(rules[a.idx].set)} -> \{tag}\{suffix}\n"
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
/// Regression: a rule file saved on Windows uses CRLF line endings, and
/// hand-edited files are often indented with tabs. Both used to be rejected
/// with a confusing "prefix length contains a non-digit" error, because only
/// the space character separated tokens.
test "parse_rules accepts CRLF line endings and tab separators" {
  let crlf = match parse_rules("allow 10.0.0.0/8\r\ndeny 10.1.0.0/16\r\n") {
    Ok(v) => v
    Err(_) => panic()
  }
  inspect(crlf.length(), content="2")
  inspect(networks_to_text(crlf[0].set), content="10.0.0.0/8")
  inspect(networks_to_text(crlf[1].set), content="10.1.0.0/16")
  match crlf[1].action {
    Deny => inspect(true, content="true")
    _ => inspect(false, content="true")
  }
  let tabs = match parse_rules("allow\t10.0.0.0/8\n\tdeny\t10.1.0.0/16\n") {
    Ok(v) => v
    Err(_) => panic()
  }
  inspect(tabs.length(), content="2")
  inspect(networks_to_text(tabs[1].set), content="10.1.0.0/16")
  // A stray CR must not split a CIDR into two tokens on one line.
  match parse_rules("allow 10.0.0.0/8 192.168.0.0/16\r\n") {
    Err(_) => inspect(true, content="true")
    Ok(_) => inspect(false, content="true")
  }
}

///|
/// A trailing `#` comment becomes the rule label and is echoed in the report,
/// so a reported dead rule can be mapped back to the line the operator wrote.
test "rule comment becomes a label shown in the audit report" {
  let rules = match
    parse_rules(
      "allow 10.0.0.0/8  # corp network\ndeny 10.1.0.0/16 # guest block\n",
    ) {
    Ok(v) => v
    Err(_) => panic()
  }
  inspect(rules[0].label, content="corp network")
  inspect(rules[1].label, content="guest block")
  let report = policy_diagnose(rules, V4)
  inspect(
    report.contains("-> DEAD (fully shadowed)  # guest block"),
    content="true",
  )
  // A rule with no comment has an empty label and no trailing marker.
  let plain = match parse_rules("allow 10.0.0.0/8") {
    Ok(v) => v
    Err(_) => panic()
  }
  inspect(plain[0].label, content="")
  inspect(
    policy_diagnose(plain, V4).contains("[0] allow 10.0.0.0/8 -> active\n"),
    content="true",
  )
}

///|
/// `policy_audit` must agree with the per-rule helpers it replaces.
test "policy_audit matches the per-rule helpers" {
  let rules = match
    parse_rules(
      "allow 10.0.0.0/8\ndeny 10.1.0.0/16\nallow 192.168.0.0/24\ndeny 192.168.0.128/25\ndeny 172.16.0.0/12",
    ) {
    Ok(v) => v
    Err(_) => panic()
  }
  let audit = policy_audit(rules)
  inspect(audit.length(), content="5")
  for a in audit {
    inspect(
      networks_to_text(a.shadow) == networks_to_text(shadow_of(rules, a.idx)),
      content="true",
    )
    inspect(
      networks_to_text(a.owns) == networks_to_text(owned_by(rules, a.idx)),
      content="true",
    )
    inspect(a.dead == is_dead_rule(rules, a.idx), content="true")
    inspect(
      networks_to_text(a.impact) == networks_to_text(rule_impact(rules, a.idx)),
      content="true",
    )
  }
  // rule 1 and rule 3 are fully shadowed by earlier allow rules
  inspect(audit[1].dead, content="true")
  inspect(audit[3].dead, content="true")
  inspect(audit[0].dead, content="false")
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

///|
/// `policy_conflicts` is now computed as (union of allow sets) intersect
/// (union of deny sets) instead of comparing every rule pair. This checks the
/// two agree on shapes that exercise both: several rules per action, partial
/// overlaps, and a rule whose set is split across multiple CIDRs.
test "policy_conflicts equals per-action union intersection" {
  let rules = [
    Rule::new(Allow, [net_ok("10.0.0.0/8"), net_ok("192.168.0.0/16")], ""),
    Rule::new(Deny, [net_ok("10.1.0.0/16")], ""),
    Rule::new(Allow, [net_ok("172.16.0.0/12")], ""),
    Rule::new(Deny, [net_ok("192.168.1.0/24"), net_ok("172.20.0.0/16")], ""),
  ]
  // pairwise reference: every (allow, deny) pair intersected, then unioned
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
  inspect(
    networks_to_text(policy_conflicts(rules)),
    content=networks_to_text(network_union(zones, [])),
  )
  // A single-action rule set has no conflict zones at all.
  let only_allow = [
    Rule::new(Allow, [net_ok("10.0.0.0/8")], ""),
    Rule::new(Allow, [net_ok("10.1.0.0/16")], ""),
  ]
  inspect(policy_conflicts(only_allow).length(), content="0")
}

///|
/// `policy_audit` derives impact from the suffix first-match labelling rather
/// than walking every later rule. This cross-checks the two on a rule set
/// where a later same-action rule sits behind a different-action rule, and
/// where an address falls through to the implicit default.
test "suffix-based impact matches the per-rule walk" {
  let rules = [
    Rule::new(Allow, [net_ok("10.0.0.0/8")], ""),
    Rule::new(Deny, [net_ok("10.1.0.0/16")], ""),
    Rule::new(Allow, [net_ok("10.1.0.0/16")], ""),
    Rule::new(Deny, [net_ok("192.168.0.0/16")], ""),
    Rule::new(Allow, [net_ok("172.16.0.0/12")], ""),
  ]
  let audit = policy_audit(rules)
  for a in audit {
    inspect(
      networks_to_text(a.impact) == networks_to_text(rule_impact(rules, a.idx)),
      content="true",
    )
  }
  // rule 0 owns 10.0.0.0/8 minus nothing; removing it drops to the default
  // deny except where rule 1 already denies, so impact is the whole /8.
  inspect(networks_to_text(audit[0].impact), content="10.0.0.0/8")
  // rule 1 is shadowed by rule 0, so removing it changes nothing.
  inspect(audit[1].impact.length(), content="0")
}

///|
test "PolicyAction implements the standard traits" {
  inspect(Allow == Allow, content="true")
  inspect(Allow == Deny, content="false")
  inspect(Show::to_string(Deny), content="deny")
  inspect(Compare::compare(Allow, Deny) < 0, content="true")
  let m : Map[PolicyAction, Int32] = Map([])
  m[Allow] = 1
  inspect(m.get(Allow) == Some(1), content="true")
  inspect(m.get(Deny) == None, content="true")
}
