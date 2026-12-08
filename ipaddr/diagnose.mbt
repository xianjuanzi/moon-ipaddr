// Copyright 2026 MoonBit Hackathon contributor
// Licensed under the Apache License, Version 2.0.

///|
/// Status of two CIDR sets relative to each other.
pub enum Relation {
  Disjoint
  Subset
  Superset
  Equal
  Partial
}

///|
pub impl Eq for Relation with fn equal(self, other) {
  match (self, other) {
    (Disjoint, Disjoint) => true
    (Subset, Subset) => true
    (Superset, Superset) => true
    (Equal, Equal) => true
    (Partial, Partial) => true
    _ => false
  }
}

///|
pub impl Show for Relation with fn output(self, logger) {
  logger.write_string(relation_text(self))
}

///|
/// Classify the relation between two CIDR sets. Empty sets are handled
/// explicitly so that `[]` vs `[]` is Equal and `[]` is a Subset of any set.
pub fn network_relation(a : Array[Network], b : Array[Network]) -> Relation {
  let a_empty = a.length() == 0
  let b_empty = b.length() == 0
  if a_empty && b_empty {
    return Equal
  }
  if a_empty {
    return Subset
  }
  if b_empty {
    return Superset
  }
  let inter = network_intersection(a, b)
  if inter.length() == 0 {
    return Disjoint
  }
  let a_only = network_difference(a, b)
  let b_only = network_difference(b, a)
  if a_only.length() == 0 && b_only.length() == 0 {
    Equal
  } else if a_only.length() == 0 {
    Subset
  } else if b_only.length() == 0 {
    Superset
  } else {
    Partial
  }
}

///|
fn relation_text(r : Relation) -> String {
  match r {
    Disjoint => "DISJOINT (no overlapping address)"
    Subset => "SUBSET (A is contained in B)"
    Superset => "SUPERSET (B is contained in A)"
    Equal => "EQUAL (same address set)"
    Partial => "PARTIAL (overlap with exclusive parts)"
  }
}

///|
/// Render a human-readable diagnosis of two CIDR sets.
pub fn network_diagnose(a : Array[Network], b : Array[Network]) -> String {
  let inter = network_intersection(a, b)
  let a_only = network_difference(a, b)
  let b_only = network_difference(b, a)
  let relation = network_relation(a, b)
  "== CIDR diagnosis ==\n" +
  "A        = \{networks_to_text(a)}\n" +
  "B        = \{networks_to_text(b)}\n" +
  "overlap  = \{networks_to_text(inter)}\n" +
  "A only   = \{networks_to_text(a_only)}\n" +
  "B only   = \{networks_to_text(b_only)}\n" +
  "status   = \{relation_text(relation)}"
}

///|
test "network relation and diagnosis" {
  let a = [
    match parse_network("10.0.0.0/8") {
      Ok(n) => n
      Err(_) => panic()
    },
  ]
  let b = [
    match parse_network("10.1.0.0/16") {
      Ok(n) => n
      Err(_) => panic()
    },
  ]
  let c = [
    match parse_network("192.168.0.0/16") {
      Ok(n) => n
      Err(_) => panic()
    },
  ]
  match network_relation(a, b) {
    Superset => inspect(true, content="true")
    _ => inspect(false, content="true")
  }
  match network_relation(a, c) {
    Disjoint => inspect(true, content="true")
    _ => inspect(false, content="true")
  }
  let report = network_diagnose(a, b)
  inspect(report.contains("status   = SUPERSET"), content="true")
  let empty : Array[Network] = []
  match network_relation(empty, empty) {
    Equal => inspect(true, content="true")
    _ => inspect(false, content="true")
  }
  match network_relation(empty, a) {
    Subset => inspect(true, content="true")
    _ => inspect(false, content="true")
  }
  match network_relation(a, empty) {
    Superset => inspect(true, content="true")
    _ => inspect(false, content="true")
  }
}

///|
test "Relation implements Eq and Show" {
  inspect(Disjoint == Disjoint, content="true")
  inspect(Disjoint == Subset, content="false")
  inspect(Show::to_string(Subset), content="SUBSET (A is contained in B)")
}
