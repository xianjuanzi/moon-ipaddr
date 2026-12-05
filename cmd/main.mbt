// Copyright 2026 MoonBit Hackathon contributor
// Licensed under the Apache License, Version 2.0.

///|
fn net_set(text : String) -> Array[@ipaddr.Network] {
  let out : Array[@ipaddr.Network] = []
  for part in text.split(",").collect() {
    let t = part.to_owned()
    match @ipaddr.parse_network(t) {
      Ok(n) => out.push(n)
      Err(e) => {
        println("invalid CIDR \{t}: \{e}")
        panic()
      }
    }
  }
  out
}

///|
fn help() -> Unit {
  println("moon-ipaddr CLI")
  println("  parse <address>              parse and canonicalise an IP address")
  println("  cidr <address/prefix>        parse and canonicalise a CIDR")
  println("  check <address> <cidr>       membership test")
  println("  union <cidr,cidr> <cidr,..>  union of two CIDR sets")
  println("  inter <cidr,cidr> <cidr,..>  intersection of two CIDR sets")
  println("  diff <cidr,cidr> <cidr,..>   difference A \\ B")
  println("  summary <cidr,cidr,..>       summarise a CIDR set")
  println("  diagnose <cidr,cidr> <cidr,..> explain relation of two CIDR sets")
  println("  demo                         run all operations")
}

///|
fn demo() -> Unit {
  println("== moon-ipaddr demo ==")
  let a = net_set("10.0.0.0/8,192.168.0.0/16")
  let b = net_set("10.1.0.0/16")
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
fn parse_demo_addr() -> @ipaddr.IPAddr {
  match @ipaddr.parse_ip("10.1.2.3") {
    Ok(v) => v
    Err(_) => panic()
  }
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
        let a = net_set(argv[2])
        let b = net_set(argv[3])
        let result = match argv[1] {
          "union" => @ipaddr.network_union(a, b)
          "inter" => @ipaddr.network_intersection(a, b)
          _ => @ipaddr.network_difference(a, b)
        }
        println(@ipaddr.networks_to_text(result))
      }
    "diagnose" =>
      if argv.length() < 4 {
        help()
      } else {
        println(@ipaddr.network_diagnose(net_set(argv[2]), net_set(argv[3])))
      }
    "summary" =>
      if argv.length() < 3 {
        help()
      } else {
        println(
          @ipaddr.networks_to_text(@ipaddr.network_union(net_set(argv[2]), [])),
        )
      }
    "demo" => demo()
    _ => help()
  }
}
