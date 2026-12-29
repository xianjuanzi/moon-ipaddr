# examples

`audit` is a runnable downstream sample of `xianjuanzi/moon-ipaddr`.

It imports nothing but the published package, so it doubles as a compile-time
proof that the public API is usable from outside the module — the same check
that the 0.7.0 review performed with a throwaway probe package, now permanent
and covered by CI.

## Run

```bash
moon run examples/audit
```

## What it demonstrates

1. **Ordered policy audit** — a five-rule security-group style rule set is
   parsed from the ipset-compatible line protocol (including `#` labels), then
   audited with first-match semantics: which rules are dead, what each rule is
   shadowed by, what it still owns, and what would be decided differently if it
   were deleted.
2. **CIDR set algebra** — union, intersection, difference, whole-family
   complement, five-valued relation, address counting and membership.
3. **Canonical rendering** — RFC 5952 IPv6 output, IPv4-mapped mixed notation,
   and rejection of a leading-zero octet.
4. **Composability** — `sort()`, `Map` keyed by `Network`, and `==` on the
   library types.

## Golden output

The expected output is committed as `audit.expected.txt` and compared
byte-for-byte by the `build-and-test` job on Linux, macOS and Windows:

```bash
moon run examples/audit > audit.out 2>&1
diff -u examples/audit.expected.txt audit.out
```

If a change to the library alters the sample's output, the diff fails and the
golden file has to be updated deliberately — the example can never drift away
from what the README shows.
