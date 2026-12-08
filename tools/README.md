# Differential test scripts

Reference implementations for the differential testing described in
`TECHNICAL.md`. Each script drives the real CLI (`moon run cmd -- ...`) and
compares its output against an independent reference, so a passing run is
evidence about the shipped binary, not about an internal API.

| Script | Reference | Covers |
|---|---|---|
| `diff_parse.py` | CPython `ipaddress.ip_address` | address parsing and canonical rendering, valid and invalid literals |
| `diff_algebra.py` | Integer-interval model over `ipaddress.summarize_address_range` | `inter` and `diff` on random IPv4/IPv6 CIDR sets |
| `diff_policy.py` | Independent first-match engine over integer intervals | shadow / owns / dead / impact per rule, plus effective allow, effective deny and conflict zones |

## Running

```bash
export PATH="/d/workbuddywork/.tools/moon/bin:$PATH"
cd /d/workbuddywork/moon-ipaddr
python tools/diff_parse.py
python tools/diff_algebra.py
python tools/diff_policy.py
```

Each script prints `cases=<n> mismatches=<k>` and exits non-zero after a small
number of mismatches, printing the failing inputs and both outputs.

## Notes on the references

The references deliberately do not reuse this project's algorithms:

- `diff_algebra.py` and `diff_policy.py` reduce CIDR sets to sorted, merged
  integer intervals and operate on those, rather than on CIDR blocks.
- `diff_policy.py` implements first-match by walking the rule list in order and
  subtracting earlier coverage, which is a different formulation from the
  prefix-union structure in `ipaddr/policy.mbt`.

Both references normalise their output (merge adjacent intervals, sort) before
comparing, because the library returns canonical minimal CIDR sets. An earlier
revision of the policy reference did not normalise and reported false
mismatches where two adjacent impact intervals were emitted separately.

Seeds are fixed, so a run is reproducible. Change the seed to explore further.
