import ipaddress, random, subprocess, sys

random.seed(424242)

def to_ivs(nets):
    ivs=sorted((int(n.network_address), int(n.broadcast_address), n.version) for n in nets)
    merged=[]
    for lo,hi,v in ivs:
        if merged and merged[-1][2]==v and lo <= merged[-1][1]+1:
            merged[-1]=(merged[-1][0], max(merged[-1][1],hi), v)
        else:
            merged.append((lo,hi,v))
    return merged

def ivs_to_cidrs(ivs):
    out=[]
    for lo,hi,v in ivs:
        cls = ipaddress.IPv4Address if v==4 else ipaddress.IPv6Address
        out.extend(ipaddress.summarize_address_range(cls(lo), cls(hi)))
    return out

def inter(A,B):
    res=[]; i=j=0
    while i<len(A) and j<len(B):
        x=A[i]; y=B[j]
        if x[2]!=y[2]:
            if x[2]<y[2]: i+=1
            else: j+=1
            continue
        lo=max(x[0],y[0]); hi=min(x[1],y[1])
        if lo<=hi: res.append((lo,hi,x[2]))
        if x[1]<=y[1]: i+=1
        else: j+=1
    return res

def diff(A,B):
    res=[]
    for x in A:
        cur=x[0]; pieces=[]
        for y in B:
            if y[2]!=x[2]: continue
            if y[1] < cur: continue
            if y[0] > x[1]: break
            if y[0] > cur: pieces.append((cur, y[0]-1, x[2]))
            cur = y[1]+1
            if cur > x[1]: break
        if cur <= x[1]: pieces.append((cur, x[1], x[2]))
        res.extend(pieces)
    return res

def norm(ivs):
    """Sort and merge overlapping/adjacent intervals -> canonical form."""
    ivs = sorted(ivs)
    m = []
    for lo, hi, v in ivs:
        if m and m[-1][2] == v and lo <= m[-1][1] + 1:
            m[-1] = (m[-1][0], max(m[-1][1], hi), v)
        else:
            m.append((lo, hi, v))
    return m

def fmt(ivs):
    # moon-ipaddr returns canonical minimal CIDR sets, so the reference must
    # merge adjacent/overlapping intervals too before comparing text.
    return ", ".join(str(n) for n in ivs_to_cidrs(norm(ivs)))

def audit(rules):
    """rules: list of (action, [Network]). first-match reference."""
    per=[to_ivs(s) for _,s in rules]
    prefix=[[]]
    acc=[]
    for ivs in per:
        nxt = acc + ivs
        nxt.sort()
        merged=[]
        for lo,hi,v in nxt:
            if merged and merged[-1][2]==v and lo <= merged[-1][1]+1:
                merged[-1]=(merged[-1][0], max(merged[-1][1],hi), v)
            else:
                merged.append((lo,hi,v))
        acc=merged
        prefix.append(acc)
    out=[]
    for i,(act,_) in enumerate(rules):
        shadow = inter(per[i], prefix[i])
        owns   = diff(per[i], prefix[i])
        dead   = len(shadow)>0 and len(owns)==0
        remaining = owns
        changed=[]
        for j in range(i+1, len(rules)):
            if not remaining: break
            hit = inter(remaining, per[j])
            if rules[j][0] != act:
                changed.extend(hit)
            remaining = diff(remaining, per[j])
        if act=="allow":
            changed.extend(remaining)
        out.append(dict(shadow=fmt(shadow), owns=fmt(owns),
                        dead=dead, impact=fmt(changed)))
    allow_ivs=[]; deny_ivs=[]
    for act,ivs in zip([r[0] for r in rules], per):
        tgt = allow_ivs if act=="allow" else deny_ivs
        tgt.extend(ivs)
    def norm(ivs):
        ivs=sorted(ivs); m=[]
        for lo,hi,v in ivs:
            if m and m[-1][2]==v and lo<=m[-1][1]+1:
                m[-1]=(m[-1][0],max(m[-1][1],hi),v)
            else: m.append((lo,hi,v))
        return m
    eff_allow=[]; eff_deny=[]
    for i,(act,_) in enumerate(rules):
        owns = diff(per[i], prefix[i])
        (eff_allow if act=="allow" else eff_deny).extend(owns)
    return out, fmt(norm(eff_allow)), fmt(norm(eff_deny)), fmt(inter(norm(allow_ivs), norm(deny_ivs)))

def gen_rules(fam, n):
    width = 32 if fam==4 else 128
    rules=[]
    for _ in range(n):
        p = random.randint(0, width)
        base = random.getrandbits(width)
        net = ipaddress.ip_network((base,p), strict=False)
        act = random.choice(["allow","deny"])
        rules.append((act,[net]))
    return rules

def run(args):
    r=subprocess.run(["moon","run","cmd","--"]+args, capture_output=True, text=True)
    return r.stdout

bad=0; checked=0
for case in range(150):
    fam=random.choice([4,6])
    rules=gen_rules(fam, random.randint(2,6))
    text=";".join(f"{a} {','.join(str(n) for n in s)}" for a,s in rules)
    ref_rows, ref_allow, ref_deny, ref_conf = audit(rules)
    out = run(["policy", f"v{fam}", text])
    if out.startswith("error:"):
        print("CLI ERROR:", out.strip()); bad+=1
        if bad>=3: sys.exit(1)
        continue
    checked+=1
    for i,row in enumerate(ref_rows):
        want = f"rule[{i}] shadow = {row['shadow']} | dead = {str(row['dead']).lower()} | impact = {row['impact']}"
        if want not in out:
            bad+=1
            print(f"ROW MISMATCH case={case} fam={fam} rule={i}")
            print("  rules=", text)
            print("  want =", want)
            for line in out.splitlines():
                if line.startswith(f"rule[{i}]"): print("  got  =", line)
            if bad>=3: sys.exit(1)
    for label, want in (("effective allow", ref_allow), ("effective deny", ref_deny), ("conflict zones", ref_conf)):
        line = [l for l in out.splitlines() if l.startswith(label)]
        got = line[0].split("=",1)[1].strip() if line else "<missing>"
        if got != want:
            bad+=1
            print(f"{label.upper()} MISMATCH case={case} fam={fam}")
            print("  rules=", text)
            print("  exp=", want); print("  got=", got)
            if bad>=3: sys.exit(1)

print(f"policy cases={checked} mismatches={bad}")
