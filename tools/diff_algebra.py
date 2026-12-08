import ipaddress, random, subprocess, sys

random.seed(20261208)

def gen_nets(fam, n):
    out=[]
    for _ in range(n):
        width = 32 if fam==4 else 128
        p = random.randint(0, width)
        base = random.getrandbits(width)
        out.append(str(ipaddress.ip_network((base,p), strict=False)))
    return out

def to_ivs(nets):
    """nets -> sorted disjoint integer intervals [(lo,hi,version)]"""
    ivs=[]
    for n in nets:
        ivs.append((int(n.network_address), int(n.broadcast_address), n.version))
    ivs.sort()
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
        for x in ipaddress.summarize_address_range(cls(lo), cls(hi)):
            out.append(x)
    return out

def ref_inter(a,b):
    A=to_ivs(a); B=to_ivs(b); res=[]
    i=j=0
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
    return ivs_to_cidrs(res)

def ref_diff(a,b):
    A=to_ivs(a); B=to_ivs(b); res=[]
    for x in A:
        cur=x[0]; pieces=[]
        for y in B:
            if y[2]!=x[2]: continue
            if y[1] < cur: continue
            if y[0] > x[1]: break
            if y[0] > cur:
                pieces.append((cur, y[0]-1, x[2]))
            cur = y[1]+1
            if cur > x[1]: break
        if cur <= x[1]:
            pieces.append((cur, x[1], x[2]))
        res.extend(pieces)
    return ivs_to_cidrs(res)

def fmt(nets):
    return ", ".join(str(n) for n in nets)

def run(args):
    r=subprocess.run(["moon","run","cmd","--"]+args, capture_output=True, text=True)
    return r.stdout.strip()

cases=[]
for _ in range(300):
    fam=random.choice([4,6])
    cases.append((fam, gen_nets(fam, random.randint(1,5)), gen_nets(fam, random.randint(1,5))))

bad=0; checked=0
for fam,a,b in cases:
    na=[ipaddress.ip_network(x) for x in a]
    nb=[ipaddress.ip_network(x) for x in b]
    for op, ref in (("inter", ref_inter), ("diff", ref_diff)):
        exp = fmt(ref(na,nb))
        got = run([op, ",".join(a), ",".join(b)])
        checked += 1
        if got != exp:
            bad += 1
            print(f"{op.upper()} MISMATCH fam={fam}")
            print("  a  =", a)
            print("  b  =", b)
            print("  exp=", exp)
            print("  got=", got)
            if bad >= 3: sys.exit(1)

print(f"checked={checked} mismatches={bad}")
