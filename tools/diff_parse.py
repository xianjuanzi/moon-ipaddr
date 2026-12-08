import ipaddress, random, subprocess, sys
random.seed(999)

def rand_v4():
    style = random.randint(0,5)
    if style==0: return ".".join(str(random.randint(0,255)) for _ in range(4))
    if style==1: return ".".join(str(random.randint(0,255)) for _ in range(random.randint(1,5)))
    if style==2: return "0"*random.randint(1,3)+"."+".".join(str(random.randint(0,255)) for _ in range(3))
    if style==3: return ".".join(str(random.choice([0,255,256,999,-1])) for _ in range(4))
    if style==4: return str(random.getrandbits(32))
    return "%d.%d.%d.%d" % tuple(random.randint(0,300) for _ in range(4))

def rand_v6():
    style = random.randint(0,5)
    if style==0:
        return ":".join("%x"%random.randint(0,0xFFFF) for _ in range(8))
    if style==1:
        g=[("%x"%random.randint(0,0xFFFF)) for _ in range(8)]
        i=random.randint(0,6); n=random.randint(1,8-i)
        return ":".join(g[:i])+"::"+":".join(g[i+n:])
    if style==2:
        return "::ffff:" + ".".join(str(random.randint(0,255)) for _ in range(4))
    if style==3:
        return "::" + "%x"%random.randint(0,0xFFFF)
    if style==4:
        return ":".join("%x"%random.randint(0,0xFFFF) for _ in range(random.randint(1,9)))
    return ":".join("%0*x"%(random.randint(1,5),random.randint(0,0xFFFF)) for _ in range(8))

def py_expected(s):
    try:
        a = ipaddress.ip_address(s)
        return str(a)
    except ValueError:
        return None

def run(arg):
    r=subprocess.run(["moon","run","cmd","--","parse",arg], capture_output=True, text=True)
    return r.stdout.strip()

bad=0; n=0
for _ in range(400):
    s = rand_v4() if random.random()<0.5 else rand_v6()
    exp = py_expected(s)
    got = run(s)
    n+=1
    if exp is None:
        if not got.startswith("error:"):
            bad+=1; print(f"EXPECTED ERROR: {s!r} got={got!r}")
    else:
        if got != exp:
            bad+=1; print(f"MISMATCH {s!r} exp={exp!r} got={got!r}")
    if bad>=5: sys.exit(1)

print(f"parse cases={n} mismatches={bad}")
