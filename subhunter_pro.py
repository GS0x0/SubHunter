#!/usr/bin/env python3
# Developer: GS | Mohamed Nasser (Egypt) - https://github.com/GS0x0
# License: MIT
"""SubHunter Pro (needs subhunter.py beside it). Authorized targets only. IPv4."""
import argparse, asyncio, json, os, random, re, socket, string, struct, time
import urllib.error, urllib.parse
import urllib.request
import subhunter as base

# ---------- retry + rate limit for all HTTP sources ----------
def fetch(url, timeout, headers=None, tries=4):
    for attempt in range(tries):
        req = urllib.request.Request(url, headers={"User-Agent": base.UA, **(headers or {})})
        try:
            with urllib.request.urlopen(req, timeout=timeout) as r:
                return r.read(20_000_000).decode("utf-8", "replace")
        except urllib.error.HTTPError as e:
            if e.code not in (429, 500, 502, 503, 504) or attempt == tries - 1:
                raise
            ra = e.headers.get("Retry-After", "")
            wait = int(ra) if ra.isdigit() else 2 ** attempt * 2
        except (urllib.error.URLError, TimeoutError, ConnectionError):
            if attempt == tries - 1:
                raise
            wait = 2 ** attempt
        time.sleep(min(wait, 60) + random.random())

base.fetch = fetch  # built-in sources now retry too

# ---------- API-key sources (keys come from environment variables) ----------
def securitytrails(d, t, key):
    url = f"https://api.securitytrails.com/v1/domain/{d}/subdomains?children_only=false"
    for s in json.loads(fetch(url, t, {"APIKEY": key})).get("subdomains", []):
        yield f"{s}.{d}"

def virustotal(d, t, key):
    url = f"https://www.virustotal.com/api/v3/domains/{d}/subdomains?limit=40"
    for _ in range(10):
        data = json.loads(fetch(url, t, {"x-apikey": key}))
        for row in data.get("data", []):
            yield row.get("id", "")
        url = data.get("links", {}).get("next", "")
        if not url.startswith("https://www.virustotal.com/"):
            break
        time.sleep(15)  # free tier rate limit

def chaos(d, t, key):
    url = f"https://dns.projectdiscovery.io/dns/{d}/subdomains"
    for s in json.loads(fetch(url, t, {"Authorization": key})).get("subdomains", []):
        yield f"{s}.{d}"

def shodan(d, t, key):
    url = f"https://api.shodan.io/dns/domain/{d}?key={urllib.parse.quote(key)}"
    for s in json.loads(fetch(url, t)).get("subdomains", []):
        yield f"{s}.{d}"

KEYED = {"SECURITYTRAILS_KEY": securitytrails, "VT_KEY": virustotal,
         "CHAOS_KEY": chaos, "SHODAN_KEY": shodan}

# ---------- async DNS engine ----------
def read_name(buf, off):
    labels, end, jumps = [], None, 0
    while True:
        n = buf[off]
        if n & 0xC0 == 0xC0:
            end = end or off + 2
            off = ((n & 0x3F) << 8) | buf[off + 1]
            jumps += 1
            if jumps > 20:
                raise ValueError("pointer loop")
            continue
        off += 1
        if not n:
            return ".".join(labels).lower(), end or off
        labels.append(buf[off:off + n].decode("ascii", "replace"))
        off += n

def build_query(tid, host):
    q = b"".join(bytes([len(p)]) + p.encode() for p in host.split("."))
    return struct.pack(">HHHHHH", tid, 0x0100, 1, 0, 0, 0) + q + b"\0\0\1\0\1"

def parse(buf, tid, host):
    rid, flags, qd, an = struct.unpack(">HHHH", buf[:8])
    name, off = read_name(buf, 12)
    if rid != tid or qd != 1 or name != host or not flags & 0x8000:
        return None
    rcode = flags & 0xF
    if rcode == 3:
        return frozenset()
    if rcode or flags & 0x0200:  # server error or truncated
        return None
    off += 4
    out = set()
    for _ in range(an):
        _, off = read_name(buf, off)
        rtype, _, _, size = struct.unpack(">HHIH", buf[off:off + 10])
        off += 10
        if rtype == 1 and size == 4:
            out.add(socket.inet_ntoa(buf[off:off + 4]))
        elif rtype == 5:
            out.add("CNAME:" + read_name(buf, off)[0])
        off += size
    return frozenset(out)

class Proto(asyncio.DatagramProtocol):
    def __init__(self, fut, tid, host):
        self.fut, self.tid, self.host = fut, tid, host
    def datagram_received(self, data, addr):
        try:
            res = parse(data, self.tid, self.host)
        except (ValueError, IndexError, struct.error, OSError):
            return
        if res is not None and not self.fut.done():
            self.fut.set_result(res)

class DNS:
    def __init__(self, resolvers, concurrency, qps, port=53):
        self.resolvers, self.port, self.qps = resolvers, port, qps
        self.sem = asyncio.Semaphore(concurrency)
        self.next_slot = 0.0

    async def query(self, host, tries=3):
        """frozenset of records, empty if not found, None if it failed."""
        if len(host) > 253 or any(not 0 < len(p) < 64 for p in host.split(".")):
            return frozenset()
        loop = asyncio.get_running_loop()
        async with self.sem:
            for i in range(tries):
                now = loop.time()
                self.next_slot = max(now, self.next_slot) + 1 / self.qps
                await asyncio.sleep(self.next_slot - now)
                tid, fut = random.SystemRandom().randrange(65536), loop.create_future()
                server = random.choice(self.resolvers)
                tr = None
                try:
                    tr, _ = await loop.create_datagram_endpoint(
                        lambda: Proto(fut, tid, host), remote_addr=(server, self.port))
                    tr.sendto(build_query(tid, host))
                    return await asyncio.wait_for(fut, 2 + i)
                except (asyncio.TimeoutError, OSError):
                    pass
                finally:
                    if tr:
                        tr.close()
        return None

# ---------- wildcard filtering at every level ----------
class Wildcards:
    def __init__(self, dns):
        self.dns, self.cache = dns, {}

    async def probe(self, zone):
        names = ["".join(random.choices(string.ascii_lowercase, k=14)) + "." + zone
                 for _ in range(5)]
        answers = await asyncio.gather(*map(self.dns.query, names))
        return frozenset().union(*(a for a in answers if a))

    async def is_wild(self, host, records, domain):
        parts = host.split(".")
        for i in range(1, len(parts) - domain.count(".")):
            zone = ".".join(parts[i:])
            if zone not in self.cache:
                self.cache[zone] = asyncio.ensure_future(self.probe(zone))
            if records and records <= await self.cache[zone]:
                return True
        return False

# ---------- permutations ----------
MUTATIONS = ["dev", "test", "staging", "stage", "prod", "uat", "qa", "api",
             "admin", "old", "new", "internal", "v2", "1", "2"]

def permutations(hosts, domain, limit):
    out = set()
    for h in sorted(hosts):
        if h == domain:
            continue
        first, _, rest = h.partition(".")
        cands = []
        for m in MUTATIONS:
            cands += [f"{first}-{m}", f"{m}-{first}", f"{first}{m}", f"{m}.{first}"]
        for num in re.findall(r"\d+", first):
            for delta in (-1, 1, 2):
                value = str(max(0, int(num) + delta)).zfill(len(num))
                cands.append(first.replace(num, value, 1))
        for c in cands:
            name = base.clean(f"{c}.{rest}", domain)
            if name and name not in hosts:
                out.add(name)
            if len(out) >= limit:
                return out
    return out

# ---------- pipeline ----------
async def run(a, domain):
    dns = DNS(a.resolvers.split(","), a.concurrency, a.qps)
    wild = Wildcards(dns)
    found, seen, results, failed = {}, set(), {}, set()

    def add(names, source):
        for n in names:
            h = base.clean(n, domain)
            if h and not base.excluded(h, a.exclude):
                found.setdefault(h, set()).add(source)

    jobs = {n: (lambda f=f: list(f(domain, a.timeout))) for n, f in base.SOURCES.items()}
    for env, f in KEYED.items():
        if os.getenv(env):
            jobs[f.__name__] = lambda f=f, k=os.getenv(env): list(f(domain, a.timeout, k))
    outs = await asyncio.gather(*(asyncio.to_thread(j) for j in jobs.values()),
                                return_exceptions=True)
    for name, out in zip(jobs, outs):
        if isinstance(out, Exception):
            code = getattr(out, "code", "")  # never print URLs: they may hold keys
            print(f"[!] {name}: {type(out).__name__} {code}")
        else:
            add(out, name)
            print(f"[+] {name}: {len(out)}")

    words = base.DEFAULT_WORDS
    if a.wordlist:
        with open(a.wordlist, encoding="utf-8", errors="ignore") as f:
            words = [w.strip() for w in f if w.strip()]
    add((f"{w}.{domain}" for w in words), "brute")

    async def check(batch):
        seen.update(batch)
        answers = await asyncio.gather(*map(dns.query, batch))
        good = []
        for h, rec in zip(batch, answers):
            if rec is None:
                failed.add(h)
            elif rec:
                w = await wild.is_wild(h, rec, domain)
                guessed = found[h] <= {"brute", "permutation", "recursive"}
                if not (w and guessed):
                    results[h] = {"host": h, "records": sorted(rec), "wildcard": w,
                                  "sources": sorted(found[h])}
                if not w:
                    good.append(h)
        return good

    async def check_all():
        todo = [h for h in found if h not in seen]
        good = []
        for i in range(0, len(todo), 2000):
            good += await check(todo[i:i + 2000])
        return good

    good = await check_all()
    print(f"[*] Round 1: {len(results)} resolved")
    add(permutations(set(results), domain, a.max_perms), "permutation")
    good += await check_all()
    print(f"[*] After permutations: {len(results)}")

    for depth in range(a.depth):
        add((f"{w}.{h}" for h in good if h != domain for w in words[:a.rec_words]),
            "recursive")
        good = await check_all()
        print(f"[*] Recursion {depth + 1}: {len(results)} total")
        if not good:
            break
    if failed:
        print(f"[!] {len(failed)} names got no DNS answer (lower --qps and rerun)")
    return [results[h] for h in sorted(results)]

def main():
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("domain")
    ap.add_argument("-w", "--wordlist")
    ap.add_argument("-o", "--output")
    ap.add_argument("--resolvers", default="1.1.1.1,8.8.8.8,9.9.9.9")
    ap.add_argument("--concurrency", type=int, default=200)
    ap.add_argument("--qps", type=float, default=150)
    ap.add_argument("--depth", type=int, default=1)
    ap.add_argument("--rec-words", type=int, default=30)
    ap.add_argument("--max-perms", type=int, default=5000)
    ap.add_argument("--timeout", type=float, default=20)
    ap.add_argument("--exclude", action="append", default=[])
    a = ap.parse_args()
    domain = a.domain.lower().strip().rstrip(".")
    if not re.fullmatch(r"(?:[a-z0-9-]+\.)+[a-z0-9-]{2,}", domain):
        ap.error("use a bare domain, e.g. example.com")
    a.concurrency = max(1, min(a.concurrency, 500))
    a.qps = max(1.0, a.qps)
    a.exclude = [p.lower() for p in a.exclude]
    results = asyncio.run(run(a, domain))
    for r in results:
        print(f"{r['host']:<45} {','.join(r['records'])}{'  (wildcard)' if r['wildcard'] else ''}")
    prefix = a.output or f"pro_{domain}"
    with open(prefix + ".txt", "w") as f:
        f.writelines(r["host"] + "\n" for r in results)
    with open(prefix + ".json", "w") as f:
        json.dump(results, f, indent=2)
    print(f"[✓] {len(results)} -> {prefix}.txt / .json")

if __name__ == "__main__":
    try:
        main()
    except KeyboardInterrupt:
        print("\n[!] Interrupted")
