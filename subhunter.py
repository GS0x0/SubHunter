#!/usr/bin/env python3
# Developer: GS | Mohamed Nasser (Egypt) - https://github.com/GS0x0
# License: MIT
"""SubHunter: passive + DNS subdomain enumeration. Authorized targets only."""
import argparse, csv, json, random, re, socket, ssl, string, sys, time
import urllib.error, urllib.parse, urllib.request
from concurrent.futures import ThreadPoolExecutor, as_completed

UA = "SubHunter/1.0"
DEFAULT_WORDS = """www api dev test staging stage admin portal mail webmail smtp ftp vpn
remote beta demo app apps m mobile static assets cdn img media blog shop store docs
support help status dashboard panel cpanel login auth sso id accounts secure internal
intranet git gitlab jenkins ci jira db mysql backup old new v1 v2 uat qa sandbox
preprod prod ns1 ns2 mx gateway proxy monitor grafana kibana""".split()


def fetch(url, timeout):
    req = urllib.request.Request(url, headers={"User-Agent": UA})
    with urllib.request.urlopen(req, timeout=timeout) as r:
        return r.read(20_000_000).decode("utf-8", "replace")


# ---------- passive sources ----------
def crtsh(d, t):
    for row in json.loads(fetch(f"https://crt.sh/?q=%25.{d}&output=json", t)):
        yield from row.get("name_value", "").splitlines()


def certspotter(d, t):
    url = ("https://api.certspotter.com/v1/issuances?domain=" + d +
           "&include_subdomains=true&expand=dns_names")
    for row in json.loads(fetch(url, t)):
        yield from row.get("dns_names", [])


def hackertarget(d, t):
    for line in fetch(f"https://api.hackertarget.com/hostsearch/?q={d}", t).splitlines():
        yield line.split(",")[0]


def otx(d, t):
    url = f"https://otx.alienvault.com/api/v1/indicators/domain/{d}/passive_dns"
    for row in json.loads(fetch(url, t)).get("passive_dns", []):
        yield row.get("hostname", "")


def urlscan(d, t):
    url = f"https://urlscan.io/api/v1/search/?q=domain:{d}&size=100"
    for row in json.loads(fetch(url, t)).get("results", []):
        yield row.get("page", {}).get("domain", "")


def wayback(d, t):
    url = (f"https://web.archive.org/cdx/search/cdx?url=*.{d}&fl=original"
           "&collapse=urlkey&limit=10000")
    for line in fetch(url, t).splitlines():
        try:
            yield urllib.parse.urlsplit(line).hostname or ""
        except ValueError:
            continue


SOURCES = {f.__name__: f for f in
           (crtsh, certspotter, hackertarget, otx, urlscan, wayback)}


# ---------- helpers ----------
def clean(name, domain):
    name = name.strip().lower().rstrip(".")
    if name.startswith("*."):
        name = name[2:]
    if not re.fullmatch(r"[a-z0-9_.-]+", name):
        return None
    return name if name == domain or name.endswith("." + domain) else None


def resolve(host):
    try:
        return sorted({a[4][0] for a in socket.getaddrinfo(host, None)})
    except (socket.gaierror, UnicodeError, OSError):
        return []


def wildcard_ips(domain):
    ips = set()
    for _ in range(3):
        label = "".join(random.choices(string.ascii_lowercase, k=16))
        ips.update(resolve(f"{label}.{domain}"))
    return ips


def probe(host, timeout):
    for scheme in ("https", "http"):
        url = f"{scheme}://{host}/"
        req = urllib.request.Request(url, headers={"User-Agent": UA})
        try:
            r = urllib.request.urlopen(req, timeout=timeout)
        except urllib.error.HTTPError as e:
            r = e
        except (urllib.error.URLError, ssl.SSLError, OSError, ValueError):
            continue
        except Exception:
            continue
        try:
            body = r.read(65536).decode("utf-8", "replace")
        except Exception:
            body = ""
        m = re.search(r"<title[^>]*>(.*?)</title>", body, re.I | re.S)
        title = "".join(c for c in " ".join(m.group(1).split())
                        if c.isprintable())[:80] if m else ""
        return {"url": url, "status": r.code, "title": title,
                "server": r.headers.get("Server", ""), "final_url": r.geturl()}
    return {}


def excluded(host, patterns):
    for p in patterns:
        if p.startswith("*."):
            if host.endswith(p[1:]):
                return True
        elif host == p:
            return True
    return False


def safe_cell(v):
    v = str(v)
    return "'" + v if v.startswith(("=", "+", "-", "@")) else v


def main():
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("domain")
    ap.add_argument("-o", "--output", help="output prefix (txt, json, csv)")
    ap.add_argument("-w", "--wordlist", help="wordlist for brute force")
    ap.add_argument("-b", "--brute", action="store_true", help="enable DNS brute force")
    ap.add_argument("-p", "--probe", action="store_true", help="HTTP/HTTPS probe")
    ap.add_argument("-t", "--threads", type=int, default=30)
    ap.add_argument("--timeout", type=float, default=20)
    ap.add_argument("--sources", default=",".join(SOURCES))
    ap.add_argument("--exclude", action="append", default=[],
                    help="out-of-scope host or *.pattern (repeatable)")
    a = ap.parse_args()

    domain = a.domain.lower().strip().rstrip(".")
    if not re.fullmatch(r"(?:[a-z0-9-]+\.)+[a-z0-9-]{2,}", domain):
        ap.error("use a bare domain, e.g. example.com")
    threads = max(1, min(a.threads, 100))
    patterns = [p.lower() for p in a.exclude]
    start = time.time()
    found = {}  # host -> set of sources

    print(f"[*] Target: {domain}")
    names = [s.strip() for s in a.sources.split(",") if s.strip() in SOURCES]
    with ThreadPoolExecutor(max(1, len(names))) as ex:
        jobs = {ex.submit(lambda f: list(f(domain, a.timeout)), SOURCES[n]): n
                for n in names}
        for job in as_completed(jobs):
            src = jobs[job]
            try:
                hosts = {h for x in job.result() if (h := clean(x, domain))}
            except Exception as e:
                print(f"[!] {src}: {type(e).__name__}: {e}")
                continue
            for h in hosts:
                found.setdefault(h, set()).add(src)
            print(f"[+] {src}: {len(hosts)}")

    wild = wildcard_ips(domain)
    if wild:
        print(f"[!] Wildcard DNS detected: {', '.join(sorted(wild))}")

    if a.brute or a.wordlist:
        words = DEFAULT_WORDS
        if a.wordlist:
            with open(a.wordlist, encoding="utf-8", errors="ignore") as f:
                words = [w.strip() for w in f if w.strip()]
        for w in words:
            h = clean(f"{w}.{domain}", domain)
            if h:
                found.setdefault(h, set()).add("brute")

    hosts = [h for h in found if not excluded(h, patterns)]
    print(f"[*] Resolving {len(hosts)} names...")
    results = []
    with ThreadPoolExecutor(threads) as ex:
        for host, ips in zip(hosts, ex.map(resolve, hosts)):
            is_wild = bool(ips) and set(ips) <= wild
            # drop brute-force guesses that don't exist or only hit the wildcard
            if found[host] == {"brute"} and (not ips or is_wild):
                continue
            results.append({"host": host, "ips": ips, "alive_dns": bool(ips),
                            "wildcard": is_wild, "sources": sorted(found[host])})
    results.sort(key=lambda r: r["host"])

    if a.probe:
        live = [r for r in results if r["alive_dns"]]
        print(f"[*] Probing {len(live)} hosts...")
        with ThreadPoolExecutor(min(threads, 20)) as ex:
            for r, info in zip(live, ex.map(lambda r: probe(r["host"], a.timeout), live)):
                r.update(info)

    for r in results:
        line = f"{r['host']:<45} {','.join(r['ips']) or '-'}"
        if r.get("status"):
            line += f"  [{r['status']}] {r['title']}"
        print(line)

    prefix = a.output or f"subs_{domain}"
    with open(prefix + ".txt", "w", encoding="utf-8") as f:
        f.writelines(r["host"] + "\n" for r in results)
    with open(prefix + ".json", "w", encoding="utf-8") as f:
        json.dump(results, f, indent=2, ensure_ascii=False)
    cols = ["host", "ips", "alive_dns", "wildcard", "sources", "url",
            "status", "title", "server", "final_url"]
    with open(prefix + ".csv", "w", newline="", encoding="utf-8") as f:
        w = csv.DictWriter(f, cols, extrasaction="ignore")
        w.writeheader()
        for r in results:
            row = {k: ";".join(v) if isinstance(v, list) else v for k, v in r.items()}
            w.writerow({k: safe_cell(v) for k, v in row.items()})

    alive = sum(r["alive_dns"] for r in results)
    print(f"[✓] {len(results)} names, {alive} resolve, {time.time()-start:.1f}s -> {prefix}.*")


if __name__ == "__main__":
    try:
        main()
    except KeyboardInterrupt:
        sys.exit("\n[!] Interrupted")
