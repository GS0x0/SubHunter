# SubHunter

Subdomain enumeration in pure Python (standard library only).

**Developer:** GS | Mohamed Nasser (Egypt) · [GitHub](https://github.com/GS0x0) · [Website](https://gs0x0.pages.dev/)

> ⚠️ Use only on domains you own or are explicitly authorized to test.

## Features
| Script | What it does |
|---|---|
| `subhunter.py` | 6 passive sources, DNS resolution, wildcard check, optional brute force and HTTP probe, TXT/JSON/CSV |
| `subhunter_pro.py` | API-key sources, retry/backoff, permutations, recursion, async DNS (IPv4), multi-level wildcard filtering |

## Install
Requires Python 3.9+. Works on Linux and Termux.

```bash
git clone https://github.com/GS0x0/SubHunter.git
cd SubHunter
```

## Usage
```bash
python3 subhunter.py example.com
python3 subhunter.py example.com -b -p
python3 subhunter_pro.py example.com --qps 50 --depth 1
```

## API keys (optional)
```bash
export SECURITYTRAILS_KEY="..."
export VT_KEY="..."
export CHAOS_KEY="..."
export SHODAN_KEY="..."
```
Never commit your keys.

## Tests
```bash
python3 -m unittest discover tests
```

## العربية
أداة لاستخراج النطاقات الفرعية بلغة Python دون مكتبات خارجية. استخدمها فقط على نطاقات تملكها أو لديك إذن صريح باختبارها.
