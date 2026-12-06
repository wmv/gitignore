#!/usr/bin/env python3
"""radar.py - daily landing-page check for one country. Stdlib only.

usage: python radar.py AO            # reads targets/AO.csv, writes data/AO/
Outbound GET only. No JS execution, no rendering, body capped at 1 MB.
"""
import csv, hashlib, json, re, socket, ssl, sys, time, difflib, urllib.request, urllib.error
from datetime import datetime, timezone
from pathlib import Path
from urllib.parse import urlparse

ROOT = Path(__file__).parent
DATA = Path(sys.argv[2]) if len(sys.argv) > 2 else ROOT / "data"
MAX_BYTES = 1_000_000
UA = "Mozilla/5.0 (compatible; landing-radar/0.1)"
# Defacement / extortion vocabulary (EN + PT + ES + FR). Extend freely.
SIGNALS = re.compile(
    r"hacked by|defaced|pwned|owned by|we are anonymous|anonymous|your (files|data) (are|have been)|"
    r"encrypted|ransom|leaked|data (breach|leak)|cyber ?(attack|army|team)|greetings from|"
    r"hackeado por|invadido por|ataque (cibern|inform)|dados (roubados|vazados)|"
    r"sistema (indispon|em manuten)|temporarily unavailable|under maintenance|em manuten[cç][aã]o",
    re.I)

def now(): return datetime.now(timezone.utc).isoformat(timespec="seconds")

def normalize(html):
    html = re.sub(r"(?is)<(script|style|noscript).*?</\1>", " ", html)
    html = re.sub(r"(?s)<!--.*?-->", " ", html)
    text = re.sub(r"(?s)<[^>]+>", " ", html)
    return re.sub(r"\s+", " ", text).strip()

def tls_info(host):
    try:
        ctx = ssl.create_default_context()
        with socket.create_connection((host, 443), timeout=10) as s, ctx.wrap_socket(s, server_hostname=host) as t:
            der = t.getpeercert(binary_form=True); c = t.getpeercert()
        return {"cert_sha": hashlib.sha256(der).hexdigest()[:16], "not_after": c.get("notAfter"),
                "issuer": dict(x[0] for x in c.get("issuer", [])).get("organizationName")}
    except Exception as e:
        return {"tls_error": type(e).__name__}

def probe(url):
    host = urlparse(url).hostname
    r = {"t": now(), "url": url}
    try: r["ips"] = sorted({a[4][0] for a in socket.getaddrinfo(host, 443, proto=socket.IPPROTO_TCP)})
    except Exception as e: r["error"] = "dns:" + type(e).__name__; return r
    t0 = time.time()
    try:
        req = urllib.request.Request(url, headers={"User-Agent": UA, "Accept-Language": "pt,en;q=0.5"})
        with urllib.request.urlopen(req, timeout=25) as resp:
            body = resp.read(MAX_BYTES).decode(resp.headers.get_content_charset() or "utf-8", "replace")
            r.update(status=resp.status, final_url=resp.geturl(), server=resp.headers.get("Server"))
    except urllib.error.HTTPError as e:
        body = e.read(MAX_BYTES).decode("utf-8", "replace"); r.update(status=e.code, final_url=url)
    except Exception as e:
        r["error"] = "http:" + type(e).__name__; return r
    r["ms"] = int((time.time() - t0) * 1000)
    text = normalize(body)
    m = re.search(r"(?is)<title[^>]*>(.*?)</title>", body)
    r.update(title=re.sub(r"\s+", " ", m.group(1)).strip()[:200] if m else "",
             text_len=len(text), sha=hashlib.sha256(text.encode()).hexdigest()[:16],
             hits=sorted({h.group(0).lower() for h in SIGNALS.finditer(text)})[:8],
             snippet=text[:240], _text=text)
    r.update(tls_info(host))
    return r

def judge(cur, prev, volatile):
    """-> (severity, [reasons]). prev = last record or None."""
    why = []
    if "error" in cur:
        down = (prev or {}).get("down_days", 0) + 1; cur["down_days"] = down
        return ("DOWN" if down >= 2 else "WARN"), [f"{cur['error']} (day {down})"]
    cur["down_days"] = 0
    sev = "OK"
    def up(s):
        nonlocal sev
        sev = max(sev, s, key=["OK", "WARN", "ALERT"].index)
    new_hits = set(cur["hits"]) - set((prev or {}).get("hits", []))
    if new_hits: up("ALERT"); why.append("signal words: " + ", ".join(sorted(new_hits)))
    if cur["status"] >= 400: up("WARN"); why.append(f"HTTP {cur['status']}")
    if prev and "error" not in prev:
        if prev.get("ips") and cur["ips"] != prev["ips"]: up("WARN"); why.append("IP set changed")
        if cur.get("cert_sha") and prev.get("cert_sha") and cur["cert_sha"] != prev["cert_sha"]:
            why.append("TLS cert changed (usually renewal)")
        if urlparse(cur["final_url"]).hostname != urlparse(prev["final_url"]).hostname:
            up("WARN"); why.append(f"redirects to {urlparse(cur['final_url']).hostname}")
        if prev.get("title") and cur["title"] != prev["title"] and not volatile:
            up("WARN"); why.append(f"title: '{prev['title'][:40]}' -> '{cur['title'][:40]}'")
        a, b = prev.get("text_len", 0), cur["text_len"]
        if a > 500 and b < a * 0.3: up("WARN"); why.append(f"page shrank {a}->{b} chars")
        if cur["sha"] != prev.get("sha") and not volatile:
            sim = difflib.SequenceMatcher(None, prev.get("_text", "")[:8000], cur["_text"][:8000]).quick_ratio()
            if sim < 0.35: up("ALERT" if cur["title"] != prev.get("title") else "WARN"); why.append(f"content similarity {sim:.2f}")
    return sev, why

def main():
    cc = sys.argv[1].upper()
    out = DATA / cc; out.mkdir(parents=True, exist_ok=True)
    rows = list(csv.DictReader(open(ROOT / "targets" / f"{cc}.csv", encoding="utf-8")))
    results = []
    for row in rows:
        slug = re.sub(r"\W+", "_", urlparse(row["url"]).hostname)
        hist, last_f = out / f"{slug}.jsonl", out / f"{slug}.last.json"
        prev = json.loads(last_f.read_text()) if last_f.exists() else None
        cur = probe(row["url"])
        sev, why = judge(cur, prev, row.get("volatile", "n") == "y")
        if prev is None and sev == "OK": why = ["baseline"]
        text = cur.pop("_text", "")
        cur["sev"], cur["why"] = sev, why
        with open(hist, "a") as f: f.write(json.dumps(cur, ensure_ascii=False) + "\n")
        if sev == "ALERT":      # freeze the known-good baseline so a persisting defacement keeps alerting
            pass                # (delete data/<CC>/<host>.last.json to accept the new page as normal)
        elif "error" in cur and prev:   # outage: keep old baseline, just carry the down counter
            last_f.write_text(json.dumps({**prev, "down_days": cur["down_days"]}, ensure_ascii=False))
        else:
            last_f.write_text(json.dumps({**cur, "_text": text[:8000]}, ensure_ascii=False))
        results.append((row, cur)); print(f"{sev:5} {row['url']}  {'; '.join(why)}", flush=True)
    order = {"ALERT": 0, "DOWN": 1, "WARN": 2, "OK": 3}
    results.sort(key=lambda x: (order[x[1]["sev"]], x[0].get("tier", "9")))
    day = datetime.now(timezone.utc).strftime("%Y-%m-%d")
    lines = [f"# {cc} radar {day}", "", f"{len(results)} targets · " +
             " · ".join(f"{s} {sum(c['sev']==s for _, c in results)}" for s in order), "",
             "| sev | tier | name | category | why | title |", "|---|---|---|---|---|---|"]
    for row, c in results:
        lines.append(f"| {c['sev']} | {row.get('tier','')} | {row['name']} | {row.get('category','')} | "
                     f"{'; '.join(c['why']).replace('|','/')} | {c.get('title','')[:50].replace('|','/')} |")
    (out / f"report-{day}.md").write_text("\n".join(lines) + "\n")
    print(f"\nreport: {out / f'report-{day}.md'}")

if __name__ == "__main__":
    main()
