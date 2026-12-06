# landing-radar

One country, one CSV, one daily GET per site. Stdlib Python, no dependencies.

    ./run.sh AO                      # builds the image, runs hardened, writes ./data/AO/
    0 7 * * *  /full/path/radar/run.sh AO     # crontab

New country: copy `targets/AO.csv` to `targets/<CC>.csv` and edit. Columns:
`name,url,category,tier,volatile` (tier = role in the cascade, see MODEL.md; `volatile=y` for news sites
whose content changes hourly, so only signal words / outages / redirects are judged).

**Read:** `data/AO/report-YYYY-MM-DD.md` (sorted ALERT, DOWN, WARN, OK). History per site: `data/AO/<host>.jsonl`.

## What it flags
| sev | meaning |
|---|---|
| ALERT | new defacement/extortion/outage words, or title + content replaced. Baseline freezes so it keeps alerting until you delete `<host>.last.json` |
| DOWN | unreachable 2+ days running (1 day is just WARN) |
| WARN | HTTP 4xx/5xx, IP set changed, redirected to another host, title changed, page shrank >70% |

TLS certificate changes are recorded but only noted, since renewals are normal.

## Safety
Outbound GET only, no JS executed, body capped at 1 MB, parsed with regex. Container runs non-root, read-only
root FS, all caps dropped, 256 MB / 64 pids. Only `./data` is writable. Run it from a network you are fine
having associated with visits to these sites (a VPS/VPN, not an office IP).

## Status
Tested locally against a simulated site (baseline, defacement, persisting defacement, DNS failure). The Docker
image has not been built or run, because the authoring sandbox could not. The Angola domains in `targets/AO.csv`
are unverified candidates from memory. Run once and read the DOWN/WARN lines, which will expose the wrong ones.
