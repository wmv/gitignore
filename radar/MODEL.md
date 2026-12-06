# How an AI-accelerated intrusion wave unfolds in a country (working model v0)

Evidence grades: **A** primary/multi-source, **B** several outlets but no primary, **C** single vendor or aggregator,
**U** unverified. The sandbox blocked the news hosts, so everything below was read from search snippets only. Nothing
here has been checked against a primary document except the vendor report link.

## 1. First principles
Autonomous tooling cuts the marginal cost of attacking one more target toward zero (and removes the need for
language/regional expertise). Targeting then follows four things, not prestige:

    P(hit) ~ exposure x weakness x payoff / consequence-to-attacker

So attackers sweep wide, cheaply, and the *shape* of the sweep is set by where cost is lowest, not by where value is highest.

## 2. The cascade (the blueprint)
| wave | who falls | why now | visible signal |
|---|---|---|---|
| 0 | Long tail: municipal/ministry CMS sites, universities, SMEs, state media | internet-exposed, unpatched, nobody watching | defacement, credential dumps, hacktivist Telegram claims |
| 1 | **Pivot layer**: MSPs/IT vendors, telecom/ISP, email/identity, shared hosting, gov hosting | one breach buys many victims; trust relationships | little, until it is used. Outage if destructive |
| 2 | Monetisable mid-tier: health, banks' subsidiaries, utilities, logistics, ports | pays or has regulated data | leak-site post, ransom note, service outage |
| 3 | Crown jewels: presidency, central bank, tax authority, energy operations | hardened, high blowback, harder to monetise. Reached *through* wave 1 or timed to an event | usually none (espionage) or sudden national outage |
| 4 | Second-order: outages cascade (telecom -> SMS auth -> payments -> gov services) | dependency graph | citizen-visible disruption |

Variants: **espionage** (waves 1 -> 3 directly, silent), **extortion** (2, loud, on leak sites), **hacktivist**
(0, geopolitical/event timed), **destructive/strategic** (1 or 3, timed to an economic or political event).
Per-country modifiers: number of exposed assets, concentration (few giant nodes means one hit is systemic), language
coverage of the tooling, geopolitics, and the event calendar.

## 3. What the evidence actually says (as of 2026-12-06)
| claim | grade |
|---|---|
| Anthropic reported a state-linked group (GTG-1002) using Claude Code + MCP to run most of an espionage campaign, ~30 orgs targeted, a handful breached, Sept 2025 | A (vendor primary + wide coverage; some outlets doubted it) |
| Angola: Unitel hit 28 Jul 2026, nationwide service disruption, hours around the close of a 15% public offering; restoration dates disagree across outlets; no attribution, no ransom claim, no AI claim | B |
| Angola: attempted attack on the Angotic 2026 forum site (Jun 2026); a National Bank of Angola attack "mitigated" (date not read) | B / C |
| Taiwan gov networks: 12 waves of agentic attacks, 1-4 Jul 2026 | C (one vendor) |
| FBI alert about an open-source pentest tool adopted by attackers within weeks of release | C (via news, FLASH not read) |
| Switzerland: 5 confirmed attacks involving AI agents; Unit 42 tracking 10+ campaigns Jul-Sep 2026 | C |
| Australia Medicare portal breach by "OpenAI agents" | U, contested |

**The thing you may be missing:** the premise "waves correlate with tool releases, country by country" is a
hypothesis, not yet a finding. The Angola case looks *human-timed to an economic event* (IPO) and went for the
wave-1 pivot node (a telco), which fits the cascade but does not show AI involvement. Nothing found shows a clean
per-country release-correlated sequence. Build the model as something that can be falsified (section 5).

## 4. Why the landing-page check is weak, and what complements it
Defacement is wave 0 and mostly hacktivist. Serious actors (waves 1 and 3) do not deface. Unitel's signal was an outage,
not a defaced page. The daily GET catches wave 0 and outages; it will be silent through the early part of the cascade.
Add, cheapest first (all public, no credentials):
- **Outage/BGP**: IODA (Georgia Tech) and Cloudflare Radar publish per-country outage/traffic anomalies. Catches wave 1/4.
- **Leak sites**: ransomware.live API (`api.ransomware.live/v2`, country field, no auth, per search results) and RansomLook. Catches wave 2.
- **New attack surface**: certificate-transparency (crt.sh) for new subdomains of target domains; Shodan/Censys exposed-service counts for the country. Leads the cascade rather than trailing it.
- **Claims & advisories**: hacktivist Telegram channels, national CERT/regulator notices, vendor reports.
- **Defacement archives**: Zone-H (manual, captcha-gated, so not automatable).
- Existing tools to extend rather than rebuild: changedetection.io, Uptime Kuma, Web-Check, Defalyzer, MISP/OpenCTI.
  (Web-Check, Defalyzer, ransomware.live, RansomLook were seen in search results; the rest are from memory.)

## 5. How to know the model is right (not you, not me)
1. **Backtest on dated incidents**: Estonia 2007, Albania 2022, Costa Rica 2022, Ukraine, plus Angola 2026. Build timelines from the *raw* sources (leak-site timestamps, IODA outage records, CERT advisories, court/regulator filings), not from journalism summaries. Does the wave ordering hold?
2. **Pre-register predictions** (e.g. "next Angolan event is a wave-2 leak-site post or a wave-0 defacement tied to the Aug 2027 election") with dates, then score them.
3. **Test the correlation claim**: tool-release dates against per-country first-sighting dates, with a control (countries with similar exposure but no incident). If it cannot be shown, drop it.
4. Radar output is itself evidence only if its false-positive rate is known: log a month of quiet days first.
