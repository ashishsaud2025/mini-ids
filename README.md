# Mini-IDS

[![CI](https://github.com/ashishsaud2025/mini-ids/actions/workflows/ci.yml/badge.svg)](https://github.com/ashishsaud2025/mini-ids/actions/workflows/ci.yml)
[![Coverage](https://img.shields.io/endpoint?url=https://raw.githubusercontent.com/wiki/ashishsaud2025/mini-ids/coverage.json)](https://github.com/ashishsaud2025/mini-ids/actions/workflows/ci.yml)
[![Dependabot](https://img.shields.io/badge/dependabot-enabled-025e8c?logo=dependabot)](https://github.com/ashishsaud2025/mini-ids/actions?query=workflow%3A%22Dependabot%22)

**A lightweight, Snort-inspired intrusion detection rule engine written in Python.**

> ⚠️ **Educational project, not production-grade IDS software.**
> Real intrusion detection engines (Snort, Suricata) require far more rigor
> than this codebase provides: no TCP reassembly, no encrypted traffic
> inspection, single-threaded. See "Known Limitations" below.

---

## Install

```bash
pip install -e .
```

This installs the `mini-ids` console command (packaging metadata lives in
`pyproject.toml` under `[project.scripts]`), so you can run
`mini-ids --rules ...` instead of `python -m src.cli` (adding the Python
Scripts directory to `PATH` on Windows).

## What it does

`mini-ids` reads packets from **a pcap file** or **a live interface** and matches
them against a small, declarative **YAML rule language** inspired by Snort.
When a packet (or a burst of packets) matches a rule, the engine prints an alert
and optionally appends it to a JSON Lines file for later analysis.

```bash
# Replay a capture file (the `mini-ids` command does the same as
# `python -m src.cli`)
mini-ids --rules rules.yaml --pcap capture.pcap

# Also write alerts to a JSONL file
mini-ids --rules rules.yaml --pcap capture.pcap --log alerts.jsonl

# Live capture (requires root/admin — see below)
sudo mini-ids --rules rules.yaml --live eth0
```

| Flag      | Meaning                                                        |
|-----------|----------------------------------------------------------------|
| `--rules` | Path to the YAML rule file (required)                          |
| `--pcap`  | PCAP file to replay (offline analysis)                         |
| `--live`  | Interface name for live sniffing, e.g. `eth0`, `en0`, `Wi-Fi` |
| `--log`   | Append alerts to this file as JSON Lines (one JSON object/line)|

> **Live capture requires root/admin.** `scapy.sniff()` needs raw socket
> privileges. On Linux/macOS run with `sudo`; on Windows the Npcap driver must
> be installed **and** the terminal must be elevated ("Run as Administrator").
> Without privileges the tool exits with a clear error instead of hanging.

---

## Rule syntax

Rules live in a single `rules.yaml` file. The file is a YAML **list** of rule
documents; the loader also accepts several documents separated by `---`.

```yaml
- name: "ICMP Ping Sweep"
  protocol: icmp
  condition: "count > 10 in 5s from same src"
  severity: medium

- name: "Plaintext FTP Login"
  protocol: tcp
  port: 21
  payload_contains: ["USER", "PASS"]
  severity: high

- name: "Suspicious User-Agent"
  protocol: tcp
  port: 80
  payload_regex: "curl|python-requests|Wget"
  severity: low
```

### Field reference

| Field              | Required | Meaning                                                                                     | Example                                  |
|--------------------|----------|---------------------------------------------------------------------------------------------|------------------------------------------|
| `name`             | ✅       | Rule name shown in alerts                                                                   | `"ICMP Ping Sweep"`                      |
| `protocol`         | ✅       | Packet protocol to match: `tcp`, `udp`, or `icmp`                                          | `tcp`                                    |
| `severity`         | ✅       | Alert severity: `low`, `medium`, `high`                                                     | `high`                                   |
| `port`             | ❌       | Destination port filter (validated 1–65535). Applies *before* any condition counts.        | `21`                                     |
| `payload_contains` | ❌       | List of substrings (case-insensitive); They **all** must appear in the payload.                 | `["USER", "PASS"]`                       |
| `payload_regex`    | ❌       | Python regular expression searched in the payload.                                          | `"curl\|python-requests\|Wget"`          |
| `condition`        | ❌       | `"count > N in Ts from same src"` → **stateful** window; `"payload_len > N"` → **stateless** size check | `"count > 10 in 5s from same src"` |

A rule must define at least one match criterion (`condition`, `payload_contains`,
or `payload_regex`). Multiple criteria on one rule are combined with **AND** and hence
every specified field must match for the rule to fire.

**Stateful windows** keep a sliding time window per `(rule, source IP)`, so
`count > 10 in 5s from same src` fires when more than 10 matching packets
arrive from a single source within any 5-second span. The window is implemented
with `collections.deque`. 

---

## Example rules (`rules.yaml`)

The repository ships 10 rules covering every scenario from the spec:

| Rule                                   | Type        | Scenario                                   |
|----------------------------------------|-------------|--------------------------------------------|
| ICMP Ping Sweep                        | stateful    | >10 ICMP events from one src in 5s         |
| TCP Port Scan                          | stateful    | >100 TCP events from one src in 5s         |
| UDP Port Scan                          | stateful    | >50 UDP events from one src in 5s          |
| Plaintext FTP Login                    | stateless   | `USER`/`PASS` on port 21                   |
| Telnet Plaintext Login                 | stateless   | `login:`/`Password:` on port 23            |
| HTTP Basic Auth Credentials            | stateless   | `Authorization: Basic <b64>` on port 80    |
| Suspicious User-Agent                  | stateless   | `curl`, `python-requests`, or `Wget`       |
| Unusually Large DNS Response           | stateless   | UDP/53 payload > 512 bytes (amplification) |
| SSH Brute Force                        | stateful    | >10 TCP/22 events from one src in 60s      |
| Large HTTP Response                    | stateless   | payload > 65536 bytes on port 80           |

---

## How this maps to (and differs from) Snort/Suricata

This language is *inspired by* Snort's `alert` DSL, deliberately simplified:

| Snort / Suricata concept                          | Mini-IDS equivalent                                     |
|---------------------------------------------------|---------------------------------------------------------|
| `alert tcp $HOME_NET any -> $EXTERNAL_NET 80`     | `protocol: tcp`, `port: 80` (always `any -> any`)       |
| `content:"USER"; content:"PASS";`                 | `payload_contains: ["USER", "PASS"]`                    |
| `pcre:"/curl\|python-requests\|Wget/i";`          | `payload_regex: "curl|python-requests|Wget"`            |
| `threshold: type both, track by_src, count 10, seconds 5` | `condition: "count > 10 in 5s from same src"`   |
| `dsize:>512;` / `byte_test:...`                    | `condition: "payload_len > 512"`                        |
| `msg:"..."; classtype:...; priority:...`           | `name: ...`, `severity: ...`                            |
| `sid:... rev:...` (rule identity/versioning)       | — (rule name used instead)                              |

**Why we simplified it:**

- **YAML over the Snort DSL.** Snort's line-oriented DSL is compact but packs a
  lot of hidden grammar (actions, direction operators, rule options, modifiers).
  YAML makes the structure explicit and lets us validate fields individually
  with clear error messages before any packet is processed.
- **No home-net/external-net variables.** `$HOME_NET`/`$EXTERNAL_NET` require
  network topology knowledge; mini-ids simply matches `src`/`dst` and counts by
  source.
- **No rule actions.** Snort rules can `alert`, `drop`, `reject`, `log`, ... whereas
  mini-ids *only* produces alerts.
- **Substring list instead of `content` + offset/distance modifiers.** Snort's
  `offset:`/`depth:`/`distance:`/`within:` fine-tune *where* content must match.
  Supporting them would balloon the language with little educational payoff.
- **One window grammar.** Snort thresholds support many combinations (`type
  both/limit/threshold`, `track by_src/by_dst`, `count`, `seconds`). We support
  exactly one form: `count > N in Ts from same src`.
- **Regex only, no `pcre` modifiers like `U` (UTF-8) or `R` (relative).** The
  regex is compiled with Python's `re` directly.

A production Snort/Suricata ruleset is a large, optimized language used to
deploy a 40,000-rule community collection at line rate. This project keeps
the matching pipeline small enough to read end-to-end.

---

## Engine internals

```
pcap/live packets
      │
      ▼
capture.py  ─ normalizes Scapy packets → dicts
      │        (timestamp, protocol, src/dst, ports, payload)
      ▼
engine.py   ─ for each rule:
      │        1. protocol/port gate
      │        2. payload_contains / payload_regex (stateless AND)
      │        3. condition:
      │             • "payload_len > N"    → stateless size match
      │             • "count > N in Ts..." → sliding-window counter (deque)
      │
      ▼
cli.py      ─ prints alert to stdout, optionally appends JSONL
```

- **Stateless rules** match one packet using protocol, port, substrings, regex,
  or a size check. Matching is case-insensitive for `payload_contains` (raw
  bytes → lowercase compare) and case-sensitive for `payload_regex` (write your
  own `(?i)` if you want case-insensitive regex).
- **Stateful rules** maintain one `collections.deque` of event timestamps per
  `(rule_name, src_ip)`. Every matching packet appends its (packet) timestamp;
  expired entries are popped from the left as soon as they fall outside the
  window (`cutoff = now - T`). This gives O(1) amortized maintenance and memory
  bounded by events in the last `T` seconds i.e. no full-history scan. Alerts fire
  only when the count *crosses* the threshold, preventing an alert on every
  packet of an ongoing scan. Idle `(rule, src)` entries whose newest event has
  aged out of the window are dropped by a sweep run every `IDLE_CLEANUP_INTERVAL`
  (600 s) of packet time, so the window dict does not grow without bound as
  sources go quiet.

## Known limitations

- **No TCP reassembly.** Payload is inspected per packet only; content split
  across multiple TCP segments is invisible to this engine.
- **No encrypted payload inspection.** TLS/QUIC payloads appear as ciphertext
  and cannot match substring/regex rules (though stateful connection-rate rules
  still apply at the TCP/UDP level).
- **Single-process, single-threaded.** A pure-Python engine cannot keep up with
  line-rate traffic; `sniff()` + Python matching is nowhere near Snort's
  optimized C/pattern-matching pipelines.
- **No evasion resistance.** No overlapping-fragment handling, no IP/TCP
  flag-normalization, no TTL checks, no de-fragmentation. An attacker can
  trivially evade these rules.
- **Port scan detection is heuristic.** `count > N in Ts` produces
  false positives (legitimate bursts) and false negatives (slow scans spreading
  beyond the window).
- **pcap files load fully into memory** before analysis (`rdpcap`). Very large
  captures are impractical; stream the file in your own code if you need to.
- **Stateful window memory is bounded, not hard-capped.** Each window's deque
  holds only events from the last `T` seconds, and dead `(rule, src)` entries
  are swept every 10 minutes of capture time. But a flood of unique spoofed
  source IPs can still grow the window dict between sweeps, the sweep bounds
  long-run growth, it does not cap concurrent sources. A production engine
  would limit the number of tracked sources.
- **No persistence of state across restarts.** Stateful windows live only for
  the process lifetime; restarting mini-ids forgets all counters.
- **Idle-window cleanup assumes roughly time-ordered packets.** The
  sliding-window cleanup sweep is driven by packet timestamps, not
  wall-clock time, so it stays consistent between pcap replay and live
  capture. This means it also assumes packets arrive in roughly
  chronological order (true for pcap files and for well-behaved live
  capture). If packets were ever delivered meaningfully out of order,
  a window could be swept away based on a later packet's timestamp
  before an older, still-relevant packet for that source arrives
  that older packet would then start a fresh window instead of
  extending the existing count. This fails *safe* (undercounting, not
  false alerts) rather than silently over-alerting, but it's a
  real edge case worth knowing about.

## Authoring rules for your own captures

Recommended workflow:

```bash
# 1. See what your capture actually contains (protocols, ports, payloads)
python scripts/analyze_pcap.py pcap-files/my-capture.pcapng

# 2. Find which flows carry interesting strings (credentials, HTTP, UAs)
python scripts/find_interesting.py pcap-files/my-capture.pcapng

# 3. Write rules for what you found (see my_rules.yaml, a commented example
#    set written against a real capture), then replay:
mini-ids --rules my_rules.yaml --pcap pcap-files/my-capture.pcapng
```

`my_rules.yaml` contains a commented example set written against a real
capture, including the `USER` vs `User-Agent` substring ambiguity and
threshold tuning to reduce TLS-burst false positives.

## Demo capture

A small helper script generates a self-contained `test_traffic.pcap`
(Scapy-built packets: FTP login, suspicious User-Agent, oversized DNS response,
and a 110-packet port-scan burst) for trying the CLI end-to-end:

```bash
python scripts/make_test_pcap.py
mini-ids --rules rules.yaml --pcap test_traffic.pcap --log alerts.jsonl
```

Expect four alerts: **Plaintext FTP Login**, **Suspicious User-Agent**,
**Unusually Large DNS Response**, and one **TCP Port Scan** stateful alert
fired when the burst crosses the threshold.

## Running tests

```bash
pip install -r requirements.txt
pytest -q --cov
```

Tests use **fake timestamped events only** (no real capture, no Scapy), so the
test-suite runs fast and deterministically on any machine. Coverage tracks the
`src` package only (analysis helpers in `scripts/` are excluded) and fails the
run below 90% — thresholds live in `pyproject.toml` under `[tool.coverage.report]`.
CI prints a per-file coverage table and uploads an HTML report as a build
artifact from the Linux test job.

## Project layout

```
src/
  rule_loader.py   # YAML parsing + strict schema validation (clear errors)
  engine.py        # stateless matching + deque-based sliding windows + idle sweep
  capture.py       # pcap replay / live sniff() abstraction, Scapy normalization
  cli.py           # argparse entry point, stdout + JSONL output
rules.yaml         # 10 example rules (classic Snort-style)
my_rules.yaml      # commented example rule set for real captures
scripts/
  make_test_pcap.py    # generates demo test_traffic.pcap
  analyze_pcap.py      # protocol/port/payload summary of a capture
  find_interesting.py  # locates flows carrying interesting strings
  smoke_test.py        # end-to-end smoke test (loader → engine → JSONL)
tests/
  test_rule_loader.py  # validation errors, multi-doc YAML, malformed files
  test_engine.py       # stateless + stateful matching with fake timestamps
.github/
  workflows/ci.yml     # lint (ruff) + test matrix (Ubuntu/Windows × py3.10–3.12) + smoke
  dependabot.yml       # weekly pip + GitHub Actions dependency updates
pyproject.toml         # packaging (console script), ruff, coverage config
README.md
requirements.txt
```

## Disclaimer

This project is an **educational demonstration**. It is **not**
production-grade IDS software and must not be used to secure a real network.
Real IDS engines (Snort, Suricata) are the result of decades of work on
evasion resistance, protocol decoders, performance engineering, and rule
tooling. For real deployments, study Snort/Suricata documentation and
community rulesets.