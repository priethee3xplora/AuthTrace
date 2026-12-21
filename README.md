# AuthTrace

AuthTrace is a zero-dependency Python CLI and static web dashboard for inspecting failed SSH login attempts. It parses `sshd` auth logs, classifies IP addresses with Python's `ipaddress` module, caches public geolocation lookups on disk, and writes a JSON summary consumed by a browser dashboard.

## Project Structure

- `parser.py` - Log parser, IP classifier, cache loader/saver, geolocation lookup, and dashboard JSON builder
- `samples/auth_sample.log` - Sample SSH authentication log fixture
- `cache/ip_cache.json` - Local geolocation cache (ignored by Git)
- `output/dashboard.json` - Aggregated report contract (`generated_at`, `summary`, `top_ips`, `countries`, `timeline`)
- `index.html`, `styles.css`, `app.js` - Static dashboard served over HTTP

## Data Flow

1. `parser.py` reads `samples/auth_sample.log` and extracts failed SSH login events using regular expressions.
2. Each source IP is classified (`public`, `private`, `loopback`, `non_routable`, or `invalid`) before any network call.
3. Public IPs are checked against `cache/ip_cache.json` and looked up via `urllib` with timeout and status guards.
4. `output/dashboard.json` is written with summary counts, top IPs, country/range totals, and hourly buckets.
5. The frontend fetches `./output/dashboard.json` and renders the dashboard.

## Quick Start

Run the parser to populate the cache and generate `output/dashboard.json`:

```bash
python parser.py
