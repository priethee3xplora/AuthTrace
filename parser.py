from collections import Counter
from datetime import datetime, timezone
import ipaddress
import json
from pathlib import Path
import re
import urllib.error
import urllib.request

BASE_DIR = Path(__file__).resolve().parent
LOG_PATH = BASE_DIR / "samples" / "auth_sample.log"
CACHE_PATH = BASE_DIR / "cache" / "ip_cache.json"
OUTPUT_PATH = BASE_DIR / "output" / "dashboard.json"

SSH_FAIL_PATTERN = re.compile(
    r"^(?P<month>[A-Z][a-z]{2})\s+(?P<day>\d{1,2})\s+(?P<time>\d{2}:\d{2}:\d{2})\s+"
    r"(?P<host>\S+)\s+sshd\[\d+\]:\s+Failed password for "
    r"(?:invalid user\s+)?(?P<user>\S+)\s+from\s+(?P<ip>\S+)\s+port\s+(?P<port>\d+)"
)


def classify_ip(ip_str: str) -> str:
    try:
        addr = ipaddress.ip_address(ip_str)
    except ValueError:
        return "invalid"

    if addr.is_loopback:
        return "loopback"
    if addr.is_private:
        return "private"
    if addr.is_reserved or addr.is_unspecified or addr.is_multicast or not addr.is_global:
        return "non_routable"
    return "public"


def parse_auth_log(log_path: Path) -> tuple[list[dict], int]:
    events = []
    skipped = 0

    with log_path.open("r", encoding="utf-8") as handle:
        for line_number, raw_line in enumerate(handle, start=1):
            line = raw_line.strip()
            if not line:
                continue

            match = SSH_FAIL_PATTERN.search(line)
            if not match:
                skipped += 1
                print(f"[SKIP] Line {line_number} did not match: {line}")
                continue

            events.append(match.groupdict())

    return events, skipped


def load_cache(cache_path: Path) -> dict:
    if not cache_path.exists():
        return {}
    raw = cache_path.read_text(encoding="utf-8").strip()
    if not raw:
        return {}
    try:
        data = json.loads(raw)
        return data if isinstance(data, dict) else {}
    except json.JSONDecodeError:
        return {}


def save_cache(cache_path: Path, data: dict) -> None:
    cache_path.parent.mkdir(parents=True, exist_ok=True)
    with cache_path.open("w", encoding="utf-8") as handle:
        json.dump(data, handle, indent=2)


def lookup_ip(ip: str, timeout: float = 5.0) -> dict:
    url = f"https://ipwho.is/{ip}"
    request = urllib.request.Request(url, headers={"User-Agent": "AuthTrace/0.1"})
    now = datetime.now(timezone.utc).isoformat()

    try:
        with urllib.request.urlopen(request, timeout=timeout) as response:
            if response.status != 200:
                return {"status": "error", "reason": f"http_{response.status}", "checked_at": now}
            payload = json.loads(response.read().decode("utf-8"))
    except (urllib.error.URLError, TimeoutError, json.JSONDecodeError) as exc:
        return {"status": "error", "reason": type(exc).__name__, "checked_at": now}

    if not payload.get("success", False):
        return {
            "status": "error",
            "reason": payload.get("message", "lookup_failed"),
            "checked_at": now,
        }

    return {
        "status": "ok",
        "country": payload.get("country", "Unknown"),
        "country_code": payload.get("country_code", ""),
        "city": payload.get("city", ""),
        "checked_at": now,
    }


def build_dashboard(events: list[dict], skipped: int, cache: dict) -> dict:
    ip_counts = Counter(event["ip"] for event in events)
    country_counts = Counter()
    timeline_counts = Counter()
    top_ips = []

    for ip, count in ip_counts.most_common():
        kind = classify_ip(ip)
        geo = cache.get(ip, {})
        country = geo.get("country") if kind == "public" else kind
        country = country or "Unknown"
        country_counts[country] += count
        top_ips.append(
            {
                "ip": ip,
                "attempts": count,
                "classification": kind,
                "country": country,
                "cache_status": geo.get("status", "skipped"),
            }
        )

    for event in events:
        bucket = f"{event['month']} {event['day']} {event['time'][:2]}:00"
        timeline_counts[bucket] += 1

    return {
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "summary": {
            "failed_attempts": len(events),
            "unique_ips": len(ip_counts),
            "skipped_lines": skipped,
        },
        "top_ips": top_ips,
        "countries": [
            {"country": name, "attempts": count}
            for name, count in country_counts.most_common()
        ],
        "timeline": [
            {"bucket": bucket, "attempts": count}
            for bucket, count in sorted(timeline_counts.items())
        ],
    }


if __name__ == "__main__":
    events, skipped = parse_auth_log(LOG_PATH)
    cache = load_cache(CACHE_PATH)

    ip_counts = Counter(event["ip"] for event in events)
    for ip, count in ip_counts.most_common():
        kind = classify_ip(ip)
        print(f"{ip} - {count} attempts ({kind})")

        if kind == "public":
            entry = cache.get(ip)
            if not entry or entry.get("status") == "pending_lookup":
                cache[ip] = lookup_ip(ip)

    save_cache(CACHE_PATH, cache)

    dashboard = build_dashboard(events, skipped, cache)
    OUTPUT_PATH.parent.mkdir(parents=True, exist_ok=True)
    OUTPUT_PATH.write_text(json.dumps(dashboard, indent=2), encoding="utf-8")
    print(f"Wrote {OUTPUT_PATH}")