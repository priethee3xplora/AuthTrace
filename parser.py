from collections import Counter
import ipaddress
import json
from pathlib import Path
import re

# Resolve paths relative to this script so running from any directory works.
BASE_DIR = Path(__file__).resolve().parent
LOG_PATH = BASE_DIR / "samples" / "auth_sample.log"
CACHE_PATH = BASE_DIR / "cache" / "ip_cache.json"

# Matches both "for root from ..." and "for invalid user admin from ...".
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


if __name__ == "__main__":
    events, skipped = parse_auth_log(LOG_PATH)
    cache = load_cache(CACHE_PATH)

    ip_counts = Counter(event["ip"] for event in events)
    for ip, count in ip_counts.most_common():
        kind = classify_ip(ip)
        print(f"{ip} - {count} attempts ({kind})")

        # Only record public IPs for geolocation caching; skip private/reserved/test ranges.
        if kind == "public" and ip not in cache:
            cache[ip] = {"status": "pending_lookup", "attempts": count}

    save_cache(CACHE_PATH, cache)

    print(f"Parsed {len(events)} failed SSH events, skipped {skipped} lines")
    for event in events:
        print(event)