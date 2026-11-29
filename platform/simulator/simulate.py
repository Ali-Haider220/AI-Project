"""Log simulator: sends fake events to the Platform so the system has something to react to.

Examples (run from the platform/ folder):
  python -m simulator.simulate --scenario normal --count 10
  python -m simulator.simulate --scenario brute_force
  python -m simulator.simulate --scenario demo          # mix of normal traffic and attacks

NOTE: the feature names below match the mock detection rules in app/mocks.py.
When Saif finalises his real feature names, update make_event() to use them."""
import argparse
import random
import time
import uuid
from datetime import datetime, timezone

import httpx

INTERNAL_HOSTS = ["10.0.0.5", "10.0.0.8", "10.0.0.12", "10.0.0.20"]
ATTACKER_IPS = ["203.0.113.45", "198.51.100.23", "192.0.2.77"]


def _now() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _base(event_type: str, source_ip: str, features: dict) -> dict:
    return {
        "event_id": f"evt_{uuid.uuid4().hex[:8]}",
        "timestamp": _now(),
        "event_type": event_type,
        "source_ip": source_ip,
        "dest_ip": random.choice(INTERNAL_HOSTS),
        "features": features,
    }


def make_event(scenario: str) -> dict:
    if scenario == "normal":
        return _base("auth_login", f"192.168.1.{random.randint(2, 200)}", {
            "failed_logins_last_minute": random.randint(0, 2),
            "unique_usernames_tried": 1,
            "bytes_sent": random.randint(500, 5000),
            "bytes_received": random.randint(500, 5000),
            "duration_seconds": random.randint(1, 30),
        })
    if scenario == "brute_force":
        return _base("auth_login", random.choice(ATTACKER_IPS), {
            "failed_logins_last_minute": random.randint(30, 90),
            "unique_usernames_tried": random.randint(5, 20),
            "bytes_sent": random.randint(1000, 4000),
            "bytes_received": random.randint(500, 2000),
            "duration_seconds": 60,
        })
    if scenario == "port_scan":
        return _base("network_flow", random.choice(ATTACKER_IPS), {
            "unique_ports_scanned": random.randint(100, 1000),
            "packets_per_second": random.randint(200, 900),
            "bytes_sent": random.randint(5000, 20000),
            "duration_seconds": random.randint(5, 30),
        })
    if scenario == "ddos":
        return _base("network_flow", random.choice(ATTACKER_IPS), {
            "packets_per_second": random.randint(20000, 80000),
            "bytes_sent": random.randint(1_000_000, 9_000_000),
            "duration_seconds": random.randint(10, 60),
        })
    if scenario == "data_exfiltration":
        return _base("network_flow", random.choice(INTERNAL_HOSTS), {
            "bytes_sent": random.randint(60_000_000, 400_000_000),
            "packets_per_second": random.randint(500, 3000),
            "duration_seconds": random.randint(120, 900),
        })
    raise SystemExit(f"Unknown scenario: {scenario}")


def main() -> None:
    p = argparse.ArgumentParser(description="Send fake log events to the Platform")
    p.add_argument("--url", default="http://localhost:8000", help="Platform address")
    p.add_argument("--scenario", default="demo",
                   choices=["normal", "brute_force", "port_scan", "ddos", "data_exfiltration", "demo"])
    p.add_argument("--count", type=int, default=5, help="number of events (ignored for demo)")
    p.add_argument("--delay", type=float, default=1.0, help="seconds between events")
    args = p.parse_args()

    if args.scenario == "demo":
        # mostly normal traffic, with attacks mixed in
        plan = ["normal"] * 4 + ["brute_force"] + ["normal"] * 3 + ["port_scan"] + \
               ["normal"] * 2 + ["data_exfiltration"] + ["normal"] * 2 + ["ddos"]
    else:
        plan = [args.scenario] * args.count

    for scenario in plan:
        event = make_event(scenario)
        try:
            r = httpx.post(f"{args.url}/events", json=event, timeout=90)
        except httpx.HTTPError as e:
            raise SystemExit(f"Cannot reach the Platform at {args.url}: {e}")
        body = r.json()
        print(f"[{scenario:17}] HTTP {r.status_code} -> {body}")
        time.sleep(args.delay)


if __name__ == "__main__":
    main()
