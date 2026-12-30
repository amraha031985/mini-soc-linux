#!/usr/bin/env python3
"""Synchronise le flux CIRCL OSINT et enrichit les alertes Wazuh par correspondance exacte."""

import argparse
import ipaddress
import json
import os
import re
import socket
import sys
import tempfile
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timezone
from pathlib import Path
from urllib.request import Request, urlopen
from uuid import UUID


FEED = "https://www.circl.lu/doc/misp/feed-osint"
QUEUE = "/var/ossec/queue/sockets/queue"
HASH_LENGTH = {"md5": 32, "sha1": 40, "sha256": 64}
MAX_RESPONSE_BYTES = 12_000_000


def read_feed_file(filename):
    request = Request(f"{FEED}/{filename}", headers={"User-Agent": "Mini-SOC CTI/1.0"})
    with urlopen(request, timeout=20) as response:
        if response.geturl().rstrip("/") != request.full_url:
            raise ValueError("Redirection inattendue dans le flux CTI.")
        contents = response.read(MAX_RESPONSE_BYTES + 1)
    if len(contents) > MAX_RESPONSE_BYTES:
        raise ValueError("Fichier CTI trop volumineux.")
    return json.loads(contents)


def normalize(kind, value):
    if not isinstance(value, str):
        return None
    value = value.strip().lower()
    if kind == "ip":
        try:
            address = ipaddress.ip_address(value)
        except ValueError:
            return None
        return str(address) if address.is_global and not address.is_multicast else None
    if kind == "domain":
        try:
            domain = value.rstrip(".").encode("idna").decode("ascii")
        except UnicodeError:
            return None
        labels = domain.split(".")
        if len(domain) <= 253 and len(labels) > 1 and not labels[-1].isdigit() and all(
            re.fullmatch(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?", label)
            for label in labels
        ):
            return domain
        return None
    if kind in HASH_LENGTH and re.fullmatch(r"[0-9a-f]{" + str(HASH_LENGTH[kind]) + r"}", value):
        return value
    return None


def indicator_values(kind, value):
    if kind in {"ip-src", "ip-dst"}:
        yield "ip", value
    elif kind in {"domain", "hostname"}:
        yield "domain", value
    elif kind in HASH_LENGTH:
        yield kind, value
    elif kind.startswith("filename|") and "|" in value:
        yield kind.split("|", 1)[1], value.rsplit("|", 1)[1]
    elif kind == "domain|ip" and "|" in value:
        domain, address = value.split("|", 1)
        yield "domain", domain
        yield "ip", address


def read_misp_event(event_uuid):
    return read_feed_file(f"{event_uuid}.json")["Event"]


def sync_cache(output, limit):
    manifest = read_feed_file("manifest.json")
    ordered = sorted(
        manifest.items(), key=lambda item: int(item[1].get("timestamp") or 0), reverse=True
    )
    event_uuids = [str(UUID(event_uuid)) for event_uuid, _ in ordered[:limit]]
    with ThreadPoolExecutor(max_workers=4) as downloads:
        events = list(downloads.map(read_misp_event, event_uuids))

    indicators = {kind: {} for kind in ("ip", "domain", *HASH_LENGTH)}
    for event_uuid, event in zip(event_uuids, events):
        attributes = list(event.get("Attribute", []))
        for misp_object in event.get("Object", []):
            attributes.extend(misp_object.get("Attribute", []))
        for attribute in attributes:
            if str(attribute.get("to_ids")).lower() not in {"true", "1"}:
                continue
            if str(attribute.get("deleted")).lower() in {"true", "1"}:
                continue
            for kind, value in indicator_values(attribute["type"], attribute["value"]):
                normalized = normalize(kind, value)
                if normalized:
                    indicators[kind].setdefault(
                        normalized, {"event_uuid": event_uuid, "attribute_uuid": attribute.get("uuid")}
                    )

    counts = {kind: len(records) for kind, records in indicators.items()}
    if not counts["ip"] or not counts["domain"] or not any(counts[kind] for kind in HASH_LENGTH):
        raise ValueError("Le lot CTI doit contenir des IP, des domaines et des empreintes.")

    cache = {
        "source": "CIRCL OSINT",
        "feed": FEED,
        "retrieved_at": datetime.now(timezone.utc).isoformat(),
        "indicators": indicators,
    }
    output.parent.mkdir(parents=True, exist_ok=True)
    with tempfile.NamedTemporaryFile(mode="w", encoding="utf-8", dir=output.parent, delete=False) as file:
        temporary = Path(file.name)
        try:
            json.dump(cache, file, ensure_ascii=False)
            file.write("\n")
            file.close()
            os.replace(temporary, output)
        finally:
            temporary.unlink(missing_ok=True)
    print(json.dumps({"output": str(output), "counts": counts}, ensure_ascii=False))


def field(data, path):
    for name in path.split("."):
        if not isinstance(data, dict):
            return None
        data = data.get(name)
    return data


ALERT_FIELDS = {
    "ip": ("data.source.ip", "data.destination.ip", "data.srcip", "data.dstip"),
    "domain": ("data.dns.question.name", "data.destination.domain"),
    "sha256": ("data.observed_file.hash.sha256", "data.file.hash.sha256", "syscheck.sha256_after"),
    "sha1": ("data.observed_file.hash.sha1", "data.file.hash.sha1", "syscheck.sha1_after"),
    "md5": ("data.observed_file.hash.md5", "data.file.hash.md5", "syscheck.md5_after"),
}


def enrich(alert, cache):
    matches = {}
    for kind, paths in ALERT_FIELDS.items():
        for path in paths:
            value = normalize(kind, field(alert, path))
            record = cache["indicators"].get(kind, {}).get(value)
            if record:
                matches.setdefault((kind, value), record)

    for (kind, value), record in matches.items():
        yield {
            "integration": "soc-circl-cti",
            "event": {"action": "indicator_matched"},
            "simulation": field(alert, "data.simulation") in (True, "true"),
            "correlation": {"case_id": field(alert, "data.correlation.case_id")},
            "cti": {
                "source": cache["source"],
                "retrieved_at": cache["retrieved_at"],
                "type": kind,
                "value": value,
                "event_uuid": record["event_uuid"],
                "attribute_uuid": record.get("attribute_uuid"),
                "original_alert_id": alert["id"],
                "original_rule_id": field(alert, "rule.id"),
                "original_agent": field(alert, "agent.name"),
            },
        }


def process_alert(alert_path, cache_path, send_to_wazuh):
    alert = json.loads(alert_path.read_text(encoding="utf-8"))
    cache = json.loads(cache_path.read_text(encoding="utf-8"))
    for match in enrich(alert, cache):
        event = json.dumps(match, ensure_ascii=False, separators=(",", ":"))
        if send_to_wazuh:
            with socket.socket(socket.AF_UNIX, socket.SOCK_DGRAM) as queue:
                queue.sendto(f"1:soc-cti:{event}".encode("utf-8"), QUEUE)
        else:
            print(event)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    commands = parser.add_subparsers(dest="command", required=True)
    update = commands.add_parser("update")
    update.add_argument("--cache", type=Path, required=True)
    update.add_argument("--limit", type=int, default=12, choices=range(1, 31), metavar="1..30")
    alert = commands.add_parser("alert")
    alert.add_argument("path", type=Path)
    alert.add_argument("--cache", type=Path, required=True)
    alert.add_argument("--wazuh", action="store_true")
    args = parser.parse_args()
    try:
        if args.command == "update":
            sync_cache(args.cache, args.limit)
        else:
            process_alert(args.path, args.cache, args.wazuh)
    except (OSError, ValueError, KeyError) as error:
        print(f"Erreur CTI : {error}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
