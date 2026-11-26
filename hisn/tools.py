"""Hisn's three local triage tools."""
from __future__ import annotations

import json
from datetime import datetime, timedelta, timezone
from pathlib import Path

from hisn.retrieval import search_runbooks

_DATA_DIR = Path(__file__).resolve().parent / "data"
_ASSETS_PATH = _DATA_DIR / "assets.json"
_ALERTS_PATH = _DATA_DIR / "alerts.jsonl"

def _read_json(path: Path):
    with path.open("r", encoding="utf-8") as handle:
        return json.load(handle)

def lookup_asset(host: str) -> dict:
    """Return the owner, criticality and environment for a known host."""
    assets = _read_json(_ASSETS_PATH)
    if isinstance(assets, dict):
        # Accept either a host-keyed mapping or a wrapper containing an assets list.
        assets = assets.get("assets", assets)
        if isinstance(assets, dict):
            for key, value in assets.items():
                if str(key).strip().casefold() == host.strip().casefold():
                    return {**value, "host": value.get("host", key), "known": True}
            return {"host": host, "known": False}
    for asset in assets:
        asset_host = str(asset.get("host", asset.get("name", "")))
        if asset_host.strip().casefold() == host.strip().casefold():
            return {**asset, "known": True}
    return {"host": host, "known": False}

def _parse_timestamp(value: str) -> datetime:
    parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
    if parsed.tzinfo is None:
        parsed = parsed.replace(tzinfo=timezone.utc)
    return parsed.astimezone(timezone.utc)

def related_alerts(rule_id: str, agent: str, around: str, window_minutes: int = 60) -> dict:
    """Count matching alerts on the same agent in the inclusive look-back window."""
    if isinstance(window_minutes, bool) or not isinstance(window_minutes, int) or not 1 <= window_minutes <= 1440:
        raise ValueError("window_minutes must be between 1 and 1440")
    end = _parse_timestamp(around)
    start = end - timedelta(minutes=window_minutes)
    ids = []
    with _ALERTS_PATH.open("r", encoding="utf-8") as handle:
        for line in handle:
            if not line.strip():
                continue
            alert = json.loads(line)
            rule = alert.get("rule") or {}
            alert_agent = alert.get("agent") or {}
            if str(rule.get("id")) != str(rule_id):
                continue
            if str(alert_agent.get("name", "")).casefold() != agent.casefold():
                continue
            timestamp = _parse_timestamp(alert["timestamp"])
            if start <= timestamp <= end:
                ids.append(alert["id"])
    return {"count": len(ids), "alert_ids": ids}

TOOLS = {
    "lookup_asset": lookup_asset,
    "search_runbooks": search_runbooks,
    "related_alerts": related_alerts,
}

TOOL_SCHEMAS = [
    {
        "name": "lookup_asset",
        "description": "Look up ownership, criticality and environment for a host.",
        "input_schema": {
            "type": "object",
            "properties": {"host": {"type": "string"}},
            "required": ["host"],
            "additionalProperties": False,
        },
    },
    {
        "name": "search_runbooks",
        "description": "Search SOC runbooks and return relevant runbook IDs and snippets.",
        "input_schema": {
            "type": "object",
            "properties": {"query": {"type": "string"}, "k": {"type": "integer"}},
            "required": ["query"],
            "additionalProperties": False,
        },
    },
    {
        "name": "related_alerts",
        "description": "Count alerts with the same rule and agent in a look-back time window.",
        "input_schema": {
            "type": "object",
            "properties": {
                "rule_id": {"type": "string"},
                "agent": {"type": "string"},
                "around": {"type": "string"},
                "window_minutes": {"type": "integer"},
            },
            "required": ["rule_id", "agent", "around"],
            "additionalProperties": False,
        },
    },
]
