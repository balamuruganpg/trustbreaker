"""Write an explicitly projected benchmark summary."""

import json
from pathlib import Path

_PRIVATE_FIELDS = (
    "text",
    "variants",
    "decoded_text",
    "offset",
    "offsets",
    "verdict",
    "verdicts",
    "trace_id",
    "trace_ids",
    "payload",
)


def write_aggregate_summary(path: Path, summary: dict[str, object]) -> None:
    payload = json.dumps(summary, indent=2, allow_nan=False) + "\n"
    if any(f'"{field}"' in payload for field in _PRIVATE_FIELDS):
        raise SystemExit("Refusing to write a report that contains per-variant data.")
    path.write_text(payload, encoding="utf-8")
