"""Deterministic canonical JSON serialization and SHA-256 helpers."""

from __future__ import annotations

import hashlib
import json
import math
from typing import Any


def normalize_for_json(value: Any) -> Any:
    if value is None or isinstance(value, (bool, int, str)):
        return value
    if isinstance(value, float):
        if math.isnan(value) or math.isinf(value):
            raise ValueError(f"Non-finite float not allowed: {value!r}")
        return value
    if isinstance(value, bytes):
        return {"__bytes_hex__": value.hex()}
    if hasattr(value, "to_canonical_dict") and callable(value.to_canonical_dict):
        return value.to_canonical_dict()
    if isinstance(value, dict):
        return {str(k): normalize_for_json(value[k]) for k in sorted(value.keys(), key=lambda x: str(x))}
    if isinstance(value, (list, tuple)):
        return [normalize_for_json(v) for v in value]
    if isinstance(value, (set, frozenset)):
        return sorted((normalize_for_json(v) for v in value), key=lambda x: canonical_dumps(x))
    raise TypeError(f"Unsupported type for canonical JSON: {type(value).__name__}")


def canonical_dumps(value: Any) -> str:
    return json.dumps(normalize_for_json(value), sort_keys=True, separators=(",", ":"), ensure_ascii=False, allow_nan=False)


def sha256_canonical(value: Any) -> str:
    return hashlib.sha256(canonical_dumps(value).encode("utf-8")).hexdigest()
