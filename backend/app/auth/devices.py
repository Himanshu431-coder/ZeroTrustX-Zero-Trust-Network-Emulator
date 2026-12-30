"""Device registry validation and trusted login eligibility."""

import hashlib
import hmac
import json
import re
from collections.abc import Mapping
from dataclasses import dataclass, field
from types import MappingProxyType

_FIELDS = frozenset({"device_id", "status", "registered_at", "token_hash"})
_DIGEST = re.compile(r"[0-9a-f]{64}")
_DUMMY_HASH = "0" * 64


class DeviceRegistryError(Exception):
    """Invalid device registry configuration."""


@dataclass(frozen=True)
class DeviceEntry:
    device_id: str
    status: str
    registered_at: str
    token_hash: str = field(repr=False)


@dataclass(frozen=True)
class DeviceRegistry:
    entries: Mapping[str, DeviceEntry] = field(repr=False)

    def __repr__(self) -> str:
        return f"DeviceRegistry(devices={len(self.entries)})"


def _nonblank(value: object) -> bool:
    return isinstance(value, str) and bool(value.strip())


def parse_device_registry(registry_json: str) -> DeviceRegistry:
    """Validate every entry before returning a read-only registry."""
    if not _nonblank(registry_json):
        raise DeviceRegistryError("device registry must be a nonblank JSON string")
    try:
        data = json.loads(registry_json)
    except (ValueError, RecursionError):
        raise DeviceRegistryError("device registry is not valid JSON") from None

    if not isinstance(data, list):
        raise DeviceRegistryError("device registry must be a JSON array")

    entries = {}
    for item in data:
        if not isinstance(item, dict) or item.keys() != _FIELDS:
            raise DeviceRegistryError("device registry entry has unexpected fields")

        device_id = item["device_id"]
        digest = item["token_hash"]
        if not _nonblank(device_id) or not _nonblank(item["registered_at"]):
            raise DeviceRegistryError("device registry entry has an invalid text field")
        if not isinstance(digest, str) or not _DIGEST.fullmatch(digest):
            raise DeviceRegistryError("device registry entry has an invalid token hash") from None
        if item["status"] not in ("active", "revoked"):
            raise DeviceRegistryError("device registry entry has an invalid status")
        if device_id in entries:
            raise DeviceRegistryError("device registry contains a duplicate device_id")
        entries[device_id] = DeviceEntry(**item)

    return DeviceRegistry(MappingProxyType(entries))


def is_registered_device(
    registry: DeviceRegistry, *, device_id: str, registration_token: str
) -> bool:
    """Require an active device and an exact match for the supplied token."""
    if not _nonblank(device_id) or not _nonblank(registration_token):
        return False
    try:
        digest = hashlib.sha256(registration_token.encode("utf-8")).hexdigest()
    except UnicodeEncodeError:
        return False

    entry = registry.entries.get(device_id)
    expected = entry.token_hash if entry is not None else _DUMMY_HASH
    matches = hmac.compare_digest(digest, expected)
    return entry is not None and entry.status == "active" and matches
