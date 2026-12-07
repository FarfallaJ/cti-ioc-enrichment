"""TLP 2.0 (FIRST Traffic Light Protocol v2.0) normalization + STIX markings.

TLP 2.0 renamed WHITE -> CLEAR and added AMBER+STRICT. Legacy 'white' is still
accepted and mapped to CLEAR so older inputs keep working.
"""
from __future__ import annotations

# accepted input spelling -> canonical TLP 2.0 key
_CANON = {
    "clear": "clear", "white": "clear",
    "green": "green",
    "amber": "amber",
    "amber+strict": "amber+strict", "amber-strict": "amber+strict",
    "amberstrict": "amber+strict", "strict": "amber+strict",
    "red": "red",
}

LABELS = {
    "clear": "TLP:CLEAR", "green": "TLP:GREEN", "amber": "TLP:AMBER",
    "amber+strict": "TLP:AMBER+STRICT", "red": "TLP:RED",
}

# Official OASIS STIX 2.1 TLP 2.0 marking-definition IDs.
_STIX_ID = {
    "clear": "marking-definition--94868c89-83c2-464b-929b-a1a8aa3c8487",
    "green": "marking-definition--bab4a63c-aed9-4cf5-a766-dfca5abac2bb",
    "amber": "marking-definition--55d920b0-5e8b-4f79-9ee9-91f868d9b421",
    "amber+strict": "marking-definition--939a9414-2ddd-4d32-a0cd-375ea402b003",
    "red": "marking-definition--e828b379-4e03-4974-9ac4-e53a884c97c1",
}


def normalize(value: str | None) -> str:
    """Canonical TLP 2.0 key (clear/green/amber/amber+strict/red); default amber."""
    v = (value or "").strip().lower().replace("tlp:", "").replace(" ", "")
    return _CANON.get(v, "amber")


def label(value: str | None) -> str:
    """Human label, e.g. 'TLP:AMBER+STRICT'."""
    return LABELS[normalize(value)]


def stix_marking_id(value: str | None) -> str:
    return _STIX_ID[normalize(value)]


def stix_marking(value: str | None) -> dict:
    """A STIX 2.1 TLP 2.0 marking-definition object (with legacy fields retained
    for readers that key off definition.tlp)."""
    key = normalize(value)
    return {
        "type": "marking-definition", "spec_version": "2.1",
        "id": _STIX_ID[key], "created": "2022-10-01T00:00:00.000Z",
        "name": LABELS[key],
        "definition_type": "tlp", "definition": {"tlp": key},
    }
