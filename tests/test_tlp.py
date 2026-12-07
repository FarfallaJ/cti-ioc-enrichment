"""TLP 2.0 normalization + STIX marking tests."""
from ioc_enrich.tlp import normalize, label, stix_marking, stix_marking_id


def test_white_maps_to_clear():
    assert normalize("white") == "clear"
    assert label("WHITE") == "TLP:CLEAR"
    assert label("tlp:white") == "TLP:CLEAR"


def test_amber_strict_variants():
    for v in ("amber+strict", "AMBER+STRICT", "amber-strict", "amberstrict", "strict"):
        assert normalize(v) == "amber+strict"
    assert label("amber+strict") == "TLP:AMBER+STRICT"


def test_default_is_amber():
    assert normalize(None) == "amber"
    assert normalize("bogus") == "amber"


def test_stix_marking_uses_official_ids_and_name():
    m = stix_marking("clear")
    assert m["id"] == "marking-definition--94868c89-83c2-464b-929b-a1a8aa3c8487"
    assert m["name"] == "TLP:CLEAR"
    assert m["definition"]["tlp"] == "clear"
    assert stix_marking_id("amber+strict").startswith("marking-definition--939a9414")
