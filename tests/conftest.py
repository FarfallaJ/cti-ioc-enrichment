"""Suite-wide guard: the hash-to-C2 engine never reaches the network in tests,
and its on-disk cache stays off. Fixtures use RFC 5737 / RFC 2606 values."""
import pytest


@pytest.fixture(autouse=True)
def _no_c2_network(monkeypatch):
    import ioc_enrich.c2.http as c2http
    import ioc_enrich.c2.model as c2model

    def _blocked(*a, **k):
        raise RuntimeError("network blocked in tests")

    monkeypatch.setattr(c2http, "requests_transport", _blocked)
    monkeypatch.setenv("STATION_C2_CACHE_TTL", "0")
    monkeypatch.setattr(c2model, "ALLOW_DOCUMENTATION_RANGES", True)
    yield
