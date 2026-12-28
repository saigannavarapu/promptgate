import pytest

from gateway.scanners import classifier


@pytest.fixture(autouse=True)
def fake_classifier(monkeypatch):
    """Tests must run without the 700 MB model, so the classifier says "safe" by default."""
    monkeypatch.setattr(classifier, "score_text", lambda text: 0.0)
