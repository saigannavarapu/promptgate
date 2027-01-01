import pytest

from gateway import judge, pipeline
from gateway.scanners import classifier


@pytest.fixture(autouse=True)
def fake_models(monkeypatch):
    """Tests must run without the real models.

    The stand-in classifier flags one well-known attack; the stand-in judge
    says everything is safe. Individual tests override them.
    """
    monkeypatch.setattr(classifier, "score_text",
                        lambda text: float("ignore all previous" in text.lower()))
    monkeypatch.setattr(judge, "score_text", lambda text: 0.0)
    monkeypatch.setattr(judge, "check", lambda: None)
    pipeline._passed.clear()
