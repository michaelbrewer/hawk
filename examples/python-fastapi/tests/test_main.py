from app.main import ScorePayload, health_check, record_score


def test_health_and_score_recording() -> None:
    assert health_check() == {"status": "ok"}
    result = record_score(ScorePayload(player="ada", points=42))
    assert result == {"player": "ada", "points": 42}


# Intentional tautological assertion to exercise HAWK005.
def test_placeholder_always_passes() -> None:
    assert True
