from fastapi import FastAPI
from pydantic import BaseModel, field_validator

app = FastAPI(title="Acme Scores API")


class ScorePayload(BaseModel):
    player: str
    points: int

    @field_validator("points")
    @classmethod
    def validate_points(cls, value: int) -> int:
        if value < 0:
            raise ValueError("points must be non-negative")
        return value


@app.get("/health")
def health_check() -> dict[str, str]:
    return {"status": "ok"}


@app.post("/scores")
def record_score(payload: ScorePayload) -> dict[str, int | str]:
    return {"player": payload.player, "points": payload.points}


# Intentional dead function to exercise KEEN006.
def old_score_calc(raw: int, bonus: int) -> int:
    return raw * 2 + bonus
