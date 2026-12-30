"""FastAPI endpoints for ScamLens."""
from fastapi import FastAPI, HTTPException
from pydantic import BaseModel, Field
from .analyzer import analyze_url

app = FastAPI(
    title="ScamLens PK API",
    description="Local URL heuristics. Submitted URLs are not fetched or stored.",
    version="0.1.0",
)


class AnalyzeRequest(BaseModel):
    url: str = Field(min_length=1, max_length=4096)


@app.get("/health")
def health() -> dict[str, str]:
    return {"status": "ok", "service": "scamlens-pk"}


@app.post("/api/v1/analyze")
def analyze(request: AnalyzeRequest) -> dict:
    try:
        return analyze_url(request.url).to_dict()
    except ValueError as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from exc
