"""ScamLens PK: explainable URL risk heuristics."""
from .analyzer import AnalysisResult, Signal, analyze_url

__all__ = ["AnalysisResult", "Signal", "analyze_url"]
