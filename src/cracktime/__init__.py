"""cracktime — offline educational password-cracking time estimator."""
from .estimate import analyze, AnalysisResult, Finding

__version__ = "0.1.0"

__all__ = ["analyze", "AnalysisResult", "Finding", "__version__"]
