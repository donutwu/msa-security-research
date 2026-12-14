from dataclasses import dataclass, field
from typing import Dict

@dataclass
class RiskResult:
    target_service: str
    risk_type: str
    risk_score: float
    score_c: float
    score_a: float
    score_b: float
    details: Dict[str, float] = field(default_factory=dict)

    namespace: str = "default"
    project: str = "unknown"
