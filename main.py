from fastapi import FastAPI
from pydantic import BaseModel

app = FastAPI(title="Login Risk Scoring Service")

class RiskRequest(BaseModel):
    email: str
    ip_address: str
    user_agent: str | None = None
    failed_count_last_10m: int = 0
    failed_count_email_ip_last_10m: int = 0

class RiskResponse(BaseModel):
    risk_score: float
    decision: str
    reason: str

@app.post("/risk-score", response_model=RiskResponse)
def risk_score(req: RiskRequest):
    score = 0.0
    reason = "Low risk"

    # Simple "AI-like" scoring rules
    if req.failed_count_last_10m >= 5:
        score += 0.6
        reason = "High failures from IP (10m)"

    if req.failed_count_email_ip_last_10m >= 3:
        score += 0.5
        reason = "Repeated failures for email+ip (10m)"

    # cap score at 1.0
    score = min(score, 1.0)

    if score >= 0.7:
        return RiskResponse(risk_score=score, decision="BLOCK", reason=reason)
    elif score >= 0.4:
        return RiskResponse(risk_score=score, decision="CHALLENGE", reason=reason)
    else:
        return RiskResponse(risk_score=score, decision="ALLOW", reason=reason)
