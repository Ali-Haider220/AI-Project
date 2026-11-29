"""Python versions of the JSON shapes in docs/contract.md (v0.1).
If the contract changes, change this file to match."""
from typing import Literal, Optional

from pydantic import BaseModel, Field

EventType = Literal["auth_login", "network_flow", "web_request"]
Label = Literal["benign", "brute_force", "port_scan", "ddos", "data_exfiltration", "other_attack"]
Verdict = Literal["true_positive", "false_positive", "needs_review"]
Severity = Literal["low", "medium", "high", "critical"]
ActionType = Literal["block_ip", "isolate_host", "reset_credentials", "monitor", "escalate", "no_action"]
Decision = Literal["approved", "rejected"]
IncidentStatus = Literal["pending_review", "approved", "rejected", "closed"]


# ---- Section 3: Detection ----
class LogEvent(BaseModel):
    event_id: str
    timestamp: str
    event_type: EventType
    source_ip: str
    dest_ip: Optional[str] = None
    features: dict


class DetectionResult(BaseModel):
    event_id: str
    is_anomalous: bool
    anomaly_score: float = Field(ge=0, le=1)
    predicted_label: Label
    model_name: str
    model_version: str


# ---- Section 4: Alert ----
class Alert(BaseModel):
    alert_id: str
    event_id: str
    created_at: str
    event_type: EventType
    source_ip: str
    dest_ip: Optional[str] = None
    anomaly_score: float
    predicted_label: Label
    model_name: str
    features: dict
    context: Optional[dict] = None


# ---- Section 6: Incident report ----
class MitreTechnique(BaseModel):
    technique_id: str
    name: str


class Evidence(BaseModel):
    source: Literal["alert", "knowledge", "history"]
    detail: str


class RecommendedAction(BaseModel):
    action_id: str
    action_type: ActionType
    target: str
    description: str
    requires_approval: bool = True


class IncidentReport(BaseModel):
    incident_id: str
    alert_id: str
    created_at: str
    verdict: Verdict
    severity: Severity
    confidence: float = Field(ge=0, le=1)
    summary: str
    explanation: str
    mitre_techniques: list[MitreTechnique]
    evidence: list[Evidence]
    recommended_actions: list[RecommendedAction]
    status: IncidentStatus = "pending_review"


# ---- Section 7: Approval ----
class ApprovalRequest(BaseModel):
    action_id: str
    decision: Decision
    decided_by: str
    note: Optional[str] = None
