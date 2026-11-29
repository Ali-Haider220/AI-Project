"""The business logic: event -> detection -> alert -> investigation -> incident,
and the human approval step."""
from typing import Optional

from . import clients, db
from .errors import PlatformError
from .schemas import Alert, ApprovalRequest, LogEvent
from .util import new_id, now_utc


def process_event(event: LogEvent) -> dict:
    detection = clients.detect(event)

    result = {
        "event_id": event.event_id,
        "is_anomalous": detection.is_anomalous,
        "anomaly_score": detection.anomaly_score,
        "predicted_label": detection.predicted_label,
        "alert_id": None,
        "incident_id": None,
        "note": None,
    }
    if not detection.is_anomalous:
        return result  # normal traffic: nothing to store

    alert = Alert(
        alert_id=new_id("alr"),
        event_id=event.event_id,
        created_at=now_utc(),
        event_type=event.event_type,
        source_ip=event.source_ip,
        dest_ip=event.dest_ip,
        anomaly_score=detection.anomaly_score,
        predicted_label=detection.predicted_label,
        model_name=detection.model_name,
        features=event.features,
        # counted BEFORE saving this alert, so it means "earlier alerts"
        context={"previous_alerts_from_ip": db.count_alerts_from_ip(event.source_ip)},
    )
    db.save_alert(alert.model_dump())
    result["alert_id"] = alert.alert_id

    try:
        report = clients.investigate(alert)
    except PlatformError as e:
        # The alert is already saved, so we do not lose it if the agent is down.
        result["note"] = f"Alert saved, but the investigation failed: {e.message}"
        return result

    db.save_incident(report.model_dump())
    result["incident_id"] = report.incident_id
    return result


def get_incident_detail(incident_id: str) -> dict:
    incident = db.get_incident(incident_id)
    if incident is None:
        raise PlatformError(404, "not_found", f"Incident {incident_id} does not exist")
    incident["alert"] = db.get_alert(incident["alert_id"])
    incident["decisions"] = db.get_decisions(incident_id)
    return incident


def record_decision(incident_id: str, req: ApprovalRequest) -> dict:
    incident = db.get_incident(incident_id)
    if incident is None:
        raise PlatformError(404, "not_found", f"Incident {incident_id} does not exist")

    action_ids = [a["action_id"] for a in incident["recommended_actions"]]
    if req.action_id not in action_ids:
        raise PlatformError(404, "not_found", f"Action {req.action_id} is not part of this incident")
    if any(d["action_id"] == req.action_id for d in db.get_decisions(incident_id)):
        raise PlatformError(400, "invalid_input", "A decision was already recorded for this action")

    db.save_decision(req.action_id, incident_id, req.decision, req.decided_by, req.note, now_utc())

    decisions = db.get_decisions(incident_id)
    if any(d["decision"] == "approved" for d in decisions):
        status = "approved"
    elif len(decisions) == len(action_ids):
        status = "rejected"  # every action was decided and none was approved
    else:
        status = "pending_review"
    db.update_incident_status(incident_id, status)

    return {
        "incident_id": incident_id,
        "action_id": req.action_id,
        "decision": req.decision,
        "status": status,
        "executed": False,
        "execution_note": "Simulated only. No real firewall was changed.",
    }
