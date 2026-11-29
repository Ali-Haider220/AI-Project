"""Built-in fake modules. They let the Platform run alone, before Saif and Hassan finish.
Same shapes as the contract, but the answer depends on the input so the demo looks alive.
Real modules replace these when USE_MOCK_DETECTION / USE_MOCK_AGENT are set to false."""
from .schemas import Alert, LogEvent
from .util import new_id, now_utc


def mock_detect(event: LogEvent) -> dict:
    f = event.features
    if f.get("failed_logins_last_minute", 0) >= 10:
        label, score = "brute_force", 0.94
    elif f.get("unique_ports_scanned", 0) >= 50:
        label, score = "port_scan", 0.91
    elif f.get("packets_per_second", 0) >= 10000:
        label, score = "ddos", 0.97
    elif f.get("bytes_sent", 0) >= 50_000_000:
        label, score = "data_exfiltration", 0.89
    else:
        label, score = "benign", 0.05
    return {
        "event_id": event.event_id,
        "is_anomalous": label != "benign",
        "anomaly_score": score,
        "predicted_label": label,
        "model_name": "mock_rules",
        "model_version": "0.0.1",
    }


# label -> (technique id, technique name, severity, action, what happened)
_TEMPLATES = {
    "brute_force": ("T1110", "Brute Force", "high", "block_ip",
                    "Someone tried many passwords in a short time."),
    "port_scan": ("T1046", "Network Service Discovery", "medium", "block_ip",
                  "Someone probed many network ports, which usually comes before an attack."),
    "ddos": ("T1498", "Network Denial of Service", "critical", "escalate",
             "A flood of traffic is trying to overwhelm a service."),
    "data_exfiltration": ("T1041", "Exfiltration Over C2 Channel", "critical", "isolate_host",
                          "An unusually large amount of data is leaving the network."),
    "other_attack": ("T1190", "Exploit Public-Facing Application", "medium", "escalate",
                     "Suspicious activity that does not match a known pattern."),
}


def mock_investigate(alert: Alert) -> dict:
    tech_id, tech_name, severity, action, what = _TEMPLATES.get(
        alert.predicted_label, _TEMPLATES["other_attack"])
    target = alert.dest_ip if action == "isolate_host" and alert.dest_ip else alert.source_ip
    previous = (alert.context or {}).get("previous_alerts_from_ip", 0)
    return {
        "incident_id": new_id("inc"),
        "alert_id": alert.alert_id,
        "created_at": now_utc(),
        "verdict": "true_positive",
        "severity": severity,
        "confidence": 0.8,
        "summary": f"{what} Source: {alert.source_ip}.",
        "explanation": (f"The detection model scored this event {alert.anomaly_score:.2f} and labelled it "
                        f"'{alert.predicted_label}'. This matches MITRE {tech_id} ({tech_name}). "
                        f"The same IP caused {previous} earlier alert(s). "
                        "(This text comes from the mock agent.)"),
        "mitre_techniques": [{"technique_id": tech_id, "name": tech_name}],
        "evidence": [
            {"source": "alert", "detail": f"Anomaly score {alert.anomaly_score:.2f}"},
            {"source": "history", "detail": f"{previous} previous alert(s) from this IP"},
            {"source": "knowledge", "detail": f"Matches MITRE {tech_id} {tech_name}"},
        ],
        "recommended_actions": [{
            "action_id": new_id("act"),
            "action_type": action,
            "target": target,
            "description": f"Recommended response for {alert.predicted_label}: {action} on {target}",
            "requires_approval": True,
        }],
        "status": "pending_review",
    }
