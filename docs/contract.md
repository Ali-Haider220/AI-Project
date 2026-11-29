# Contract: AI Security Operations Analyst

**Version:** v0.1
**Owner of this file:** Team leader (Platform). Nobody else edits it directly. To request a change, tell the leader, who updates this file and bumps the version.

This file is the agreement between our four modules. Each module sends and receives exactly the JSON shown here. If everyone follows it, the modules fit together without surprises.

---

## 1. The big picture

```
Log event ──► [Platform] ──► POST /detect ──► [Detection]
                 │                                 │
                 │◄──────── DetectionResult ◄──────┘
                 │
          (if anomalous, Platform builds an Alert)
                 │
                 ├──► POST /investigate ──► [Agent] ──► POST /search ──► [Knowledge]
                 │                             │                            │
                 │◄──────── IncidentReport ◄───┘◄──────── results ◄──────────┘
                 │
          Dashboard shows the incident
                 │
          Human approves or rejects actions ──► POST /incidents/{id}/approval
```

| Module | Owner | Folder | Port |
|---|---|---|---|
| Platform (API, database, dashboard, simulator) | Leader | `platform/` | 8000 |
| A. Detection (ML) | Saif | `detection/` | 8001 |
| B. Analyst Agent | Hassan | `agent/` | 8002 |
| C. Knowledge (MITRE search) | Ahmad | `knowledge/` | 8003 |

Only the **Platform** talks to the dashboard and the database. The other three modules are small services with their own endpoints.

---

## 2. General rules (apply to everything)

| Rule | Decision |
|---|---|
| Format | All requests and responses are JSON |
| Field names | `snake_case` (example: `source_ip`) |
| Timestamps | ISO 8601 in UTC, ending in `Z` (example: `2026-12-01T10:15:30Z`) |
| IDs | Prefix plus short unique text: `evt_...`, `alr_...`, `inc_...`, `act_...` |
| Scores | Numbers between `0.0` and `1.0` |
| Allowed values | Only the values listed in the "Allowed values" table. No other spellings, no capital letters |
| Health check | Every module has `GET /health` returning `{"status": "ok", "module": "<name>", "version": "<x.y.z>"}` |
| Unknown field | A module ignores fields it does not know, instead of crashing |

### Allowed values (enums)

| Field | Allowed values |
|---|---|
| `event_type` | `auth_login`, `network_flow`, `web_request` |
| `predicted_label` | `benign`, `brute_force`, `port_scan`, `ddos`, `data_exfiltration`, `other_attack` |
| `verdict` | `true_positive`, `false_positive`, `needs_review` |
| `severity` | `low`, `medium`, `high`, `critical` |
| `action_type` | `block_ip`, `isolate_host`, `reset_credentials`, `monitor`, `escalate`, `no_action` |
| `incident status` | `pending_review`, `approved`, `rejected`, `closed` |
| `decision` | `approved`, `rejected` |
| `doc_type` | `technique`, `playbook` |

### Error format (same for every module)

```json
{
  "error": {
    "code": "invalid_input",
    "message": "Field 'source_ip' is required"
  }
}
```

| HTTP status | `code` | Meaning |
|---|---|---|
| 400 | `invalid_input` | The request is missing something or has a wrong type |
| 404 | `not_found` | The thing asked for does not exist |
| 500 | `internal_error` | Something broke inside the module |
| 503 | `unavailable` | The module is not ready (for example, model not loaded) |

---

## 3. Interface 1: Detection (`POST /detect`)

**Direction:** Platform → Detection (Saif)
**Purpose:** Takes one log event and says whether it looks like an attack.

### Request: `LogEvent`

| Field | Type | Required | Meaning |
|---|---|---|---|
| `event_id` | string | yes | Unique ID of this event (`evt_...`) |
| `timestamp` | string | yes | When the event happened |
| `event_type` | string | yes | One of the `event_type` values |
| `source_ip` | string | yes | IP address the activity came from |
| `dest_ip` | string | no | IP address it was sent to |
| `features` | object | yes | Named numbers describing the event (see note below) |

> **Note on `features`:** Saif decides which feature names his model uses and documents them in `detection/README.md`. The Platform simulator creates events with exactly those names. Until then, use the example below.

```json
{
  "event_id": "evt_000123",
  "timestamp": "2026-12-01T10:15:30Z",
  "event_type": "auth_login",
  "source_ip": "203.0.113.45",
  "dest_ip": "10.0.0.5",
  "features": {
    "failed_logins_last_minute": 48,
    "unique_usernames_tried": 12,
    "bytes_sent": 2300,
    "bytes_received": 900,
    "duration_seconds": 60
  }
}
```

### Response: `DetectionResult`

| Field | Type | Meaning |
|---|---|---|
| `event_id` | string | Same ID that was sent in |
| `is_anomalous` | boolean | `true` if the model thinks it is suspicious |
| `anomaly_score` | number (0 to 1) | Higher means more suspicious |
| `predicted_label` | string | One of the `predicted_label` values |
| `model_name` | string | Which model gave this answer (example: `random_forest`) |
| `model_version` | string | Version of the model |

```json
{
  "event_id": "evt_000123",
  "is_anomalous": true,
  "anomaly_score": 0.94,
  "predicted_label": "brute_force",
  "model_name": "random_forest",
  "model_version": "1.0.0"
}
```

---

## 4. The Alert object

**Created by:** Platform. When `is_anomalous` is `true`, the Platform combines the event and the detection result into an Alert, saves it, and sends it to the Agent.

### `Alert`

| Field | Type | Required | Meaning |
|---|---|---|---|
| `alert_id` | string | yes | Unique ID (`alr_...`) |
| `event_id` | string | yes | The event this alert came from |
| `created_at` | string | yes | When the alert was created |
| `event_type` | string | yes | Copied from the event |
| `source_ip` | string | yes | Copied from the event |
| `dest_ip` | string | no | Copied from the event |
| `anomaly_score` | number | yes | From `DetectionResult` |
| `predicted_label` | string | yes | From `DetectionResult` |
| `model_name` | string | yes | From `DetectionResult` |
| `features` | object | yes | Copied from the event so the Agent can read the details |
| `context` | object | no | Extra facts the Platform adds, such as `previous_alerts_from_ip` (a number) |

```json
{
  "alert_id": "alr_000045",
  "event_id": "evt_000123",
  "created_at": "2026-12-01T10:15:31Z",
  "event_type": "auth_login",
  "source_ip": "203.0.113.45",
  "dest_ip": "10.0.0.5",
  "anomaly_score": 0.94,
  "predicted_label": "brute_force",
  "model_name": "random_forest",
  "features": {
    "failed_logins_last_minute": 48,
    "unique_usernames_tried": 12,
    "bytes_sent": 2300,
    "bytes_received": 900,
    "duration_seconds": 60
  },
  "context": {
    "previous_alerts_from_ip": 3
  }
}
```

---

## 5. Interface 2: Knowledge search (`POST /search`)

**Direction:** Agent (Hassan) → Knowledge (Ahmad)
**Purpose:** Finds the most relevant MITRE ATT&CK techniques and response playbooks for a question.

### Request

| Field | Type | Required | Meaning |
|---|---|---|---|
| `query` | string | yes | Plain-text question (example: "many failed logins from one IP") |
| `top_k` | integer | no | How many results to return. Default `3`, maximum `10` |
| `doc_type` | string | no | Only search `technique` or `playbook`. If missing, search both |

```json
{
  "query": "many failed logins from one IP against several usernames",
  "top_k": 3,
  "doc_type": "technique"
}
```

### Response

| Field | Type | Meaning |
|---|---|---|
| `query` | string | The query that was asked |
| `results` | list | Matching documents, best first. **An empty list `[]` means nothing relevant was found.** It is not an error |

Each item in `results`:

| Field | Type | Meaning |
|---|---|---|
| `doc_id` | string | Unique ID of the document |
| `doc_type` | string | `technique` or `playbook` |
| `title` | string | Name of the technique or playbook |
| `technique_id` | string or null | MITRE ID like `T1110`. `null` for playbooks that have none |
| `text` | string | The relevant text |
| `source` | string | Where it came from (example: `MITRE ATT&CK`) |
| `score` | number (0 to 1) | How relevant it is |

```json
{
  "query": "many failed logins from one IP against several usernames",
  "results": [
    {
      "doc_id": "doc_T1110",
      "doc_type": "technique",
      "title": "Brute Force",
      "technique_id": "T1110",
      "text": "Adversaries may use brute force techniques to gain access to accounts when passwords are unknown...",
      "source": "MITRE ATT&CK",
      "score": 0.88
    }
  ]
}
```

---

## 6. Interface 3: Investigation (`POST /investigate`)

**Direction:** Platform → Agent (Hassan)
**Purpose:** The Agent investigates one alert, using the Knowledge module, and returns an incident report.

### Request

The request body is one `Alert` object, exactly as defined in section 4.

### Response: `IncidentReport`

| Field | Type | Meaning |
|---|---|---|
| `incident_id` | string | Unique ID (`inc_...`) |
| `alert_id` | string | The alert that was investigated |
| `created_at` | string | When the report was made |
| `verdict` | string | One of the `verdict` values |
| `severity` | string | One of the `severity` values |
| `confidence` | number (0 to 1) | How sure the Agent is |
| `summary` | string | One or two sentences a non-expert can read |
| `explanation` | string | Longer plain-language explanation of what happened and why |
| `mitre_techniques` | list | Techniques that match (see below) |
| `evidence` | list | Facts the Agent used (see below) |
| `recommended_actions` | list | What to do next (see below) |
| `status` | string | Always `pending_review` when the Agent creates it |

`mitre_techniques` items: `{ "technique_id": "T1110", "name": "Brute Force" }`

`evidence` items: `{ "source": "alert" | "knowledge" | "history", "detail": "text" }`

`recommended_actions` items:

| Field | Type | Meaning |
|---|---|---|
| `action_id` | string | Unique ID (`act_...`) |
| `action_type` | string | One of the `action_type` values |
| `target` | string | What the action applies to (an IP, a user, a host) |
| `description` | string | Why this action is recommended |
| `requires_approval` | boolean | **Always `true`.** The Agent never acts by itself |

```json
{
  "incident_id": "inc_000012",
  "alert_id": "alr_000045",
  "created_at": "2026-12-01T10:15:35Z",
  "verdict": "true_positive",
  "severity": "high",
  "confidence": 0.91,
  "summary": "Someone from 203.0.113.45 tried many passwords on 12 different usernames within one minute.",
  "explanation": "The source made 48 failed logins in 60 seconds against 12 usernames. This matches the Brute Force technique. The same IP already triggered 3 earlier alerts, which makes a mistake by a normal user unlikely.",
  "mitre_techniques": [
    { "technique_id": "T1110", "name": "Brute Force" }
  ],
  "evidence": [
    { "source": "alert", "detail": "48 failed logins in 60 seconds" },
    { "source": "history", "detail": "3 previous alerts from this IP" },
    { "source": "knowledge", "detail": "Matches MITRE T1110 Brute Force" }
  ],
  "recommended_actions": [
    {
      "action_id": "act_000031",
      "action_type": "block_ip",
      "target": "203.0.113.45",
      "description": "Block this IP at the firewall for 24 hours",
      "requires_approval": true
    }
  ],
  "status": "pending_review"
}
```

---

## 7. Interface 4: Human approval (`POST /incidents/{incident_id}/approval`)

**Direction:** Dashboard → Platform
**Purpose:** A human approves or rejects a recommended action.

### Request

| Field | Type | Required | Meaning |
|---|---|---|---|
| `action_id` | string | yes | The action being decided |
| `decision` | string | yes | `approved` or `rejected` |
| `decided_by` | string | yes | Name of the person |
| `note` | string | no | Optional comment |

```json
{
  "action_id": "act_000031",
  "decision": "approved",
  "decided_by": "leader",
  "note": "Confirmed in the firewall log"
}
```

### Response

```json
{
  "incident_id": "inc_000012",
  "action_id": "act_000031",
  "decision": "approved",
  "status": "approved",
  "executed": false,
  "execution_note": "Simulated only. No real firewall was changed."
}
```

> **Safety rule:** In this project, approved actions are **simulated**. The system records the decision and shows it on the dashboard, but never changes a real firewall or system.

---

## 8. Platform endpoints used by the dashboard

These belong only to the Platform. The other modules never call them.

| Method | Path | Purpose |
|---|---|---|
| `POST` | `/events` | Send one `LogEvent` into the system (used by the simulator) |
| `GET` | `/alerts` | List alerts, newest first |
| `GET` | `/incidents` | List incidents, newest first |
| `GET` | `/incidents/{incident_id}` | One incident with its alert |
| `POST` | `/incidents/{incident_id}/approval` | Human decision (section 7) |
| `GET` | `/health` | Health check |

---

## 9. Mocks (nobody waits for anybody)

Each module must provide a **mock** by the end of week 1. A mock is a very simple version of the module that returns a valid example from this file, no matter the input.

| Module | Mock returns | Where to store it |
|---|---|---|
| Detection | The `DetectionResult` example in section 3 | `detection/mock/` |
| Knowledge | The `/search` example in section 5 | `knowledge/mock/` |
| Agent | The `IncidentReport` example in section 6 | `agent/mock/` |

The Platform builds against the mocks first. When a real module is ready, the Platform only changes the module's address. Nothing else changes.

---

## 10. How to change this contract

1. Tell the leader what you need and why.
2. The leader updates this file in a pull request and bumps the version (v0.1 → v0.2).
3. All module owners read the change and approve the pull request.
4. Only then does anyone change their code.

### Version history

| Version | Date | Change |
|---|---|---|
| v0.1 | 2026-11-28 | First version |
