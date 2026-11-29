"""How the Platform talks to the other modules. Everything is checked against the
contract (schemas.py) so a module that breaks the contract is caught right here."""
import httpx
from pydantic import ValidationError

from . import config, mocks
from .errors import PlatformError
from .schemas import Alert, DetectionResult, IncidentReport, LogEvent


def _post(url: str, payload: dict, timeout: float, module: str) -> dict:
    try:
        response = httpx.post(url, json=payload, timeout=timeout)
    except httpx.HTTPError as e:
        raise PlatformError(503, "unavailable", f"{module} module is not reachable: {e}")
    if response.status_code != 200:
        raise PlatformError(503, "unavailable",
                            f"{module} module answered with HTTP {response.status_code}")
    try:
        return response.json()
    except ValueError:
        raise PlatformError(500, "internal_error", f"{module} module did not return JSON")


def detect(event: LogEvent) -> DetectionResult:
    if config.USE_MOCK_DETECTION:
        raw = mocks.mock_detect(event)
    else:
        raw = _post(f"{config.DETECTION_URL}/detect", event.model_dump(),
                    config.DETECTION_TIMEOUT, "Detection")
    try:
        return DetectionResult.model_validate(raw)
    except ValidationError as e:
        raise PlatformError(500, "internal_error", f"Detection response breaks the contract: {e}")


def investigate(alert: Alert) -> IncidentReport:
    if config.USE_MOCK_AGENT:
        raw = mocks.mock_investigate(alert)
    else:
        raw = _post(f"{config.AGENT_URL}/investigate", alert.model_dump(),
                    config.AGENT_TIMEOUT, "Agent")
    try:
        return IncidentReport.model_validate(raw)
    except ValidationError as e:
        raise PlatformError(500, "internal_error", f"Agent response breaks the contract: {e}")
