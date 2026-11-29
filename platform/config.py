"""Settings. Every value can be changed with an environment variable (see .env.example)."""
import os


def _flag(name: str, default: str) -> bool:
    return os.getenv(name, default).strip().lower() in ("1", "true", "yes")


# True  = use the built-in fake module (works with no other module running)
# False = call the real module over HTTP
USE_MOCK_DETECTION = _flag("USE_MOCK_DETECTION", "true")
USE_MOCK_AGENT = _flag("USE_MOCK_AGENT", "true")

DETECTION_URL = os.getenv("DETECTION_URL", "http://localhost:8001")
AGENT_URL = os.getenv("AGENT_URL", "http://localhost:8002")

DETECTION_TIMEOUT = float(os.getenv("DETECTION_TIMEOUT", "10"))
AGENT_TIMEOUT = float(os.getenv("AGENT_TIMEOUT", "60"))  # the agent is slower (LLM calls)

DB_PATH = os.getenv("DB_PATH", "data/platform.db")
