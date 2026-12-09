import json
import os
import re
import time
from dataclasses import dataclass, asdict
from rich.console import Console

console = Console()

_ANSI_ESCAPE_RE = re.compile(r"\x1b\[[0-9;?]*[ -/]*[@-~]")
_CONTROL_CHARS_RE = re.compile(r"[\x00-\x1f\x7f-\x9f]")


def sanitize_threat_payload(payload: str) -> str:
    """Sanitizes logged threat payloads, stripping ANSI/control sequences and bounding length."""
    without_ansi = _ANSI_ESCAPE_RE.sub("", payload)
    clean = _CONTROL_CHARS_RE.sub(" ", without_ansi).strip()
    return clean[:500]


@dataclass
class ThreatEvent:
    timestamp: float
    service: str
    source_ip: str
    source_port: int
    event_type: str
    payload: str
    severity: str


class ThreatLogger:
    def __init__(self, log_path: str = "attacks.json"):
        self.log_path = log_path

    def record(self, event: ThreatEvent):
        event.payload = sanitize_threat_payload(event.payload)
        color = "red" if event.severity in ["High", "Critical"] else "yellow"
        message = (
            f"[THREAT-{event.service.upper()}] {event.source_ip}:{event.source_port} "
            f"-> {event.event_type} | {event.payload[:80]}"
        )
        console.print(message, style=color, markup=False)

        try:
            fd = os.open(self.log_path, os.O_WRONLY | os.O_CREAT | os.O_APPEND, 0o600)
            with os.fdopen(fd, "a", encoding="utf-8") as f:
                f.write(json.dumps(asdict(event)) + "\n")
        except OSError:
            pass
