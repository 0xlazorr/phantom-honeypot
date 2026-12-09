import asyncio
import time
from typing import Optional
from phantom.fsm import (
    HTTP_SESSION_TRANSITIONS,
    HttpSessionState,
    StateMachine,
    TRAP_TRANSITIONS,
    TrapState,
)
from phantom.logger import ThreatEvent, ThreatLogger


class HttpTrap:
    def __init__(
        self,
        host: str = "0.0.0.0",
        port: int = 8080,
        logger: Optional[ThreatLogger] = None,
        max_connections: int = 100,
        max_headers: int = 64,
        max_line_bytes: int = 8192,
        io_timeout: float = 5.0,
    ):
        self.host = host
        self.port = port
        self.logger = logger or ThreatLogger()
        self.server: Optional[asyncio.base_events.Server] = None
        self._fsm: StateMachine[TrapState] = StateMachine(TrapState.STOPPED, TRAP_TRANSITIONS)
        self._max_connections = max(1, max_connections)
        self._max_headers = max(1, max_headers)
        self._max_line_bytes = max(256, max_line_bytes)
        self._io_timeout = io_timeout
        self._conn_semaphore: Optional[asyncio.Semaphore] = None

    @property
    def state(self) -> TrapState:
        return self._fsm.state

    async def handle_client(self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter):
        session_fsm: StateMachine[HttpSessionState] = StateMachine(
            HttpSessionState.CONNECTED, HTTP_SESSION_TRANSITIONS
        )
        peer = writer.get_extra_info("peername")
        ip, port = (peer[0], peer[1]) if peer else ("unknown", 0)
        sem = self._conn_semaphore
        acquired = False

        try:
            if sem is not None:
                if sem.locked():
                    return
                await sem.acquire()
                acquired = True

            session_fsm.transition(HttpSessionState.WAITING_REQUEST_LINE)
            req_line = await asyncio.wait_for(reader.readline(), timeout=self._io_timeout)
            if not req_line or len(req_line) > self._max_line_bytes:
                return
            first_line = req_line.decode(errors="ignore").strip()
            if not first_line:
                return

            session_fsm.transition(HttpSessionState.READING_HEADERS)
            headers = []
            for _ in range(self._max_headers):
                line = await asyncio.wait_for(reader.readline(), timeout=self._io_timeout)
                if line in (b"\r\n", b"\n", b""):
                    break
                if len(line) > self._max_line_bytes:
                    break
                headers.append(line.decode(errors="ignore").strip())

            full_payload = first_line + " | " + " ".join(headers[:3])

            severity = (
                "High"
                if any(
                    s in full_payload.lower()
                    for s in [".env", ".git", "jndi:", "select ", "etc/passwd", "cmd="]
                )
                else "Low"
            )

            self.logger.record(ThreatEvent(
                timestamp=time.time(),
                service="http",
                source_ip=ip,
                source_port=port,
                event_type="SUSPICIOUS_WEB_SCAN",
                payload=full_payload,
                severity=severity,
            ))

            # Send 404 response
            session_fsm.transition(HttpSessionState.SENDING_RESPONSE)
            response = (
                b"HTTP/1.1 404 Not Found\r\n"
                b"Content-Type: text/plain\r\n"
                b"Content-Length: 9\r\n"
                b"Connection: close\r\n"
                b"\r\n"
                b"Not Found"
            )
            writer.write(response)
            await asyncio.wait_for(writer.drain(), timeout=self._io_timeout)
        except (asyncio.TimeoutError, asyncio.LimitOverrunError, OSError, ValueError):
            pass
        finally:
            if session_fsm.can_transition(HttpSessionState.TERMINATING):
                session_fsm.transition(HttpSessionState.TERMINATING)
            writer.close()
            try:
                await asyncio.wait_for(writer.wait_closed(), timeout=2.0)
            except (asyncio.TimeoutError, OSError):
                pass
            if session_fsm.can_transition(HttpSessionState.CLOSED):
                session_fsm.transition(HttpSessionState.CLOSED)
            if acquired and sem is not None:
                sem.release()

    async def start(self):
        self._fsm.transition(TrapState.STARTING)
        self._conn_semaphore = asyncio.Semaphore(self._max_connections)
        try:
            self.server = await asyncio.start_server(self.handle_client, self.host, self.port)
        except Exception:
            self._fsm.transition(TrapState.STOPPED)
            raise
        self._fsm.transition(TrapState.LISTENING)
        print(f"[HttpTrap] Listening on {self.host}:{self.port}...")

    async def stop(self):
        if self.state != TrapState.LISTENING or self.server is None:
            return
        self._fsm.transition(TrapState.STOPPING)
        try:
            self.server.close()
            await self.server.wait_closed()
        finally:
            self.server = None
            self._fsm.transition(TrapState.STOPPED)
