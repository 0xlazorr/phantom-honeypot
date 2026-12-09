import asyncio
import time
from typing import Optional
from phantom.fsm import (
    SSH_SESSION_TRANSITIONS,
    SSHSessionState,
    StateMachine,
    TRAP_TRANSITIONS,
    TrapState,
)
from phantom.logger import ThreatEvent, ThreatLogger


class SSHTrap:
    def __init__(
        self,
        host: str = "0.0.0.0",
        port: int = 2222,
        logger: Optional[ThreatLogger] = None,
        max_connections: int = 100,
        io_timeout: float = 5.0,
    ):
        self.host = host
        self.port = port
        self.logger = logger or ThreatLogger()
        self.server: Optional[asyncio.base_events.Server] = None
        self._fsm: StateMachine[TrapState] = StateMachine(TrapState.STOPPED, TRAP_TRANSITIONS)
        self._max_connections = max(1, max_connections)
        self._conn_semaphore: Optional[asyncio.Semaphore] = None
        self._io_timeout = io_timeout

    @property
    def state(self) -> TrapState:
        return self._fsm.state

    async def handle_client(self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter):
        session_fsm: StateMachine[SSHSessionState] = StateMachine(
            SSHSessionState.CONNECTED, SSH_SESSION_TRANSITIONS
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

            # Send authentic SSH banner
            writer.write(b"SSH-2.0-OpenSSH_8.9p1 Ubuntu-3ubuntu0.6\r\n")
            await asyncio.wait_for(writer.drain(), timeout=self._io_timeout)
            session_fsm.transition(SSHSessionState.BANNER_SENT)

            data = await asyncio.wait_for(reader.read(512), timeout=self._io_timeout)
            if data:
                banner = data.decode(errors="ignore").strip()
                session_fsm.transition(SSHSessionState.CLIENT_IDENTIFIED)

                self.logger.record(ThreatEvent(
                    timestamp=time.time(),
                    service="ssh",
                    source_ip=ip,
                    source_port=port,
                    event_type="SSH_HANDSHAKE_ATTEMPT",
                    payload=f"Client Banner: {banner}",
                    severity="Medium",
                ))
        except (asyncio.TimeoutError, OSError):
            pass
        finally:
            if session_fsm.can_transition(SSHSessionState.DISCONNECTING):
                session_fsm.transition(SSHSessionState.DISCONNECTING)
            writer.close()
            try:
                await asyncio.wait_for(writer.wait_closed(), timeout=2.0)
            except (asyncio.TimeoutError, OSError):
                pass
            if session_fsm.can_transition(SSHSessionState.CLOSED):
                session_fsm.transition(SSHSessionState.CLOSED)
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
        print(f"[SSHTrap] Listening on {self.host}:{self.port}...")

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
