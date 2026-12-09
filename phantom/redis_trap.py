import asyncio
import time
from typing import Optional
from phantom.fsm import (
    REDIS_SESSION_TRANSITIONS,
    RedisSessionState,
    StateMachine,
    TRAP_TRANSITIONS,
    TrapState,
)
from phantom.logger import ThreatEvent, ThreatLogger

_REDIS_INFO_BODY = (
    b"# Server\r\n"
    b"redis_version:7.0.5\r\n"
    b"os:Linux\r\n"
    b"tcp_port:6379\r\n"
)
_REDIS_INFO_RESPONSE = f"${len(_REDIS_INFO_BODY)}\r\n".encode("ascii") + _REDIS_INFO_BODY + b"\r\n"


class RedisTrap:
    def __init__(
        self,
        host: str = "0.0.0.0",
        port: int = 6380,
        logger: Optional[ThreatLogger] = None,
        max_connections: int = 100,
        max_commands: int = 100,
        max_line_bytes: int = 4096,
        io_timeout: float = 10.0,
    ):
        self.host = host
        self.port = port
        self.logger = logger or ThreatLogger()
        self.server: Optional[asyncio.base_events.Server] = None
        self._fsm: StateMachine[TrapState] = StateMachine(TrapState.STOPPED, TRAP_TRANSITIONS)
        self._max_connections = max(1, max_connections)
        self._max_commands = max(1, max_commands)
        self._max_line_bytes = max(64, max_line_bytes)
        self._io_timeout = io_timeout
        self._conn_semaphore: Optional[asyncio.Semaphore] = None

    @property
    def state(self) -> TrapState:
        return self._fsm.state

    async def handle_client(self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter):
        session_fsm: StateMachine[RedisSessionState] = StateMachine(
            RedisSessionState.CONNECTED, REDIS_SESSION_TRANSITIONS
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

            for _ in range(self._max_commands):
                session_fsm.transition(RedisSessionState.WAITING_COMMAND)
                line = await asyncio.wait_for(reader.readline(), timeout=self._io_timeout)
                if not line:
                    break
                if len(line) > self._max_line_bytes:
                    break

                cmd = line.decode(errors="ignore").strip()
                if not cmd:
                    continue

                session_fsm.transition(RedisSessionState.COMMAND_RECEIVED)
                cmd_upper = cmd.upper()
                severity = (
                    "Critical"
                    if any(w in cmd_upper for w in ["CONFIG", "SLAVEOF", "EVAL", "MODULE", "FLUSHALL"])
                    else "Medium"
                )

                self.logger.record(ThreatEvent(
                    timestamp=time.time(),
                    service="redis",
                    source_ip=ip,
                    source_port=port,
                    event_type="MALICIOUS_REDIS_COMMAND",
                    payload=cmd,
                    severity=severity,
                ))

                # Respond with realistic Redis RESP protocol tokens
                if "PING" in cmd_upper:
                    writer.write(b"+PONG\r\n")
                elif "INFO" in cmd_upper:
                    writer.write(_REDIS_INFO_RESPONSE)
                else:
                    writer.write(b"+OK\r\n")
                await asyncio.wait_for(writer.drain(), timeout=self._io_timeout)
                session_fsm.transition(RedisSessionState.RESPONDED)
        except (asyncio.TimeoutError, asyncio.LimitOverrunError, OSError, ValueError):
            pass
        finally:
            if session_fsm.can_transition(RedisSessionState.TERMINATING):
                session_fsm.transition(RedisSessionState.TERMINATING)
            writer.close()
            try:
                await asyncio.wait_for(writer.wait_closed(), timeout=2.0)
            except (asyncio.TimeoutError, OSError):
                pass
            if session_fsm.can_transition(RedisSessionState.CLOSED):
                session_fsm.transition(RedisSessionState.CLOSED)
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
        print(f"[RedisTrap] Listening on {self.host}:{self.port}...")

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
