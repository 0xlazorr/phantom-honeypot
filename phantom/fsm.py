from enum import Enum
from typing import Dict, Generic, Set, TypeVar

S = TypeVar("S", bound=Enum)


class InvalidTransitionError(RuntimeError):
    """Raised when a finite state machine attempts an illegal state transition."""


class StateMachine(Generic[S]):
    """Explicit, deterministic finite state machine with validated transitions."""

    def __init__(self, initial_state: S, transitions: Dict[S, Set[S]]):
        self._state: S = initial_state
        self._transitions: Dict[S, Set[S]] = transitions

    @property
    def state(self) -> S:
        return self._state

    def can_transition(self, target: S) -> bool:
        return target in self._transitions.get(self._state, set())

    def transition(self, target: S) -> S:
        if not self.can_transition(target):
            raise InvalidTransitionError(
                f"Invalid state transition: {self._state.value} -> {target.value}"
            )
        self._state = target
        return self._state


class TrapState(str, Enum):
    STOPPED = "STOPPED"
    STARTING = "STARTING"
    LISTENING = "LISTENING"
    STOPPING = "STOPPING"


TRAP_TRANSITIONS: Dict[TrapState, Set[TrapState]] = {
    TrapState.STOPPED: {TrapState.STARTING},
    TrapState.STARTING: {TrapState.LISTENING, TrapState.STOPPED},
    TrapState.LISTENING: {TrapState.STOPPING},
    TrapState.STOPPING: {TrapState.STOPPED},
}


class SSHSessionState(str, Enum):
    CONNECTED = "CONNECTED"
    BANNER_SENT = "BANNER_SENT"
    CLIENT_IDENTIFIED = "CLIENT_IDENTIFIED"
    DISCONNECTING = "DISCONNECTING"
    CLOSED = "CLOSED"


SSH_SESSION_TRANSITIONS: Dict[SSHSessionState, Set[SSHSessionState]] = {
    SSHSessionState.CONNECTED: {SSHSessionState.BANNER_SENT, SSHSessionState.DISCONNECTING},
    SSHSessionState.BANNER_SENT: {SSHSessionState.CLIENT_IDENTIFIED, SSHSessionState.DISCONNECTING},
    SSHSessionState.CLIENT_IDENTIFIED: {SSHSessionState.DISCONNECTING},
    SSHSessionState.DISCONNECTING: {SSHSessionState.CLOSED},
    SSHSessionState.CLOSED: set(),
}


class RedisSessionState(str, Enum):
    CONNECTED = "CONNECTED"
    WAITING_COMMAND = "WAITING_COMMAND"
    COMMAND_RECEIVED = "COMMAND_RECEIVED"
    RESPONDED = "RESPONDED"
    TERMINATING = "TERMINATING"
    CLOSED = "CLOSED"


REDIS_SESSION_TRANSITIONS: Dict[RedisSessionState, Set[RedisSessionState]] = {
    RedisSessionState.CONNECTED: {RedisSessionState.WAITING_COMMAND, RedisSessionState.TERMINATING},
    RedisSessionState.WAITING_COMMAND: {
        RedisSessionState.WAITING_COMMAND,
        RedisSessionState.COMMAND_RECEIVED,
        RedisSessionState.TERMINATING,
    },
    RedisSessionState.COMMAND_RECEIVED: {
        RedisSessionState.RESPONDED,
        RedisSessionState.TERMINATING,
    },
    RedisSessionState.RESPONDED: {
        RedisSessionState.WAITING_COMMAND,
        RedisSessionState.TERMINATING,
    },
    RedisSessionState.TERMINATING: {RedisSessionState.CLOSED},
    RedisSessionState.CLOSED: set(),
}


class HttpSessionState(str, Enum):
    CONNECTED = "CONNECTED"
    WAITING_REQUEST_LINE = "WAITING_REQUEST_LINE"
    READING_HEADERS = "READING_HEADERS"
    SENDING_RESPONSE = "SENDING_RESPONSE"
    TERMINATING = "TERMINATING"
    CLOSED = "CLOSED"


HTTP_SESSION_TRANSITIONS: Dict[HttpSessionState, Set[HttpSessionState]] = {
    HttpSessionState.CONNECTED: {
        HttpSessionState.WAITING_REQUEST_LINE,
        HttpSessionState.TERMINATING,
    },
    HttpSessionState.WAITING_REQUEST_LINE: {
        HttpSessionState.READING_HEADERS,
        HttpSessionState.TERMINATING,
    },
    HttpSessionState.READING_HEADERS: {
        HttpSessionState.SENDING_RESPONSE,
        HttpSessionState.TERMINATING,
    },
    HttpSessionState.SENDING_RESPONSE: {HttpSessionState.TERMINATING},
    HttpSessionState.TERMINATING: {HttpSessionState.CLOSED},
    HttpSessionState.CLOSED: set(),
}
