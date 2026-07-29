"""ONC RPC client over TCP record marking (RFC 1831 / RFC 5531).

``RPC.request`` is fail-closed: protocol / framing failures raise
``RPCProtocolError`` and never return a buffer that still contains the
RPC accept header (which callers would otherwise mis-parse as NFS XDR).
"""

from __future__ import annotations

import errno
import logging
import socket
import struct
import time
from dataclasses import dataclass
from random import randint
from typing import Callable, Optional

logger = logging.getLogger(__package__)

# RPC message / reply constants (RFC 5531)
MSG_CALL = 0
MSG_REPLY = 1
MSG_ACCEPTED = 0
MSG_DENIED = 1
SUCCESS = 0

_DEFAULT_SOCKET_TIMEOUT = 10.0
_RAW_PREFIX_LEN = 64


@dataclass(frozen=True)
class RPCExchange:
    """Wire bytes for the most recent RPC call/reply (optional tracing).

    Always populated once the CALL is packed — including send/recv failures —
    so callers can dump probe artifacts without monkey-patching sockets.
    """

    call_bytes: bytes
    reply_bytes: bytes
    xid: int
    program: int
    program_version: int
    procedure: int
    error: Optional[str] = None


class RPCProtocolError(Exception):
    """RPC-layer failure (framing, header, accept/reject, XID mismatch)."""

    def __init__(
        self,
        message: str,
        *,
        xid: Optional[int] = None,
        msg_type: Optional[int] = None,
        reply_stat: Optional[int] = None,
        accept_stat: Optional[int] = None,
        raw_reply_prefix: bytes = b"",
        call_bytes: bytes = b"",
    ):
        super().__init__(message)
        self.message = message
        self.xid = xid
        self.msg_type = msg_type
        self.reply_stat = reply_stat
        self.accept_stat = accept_stat
        self.raw_reply_prefix = raw_reply_prefix or b""
        self.call_bytes = call_bytes or b""

    @property
    def raw_reply_prefix_hex(self) -> str:
        return self.raw_reply_prefix.hex()

    def __str__(self) -> str:
        parts = [self.message]
        if self.xid is not None:
            parts.append(f"xid=0x{self.xid:08x}")
        if self.msg_type is not None:
            parts.append(f"msg_type={self.msg_type}")
        if self.reply_stat is not None:
            parts.append(f"reply_stat={self.reply_stat}")
        if self.accept_stat is not None:
            parts.append(f"accept_stat={self.accept_stat}")
        if self.raw_reply_prefix:
            parts.append(f"raw_prefix={self.raw_reply_prefix_hex}")
        if self.call_bytes:
            parts.append(f"call_len={len(self.call_bytes)}")
        return " ".join(parts)


def _pad4(n: int) -> int:
    return (n + 3) // 4 * 4


def parse_rpc_accepted_payload(
    data: bytes,
    *,
    expected_xid: Optional[int] = None,
) -> bytes:
    """Validate an RPC MSG_ACCEPTED/SUCCESS reply body and return NFS payload.

    ``data`` is the TCP record body (fragment header already stripped).
    """
    prefix = data[:_RAW_PREFIX_LEN]

    if len(data) < 12:
        raise RPCProtocolError(
            "short RPC reply (need xid/msg_type/reply_stat)",
            raw_reply_prefix=prefix,
        )

    rpc_xid, msg_type, reply_stat = struct.unpack_from("!LLL", data, 0)

    if msg_type != MSG_REPLY:
        raise RPCProtocolError(
            "RPC message is not a REPLY",
            xid=rpc_xid,
            msg_type=msg_type,
            reply_stat=reply_stat,
            raw_reply_prefix=prefix,
        )

    if reply_stat != MSG_ACCEPTED:
        raise RPCProtocolError(
            "RPC reply not MSG_ACCEPTED",
            xid=rpc_xid,
            msg_type=msg_type,
            reply_stat=reply_stat,
            raw_reply_prefix=prefix,
        )

    if len(data) < 20:
        raise RPCProtocolError(
            "short RPC accepted reply (need verifier)",
            xid=rpc_xid,
            msg_type=msg_type,
            reply_stat=reply_stat,
            raw_reply_prefix=prefix,
        )

    verf_flavor, verf_len = struct.unpack_from("!LL", data, 12)
    verf_body_end = 20 + _pad4(verf_len)
    if len(data) < verf_body_end + 4:
        raise RPCProtocolError(
            "short RPC accepted reply (need accept_stat)",
            xid=rpc_xid,
            msg_type=msg_type,
            reply_stat=reply_stat,
            raw_reply_prefix=prefix,
        )

    # verf_flavor retained for wire completeness; AUTH_NULL is typical.
    _ = verf_flavor
    accept_stat = struct.unpack_from("!L", data, verf_body_end)[0]
    payload_offset = verf_body_end + 4

    if accept_stat != SUCCESS:
        raise RPCProtocolError(
            "RPC accept_stat is not SUCCESS",
            xid=rpc_xid,
            msg_type=msg_type,
            reply_stat=reply_stat,
            accept_stat=accept_stat,
            raw_reply_prefix=prefix,
        )

    if expected_xid is not None and rpc_xid != expected_xid:
        raise RPCProtocolError(
            "RPC XID mismatch",
            xid=rpc_xid,
            msg_type=msg_type,
            reply_stat=reply_stat,
            accept_stat=accept_stat,
            raw_reply_prefix=prefix,
        )

    return data[payload_offset:]


class RPC:
    connections = list()

    def __init__(self, host, port, timeout=_DEFAULT_SOCKET_TIMEOUT, retries=5):
        self.host = host
        self.port = port
        self.timeout = timeout
        self.retries = retries
        self.client = None
        self.client_port = None
        # Set after each request when tracing is enabled or always as last_exchange.
        self.last_exchange: Optional[RPCExchange] = None
        self.trace: Optional[Callable[[RPCExchange], None]] = None

    def request(
        self,
        program,
        program_version,
        procedure,
        data=None,
        message_type=MSG_CALL,
        version=2,
        auth=None,
        xid=None,
    ):
        rpc_xid = xid if xid is not None else randint(0, 0xFFFFFFFF)
        logger.debug("Using XID %d", rpc_xid)

        proto = struct.pack(
            "!LLLLLL",
            rpc_xid,
            message_type,
            version,
            program,
            program_version,
            procedure,
        )

        if auth is None:  # AUTH_NULL
            proto += struct.pack("!LL", 0, 0)
        elif auth["flavor"] == 1:  # AUTH_UNIX
            stamp = int(time.time()) & 0xFFFF
            machine_name = auth["machine_name"]
            if isinstance(machine_name, str):
                machine_name_b = machine_name.encode()
            else:
                machine_name_b = machine_name
            auth_data = struct.pack("!LL", stamp, len(machine_name_b))
            auth_data += machine_name_b
            auth_data += b"\x00" * ((4 - len(machine_name_b) % 4) % 4)
            auth_data += struct.pack("!LL", auth["uid"], auth["gid"])
            if len(auth["aux_gid"]) == 1 and auth["aux_gid"][0] == 0:
                auth_data += struct.pack("!L", 0)
            else:
                auth_data += struct.pack("!L", len(auth["aux_gid"]))
                for aux_gid in auth["aux_gid"]:
                    auth_data += struct.pack("!L", aux_gid)

            proto += struct.pack("!LL", 1, len(auth_data))
            proto += auth_data
        else:
            raise ValueError("RPC unknown auth method")

        proto += struct.pack("!LL", 0, 0)  # verifier AUTH_NULL

        if data is not None:
            proto += data

        call_record = struct.pack("!L", 0x80000000 + len(proto)) + proto

        reply_body = b""
        request_error: Optional[BaseException] = None
        try:
            self.client.sendall(call_record)

            last_fragment = False
            while not last_fragment:
                fragment = self.recv()
                frag_header = struct.unpack("!L", fragment[:4])[0]
                last_fragment = (frag_header & 0x80000000) != 0
                reply_body += fragment[4:]

            return parse_rpc_accepted_payload(reply_body, expected_xid=rpc_xid)
        except Exception as exc:
            request_error = exc
            if isinstance(exc, RPCProtocolError) and not exc.call_bytes:
                exc.call_bytes = call_record
            raise
        finally:
            # Always record the packed CALL (and any reply so far), including
            # BrokenPipe / mid-recv failures, so Forge can drop sendall patches.
            exchange = RPCExchange(
                call_bytes=call_record,
                reply_bytes=reply_body,
                xid=rpc_xid,
                program=program,
                program_version=program_version,
                procedure=procedure,
                error=(
                    f"{type(request_error).__name__}: {request_error}"
                    if request_error is not None
                    else None
                ),
            )
            self.last_exchange = exchange
            if self.trace is not None:
                try:
                    self.trace(exchange)
                except Exception:
                    logger.exception("RPC.trace callback failed")

    def connect(self):
        self.client = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self.client.settimeout(self.timeout)
        random_port = None
        try:
            i = 0
            while True:
                try:
                    random_port = randint(1024, 65000)
                    i += 1
                    self.client.bind(("", random_port))
                    self.client_port = random_port
                    logger.debug("Port %d occupied", self.client_port)
                    break
                except OSError:
                    logger.warning(
                        "Socket port binding with %d failed in loop %d, try again.",
                        random_port,
                        i,
                    )
                    continue
        except Exception as e:
            logger.error(e)

        self.client.connect((self.host, self.port))
        RPC.connections.append(self)

    def disconnect(self):
        if self.client is not None:
            self.client.close()
        logger.debug("Port %s released", self.client_port)

    @classmethod
    def disconnect_all(cls):
        counter = 0
        for item in cls.connections:
            try:
                item.client.close()
                counter += 1
            except Exception:
                pass
        logger.debug("Disconnect all connecting rpc sockets, amount: %d", counter)

    def _recv_exact(self, size: int) -> bytes:
        """Read exactly ``size`` bytes or raise ``RPCProtocolError``."""
        buf = b""
        attempts = 0
        while len(buf) < size:
            try:
                chunk = self.client.recv(size - len(buf))
            except socket.timeout as e:
                raise RPCProtocolError(
                    f"recv timed out after {len(buf)}/{size} bytes",
                    raw_reply_prefix=buf[:_RAW_PREFIX_LEN],
                ) from e
            except socket.error as e:
                err = e.args[0] if e.args else None
                if err in (errno.EAGAIN, errno.EWOULDBLOCK) and attempts < self.retries:
                    attempts += 1
                    time.sleep(0.05)
                    continue
                raise RPCProtocolError(
                    f"recv socket error: {e}",
                    raw_reply_prefix=buf[:_RAW_PREFIX_LEN],
                ) from e
            if not chunk:
                raise RPCProtocolError(
                    f"connection closed during recv ({len(buf)}/{size} bytes)",
                    raw_reply_prefix=buf[:_RAW_PREFIX_LEN],
                )
            buf += chunk
            attempts = 0
        return buf

    def recv(self) -> bytes:
        """Read one TCP record-marking fragment (header + body)."""
        header = self._recv_exact(4)
        body_size = struct.unpack("!L", header)[0] & 0x7FFFFFFF
        body = self._recv_exact(body_size)
        return header + body
