"""Fake-socket unit tests for fail-closed RPC.request (no live NFS required)."""

from __future__ import annotations

import struct
import unittest

from pyNfsClient.rpc import (
    MSG_ACCEPTED,
    MSG_DENIED,
    MSG_REPLY,
    RPC,
    RPCExchange,
    RPCProtocolError,
    SUCCESS,
    parse_rpc_accepted_payload,
)


def _record(body: bytes, last: bool = True) -> bytes:
    header = (0x80000000 if last else 0) | len(body)
    return struct.pack("!L", header) + body


def _accepted_reply(
    xid: int,
    *,
    accept_stat: int = SUCCESS,
    payload: bytes = b"",
    msg_type: int = MSG_REPLY,
    reply_stat: int = MSG_ACCEPTED,
) -> bytes:
    """AUTH_NULL verifier + accept_stat + optional NFS payload."""
    return struct.pack(
        "!LLLLLL",
        xid,
        msg_type,
        reply_stat,
        0,  # verifier flavor
        0,  # verifier length
        accept_stat,
    ) + payload


class FakeSocket:
    """Minimal socket stand-in: sendall appends; recv drains a preset buffer."""

    def __init__(self, recv_buffer: bytes = b""):
        self.sent = bytearray()
        self._recv = bytearray(recv_buffer)
        self.timeout = None

    def sendall(self, data: bytes):
        self.sent.extend(data)

    def send(self, data: bytes):
        self.sendall(data)
        return len(data)

    def recv(self, size: int) -> bytes:
        if not self._recv:
            return b""
        chunk = bytes(self._recv[:size])
        del self._recv[:size]
        return chunk

    def settimeout(self, timeout):
        self.timeout = timeout

    def close(self):
        pass


def _rpc_with_reply(reply_body: bytes, **kwargs) -> RPC:
    rpc = RPC("127.0.0.1", 2049, timeout=1.0, **kwargs)
    rpc.client = FakeSocket(_record(reply_body))
    return rpc


class ParseAcceptedPayloadTests(unittest.TestCase):
    def test_happy_path_strips_24_byte_header(self):
        payload = struct.pack("!L", 0)  # NFS3_OK
        body = _accepted_reply(0xABCD, payload=payload)
        out = parse_rpc_accepted_payload(body, expected_xid=0xABCD)
        self.assertEqual(out, payload)

    def test_accept_stat_not_success(self):
        body = _accepted_reply(1, accept_stat=3)  # PROG_UNAVAIL
        with self.assertRaises(RPCProtocolError) as ctx:
            parse_rpc_accepted_payload(body, expected_xid=1)
        err = ctx.exception
        self.assertEqual(err.accept_stat, 3)
        self.assertEqual(err.reply_stat, MSG_ACCEPTED)
        self.assertTrue(err.raw_reply_prefix_hex)

    def test_msg_denied(self):
        body = struct.pack("!LLL", 1, MSG_REPLY, MSG_DENIED) + b"\x00" * 8
        with self.assertRaises(RPCProtocolError) as ctx:
            parse_rpc_accepted_payload(body, expected_xid=1)
        self.assertEqual(ctx.exception.reply_stat, MSG_DENIED)

    def test_xid_mismatch(self):
        body = _accepted_reply(0x1111, payload=b"\x00\x00\x00\x00")
        with self.assertRaises(RPCProtocolError) as ctx:
            parse_rpc_accepted_payload(body, expected_xid=0x2222)
        self.assertIn("XID mismatch", str(ctx.exception))

    def test_short_reply(self):
        with self.assertRaises(RPCProtocolError):
            parse_rpc_accepted_payload(b"\x00\x01", expected_xid=1)


class RPCRequestTests(unittest.TestCase):
    def test_happy_path_null_shaped_reply(self):
        xid = 0xCAFEBABE
        # NULL success: empty NFS payload after accept header
        rpc = _rpc_with_reply(_accepted_reply(xid))
        out = rpc.request(100003, 3, 0, xid=xid)
        self.assertEqual(out, b"")
        self.assertIsInstance(rpc.last_exchange, RPCExchange)
        self.assertEqual(rpc.last_exchange.xid, xid)
        self.assertIsNone(rpc.last_exchange.error)
        self.assertTrue(rpc.last_exchange.call_bytes.startswith(b"\x80"))

    def test_happy_path_write_shaped_nfs_status(self):
        xid = 42
        # Minimal WRITE3res-like body: status NFS3_OK only (enough to prove strip)
        nfs_payload = struct.pack("!L", 0)
        rpc = _rpc_with_reply(_accepted_reply(xid, payload=nfs_payload))
        out = rpc.request(100003, 3, 7, data=b"\x00" * 4, xid=xid)
        self.assertEqual(out, nfs_payload)
        # Must not return RPC header bytes as payload
        self.assertNotEqual(out[:4], struct.pack("!L", xid))

    def test_accept_stat_raises_not_return_header(self):
        xid = 7
        # Forge false-positive class: garbage that looks like a huge nfsstat3
        # if the RPC header were returned as NFS payload.
        bogus_header_as_payload_would_be = _accepted_reply(xid, accept_stat=5)
        rpc = _rpc_with_reply(bogus_header_as_payload_would_be)
        with self.assertRaises(RPCProtocolError) as ctx:
            result = rpc.request(100003, 3, 7, xid=xid)
            # If we got here, fail-closed is broken
            self.fail(f"expected raise, got {result!r}")
        self.assertEqual(ctx.exception.accept_stat, 5)
        # Ensure we never hand header bytes back
        self.assertIsNone(getattr(ctx.exception, "returned", None))
        self.assertTrue(ctx.exception.call_bytes.startswith(b"\x80"))
        self.assertIsNotNone(rpc.last_exchange)
        self.assertIsNotNone(rpc.last_exchange.error)
        self.assertIn("RPCProtocolError", rpc.last_exchange.error)

    def test_accept_stat_cannot_surface_as_xdr_via_return(self):
        """Regression: rejected RPC must not return bytes for NFS unpack."""
        xid = 0x1204B1C6 & 0xFFFFFFFF
        rpc = _rpc_with_reply(_accepted_reply(xid, accept_stat=1))
        with self.assertRaises(RPCProtocolError):
            data = rpc.request(100003, 3, 7, xid=xid)
            # Old bug: caller would unpack_nfsstat3(data) → XDRError
            from pyNfsClient.pack import nfs_pro_v3Unpacker, XDRError

            try:
                nfs_pro_v3Unpacker(data).unpack_nfsstat3()
            except XDRError:
                self.fail("RPCProtocolError must be raised before NFS unpack")

    def test_truncated_recv_raises(self):
        rpc = RPC("127.0.0.1", 2049, timeout=1.0)
        # Only 2 bytes of fragment header
        rpc.client = FakeSocket(b"\x80\x00")
        with self.assertRaises(RPCProtocolError) as ctx:
            rpc.request(100003, 3, 0, xid=1)
        self.assertIn("connection closed", str(ctx.exception).lower())
        self.assertTrue(ctx.exception.call_bytes.startswith(b"\x80"))

    def test_empty_recv_raises(self):
        rpc = RPC("127.0.0.1", 2049, timeout=1.0)
        rpc.client = FakeSocket(b"")
        with self.assertRaises(RPCProtocolError):
            rpc.request(100003, 3, 0, xid=1)

    def test_custom_xid_in_call_header(self):
        xid = 0xDEADBEEF
        rpc = _rpc_with_reply(_accepted_reply(xid))
        rpc.request(100003, 3, 0, xid=xid)
        # call: 4-byte record mark + xid at offset 4
        sent = bytes(rpc.client.sent)
        self.assertGreaterEqual(len(sent), 8)
        sent_xid = struct.unpack_from("!L", sent, 4)[0]
        self.assertEqual(sent_xid, xid)

    def test_xid_zero_honored(self):
        rpc = _rpc_with_reply(_accepted_reply(0))
        rpc.request(100003, 3, 0, xid=0)
        sent_xid = struct.unpack_from("!L", bytes(rpc.client.sent), 4)[0]
        self.assertEqual(sent_xid, 0)

    def test_trace_callback(self):
        seen = []
        xid = 99
        rpc = _rpc_with_reply(_accepted_reply(xid))
        rpc.trace = seen.append
        rpc.request(100003, 3, 0, xid=xid)
        self.assertEqual(len(seen), 1)
        self.assertEqual(seen[0].xid, xid)
        self.assertTrue(seen[0].call_bytes.startswith(b"\x80"))
        self.assertIsNone(seen[0].error)

    def test_sendall_broken_pipe_records_call_and_traces(self):
        seen = []
        xid = 0xBEEF
        rpc = RPC("127.0.0.1", 2049, timeout=1.0)
        sock = FakeSocket()

        def boom(data):
            raise BrokenPipeError(32, "Broken pipe")

        sock.sendall = boom
        rpc.client = sock
        rpc.trace = seen.append

        with self.assertRaises(BrokenPipeError):
            rpc.request(100003, 3, 0, xid=xid)

        self.assertEqual(len(seen), 1)
        self.assertIs(rpc.last_exchange, seen[0])
        self.assertEqual(rpc.last_exchange.xid, xid)
        self.assertTrue(rpc.last_exchange.call_bytes.startswith(b"\x80"))
        self.assertEqual(
            struct.unpack_from("!L", rpc.last_exchange.call_bytes, 4)[0], xid
        )
        self.assertEqual(rpc.last_exchange.reply_bytes, b"")
        self.assertIsNotNone(rpc.last_exchange.error)
        self.assertIn("BrokenPipeError", rpc.last_exchange.error)

    def test_recv_fail_after_send_records_call_and_traces(self):
        seen = []
        xid = 0xC0FFEE
        rpc = RPC("127.0.0.1", 2049, timeout=1.0)
        rpc.client = FakeSocket(b"")  # sendall ok; recv → connection closed
        rpc.trace = seen.append

        with self.assertRaises(RPCProtocolError) as ctx:
            rpc.request(100003, 3, 7, data=b"\x00\x00\x00\x01", xid=xid)

        self.assertEqual(len(seen), 1)
        self.assertEqual(rpc.last_exchange.call_bytes, seen[0].call_bytes)
        self.assertTrue(rpc.last_exchange.call_bytes.startswith(b"\x80"))
        self.assertEqual(rpc.last_exchange.reply_bytes, b"")
        self.assertIn("connection closed", rpc.last_exchange.error.lower())
        self.assertEqual(ctx.exception.call_bytes, rpc.last_exchange.call_bytes)
        # CALL was actually handed to the socket
        self.assertEqual(bytes(rpc.client.sent), rpc.last_exchange.call_bytes)

    def test_trace_failure_does_not_mask_transport_error(self):
        xid = 1
        rpc = RPC("127.0.0.1", 2049, timeout=1.0)

        class BoomSock(FakeSocket):
            def sendall(self, data):
                raise BrokenPipeError(32, "Broken pipe")

        rpc.client = BoomSock()

        def bad_trace(_exchange):
            raise RuntimeError("trace exploded")

        rpc.trace = bad_trace
        with self.assertRaises(BrokenPipeError):
            rpc.request(100003, 3, 0, xid=xid)
        self.assertIsNotNone(rpc.last_exchange)
        self.assertIn("BrokenPipeError", rpc.last_exchange.error)

    def test_rpc_version_and_program_in_call(self):
        xid = 5
        rpc = _rpc_with_reply(_accepted_reply(xid))
        rpc.request(0x41414141, 9, 3, version=99, xid=xid)
        sent = bytes(rpc.client.sent)
        # After mark+xid+msg_type: rpc_version, program, prog_vers, procedure
        rpc_version, program, prog_vers, procedure = struct.unpack_from(
            "!LLLL", sent, 12
        )
        self.assertEqual(rpc_version, 99)
        self.assertEqual(program, 0x41414141)
        self.assertEqual(prog_vers, 9)
        self.assertEqual(procedure, 3)

    def test_partial_fragment_body_assembled(self):
        """recv must read full fragment body (not stop early on size quirk)."""
        xid = 11
        body = _accepted_reply(xid, payload=struct.pack("!L", 0))
        record = _record(body)
        # Feed one byte at a time to exercise _recv_exact looping
        rpc = RPC("127.0.0.1", 2049, timeout=1.0)
        sock = FakeSocket(record)

        orig_recv = sock.recv

        def one_byte_recv(size):
            return orig_recv(1 if size else 0)

        sock.recv = one_byte_recv
        rpc.client = sock
        out = rpc.request(100003, 3, 0, xid=xid)
        self.assertEqual(out, struct.pack("!L", 0))


class OpaqueFilenamePackTests(unittest.TestCase):
    def test_bytes_filename_not_utf8_mangled(self):
        from pyNfsClient.pack import nfs_pro_v3Packer
        from pyNfsClient.rtypes import diropargs3, nfs_fh3

        raw_name = b"\xff\xfe\x00name\x80"
        fh = b"\x01" * 8
        packer = nfs_pro_v3Packer()
        packer.pack_diropargs3(
            diropargs3(dir=nfs_fh3(fh), name=raw_name, pack_opaque=True)
        )
        buf = packer.get_buffer()
        # After fh opaque: filename length + bytes
        # fh: len(8) + 8 + pad0 = 12, then name len + name
        name_len = struct.unpack_from("!L", buf, 12)[0]
        self.assertEqual(name_len, len(raw_name))
        name_bytes = buf[16 : 16 + len(raw_name)]
        self.assertEqual(name_bytes, raw_name)
        # String path via str() would mangle; opaque must not contain ascii repr
        self.assertNotIn(b"\\xff", buf)

    def test_nfs3_create_filename_is_string_false(self):
        """NFSv3.create with filename_is_string=False packs opaque bytes."""
        from pyNfsClient.nfs3 import NFSv3
        from pyNfsClient.const import NFS3_OK

        xid = 1234
        raw_name = b"\xff\x00\x7f"
        # mkdir/create response: status + empty-ish fail/ok is complex; we only
        # intercept request to capture the call args buffer.
        captured = {}

        class CapturingRPC(NFSv3):
            def nfs_request(self, procedure, args, auth, xid=None, **kwargs):
                captured["args"] = args
                captured["xid"] = xid
                # Return a minimal CREATE3res: status NFS3_OK is not enough
                # (needs resok). Return NFS3ERR_NOENT-shaped: status + wcc.
                # unpack_create3res on fail: status + wcc_data
                # Minimal wcc: two pre_op_attr (False) + post_op_attr (False)
                wcc = struct.pack("!LLL", 0, 0, 0)  # no pre / no post attrs approx
                # Actually wcc_data = pre_op_attr + post_op_attr
                # pre_op_attr: bool + optional; post_op_attr: bool + optional
                wcc = struct.pack("!LL", 0, 0)  # attributes_follow=False twice
                return struct.pack("!L", 2) + wcc  # NFS3ERR_NOENT=2

        nfs = CapturingRPC("127.0.0.1", 2049, 1.0, auth={"flavor": 1,
            "machine_name": "t", "uid": 0, "gid": 0, "aux_gid": []})
        res = nfs.create(
            dir_handle=b"\x01" * 8,
            file_name=raw_name,
            create_mode=1,  # GUARDED
            xid=xid,
            filename_is_string=False,
        )
        self.assertEqual(captured["xid"], xid)
        self.assertIn(raw_name, captured["args"])
        self.assertEqual(res["status"], 2)


if __name__ == "__main__":
    unittest.main()
