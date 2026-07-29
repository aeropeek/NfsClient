Release History
===============

0.2.1 (2026-07-29)
------------------

**Features**

-   ``RPC.request`` always sets ``last_exchange`` and invokes ``trace`` once
    the CALL is packed — including ``BrokenPipeError`` / mid-recv failures —
    so callers no longer need to monkey-patch ``socket.sendall``.
-   ``RPCExchange.error`` records the failure string on non-success paths
    (``None`` on success).
-   ``RPCProtocolError.call_bytes`` carries the record-marked CALL for except
    handlers without a ``trace`` callback.

0.2.0 (2026-07-28)
------------------

**Breaking**

-   ``RPC.request`` is fail-closed: RPC framing / header / accept failures
    raise ``RPCProtocolError`` instead of logging and returning a garbage
    buffer (which previously caused false ``XDRError: value=... not in enum
    nfsstat3`` when callers unpacked NFS responses). On success, still
    returns NFS payload bytes only (post RPC accept header).

**Features**

-   Structured ``RPCProtocolError`` fields: ``xid``, ``msg_type``,
    ``reply_stat``, ``accept_stat``, ``raw_reply_prefix`` / hex.
-   Optional wire capture via ``RPC.last_exchange`` (``RPCExchange``) and
    ``RPC.trace`` callback — no socket monkey-patching required.
-   Custom ``xid=``, ``nfs_program`` / ``nfs_version`` / ``rpc_version``,
    and opaque bytes filenames (``filename_is_string=False``) retained.
-   Vendored XDR packer/unpacker for Python 3.13+ (stdlib ``xdrlib`` removed).
-   Package exports ``XDRError``, ``RPCProtocolError``, ``RPCExchange``.

**Bugfixes**

-   Robust TCP record-marking ``recv`` (exact fragment body length).
-   ``xid=0`` is honored (was treated as “missing” by truthiness).
-   Default XID is uniform ``randint(0, 0xFFFFFFFF)``.

0.1.5 (2019-06-04)
------------------

-   Solve reference error on xdrlib

0.1 (2019-04-08)
------------------

-   Initial version
