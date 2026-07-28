#!/usr/bin/env python3
"""Example: reuse a fixed XID across two MKDIR calls (DRC / ORION-style probe).

Requires a live NFSv3 server. Not part of the unit-test suite.

Usage:
    python examples/drc_mkdir_xid.py <host> [mount_path]
"""

from __future__ import annotations

import argparse
import sys
from random import randint
from uuid import uuid4

from pyNfsClient import (
    NFS3_OK,
    NFS_PROGRAM,
    NFS_V3,
    MNT3_OK,
    Mount,
    NFSv3,
    Portmap,
    RPCProtocolError,
    XDRError,
)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("host")
    parser.add_argument("mount_path", nargs="?", default="/")
    parser.add_argument("--timeout", type=float, default=30.0)
    args = parser.parse_args(argv)

    auth = {
        "flavor": 1,
        "machine_name": "host1",
        "uid": 0,
        "gid": 0,
        "aux_gid": [],
    }

    parent_a = f"DiR_{uuid4().hex[:8]}"
    parent_b = f"DiR_{uuid4().hex[:8]}"
    child_dir = f"DiR_{uuid4().hex[:8]}"
    fixed_xid = randint(0, 0xFFFFFFFF)

    print(f"parents={parent_a!r}, {parent_b!r} child={child_dir!r}")
    print(f"fixed_xid={fixed_xid} (0x{fixed_xid:08x})")

    portmap = Portmap(args.host, timeout=args.timeout)
    portmap.connect()
    mount = None
    nfs3 = None
    try:
        mnt_port = portmap.getport(Mount.program, Mount.program_version)
        mount = Mount(host=args.host, port=mnt_port, timeout=args.timeout, auth=auth)
        mount.connect()
        mnt_res = mount.mnt(args.mount_path, auth)
        if mnt_res["status"] != MNT3_OK:
            print(f"mount failed: {mnt_res}", file=sys.stderr)
            return 1

        root_fh = mnt_res["mountinfo"]["fhandle"]
        nfs_port = portmap.getport(NFS_PROGRAM, NFS_V3)
        nfs3 = NFSv3(args.host, nfs_port, args.timeout, auth=auth)
        nfs3.connect()

        nfs3.mkdir(dir_handle=root_fh, dir_name=parent_a)
        dir_a = nfs3.lookup(root_fh, parent_a)["resok"]["object"]["data"]
        nfs3.mkdir(dir_handle=root_fh, dir_name=parent_b)
        dir_b = nfs3.lookup(root_fh, parent_b)["resok"]["object"]["data"]

        nfs3.mkdir(dir_handle=dir_a, dir_name=child_dir, xid=fixed_xid)
        try:
            mkdir_b = nfs3.mkdir(dir_handle=dir_b, dir_name=child_dir, xid=fixed_xid)
        except RPCProtocolError as e:
            print(f"RPC protocol error on second mkdir: {e}")
            if nfs3.last_exchange:
                print(f"  call_len={len(nfs3.last_exchange.call_bytes)}")
                print(f"  reply_len={len(nfs3.last_exchange.reply_bytes)}")
            return 2
        except XDRError as e:
            print(f"XDR error (NFS body): {e}")
            return 3

        print(f"second mkdir status: {mkdir_b['status']}")
        lookup_b = nfs3.lookup(dir_b, child_dir)
        if lookup_b["status"] == NFS3_OK:
            print("Dir B child found — PASS")
            return 0
        print("Dir B child missing — FAIL")
        return 1
    finally:
        if nfs3 is not None:
            nfs3.disconnect()
        if mount is not None:
            try:
                mount.umnt()
            except Exception:
                pass
            mount.disconnect()
        portmap.disconnect()


if __name__ == "__main__":
    raise SystemExit(main())
