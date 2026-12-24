"""List the programs listening for connections on this computer, and alert when a new one appears."""

import argparse
import csv
import io
import json
import os
import re
import socket
import struct
import subprocess
import sys
import time
from datetime import datetime
from pathlib import Path
from typing import NamedTuple

__version__ = "1.0.0"


class Listener(NamedTuple):
    address: str
    port: int
    process: str
    pid: int

    @property
    def key(self):
        # The pid changes on every restart, so it is not part of the identity.
        return (self.address, self.port, self.process)

    @property
    def exposed(self):
        return not (self.address.startswith("127.") or self.address == "::1")


def parse_netstat(text):
    """Read `netstat -ano` from Windows. A listener's remote port is always 0, in every language."""
    found = []
    for line in text.splitlines():
        parts = line.split()
        if len(parts) != 5 or parts[0] != "TCP" or not parts[2].endswith(":0") or not parts[4].isdigit():
            continue
        address, _, port = parts[1].rpartition(":")
        found.append((address.strip("[]").split("%")[0], int(port), int(parts[4])))
    return found


def parse_tasklist(text):
    return {int(row[1]): row[0] for row in csv.reader(io.StringIO(text)) if len(row) > 1 and row[1].isdigit()}


def decode_proc_address(value):
    """Turn the kernel's hex form, such as 0100007F:1F90, into an address and port."""
    host, port = value.split(":")
    words = [int(host[i:i + 8], 16) for i in range(0, len(host), 8)]
    packed = b"".join(struct.pack("=I", word) for word in words)
    return socket.inet_ntop(socket.AF_INET if len(words) == 1 else socket.AF_INET6, packed), int(port, 16)


def parse_proc_net(text):
    found = []
    for line in text.splitlines()[1:]:
        parts = line.split()
        if len(parts) > 9 and parts[3] == "0A":
            found.append((*decode_proc_address(parts[1]), parts[9]))
    return found


def windows_listeners():
    def output(*command):
        return subprocess.run(command, capture_output=True, text=True, errors="replace", check=True).stdout
    # Ports first, names second: a program that starts in between still gets its name.
    ports = parse_netstat(output("netstat", "-ano"))
    names = parse_tasklist(output("tasklist", "/fo", "csv", "/nh"))
    return [Listener(address, port, names.get(pid, "unknown"), pid) for address, port, pid in ports]


def linux_listeners():
    # Ports first, owners second, for the same reason as on Windows.
    ports = []
    for table in ("/proc/net/tcp", "/proc/net/tcp6"):
        if os.path.exists(table):
            ports += parse_proc_net(Path(table).read_text())
    owners = {}
    for link in Path("/proc").glob("[0-9]*/fd/*"):
        try:
            match = re.match(r"socket:\[(\d+)\]", os.readlink(link))
            if match:
                pid = int(link.parts[2])
                owners[match.group(1)] = (Path(f"/proc/{pid}/comm").read_text().strip(), pid)
        except OSError:
            continue
    return [Listener(address, port, *owners.get(inode, ("unknown", 0))) for address, port, inode in ports]


def listeners():
    if sys.platform == "win32":
        found = windows_listeners()
    elif sys.platform.startswith("linux"):
        found = linux_listeners()
    else:
        raise OSError("portguard supports Windows and Linux")
    unique = {item.key: item for item in found}
    return sorted(unique.values(), key=lambda item: (item.port, item.address, item.process))


def compare(before, after):
    """Return (opened, closed). `before` is a set of keys."""
    now = {item.key: item for item in after}
    return [now[key] for key in now if key not in before], sorted(before - now.keys(), key=lambda key: (key[1], key[0]))


def describe(item):
    return f"{item.address}:{item.port}".ljust(28) + ("network " if item.exposed else "local   ") + f"{item.process} (pid {item.pid})"


def load(path):
    try:
        rows = json.loads(Path(path).read_text(encoding="utf-8"))["listeners"]
        return {(row["address"], row["port"], row["process"]) for row in rows}
    except FileNotFoundError:
        raise ValueError(f"no baseline at {path}; run 'portguard baseline' first") from None
    except (KeyError, TypeError, json.JSONDecodeError):
        raise ValueError(f"{path} is not a portguard baseline") from None


def announce(kind, text, data, as_json):
    now = datetime.now().isoformat(timespec="seconds")
    print(json.dumps({"time": now, "event": kind, **data}) if as_json else f"{now}  {kind:<7} {text}", flush=True)


def as_row(item):
    return {"address": item.address, "port": item.port, "process": item.process, "pid": item.pid, "exposed": item.exposed}


def show_changes(opened, closed, as_json):
    for item in opened:
        announce("OPENED", describe(item), as_row(item), as_json)
    for address, port, process in closed:
        announce("CLOSED", f"{address}:{port}".ljust(28) + process, {"address": address, "port": port, "process": process}, as_json)


def build_parser():
    parser = argparse.ArgumentParser(prog="portguard", description=__doc__)
    parser.add_argument("--version", action="version", version=__version__)
    sub = parser.add_subparsers(dest="command", required=True)
    show = sub.add_parser("list", help="show every listening program")
    show.add_argument("--exposed", action="store_true", help="only those reachable from the network")
    save = sub.add_parser("baseline", help="save the current listeners as normal")
    check = sub.add_parser("check", help="compare with the baseline")
    watch = sub.add_parser("watch", help="alert when a listener opens or closes")
    watch.add_argument("--interval", type=float, default=3, help="seconds between checks (default 3)")
    for cmd in (save, check):
        cmd.add_argument("-b", "--baseline", default="portguard.json", help="baseline file (default portguard.json)")
    for cmd in (show, check, watch):
        cmd.add_argument("--json", action="store_true", help="print JSON lines")
    return parser


def main(argv=None):
    args = build_parser().parse_args(argv)
    try:
        current = listeners()
        if args.command == "list":
            for item in current:
                if item.exposed or not args.exposed:
                    print(json.dumps(as_row(item)) if args.json else describe(item))
            return 0
        if args.command == "baseline":
            Path(args.baseline).write_text(json.dumps({"listeners": [as_row(item) for item in current]}, indent=1), encoding="utf-8")
            print(f"Saved {len(current)} listeners to {args.baseline}")
            return 0
        if args.command == "check":
            opened, closed = compare(load(args.baseline), current)
            show_changes(opened, closed, args.json)
            print(f"{len(current)} listeners, {len(opened)} new, {len(closed)} gone", file=sys.stderr)
            return 1 if opened else 0
        print(f"Watching {len(current)} listeners. Press Ctrl+C to stop.", file=sys.stderr, flush=True)
        while True:
            known = {item.key for item in current}
            time.sleep(args.interval)
            current = listeners()
            show_changes(*compare(known, current), args.json)
    except KeyboardInterrupt:
        return 0
    except (OSError, ValueError, subprocess.CalledProcessError) as error:
        print(f"portguard: {error}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    sys.exit(main())
