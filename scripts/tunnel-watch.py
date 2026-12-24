#!/usr/bin/env python3
"""Watches a tunnel without touching it: what gpservice logs about it, with
the secrets masked, and each time the gateway sends nothing back. It reads the
journal and the packet counters of the tun device, and sends nothing.

Usage: tunnel-watch.py OUT HOURS [--interface tun0]
OUT gets the lines appended. Reading the journal of a system service takes
root or the group systemd-journal."""

import argparse
import datetime
import json
import re
import subprocess
import threading
import time

EVENT = re.compile(
    r"HIP check (due|done)|HIP report submitted|rekey due|rekey policy|fetching new keys|ESP tunnel connected"
    r"|ESP keys .* retired|ESP carried the tunnel|Since few packets|Few ESP packets|until the next (login|reconnect)"
    r"|Tunnel re-established|mainloop returned 0|Resuming after a pause|remaining timeout|trying again in"
    r"|tunnel engine|Attempt \d+ (started|ended)"
)
PROBLEM = re.compile(
    r"dead peer|loses most packets|using HTTPS instead|HIP check (or report )?failed|Reconnect failed"
    r"|connect failed|Failed select|did not answer .* within|Failed to (re)?connect|Logout failed"
    r"|ESP receive error|Rejecting the server certificate|no longer valid|cannot serve this gateway"
    r"|NLB tunnel.control (failed|did not complete)|The proxy .* (refused|asks for|did not connect)"
    r"|Ignoring /etc/gpservice/tunnel\.conf|panicked|Attempt \d+ ended: (?!User)"
)

# The names whose values are secret or personal, whole or as one of the words
# that - and _ join.
SECRET_NAME = re.compile(
    r"cookie|passw|passphrase|secret|token|csrf|saml|host[-_]?id"
    r"|(?:^|[-_])(?:pin|key|auth|user|username|computer|serial)(?:$|[-_])",
    re.IGNORECASE,
)
FIELD = re.compile(r"(?<![\w-])([\w-]+)\"?\s*[=:]\s*\"?(?:Some\(\")?")
VALUE = re.compile(r"[^\s\",;&)<>]+")
QUOTED = re.compile(r"[^\"]+")


def mask_values(line):
    masked, done = [], 0
    for field in FIELD.finditer(line):
        if field.start() >= done and SECRET_NAME.search(field[1]):
            quoted = line[field.end() - 1] == '"'
            value = (QUOTED if quoted else VALUE).match(line, field.end())
            if value:
                masked += [line[done : field.end()], "<X>"]
                done = value.end()
    return "".join(masked) + line[done:]


def mask_element(element):
    name = element[1]
    return f"<{name}><X><" if SECRET_NAME.search(name) else element[0]


# Each takes linear time, whatever a gateway put in the line.
SECRETS = [
    (re.compile(r"(?i)<([a-z-]+)>[^<]*<"), mask_element),
    (re.compile(r"(//)[^/@\s]+@"), r"\1<X>@"),
    (re.compile(r"\?[^\s\"']+"), "?<Q>"),
    (re.compile(r"(?<![\w.+-])[\w.+-]+@[\w-]+\.[\w.-]+"), "<MAIL>"),
    (re.compile(r"[A-Za-z0-9+/_=%-]{32,}"), "<LONG>"),
]
ANSI = re.compile(r"\x1b\[[0-9;]*m")
# The time, level and module that gpservice's logger puts before a line.
PREFIX = re.compile(r"^\[?\S+Z\s+\w+\s+[\w:]+\]?\s*")
MAX_LINE = 400

# How long nothing may come in while packets go out, and how many of them.
GAP_SECONDS = 2
GAP_PACKETS = 5
POLL_SECONDS = 0.25


def redact(line):
    line = mask_values(line)
    for pattern, mask in SECRETS:
        line = pattern.sub(mask, line)
    return line


def classify(line):
    """What a line of the log is to the watch: "PROBLEM", "event" or None."""
    if PROBLEM.search(line):
        return "PROBLEM"
    return "event" if EVENT.search(line) else None


def journal_lines(stream):
    """The time and the text of each line in journalctl's JSON."""
    for row in stream:
        try:
            entry = json.loads(row)
            at = datetime.datetime.fromtimestamp(int(entry["__REALTIME_TIMESTAMP"]) / 1e6)
            message = entry["MESSAGE"]
        except (ValueError, KeyError, TypeError):
            continue
        if isinstance(message, list):  # not UTF-8, or with control characters
            message = bytes(message).decode("utf-8", "replace")
        for line in ANSI.sub("", message or "").splitlines():
            yield at, line


def watched(stream):
    """The lines of the journal that count, masked."""
    for at, line in journal_lines(stream):
        line = redact(PREFIX.sub("", line))[:MAX_LINE]
        kind = classify(line)
        if kind:
            yield at, kind, line


class Gaps:
    """Finds the times when packets went out and none came in."""

    def __init__(self, now, counters):
        self.previous = now
        self.restart(now, counters)

    def restart(self, now, counters):
        self.last = counters
        self.since = now
        self.sent = counters[1] if counters else 0

    def sample(self, now, counters):
        """The notes for the packets (received, sent), or None without a device."""
        notes = []
        if now - self.previous > 5:
            notes.append(("event", f"this PC slept {now - self.previous:.0f} s"))
            self.restart(now, counters)
        self.previous = now
        last = self.last
        if (counters is None) != (last is None):
            notes.append(("event", "tunnel device " + ("gone" if counters is None else "up")))
        if counters is None or last is None or counters[0] < last[0]:
            self.restart(now, counters)
        elif counters[0] != last[0]:
            waited, sent = now - self.since, last[1] - self.sent
            if waited > GAP_SECONDS and sent >= GAP_PACKETS:
                notes.append(("GAP", f"{waited:.1f} s without an answer, {sent} packets sent"))
            self.restart(now, counters)
        else:
            self.last = counters
        return notes


def read_counters(interface):
    counters = []
    for name in ("rx_packets", "tx_packets"):
        try:
            with open(f"/sys/class/net/{interface}/statistics/{name}", encoding="ascii") as file:
                counters.append(int(file.read()))
        except (OSError, ValueError):
            return None
    return tuple(counters)


def main():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("out")
    parser.add_argument("hours", type=float)
    parser.add_argument("--interface", default="tun0")
    args = parser.parse_args()
    lock = threading.Lock()

    with open(args.out, "a", buffering=1, encoding="utf-8") as out:

        def note(kind, text, at=None):
            stamp = (at or datetime.datetime.now()).strftime("%d %H:%M:%S.%f")[:-4]
            with lock:
                print(stamp, kind, text, file=out)

        command = ["journalctl", "_COMM=gpservice", "--since", "now", "--follow", "--output", "json"]
        command += ["--output-fields=MESSAGE", "--no-pager"]
        with subprocess.Popen(command, stdout=subprocess.PIPE, text=True) as journal:

            def follow():
                for at, kind, line in watched(journal.stdout):
                    note(kind, line, at)

            reader = threading.Thread(target=follow, daemon=True)
            reader.start()
            note("event", "watch started")
            until = time.time() + args.hours * 3600
            gaps = Gaps(time.time(), read_counters(args.interface))
            try:
                while time.time() < until:
                    time.sleep(POLL_SECONDS)
                    for kind, text in gaps.sample(time.time(), read_counters(args.interface)):
                        note(kind, text)
            except KeyboardInterrupt:
                pass
            finally:
                journal.terminate()
                reader.join(timeout=5)
            note("event", "watch ended")


if __name__ == "__main__":
    main()
