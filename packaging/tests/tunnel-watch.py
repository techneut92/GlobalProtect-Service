#!/usr/bin/env python3
"""Tests scripts/tunnel-watch.py on made-up lines, never on a real journal.
Usage: packaging/tests/tunnel-watch.py"""

import importlib.util
import io
import json
import re
import sys
import time
import unittest
from pathlib import Path

sys.dont_write_bytecode = True
ROOT = Path(__file__).resolve().parents[2]
spec = importlib.util.spec_from_file_location("tunnel_watch", ROOT / "scripts/tunnel-watch.py")
watch = importlib.util.module_from_spec(spec)
spec.loader.exec_module(watch)

ESP_KEYS = (
    "ESP keys 0x0a0b0c0d/0x01020304 retired after 912 s (most packets lost): in 88, out 41, probes 2/5 answered; "
    "dropped 0 with an unknown SPI (last 0x00000000), 0 not authentic, 0 old or repeated, 0 malformed; "
    "0 send errors, 0 receive errors"
)

# One scenario per entry: what openconnect logs, what the engine logs, and what
# the watch makes of it. None is a line that it passes over.
SCENARIOS = {
    "an ESP tunnel that loses most packets": (
        [
            ("ESP tunnel connected; exiting HTTPS mainloop.", "event"),
            ("ESP loses most packets", "PROBLEM"),
            ("ESP carried the tunnel for 912 s and received 88 packets, the last 300 ms ago", "event"),
            ("Since few packets came in: 1 of 2 probes answered, 2 other packets", "event"),
            ("Failed to connect ESP tunnel; using HTTPS instead.", "PROBLEM"),
        ],
        [
            ("ESP tunnel connected; exiting HTTPS mainloop.", "event"),
            ("ESP loses most packets", "PROBLEM"),
            ("ESP carried the tunnel for 912 s and received 88 packets, the last 300 ms ago", "event"),
            ("Since few packets came in: 1 of 2 probes answered, 2 other packets", "event"),
            (ESP_KEYS, "own"),
            ("Failed to connect ESP tunnel; using HTTPS instead.", "PROBLEM"),
            ("ESP was lost; fetching new keys in 120 seconds", "own"),
        ],
    ),
    "a rekey": (
        [
            ("Tunnel timeout (rekey interval) is 180 minutes.", None),
            ("GlobalProtect rekey due; preparing it beside the tunnel", "event"),
            ("GlobalProtect rekey due", "event"),
            ("Tunnel re-established", "event"),
        ],
        [
            ("Tunnel timeout (rekey interval) is 180 minutes.", None),
            ("Session lifetime is 1440 minutes; rekey policy gateway: next rekey in 10740 s", "own"),
            ("GlobalProtect rekey due; preparing it beside the tunnel", "event"),
            ("GlobalProtect rekey due", "event"),
            ("Tunnel re-established", "event"),
        ],
    ),
    "a HIP check": (
        [
            ("GlobalProtect HIP check due; doing it beside the tunnel", "event"),
            ("HIP report submitted successfully.", "event"),
            ("GlobalProtect HIP check done", "event"),
            ("GlobalProtect HIP check due; doing it beside the tunnel", "event"),
            ("HIP check or report failed", "PROBLEM"),
            ("GlobalProtect HIP check failed; trying again in 60 seconds", "PROBLEM"),
        ],
    )
    * 2,
    "a pause": (
        [
            ("Caller paused the connection", None),
            ("openconnect_mainloop returned 0, reconnecting", "event"),
        ],
        [
            ("Caller paused the connection", None),
            ("Resuming after a pause; reconnecting", "event"),
        ],
    ),
    "a gateway that is gone": (
        [
            ("GPST Dead Peer Detection detected dead peer!", "PROBLEM"),
            ("sleep 10s, remaining timeout 300s", "event"),
            ("Failed select()", "PROBLEM"),
            ("Reconnect failed", "PROBLEM"),
        ],
        [
            ("GPST Dead Peer Detection detected dead peer!", "PROBLEM"),
            ("sleep 10s, remaining timeout 300s", "event"),
            ("The gateway did not answer the getconfig request within 30 s", "PROBLEM"),
            ("Reconnect failed", "PROBLEM"),
        ],
    ),
    "a session that is over": (
        [
            ("Cookie is no longer valid, ending session", "PROBLEM"),
            ("Logout failed.", "PROBLEM"),
        ],
    )
    * 2,
}

# gpservice's own lines, for either engine, and the ends of the native one.
OTHERS = [
    ("Attempt 3 started for vpn.example.com", "event"),
    ("Attempt 3: tunnel engine openconnect (from the request)", "event"),
    (
        "Attempt 3: openconnect will be removed soon as a tunnel engine. To change to the native engine, choose it "
        "in the app. If the native engine does not work, report it at https://example.com/issues",
        "event",
    ),
    (
        "Attempt 3: tunnel engine native (from tunnel.conf), rekey lifetime (from tunnel.conf)",
        "event",
    ),
    ("Attempt 3: the native tunnel started for vpn.example.com", None),
    ("Attempt 3: the tunnel ended (Exited(-5)): Network is unreachable", None),
    ("Attempt 3 ended: User", "event"),
    ("Attempt 3 ended: SmartCardRemoved", "PROBLEM"),
    (
        "Ignoring /etc/gpservice/tunnel.conf: it is writable by group or others. None of its settings count, "
        "native = off included",
        "PROBLEM",
    ),
    ("ESP receive error: Connection refused", "PROBLEM"),
    ("ESP was lost, and two tries to bring it back were in vain; using HTTPS until the next reconnect", "event"),
    ("Rejecting the server certificate of vpn.example.com: certificate expired", "PROBLEM"),
    ("NLB tunnel-control failed: no valid response after 5 requests", "PROBLEM"),
    ("NLB tunnel control did not complete after 5 request(s)", "PROBLEM"),
    ("NLB tunnel-control established: vip=10.0.0.2 inner_gw=10.0.0.1", None),
    ("The proxy proxy.example.com:3128 refused the connection to the gateway", "PROBLEM"),
    ("The proxy proxy.example.com:3128 did not connect to the gateway", "PROBLEM"),
    (
        "The native tunnel engine cannot serve this gateway: no cipher suite in common. To connect, choose the "
        "openconnect engine in the app. If the app makes no choice, set engine = openconnect in "
        "/etc/gpservice/tunnel.conf, with this gateway in its gateways line if there is one",
        "PROBLEM",
    ),
    ("thread 'tunnel-3' panicked at crates/x.rs:1:2:", "PROBLEM"),
    ("GPST CONNECT response: 200", None),
    ("", None),
]

# What the patterns look for in the lines of either engine, as the sources
# have it.
WORDS = {
    "HIP check due": 2,
    "HIP report submitted": 2,
    "rekey due": 2,
    "ESP tunnel connected": 2,
    "Tunnel re-established": 2,
    "remaining timeout": 2,
    "dead peer": 2,
    "using HTTPS instead": 2,
    "Reconnect failed": 2,
    "Logout failed": 2,
    "no longer valid": 2,
    "ESP receive error": 2,
    "Rejecting the server certificate": 2,
    "NLB tunnel-control failed": 2,
    "did not complete": 2,
    "mainloop returned 0": 1,
    "Failed select": 1,
}


def journal(*messages):
    rows = [{"MESSAGE": message, "__REALTIME_TIMESTAMP": "1700000000000000"} for message in messages]
    return io.StringIO("".join(json.dumps(row) + "\n" for row in rows))


def seen(*messages):
    return [(kind, line) for _, kind, line in watch.watched(journal(*messages))]


class Lines(unittest.TestCase):
    def test_both_engines_give_the_same_events_in_the_same_order(self):
        for name, (openconnect, engine) in SCENARIOS.items():
            kinds = []
            for lines in (openconnect, engine):
                for line, kind in lines:
                    expected = "event" if kind == "own" else kind
                    self.assertEqual(watch.classify(line), expected, line)
                # The engine's own lines have no counterpart.
                kinds.append([kind for _, kind in lines if kind not in (None, "own")])
            self.assertEqual(kinds[0], kinds[1], name)

    def test_each_other_line_is_what_it_says(self):
        for line, kind in OTHERS:
            self.assertEqual(watch.classify(line), kind, line)

    def test_the_words_are_in_the_sources(self):
        def text(*patterns):
            files = [file for pattern in patterns for file in ROOT.glob(pattern)]
            self.assertTrue(files, patterns)
            return "".join(file.read_text(encoding="utf-8", errors="replace") for file in files)

        engine = text("crates/gpst-core/src/**/*.rs")
        openconnect = text("crates/openconnect/deps/openconnect/*.c", "crates/openconnect/src/ffi/*.c")
        for word, engines in WORDS.items():
            self.assertIn(word, openconnect)
            if engines == 2:
                self.assertIn(word, engine)
        service = text("apps/gpservice/src/*.rs", "crates/tunnel-types/src/*.rs")
        for word in ("tunnel engine {choice}", 'Attempt {} started for', "Ignoring {PATH}: "):
            self.assertIn(word, service)
        own = ("retired after", "rekey policy", "fetching new keys", "until the next reconnect")
        for word in (*own, "Resuming after a pause", "did not answer {what} within"):
            self.assertIn(word, engine)

    def test_the_journal_is_read_as_gpservice_writes_it(self):
        line = "ESP tunnel connected; exiting HTTPS mainloop."
        prefixed = f"[2026-01-02T03:04:05Z INFO  gpst::driver] {line}"
        self.assertEqual(seen(line, prefixed, f"\x1b[32m{line}\x1b[0m"), [("event", line)] * 3)
        self.assertEqual(seen(list(line.encode())), [("event", line)], "a message as bytes")
        self.assertEqual(seen(None, [], "", "nothing of note"), [])
        broken = io.StringIO('not json\n{}\n[1]\n{"MESSAGE": "Reconnect failed"}\n')
        self.assertEqual(list(watch.watched(broken)), [])
        # Two lines in one entry, and the whole of the engine's longest one.
        self.assertEqual([kind for kind, _ in seen(f"{line}\nReconnect failed")], ["event", "PROBLEM"])
        self.assertEqual(seen(ESP_KEYS), [("event", ESP_KEYS)])


class Secrets(unittest.TestCase):
    def test_no_secret_reaches_the_file(self):
        secret = "S3cr3t-4711"
        for text in (
            f"pkcs11:token=card;object=me?pin-value={secret}",
            f"authcookie={secret}&user={secret}",
            f"passwd: {secret}",
            f'password: "{secret}"',
            f'password: "two {secret} words"',
            f'key_password: Some("{secret}"), passphrase = {secret}',
            f"<user-auth-cookie>{secret}</user-auth-cookie>",
            f"portal-userauthcookie={secret}&computer={secret}",
            f"clientCookie = {secret}, host_id: {secret}",
            f"<prelogin-cookie>{secret}</prelogin-cookie><user>{secret}</user>",
            f"value=pin-value={secret}",
            f"https://gw.example.com/path?{secret}",
            f"The proxy http://alice:{secret}@proxy.example.com:3128 refused",
            f"{secret}@example.com",
            secret * 3,
            f"\x1b[1mcookie={secret}",
        ):
            shown = seen(f"Reconnect failed: {text}")
            self.assertEqual(len(shown), 1, text)
            self.assertNotIn(secret, shown[0][1], text)
        plain = "Reconnect failed: Network is unreachable (os error 101)"
        self.assertEqual(seen(plain), [("PROBLEM", plain)], "the rest stays readable")

    def test_a_line_of_a_gateway_takes_linear_time(self):
        for unit in ("a", "a.", "<cookie", "<cookie>", "//a", "key ", "?", "did not answer ", "ESP keys ", " "):

            def spent(count):
                line = "Reconnect failed " + unit * (count // len(unit))
                started = time.process_time()
                seen(line)
                return time.process_time() - started

            small = min(spent(20_000) for _ in range(3))
            large = min(spent(160_000) for _ in range(3))
            # 8 times as long: a square would give 64.
            self.assertLess(large, 30 * max(small, 0.001), unit)


class Gaps(unittest.TestCase):
    def run_samples(self, *samples):
        (start, first), *rest = samples
        gaps = watch.Gaps(start, first)
        return [note for now, counters in rest for note in gaps.sample(now, counters)]

    def test_packets_without_an_answer_are_a_gap(self):
        self.assertEqual(
            self.run_samples((0, (10, 10)), (1, (10, 12)), (2, (10, 16)), (3.5, (11, 17))),
            [("GAP", "3.5 s without an answer, 6 packets sent")],
        )
        quiet = [
            ((0, (10, 10)), (1, (11, 30)), (2, (12, 50))),  # answers all the time
            ((0, (10, 10)), (2, (10, 12)), (4, (11, 12))),  # little to answer
            ((0, (10, 10)), (0.5, (10, 40)), (1, (11, 40))),  # soon answered
        ]
        for samples in quiet:
            self.assertEqual(self.run_samples(*samples), [])

    def test_a_sleep_and_a_new_device_are_no_gap(self):
        self.assertEqual(
            self.run_samples((0, (10, 10)), (900, (11, 40))),
            [("event", "this PC slept 900 s")],
        )
        self.assertEqual(
            self.run_samples((0, (10, 10)), (1, None), (2, None), (3, (0, 0)), (4, (1, 9))),
            [("event", "tunnel device gone"), ("event", "tunnel device up")],
        )
        self.assertEqual(self.run_samples((0, None), (1, None)), [])

    def test_a_device_that_is_not_there_has_no_counters(self):
        self.assertIsNone(watch.read_counters("no-such-device"))


class Reads(unittest.TestCase):
    def test_nothing_but_the_journal_and_the_counters_is_touched(self):
        source = (ROOT / "scripts/tunnel-watch.py").read_text(encoding="utf-8")
        self.assertEqual(re.findall(r'\["(\w+)", "_COMM=(\w+)"', source), [("journalctl", "gpservice")])
        self.assertEqual(source.count("subprocess."), 2, "one program, and its pipe")
        self.assertEqual(len(re.findall(r"(?<!\w)open\(", source)), 2, "the counters and the output")


if __name__ == "__main__":
    unittest.main()
