# Golden vectors

Captured from openconnect by `crates/tunnel-compare/tests/capture.rs` (design §8.7), with test keys and a test cookie only. Each file names the build it was captured with.

- `esp/<suite>.txt`: the SA, then the first packets openconnect sealed under it, from sequence number 1: the inner packet and the datagram on the wire.
- `frames.txt`: the GPST frames openconnect sent over TLS, header and packet, in order.
- `requests/<client>.txt`: every request of a run, escaped, with the gateway's address as `{gateway}`.
- `getconfig/*.xml`: the fixed corpus of getconfig documents. The gateway serves each as it is, but for `<udp-port>`, which names a socket of the test.
- `env/<document>.txt`: for each document, the user MTU it was captured with, the `Configuration` openconnect gave, and the tun program's environment, escaped, less the variables it inherits unchanged and those `/bin/sh` sets (`PWD`, `SHLVL`, `_`); `VPNPID` and `VPNFD` read `{pid}` and `{fd}`.

The format: `#` comments, blocks separated by blank lines, and lines of a name, a space and a value.
