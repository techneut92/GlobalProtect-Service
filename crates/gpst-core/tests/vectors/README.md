# Golden vectors

Captured from openconnect by `crates/tunnel-compare/tests/capture.rs` (design §8.7), with test keys and a test cookie only. Each file names the build it was captured with, and a default test in tunnel-compare fails when that openconnect is no longer the one of the tree; `CAPTURE_VECTORS=1` captures the files again.

- `esp/<suite>.txt`: the SA, then the first packets openconnect sealed under it, from sequence number 1: the inner packet and the datagram on the wire.
- `frames.txt`: the GPST frames openconnect sent over TLS, header and packet, in order.
- `requests/<client>.txt`: the cookie the client started from, then every request of a run, escaped, with the gateway's address as `{gateway}`. The cookies are shaped as gpapi builds them, with `persistent-cookie`, `preferred-ip` and `preferred-ipv6`; the one of `linux-cookie-fields` also carries `serialno`, `clientgpversion` and `host-id`. The Linux clients rekey, so their files hold the getconfig of a rekey as well.
- `getconfig/*.xml`: the fixed corpus of getconfig documents. The gateway serves each as it is, but for `<udp-port>`, which names a socket of the test.
- `env/<document>.txt`: for each document, the user MTU it was captured with, the `Configuration` openconnect gave, and the tun program's environment, escaped, less the variables it inherits unchanged and those `/bin/sh` sets (`PWD`, `SHLVL`, `_`); `VPNPID` and `VPNFD` read `{pid}` and `{fd}`.
- `lzo.txt`: LZO streams of every kind of instruction and with every error, each with the bytes that stand behind it and the output's limit; then what openconnect's decoder made of it: its errors, or-ed, the bytes it left unread and the output, or the length and the 64-bit FNV-1a hash of one over 512 bytes.

The format: `#` comments, blocks separated by blank lines, and lines of a name, a space and a value.
