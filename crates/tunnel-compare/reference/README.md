# Recorded runs of the reference engine

What the engine that 1.8.0 had beside the native one did against gp-testgw, recorded before 1.9.0. The tests of this crate hold the native engine to it. The files are frozen: nothing in this repository can record them again. The cookie, the keys and the addresses are those of the tests.

- `matrix/<row>.txt`: every run of a row of the scenario matrix (design §8.5), for `tests/matrix.rs`.
- `documents.txt`: its run with each getconfig document that `tests/parity.rs` generates, up to the first answer to a ping. The documents are not here; `digest` tells whether the generator still gives the same one. Without the `reported` lines and the `counters`, which depend on when the run stopped.
- `an_eventful_run.txt`: a run in which every kind of event of the watch script comes, for the same file.

The format is that of the golden vectors in `crates/gpst-core/tests/vectors`: `#` comments, blocks separated by blank lines, and lines of a name, a space and a value, escaped where it needs that. `tunnel_compare::reference` reads it. Each run is a block:

- first the lines that the test needs beside the run. `numbers` has the measures of design §8.6, and in `documents.txt` there are the seed of the `document`, its `digest`, the `user-mtu`, and whether the run ended `without-an-address`;
- `run`: the scenario and its seed. All times are in seconds from the gateway's start;
- `until`: the end of the pings. `ended` and `ended-after-the-run`: how the client ended, by itself or at the disconnect after the run;
- `connection`: each connection to the gateway, and after it a `request` for each request on it. The bytes of a request are in the block `text` of that number at the end of the file, with `<port>` for the gateway's port;
- `reported`: what the watch script reports (design §6.5). `transport` and `reconnected`: what the client told its caller;
- `session` and `settings`, each with its fields after it. `session-login-end` has the seconds since the epoch, and those after the run's start;
- `tun-program`: whether it ran, and an `env` for each variable it got from the client, with `<pid>` for the client's process. `GP_DNS_DOMAINS` is not there. It was empty in every run, but the process that recorded the runs had it as well, so it was taken for one of that process, and `reference::read` puts it back;
- `counters`: the bytes and packets the client counted in and out, and the packets the device got and sent;
- `last-error`: the line for the user. `nlb`: the exchange with a load balancer.
