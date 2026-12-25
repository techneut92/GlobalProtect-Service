//! A gateway behind a load balancer (design §3.18).

use std::time::Duration;

use gp_testgw::{
  Gateway, Nlb, Setup, Suite,
  nlb::{DNS, PRIVATE_GATEWAY, VIP},
};
use gpst::Transport;
use log::Level;

use crate::support::{Run, Script};

#[test]
fn the_client_gets_its_address_from_the_load_balancer() {
  // The first two requests go unanswered; then the answer to the tunnel GET.
  for (no_esp, answers_from) in [(false, 1), (false, 2), (true, 1)] {
    let setup = Setup::esp(Suite::Aes256Gcm16)
      .strict()
      .nlb(Nlb::answers_from(Some(answers_from)));
    let gateway = Gateway::start(setup.config(|mut config| {
      config.access_routes = vec!["10.1.0.0/16".into()];
      config.dns = vec!["10.0.0.53".into()];
      config
    }));
    #[cfg(unix)]
    let script = Script::new("env > \"$DIR/$reason\"");
    #[cfg(windows)]
    let script = Script::new(|script, reason, env| {
      script.append_env(reason.name(), reason, env, "\n");
      gpst::ScriptStatus::Exited(0)
    });
    let run = Run::start(&gateway, |spec, _| {
      spec.no_esp = no_esp;
      script.beside(&mut spec.network);
    });
    assert_eq!(run.up().ipv4.as_deref(), Some(VIP));
    let transport = if no_esp { Transport::Tls } else { Transport::Esp };
    run.carries(transport);

    let configuration = run.tunnel.configuration().unwrap();
    assert_eq!(configuration.ipv4.unwrap().address, VIP);
    let route = format!("{PRIVATE_GATEWAY}/32");
    assert!(configuration.included_routes.contains(&route));
    let env = script.read("connect");
    assert!(env.contains(&format!("INTERNAL_IP4_ADDRESS={VIP}\n")), "{env}");
    // The `110 ` line names no servers.
    let servers = if no_esp { "10.0.0.53".into() } else { DNS.join(" ") };
    assert_eq!(configuration.dns.join(" "), servers);
    assert!(env.contains(&format!("INTERNAL_IP4_DNS={servers}\n")), "{env}");

    let device = run.ping(&gateway, Duration::from_millis(1));
    run.wait("answers", || (device.log().answers.len() >= 20).then_some(()));
    drop(device);
    let asked = gateway.records().control_requests.len();
    assert_eq!(asked, if no_esp { 0 } else { answers_from as usize });
    let ended = run.disconnect();
    if !no_esp {
      let line = format!("NLB tunnel-control established: vip={VIP} inner_gw={PRIVATE_GATEWAY}");
      assert!(ended.has(Level::Info, &line), "{:#?}", ended.lines);
    }
  }
}
