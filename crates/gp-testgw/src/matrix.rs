//! The scenario matrix of design §8.5 on gp-testgw: each row as the scenarios
//! it runs. The times are compressed: DPD 2 to 3 s, rekeys of 12 to 18 s, HIP
//! 15 s. The core runs them in virtual time and the engine on loopback, so
//! both meet the same gateway.

use std::time::Duration;

use tunnel_types::RekeyPolicy;

pub mod proxies;

use crate::{
  Answer, At, ConfigTemplate, Conns, Fault, Location, Nlb, RequestKind, Scenario, Setup, nlb::Line,
  scenario::ClientAction,
};

/// The rows of §8.5 that have a recorded run of the reference engine.
pub const ROWS: &[&str] = &[
  "hip_check_beside_esp",
  "hip_check_beside_tls",
  "rekey_beside_tls",
  "rekey_beside_esp_with_a_slow_gateway",
  "total_silence",
  "outage_18_s",
  "outage_right_after_a_rekey",
  "loss_25_percent",
  "loss_60_percent",
  "loss_90_percent",
  "loss_95_percent",
  "loss_answered_with_an_unknown_spi",
  "one_way_traffic",
  "stray_packets_on_old_spis",
  "upload_with_few_answers",
  "probes_answered_only_while_esp_comes_up",
  "hip_check_dropped",
  "hip_check_redirected",
  "hip_check_refused",
  "hip_report_needed",
  "gateway_gone_after_the_first_connection",
  "silent_at_handshake",
  "silent_at_getconfig",
  "silent_at_hip_check",
  "no_listener",
  "full_backlog",
  "udp_port_unreachable",
  "unanswered_logout",
  "pause_and_disconnect_at_each_stage",
  "pause_on_esp",
  "getconfig_redirected_to_another_host",
  "outage_on_tls",
  "reconnect_budget_spent",
  "refused_at_a_reconnect",
  "bad_credentials_at_a_reconnect",
  "unauthorized_at_a_reconnect",
  "pause_during_the_reconnect_loop",
  "rekey_policy_gateway",
  "nlb_on_esp",
  "nlb_answer_lost_twice",
  "nlb_without_an_answer",
  "nlb_on_tls",
  "nlb_on_tls_ipv6",
  "nlb_rekey",
  "nlb_outage_18_s",
  "nlb_pause",
  "nlb_110_line_without_elements",
  "nlb_plain_start_tunnel",
  "nlb_incomplete",
  "nlb_first_address_repeated",
];

/// The rows that the native engine runs alone.
pub const ENGINE_ROWS: &[&str] = &[
  "rekey_policy_lifetime",
  "rekey_policy_interval",
  "rekey_policy_off",
  "rekey_policy_on_loss",
];

/// The rows through a proxy, which the native engine runs alone. They run on
/// loopback only: a proxy is no part of the core.
pub const PROXY_ROWS: &[&str] = &[
  "proxy_http",
  "proxy_socks5",
  "proxy_addresses",
  "proxy_407_forms",
  "proxy_answer_forms",
  "proxy_names_another_host",
  "proxy_redirected_to_a_long_name",
  "proxy_bytes_behind_the_answer",
  "proxy_wrong_password",
  "proxy_asks_for_a_login",
  "proxy_refuses",
  "proxy_closes",
  "proxy_silent",
  "proxy_gone_for_18_s",
  "proxy_password_refused_once",
  "proxy_esp",
];

/// The dead peer detection of a client that nobody told another.
const DPD: u32 = 10;

/// The seeds of the loss rows.
const LOSS_SEEDS: [u64; 3] = [1, 2, 3];

fn secs(seconds: u64) -> Duration {
  Duration::from_secs(seconds)
}

fn scenario(name: &str, seconds: u64, gateway: Setup) -> Scenario {
  Scenario::new(name, secs(seconds), gateway)
}

fn rekey(seconds: u64) -> impl FnOnce(ConfigTemplate) -> ConfigTemplate {
  move |config| config.rekey_every(secs(seconds))
}

/// A split tunnel: with access routes, the route to the private gateway is one
/// of several (design §3.18, N6).
fn split(mut config: ConfigTemplate) -> ConfigTemplate {
  config.access_routes = vec!["10.107.0.0/24".to_owned(), "10.1.0.0/16".to_owned()];
  config
}

fn delay(seconds: u64) -> Fault {
  Fault::FirstAnswerDelay {
    from_connection: 1,
    delay: secs(seconds),
  }
}

fn each_config(from: u32, seconds: u64) -> At {
  At::EachConfig {
    from,
    after: secs(seconds),
  }
}

fn loss(from: At, rate: f64) -> Fault {
  Fault::EspLoss {
    from,
    rate,
    bad_spi: None,
  }
}

fn with_hip(mut scenario: Scenario, seconds: u32) -> Scenario {
  scenario.client.hip_interval = Some(seconds);
  scenario
}

fn with_dpd(mut scenario: Scenario, seconds: u32) -> Scenario {
  scenario.client.dpd = seconds;
  scenario
}

fn without_esp(mut scenario: Scenario) -> Scenario {
  scenario.client.no_esp = true;
  scenario
}

fn with_window(mut scenario: Scenario, from: At, until: Option<At>) -> Scenario {
  scenario.window = Some((from, until));
  scenario
}

fn with_seeds(mut scenario: Scenario, seeds: &[u64]) -> Scenario {
  scenario.seeds = seeds.to_vec();
  scenario
}

fn with_actions(mut scenario: Scenario, actions: &[(u64, ClientAction)]) -> Scenario {
  scenario.actions = actions.iter().map(|(at, action)| (secs(*at), *action)).collect();
  scenario
}

/// A disconnect at `seconds`. The pings after it go unanswered, so the fault
/// window starts there.
fn disconnect_at(scenario: Scenario, seconds: u64) -> Scenario {
  with_window(
    with_actions(scenario, &[(seconds, ClientAction::Disconnect)]),
    At::secs(seconds),
    None,
  )
}

/// The gateway closes the tunnel connection at 10 s.
fn tunnel_closed_at_10_s() -> Fault {
  Fault::CloseTunnel { at: At::secs(10) }
}

/// The scenarios of `row`.
pub fn scenarios(row: &str) -> Vec<Scenario> {
  let esp = Setup::default;
  let tls = Setup::tls_only;
  match row {
    "hip_check_beside_esp" => vec![with_hip(scenario(row, 40, esp().fault(delay(7))), 15)],
    "hip_check_beside_tls" => vec![with_hip(scenario(row, 30, tls().fault(delay(7))), 15)],
    "rekey_beside_tls" => vec![scenario(row, 30, tls().config(rekey(15)).fault(delay(7)))],
    "rekey_beside_esp_with_a_slow_gateway" => vec![scenario(row, 15, esp().config(rekey(1)).fault(delay(3)))],
    "total_silence" => {
      let from = each_config(1, 3);
      vec![with_window(
        scenario(row, 30, esp().fault(loss(from, 1.0))),
        At::Config(1, secs(3)),
        None,
      )]
    }
    "outage_18_s" => {
      let outage = Fault::Outage {
        from: At::secs(10),
        until: At::secs(28),
      };
      vec![with_window(
        scenario(row, 40, esp().fault(outage)),
        At::secs(10),
        Some(At::secs(28)),
      )]
    }
    "outage_right_after_a_rekey" => {
      // A client connects 26 to 27 s after the start, by its clock. Linux
      // repeats the SYN about 5 and 7 s later: the outage ends between the two
      // for each of them.
      let until = At::Start(Duration::from_millis(32_500));
      let outage = Fault::Outage {
        from: At::secs(20),
        until,
      };
      vec![with_window(
        scenario(row, 50, esp().config(rekey(18)).fault(outage)),
        At::secs(20),
        Some(until),
      )]
    }
    "loss_25_percent" => vec![with_seeds(
      with_window(
        scenario(row, 45, esp().fault(loss(each_config(1, 3), 0.25))),
        At::Config(1, secs(3)),
        None,
      ),
      &LOSS_SEEDS,
    )],
    "loss_60_percent" => vec![
      with_seeds(
        with_window(
          scenario(row, 32, esp().fault(loss(each_config(1, 8), 0.6))),
          At::Config(1, secs(8)),
          None,
        ),
        &LOSS_SEEDS,
      ),
      with_seeds(
        with_window(
          scenario(
            "loss_60_percent_after_a_rekey",
            55,
            esp().config(rekey(18)).fault(loss(each_config(2, 6), 0.6)),
          ),
          At::Config(2, secs(6)),
          None,
        ),
        &LOSS_SEEDS,
      ),
    ],
    // With the 3 s of dead peer detection of the other rows, a silence of 2 to
    // 3 s makes a client that counts whole seconds send a probe or not by the
    // fraction of the second at which the run began. That moves every later
    // probe to another number, and seed 1 to the other verdict.
    "loss_90_percent" => vec![with_seeds(
      with_window(
        with_dpd(
          scenario(row, 55, esp().config(rekey(18)).fault(loss(each_config(2, 6), 0.9))),
          DPD,
        ),
        At::Config(2, secs(6)),
        None,
      ),
      &LOSS_SEEDS,
    )],
    "loss_95_percent" => vec![with_seeds(
      with_window(
        scenario(row, 38, esp().fault(loss(each_config(1, 8), 0.95))),
        At::Config(1, secs(8)),
        None,
      ),
      &LOSS_SEEDS,
    )],
    "loss_answered_with_an_unknown_spi" => {
      let fault = Fault::EspLoss {
        from: each_config(1, 8),
        rate: 0.9,
        bad_spi: Some(0xbad),
      };
      vec![with_seeds(
        with_window(scenario(row, 30, esp().fault(fault)), At::Config(1, secs(8)), None),
        &LOSS_SEEDS,
      )]
    }
    "one_way_traffic" => {
      let fault = Fault::DataUnanswered {
        from: At::Config(1, secs(9)),
      };
      vec![with_window(
        scenario(row, 40, esp().fault(fault)),
        At::Config(1, secs(9)),
        None,
      )]
    }
    "stray_packets_on_old_spis" => vec![with_window(
      scenario(
        row,
        30,
        esp().config(rekey(12)).fault(Fault::StraysOnOldSpi { every: 5 }),
      ),
      At::Config(2, Duration::ZERO),
      None,
    )],
    "upload_with_few_answers" => {
      let setup = esp()
        .fault(Fault::ProbesUnanswered {
          from: each_config(1, 3),
          first_answered: false,
        })
        .fault(Fault::DataAnsweredOneIn {
          from: each_config(1, 3),
          k: 4,
        });
      vec![with_window(scenario(row, 45, setup), At::Config(1, secs(3)), None)]
    }
    "probes_answered_only_while_esp_comes_up" => {
      let setup = esp()
        .config(rekey(12))
        .fault(Fault::ProbesUnanswered {
          from: At::Config(2, Duration::ZERO),
          first_answered: true,
        })
        .fault(Fault::DataAnsweredOneIn { from: At::START, k: 50 });
      vec![with_window(scenario(row, 40, setup), At::START, None)]
    }
    "hip_check_dropped" => vec![hip_check_on_later_connections(row, Answer::Drop)],
    "hip_check_redirected" => vec![hip_check_on_later_connections(
      row,
      Answer::Redirect(Location::ThisPort {
        host: "localhost".to_owned(),
        path: "/elsewhere".to_owned(),
      }),
    )],
    "hip_check_refused" => vec![hip_check_on_later_connections(row, Answer::Status(403))],
    "hip_report_needed" => vec![scenario(row, 20, esp().fault(Fault::HipReportNeeded))],
    "gateway_gone_after_the_first_connection" => vec![with_hip(
      scenario(row, 80, esp().fault(Fault::ListenerGoneAfterFirstConnection)),
      15,
    )],
    "silent_at_handshake" => vec![scenario(
      row,
      40,
      tls().fault(Fault::SilentHandshake {
        connections: Conns::All,
      }),
    )],
    "silent_at_getconfig" => vec![scenario(row, 40, tls().fault(Fault::silent_at(RequestKind::Getconfig)))],
    "silent_at_hip_check" => vec![scenario(row, 40, tls().fault(Fault::silent_at(RequestKind::HipCheck)))],
    "no_listener" => vec![scenario(row, 10, esp().fault(Fault::NoListener))],
    "full_backlog" => vec![scenario(row, 20, esp().fault(Fault::BacklogFull))],
    "udp_port_unreachable" => {
      let at = At::EspUp(secs(10));
      vec![with_window(
        scenario(row, 40, esp().fault(Fault::UdpClosed { at })),
        at,
        None,
      )]
    }
    "unanswered_logout" => vec![disconnect_at(
      scenario(row, 25, esp().fault(Fault::silent_at(RequestKind::Logout))),
      10,
    )],
    "pause_and_disconnect_at_each_stage" => {
      let stages = [
        (
          "handshake",
          Fault::SilentHandshake {
            connections: Conns::All,
          },
        ),
        ("getconfig", Fault::silent_at(RequestKind::Getconfig)),
        ("hip_check", Fault::silent_at(RequestKind::HipCheck)),
      ];
      let mut scenarios = Vec::new();
      for (stage, fault) in stages {
        scenarios.push(with_actions(
          scenario(&format!("pause_at_{stage}"), 10, tls().fault(fault.clone())),
          &[(2, ClientAction::Pause)],
        ));
        scenarios.push(disconnect_at(
          scenario(&format!("disconnect_at_{stage}"), 10, tls().fault(fault)),
          2,
        ));
      }
      scenarios.push(with_actions(
        scenario("pause_on_a_running_tunnel", 15, esp()),
        &[(5, ClientAction::Pause)],
      ));
      scenarios.push(disconnect_at(scenario("disconnect_on_a_running_tunnel", 15, esp()), 5));
      scenarios
    }
    "pause_on_esp" => {
      // From the quiet time on, so that the switch to TLS has a time_to_tls.
      let mut quiet = with_window(
        with_actions(scenario("pause_on_esp_quiet", 35, esp()), &[(20, ClientAction::Pause)]),
        At::secs(18),
        None,
      );
      quiet.device.quiet = vec![(secs(18), secs(21))];
      vec![
        with_actions(scenario(row, 35, esp()), &[(20, ClientAction::Pause)]),
        quiet,
      ]
    }
    "getconfig_redirected_to_another_host" => {
      let redirect = Fault::Answer {
        request: RequestKind::Getconfig,
        connections: Conns::All,
        opening_only: false,
        times: Some(1),
        answer: Answer::Redirect(Location::SecondListener {
          path: "/ssl-vpn/getconfig.esp".to_owned(),
        }),
      };
      vec![scenario(row, 20, esp().second_listener().fault(redirect))]
    }
    "outage_on_tls" => {
      let outage = Fault::Outage {
        from: At::secs(10),
        until: At::secs(28),
      };
      vec![with_window(
        scenario(row, 45, tls().fault(outage)),
        At::secs(10),
        Some(At::secs(28)),
      )]
    }
    "reconnect_budget_spent" => {
      let setup = tls().fault(tunnel_closed_at_10_s()).fault(Fault::ListenerRefuses {
        from: At::secs(10),
        until: None,
      });
      let mut scenario = with_window(scenario(row, 100, setup), At::secs(10), None);
      scenario.client.reconnect_timeout = 60;
      vec![scenario]
    }
    "refused_at_a_reconnect" => vec![scenario(
      row,
      30,
      tls().fault(tunnel_closed_at_10_s()).fault(Fault::on_later_connections(
        RequestKind::Getconfig,
        Answer::Error("Invalid authentication cookie".to_owned()),
        None,
      )),
    )],
    "bad_credentials_at_a_reconnect" => vec![one_try_answered(row, 512)],
    "unauthorized_at_a_reconnect" => vec![one_try_answered(row, 401)],
    "pause_during_the_reconnect_loop" => {
      let setup = tls().fault(tunnel_closed_at_10_s()).fault(Fault::ListenerRefuses {
        from: At::secs(10),
        until: Some(At::secs(14)),
      });
      vec![with_actions(scenario(row, 30, setup), &[(15, ClientAction::Pause)])]
    }
    "rekey_policy_gateway" => vec![with_rekey_policy(row, RekeyPolicy::Gateway)],
    "rekey_policy_lifetime" => vec![with_rekey_policy(row, RekeyPolicy::Lifetime)],
    "rekey_policy_interval" => vec![with_rekey_policy(row, RekeyPolicy::Interval(secs(12)))],
    "rekey_policy_off" => vec![with_rekey_policy(row, RekeyPolicy::Off)],
    // The gateway drops the keys 20 s after each configuration.
    "rekey_policy_on_loss" => {
      let dropped = Fault::EspIgnored {
        from: At::EachConfig {
          from: 1,
          after: secs(20),
        },
      };
      let mut scenario = with_rekey_policy(row, RekeyPolicy::OnLoss);
      scenario.gateway = scenario.gateway.fault(dropped);
      scenario.client.rekey_after_loss = Some(10);
      vec![with_window(
        scenario,
        At::Config(1, secs(20)),
        Some(At::Config(2, Duration::ZERO)),
      )]
    }
    "nlb_on_esp" => vec![
      scenario(row, 15, esp().config(split).nlb(Nlb::default())),
      scenario("nlb_on_esp_as_a_full_tunnel", 15, esp().nlb(Nlb::default())),
    ],
    "nlb_answer_lost_twice" => vec![scenario(row, 15, esp().nlb(Nlb::answers_from(Some(3))))],
    "nlb_without_an_answer" => vec![scenario(row, 20, esp().nlb(Nlb::answers_from(None)))],
    "nlb_on_tls" => vec![
      without_esp(scenario(row, 10, esp().nlb(Nlb::default()))),
      without_esp(scenario(
        "nlb_on_tls_with_a_longer_line",
        10,
        esp().nlb(Nlb::default().line(Some(Line::Long))),
      )),
    ],
    "nlb_on_tls_ipv6" => vec![without_esp(scenario(
      row,
      10,
      esp()
        .config(ConfigTemplate::dual_stack)
        .nlb(Nlb::default().line(Some(Line::Both))),
    ))],
    "nlb_rekey" => vec![scenario(row, 40, esp().config(rekey(15)).nlb(Nlb::default()))],
    "nlb_outage_18_s" => {
      let outage = Fault::Outage {
        from: At::secs(10),
        until: At::secs(28),
      };
      vec![with_window(
        scenario(row, 40, esp().nlb(Nlb::default()).fault(outage)),
        At::secs(10),
        Some(At::secs(28)),
      )]
    }
    "nlb_pause" => vec![with_actions(
      scenario(row, 35, esp().nlb(Nlb::default())),
      &[(20, ClientAction::Pause)],
    )],
    "nlb_110_line_without_elements" => {
      let nlb = Nlb {
        elements: Vec::new(),
        ..Nlb::default()
      };
      let setup = esp().nlb(nlb).fault(tunnel_closed_at_10_s());
      let mut scenario = without_esp(with_window(scenario(row, 60, setup), At::secs(10), None));
      scenario.client.reconnect_timeout = 20;
      vec![scenario]
    }
    "nlb_plain_start_tunnel" => vec![scenario(row, 15, esp().nlb(Nlb::answers_from(None).line(None)))],
    "nlb_incomplete" => {
      let nlb = Nlb {
        hs_key_bits: 128,
        ..Nlb::default()
      };
      vec![scenario(row, 15, esp().nlb(nlb))]
    }
    "nlb_first_address_repeated" => {
      let nlb = Nlb {
        repeats_the_first_address: true,
        ..Nlb::default()
      };
      vec![
        without_esp(scenario(row, 25, esp().nlb(nlb.clone()).fault(tunnel_closed_at_10_s()))),
        scenario(
          "nlb_first_address_repeated_at_a_rekey",
          30,
          esp().config(rekey(15)).nlb(nlb),
        ),
      ]
    }
    _ => proxies::scenarios(row).unwrap_or_else(|| panic!("no row {row}")),
  }
}

/// A gateway that gives both times, for a client that takes one of them.
fn with_rekey_policy(row: &str, policy: RekeyPolicy) -> Scenario {
  let setup = Setup::default().config(|config| ConfigTemplate {
    timeout: Some("75".to_owned()),
    lifetime: Some("85".to_owned()),
    ..config
  });
  let mut scenario = with_hip(scenario(row, 55, setup), 20);
  scenario.client.rekey = policy;
  if policy != RekeyPolicy::Gateway {
    scenario.client.rekey_floor = Some(10);
  }
  scenario
}

/// The tunnel closes at 10 s, and the first getconfig after that gets
/// `status`.
fn one_try_answered(row: &str, status: u16) -> Scenario {
  let refusal = Fault::on_later_connections(RequestKind::Getconfig, Answer::Status(status), Some(1));
  let setup = Setup::tls_only().fault(tunnel_closed_at_10_s()).fault(refusal);
  scenario(row, 40, setup)
}

/// The HIP check opens connections after the first, which `answer` meets;
/// long enough to see the retry 60 s after a failed check.
fn hip_check_on_later_connections(row: &str, answer: Answer) -> Scenario {
  with_hip(
    scenario(
      row,
      90,
      Setup::default().fault(Fault::hip_check_on_later_connections(answer)),
    ),
    15,
  )
}

#[cfg(test)]
mod tests {
  use super::*;
  use crate::proxy::ProxyFault;

  fn rows() -> impl Iterator<Item = &'static str> {
    ROWS.iter().chain(ENGINE_ROWS).chain(PROXY_ROWS).copied()
  }

  #[test]
  fn every_row_has_scenarios_with_seeds() {
    for row in rows() {
      let scenarios = scenarios(row);
      assert!(!scenarios.is_empty(), "{row}");
      for scenario in scenarios {
        assert!(!scenario.seeds.is_empty(), "{}", scenario.name);
        let shortest = if scenario.proxy.is_some() { 3 } else { 10 };
        assert!(scenario.duration >= secs(shortest), "{}", scenario.name);
      }
    }
  }

  /// Whether the scenario loses pings by design: the gateway drops some, or
  /// leaves them unanswered, or takes no connection again, or the proxy is
  /// gone, or the client disconnects.
  fn loses_pings(scenario: &Scenario) -> bool {
    let fault = scenario.gateway.faults.iter().any(|fault| {
      matches!(
        fault,
        Fault::Outage { .. }
          | Fault::EspLoss { .. }
          | Fault::DataAnsweredOneIn { .. }
          | Fault::DataUnanswered { .. }
          | Fault::StraysOnOldSpi { .. }
          | Fault::EspIgnored { .. }
          | Fault::UdpClosed { .. }
          | Fault::TunnelNotRead { .. }
          | Fault::ListenerRefuses { until: None, .. }
      )
    });
    let mut proxy = scenario.proxy.iter().flat_map(|proxy| &proxy.faults);
    let gone = proxy.any(|fault| matches!(fault, ProxyFault::Gone { .. }));
    let action = scenario
      .actions
      .iter()
      .any(|(_, action)| *action == ClientAction::Disconnect);
    fault || gone || action
  }

  /// Design §8.6 holds the engine to no loss outside the fault windows.
  #[test]
  fn every_scenario_that_loses_pings_has_a_fault_window() {
    for scenario in rows().flat_map(scenarios) {
      if loses_pings(&scenario) {
        assert!(scenario.window.is_some(), "{}", scenario.name);
      }
    }
  }

  #[test]
  fn the_proxy_rows_and_no_others_have_a_proxy() {
    for row in rows() {
      for scenario in scenarios(row) {
        let has_one = scenario.proxy.is_some();
        assert_eq!(has_one, PROXY_ROWS.contains(&row), "{}", scenario.name);
      }
    }
  }

  #[test]
  fn the_rows_of_both_engines_have_no_policy_but_gateway() {
    let policies = |rows: &[&str]| -> Vec<bool> {
      let scenarios = rows.iter().flat_map(|row| scenarios(row));
      let gateway = scenarios.map(|scenario| scenario.client.rekey == RekeyPolicy::Gateway);
      gateway.collect()
    };
    assert!(policies(ROWS).into_iter().all(|gateway| gateway));
    assert!(!policies(ENGINE_ROWS).into_iter().any(|gateway| gateway));
  }

  #[test]
  fn scenario_names_are_unique() {
    let mut names: Vec<String> = rows().flat_map(scenarios).map(|s| s.name).collect();
    let count = names.len();
    names.sort();
    names.dedup();
    assert_eq!(names.len(), count);
  }
}
