//! The choice of the way to the gateway outside the tunnel.

#![deny(
  clippy::unwrap_used,
  clippy::expect_used,
  clippy::panic,
  clippy::indexing_slicing,
  clippy::arithmetic_side_effects
)]

use std::{cmp::Reverse, net::IpAddr};

use ipnet::IpNet;

/// What the system knows a route by.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Route {
  pub to: IpNet,
  /// All zeros for a network on the interface itself.
  pub via: IpAddr,
  /// The LUID, since an index can change.
  pub interface: u64,
}

/// A route of the system with what decides between routes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Row {
  pub route: Route,
  pub metric: u32,
  /// Of the interface, for the family of the route.
  pub interface_metric: u32,
  /// Whether the interface is connected, for that family.
  pub connected: bool,
  /// `Loopback` of the row: the address is one of this machine. The network
  /// 127.0.0.0/8 does not have it.
  pub loopback: bool,
}

/// The route that keeps `gateway` outside the tunnel: the way that the system
/// takes without the interface `tunnel`. `ours` are the routes that we made on
/// other interfaces, which say nothing about the network of now. When the result
/// is one of them, there is nothing to do. None without a way, or when the
/// gateway is this machine.
pub fn pin(rows: &[Row], gateway: IpNet, tunnel: u64, ours: &[Route]) -> Option<Route> {
  let best = rows
    .iter()
    .filter(|row| row.connected && row.route.interface != tunnel)
    .filter(|row| row.route.to.contains(&gateway) && !ours.contains(&row.route))
    .min_by_key(|row| {
      let metric = u64::from(row.metric).saturating_add(row.interface_metric.into());
      (Reverse(row.route.to.prefix_len()), metric)
    })?;
  (!best.loopback).then_some(Route {
    to: gateway,
    ..best.route
  })
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
  use super::*;

  const TUNNEL: u64 = 9;
  const CABLE: u64 = 1;
  const WIFI: u64 = 2;

  fn route(to: &str, via: &str, interface: u64) -> Route {
    Route {
      to: to.parse().unwrap(),
      via: via.parse().unwrap(),
      interface,
    }
  }

  fn row(to: &str, via: &str, interface: u64, metrics: (u32, u32)) -> Row {
    Row {
      route: route(to, via, interface),
      metric: metrics.0,
      interface_metric: metrics.1,
      connected: true,
      loopback: false,
    }
  }

  fn chosen(rows: &[Row], ours: &[Route]) -> Option<Route> {
    pin(rows, "192.0.2.10/32".parse().unwrap(), TUNNEL, ours)
  }

  #[test]
  fn the_lowest_sum_of_the_metrics_decides_between_equal_prefixes() {
    let rows = [
      row("0.0.0.0/0", "10.1.0.1", CABLE, (30, 25)),
      row("0.0.0.0/0", "10.2.0.1", WIFI, (0, 50)),
      row("::/0", "fe80::1", CABLE, (0, 0)),
    ];
    assert_eq!(chosen(&rows, &[]), Some(route("192.0.2.10/32", "10.2.0.1", WIFI)));
    let largest = [
      row("0.0.0.0/0", "10.1.0.1", CABLE, (u32::MAX, u32::MAX)),
      row("0.0.0.0/0", "10.2.0.1", WIFI, (u32::MAX, 0)),
    ];
    assert_eq!(chosen(&largest, &[]), Some(route("192.0.2.10/32", "10.2.0.1", WIFI)));
  }

  #[test]
  fn a_longer_prefix_goes_before_any_metric() {
    let rows = [
      row("0.0.0.0/0", "10.1.0.1", CABLE, (0, 0)),
      row("192.0.0.0/16", "10.2.0.1", WIFI, (500, 50)),
      row("192.0.2.0/24", "0.0.0.0", WIFI, (900, 50)),
      row("192.0.3.0/24", "10.1.0.9", CABLE, (0, 0)),
    ];
    let on_link = route("192.0.2.10/32", "0.0.0.0", WIFI);
    assert_eq!(chosen(&rows, &[]), Some(on_link));
  }

  #[test]
  fn the_tunnel_and_an_interface_without_a_connection_are_no_way() {
    let mut rows = [
      row("0.0.0.0/0", "0.0.0.0", TUNNEL, (0, 0)),
      row("192.0.2.0/24", "0.0.0.0", TUNNEL, (0, 0)),
      row("0.0.0.0/0", "10.1.0.1", CABLE, (0, 25)),
      row("0.0.0.0/0", "10.2.0.1", WIFI, (0, 50)),
    ];
    rows[2].connected = false;
    assert_eq!(chosen(&rows, &[]), Some(route("192.0.2.10/32", "10.2.0.1", WIFI)));
    assert_eq!(chosen(&rows[..3], &[]), None);
    assert_eq!(chosen(&[], &[]), None);
  }

  #[test]
  fn our_own_routes_do_not_hide_a_network_that_changed() {
    let pinned = route("192.0.2.10/32", "10.1.0.1", CABLE);
    let excluded = route("192.0.2.0/24", "10.1.0.1", CABLE);
    let ours = [pinned, excluded];
    let ours_in_the_table = ours.map(|route| Row {
      route,
      ..row("0.0.0.0/0", "0.0.0.0", CABLE, (0, 25))
    });
    let with = |rows: &[Row]| chosen(&[&ours_in_the_table, rows].concat(), &ours);

    let same = row("0.0.0.0/0", "10.1.0.1", CABLE, (0, 25));
    assert_eq!(with(&[same]), Some(pinned), "nothing to do");
    let other_network = row("0.0.0.0/0", "10.3.0.1", CABLE, (0, 25));
    assert_eq!(
      with(&[other_network]),
      Some(route("192.0.2.10/32", "10.3.0.1", CABLE)),
      "the same adapter"
    );
    let other_adapter = row("0.0.0.0/0", "10.2.0.1", WIFI, (0, 50));
    assert_eq!(with(&[other_adapter]), Some(route("192.0.2.10/32", "10.2.0.1", WIFI)));
    assert_eq!(with(&[]), None);
  }

  #[test]
  fn a_host_route_of_another_program_is_the_way() {
    let rows = [
      row("0.0.0.0/0", "10.1.0.1", CABLE, (0, 25)),
      row("192.0.2.10/32", "10.2.0.1", WIFI, (0, 50)),
    ];
    assert_eq!(chosen(&rows, &[]), Some(rows[1].route));
  }

  #[test]
  fn an_address_of_this_machine_gets_no_route() {
    let mut rows = [
      row("0.0.0.0/0", "192.0.2.1", CABLE, (0, 25)),
      row("192.0.2.0/24", "0.0.0.0", CABLE, (256, 25)),
      row("192.0.2.10/32", "0.0.0.0", CABLE, (256, 25)),
    ];
    rows[2].loopback = true;
    assert_eq!(chosen(&rows, &[]), None);
  }

  #[test]
  fn ipv6_goes_over_a_link_local_next_hop() {
    let rows = [
      row("0.0.0.0/0", "10.1.0.1", CABLE, (0, 0)),
      row("::/0", "fe80::1", WIFI, (0, 50)),
    ];
    let gateway = "2001:db8::10/128".parse().unwrap();
    assert_eq!(
      pin(&rows, gateway, TUNNEL, &[]),
      Some(route("2001:db8::10/128", "fe80::1", WIFI))
    );
  }
}
