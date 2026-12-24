//! The choice of the way to the gateway, and to other networks, outside the
//! tunnel.

#![deny(
  clippy::unwrap_used,
  clippy::expect_used,
  clippy::panic,
  clippy::indexing_slicing,
  clippy::arithmetic_side_effects
)]

use std::{cmp::Reverse, collections::BTreeSet, net::IpAddr};

use ipnet::IpNet;

/// The metric of the routes that we make outside the tunnel, to know them by.
/// Nobody picks this number by chance. It only decides between routes to the same
/// network.
pub const OURS: u32 = 4750;

/// What the system knows a route by.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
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
  /// `Loopback` of the row. An address of this machine has it, and the network
  /// 127.0.0.0/8 does not. The defaults of Windows for a new route set it, so one
  /// that a program made may have it too, wherever it leads (not tested).
  pub loopback: bool,
}

impl Row {
  /// Whether it is the row of an address of this machine.
  fn is_here(&self) -> bool {
    let Route { to, via, .. } = self.route;
    self.loopback && to.prefix_len() == to.max_prefix_len() && via.is_unspecified()
  }

  pub fn is_ours(&self) -> bool {
    self.metric == OURS
  }
}

/// Where a network is outside the tunnel.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Way {
  /// No route leads there.
  None,
  /// It is this machine, which needs no route.
  Here,
  /// `route` keeps it outside the tunnel. With `present` it is in the table,
  /// whoever made it, and there is nothing to do.
  Over { route: Route, present: bool },
}

/// The routing table without the tunnel.
pub struct Table {
  /// What the network of now gave.
  rows: Vec<Row>,
  present: BTreeSet<Route>,
}

impl Table {
  /// `ours` are the routes that we made on other interfaces than `tunnel`. They
  /// say nothing about the network of now, unless somebody else has made the same
  /// one since. One of them can be gone from `rows`: Windows drops the routes of an
  /// adapter that goes down.
  pub fn new(mut rows: Vec<Row>, tunnel: u64, ours: &BTreeSet<Route>) -> Table {
    let present = rows.iter().map(|row| row.route).collect();
    let is_ours = |row: &Row| row.is_ours() && ours.contains(&row.route);
    rows.retain(|row| row.connected && row.route.interface != tunnel && !is_ours(row));
    Table { rows, present }
  }

  /// The way that the system takes to `to` without the tunnel.
  pub fn way(&self, to: IpNet) -> Way {
    let matching = self.rows.iter().filter(|row| row.route.to.contains(&to));
    let best = matching.min_by_key(|row| {
      let metric = u64::from(row.metric).saturating_add(row.interface_metric.into());
      (Reverse(row.route.to.prefix_len()), metric)
    });
    match best {
      None => Way::None,
      Some(best) if best.is_here() => Way::Here,
      Some(best) => {
        let route = Route { to, ..best.route };
        let present = self.present.contains(&route);
        Way::Over { route, present }
      }
    }
  }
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

  fn chosen(rows: &[Row], ours: &[Route]) -> Way {
    let ours = ours.iter().copied().collect();
    Table::new(rows.to_vec(), TUNNEL, &ours).way("192.0.2.10/32".parse().unwrap())
  }

  /// A route that is not there yet.
  fn new(to: &str, via: &str, interface: u64) -> Way {
    Way::Over {
      route: route(to, via, interface),
      present: false,
    }
  }

  #[test]
  fn the_lowest_sum_of_the_metrics_decides_between_equal_prefixes() {
    let rows = [
      row("0.0.0.0/0", "10.1.0.1", CABLE, (30, 25)),
      row("0.0.0.0/0", "10.2.0.1", WIFI, (0, 50)),
      row("::/0", "fe80::1", CABLE, (0, 0)),
    ];
    assert_eq!(chosen(&rows, &[]), new("192.0.2.10/32", "10.2.0.1", WIFI));
    let largest = [
      row("0.0.0.0/0", "10.1.0.1", CABLE, (u32::MAX, u32::MAX)),
      row("0.0.0.0/0", "10.2.0.1", WIFI, (u32::MAX, 0)),
    ];
    assert_eq!(chosen(&largest, &[]), new("192.0.2.10/32", "10.2.0.1", WIFI));
  }

  #[test]
  fn a_longer_prefix_goes_before_any_metric() {
    let rows = [
      row("0.0.0.0/0", "10.1.0.1", CABLE, (0, 0)),
      row("192.0.0.0/16", "10.2.0.1", WIFI, (500, 50)),
      row("192.0.2.0/24", "0.0.0.0", WIFI, (900, 50)),
      row("192.0.3.0/24", "10.1.0.9", CABLE, (0, 0)),
    ];
    assert_eq!(chosen(&rows, &[]), new("192.0.2.10/32", "0.0.0.0", WIFI), "on the link");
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
    assert_eq!(chosen(&rows, &[]), new("192.0.2.10/32", "10.2.0.1", WIFI));
    assert_eq!(chosen(&rows[..3], &[]), Way::None);
    assert_eq!(chosen(&[], &[]), Way::None);
  }

  #[test]
  fn our_own_routes_do_not_hide_a_network_that_changed() {
    let pinned = route("192.0.2.10/32", "10.1.0.1", CABLE);
    let excluded = route("192.0.2.0/24", "10.1.0.1", CABLE);
    let ours = [pinned, excluded];
    let ours_in_the_table = ours.map(|route| Row {
      route,
      ..row("0.0.0.0/0", "0.0.0.0", CABLE, (OURS, 25))
    });
    let with = |rows: &[Row]| chosen(&[&ours_in_the_table, rows].concat(), &ours);

    let same = row("0.0.0.0/0", "10.1.0.1", CABLE, (0, 25));
    let there = |present| Way::Over { route: pinned, present };
    assert_eq!(with(&[same]), there(true), "nothing to do");
    assert_eq!(chosen(&[same], &ours), there(false), "ours is gone from the table");
    let other_network = row("0.0.0.0/0", "10.3.0.1", CABLE, (0, 25));
    assert_eq!(
      with(&[other_network]),
      new("192.0.2.10/32", "10.3.0.1", CABLE),
      "the same adapter"
    );
    let other_adapter = row("0.0.0.0/0", "10.2.0.1", WIFI, (0, 50));
    assert_eq!(with(&[other_adapter]), new("192.0.2.10/32", "10.2.0.1", WIFI));
    assert_eq!(with(&[]), Way::None);

    // Somebody else made the same one, when ours was gone.
    let theirs = Row {
      metric: 0,
      ..ours_in_the_table[0]
    };
    assert_eq!(chosen(&[theirs, other_network], &ours), there(true));
    // And one that only looks like ours is not in the journal.
    assert_eq!(chosen(&ours_in_the_table, &[]), there(true));
  }

  #[test]
  fn a_host_route_of_another_program_is_the_way() {
    let rows = [
      row("0.0.0.0/0", "10.1.0.1", CABLE, (0, 25)),
      row("192.0.2.10/32", "10.2.0.1", WIFI, (0, 50)),
    ];
    let route = rows[1].route;
    assert_eq!(chosen(&rows, &[]), Way::Over { route, present: true });
  }

  #[test]
  fn an_address_of_this_machine_gets_no_route() {
    let mut rows = [
      row("0.0.0.0/0", "192.0.2.1", CABLE, (0, 25)),
      row("192.0.2.0/24", "0.0.0.0", CABLE, (256, 25)),
      row("192.0.2.10/32", "0.0.0.0", CABLE, (256, 25)),
    ];
    rows[2].loopback = true;
    assert_eq!(chosen(&rows, &[]), Way::Here);

    // The flag alone does not say so.
    for (to, via) in [
      ("0.0.0.0/0", "10.1.0.1"),
      ("192.0.2.0/24", "0.0.0.0"),
      ("192.0.2.10/32", "10.1.0.1"),
    ] {
      let mut theirs = row(to, via, CABLE, (0, 25));
      theirs.loopback = true;
      let route = route("192.0.2.10/32", via, CABLE);
      let present = theirs.route == route;
      assert_eq!(chosen(&[theirs], &[]), Way::Over { route, present }, "{to}");
    }
  }

  #[test]
  fn ipv6_goes_over_a_link_local_next_hop() {
    let rows = vec![
      row("0.0.0.0/0", "10.1.0.1", CABLE, (0, 0)),
      row("::/0", "fe80::1", WIFI, (0, 50)),
    ];
    let way = Table::new(rows, TUNNEL, &BTreeSet::new()).way("2001:db8::10/128".parse().unwrap());
    assert_eq!(way, new("2001:db8::10/128", "fe80::1", WIFI));
  }
}
