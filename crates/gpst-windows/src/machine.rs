//! Sets up the network of the machine for a tunnel, and takes it back.
//!
//! The MTU, the address and the routes of the tunnel lie on its own adapter and
//! go with it. The routes that keep the gateway and the exclusions outside the
//! tunnel lie on the adapters of the network and stay when the process dies, and
//! a release build dies at any panic. So the [`Journal`] names each of those
//! before it is made, and [`Machine::start`] takes back what an earlier process
//! left:
//!
//! | The process is killed | What stays | What the next start does |
//! |---|---|---|
//! | before a line of the journal is whole | nothing: no route of it was made | drops the line |
//! | when the lines are there, or some of their routes too | those routes | deletes them, and passes over the ones that are not there |
//! | when the adapter has its address or routes, or the tunnel is up | the routes outside the tunnel. They lead where the traffic goes without a tunnel, but a machine that moves to another network does not reach the gateway and the exclusions until they are gone | deletes them |
//! | when a reconnect puts new routes in the place of old ones | some of both | deletes both, as both are in the journal |
//! | when `Disconnect` deletes them | the rest of them | deletes the rest: the journal is emptied last |
//! | with a restart of the machine | nothing, since Windows does not keep such routes (not tested) | finds nothing to delete, unless somebody else made the same route since |
//!
//! A route that is there already is not made, and does not come into the journal.
//! But a line of the journal only says that we made such a route once, and the
//! table does not say who made the one that is there now. So `Disconnect` and the
//! next start also delete the route of somebody else that has the same network,
//! next hop and interface as ours, when ours went before it: with a restart of the
//! machine, or with an adapter that went down. The next start does so too when we
//! were killed just after somebody else had made it a moment before us.
//!
//! The age that Windows gives for a route could tell most of these apart. It is
//! not used, since it is not known how it counts over a sleep. A route of ours that
//! is taken for that of somebody else would stay, and be in the way on another
//! network.
//!
//! The log and a `NotStarted` never name an address, a network or a domain of the
//! tunnel, since the configuration of the gateway stays out of the log. Only the
//! refusal of a run for tests does.

#![deny(
  clippy::unwrap_used,
  clippy::expect_used,
  clippy::panic,
  clippy::indexing_slicing,
  clippy::arithmetic_side_effects
)]

use std::{
  collections::{BTreeMap, BTreeSet},
  io,
  net::{IpAddr, Ipv4Addr, Ipv6Addr},
  path::Path,
  sync::{Mutex, MutexGuard, PoisonError},
};

use gpst_core::core::{ScriptReason, ScriptStatus};
use ipnet::{IpNet, Ipv4Net};
use log::{Level, info, log, warn};

use crate::{
  journal::Journal,
  plan::Plan,
  route::{Route, Row, Table, Way},
};

/// All calls that read or change the network of the machine. A fake takes their
/// place in tests.
pub(crate) trait System: Send + Sync {
  /// The LUID of the interface with this name.
  fn interface(&self, name: &str) -> io::Result<u64>;
  /// The routing table.
  fn rows(&self) -> io::Result<Vec<Row>>;
  /// `metric` is None for the one that the system chooses.
  fn set_interface(&self, interface: u64, v6: bool, mtu: u32, metric: Option<u32>) -> io::Result<()>;
  /// Returns once the address can be used.
  fn add_address(&self, interface: u64, address: IpAddr) -> io::Result<()>;
  fn delete_address(&self, interface: u64, address: IpAddr) -> io::Result<()>;
  /// False when there is such a route already.
  fn add_route(&self, route: &Route) -> io::Result<bool>;
  /// Deletes the route that has exactly this network, next hop and interface.
  /// False when there is none.
  fn delete_route(&self, route: &Route) -> io::Result<bool>;
}

/// How much of the machine a [`Machine`] may change. It is a part of its type
/// and has no default, so that no test and no example gets all of it by accident.
pub trait Reach: Send + Sync {
  /// What `plan` asks for that is not allowed.
  fn refused(&self, plan: &Plan) -> Vec<String>;
  /// Whether the adapter with this name may become the one of the tunnel.
  fn allows_tunnel(&self, adapter: &str) -> bool;
  /// Whether `route`, which is not one of the tunnel, may be made or deleted.
  fn allows(&self, route: &Route) -> bool;
}

/// Everything that a gateway asks for: the default route, the DNS settings and
/// the routes of any adapter. Only for the service.
pub struct WholeMachine;

impl Reach for WholeMachine {
  fn refused(&self, _plan: &Plan) -> Vec<String> {
    Vec::new()
  }

  fn allows_tunnel(&self, _adapter: &str) -> bool {
    true
  }

  fn allows(&self, _route: &Route) -> bool {
    true
  }
}

/// Only 198.18.0.0/15, which is set apart for tests of networks (RFC 2544), and
/// only on the adapter named [`TUNNEL`](Self::TUNNEL). Anything else is refused
/// before the first call.
pub struct TestNetwork {
  /// The LUIDs of the adapters of the test that stand for a network card. No
  /// route outside the tunnel lies on any other.
  pub cards: Vec<u64>,
}

impl TestNetwork {
  pub const RANGE: IpNet = IpNet::V4(Ipv4Net::new_assert(Ipv4Addr::new(198, 18, 0, 0), 15));
  /// The adapter of the tunnel in a test. Its MTU and more of it changes, which
  /// nothing puts back, so it is never one that a caller chooses.
  pub const TUNNEL: &str = "GP Client Test";
}

impl Reach for TestNetwork {
  fn refused(&self, plan: &Plan) -> Vec<String> {
    plan.outside(Self::RANGE)
  }

  fn allows_tunnel(&self, adapter: &str) -> bool {
    adapter == Self::TUNNEL
  }

  fn allows(&self, route: &Route) -> bool {
    Self::RANGE.contains(&route.to) && self.cards.contains(&route.interface)
  }
}

/// The network of this machine, for one tunnel at a time. It lives as long as the
/// process. Dropping it takes nothing back, as when the process is killed.
pub struct Machine<R> {
  reach: R,
  system: Box<dyn System>,
  state: Mutex<State>,
}

struct State {
  journal: Journal,
  tunnel: Option<Tunnel>,
}

/// A tunnel that is up, or on its way.
struct Tunnel {
  adapter: String,
  interface: u64,
  gateway: Option<IpNet>,
  exclusions: Vec<IpNet>,
  /// What we set on its adapter.
  addresses: Vec<IpAddr>,
  routes: Vec<Route>,
}

/// Logs `texts` behind `what`, one line for all that are the same: a gateway can
/// name very many routes.
fn log_each(level: Level, what: &str, texts: &[String]) {
  let mut times = BTreeMap::new();
  for text in texts {
    let count = times.entry(text).or_insert(0_usize);
    *count = count.saturating_add(1);
  }
  for (text, count) in times {
    log!(target: "gpst", level, "{what}: {text} ({count})");
  }
}

fn places<'a>(routes: impl IntoIterator<Item = &'a Route>) -> Vec<String> {
  let places = routes
    .into_iter()
    .map(|route| format!("a route on interface {}", route.interface));
  places.collect()
}

fn family(v6: bool) -> &'static str {
  if v6 { "IPv6" } else { "IPv4" }
}

/// The routes to make for `networks` to stay outside the tunnel, and `what` they
/// are for each that has no way there.
fn missing(table: &Table, what: &str, networks: impl IntoIterator<Item = IpNet>) -> (BTreeSet<Route>, Vec<String>) {
  let (mut routes, mut failed) = (BTreeSet::new(), Vec::new());
  for network in networks {
    match table.way(network) {
      Way::None => failed.push(format!("{what} has no way outside the tunnel")),
      Way::Here | Way::Over { present: true, .. } => {}
      Way::Over { route, present: false } => {
        routes.insert(route);
      }
    }
  }
  (routes, failed)
}

/// Both, for the gateway and the exclusions.
fn outside(table: &Table, gateway: Option<IpNet>, exclusions: &[IpNet]) -> [(BTreeSet<Route>, Vec<String>); 2] {
  let (pin, no_pin) = missing(table, "the gateway", gateway);
  let (mut others, no_way) = missing(table, "an exclusion", exclusions.iter().copied());
  others.retain(|route| !pin.contains(route));
  [(pin, no_pin), (others, no_way)]
}

impl<R: Reach> Machine<R> {
  /// Takes the network of Windows in hand, and takes back what an earlier process
  /// left. `folder` holds the journal: always the same one, that exists and that
  /// only administrators can write, as the routes in it are deleted. Only one
  /// process at a time can use it.
  #[cfg(windows)]
  pub fn start(folder: &Path, reach: R) -> io::Result<Machine<R>> {
    Machine::with(Box::new(crate::net::IpHelper), folder, reach)
  }

  fn with(system: Box<dyn System>, folder: &Path, reach: R) -> io::Result<Machine<R>> {
    let journal = Journal::open(folder)?;
    let left = journal.routes().len();
    if left > 0 {
      info!(target: "gpst", "Taking back what an earlier run left: {left} routes");
    }
    let machine = Machine {
      reach,
      system,
      state: Mutex::new(State { journal, tunnel: None }),
    };
    machine.take_back();
    Ok(machine)
  }

  /// Does what the vpnc-script does for `reason` with the environment `env`.
  ///
  /// `NotStarted` means that no tunnel works, or that it would look fine with its
  /// traffic beside it. After one at `Connect` a `Disconnect` takes back what was
  /// done. `Exited(1)` means that a part failed, which the log names, and that
  /// the rest is done.
  pub fn run(&self, reason: ScriptReason, env: &[(String, Option<String>)]) -> ScriptStatus {
    let done = match reason {
      // Before there is an adapter. Nothing is left behind.
      ScriptReason::PreInit => self.plan(env).map(|_| true),
      ScriptReason::Connect => self.connect(env),
      ScriptReason::AttemptReconnect => Ok(self.repair()),
      ScriptReason::Reconnect => Ok(true),
      ScriptReason::Disconnect => Ok(self.take_back()),
    };
    match done {
      Ok(true) => ScriptStatus::Exited(0),
      Ok(false) => ScriptStatus::Exited(1),
      Err(why) => ScriptStatus::NotStarted(why),
    }
  }

  fn state(&self) -> MutexGuard<'_, State> {
    self.state.lock().unwrap_or_else(PoisonError::into_inner)
  }

  /// The plan for `env`, when all of it is allowed. Makes no call.
  fn plan(&self, env: &[(String, Option<String>)]) -> Result<Plan, String> {
    let plan = Plan::read(env)?;
    let refused = self.reach.refused(&plan);
    match refused.first() {
      None => Ok(plan),
      Some(first) => Err(format!(
        "this run is not allowed to set {first} ({} refused)",
        refused.len()
      )),
    }
  }

  /// False when a part failed.
  fn connect(&self, env: &[(String, Option<String>)]) -> Result<bool, String> {
    let mut plan = self.plan(env)?;
    let adapter = env.iter().find(|(name, _)| name == "TUNDEV");
    let adapter = adapter.and_then(|(_, value)| value.as_deref());
    let adapter = adapter.ok_or("the tunnel has no adapter")?;
    if !self.reach.allows_tunnel(adapter) {
      return Err(format!("this run is not allowed to set up the adapter {adapter}"));
    }
    let mut state = self.state();
    // There is something only when the end of an earlier tunnel failed.
    self.undo(&mut state);

    let interface = self.system.interface(adapter);
    let interface = interface.map_err(|error| format!("the adapter {adapter}: {error}"))?;
    let rows = self
      .system
      .rows()
      .map_err(|error| format!("the routing table: {error}"))?;
    // All ways come from the table as it is before the first change.
    let table = Table::new(rows, interface, state.journal.routes());
    let [(pin, no_pin), (exclusions, _)] = outside(&table, plan.pinned(), &plan.exclusions);
    let refused = pin.iter().chain(&exclusions).filter(|route| !self.reach.allows(route));
    if let Some(first) = places(refused).first() {
      return Err(format!("this run is not allowed to make {first}"));
    }

    let State { journal, tunnel } = &mut *state;
    let tunnel = tunnel.insert(Tunnel {
      adapter: adapter.to_owned(),
      interface,
      gateway: plan.pinned(),
      exclusions: Vec::new(),
      addresses: Vec::new(),
      routes: Vec::new(),
    });
    let (pinned, mut failed) = self.make(journal, &pin);
    failed.extend(no_pin);
    if plan.takes_gateway()
      && let Some(why) = failed.first()
    {
      return Err(format!("the tunnel would take the connection that carries it: {why}"));
    }

    for address in plan.addresses.clone() {
      let v6 = address.is_ipv6();
      let default = if v6 { plan.default_v6 } else { plan.default_v4 };
      // The lowest there is, to go before the default route of any other adapter.
      let set = self.system.set_interface(interface, v6, plan.mtu, default.then_some(0));
      let set = set.map_err(|error| format!("the MTU of {}: {error}", family(v6)));
      let set = set.and_then(|()| {
        let added = self.system.add_address(interface, address);
        added.map_err(|error| format!("the address of {}: {error}", family(v6)))
      });
      match set {
        Ok(()) => tunnel.addresses.push(address),
        // IPv4 is there: its address comes first.
        Err(why) if v6 && plan.addresses.len() > 1 => {
          plan.without_ipv6();
          failed.push(format!("IPv6 stays beside the tunnel, {why}"));
        }
        Err(why) => return Err(why),
      }
    }

    // Again, as IPv6 can be out of the plan by now, with its exclusions.
    let [_, (exclusions, no_way)] = outside(&table, plan.pinned(), &plan.exclusions);
    tunnel.exclusions.clone_from(&plan.exclusions);
    failed.extend(no_way);
    failed.extend(self.make(journal, &exclusions).1);

    let families = plan.addresses.len();
    for to in plan.into_tunnel() {
      let via = if to.addr().is_ipv4() {
        Ipv4Addr::UNSPECIFIED.into()
      } else {
        Ipv6Addr::UNSPECIFIED.into()
      };
      let route = Route { to, via, interface };
      match self.system.add_route(&route) {
        Ok(true) => tunnel.routes.push(route),
        // The system made it with the address, or the gateway named it twice.
        Ok(false) => {}
        Err(error) if to.prefix_len() == 0 && (to.addr().is_ipv4() || families == 1) => {
          let family = family(to.addr().is_ipv6());
          return Err(format!("the default route of {family} into the tunnel: {error}"));
        }
        Err(error) => failed.push(format!("a route into the tunnel: {error}")),
      }
    }

    // The DNS settings of `dns.rs` come here, as the last. `undo` takes them back
    // as the first.
    if !plan.servers.is_empty() {
      warn!(
        target: "gpst",
        "The DNS servers of the gateway ({}) are not set: this version cannot do that on Windows",
        plan.servers.len()
      );
    }

    log_each(Level::Info, "The gateway stays outside the tunnel", &places(&pinned));
    info!(
      target: "gpst",
      "The network of the tunnel is set: MTU {}, {} routes into it, {} exclusions",
      plan.mtu,
      tunnel.routes.len(),
      plan.exclusions.len()
    );
    log_each(Level::Warn, "Left out of the network of the tunnel", &plan.left_out);
    log_each(Level::Error, "Failed to set a part of the network", &failed);
    Ok(failed.is_empty())
  }

  /// Gives the gateway and the exclusions the way that the network of now has for
  /// them, without the tunnel. When that did not change, nothing is done. The
  /// service calls it too, when the machine wakes up.
  pub fn repair(&self) -> bool {
    let mut state = self.state();
    let State { journal, tunnel } = &mut *state;
    let Some(tunnel) = tunnel else {
      return true;
    };
    let rows = match self.system.rows() {
      Ok(rows) => rows,
      Err(error) => {
        log_each(Level::Error, "Failed to read the routing table", &[error.to_string()]);
        return false;
      }
    };
    let table = Table::new(rows, tunnel.interface, journal.routes());
    let [(pin, no_pin), (exclusions, no_way)] = outside(&table, tunnel.gateway, &tunnel.exclusions);
    let all = pin.into_iter().chain(exclusions);
    let (new, refused): (BTreeSet<Route>, BTreeSet<Route>) = all.partition(|route| self.reach.allows(route));
    let mut failed = [no_pin, no_way].concat();
    failed.extend(
      places(&refused)
        .iter()
        .map(|route| format!("this run is not allowed to make {route}")),
    );
    let (made, not_made) = self.make(journal, &new);
    failed.extend(not_made);
    // The old ones go last, and only when the way in their place is there, so that
    // there is a way at each moment. One without another way stays: its network can
    // come back.
    let old = journal.routes().iter().filter(|old| match table.way(old.to) {
      Way::None => false,
      Way::Here => true,
      Way::Over { route, present } => route != **old && (present || made.contains(&route)),
    });
    let old: BTreeSet<Route> = old.copied().collect();
    failed.extend(self.unmake(journal, &old));

    log_each(Level::Info, "A new way outside the tunnel", &places(&made));
    log_each(Level::Error, "Failed to repair the way outside the tunnel", &failed);
    failed.is_empty()
  }

  /// Takes back all that we made, also when it is done twice or when the adapter
  /// is gone. A route outside the tunnel that could not be deleted is tried again
  /// the next time. What could not be taken from the adapter of the tunnel goes
  /// with that, which the engine closes after each attempt.
  pub fn take_back(&self) -> bool {
    self.undo(&mut self.state())
  }

  fn undo(&self, state: &mut State) -> bool {
    let mut failed = Vec::new();
    if let Some(tunnel) = state.tunnel.take()
      // When the adapter is gone, all of this is too, and its LUID can be that of
      // an adapter of another program by now.
      && self.system.interface(&tunnel.adapter).is_ok_and(|now| now == tunnel.interface)
    {
      for route in tunnel.routes.iter().rev() {
        if let Err(error) = self.system.delete_route(route) {
          failed.push(format!("a route into the tunnel: {error}"));
        }
      }
      for address in tunnel.addresses.iter().rev() {
        if let Err(error) = self.system.delete_address(tunnel.interface, *address) {
          failed.push(format!("the address of {}: {error}", family(address.is_ipv6())));
        }
      }
    }
    let ours = state.journal.routes().clone();
    failed.extend(self.unmake(&mut state.journal, &ours));
    log_each(Level::Error, "Failed to take back a part of the network", &failed);
    failed.is_empty()
  }

  /// Makes `routes`, which lie on an adapter that is not ours. Returns those that
  /// are there now, and what failed.
  fn make(&self, journal: &mut Journal, routes: &BTreeSet<Route>) -> (BTreeSet<Route>, Vec<String>) {
    let new = match journal.add(routes) {
      Ok(new) => new,
      // Nothing is made that nobody would find again.
      Err(error) => return (BTreeSet::new(), vec![format!("the journal of routes: {error}")]),
    };
    let (mut there, mut failed, mut not_ours) = (BTreeSet::new(), Vec::new(), BTreeSet::new());
    for route in routes {
      let made = self.system.add_route(route);
      // Somebody else was first, or it failed. One that we made before stays ours.
      if !matches!(made, Ok(true)) && new.contains(route) {
        not_ours.insert(*route);
      }
      match made {
        Ok(_) => {
          there.insert(*route);
        }
        Err(error) => failed.push(format!("a route on interface {}: {error}", route.interface)),
      }
    }
    failed.extend(forget(journal, &not_ours));
    (there, failed)
  }

  /// Deletes `routes` of the journal and returns what failed. That stays in it.
  fn unmake(&self, journal: &mut Journal, routes: &BTreeSet<Route>) -> Vec<String> {
    let (mut failed, mut gone) = (Vec::new(), BTreeSet::new());
    for route in routes {
      if !self.reach.allows(route) {
        failed.push(format!(
          "this run is not allowed to delete a route on interface {}",
          route.interface
        ));
        continue;
      }
      match self.system.delete_route(route) {
        Ok(_) => {
          gone.insert(*route);
        }
        Err(error) => failed.push(format!("a route on interface {}: {error}", route.interface)),
      }
    }
    failed.extend(forget(journal, &gone));
    failed
  }
}

fn forget(journal: &mut Journal, routes: &BTreeSet<Route>) -> Option<String> {
  let error = journal.remove(routes).err()?;
  Some(format!("the journal of routes: {error}"))
}

#[cfg(test)]
#[allow(
  clippy::unwrap_used,
  clippy::panic,
  clippy::indexing_slicing,
  clippy::arithmetic_side_effects
)]
mod tests {
  use std::{
    cell::RefCell,
    fs,
    panic::{AssertUnwindSafe, catch_unwind},
    sync::Arc,
  };

  use gpst_core::core::{
    ScriptReason::{AttemptReconnect, Connect, Disconnect, PreInit, Reconnect},
    ScriptStatus::{Exited, NotStarted},
  };
  use log::{LevelFilter, Log, Metadata, Record};
  use tempfile::TempDir;

  use super::*;

  const TUNNEL: u64 = 9;
  const CABLE: u64 = 1;
  const WIFI: u64 = 2;
  const ADAPTER: &str = TestNetwork::TUNNEL;

  type Env = Vec<(String, Option<String>)>;

  fn text(route: &Route) -> String {
    let Route { to, via, interface } = route;
    if via.is_unspecified() {
      format!("{to} on interface {interface}")
    } else {
      format!("{to} over {via} on interface {interface}")
    }
  }

  thread_local! {
    static LINES: RefCell<Vec<String>> = const { RefCell::new(Vec::new()) };
  }

  /// Keeps the lines of each test apart.
  struct Lines;

  impl Log for Lines {
    fn enabled(&self, _metadata: &Metadata) -> bool {
      true
    }

    fn log(&self, record: &Record) {
      LINES.with_borrow_mut(|lines| lines.push(record.args().to_string()));
    }

    fn flush(&self) {}
  }

  fn keep_lines() {
    let _ = log::set_logger(&Lines);
    log::set_max_level(LevelFilter::Trace);
  }

  #[derive(Debug, Clone, Copy, PartialEq, Eq)]
  enum Trouble {
    Fails,
    KilledBefore,
    KilledAfter,
  }

  /// A network that only these tests see.
  #[derive(Default)]
  struct Net {
    adapters: Vec<(&'static str, u64)>,
    /// What the network gives by itself. It is in `rows` too.
    given: Vec<Row>,
    /// None when the system does not tell.
    rows: Option<Vec<Row>>,
    /// Routes that are there and that `rows` does not show.
    hidden: Vec<Route>,
    addresses: Vec<(u64, IpAddr)>,
    /// Each change that was asked for.
    calls: Vec<String>,
    /// What happens at the change with this number.
    trouble: Option<(usize, Trouble)>,
  }

  #[derive(Clone, Default)]
  struct Fake(Arc<Mutex<Net>>);

  impl Fake {
    fn net(&self) -> MutexGuard<'_, Net> {
      self.0.lock().unwrap_or_else(PoisonError::into_inner)
    }

    fn change<T>(&self, call: String, change: impl FnOnce(&mut Net) -> T) -> io::Result<T> {
      let mut net = self.net();
      let number = net.calls.len();
      net.calls.push(call);
      let trouble = net.trouble.filter(|(at, _)| *at == number).map(|(_, trouble)| trouble);
      match trouble {
        Some(Trouble::Fails) => return Err(io::Error::other("a test")),
        Some(Trouble::KilledBefore) => panic!("killed before {number}"),
        Some(Trouble::KilledAfter) | None => {}
      }
      let done = change(&mut net);
      assert_eq!(trouble, None, "killed after {number}");
      Ok(done)
    }
  }

  impl System for Fake {
    fn interface(&self, name: &str) -> io::Result<u64> {
      let net = self.net();
      let found = net.adapters.iter().find(|(adapter, _)| *adapter == name);
      found.map(|(_, luid)| *luid).ok_or(io::ErrorKind::NotFound.into())
    }

    fn rows(&self) -> io::Result<Vec<Row>> {
      self.net().rows.clone().ok_or(io::Error::other("a test"))
    }

    fn set_interface(&self, interface: u64, v6: bool, mtu: u32, metric: Option<u32>) -> io::Result<()> {
      let family = if v6 { "IPv6" } else { "IPv4" };
      let metric = metric.map_or("any".to_owned(), |metric| metric.to_string());
      let call = format!("{family} of interface {interface}: MTU {mtu}, metric {metric}");
      self.change(call, |_| ())
    }

    fn add_address(&self, interface: u64, address: IpAddr) -> io::Result<()> {
      let call = format!("+ {address} on interface {interface}");
      self.change(call, |net| net.addresses.push((interface, address)))
    }

    fn delete_address(&self, interface: u64, address: IpAddr) -> io::Result<()> {
      let call = format!("- {address} on interface {interface}");
      self.change(call, |net| net.addresses.retain(|set| *set != (interface, address)))
    }

    fn add_route(&self, route: &Route) -> io::Result<bool> {
      self.change(format!("+ {}", text(route)), |net| {
        let rows = net.rows.as_mut().unwrap();
        let new = !net.hidden.contains(route) && !rows.iter().any(|row| row.route == *route);
        if new {
          rows.push(row(*route, 0));
        }
        new
      })
    }

    fn delete_route(&self, route: &Route) -> io::Result<bool> {
      self.change(format!("- {}", text(route)), |net| {
        let rows = net.rows.as_mut().unwrap();
        let before = rows.len();
        rows.retain(|row| row.route != *route);
        rows.len() < before
      })
    }
  }

  fn route(to: &str, via: &str, interface: u64) -> Route {
    Route {
      to: to.parse().unwrap(),
      via: via.parse().unwrap(),
      interface,
    }
  }

  fn row(route: Route, interface_metric: u32) -> Row {
    Row {
      route,
      metric: 0,
      interface_metric,
      connected: true,
      loopback: false,
    }
  }

  /// The routes of a network with a router, in both families.
  fn network(interface: u64, router: &str, router_v6: &str, metric: u32) -> Vec<Row> {
    vec![
      row(route("0.0.0.0/0", router, interface), metric),
      row(route("::/0", router_v6, interface), metric),
    ]
  }

  /// The network at the cable, with an address of this machine, and Wi-Fi.
  fn home() -> Vec<Row> {
    let mut here = row(route("10.1.0.7/32", "0.0.0.0", CABLE), 25);
    here.loopback = true;
    let link = row(route("10.1.0.0/24", "0.0.0.0", CABLE), 25);
    let cable = network(CABLE, "10.1.0.1", "fe80::1", 25);
    [cable, vec![link, here], network(WIFI, "10.2.0.1", "fe80::2", 50)].concat()
  }

  fn away() -> Vec<Row> {
    network(WIFI, "10.2.0.1", "fe80::2", 50)
  }

  struct Laptop {
    fake: Fake,
    folder: TempDir,
  }

  impl Laptop {
    fn new(rows: Vec<Row>) -> Laptop {
      let laptop = Laptop {
        fake: Fake::default(),
        folder: TempDir::new().unwrap(),
      };
      laptop.adapter();
      laptop.moves(rows, true);
      laptop
    }

    /// The driver makes the adapter before each `Connect`.
    fn adapter(&self) {
      self.fake.net().adapters = vec![(ADAPTER, TUNNEL)];
    }

    /// The adapter goes, with all that is on it.
    fn no_adapter(&self) {
      let mut net = self.fake.net();
      net.adapters.clear();
      net.addresses.clear();
      net.rows.as_mut().unwrap().retain(|row| row.route.interface != TUNNEL);
    }

    /// Another network. `drops` when the system takes the routes of the old one
    /// away that others made.
    fn moves(&self, rows: Vec<Row>, drops: bool) {
      let mut net = self.fake.net();
      let mut left = net.rows.take().unwrap_or_default();
      left.retain(|row| !net.given.contains(row) && (!drops || row.route.interface == TUNNEL));
      net.rows = Some([left, rows.clone()].concat());
      net.given = rows;
    }

    fn trouble(&self, trouble: Option<(usize, Trouble)>) {
      self.fake.net().trouble = trouble;
    }

    fn start<R: Reach>(&self, reach: R) -> Machine<R> {
      Machine::with(Box::new(self.fake.clone()), self.folder.path(), reach).unwrap()
    }

    fn machine(&self) -> Machine<WholeMachine> {
      self.start(WholeMachine)
    }

    /// The calls since the last time.
    fn calls(&self) -> Vec<String> {
      std::mem::take(&mut self.fake.net().calls)
    }

    /// Whether nothing is left of us, on any adapter.
    fn is_clean(&self) -> bool {
      let net = self.fake.net();
      let sorted = |rows: &[Row]| rows.iter().map(|row| row.route).collect::<BTreeSet<_>>();
      net.addresses.is_empty() && sorted(net.rows.as_ref().unwrap()) == sorted(&net.given)
    }
  }

  fn env(more: &[(&str, &str)]) -> Env {
    let always = [
      ("VPNGATEWAY", "192.0.2.10"),
      ("TUNDEV", ADAPTER),
      ("INTERNAL_IP4_ADDRESS", "10.0.0.2"),
      ("INTERNAL_IP4_MTU", "1400"),
    ];
    let mut env = Env::new();
    for (name, value) in always.iter().chain(more) {
      env.retain(|(set, _)| set != name);
      env.push((name.to_string(), Some(value.to_string())));
    }
    env
  }

  /// All traffic goes into the tunnel.
  fn full() -> Env {
    env(&[("INTERNAL_IP6_ADDRESS", "fd00::2")])
  }

  /// Some networks go into the tunnel, without the gateway.
  fn split() -> Env {
    env(&[
      ("INTERNAL_IP6_ADDRESS", "fd00::2"),
      ("CISCO_SPLIT_INC", "1"),
      ("CISCO_SPLIT_INC_0_ADDR", "10.20.0.0"),
      ("CISCO_SPLIT_INC_0_MASKLEN", "16"),
      ("CISCO_IPV6_SPLIT_INC", "1"),
      ("CISCO_IPV6_SPLIT_INC_0_ADDR", "fd00:20::"),
      ("CISCO_IPV6_SPLIT_INC_0_MASKLEN", "48"),
      ("CISCO_SPLIT_EXC", "1"),
      ("CISCO_SPLIT_EXC_0_ADDR", "10.20.5.0"),
      ("CISCO_SPLIT_EXC_0_MASKLEN", "24"),
      ("CISCO_IPV6_SPLIT_EXC", "1"),
      ("CISCO_IPV6_SPLIT_EXC_0_ADDR", "fd00:20:5::"),
      ("CISCO_IPV6_SPLIT_EXC_0_MASKLEN", "64"),
    ])
  }

  const DONE: ScriptStatus = Exited(0);

  #[test]
  fn each_part_is_set_in_its_order_and_taken_back() {
    let laptop = Laptop::new(home());
    let machine = laptop.machine();
    assert_eq!(machine.run(PreInit, &split()), DONE);
    assert_eq!(laptop.calls(), [""; 0]);
    assert_eq!(machine.run(Connect, &split()), DONE);
    assert_eq!(
      laptop.calls(),
      [
        "+ 192.0.2.10/32 over 10.1.0.1 on interface 1",
        "IPv4 of interface 9: MTU 1400, metric any",
        "+ 10.0.0.2 on interface 9",
        "IPv6 of interface 9: MTU 1400, metric any",
        "+ fd00::2 on interface 9",
        "+ 10.20.5.0/24 over 10.1.0.1 on interface 1",
        "+ fd00:20:5::/64 over fe80::1 on interface 1",
        "+ 10.20.0.0/16 on interface 9",
        "+ fd00:20::/48 on interface 9",
      ]
    );
    assert_eq!(machine.run(AttemptReconnect, &split()), DONE);
    assert_eq!(machine.run(Reconnect, &split()), DONE);
    assert_eq!(laptop.calls(), [""; 0], "the way did not change");
    assert_eq!(machine.run(Disconnect, &split()), DONE);
    assert_eq!(
      laptop.calls(),
      [
        "- fd00:20::/48 on interface 9",
        "- 10.20.0.0/16 on interface 9",
        "- fd00::2 on interface 9",
        "- 10.0.0.2 on interface 9",
        "- 10.20.5.0/24 over 10.1.0.1 on interface 1",
        "- 192.0.2.10/32 over 10.1.0.1 on interface 1",
        "- fd00:20:5::/64 over fe80::1 on interface 1",
      ]
    );
    assert!(laptop.is_clean());

    assert_eq!(machine.run(Connect, &full()), DONE);
    assert_eq!(
      laptop.calls(),
      [
        "+ 192.0.2.10/32 over 10.1.0.1 on interface 1",
        "IPv4 of interface 9: MTU 1400, metric 0",
        "+ 10.0.0.2 on interface 9",
        "IPv6 of interface 9: MTU 1400, metric 0",
        "+ fd00::2 on interface 9",
        "+ 0.0.0.0/0 on interface 9",
        "+ ::/0 on interface 9",
      ]
    );
  }

  /// How many changes `Connect` makes.
  fn changes(env: &Env) -> usize {
    let laptop = Laptop::new(home());
    assert_eq!(laptop.machine().run(Connect, env), DONE);
    laptop.calls().len()
  }

  #[test]
  fn a_disconnect_takes_back_what_was_done_before_a_failure() {
    // Whether the tunnel starts without the part that fails.
    for (env, starts) in [
      (split(), "yes no no yes yes yes yes yes yes"),
      (full(), "no no no yes yes no yes"),
    ] {
      let starts: Vec<bool> = starts.split(' ').map(|starts| starts == "yes").collect();
      assert_eq!(changes(&env), starts.len());
      for (number, starts) in starts.into_iter().enumerate() {
        let laptop = Laptop::new(home());
        let machine = laptop.machine();
        laptop.trouble(Some((number, Trouble::Fails)));
        let status = machine.run(Connect, &env);
        let calls = laptop.calls();
        let failed = &calls[number];
        match status {
          Exited(1) => assert!(starts, "{failed}"),
          NotStarted(why) => assert!(!starts && why.contains("a test"), "{failed}: {why}"),
          status => panic!("{failed}: {status:?}"),
        }
        laptop.trouble(None);
        assert_eq!(machine.run(Disconnect, &env), DONE, "{failed}");
        assert!(laptop.is_clean(), "{failed}");
        laptop.calls();
        assert_eq!(machine.run(Disconnect, &env), DONE, "{failed}");
        drop(machine);
        laptop.machine();
        assert_eq!(laptop.calls(), [""; 0], "nothing is left to do: {failed}");
      }
    }
  }

  #[test]
  fn what_a_disconnect_could_not_take_back_goes_later() {
    let deletes = changes(&split()) - 2;
    for number in 0..deletes {
      for again in ["disconnect", "connect", "the next process"] {
        let laptop = Laptop::new(home());
        let machine = laptop.machine();
        assert_eq!(machine.run(Connect, &split()), DONE);
        laptop.calls();
        laptop.trouble(Some((number, Trouble::Fails)));
        assert_eq!(machine.run(Disconnect, &split()), Exited(1));
        assert_eq!(laptop.calls().len(), deletes, "the rest is done");
        laptop.trouble(None);
        // As the engine does after each attempt.
        laptop.no_adapter();
        match again {
          "disconnect" => assert_eq!(machine.run(Disconnect, &split()), DONE),
          "connect" => {
            laptop.adapter();
            assert_eq!(machine.run(Connect, &split()), DONE);
            assert_eq!(machine.run(Disconnect, &split()), DONE);
          }
          _ => {
            drop(machine);
            laptop.machine();
          }
        }
        assert!(laptop.is_clean(), "{number}, {again}");
      }
    }
  }

  #[test]
  fn an_adapter_that_is_gone_takes_its_part_with_it() {
    let laptop = Laptop::new(home());
    let machine = laptop.machine();
    assert_eq!(machine.run(Connect, &full()), DONE);
    laptop.no_adapter();
    // Another program gets the same LUID, with the same route.
    let other = row(route("0.0.0.0/0", "0.0.0.0", TUNNEL), 5);
    laptop.fake.net().adapters.push(("other", TUNNEL));
    laptop.fake.net().rows.as_mut().unwrap().push(other);
    laptop.fake.net().given.push(other);
    laptop.calls();
    assert_eq!(machine.run(Disconnect, &full()), DONE);
    assert_eq!(laptop.calls(), ["- 192.0.2.10/32 over 10.1.0.1 on interface 1"]);
    assert!(laptop.is_clean());
    assert_eq!(machine.run(Disconnect, &full()), DONE);
    assert_eq!(laptop.calls(), [""; 0]);

    // The adapter was never there.
    laptop.fake.net().adapters.clear();
    let status = machine.run(Connect, &full());
    assert!(
      matches!(&status, NotStarted(why) if why.contains(ADAPTER)),
      "{status:?}"
    );
    assert_eq!(laptop.calls(), [""; 0]);
  }

  /// Runs a tunnel on a laptop that changes its network, and that kills the
  /// process at the change `number`. False when there is no such change.
  fn killed(env: &Env, number: usize, trouble: Trouble, drops: bool) -> bool {
    let laptop = Laptop::new(home());
    let machine = laptop.machine();
    laptop.trouble(Some((number, trouble)));
    let run = catch_unwind(AssertUnwindSafe(|| {
      machine.run(Connect, env);
      laptop.moves(away(), drops);
      machine.run(AttemptReconnect, env);
      machine.run(Disconnect, env);
    }));
    if run.is_ok() {
      return false;
    }
    laptop.trouble(None);
    drop(machine);
    laptop.no_adapter();
    let what = format!("{number}, {trouble:?}: {:?}", laptop.calls());
    laptop.machine();
    assert!(laptop.is_clean(), "{what}");
    laptop.calls();
    laptop.machine();
    assert_eq!(laptop.calls(), [""; 0], "once is enough: {what}");
    true
  }

  #[test]
  fn the_next_start_takes_back_what_a_killed_process_left() {
    for env in [split(), full()] {
      for trouble in [Trouble::KilledBefore, Trouble::KilledAfter] {
        for drops in [true, false] {
          let number = (0..).take_while(|number| killed(&env, *number, trouble, drops)).count();
          assert!(number > changes(&env), "{number}");
        }
      }
    }
  }

  #[test]
  fn a_route_of_somebody_else_stays() {
    let theirs = [
      route("192.0.2.10/32", "10.2.0.1", WIFI),
      route("10.20.5.0/24", "10.1.0.1", CABLE),
    ];
    let mut rows = home();
    rows.extend(theirs.map(|route| row(route, 25)));
    let laptop = Laptop::new(rows);
    let machine = laptop.machine();
    assert_eq!(machine.run(Connect, &split()), DONE);
    let outside = |calls: Vec<String>| {
      let calls = calls.into_iter().filter(|call| !call.contains("interface 9"));
      calls.collect::<Vec<_>>()
    };
    assert_eq!(
      outside(laptop.calls()),
      ["+ fd00:20:5::/64 over fe80::1 on interface 1"]
    );
    assert_eq!(machine.run(Disconnect, &split()), DONE);
    assert!(laptop.is_clean());

    // They make it after our look at the table.
    let laptop = Laptop::new(home());
    let ours = route("192.0.2.10/32", "10.1.0.1", CABLE);
    laptop.fake.net().hidden.push(ours);
    let machine = laptop.machine();
    assert_eq!(machine.run(Connect, &full()), DONE);
    laptop.calls();
    assert_eq!(machine.run(Disconnect, &full()), DONE);
    assert_eq!(outside(laptop.calls()), [""; 0]);

    // One that we made stays ours, whatever the table shows.
    laptop.fake.net().hidden.clear();
    assert_eq!(machine.run(Connect, &full()), DONE);
    laptop.fake.net().hidden.push(ours);
    laptop.fake.net().rows.as_mut().unwrap().retain(|row| row.route != ours);
    assert_eq!(machine.run(AttemptReconnect, &full()), DONE);
    laptop.calls();
    assert_eq!(machine.run(Disconnect, &full()), DONE);
    assert_eq!(
      outside(laptop.calls()),
      ["- 192.0.2.10/32 over 10.1.0.1 on interface 1"]
    );
  }

  #[test]
  fn a_reconnect_finds_the_way_of_the_network_of_now() {
    let laptop = Laptop::new(home());
    let machine = laptop.machine();
    assert_eq!(machine.run(AttemptReconnect, &full()), DONE, "there is no tunnel");
    assert_eq!(machine.run(Connect, &split()), DONE);
    laptop.calls();

    // From the cable to Wi-Fi.
    laptop.moves(away(), false);
    assert_eq!(machine.run(AttemptReconnect, &split()), DONE);
    assert_eq!(
      laptop.calls(),
      [
        "+ 10.20.5.0/24 over 10.2.0.1 on interface 2",
        "+ 192.0.2.10/32 over 10.2.0.1 on interface 2",
        "+ fd00:20:5::/64 over fe80::2 on interface 2",
        "- 10.20.5.0/24 over 10.1.0.1 on interface 1",
        "- 192.0.2.10/32 over 10.1.0.1 on interface 1",
        "- fd00:20:5::/64 over fe80::1 on interface 1",
      ]
    );

    // The adapter was down for a moment, and Windows dropped its routes.
    laptop.moves(away(), true);
    assert_eq!(machine.run(AttemptReconnect, &split()), DONE);
    let again = laptop.calls();
    assert_eq!(again.len(), 3);
    assert!(again.iter().all(|call| call.starts_with('+')), "{again:?}");
    assert_eq!(machine.run(AttemptReconnect, &split()), DONE);
    assert_eq!(laptop.calls(), [""; 0]);

    // Without a network the old way stays, as it can come back.
    laptop.moves(Vec::new(), false);
    assert_eq!(machine.run(AttemptReconnect, &split()), Exited(1));
    assert_eq!(laptop.calls(), [""; 0]);
    let rows = laptop.fake.net().rows.take();
    assert_eq!(machine.run(AttemptReconnect, &split()), Exited(1));
    assert_eq!(laptop.calls(), [""; 0]);
    laptop.fake.net().rows = rows;

    // Another network on the same adapter.
    laptop.moves(network(WIFI, "10.3.0.1", "fe80::3", 50), false);
    assert_eq!(machine.run(AttemptReconnect, &split()), DONE);
    assert_eq!(laptop.calls().len(), 6);
    assert_eq!(machine.run(Disconnect, &split()), DONE);
    assert!(laptop.is_clean());
  }

  #[test]
  fn an_old_way_stays_until_the_new_one_is_there() {
    keep_lines();
    // Both networks are there from now on. Three routes are made, and then three
    // are deleted.
    for number in 0..6 {
      let laptop = Laptop::new(away());
      let machine = laptop.machine();
      assert_eq!(machine.run(Connect, &split()), DONE);
      laptop.moves(home(), false);
      laptop.calls();
      LINES.take();
      laptop.trouble(Some((number, Trouble::Fails)));
      assert_eq!(machine.run(AttemptReconnect, &split()), Exited(1));
      let calls = laptop.calls();
      let rows = || laptop.fake.net().rows.clone().unwrap();
      for to in ["192.0.2.10/32", "10.20.5.0/24", "fd00:20:5::/64"] {
        let to: IpNet = to.parse().unwrap();
        assert!(rows().iter().any(|row| row.route.to == to), "{to}, {number}: {calls:?}");
      }
      let made = if number < 3 { 2 } else { 3 };
      let line = format!("A new way outside the tunnel: a route on interface 1 ({made})");
      let lines = LINES.take();
      assert!(lines.contains(&line), "{number}: {lines:?}");

      laptop.trouble(None);
      assert_eq!(machine.run(AttemptReconnect, &split()), DONE, "it is tried again");
      let old = |row: &Row| row.route.interface == WIFI && row.route.to.prefix_len() > 0;
      assert!(!rows().iter().any(old), "{number}");
      assert_eq!(machine.run(Disconnect, &split()), DONE);
      assert!(laptop.is_clean(), "{number}");
    }
  }

  #[test]
  fn ipv6_beside_the_tunnel_has_no_exclusions() {
    // Its MTU, and its address.
    for number in [3, 4] {
      let laptop = Laptop::new(home());
      let machine = laptop.machine();
      laptop.trouble(Some((number, Trouble::Fails)));
      assert_eq!(machine.run(Connect, &split()), Exited(1));
      assert_eq!(
        laptop.calls()[number + 1..],
        [
          "+ 10.20.5.0/24 over 10.1.0.1 on interface 1",
          "+ 10.20.0.0/16 on interface 9",
        ]
      );
      laptop.trouble(None);

      // A network without IPv6 lacks nothing.
      let mut v4_only = away();
      v4_only.retain(|row| row.route.to.addr().is_ipv4());
      laptop.moves(v4_only, true);
      assert_eq!(machine.run(AttemptReconnect, &split()), DONE);
      assert_eq!(machine.run(Disconnect, &split()), DONE);
      assert!(laptop.is_clean());
    }
  }

  #[test]
  fn the_way_to_the_gateway_is_the_one_that_it_has_now() {
    let specific = row(route("192.0.2.0/24", "10.2.0.9", WIFI), 50);
    let mut both = home();
    both.push(specific);
    let mut wifi_first = home();
    wifi_first[0].metric = 100;
    let v6_only = [("INTERNAL_IP4_ADDRESS", ""), ("INTERNAL_IP6_ADDRESS", "fd00::2")];
    let inside = [
      ("CISCO_SPLIT_INC", "1"),
      ("CISCO_SPLIT_INC_0_ADDR", "10.20.0.0"),
      ("CISCO_SPLIT_INC_0_MASKLEN", "16"),
    ];
    for (rows, gateway, more, pin) in [
      (
        home(),
        "192.0.2.10",
        &[][..],
        Some("192.0.2.10/32 over 10.1.0.1 on interface 1"),
      ),
      (
        wifi_first,
        "192.0.2.10",
        &[],
        Some("192.0.2.10/32 over 10.2.0.1 on interface 2"),
      ),
      (
        both,
        "192.0.2.10",
        &[],
        Some("192.0.2.10/32 over 10.2.0.9 on interface 2"),
      ),
      (home(), "10.1.0.20", &[], Some("10.1.0.20/32 on interface 1")),
      (
        home(),
        "10.20.7.7",
        &inside,
        Some("10.20.7.7/32 over 10.1.0.1 on interface 1"),
      ),
      (
        home(),
        "2001:db8::10",
        &v6_only,
        Some("2001:db8::10/128 over fe80::1 on interface 1"),
      ),
      (home(), "10.1.0.7", &[], None),
      (home(), "127.0.0.1", &[], None),
    ] {
      let laptop = Laptop::new(rows);
      let machine = laptop.machine();
      let env = env(&[&[("VPNGATEWAY", gateway)], more].concat());
      assert_eq!(machine.run(Connect, &env), DONE, "{gateway}");
      let calls = laptop.calls();
      let outside: Vec<&str> = calls.iter().filter_map(|call| call.strip_prefix("+ ")).collect();
      let outside: Vec<&str> = outside
        .into_iter()
        .filter(|call| !call.contains("interface 9"))
        .collect();
      assert_eq!(outside, pin.into_iter().collect::<Vec<_>>(), "{gateway}");
      if pin.is_some() {
        assert!(calls[0].contains("/32") || calls[0].contains("/128"), "it is the first");
      }
      let v4 = calls.iter().any(|call| call.contains("IPv4"));
      assert_eq!(v4, more != v6_only, "{gateway}");
      assert_eq!(machine.run(Disconnect, &env), DONE);
      assert!(laptop.is_clean());
    }
  }

  #[test]
  fn a_gateway_without_a_way_ends_only_a_tunnel_that_would_take_it() {
    let laptop = Laptop::new(Vec::new());
    let machine = laptop.machine();
    let status = machine.run(Connect, &full());
    assert!(
      matches!(&status, NotStarted(why) if why.contains("the gateway has no way")),
      "{status:?}"
    );
    assert_eq!(laptop.calls(), [""; 0]);
    assert_eq!(machine.run(Connect, &split()), Exited(1));
    assert_eq!(machine.run(Disconnect, &split()), DONE);
    laptop.calls();
    laptop.fake.net().rows = None;
    assert!(matches!(machine.run(Connect, &split()), NotStarted(_)));
    assert_eq!(laptop.calls(), [""; 0]);
  }

  /// An environment inside the range for tests.
  fn inside(more: &[(&str, &str)]) -> Env {
    let always = [
      ("VPNGATEWAY", "198.19.7.7"),
      ("INTERNAL_IP4_ADDRESS", "198.18.0.2"),
      ("CISCO_SPLIT_INC", "1"),
      ("CISCO_SPLIT_INC_0_ADDR", "198.18.0.0"),
      ("CISCO_SPLIT_INC_0_MASKLEN", "15"),
    ];
    env(&[&always, more].concat())
  }

  #[test]
  fn a_run_for_tests_refuses_the_rest_of_the_machine_before_the_first_change() {
    let laptop = Laptop::new(home());
    let machine = laptop.start(TestNetwork { cards: vec![CABLE] });
    for more in [
      ("CISCO_SPLIT_INC", ""),
      ("CISCO_SPLIT_INC_0_MASKLEN", "14"),
      ("INTERNAL_IP4_DNS", "198.18.0.53"),
      ("INTERNAL_IP4_ADDRESS", "10.0.0.2"),
      ("INTERNAL_IP6_ADDRESS", "fd00::2"),
      ("VPNGATEWAY", "192.0.2.10"),
    ] {
      for reason in [PreInit, Connect] {
        let status = machine.run(reason, &inside(&[more]));
        assert!(
          matches!(&status, NotStarted(why) if why.contains("not allowed")),
          "{more:?}: {status:?}"
        );
      }
    }
    assert_eq!(laptop.calls(), [""; 0]);
    drop(machine);

    // The adapter is a card of the machine.
    let machine = laptop.start(TestNetwork { cards: vec![WIFI] });
    laptop.fake.net().adapters.push(("Wi-Fi", WIFI));
    let status = machine.run(Connect, &inside(&[("VPNGATEWAY", "127.0.0.1"), ("TUNDEV", "Wi-Fi")]));
    assert!(
      matches!(&status, NotStarted(why) if why.contains("not allowed")),
      "{status:?}"
    );
    assert_eq!(laptop.calls(), [""; 0]);
    drop(machine);

    // The gateway is inside the range, and its way is over a card of the machine.
    let machine = laptop.start(TestNetwork { cards: vec![WIFI] });
    let status = machine.run(Connect, &inside(&[]));
    assert!(
      matches!(&status, NotStarted(why) if why.contains("not allowed")),
      "{status:?}"
    );
    assert_eq!(machine.run(Disconnect, &inside(&[])), DONE);
    assert_eq!(laptop.calls(), [""; 0]);
    drop(machine);

    let machine = laptop.start(TestNetwork { cards: vec![CABLE] });
    assert_eq!(machine.run(Connect, &inside(&[])), DONE);
    laptop.calls();
    laptop.moves(away(), false);
    assert_eq!(machine.run(AttemptReconnect, &inside(&[])), Exited(1));
    assert_eq!(laptop.calls(), [""; 0], "the old way stays");
  }

  #[test]
  fn a_run_for_tests_takes_nothing_back_of_the_service() {
    let laptop = Laptop::new(home());
    assert_eq!(laptop.machine().run(Connect, &full()), DONE);
    laptop.no_adapter();
    laptop.calls();
    drop(laptop.start(TestNetwork { cards: vec![CABLE] }));
    assert_eq!(laptop.calls(), [""; 0]);
    laptop.machine();
    assert!(laptop.is_clean());
  }

  #[test]
  fn nothing_is_guessed_from_a_journal_that_cannot_be_read() {
    let laptop = Laptop::new(home());
    let journal = laptop.folder.path().join("routes.journal");
    fs::write(&journal, "gpst-windows routes 2\n+ 0.0.0.0/0 10.1.0.1 1\n").unwrap();
    let machine = laptop.machine();
    assert_eq!(laptop.calls(), [""; 0]);
    assert_eq!(machine.run(Connect, &full()), DONE);
    assert_eq!(machine.run(Disconnect, &full()), DONE);
    assert!(laptop.is_clean());
  }

  #[test]
  fn the_configuration_of_the_gateway_stays_out_of_the_log() {
    keep_lines();
    let mut refused = env(&[
      ("INTERNAL_IP4_ADDRESS", "10.0.0.x"),
      ("INTERNAL_IP4_DNS", "10.0.0.53 10.0.0.y"),
      ("CISCO_DEF_DOMAIN", "example.com -.example.com"),
      ("CISCO_SPLIT_EXC", "2"),
      ("CISCO_SPLIT_EXC_0_ADDR", "127.0.0.0"),
      ("CISCO_SPLIT_EXC_0_MASKLEN", "8"),
      ("CISCO_SPLIT_EXC_1_ADDR", "10.20.5.0"),
      ("CISCO_SPLIT_EXC_1_MASKLEN", "z"),
    ]);
    let mut said = vec![format!("{:?}", Laptop::new(home()).machine().run(PreInit, &refused))];
    refused.retain(|(name, _)| name != "INTERNAL_IP4_ADDRESS");
    refused.push(("INTERNAL_IP4_ADDRESS".into(), Some("10.0.0.2".into())));
    for env in [refused, split(), full()] {
      for number in 0..20 {
        let laptop = Laptop::new(home());
        let machine = laptop.machine();
        laptop.trouble(Some((number, Trouble::Fails)));
        for reason in [Connect, AttemptReconnect, Disconnect] {
          said.push(format!("{:?}", machine.run(reason, &env)));
          laptop.moves(if reason == Connect { away() } else { Vec::new() }, true);
        }
        machine.run(Connect, &env);
      }
    }
    said.extend(LINES.take());
    assert!(said.iter().any(|line| line.contains("DNS servers")));
    assert!(
      said
        .iter()
        .any(|line| line.ends_with("a DNS server that is no address of one (1)"))
    );
    for line in said {
      let secret = ["10.", "127.", "192.", "fd00", "fe80", "example"];
      assert!(!secret.iter().any(|secret| line.contains(secret)), "{line}");
    }
  }

  #[test]
  fn there_is_no_tunnel_without_what_it_needs() {
    let laptop = Laptop::new(home());
    let machine = laptop.machine();
    for missing in ["INTERNAL_IP4_ADDRESS", "INTERNAL_IP4_MTU", "VPNGATEWAY"] {
      let mut env = env(&[]);
      env.retain(|(name, _)| name != missing);
      for reason in [PreInit, Connect] {
        assert!(matches!(machine.run(reason, &env), NotStarted(_)), "{missing}");
      }
    }
    let mut env = env(&[]);
    env.retain(|(name, _)| name != "TUNDEV");
    assert_eq!(machine.run(PreInit, &env), DONE, "there is none yet");
    assert!(matches!(machine.run(Connect, &env), NotStarted(_)));
    assert_eq!(laptop.calls(), [""; 0]);
  }
}
