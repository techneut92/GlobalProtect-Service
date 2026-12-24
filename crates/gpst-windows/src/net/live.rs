//! Tests that change the network of this machine, for an administrator. They
//! only run when they are asked for:
//!
//! ```text
//! cargo test --locked -p gpst-windows live -- --ignored --nocapture
//! ```
//!
//! `wintun.dll` has to lie beside the test program. All they make lies inside
//! 198.18.0.0/15 on adapters of their own, and goes with those: at the end, when a
//! test fails, and when it is killed.

use std::{
  collections::BTreeSet,
  net::UdpSocket,
  sync::{Mutex, MutexGuard, PoisonError},
};

use gpst_core::core::{
  ScriptReason::{self, AttemptReconnect, Connect, Disconnect, PreInit},
  ScriptStatus::{Exited, NotStarted},
};
use tempfile::TempDir;
use windows_sys::Win32::NetworkManagement::IpHelper::GetUnicastIpAddressEntry;

use super::{tests::best_route, *};
use crate::{
  folder::Folder,
  machine::{Machine, TestNetwork},
};
use device::Device;

/// The adapter of the tunnel, and one that stands for a network card. The names
/// are those of the adapters of a test, never of the product.
const TUNNEL: &str = TestNetwork::TUNNEL;
const CARD: &str = "GP Client Test Card";

/// They share the names of the adapters. Nobody else may use the range, also not
/// the test before this one.
fn alone() -> MutexGuard<'static, ()> {
  static ALONE: Mutex<()> = Mutex::new(());
  let alone = ALONE.lock().unwrap_or_else(PoisonError::into_inner);
  let in_use = |route: &Route| TestNetwork::RANGE.contains(&route.to);
  until("198.18.0.0/15 is free", || !routes().iter().any(in_use));
  alone
}

/// Waits for what Windows does a moment after a call.
fn until(what: &str, mut holds: impl FnMut() -> bool) {
  let started = Instant::now();
  while !holds() {
    assert!(started.elapsed() < Duration::from_secs(10), "it never comes: {what}");
    sleep(AGAIN);
  }
}

fn ip(text: &str) -> IpAddr {
  text.parse().unwrap()
}

fn on(interface: u64, to: &str, via: &str) -> Route {
  let route = Route {
    to: to.parse().unwrap(),
    via: ip(via),
    interface,
  };
  assert!(TestNetwork::RANGE.contains(&route.to), "{to} is not for tests");
  route
}

/// Those of the tests that have the mark, which Windows has to keep as it was given.
fn ours() -> BTreeSet<Route> {
  let rows = IpHelper.rows().unwrap();
  let ours = rows.iter().filter(|row| row.is_ours()).map(|row| row.route);
  ours.filter(|route| TestNetwork::RANGE.contains(&route.to)).collect()
}

fn routes() -> BTreeSet<Route> {
  IpHelper.rows().unwrap().iter().map(|row| row.route).collect()
}

/// The interface over which Windows reaches `to`.
fn over(to: &str) -> u64 {
  best_route(ip(to)).unwrap().interface
}

type Env = Vec<(String, Option<String>)>;

/// A tunnel for 198.18.0.0/16 and 198.19.0.0/16, but not for 198.19.5.0/24 and
/// 198.19.6.0/24.
fn env(gateway: &str) -> Env {
  [
    ("VPNGATEWAY", gateway),
    ("TUNDEV", TUNNEL),
    ("INTERNAL_IP4_ADDRESS", "198.18.0.2"),
    ("INTERNAL_IP4_MTU", "1400"),
    ("CISCO_SPLIT_INC", "2"),
    ("CISCO_SPLIT_INC_0_ADDR", "198.18.0.0"),
    ("CISCO_SPLIT_INC_0_MASKLEN", "16"),
    ("CISCO_SPLIT_INC_1_ADDR", "198.19.0.0"),
    ("CISCO_SPLIT_INC_1_MASKLEN", "16"),
    ("CISCO_SPLIT_EXC", "2"),
    ("CISCO_SPLIT_EXC_0_ADDR", "198.19.5.0"),
    ("CISCO_SPLIT_EXC_0_MASKLEN", "24"),
    ("CISCO_SPLIT_EXC_1_ADDR", "198.19.6.0"),
    ("CISCO_SPLIT_EXC_1_MASKLEN", "24"),
  ]
  .map(|(name, value)| (name.to_owned(), Some(value.to_owned())))
  .to_vec()
}

/// The same without exclusions, for a gateway that needs no route.
pub fn simple() -> Env {
  let mut env = env("127.0.0.1");
  env.retain(|(name, _)| !name.starts_with("CISCO_SPLIT_EXC"));
  env
}

/// An adapter for a network with a router at 198.19.255.254, which leads to the
/// whole of 198.19.0.0/16, and with a route of somebody else to 198.19.6.0/24.
fn card() -> (Device, u64) {
  let device = Device::create(CARD).unwrap();
  let card = device.luid();
  // Above the metric of any other, so that the tunnel goes first.
  IpHelper.set_interface(card, false, 1500, Some(5000)).unwrap();
  IpHelper.add_address(card, ip("198.19.255.1")).unwrap();
  for (to, via) in [
    ("198.19.255.0/24", "0.0.0.0"),
    ("198.19.0.0/16", "198.19.255.254"),
    ("198.19.6.0/24", "198.19.255.254"),
  ] {
    assert!(IpHelper.add_route(&on(card, to, via), 0).unwrap(), "{to} is in use");
  }
  until("the card is connected", || {
    interface_row(card, false).is_ok_and(|row| row.Connected != 0)
  });
  (device, card)
}

fn run(machine: &Machine<TestNetwork>, reason: ScriptReason, env: &Env) {
  let started = Instant::now();
  let status = machine.run(reason, env);
  eprintln!("{} took {} ms", reason.name(), started.elapsed().as_millis());
  assert_eq!(status, Exited(0));
}

#[test]
#[ignore = "makes an adapter"]
fn the_adapter_gets_its_network_and_loses_it() {
  let _alone = alone();
  let folder = TempDir::new().unwrap();
  let device = Device::create(TUNNEL).unwrap();
  let tunnel = device.luid();
  let machine = Machine::start(&Folder::at(folder.path()).unwrap(), TestNetwork { cards: Vec::new() }).unwrap();
  run(&machine, PreInit, &simple());
  run(&machine, Connect, &simple());

  // At once, without a wait.
  let socket = UdpSocket::bind("198.18.0.2:0").unwrap();
  assert_eq!(over("198.18.0.9"), tunnel);
  assert_eq!(over("198.19.0.9"), tunnel);
  assert_eq!(interface_row(tunnel, false).unwrap().NlMtu, 1400);
  let mut row = address_row(tunnel, ip("198.18.0.2"));
  #[expect(unsafe_code, reason = "a call of Windows")]
  // SAFETY: the row names the address, and the call fills the rest.
  done(unsafe { GetUnicastIpAddressEntry(&raw mut row) }).unwrap();
  assert_eq!((row.DadState, row.OnLinkPrefixLength), (IpDadStatePreferred, 32));
  let made = ["198.18.0.0/16", "198.19.0.0/16"].map(|to| on(tunnel, to, "0.0.0.0"));
  assert!(made.iter().all(|route| routes().contains(route)));
  drop(socket);

  run(&machine, AttemptReconnect, &simple());
  run(&machine, Disconnect, &simple());
  assert!(!made.iter().any(|route| routes().contains(route)));
  assert!(UdpSocket::bind("198.18.0.2:0").is_err());
  run(&machine, Disconnect, &simple());

  // The rest goes with the adapter.
  drop(device);
  until("the adapter is gone", || {
    !routes().iter().any(|route| route.interface == tunnel)
  });
}

#[test]
#[ignore = "makes two adapters"]
fn the_gateway_and_the_exclusions_stay_on_the_card() {
  let _alone = alone();
  let folder = TempDir::new().unwrap();
  let (card_device, card) = card();
  let before = routes();
  let device = Device::create(TUNNEL).unwrap();
  let env = env("198.19.7.7");
  let start = || Machine::start(&Folder::at(folder.path()).unwrap(), TestNetwork { cards: vec![card] }).unwrap();
  let machine = start();
  let kept = |router: &str| BTreeSet::from(["198.19.7.7/32", "198.19.5.0/24"].map(|to| on(card, to, router)));
  let on_the_card = || {
    let all = routes().into_iter().filter(|route| route.interface == card);
    all.filter(|route| !before.contains(route)).collect::<BTreeSet<_>>()
  };

  run(&machine, Connect, &env);
  assert_eq!(on_the_card(), kept("198.19.255.254"));
  assert_eq!(ours(), kept("198.19.255.254"));
  assert_eq!(over("198.19.7.7"), card);
  assert_eq!(over("198.19.5.9"), card);
  assert_eq!(over("198.19.7.8"), device.luid());

  // Nothing changed.
  run(&machine, AttemptReconnect, &env);
  assert_eq!(on_the_card(), kept("198.19.255.254"));

  // A route that is lost comes back.
  let pin = on(card, "198.19.7.7/32", "198.19.255.254");
  assert!(IpHelper.delete_route(&pin).unwrap());
  assert_eq!(over("198.19.7.7"), device.luid());
  run(&machine, AttemptReconnect, &env);
  assert_eq!(over("198.19.7.7"), card);

  // Another network on the same card.
  let other = on(card, "198.19.0.0/16", "198.19.255.253");
  assert!(IpHelper.add_route(&other, 0).unwrap());
  let old = on(card, "198.19.0.0/16", "198.19.255.254");
  assert!(IpHelper.delete_route(&old).unwrap());
  run(&machine, AttemptReconnect, &env);
  let mut expected = kept("198.19.255.253");
  expected.insert(other);
  assert_eq!(on_the_card(), expected);

  // A process that dies takes only its adapter along, and the next one takes back
  // the rest.
  drop(machine);
  drop(device);
  assert_eq!(over("198.19.7.7"), card);
  let machine = start();
  let theirs = on(card, "198.19.6.0/24", "198.19.255.254");
  assert_eq!(on_the_card(), BTreeSet::from([other]));
  assert!(routes().contains(&theirs));

  // The adapter of the tunnel goes before the end, and somebody makes a route to
  // the gateway that differs only in its next hop.
  let device = Device::create(TUNNEL).unwrap();
  run(&machine, Connect, &env);
  drop(device);
  let twin = on(card, "198.19.7.7/32", "198.19.255.200");
  assert!(IpHelper.add_route(&twin, 0).unwrap());
  run(&machine, Disconnect, &env);
  assert_eq!(on_the_card(), BTreeSet::from([other, twin]));
  assert!(routes().contains(&theirs));
  assert!(IpHelper.delete_route(&twin).unwrap());

  // Ours is lost, and somebody makes the same one.
  let device = Device::create(TUNNEL).unwrap();
  run(&machine, Connect, &env);
  let pin = on(card, "198.19.7.7/32", "198.19.255.253");
  assert!(IpHelper.delete_route(&pin).unwrap());
  assert!(IpHelper.add_route(&pin, 0).unwrap());
  run(&machine, Disconnect, &env);
  assert_eq!(on_the_card(), BTreeSet::from([other, pin]));
  assert!(IpHelper.delete_route(&pin).unwrap());
  drop(device);

  // The card goes before the end, with the routes on it.
  let _device = Device::create(TUNNEL).unwrap();
  run(&machine, Connect, &env);
  assert_eq!(over("198.19.7.7"), card);
  drop(card_device);
  run(&machine, Disconnect, &env);
  run(&machine, Disconnect, &env);
}

#[test]
#[ignore = "makes two adapters"]
fn an_address_that_another_adapter_has_ends_the_start() {
  let _alone = alone();
  let folder = TempDir::new().unwrap();
  let (_card, card) = card();
  IpHelper.add_address(card, ip("198.18.0.2")).unwrap();
  let _device = Device::create(TUNNEL).unwrap();
  let machine = Machine::start(&Folder::at(folder.path()).unwrap(), TestNetwork { cards: vec![card] }).unwrap();
  let status = machine.run(Connect, &simple());
  assert!(
    matches!(&status, NotStarted(why) if why.contains("an adapter has it already")),
    "{status:?}"
  );
  run(&machine, Disconnect, &simple());
}

/// Adapters of Wintun, as few calls as these tests need.
pub mod device {
  use std::{
    ffi::{CStr, c_void},
    io,
    mem::transmute_copy,
    os::windows::ffi::OsStrExt as _,
    ptr::null_mut,
  };

  use windows_sys::{
    Win32::{
      Foundation::{FARPROC, HMODULE},
      NetworkManagement::Ndis::NET_LUID_LH,
      System::LibraryLoader::{
        GetProcAddress, LOAD_LIBRARY_SEARCH_DLL_LOAD_DIR, LOAD_LIBRARY_SEARCH_SYSTEM32, LoadLibraryExW,
      },
    },
    core::{GUID, PCWSTR},
  };

  type Handle = *mut c_void;

  /// An adapter that is connected. It goes with this, or with the process.
  pub struct Device {
    module: HMODULE,
    adapter: Handle,
    session: Handle,
  }

  /// # Safety
  /// `F` is the type of the function `name` of the DLL.
  #[expect(unsafe_code, reason = "finds a function of a DLL")]
  unsafe fn function<F: Copy>(module: HMODULE, name: &CStr) -> F {
    const { assert!(size_of::<F>() == size_of::<FARPROC>()) };
    // SAFETY: a loaded module, a name with a zero at its end, and the type that
    // the caller vouches for.
    unsafe {
      let found = GetProcAddress(module, name.as_ptr().cast());
      assert!(found.is_some(), "{name:?} is missing");
      transmute_copy(&found)
    }
  }

  fn wide(text: &str) -> Vec<u16> {
    text.encode_utf16().chain([0]).collect()
  }

  impl Device {
    #[expect(unsafe_code, reason = "calls a DLL")]
    pub fn create(name: &str) -> io::Result<Device> {
      // Always the same ones, as Windows keeps a network profile for each.
      let guid = GUID::from_u128(match name {
        super::TUNNEL => 0x98a12e8c_def0_8d79_911c_b28d71a0895a,
        super::CARD => 0x91aab155_b4f8_8fe7_8f5c_84e4d56f3803,
        _ => return Err(io::ErrorKind::InvalidInput.into()),
      });
      let path = std::env::current_exe()?.with_file_name("wintun.dll");
      let path: Vec<u16> = path.as_os_str().encode_wide().chain([0]).collect();
      let search = LOAD_LIBRARY_SEARCH_DLL_LOAD_DIR | LOAD_LIBRARY_SEARCH_SYSTEM32;
      // SAFETY: texts with a zero at their end that live through the calls, and
      // the types of `wintun.h`.
      unsafe {
        let module = LoadLibraryExW(path.as_ptr(), null_mut(), search);
        if module.is_null() {
          return Err(io::Error::last_os_error());
        }
        let create: unsafe extern "system" fn(PCWSTR, PCWSTR, *const GUID) -> Handle =
          function(module, c"WintunCreateAdapter");
        let start: unsafe extern "system" fn(Handle, u32) -> Handle = function(module, c"WintunStartSession");
        let adapter = create(wide(name).as_ptr(), wide("GP Client").as_ptr(), &raw const guid);
        if adapter.is_null() {
          return Err(io::Error::last_os_error());
        }
        let session = start(adapter, 0x2_0000);
        let error = io::Error::last_os_error();
        let device = Device {
          module,
          adapter,
          session,
        };
        if session.is_null() { Err(error) } else { Ok(device) }
      }
    }

    #[expect(unsafe_code, reason = "calls a DLL")]
    pub fn luid(&self) -> u64 {
      let mut luid = NET_LUID_LH::default();
      // SAFETY: the type of `wintun.h`, and an adapter that is open.
      unsafe {
        let get: unsafe extern "system" fn(Handle, *mut NET_LUID_LH) = function(self.module, c"WintunGetAdapterLUID");
        get(self.adapter, &raw mut luid);
        luid.Value
      }
    }
  }

  impl Drop for Device {
    #[expect(unsafe_code, reason = "calls a DLL")]
    fn drop(&mut self) {
      // SAFETY: the types of `wintun.h`. Each is closed once, the session first.
      unsafe {
        let end: unsafe extern "system" fn(Handle) = function(self.module, c"WintunEndSession");
        let close: unsafe extern "system" fn(Handle) = function(self.module, c"WintunCloseAdapter");
        if !self.session.is_null() {
          end(self.session);
        }
        close(self.adapter);
      }
    }
  }
}
