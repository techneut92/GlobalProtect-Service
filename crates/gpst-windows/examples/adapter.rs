//! Makes a tun adapter on Windows, without the engine, and answers each ping to
//! a host in 198.18.0.0/15 itself. For an administrator, with `wintun.dll` beside
//! the program:
//!
//! `adapter [--for <seconds>] [--flood <packets>] [--delete-driver]`
//!
//! It makes an adapter of its own with a test name, and an address and a route on
//! that one. The DLL can also remove adapters and the driver of other programs
//! that use Wintun, see `wintun.rs`: look first whether there are any. After 60 s,
//! or the time given, it ends by itself and says what it left. Ctrl-C ends it
//! sooner. The driver that Windows installs for the first adapter stays, unless
//! `--delete-driver` removes it at the end.

#[cfg(windows)]
fn main() -> std::process::ExitCode {
  windows::main()
}

#[cfg(not(windows))]
fn main() {
  eprintln!("This adapter is for Windows");
}

#[cfg(windows)]
mod windows {
  use std::{
    io,
    mem::zeroed,
    net::{Ipv4Addr, UdpSocket},
    process::{ExitCode, exit},
    ptr::null_mut,
    slice, thread,
    time::{Duration, Instant},
  };

  use gpst_windows::wintun::{Device, TEST, delete_driver, find};
  use tokio::signal::windows::{ctrl_break, ctrl_c, ctrl_close};
  use windows_sys::Win32::{
    Foundation::{ERROR_FILE_NOT_FOUND, ERROR_NOT_FOUND, NO_ERROR, WIN32_ERROR},
    NetworkManagement::{
      IpHelper::{
        CreateIpForwardEntry2, CreateUnicastIpAddressEntry, FreeMibTable, GetIpForwardTable2, GetIpInterfaceEntry,
        GetUnicastIpAddressTable, InitializeIpForwardEntry, InitializeUnicastIpAddressEntry, MIB_IPFORWARD_ROW2,
        MIB_IPINTERFACE_ROW, MIB_UNICASTIPADDRESS_ROW, SetIpInterfaceEntry,
      },
      Ndis::NET_LUID_LH,
    },
    Networking::WinSock::{AF_INET, IpDadStatePreferred, SOCKADDR_INET},
  };

  /// For tests of network devices (RFC 2544), so no real host has an address in
  /// it.
  const RANGE: Ipv4Addr = Ipv4Addr::new(198, 18, 0, 0);
  const RANGE_LEN: u8 = 15;
  const ADDRESS: Ipv4Addr = Ipv4Addr::new(198, 18, 0, 2);
  const HOST: Ipv4Addr = Ipv4Addr::new(198, 18, 0, 9);
  /// Of the datagrams of the flood.
  const PORT: u16 = 9;
  const MTU: u32 = 1400;
  /// How many packets are read before the others get a turn, as in the engine.
  const BATCH: usize = 64;

  struct Options {
    time: Duration,
    flood: u32,
    delete_driver: bool,
  }

  fn options(mut given: impl Iterator<Item = String>) -> Option<Options> {
    let mut options = Options {
      time: Duration::from_secs(60),
      flood: 0,
      delete_driver: false,
    };
    while let Some(name) = given.next() {
      let mut number = || given.next()?.parse::<u32>().ok();
      match name.as_str() {
        "--for" => options.time = Duration::from_secs(number()?.into()),
        "--flood" => options.flood = number()?,
        "--delete-driver" => options.delete_driver = true,
        _ => return None,
      }
    }
    Some(options)
  }

  pub fn main() -> ExitCode {
    env_logger::builder().filter_level(log::LevelFilter::Info).init();
    let Some(options) = options(std::env::args().skip(1)) else {
      eprintln!("adapter [--for <seconds>] [--flood <packets>] [--delete-driver]");
      return ExitCode::from(2);
    };
    match left() {
      Ok(found) if found.is_empty() => {}
      found => {
        eprintln!("198.18.0.0/15 has to be free, so nothing was made: {found:?}");
        return ExitCode::FAILURE;
      }
    }
    // The adapter goes with the process, so it goes also when something hangs.
    let limit = options.time + Duration::from_secs(120);
    thread::spawn(move || {
      thread::sleep(limit);
      eprintln!("It hangs");
      exit(3);
    });
    let runtime = tokio::runtime::Builder::new_current_thread().enable_all().build();
    let result = runtime.and_then(|runtime| runtime.block_on(run(&options)));
    if let Err(error) = &result {
      eprintln!("It failed: {error}");
    }
    let gone = wait_until_gone();
    if options.delete_driver {
      match delete_driver() {
        Ok(()) => println!("The driver is removed"),
        Err(error) => eprintln!("{error}"),
      }
    }
    if result.is_ok() && gone {
      ExitCode::SUCCESS
    } else {
      ExitCode::FAILURE
    }
  }

  async fn run(options: &Options) -> io::Result<()> {
    // Before anything is made, since each would end the process otherwise.
    let (mut interrupt, mut stop, mut close) = (ctrl_c()?, ctrl_break()?, ctrl_close()?);
    let first = make("first")?;
    let start = Instant::now();
    drop(first);
    println!("The first adapter went in {} ms", start.elapsed().as_millis());
    let mut device = make("second")?;
    println!("It is found by its GUID: {}", find(TEST) == Some(device.luid()));
    set_up(NET_LUID_LH { Value: device.luid() })?;
    println!("ping {HOST} gets answers for {} s", options.time.as_secs());

    let packets = options.flood;
    let flood = (packets > 0).then(|| thread::spawn(move || flood(packets)));
    let mut seen = Seen::default();
    let end = tokio::time::sleep(options.time);
    tokio::pin!(end);
    loop {
      tokio::select! {
        () = device.readable() => {
          for _ in 0..BATCH {
            let Some(packet) = device.read(MTU as usize, <[u8]>::to_vec)? else { break };
            seen.handle(&mut device, packet)?;
          }
          tokio::task::yield_now().await;
        }
        () = &mut end => break,
        _ = interrupt.recv() => break,
        _ = stop.recv() => break,
        _ = close.recv() => break,
      }
    }
    let start = Instant::now();
    drop(device);
    println!("The second adapter went in {} ms", start.elapsed().as_millis());
    println!(
      "Answered {} packets of pings, {} found no room; {} other packets",
      seen.answered, seen.no_room, seen.other
    );
    if let Some(flood) = flood {
      let sent = flood.join().expect("the flood panicked")?;
      let last = seen.last.filter(|(number, _)| *number == packets - 1);
      let last = last.map(|(_, at)| at.saturating_duration_since(sent).as_micros());
      println!(
        "The flood: {} of {packets} datagrams were read, the last one {}",
        seen.datagrams,
        last.map_or("not".to_owned(), |after| format!("{after} us after it was sent"))
      );
    }
    Ok(())
  }

  fn make(which: &str) -> io::Result<Device> {
    let start = Instant::now();
    let device = Device::create(TEST)?;
    println!("The {which} creation took {} ms", start.elapsed().as_millis());
    Ok(device)
  }

  /// Sends numbered datagrams into the tunnel, in bursts, so that the ring runs
  /// empty between them. Gives the time of the last one, which is alone.
  fn flood(packets: u32) -> io::Result<Instant> {
    let socket = UdpSocket::bind((ADDRESS, 0))?;
    for number in 0..packets {
      if number % 1000 == 0 || number == packets - 1 {
        thread::sleep(Duration::from_millis(20));
      }
      socket.send_to(&number.to_be_bytes(), (HOST, PORT))?;
    }
    Ok(Instant::now())
  }

  #[derive(Default)]
  struct Seen {
    answered: usize,
    no_room: usize,
    datagrams: usize,
    /// The number of the last datagram, and when it was read.
    last: Option<(u32, Instant)>,
    other: usize,
  }

  impl Seen {
    fn handle(&mut self, device: &mut Device, mut packet: Vec<u8>) -> io::Result<()> {
      if answer(&mut packet) {
        if device.write(&packet)? {
          self.answered += 1;
        } else {
          self.no_room += 1;
        }
      } else if let Some(number) = flooded(&packet) {
        self.datagrams += 1;
        self.last = Some((number, Instant::now()));
      } else {
        self.other += 1;
      }
      Ok(())
    }
  }

  /// Makes the answer of `packet`, when it is a ping over IPv4 or a fragment of
  /// one. Each fragment gets an answer of its own: the system puts them together.
  fn answer(packet: &mut [u8]) -> bool {
    const ICMP: u8 = 1;
    let header = packet.first().map_or(0, |first| usize::from(first & 0x0f) * 4);
    if packet.len() < header + 8 || header < 20 || packet[0] >> 4 != 4 || packet[9] != ICMP {
      return false;
    }
    let first_fragment = u16::from_be_bytes([packet[6], packet[7]]) & 0x1fff == 0;
    if first_fragment {
      if packet[header] != 8 {
        return false;
      }
      packet[header] = 0;
      // The sum of the first two bytes went down by 0x0800, so its complement
      // goes up.
      let (sum, carry) = u16::from_be_bytes([packet[header + 2], packet[header + 3]]).overflowing_add(0x0800);
      let sum = sum + u16::from(carry);
      packet[header + 2..header + 4].copy_from_slice(&sum.to_be_bytes());
    }
    // The sum of the header does not depend on the order of the addresses.
    let (sources, destinations) = packet[12..20].split_at_mut(4);
    sources.swap_with_slice(destinations);
    true
  }

  /// The number of a datagram of [`flood`].
  fn flooded(packet: &[u8]) -> Option<u32> {
    let udp = packet.get(..2).is_some_and(|start| start == [0x45, 0]) && packet.get(9) == Some(&17);
    let port = packet.get(22..24)? == PORT.to_be_bytes();
    let number = packet.get(28..)?.try_into().ok()?;
    (udp && port).then_some(u32::from_be_bytes(number))
  }

  /// The MTU, the address and the route of the adapter.
  #[expect(unsafe_code, reason = "calls IP Helper")]
  fn set_up(luid: NET_LUID_LH) -> io::Result<()> {
    let start = Instant::now();
    // SAFETY: rows of numbers, for which zeros are valid, and which live through
    // the calls.
    unsafe {
      let mut interface: MIB_IPINTERFACE_ROW = zeroed();
      interface.Family = AF_INET;
      interface.InterfaceLuid = luid;
      // A new adapter can have no IPv4 for a moment.
      while let error @ (ERROR_NOT_FOUND | ERROR_FILE_NOT_FOUND) = GetIpInterfaceEntry(&raw mut interface) {
        if start.elapsed() > Duration::from_secs(5) {
          return done("The adapter has no IPv4", error);
        }
        thread::sleep(Duration::from_millis(10));
      }
      println!("It had IPv4 after {} ms", start.elapsed().as_millis());
      interface.NlMtu = MTU;
      // The value that comes with it is refused.
      interface.SitePrefixLength = 0;
      done("Cannot set the MTU", SetIpInterfaceEntry(&raw mut interface))?;

      let mut address: MIB_UNICASTIPADDRESS_ROW = zeroed();
      InitializeUnicastIpAddressEntry(&raw mut address);
      address.InterfaceLuid = luid;
      address.Address = socket_address(ADDRESS);
      address.OnLinkPrefixLength = 32;
      // Else it is not used before Windows looked for another one who has it.
      address.DadState = IpDadStatePreferred;
      done(
        "Cannot set the address",
        CreateUnicastIpAddressEntry(&raw const address),
      )?;

      let mut route: MIB_IPFORWARD_ROW2 = zeroed();
      InitializeIpForwardEntry(&raw mut route);
      route.InterfaceLuid = luid;
      route.DestinationPrefix.Prefix = socket_address(RANGE);
      route.DestinationPrefix.PrefixLength = RANGE_LEN;
      route.NextHop = socket_address(Ipv4Addr::UNSPECIFIED);
      route.Metric = 0;
      done("Cannot set the route", CreateIpForwardEntry2(&raw const route))?;
    }
    println!("The network was set up after {} ms", start.elapsed().as_millis());
    Ok(())
  }

  /// The addresses and routes in the range, on any interface.
  #[expect(unsafe_code, reason = "calls IP Helper")]
  fn left() -> io::Result<Vec<String>> {
    let mut found = Vec::new();
    // SAFETY: each table has as many rows as it says, of IPv4 only, and is freed
    // once.
    unsafe {
      let mut routes = null_mut();
      done("Cannot read the routes", GetIpForwardTable2(AF_INET, &raw mut routes))?;
      let rows = (&raw const (*routes).Table).cast();
      for row in slice::from_raw_parts::<MIB_IPFORWARD_ROW2>(rows, (*routes).NumEntries as usize) {
        let (to, len) = (ip(&row.DestinationPrefix.Prefix), row.DestinationPrefix.PrefixLength);
        if len >= RANGE_LEN && in_range(to) {
          found.push(format!("a route to {to}/{len}"));
        }
      }
      FreeMibTable(routes.cast());

      let mut addresses = null_mut();
      done(
        "Cannot read the addresses",
        GetUnicastIpAddressTable(AF_INET, &raw mut addresses),
      )?;
      let rows = (&raw const (*addresses).Table).cast();
      for row in slice::from_raw_parts::<MIB_UNICASTIPADDRESS_ROW>(rows, (*addresses).NumEntries as usize) {
        let address = ip(&row.Address);
        if in_range(address) {
          found.push(format!("the address {address}"));
        }
      }
      FreeMibTable(addresses.cast());
    }
    Ok(found)
  }

  /// Says whether anything of the adapter is left, once it had time to go.
  fn wait_until_gone() -> bool {
    let start = Instant::now();
    loop {
      let mut found = match left() {
        Ok(found) => found,
        Err(error) => vec![error.to_string()],
      };
      if find(TEST).is_some() {
        found.push(format!("the adapter {TEST}"));
      }
      if found.is_empty() {
        println!("Nothing is left, {} ms after the end", start.elapsed().as_millis());
        return true;
      }
      if start.elapsed() > Duration::from_secs(10) {
        eprintln!("LEFT: {}", found.join(", "));
        return false;
      }
      thread::sleep(Duration::from_millis(50));
    }
  }

  fn in_range(address: Ipv4Addr) -> bool {
    let network = |address: Ipv4Addr| address.to_bits() >> (32 - RANGE_LEN);
    network(address) == network(RANGE)
  }

  #[expect(unsafe_code, reason = "reads a union")]
  fn ip(address: &SOCKADDR_INET) -> Ipv4Addr {
    // SAFETY: each member is made of the same bytes.
    Ipv4Addr::from(unsafe { address.Ipv4.sin_addr.S_un.S_addr }.to_ne_bytes())
  }

  fn socket_address(ip: Ipv4Addr) -> SOCKADDR_INET {
    let mut address = SOCKADDR_INET::default();
    address.Ipv4.sin_family = AF_INET;
    address.Ipv4.sin_addr.S_un.S_addr = u32::from_ne_bytes(ip.octets());
    address
  }

  fn done(what: &str, result: WIN32_ERROR) -> io::Result<()> {
    if result == NO_ERROR {
      return Ok(());
    }
    let error = io::Error::from_raw_os_error(result.cast_signed());
    Err(io::Error::new(error.kind(), format!("{what}: {error}")))
  }

  #[cfg(test)]
  mod tests {
    use super::*;

    /// The sum of a header or a message with its sum in it is 0xffff.
    fn sum(data: &[u8]) -> u16 {
      let words = data
        .chunks(2)
        .map(|pair| u32::from(pair[0]) << 8 | u32::from(*pair.get(1).unwrap_or(&0)));
      let sum: u32 = words.sum();
      let sum = (sum & 0xffff) + (sum >> 16);
      (sum + (sum >> 16)) as u16
    }

    fn with_sum(mut data: Vec<u8>, at: usize) -> Vec<u8> {
      let sum = !sum(&data);
      data[at..at + 2].copy_from_slice(&sum.to_be_bytes());
      data
    }

    fn packet(protocol: u8, offset: u16, content: &[u8]) -> Vec<u8> {
      let mut header = vec![0x45, 0];
      header.extend((20 + content.len() as u16).to_be_bytes());
      header.extend([0, 7]);
      header.extend(offset.to_be_bytes());
      header.extend([64, protocol, 0, 0]);
      header.extend(ADDRESS.octets());
      header.extend(HOST.octets());
      [&with_sum(header, 10), content].concat()
    }

    fn ping(kind: u8, last: u8) -> Vec<u8> {
      with_sum(vec![kind, 0, 0, 0, 1, 2, 3, 4, 0xff, last], 2)
    }

    #[test]
    fn a_ping_gets_an_answer_with_the_right_sums() {
      // The last byte takes the sum through its carry.
      for last in 0..=u8::MAX {
        let mut answered = packet(1, 0, &ping(8, last));
        assert!(answer(&mut answered));
        assert_eq!(answered[12..20], [HOST.octets(), ADDRESS.octets()].concat());
        assert_eq!((sum(&answered[..20]), sum(&answered[20..])), (0xffff, 0xffff));
        assert_eq!((answered[20], answered[29]), (0, last));
      }
    }

    #[test]
    fn a_later_fragment_goes_back_as_it_is() {
      let content = [8; 16];
      let mut answered = packet(1, 0x2000 | 172, &content);
      assert!(answer(&mut answered));
      assert_eq!(answered[20..], content);
      assert_eq!(answered[16..20], ADDRESS.octets());
    }

    #[test]
    fn nothing_else_is_answered() {
      for mut other in [
        packet(1, 0, &ping(0, 0)),
        packet(17, 0, &[8; 16]),
        packet(1, 0, &[8; 4]),
        vec![0x60; 48],
        vec![0x41; 48],
        vec![0x45],
        vec![],
      ] {
        assert!(!answer(&mut other), "{other:?}");
      }
    }

    #[test]
    fn a_datagram_of_the_flood_has_its_number() {
      let udp = [&[1, 2, 0, 9, 0, 12, 0, 0][..], &77u32.to_be_bytes()].concat();
      assert_eq!(flooded(&packet(17, 0, &udp)), Some(77));
      assert_eq!(flooded(&packet(6, 0, &udp)), None);
      assert_eq!(flooded(&packet(17, 0, &[0; 12])), None);
      assert_eq!(flooded(&[]), None);
    }

    #[test]
    fn the_range_is_what_it_says() {
      for (address, inside) in [
        ("198.18.0.0", true),
        ("198.19.255.255", true),
        ("198.17.255.255", false),
        ("198.20.0.0", false),
      ] {
        assert_eq!(in_range(address.parse().unwrap()), inside, "{address}");
      }
      let address = socket_address(HOST);
      assert_eq!(ip(&address), HOST);
    }

    #[test]
    fn it_ends_after_a_minute_unless_told_otherwise() {
      let given = |text: &str| options(text.split_whitespace().map(str::to_owned));
      let usual = given("").unwrap();
      assert_eq!(
        (usual.time, usual.flood, usual.delete_driver),
        (Duration::from_secs(60), 0, false)
      );
      let all = given("--for 5 --flood 1000 --delete-driver").unwrap();
      assert_eq!(
        (all.time, all.flood, all.delete_driver),
        (Duration::from_secs(5), 1000, true)
      );
      for wrong in ["--for", "--for x", "--for -1", "5", "--other"] {
        assert!(given(wrong).is_none(), "{wrong}");
      }
    }
  }
}
