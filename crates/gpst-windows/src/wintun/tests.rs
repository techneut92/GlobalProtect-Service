use std::{
  fs,
  pin::pin,
  process::{self, Command},
  task::{Context, Poll, Waker},
};

use tokio::time::timeout;
use windows_sys::Win32::{
  Foundation::ERROR_ACCESS_DENIED,
  NetworkManagement::IpHelper::{ConvertInterfaceIndexToLuid, ConvertInterfaceLuidToAlias, ConvertInterfaceLuidToGuid},
};

use super::{fake::Fake, *};

/// Longer than anything here takes.
const LONG: Duration = Duration::from_secs(10);
/// Long enough for the event to be seen.
const SHORT: Duration = Duration::from_millis(50);
const MTU: usize = 1400;

fn block_on(test: impl Future<Output = ()>) {
  let runtime = tokio::runtime::Builder::new_current_thread().enable_all().build();
  runtime.unwrap().block_on(test);
}

fn read(device: &mut Device) -> Option<Vec<u8>> {
  device.read(MTU, <[u8]>::to_vec).unwrap()
}

async fn next(device: &mut Device) -> Vec<u8> {
  loop {
    timeout(LONG, device.readable()).await.expect("a packet stays behind");
    if let Some(packet) = read(device) {
      return packet;
    }
  }
}

#[test]
fn packets_come_in_order_and_an_empty_ring_is_left_alone() {
  block_on(async {
    let (mut device, fake) = Fake::device();
    assert_eq!(read(&mut device), None);
    for packet in [b"first", b"other"] {
      fake.arrives(packet);
    }
    assert_eq!(next(&mut device).await, b"first");
    // The event was set for both, and is seen once.
    assert_eq!(next(&mut device).await, b"other");
    assert_eq!(read(&mut device), None);
    assert_eq!(fake.lent(), 0);

    // One look at most for what was read already, and then nothing.
    let idle = async {
      loop {
        device.readable().await;
        assert_eq!(read(&mut device), None);
      }
    };
    let before = fake.reads();
    assert!(timeout(4 * SHORT, idle).await.is_err());
    assert!(fake.reads() <= before + 1, "it looks without end");
    fake.arrives(b"third");
    assert_eq!(next(&mut device).await, b"third");
  });
}

#[test]
fn who_stops_before_the_ring_is_empty_goes_on_without_another_packet() {
  block_on(async {
    const PACKETS: u32 = 50_000;
    let (mut device, fake) = Fake::device();
    let driver = thread::spawn(move || {
      for number in 0..PACKETS {
        fake.arrives(&number.to_be_bytes());
        // So that the ring runs empty now and then.
        match number % 1000 {
          0 => thread::sleep(Duration::from_millis(1)),
          100 | 500 | 501 | 900 => thread::yield_now(),
          _ => {}
        }
      }
      fake
    });
    let mut expected = 0..PACKETS;
    while !expected.is_empty() {
      timeout(LONG, device.readable()).await.expect("a packet stays behind");
      // As the driver of the engine does.
      for _ in 0..64 {
        let Some(packet) = read(&mut device) else { break };
        assert_eq!(packet, expected.next().unwrap().to_be_bytes());
      }
    }
    assert_eq!(driver.join().unwrap().lent(), 0);
  });
}

#[test]
fn a_wait_that_is_given_up_loses_no_packet() {
  block_on(async {
    let (mut device, fake) = Fake::device();
    assert_eq!(read(&mut device), None);
    {
      let mut wait = pin!(device.readable());
      let mut context = Context::from_waker(Waker::noop());
      assert_eq!(wait.as_mut().poll(&mut context), Poll::Pending);
      fake.arrives(b"packet");
      // The wait is told, and goes before it looks.
      thread::sleep(SHORT);
    }
    assert_eq!(next(&mut device).await, b"packet");
  });
}

#[test]
fn a_packet_beyond_the_mtu_is_dropped_whole_and_hides_none() {
  block_on(async {
    let (mut device, fake) = Fake::device();
    fake.arrives(&[1; MTU + 1]);
    fake.arrives(&[2; 65_535]);
    fake.arrives(&[3; MTU]);
    assert_eq!(next(&mut device).await, [3; MTU]);
    fake.arrives(&[4; MTU + 1]);
    assert_eq!(read(&mut device), None);
    assert_eq!(fake.lent(), 0, "it stays in the ring");
  });
}

#[test]
fn a_full_ring_takes_a_packet_later_and_one_of_a_wrong_length_never() {
  let (mut device, fake) = Fake::device();
  fake.has_room(2);
  assert!(device.write(b"first").unwrap());
  for wrong in [&[][..], &[0; 65_536]] {
    assert!(device.write(wrong).unwrap());
  }
  assert!(device.write(&[7; 65_535]).unwrap());
  assert!(!device.write(b"third").unwrap());
  assert!(!device.write(b"third").unwrap());
  assert_eq!(fake.takes(), [&b"first"[..], &[7; 65_535]]);
  assert!(device.write(b"third").unwrap());
  assert_eq!(fake.takes(), [b"third"]);
}

/// Writes `packet` and waits until the driver has to be woken.
async fn write_and_wait(device: &mut Device, packet: &[u8]) {
  assert!(device.write(packet).unwrap());
  timeout(LONG, device.unwoken()).await.expect("it is not woken");
}

#[test]
fn the_driver_is_woken_once_after_the_last_packet() {
  block_on(async {
    let (mut device, fake) = Fake::device();
    assert!(timeout(SHORT, device.unwoken()).await.is_err(), "nothing was written");
    for number in 0..100u8 {
      assert!(device.write(&[number]).unwrap());
    }
    let last = Instant::now();
    fake.takes();
    fake.misses_the_next();
    write_and_wait(&mut device, b"last").await;
    assert!(last.elapsed() >= WAKE_AFTER);
    assert!(fake.takes().is_empty(), "it is missed");
    device.wake().unwrap();
    assert_eq!(fake.takes(), [&b"last"[..], &WAKE]);
    assert!(
      timeout(SHORT, device.unwoken()).await.is_err(),
      "it goes on without end"
    );
  });
}

#[test]
fn a_full_ring_is_no_end_of_the_waking() {
  block_on(async {
    let (mut device, fake) = Fake::device();
    fake.has_room(1);
    write_and_wait(&mut device, b"packet").await;
    device.wake().unwrap();
    // Not at once, and again when there is room.
    let failed = Instant::now();
    timeout(LONG, device.unwoken()).await.unwrap();
    assert!(failed.elapsed() >= WAKE_AFTER / 2);
    assert_eq!(fake.takes(), [b"packet"]);
    device.wake().unwrap();
    assert_eq!(fake.takes(), [WAKE]);
  });
}

/// The driver looks at the first four bits and the length only, and the system
/// at the sum before anything else in it.
#[test]
fn what_wakes_the_driver_is_a_packet_that_the_system_drops() {
  assert!(WAKE.len() >= 20 && WAKE[0] >> 4 == 4);
  assert_eq!(usize::from(u16::from_be_bytes([WAKE[2], WAKE[3]])), WAKE.len());
  let words = WAKE
    .as_chunks()
    .0
    .iter()
    .map(|pair| u32::from(u16::from_be_bytes(*pair)));
  assert_ne!(words.sum::<u32>(), 0xffff);
}

#[test]
fn an_adapter_that_goes_wakes_who_waits_and_is_gone() {
  block_on(async {
    let (mut device, fake) = Fake::device();
    assert_eq!(read(&mut device), None);
    fake.fails(ERROR_HANDLE_EOF);
    timeout(LONG, device.readable()).await.unwrap();
    for error in [
      device.read(MTU, |_| ()).unwrap_err(),
      device.write(b"packet").unwrap_err(),
    ] {
      let error = error.to_string();
      assert!(
        error.starts_with("The adapter is gone") && error.contains("38"),
        "{error}"
      );
    }
    assert_eq!(fake.calls(), ["start"], "no new session");
  });
}

/// The driver has closed its handle by then, and the number can be that of
/// another one.
#[test]
fn the_session_of_an_adapter_that_was_taken_away_is_not_ended() {
  for noticed in [true, false] {
    let (mut device, fake) = Fake::device();
    fake.fails(ERROR_HANDLE_EOF);
    if noticed {
      device.read(MTU, |_| ()).unwrap_err();
    }
    drop(device);
    assert_eq!(fake.calls(), ["start", "close"], "noticed: {noticed}");
  }
}

#[test]
fn a_damaged_ring_gets_a_new_session_but_not_twice_in_a_second() {
  block_on(async {
    let (mut device, fake) = Fake::device();
    fake.fails(ERROR_INVALID_DATA);
    assert_eq!(read(&mut device), None);
    assert_eq!(fake.calls(), ["start", "end", "start"]);
    // The wait is for the event of the new one.
    fake.arrives(b"packet");
    assert_eq!(next(&mut device).await, b"packet");

    fake.fails(ERROR_INVALID_DATA);
    let error = device.read(MTU, |_| ()).unwrap_err().to_string();
    assert!(error.contains("damaged again"), "{error}");

    device.restarted = Instant::now().checked_sub(RESTART_PAUSE);
    assert_eq!(read(&mut device), None);
    fake.arrives(b"packet");
    assert_eq!(next(&mut device).await, b"packet");
    drop(device);
    assert_eq!(fake.calls(), ["start", "end", "start", "end", "start", "end", "close"]);
  });
}

#[test]
fn the_wait_ends_first_then_the_session_and_then_the_adapter() {
  let (device, fake) = Fake::device();
  assert_eq!(device.luid(), fake::LUID);
  // One wake-up is on its way.
  fake.arrives(b"packet");
  drop(device);
  assert_eq!(fake.calls(), ["start", "end", "close"]);
}

#[test]
fn an_adapter_that_cannot_be_made_says_why() {
  let error = Adapter::create(&fake::WINTUN, TEST, &guid(TEST)).err().unwrap();
  assert_eq!(error.kind(), io::ErrorKind::PermissionDenied);
  let code = format!("(os error {ERROR_ACCESS_DENIED})");
  assert!(error.to_string().contains(&code), "{error}");
}

#[test]
fn only_the_dll_that_we_know_is_loaded() {
  // A file with code, but another one.
  let program = std::env::current_exe().unwrap();
  let error = Wintun::load(&program).err().unwrap();
  assert_eq!(error.kind(), io::ErrorKind::InvalidData);
  assert!(error.to_string().contains("not the DLL of Wintun 0.14.1"), "{error}");
  let missing = program.with_file_name("no such file.dll");
  let error = Wintun::load(&missing).err().unwrap();
  assert_eq!(error.kind(), io::ErrorKind::NotFound);
  assert!(error.to_string().contains("no such file.dll"), "{error}");
}

/// Without loading it, as that alone can change the machine.
#[test]
fn the_check_looks_at_the_dll_beside_the_program() {
  let path = beside_the_program().unwrap();
  assert_eq!(path, std::env::current_exe().unwrap().with_file_name("wintun.dll"));
  match (check(), path.exists()) {
    (Ok(()), there) => assert!(there),
    (Err(error), _) => assert!(error.to_string().contains(path.to_str().unwrap()), "{error}"),
  }
}

#[test]
fn what_is_loaded_is_the_file_that_was_read_wherever_a_link_leads() {
  let folder = std::env::temp_dir().join(format!("gpst-windows-{}", process::id()));
  for name in ["ours", "other"] {
    fs::create_dir_all(folder.join(name)).unwrap();
    fs::write(folder.join(name).join("file"), name).unwrap();
  }
  let link = folder.join("link");
  let lead_to = |name| {
    let mut command = Command::new("cmd");
    let made = command.args(["/C", "mklink", "/J"]).args([&link, &folder.join(name)]);
    assert!(made.output().unwrap().status.success());
  };
  lead_to("ours");
  let file = File::open(link.join("file")).unwrap();
  fs::remove_dir(&link).unwrap();
  lead_to("other");
  let place = String::from_utf16(place(&file).unwrap().split(|unit| *unit == 0).next().unwrap()).unwrap();
  assert_eq!(fs::read(&place).unwrap(), b"ours", "{place}");
  assert_eq!(fs::read(link.join("file")).unwrap(), b"other");
  fs::remove_dir(&link).unwrap();
  fs::remove_dir_all(&folder).unwrap();
}

#[test]
#[ignore = "needs wintun.dll beside it, and for an administrator that can remove adapters of other programs"]
fn the_dll_has_every_function() {
  Wintun::get().unwrap();
  assert!(std::ptr::eq(Wintun::get().unwrap(), Wintun::get().unwrap()));
}

fn shown(guid: &GUID) -> String {
  let GUID {
    data1,
    data2,
    data3,
    data4,
  } = guid;
  format!(
    "{data1:08x}-{data2:04x}-{data3:04x}-{:016x}",
    u64::from_be_bytes(*data4)
  )
}

/// With another GUID the adapter is a new network to every user.
#[test]
fn each_name_keeps_its_guid() {
  assert_eq!(shown(&guid(PRODUCT)), "7fac8af5-6f49-8b5b-80a8f06e399e27b2");
  assert_eq!(shown(&guid(TEST)), "98a12e8c-def0-8d79-911cb28d71a0895a");
}

/// A device that every system has.
const ROOT: &str = r"HTREE\ROOT\0";

/// The name and the GUID of an interface that every system has.
#[expect(unsafe_code, reason = "asks the system")]
fn loopback() -> (String, GUID) {
  let mut luid = NET_LUID_LH::default();
  let mut guid = GUID::from_u128(0);
  let mut name = [0u16; 257];
  // SAFETY: each call fills what it is given, whose length it knows.
  let results = unsafe {
    [
      ConvertInterfaceIndexToLuid(1, &raw mut luid),
      ConvertInterfaceLuidToGuid(&raw const luid, &raw mut guid),
      ConvertInterfaceLuidToAlias(&raw const luid, name.as_mut_ptr(), name.len()),
    ]
  };
  assert_eq!(results, [NO_ERROR; 3]);
  let name = name.split(|unit| *unit == 0).next().unwrap();
  (String::from_utf16(name).unwrap(), guid)
}

#[test]
fn the_name_of_another_adapter_is_left_alone() {
  let (name, _) = loopback();
  assert_eq!(find(&name), None, "it is not ours");
  let start = Instant::now();
  let refused = wait_for_place(&name, &guid(&name), ROOT, LONG).unwrap_err();
  assert!(start.elapsed() < LONG, "it does not go by itself");
  assert_eq!(refused.kind(), io::ErrorKind::AlreadyExists);
  assert!(refused.to_string().contains(&name), "{refused}");
}

#[test]
fn an_adapter_of_ours_that_stays_is_not_taken_from_its_process() {
  // Loopback stands for it.
  let (name, guid) = loopback();
  assert!(known(&guid).is_some());
  let start = Instant::now();
  let error = wait_for_place(&name, &guid, ROOT, SHORT).unwrap_err();
  assert!(start.elapsed() >= SHORT);
  assert_eq!(error.kind(), io::ErrorKind::ResourceBusy);
  // Also when somebody gave it another name.
  let error = wait_for_place("no such adapter", &guid, ROOT, SHORT).unwrap_err();
  assert_eq!(error.kind(), io::ErrorKind::ResourceBusy);
}

#[test]
fn a_name_that_nobody_has_can_be_made() {
  let start = Instant::now();
  let guid = guid("no such adapter");
  wait_for_place("no such adapter", &guid, &device(&guid), LONG).unwrap();
  assert!(start.elapsed() < LONG);
  assert_eq!(find("no such adapter"), None);
}

/// As after a kill of the process that made it.
#[test]
fn an_adapter_of_ours_whose_device_is_gone_can_be_made_again() {
  // Loopback stands for the interface, which is up here and down then.
  let (name, interface) = loopback();
  let gone = device(&guid("no such adapter"));
  assert!(is_there(ROOT) && !is_there(&gone));
  let start = Instant::now();
  wait_for_place(&name, &interface, &gone, LONG).unwrap();
  assert!(start.elapsed() < LONG);
}

#[test]
fn the_device_has_the_guid_as_windows_writes_it() {
  assert_eq!(
    device(&guid(TEST)),
    r"SWD\Wintun\{98A12E8C-DEF0-8D79-911C-B28D71A0895A}"
  );
}
