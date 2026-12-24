use std::sync::mpsc::{Sender, channel};

use jiff::{Timestamp, tz::TimeZone};
use netdev::Interface;
use wmi::WMIError;

use super::{
  read::{ComputerStatus, EncryptableVolume, local, volume, with_default},
  *,
};
use crate::document::{Defender, Encryption, FullScan};

fn soon() -> Instant {
  Instant::now() + Duration::from_secs(20)
}

/// A source that answers when the test says so.
fn slow(source: &'static str) -> (Sender<()>, Asked<()>) {
  let (go, wait) = channel::<()>();
  let asked = ask(source, move || {
    let _ = wait.recv();
    Ok(())
  });
  (go, asked)
}

#[test]
fn a_source_that_fails_gives_nothing() {
  assert_eq!(ask("test: good", || Ok(7)).answer(soon()), Some(7));
  assert_eq!(ask("test: bad", || Err::<u8, _>("no".into())).answer(soon()), None);
  let panics = ask("test: panic", || -> Result<u8, Failure> { panic!("the reader") });
  assert_eq!(panics.answer(soon()), None);
}

#[test]
fn a_source_that_hangs_is_asked_once() {
  const SOURCE: &str = "test: hangs";
  let (go, first) = slow(SOURCE);
  let start = Instant::now();
  assert_eq!(first.answer(start + Duration::from_millis(50)), None);
  assert!(start.elapsed() < Duration::from_secs(10));

  let again = ask(SOURCE, || -> Result<(), Failure> { panic!("a second thread") });
  assert!(again.answer.is_none());
  assert_eq!(again.answer(soon()), None);

  // It can be asked again once it has ended.
  go.send(()).unwrap();
  let until = soon();
  while lock(&READING).contains(SOURCE) {
    assert!(Instant::now() < until);
    thread::sleep(Duration::from_millis(1));
  }
  assert_eq!(ask(SOURCE, || Ok(1)).answer(soon()), Some(1));
}

#[test]
fn a_failure_names_no_value() {
  for error in [
    WMIError::SerdeError("invalid type: string \"secret\"".into()),
    WMIError::ConvertDatetimeError("secret".into()),
  ] {
    assert_eq!(Failure::from(error).to_string(), "WMI gave an answer of another form");
  }
  let denied = Failure::from(WMIError::HResultError {
    hres: 0x8004_1003_u32 as i32,
  });
  assert_eq!(denied.to_string(), "WMI answered 0x80041003");

  let options = ["--host-id", "a", "--host-id", "secret"].map(str::to_owned);
  let error = report_for(&options).unwrap_err();
  assert_eq!(format!("{error:?}"), "the options are not understood");
}

/// The machine has an ID of its own, which no sign-in sends as it is.
#[test]
fn a_session_without_a_host_id_has_none_in_its_report() {
  assert!(!report_for(&[]).unwrap().contains("<host-id>"));
}

#[test]
fn a_time_of_wmi_becomes_that_of_the_clock() {
  let expected = |time: &str| {
    let time: Timestamp = time.parse().unwrap();
    Some(time.to_zoned_datetime(TimeZone::system()).datetime())
  };
  assert_eq!(local("20260130220500.123000+000"), expected("2026-01-30T22:05:00.123Z"));
  assert_eq!(local("20260130220500.000000+060"), expected("2026-01-30T21:05:00Z"));
  assert_eq!(local("20260130220500.000000-300"), expected("2026-01-31T03:05:00Z"));
  for none in [
    "",
    "2026",
    "16010101000000.000000+000",
    "20261330220500.000000+000",
    "20260130220500.000000",
  ] {
    assert_eq!(local(none), None, "{none}");
  }
}

#[test]
fn defender_says_what_it_knows() {
  let known = Defender::from(ComputerStatus {
    product_version: Some("4.18.1.1".into()),
    antivirus_signature_version: Some("1.2.3.4".into()),
    antivirus_enabled: Some(true),
    real_time_protection_enabled: Some(true),
    running_mode: Some("Normal".into()),
    full_scan_age: Some(3),
    full_scan_end_time: Some("20260130120000.000000+000".into()),
    ..ComputerStatus::default()
  });
  assert_eq!(known.version.as_deref(), Some("4.18.1.1"));
  assert_eq!((known.active, known.real_time), (Some(true), Some(true)));
  assert!(matches!(known.full_scan, Some(FullScan::At(time)) if time.year() == 2026));
  assert_eq!((known.engine, known.definitions_date), (None, None));

  let off = Defender::from(ComputerStatus {
    product_version: Some("0.0.0.0".into()),
    running_mode: Some("Passive Mode".into()),
    full_scan_age: Some(u32::MAX),
    ..ComputerStatus::default()
  });
  assert_eq!((off.version, off.active), (None, Some(false)));
  assert!(matches!(off.full_scan, Some(FullScan::Never)));

  let unknown = Defender::from(ComputerStatus {
    running_mode: Some(String::new()),
    ..ComputerStatus::default()
  });
  assert_eq!((unknown.active, unknown.enabled, unknown.real_time), (None, None, None));
  assert!(unknown.full_scan.is_none(), "it does not say that there was none");
}

#[test]
fn a_volume_has_the_state_that_windows_documents() {
  const NAME: &str = r"\\?\Volume{00000000-0000-0000-0000-000000000000}\";
  let of = |conversion_status, protection_status| {
    let volume = volume(EncryptableVolume {
      device_id: NAME.into(),
      drive_letter: Some("C:".into()),
      volume_type: Some(0),
      conversion_status,
      protection_status,
    });
    volume.map(|volume| (volume.encryption, volume.protected)).unwrap()
  };
  assert!(of(Some(1), Some(1)) == (Some(Encryption::Full), Some(true)));
  assert!(of(Some(1), Some(0)) == (Some(Encryption::Full), Some(false)));
  assert!(of(Some(0), Some(0)) == (Some(Encryption::None), Some(false)));
  for on_its_way in 2..=5 {
    assert!(of(Some(on_its_way), Some(0)).0 == Some(Encryption::Partial));
  }
  // Locked, and what no document has.
  assert!(of(Some(1), Some(2)) == (Some(Encryption::Full), None));
  assert!(of(Some(6), None) == (None, None));

  let named = |volume_type, letter: Option<&str>| {
    let volume = volume(EncryptableVolume {
      device_id: NAME.into(),
      drive_letter: letter.map(Into::into),
      volume_type: Some(volume_type),
      conversion_status: Some(0),
      protection_status: Some(0),
    });
    volume.map(|volume| volume.drive)
  };
  assert_eq!(named(1, Some("D:")).as_deref(), Some(r"D:\"));
  // It can be mounted in a folder, and the others must not speak for it.
  assert_eq!(named(1, None).as_deref(), Some(NAME));
  assert_eq!(named(2, Some("E:")), None, "a stick");
}

#[test]
fn the_tunnel_is_not_the_adapter_that_the_traffic_leaves_by() {
  let adapter = |index: u32, address: &str, gateway: bool, default: bool| Interface {
    index,
    name: format!("{{{index}}}"),
    ipv4: vec![format!("{address}/24").parse().unwrap()],
    gateway: gateway.then(netdev::NetworkDevice::new),
    default,
    ..Interface::dummy()
  };
  let default_of = |adapters: Vec<Interface>| {
    let adapters = with_default(adapters, Some("10.0.0.2"), None);
    let mut default = adapters.into_iter().filter(|adapter| adapter.default);
    let first = default.next().map(|adapter| adapter.name);
    assert!(default.next().is_none());
    first
  };
  let ethernet = || adapter(2, "192.0.2.2", true, false);
  assert_eq!(
    default_of(vec![adapter(1, "10.0.0.2", true, true), ethernet()]).as_deref(),
    Some("{2}")
  );
  assert_eq!(
    default_of(vec![ethernet(), adapter(3, "192.0.2.3", true, true)]).as_deref(),
    Some("{3}")
  );
  assert_eq!(default_of(vec![adapter(4, "192.0.2.4", false, false)]), None);
}
