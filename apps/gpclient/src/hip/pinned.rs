//! What a report says about given facts, byte for byte: the files in
//! `testdata/hip`. Only the order of the attributes in a tag is left open, which
//! changes from run to run.

use std::{fs, path::Path};

use super::{
  detectors::{BitdefenderInfo, ClamAvInfo, DefenderInfo, RealTimeProtection, SentinelInfo, UfwInfo},
  *,
};

fn host_info<'a>(os_vendor: &'a str, os_version: &'a str) -> HostInfo<'a> {
  HostInfo {
    os_vendor,
    os_version,
    host_id: "host-1".into(),
    host_name: "laptop <1>".into(),
    software_version: "1.2.3",
    domain: "corp.example.test".into(),
    network_interfaces: vec![
      NetworkInterface::new("eth0".into(), "The \"first\" & best".into())
        .with_mac(Some("02:00:00:00:00:01".into()))
        .with_ipv4(Some("192.0.2.2".into()))
        .with_ipv6(Some("2001:db8::2".into())),
      NetworkInterface::new("lo".into(), "lo".into()),
    ],
    defender: None,
    clamav: None,
    ufw: None,
    sentinel: None,
    bitdefender: None,
  }
}

/// Linux with every product, each with all that can be known, or with the least.
fn linux(all: bool) -> HostInfo<'static> {
  HostInfo {
    defender: Some(DefenderInfo {
      app_version: "101.24082.0004".into(),
      engine_version: "1.1.24080.4".into(),
      definitions_version: "1.417.333.0".into(),
      real_time_protection_enabled: RealTimeProtection { value: all },
    }),
    clamav: Some(ClamAvInfo {
      version: "1.0.7".into(),
      definitions_version: all.then(|| "27480".into()),
      real_time_protection: all,
    }),
    ufw: Some(UfwInfo {
      version: "0.36.2".into(),
      is_enabled: all,
    }),
    sentinel: Some(SentinelInfo {
      version: "25.2.2.14".into(),
      real_time_protection: all,
    }),
    bitdefender: Some(BitdefenderInfo {
      version: "7.10.0".into(),
      engine_version: all.then(|| "7.101851".into()),
      real_time_protection: all.then_some(false),
    }),
    ..host_info("Linux", "Linux Example 1")
  }
}

fn report(host_info: HostInfo<'_>) -> String {
  let template = HipReportTemplate {
    client_version: "6.3.0-33",
    generate_time: "02/01/2026 03:04:05".into(),
    day: "01".into(),
    month: "02".into(),
    year: "2026".into(),
    user_name: "alice & bob",
    host_info,
    md5: "0123456789abcdef0123456789abcdef",
  };
  format_xml(&template.render().unwrap()).unwrap()
}

/// `report` with the attributes of each tag in the order of their names.
fn sorted(report: &str) -> String {
  let sort = |line: &str| {
    // `<name first="1" second="2" />`, and no other line of the report.
    let tag = line.split_once(' ').filter(|(name, _)| !name.contains('>'));
    let Some((name, (attributes, end))) =
      tag.and_then(|(name, rest)| Some((name, rest.split_at(rest.rfind('"')? + 1))))
    else {
      return line.to_owned();
    };
    let mut attributes: Vec<_> = attributes.split_inclusive("\" ").map(str::trim_end).collect();
    attributes.sort_unstable();
    format!("{name} {}{end}", attributes.join(" "))
  };
  let lines = report.lines().map(|line| {
    let text = line.trim_start();
    format!("{}{}\n", &line[..line.len() - text.len()], sort(text))
  });
  lines.collect()
}

#[test]
fn the_reports_are_those_of_the_files() {
  let files = Path::new(env!("CARGO_MANIFEST_DIR")).join("testdata/hip");
  for (name, host_info) in [
    ("linux-all.xml", linux(true)),
    ("linux-least.xml", linux(false)),
    ("linux-none.xml", host_info("Linux", "Linux Example 1")),
    ("mac.xml", host_info("Apple", "Apple Mac OS X 1.2.3")),
    ("windows.xml", host_info("Microsoft", "Microsoft Windows 1 , 64-bit")),
  ] {
    let expected = fs::read_to_string(files.join(name)).unwrap();
    assert_eq!(sorted(&report(host_info)), expected, "{name}");
  }
}
