use jiff::civil::date;
use xmltree::{Element, XMLNode};

use super::*;

fn text(value: &str) -> Option<String> {
  Some(value.into())
}

fn product(name: &str, on: Option<bool>) -> Product {
  Product {
    name: name.into(),
    id: None,
    on,
  }
}

fn volume(drive: &str, encryption: Option<Encryption>, protected: Option<bool>) -> Volume {
  Volume {
    drive: drive.into(),
    encryption,
    protected,
  }
}

fn defender() -> Defender {
  Defender {
    version: text("4.18.1.1"),
    engine: text("1.1.2.2"),
    definitions: text("1.400.3.3"),
    definitions_date: Some(date(2026, 1, 30).at(22, 5, 0, 0)),
    enabled: Some(true),
    real_time: Some(true),
    active: Some(true),
    full_scan: Some(FullScan::At(date(2026, 1, 9).at(8, 7, 6, 0))),
  }
}

/// A machine of which all is known and good.
fn facts() -> Facts {
  Facts {
    now: date(2026, 2, 1).at(3, 4, 5, 0),
    md5: text("0123456789abcdef0123456789abcdef"),
    user_name: text("alice & bob"),
    client_version: text("6.3.0-33"),
    host_id: text("host-1"),
    host_name: text("laptop"),
    domain: text("corp.example.test"),
    os: text("Microsoft Windows 1 , 64-bit"),
    windows_version: text("10.0.1"),
    adapters: Some(vec![
      Adapter {
        name: "{TUNNEL}".into(),
        ipv4: vec!["10.0.0.2".into()],
        ..Adapter::default()
      },
      Adapter {
        name: "{ETHERNET}".into(),
        description: text("The \"first\" <adapter>"),
        mac: text("02-00-00-00-00-01"),
        ipv4: vec!["192.0.2.2".into(), "192.0.2.3".into()],
        ipv6: vec!["2001:db8::2".into()],
        default: true,
      },
    ]),
    products: Some(vec![product("Microsoft Defender Antivirus", Some(true))]),
    defender: Some(defender()),
    firewalls: Some(vec![product(WINDOWS_FIREWALL, Some(true))]),
    profiles: Some(vec![Some(true); 3]),
    volumes: Some(vec![volume("C:\\", Some(Encryption::Full), Some(true))]),
    update_agent_version: text("1300.1.2.3"),
    automatic_updates: Some(true),
    missing_updates: Some(vec![
      Update {
        title: "An update for this & that".into(),
        article: text("5000001"),
        severity: Some(3),
      },
      Update {
        title: "A driver".into(),
        article: None,
        severity: None,
      },
    ]),
  }
}

fn parsed(facts: &Facts) -> Element {
  Element::parse(document(facts).unwrap().as_bytes()).unwrap()
}

fn elements(parent: &Element) -> impl Iterator<Item = &Element> {
  parent.children.iter().filter_map(XMLNode::as_element)
}

/// The entries of the category `name`, or `None` when it is not there.
fn category(facts: &Facts, name: &str) -> Option<Vec<Element>> {
  let report = parsed(facts);
  let categories = report.get_child("categories").unwrap();
  let category = elements(categories).find(|entry| entry.attributes["name"] == name)?;
  let list = category.get_child("list").unwrap();
  Some(
    elements(list)
      .map(|entry| entry.get_child("ProductInfo").unwrap().clone())
      .collect(),
  )
}

fn child(parent: &Element, name: &str) -> Option<String> {
  let child = parent.get_child(name)?;
  Some(child.get_text().unwrap_or_default().into_owned())
}

fn attribute<'a>(product: &'a Element, name: &str) -> Option<&'a str> {
  product.get_child("Prod")?.attributes.get(name).map(String::as_str)
}

/// The name of each product, and what `state` says of it.
fn states(facts: &Facts, name: &str, state: &str) -> Vec<(String, Option<String>)> {
  let products = category(facts, name).unwrap();
  let named = products.iter().map(|product| {
    let name = attribute(product, "name").unwrap();
    (name.to_owned(), child(product, state))
  });
  named.collect()
}

fn real_time_of(facts: &Facts) -> Vec<(String, Option<String>)> {
  states(facts, "anti-malware", "real-time-protection")
}

fn state_of_firewalls(facts: &Facts) -> Vec<(String, Option<String>)> {
  states(facts, "firewall", "is-enabled")
}

fn said(products: &[(&str, Option<&str>)]) -> Vec<(String, Option<String>)> {
  let said = products.iter();
  said
    .map(|(name, state)| ((*name).into(), state.map(Into::into)))
    .collect()
}

#[test]
fn all_that_is_known_is_in_the_report() {
  assert_eq!(document(&facts()).unwrap(), include_str!("../../testdata/own-all.xml"));
}

#[test]
fn nothing_known_says_nothing() {
  let nothing = Facts {
    now: date(2026, 2, 1).at(3, 4, 5, 0),
    ..Facts::default()
  };
  assert_eq!(
    document(&nothing).unwrap(),
    include_str!("../../testdata/own-nothing.xml")
  );
}

#[test]
fn a_second_antivirus_leaves_defender_passive() {
  // Its own state is on there, and yet it stops nothing.
  let facts = Facts {
    products: Some(vec![
      product("Other Defender Suite", Some(true)),
      product("Windows Defender", Some(false)),
    ]),
    defender: Some(Defender {
      active: Some(false),
      ..defender()
    }),
    ..facts()
  };
  let expected = [("Other Defender Suite", Some("yes")), ("Windows Defender", Some("no"))];
  assert_eq!(real_time_of(&facts), said(&expected));

  // The Security Center knows nothing but a name and a state of the other.
  let other = &category(&facts, "anti-malware").unwrap()[0];
  for name in [
    "vendor", "version", "defver", "engver", "datemon", "dateday", "dateyear",
  ] {
    assert_eq!(attribute(other, name), None, "{name}");
  }
  assert_eq!(child(other, "last-full-scan-time"), None);
}

#[test]
fn one_source_that_says_no_turns_the_real_time_protection_of_defender_off() {
  let own = |change: fn(&mut Defender)| {
    let mut own = defender();
    change(&mut own);
    own
  };
  for (own, listed, expected) in [
    (own(|_| ()), Some(true), Some("yes")),
    (own(|_| ()), None, Some("yes")),
    (own(|_| ()), Some(false), Some("no")),
    (own(|own| own.real_time = Some(false)), Some(true), Some("no")),
    (own(|own| own.enabled = Some(false)), Some(true), Some("no")),
    (own(|own| own.active = Some(false)), Some(true), Some("no")),
    (own(|own| own.real_time = None), Some(true), Some("yes")),
    // That it is there does not say that it looks on.
    (own(|own| own.real_time = None), None, None),
    (Defender::default(), None, None),
  ] {
    let facts = Facts {
      products: Some(vec![product(DEFENDER, listed)]),
      defender: Some(own),
      ..Facts::default()
    };
    assert_eq!(real_time_of(&facts), said(&[(DEFENDER, expected)]));
  }
}

#[test]
fn defender_is_known_by_its_id() {
  let with = |name: &str, id: &str| Product {
    id: text(id),
    ..product(name, Some(true))
  };
  assert!(with("Any name", "{d68ddc3a-831f-4fae-9e44-da132c1acf46}").is_defender());
  assert!(!with(DEFENDER, "{00000000-0000-0000-0000-000000000000}").is_defender());
  assert!(product("Windows Defender", None).is_defender());
  assert!(!product("Bitdefender", None).is_defender());
}

#[test]
fn definitions_have_their_own_date_and_not_that_of_today() {
  let old = Facts {
    defender: Some(Defender {
      definitions_date: Some(date(2025, 3, 4).at(23, 0, 0, 0)),
      ..defender()
    }),
    ..facts()
  };
  let product = &category(&old, "anti-malware").unwrap()[0];
  let of = |product| ["datemon", "dateday", "dateyear"].map(|name| attribute(product, name));
  assert_eq!(of(product), [Some("03"), Some("04"), Some("2025")]);

  let unknown = Facts {
    defender: Some(Defender {
      definitions_date: None,
      ..defender()
    }),
    ..facts()
  };
  let product = &category(&unknown, "anti-malware").unwrap()[0];
  assert_eq!(of(product), [None; 3]);
}

#[test]
fn a_full_scan_that_never_was_differs_from_one_that_is_not_known() {
  for (full_scan, expected) in [
    (Some(FullScan::Never), text("n/a")),
    (None, None),
    (
      Some(FullScan::At(date(2026, 1, 2).at(3, 4, 5, 0))),
      text("01/02/2026 03:04:05"),
    ),
  ] {
    let facts = Facts {
      defender: Some(Defender {
        full_scan,
        ..defender()
      }),
      ..Facts::default()
    };
    let product = &category(&facts, "anti-malware").unwrap()[0];
    assert_eq!(child(product, "last-full-scan-time"), expected);
  }
}

#[test]
fn the_firewall_is_on_when_each_profile_is() {
  let (on, off) = (Some(true), Some(false));
  for (profiles, expected) in [
    (vec![on, on, on], Some("yes")),
    (vec![on, off, on], Some("no")),
    (vec![on, off, None], Some("no")),
    (vec![on, None, on], None),
    (vec![], None),
  ] {
    let facts = Facts {
      firewalls: Some(vec![product(WINDOWS_FIREWALL, on)]),
      profiles: Some(profiles),
      ..Facts::default()
    };
    assert_eq!(state_of_firewalls(&facts), said(&[(WINDOWS_FIREWALL, expected)]));
  }
}

#[test]
fn beside_another_firewall_that_of_windows_is_not_said_to_be_on() {
  let both = |other: Option<bool>, own: bool| Facts {
    firewalls: Some(vec![product("Other", other)]),
    profiles: Some(vec![Some(own); 3]),
    ..Facts::default()
  };
  const WINDOWS: &str = "Windows Firewall";
  for (facts, expected) in [
    (both(Some(true), true), [("Other", Some("yes")), (WINDOWS, None)]),
    (both(None, true), [("Other", None), (WINDOWS, None)]),
    (both(Some(true), false), [("Other", Some("yes")), (WINDOWS, Some("no"))]),
    (both(Some(false), true), [("Other", Some("no")), (WINDOWS, Some("yes"))]),
  ] {
    assert_eq!(state_of_firewalls(&facts), said(&expected));
  }
  // Nobody can tell whether there is another. A list that is empty does not
  // have that of Windows either, so it is not the whole.
  for firewalls in [None, Some(Vec::new())] {
    let facts = Facts {
      firewalls,
      ..both(None, true)
    };
    assert_eq!(state_of_firewalls(&facts), said(&[(WINDOWS, None)]));
  }
}

#[test]
fn the_security_center_knows_the_firewall_of_windows_too() {
  const WINDOWS: &str = "Windows Firewall";
  let (yes, no) = (Some(true), Some(false));
  for (listed, profiles, expected) in [
    (yes, Some(vec![yes; 3]), Some("yes")),
    (yes, Some(vec![yes, no, yes]), Some("no")),
    // Another one took its place.
    (no, Some(vec![yes; 3]), Some("no")),
    (None, Some(vec![yes; 3]), None),
    // It can be off in one profile.
    (yes, None, None),
    (no, None, Some("no")),
  ] {
    let facts = Facts {
      firewalls: Some(vec![
        Product {
          id: text("NULL"),
          ..product(WINDOWS, listed)
        },
        Product {
          id: text("{00000000-0000-0000-0000-000000000000}"),
          ..product("Other for Windows", None)
        },
      ]),
      profiles,
      ..Facts::default()
    };
    let expected = [("Other for Windows", None), (WINDOWS, expected)];
    assert_eq!(state_of_firewalls(&facts), said(&expected));
  }
}

#[test]
fn a_volume_is_encrypted_when_its_protection_is_on_too() {
  use Encryption::{Full, None as Plain, Partial};
  let volumes = [
    (Some(Full), Some(true), "encrypted"),
    // Suspended.
    (Some(Full), Some(false), "unencrypted"),
    (Some(Partial), Some(true), "partial"),
    (Some(Partial), Some(false), "unencrypted"),
    (Some(Plain), Some(false), "unencrypted"),
    (Some(Plain), None, "unencrypted"),
    (Some(Full), None, "unknown"),
    (None, Some(true), "unknown"),
    (None, None, "unknown"),
  ];
  for (encryption, protected, expected) in volumes {
    assert_eq!(volume("C:\\", encryption, protected).state(), expected);
  }
  // None is left out, so that no other volume speaks for it.
  let facts = Facts {
    volumes: Some(vec![volume("C:\\", Some(Full), Some(true)), volume("D:\\", None, None)]),
    ..Facts::default()
  };
  let product = &category(&facts, "disk-encryption").unwrap()[0];
  let drives = elements(product.get_child("drives").unwrap());
  let drives: Vec<_> = drives
    .map(|drive| ["drive-name", "enc-state"].map(|name| child(drive, name).unwrap()))
    .collect();
  assert_eq!(drives, [["C:\\", "encrypted"], ["D:\\", "unknown"]]);
}

/// An empty list of missing updates says that none is missing.
#[test]
fn updates_are_named_after_a_search_alone() {
  let searched = |missing_updates| Facts {
    automatic_updates: Some(true),
    missing_updates,
    ..Facts::default()
  };
  assert!(category(&searched(None), "patch-management").is_none());
  assert_eq!(
    category(&searched(Some(Vec::new())), "patch-management").unwrap().len(),
    1
  );
}

#[test]
fn a_source_that_failed_leaves_the_others_as_they_are() {
  let all = ["anti-malware", "disk-encryption", "firewall", "patch-management"];
  type Change = fn(&mut Facts);
  let without: [(&str, Change); 4] = [
    ("anti-malware", |facts| (facts.products, facts.defender) = (None, None)),
    ("disk-encryption", |facts| facts.volumes = None),
    ("firewall", |facts| (facts.firewalls, facts.profiles) = (None, None)),
    ("patch-management", |facts| facts.missing_updates = None),
  ];
  for (failed, change) in without {
    let mut facts = facts();
    change(&mut facts);
    for name in all {
      assert_eq!(
        category(&facts, name).is_none(),
        name == failed,
        "{name} without {failed}"
      );
    }
  }

  // One of the two that know Defender is enough for its entry.
  let facts = Facts {
    defender: None,
    ..facts()
  };
  let product = &category(&facts, "anti-malware").unwrap()[0];
  assert_eq!(child(product, "real-time-protection"), text("yes"));
  assert_eq!(attribute(product, "version"), None);
  assert_eq!(attribute(product, "datemon"), None);
}

#[test]
fn a_name_of_another_cannot_break_the_document() {
  let name = "A\u{0}\u{1b}\u{ffff} <b> & \"c\" 'd'\r\n]]>";
  let facts = Facts {
    host_name: text(name),
    products: Some(vec![product(name, None)]),
    ..Facts::default()
  };
  let report = parsed(&facts);
  assert_eq!(child(&report, "host-name"), text("A <b> & \"c\" 'd'\n]]>"));
  // In an attribute a new line reads as a space.
  let product = &category(&facts, "anti-malware").unwrap()[0];
  assert_eq!(attribute(product, "name"), Some("A <b> & \"c\" 'd' ]]>"));
}
