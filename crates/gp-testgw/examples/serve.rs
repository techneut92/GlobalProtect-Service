//! A gateway that runs on its own, for a client in another process. It listens
//! on 127.0.0.1 only:
//!
//! `serve [--for <seconds>] [--to <file>] [--suite <name>|none] [--sign-in]`
//! `[--route <network>] [--rekey <seconds>] [--esp-for <seconds>]`
//! `[--silent <from>-<until>] [--cut <seconds>] [--session-for <seconds>]`
//! `[--hip <file>]`
//!
//! The first lines are `port=`, `udp_port=`, `pin=` and `cookie=`, on standard
//! output, or alone in the file, which is there only when it is whole. What
//! happens goes to standard error. It ends after 600 s, or the time given.
//!
//! The client may have a real adapter: `ping 198.18.0.9` gets answers. So every
//! address and route is in 198.18.0.0/15, and it does not start with another
//! `--route`.
//!
//! - `--suite none` gives no ESP, so the tunnel goes over HTTPS.
//! - `--sign-in` takes any name and password, once.
//! - `--hip` asks for a HIP report and keeps the body of the last one in the file.
//! - `--rekey` is the time between two rekeys of a client that renews its keys at
//!   the interval of the gateway. By default the client does not.
//! - `--esp-for` is how long the gateway takes ESP after each configuration. ESP
//!   comes back with the next one: by default 120 s after the client lost it, and
//!   else at the time of `--rekey`. After two rekeys whose ESP failed within 10
//!   minutes the client stays on HTTPS, as it should.
//! - `--silent` stops all answers and new connections for a time.
//! - `--cut` closes the HTTPS connection of the tunnel. There is none while ESP
//!   carries it, and then nothing happens.
//! - `--session-for` is how long the gateway takes the cookie. The client sees
//!   the end of its session at the next rekey or connection, so give `--rekey` or
//!   `--cut` too.
//!
//! These three count from the first configuration, and the first two can come
//! more than once.

use std::{
  env, fs, io,
  net::Ipv4Addr,
  path::{Path, PathBuf},
  process::ExitCode,
  thread,
  time::Duration,
};

use gp_testgw::{
  At, Carrier, ConfigTemplate, Fault, Gateway, RequestKind, Setup, Suite, certs::pin, proxy::is_proxy_variable,
};

/// As a sign-in gives it. The gateway takes any.
const COOKIE: &str = "authcookie=0123456789abcdef0123456789abcdef&portal=gp-testgw&user=jdoe&computer=host";
/// A night with a load would fill the memory otherwise.
const PACKETS_KEPT: usize = 10_000;
const SECOND: Duration = Duration::from_secs(1);

struct Options {
  setup: Setup,
  time: Duration,
  to: Option<PathBuf>,
  hip: Option<PathBuf>,
}

fn seconds(text: &str) -> Result<Duration, String> {
  let seconds: u32 = text.parse().map_err(|_| format!("{text:?} is no number of seconds"))?;
  Ok(Duration::from_secs(seconds.into()))
}

fn suite(name: &str) -> Result<Option<Suite>, String> {
  if name == "none" {
    return Ok(None);
  }
  let named = |suite: &Suite| format!("{suite:?}").eq_ignore_ascii_case(&name.replace('-', ""));
  let suite = Suite::ALL.into_iter().find(named);
  suite.map(Some).ok_or_else(|| {
    format!(
      "{name:?} is no suite: none, or without regard to case and hyphens one of {:?}",
      Suite::ALL
    )
  })
}

fn options(mut given: impl Iterator<Item = String>) -> Result<Options, String> {
  let mut setup = Setup {
    packets_kept: Some(PACKETS_KEPT),
    ..Setup::default().config(|_| ConfigTemplate::on_an_adapter())
  };
  let (mut time, mut to, mut hip, mut routes) = (Duration::from_secs(600), None, None, Vec::new());
  while let Some(name) = given.next() {
    let mut value = || given.next().ok_or_else(|| format!("{name} needs a value"));
    match name.as_str() {
      "--for" => time = seconds(&value()?)?,
      "--to" => to = Some(value()?.into()),
      "--suite" => setup.esp = suite(&value()?)?,
      "--sign-in" => setup = setup.sign_in(),
      "--hip" => {
        hip = Some(value()?.into());
        setup = setup.fault(Fault::HipReportNeeded);
      }
      "--route" => routes.push(value()?),
      "--rekey" => {
        let every = seconds(&value()?)?;
        setup = setup.config(|config| config.rekey_every(every));
      }
      "--esp-for" => {
        let after = seconds(&value()?)?;
        setup = setup.fault(Fault::EspIgnored {
          from: At::EachConfig { from: 1, after },
        });
      }
      "--silent" => {
        let value = value()?;
        let (from, until) = value.split_once('-').unwrap_or_default();
        let (from, until) = (seconds(from)?, seconds(until)?);
        if from >= until {
          return Err(format!("--silent {value} ends before it begins"));
        }
        setup = setup.fault(Fault::Outage {
          from: At::Config(1, from),
          until: At::Config(1, until),
        });
      }
      "--cut" => {
        let after = seconds(&value()?)?;
        setup = setup.fault(Fault::CloseTunnel {
          at: At::Config(1, after),
        });
      }
      "--session-for" => {
        let after = seconds(&value()?)?;
        setup = setup.fault(Fault::SessionEnded {
          from: At::Config(1, after),
        });
      }
      _ => return Err(format!("{name:?} is no option")),
    }
  }
  if !routes.is_empty() {
    setup.config.access_routes = routes;
  }
  Ok(Options { setup, time, to, hip })
}

/// Whether `text` is a network in 198.18.0.0/15, without bits behind its prefix.
fn in_range(text: &str) -> bool {
  let Some((address, length)) = text.split_once('/') else {
    return false;
  };
  let (Ok(address), Ok(length @ 15..=32)) = (address.parse::<Ipv4Addr>(), length.parse::<u32>()) else {
    return false;
  };
  let bits = u32::from(address);
  bits >> 17 == u32::from(Ipv4Addr::new(198, 18, 0, 0)) >> 17 && bits.trailing_zeros() >= 32 - length
}

/// Refuses what would change more on the client's machine than its way to
/// 198.18.0.0/15. Each setting is named here, so that a new one is looked at too.
fn check(setup: &Setup) -> Result<(), String> {
  let ConfigTemplate {
    ssl_tunnel_url: _,
    ip_address,
    netmask,
    ip_address_v6,
    gw_address,
    gw_address_v6,
    timeout: _,
    lifetime: _,
    mtu: _,
    dns,
    access_routes,
    extra,
  } = &setup.config;
  let hosts = [ip_address, gw_address].into_iter().flatten();
  let networks = hosts.map(|address| format!("{address}/32"));
  if let Some(network) = networks
    .chain(access_routes.iter().cloned())
    .find(|text| !in_range(text))
  {
    return Err(format!("{network:?} is no network in 198.18.0.0/15"));
  }
  if access_routes.is_empty() {
    return Err("without a route the client takes the default route".into());
  }
  let more = [
    ("a netmask", netmask.as_deref() != Some("255.255.255.255")),
    ("IPv6", ip_address_v6.is_some() || gw_address_v6.is_some()),
    ("a DNS server", !dns.is_empty()),
    ("another element", !extra.is_empty()),
    ("a load balancer", setup.nlb.is_some()),
  ];
  match more.into_iter().find(|(_, set)| *set) {
    Some((what, _)) => Err(format!("{what} is more than a client with an adapter may get")),
    None => Ok(()),
  }
}

/// A file that a script waits for, so it is never there in part.
fn write(path: &Path, text: &str) -> io::Result<()> {
  let mut part = path.as_os_str().to_owned();
  part.push(".part");
  fs::write(&part, text)?;
  fs::rename(part, path)
}

fn run(options: Options) -> io::Result<()> {
  let gateway = Gateway::start(options.setup);
  let lines = format!(
    "port={}\nudp_port={}\npin={}\ncookie={COOKIE}\n",
    gateway.port(),
    gateway.udp_port(),
    pin(&gateway.certificates().valid.cert)
  );
  match &options.to {
    Some(path) => write(path, &lines)?,
    None => print!("{lines}"),
  }

  let (mut last, mut told) = ((0, 0, None), 0);
  loop {
    let left = options.time.saturating_sub(gateway.elapsed());
    thread::sleep(left.min(SECOND));
    // A look at the records, since a copy of them has every request.
    gateway.wait(Duration::ZERO, |records| {
      let data = records.arrivals.iter().rev().find(|arrival| !arrival.probe);
      let now = (
        records.connections.len(),
        records.configs.len(),
        data.map(|arrival| arrival.carrier),
      );
      if now != last {
        let carrier = match now.2 {
          Some(Carrier::Esp) => "over ESP",
          Some(Carrier::Tls) => "over HTTPS",
          None => "not seen",
        };
        eprintln!(
          "{} s: connection {}, configuration {}, data {carrier}",
          gateway.elapsed().as_secs(),
          now.0,
          now.1
        );
        last = now;
      }
      for violation in &records.violations[told..] {
        eprintln!("The client did something wrong: {violation}");
      }
      told = records.violations.len();
      Some(())
    });
    if left.is_zero() {
      break;
    }
  }
  let records = gateway.stop();
  let mut requests = records
    .connections
    .iter()
    .flat_map(|connection| &connection.requests)
    .rev();
  let report = requests.find(|request| request.kind == RequestKind::HipReport);
  if let (Some(path), Some(report)) = (&options.hip, report) {
    fs::write(path, &report.http.body)?;
  }
  eprintln!(
    "{} packets came and {} went. ESP that was not taken: {:?}",
    records.forgotten_arrivals + records.arrivals.len(),
    records.forgotten_departures + records.departures.len(),
    records.esp
  );
  Ok(())
}

fn main() -> ExitCode {
  let options = options(env::args().skip(1)).and_then(|options| check(&options.setup).map(|()| options));
  let options = match options {
    Ok(options) => options,
    Err(error) => {
      eprintln!("{error}\nThe options are described at the top of examples/serve.rs");
      return ExitCode::from(2);
    }
  };
  // The gateway does not start where a proxy of the machine could be used.
  for (name, _) in env::vars_os().filter(|(name, _)| is_proxy_variable(name)) {
    // SAFETY: there is no other thread yet.
    unsafe { env::remove_var(name) };
  }
  match run(options) {
    Ok(()) => ExitCode::SUCCESS,
    Err(error) => {
      eprintln!("It failed: {error}");
      ExitCode::FAILURE
    }
  }
}

#[cfg(test)]
mod tests {
  use std::process;

  use super::*;

  fn read(text: &str) -> Result<Options, String> {
    let options = options(text.split_whitespace().map(str::to_owned))?;
    check(&options.setup).map(|()| options)
  }

  fn refused(text: &str) -> String {
    read(text).err().unwrap_or_else(|| panic!("{text} is taken"))
  }

  #[test]
  fn without_options_only_the_range_goes_into_the_tunnel() {
    let options = read("").unwrap();
    assert_eq!(options.setup.config.access_routes, ["198.18.0.0/15"]);
    assert_eq!(options.time, Duration::from_secs(600));
    assert!(options.setup.packets_kept.is_some() && options.setup.faults.is_empty());
  }

  #[test]
  fn a_route_outside_the_range_is_refused() {
    let routes = "--route 198.18.4.0/24 --route 198.19.255.255/32";
    let options = read(routes).unwrap();
    assert_eq!(
      options.setup.config.access_routes,
      ["198.18.4.0/24", "198.19.255.255/32"]
    );
    for route in [
      "0.0.0.0/0",
      "0.0.0.0",
      "::/0",
      "10.0.0.0/8",
      "198.18.0.0/14",
      "198.16.0.0/15",
      "198.20.0.0/16",
      "198.18.0.0",
      "198.18.0.0/",
      "198.18.0.0/-1",
      "198.18.0.0/0",
      "198.18.0.0/33",
      "198.18.0.1/24",
      "198.18.0.0/255.254.0.0",
      "198.18.0.0/15,0.0.0.0/0",
    ] {
      let error = refused(&format!("--route 198.18.4.0/24 --route {route}"));
      assert!(error.contains(route), "{error}");
    }
  }

  #[test]
  fn a_configuration_with_more_than_the_range_is_refused() {
    let changes: [fn(&mut Setup); 9] = [
      |setup| setup.config = ConfigTemplate::default(),
      |setup| setup.config.access_routes.clear(),
      |setup| setup.config.ip_address = Some("10.0.0.2".into()),
      |setup| setup.config.gw_address = Some("10.99.0.1".into()),
      |setup| setup.config.netmask = Some("255.0.0.0".into()),
      |setup| setup.config = setup.config.clone().dual_stack(),
      |setup| setup.config.dns = vec!["198.18.0.53".into()],
      |setup| setup.config.extra = "<dns><member>198.18.0.53</member></dns>".into(),
      |setup| setup.nlb = Some(Default::default()),
    ];
    for (index, change) in changes.into_iter().enumerate() {
      let mut setup = read("").unwrap().setup;
      change(&mut setup);
      assert!(check(&setup).is_err(), "change {index}");
    }
  }

  #[test]
  fn each_option_does_what_it_says() {
    let options = "--for 5 --to file --suite aes128-gcm16 --rekey 300 --esp-for 200 --silent 60-90 --cut 7 --cut 8";
    let options = read(&format!("{options} --session-for 100")).unwrap();
    assert_eq!(options.time, Duration::from_secs(5));
    assert_eq!(options.to, Some("file".into()));
    assert_eq!(options.setup.esp, Some(Suite::Aes128Gcm16));
    assert_eq!(options.setup.config.timeout.as_deref(), Some("360"));
    let after = |seconds| At::Config(1, Duration::from_secs(seconds));
    assert_eq!(
      options.setup.faults,
      [
        Fault::EspIgnored {
          from: At::EachConfig {
            from: 1,
            after: Duration::from_secs(200)
          }
        },
        Fault::Outage {
          from: after(60),
          until: after(90)
        },
        Fault::CloseTunnel { at: after(7) },
        Fault::CloseTunnel { at: after(8) },
        Fault::SessionEnded { from: after(100) },
      ]
    );
    assert_eq!(read("--suite none").unwrap().setup.esp, None);
    assert_eq!(read("--sign-in").unwrap().setup, read("").unwrap().setup.sign_in());
  }

  #[test]
  fn a_wrong_option_is_refused() {
    for text in [
      "--rekey",
      "--rekey soon",
      "--rekey -1",
      "--suite des",
      "--silent 5",
      "--silent 5-",
      "--silent 5-5",
      "--listen 0.0.0.0",
      "file",
    ] {
      refused(text);
    }
  }

  #[test]
  fn it_writes_the_file_and_ends_by_itself() {
    let file = env::temp_dir().join(format!("gp-testgw-serve-{}", process::id()));
    let mut options = read("--for 0").unwrap();
    options.to = Some(file.clone());
    run(options).unwrap();
    let text = fs::read_to_string(&file).unwrap();
    fs::remove_file(&file).unwrap();
    let lines: Vec<_> = text.lines().map(|line| line.split_once('=').unwrap()).collect();
    let names: Vec<_> = lines.iter().map(|(name, _)| *name).collect();
    assert_eq!(names, ["port", "udp_port", "pin", "cookie"]);
    assert!(lines[..2].iter().all(|(_, port)| port.parse::<u16>().unwrap() > 0));
    assert!(lines[2].1.starts_with("pin-sha256:"));
    assert_eq!(lines[3].1, COOKIE);
  }
}
