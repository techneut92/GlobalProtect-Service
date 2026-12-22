//! The HIP check, as every setup and the runs beside the tunnel do it: the
//! check, the wrapper that makes a report, and the report (design §3.9).

use super::{
  Core,
  conn::{Cx, Link, Request},
  io::{Action, HipError},
  out::Out,
  setup,
};
use crate::{Bytes, CoreConfig, Failure, Line, TaskId, Time, codec::xml, form, settings::Settings};

/// What a HIP check waits for.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum HipStep {
  /// Whether the gateway needs a report.
  Check,
  /// The wrapper's run, up to this time.
  Wrapper { task: TaskId, until: Time },
  /// The answer to the report.
  Report,
}

impl HipStep {
  /// Nobody waits for the step any more. Its exchange is the connection's.
  pub fn stop(self, out: &mut Out) {
    if let HipStep::Wrapper { task, until: _ } = self {
      out.push(Action::Abandon { task });
    }
  }
}

/// Asks the gateway whether it needs a report.
pub(super) fn start(link: &mut Link, cx: &mut Cx<'_>, settings: &Settings) -> HipStep {
  let body = form::hip_check(
    &cx.config.cookie,
    cx.csd_token,
    settings.addr.as_deref(),
    settings.addr6.as_deref(),
  );
  link.post(cx, Request::HipCheck, body, cx.config.limits.exchange);
  HipStep::Check
}

/// Takes the gateway's answer to `step`; the next step, or None once the
/// check is done. `first` is the first setup's.
pub(super) fn answered(
  step: HipStep,
  body: Option<&[u8]>,
  first: bool,
  cx: &mut Cx<'_>,
  settings: &Settings,
) -> Result<Option<HipStep>, Failure> {
  let mut lines = Vec::new();
  let needed = match step {
    HipStep::Check => xml::hip_check(body, &mut lines),
    HipStep::Report => xml::any_document(body, &mut lines).map(|()| false),
    // Nothing was asked of the gateway.
    HipStep::Wrapper { .. } => Err(Failure::Invalid),
  };
  cx.out.lines(lines);
  if !needed? {
    cx.out.line(match step {
      HipStep::Report => Line::info("HIP report submitted successfully."),
      _ => Line::debug("Gateway says no HIP report submission is needed."),
    });
    return Ok(None);
  }
  cx.out
    .line(Line::debug("Gateway says HIP report submission is needed."));
  if cx.config.hip.is_none() {
    if first {
      cx.out.line(Line::error(
        "Gateway requested a HIP report, but HIP reporting is not configured. \
         VPN connectivity may be disabled or limited without HIP report submission.",
      ));
    }
    return Ok(None);
  }
  let task = cx.out.task();
  cx.out.push(Action::RunHip {
    task,
    args: args(cx.config, cx.csd_token, settings),
    app_version: cx.config.app_version.clone(),
  });
  Ok(Some(HipStep::Wrapper {
    task,
    until: cx.now.after(cx.config.limits.hip_run),
  }))
}

/// Submits what the wrapper made.
pub(super) fn submit(
  result: Result<Bytes, HipError>,
  link: &mut Link,
  cx: &mut Cx<'_>,
  settings: &Settings,
) -> Result<HipStep, Failure> {
  let mut lines = Vec::new();
  let report = report(result, cx.config.limits.hip_output, &mut lines);
  cx.out.lines(lines);
  let body = form::hip_report(
    &cx.config.cookie,
    &report?.0,
    settings.addr.as_deref(),
    settings.addr6.as_deref(),
  )?;
  link.post(cx, Request::HipReport, body, cx.config.limits.exchange);
  Ok(HipStep::Report)
}

impl Core {
  /// The wrapper's run and when it is out of time. A setup and a run beside
  /// the tunnel are never there together.
  pub(super) fn hip_wrapper(&self) -> Option<(TaskId, Time)> {
    let step = match &self.setup {
      Some(setup::Step::Hip(_, step)) => Some(*step),
      _ => self.hip_step_beside(),
    };
    match step? {
      HipStep::Wrapper { task, until } => Some((task, until)),
      HipStep::Check | HipStep::Report => None,
    }
  }

  /// The wrapper's run ended; its task is known to have run.
  pub(super) fn hip_done(&mut self, task: TaskId, result: Result<Bytes, HipError>) {
    if self.hip_wrapper().is_none_or(|(running, _)| running != task) {
      return;
    }
    if self.setup.is_some() {
      self.setup_wrapper_done(result);
    } else {
      self.background_wrapper_done(result);
    }
  }

  pub(super) fn hip_on_time(&mut self) {
    let Some((task, _)) = self.hip_wrapper().filter(|(_, until)| self.now >= *until) else {
      return;
    };
    self.out.push(Action::Abandon { task });
    let limit = self.config.limits.hip_run.as_secs();
    self
      .out
      .line(Line::error(format!("HIP script timed out after {limit} s")));
    if self.setup.take().is_some() {
      self.setup_failed(Failure::Invalid);
    } else {
      self.background_ended(Err(Failure::Invalid));
    }
  }
}

/// The wrapper's arguments (`oc/gpst.c:1465-1469`, `:1563-1588`). A command
/// line is no place for a secret, so of the cookie only the fields a report
/// uses go there.
fn args(config: &CoreConfig, csd_token: &str, settings: &Settings) -> Vec<String> {
  let mut cookie = Vec::new();
  config.cookie.filter(
    &mut cookie,
    "portal,user,domain,computer,preferred-ip,preferred-ipv6",
    true,
  );
  let cookie = String::from_utf8_lossy(&cookie).into_owned();
  let options = [
    ("--client-version", Some(config.app_version.as_str())),
    ("--client-os", Some(config.client_os.name())),
    ("--os-version", Some(config.os_version.as_str())),
    ("--host-id", config.host_id.as_deref()),
    ("--cookie", Some(cookie.as_str())),
    ("--client-ip", settings.addr.as_deref()),
    ("--client-ipv6", settings.addr6.as_deref()),
    ("--md5", Some(csd_token)),
  ];
  options
    .into_iter()
    .filter_map(|(name, value)| Some([name, value?]))
    .flatten()
    .map(str::to_owned)
    .collect()
}

/// The report, or what the wrapper's failure means for the check. None of
/// them says anything about the gateway, so none is `OutOfReach`.
fn report(result: Result<Bytes, HipError>, most: usize, lines: &mut Vec<Line>) -> Result<Bytes, Failure> {
  let (line, failure) = match result {
    Ok(report) if report.0.len() > most => (too_big(most), Failure::HipTooBig),
    Ok(report) if report.0.is_empty() => ("HIP report is empty.".into(), Failure::Invalid),
    Ok(report) if report.0.contains(&0) => ("HIP report contains an embedded NUL byte.".into(), Failure::Invalid),
    Ok(report) => {
      lines.push(Line::info(format!(
        "HIP script completed successfully (report is {} bytes).",
        report.0.len()
      )));
      return Ok(report);
    }
    Err(HipError::TooBig) => (too_big(most), Failure::HipTooBig),
    Err(HipError::Exited(status)) => (
      format!("HIP script returned non-zero status: {status}"),
      Failure::Invalid,
    ),
    Err(HipError::Killed(signal)) => (
      format!("HIP script exited abnormally (signal {signal})"),
      Failure::Invalid,
    ),
    Err(HipError::NotStarted(error)) => (format!("Failed to run the HIP script: {error}"), Failure::Invalid),
  };
  lines.push(Line::error(line));
  Err(failure)
}

fn too_big(most: usize) -> String {
  format!("HIP report exceeds the {most}-byte output limit.")
}
