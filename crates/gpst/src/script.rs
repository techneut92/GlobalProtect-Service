//! Runs of the vpnc-script (design §5.3), and the program that stands for a
//! tun device (§5.1).

use std::{
  ffi::OsStr,
  io,
  os::{
    fd::AsRawFd as _,
    unix::{net::UnixDatagram, process::ExitStatusExt as _},
  },
  process::{ExitStatus, Stdio},
  time::Duration,
};

use gpst_core::core::{ScriptReason, ScriptStatus};
use log::warn;
use tokio::{
  process::{Child, Command},
  time::{sleep, timeout},
};

use crate::{hip::kill_group, tun::Tun};

/// When a script that still runs gets a line.
pub const SLOW: Duration = Duration::from_secs(10);
/// How long a program that stands for the device has to end by itself
/// (`oc/tun.c:635-650`).
const PROGRAM_STOPS: Duration = Duration::from_secs(2);
/// How often a program is asked whether it ended.
const PROGRAM_POLL: Duration = Duration::from_millis(20);

/// What to set in a child's environment, or with None to remove.
pub type Env = Vec<(String, Option<String>)>;

fn shell(command: &OsStr, env: &Env) -> Command {
  let mut shell = Command::new("/bin/sh");
  shell.arg("-c").arg(command).stdin(Stdio::null());
  for (name, value) in env {
    match value {
      Some(value) => shell.env(name, value),
      None => shell.env_remove(name),
    };
  }
  shell
}

/// Runs `script` until it ends: nothing stops a script, as it changes the
/// network step by step. A Ctrl-C in a terminal goes to the whole process group
/// of gpclient, so the script has one of its own.
pub async fn run(script: &OsStr, reason: ScriptReason, mut env: Env, slow: Duration) -> ScriptStatus {
  env.push(("reason".to_owned(), Some(reason.name().to_owned())));
  let child = shell(script, &env).process_group(0).spawn();
  let ended = match child {
    Ok(mut child) => tokio::select! {
      ended = child.wait() => ended,
      () = sleep(slow) => {
        warn!(
          target: "gpst",
          "The vpnc-script still runs (reason {}) after {} s",
          reason.name(),
          slow.as_secs()
        );
        child.wait().await
      }
    },
    Err(error) => Err(error),
  };
  match ended {
    Ok(status) => status_of(status),
    Err(error) => ScriptStatus::NotStarted(error.to_string()),
  }
}

fn status_of(status: ExitStatus) -> ScriptStatus {
  match status.code() {
    Some(code) => ScriptStatus::Exited(code),
    None => ScriptStatus::Killed(status.signal().unwrap_or_default()),
  }
}

/// A program that gets the tunnel's packets on a socket.
pub struct Program(Child);

/// What openconnect calls the interface of one.
pub const PROGRAM_NAME: &str = "(script)";

impl Program {
  /// Starts `program` with `env`, and gives the other end of its socket.
  pub fn start(program: &str, mut env: Env) -> io::Result<(Program, Tun)> {
    let (ours, theirs) = UnixDatagram::pair()?;
    let tun = Tun::socket(ours.into(), PROGRAM_NAME)?;
    let fd = theirs.as_raw_fd();
    env.retain(|(name, _)| !matches!(name.as_str(), "TUNDEV" | "reason"));
    env.extend([
      ("TUNDEV".to_owned(), None),
      ("reason".to_owned(), None),
      ("VPNFD".to_owned(), Some(fd.to_string())),
    ]);
    let mut command = shell(OsStr::new(program), &env);
    command.process_group(0);
    // SAFETY: only fcntl runs between fork and exec, and it is safe there.
    // `theirs` is open until the program has started.
    unsafe {
      command.pre_exec(move || {
        if libc::fcntl(fd, libc::F_SETFD, 0) < 0 {
          return Err(io::Error::last_os_error());
        }
        Ok(())
      });
    }
    Ok((Program(command.spawn()?), tun))
  }

  /// Waits for its end, without taking its status: its number stays its own
  /// until [`stop`](Self::stop) has ended the group.
  pub async fn ended(&self) {
    while !self.has_ended() {
      sleep(PROGRAM_POLL).await;
    }
  }

  fn has_ended(&self) -> bool {
    let Some(pid) = self.0.id() else { return true };
    // SAFETY: a siginfo of zeros is valid, and waitid fills it.
    unsafe {
      let mut info: libc::siginfo_t = std::mem::zeroed();
      let result = libc::waitid(
        libc::P_PID,
        pid,
        &raw mut info,
        libc::WEXITED | libc::WNOHANG | libc::WNOWAIT,
      );
      result == 0 && info.si_pid() != 0
    }
  }

  /// Ends its process group, as openconnect does: a program has 2 s after a
  /// polite end, and what it leaves behind has none.
  pub async fn stop(mut self) {
    if let Some(pid) = self.0.id() {
      kill_group(pid, libc::SIGTERM);
      drop(timeout(PROGRAM_STOPS, self.ended()).await);
      kill_group(pid, libc::SIGKILL);
    }
    drop(self.0.wait().await);
  }
}

#[cfg(test)]
mod tests {
  use std::time::Instant;

  use super::*;
  use crate::hip::tests::wait_until_gone;

  fn block_on<T>(test: impl Future<Output = T>) -> T {
    let runtime = tokio::runtime::Builder::new_current_thread().enable_all().build();
    runtime.unwrap().block_on(test)
  }

  fn run_one(script: &str, env: Env) -> ScriptStatus {
    block_on(run(OsStr::new(script), ScriptReason::Connect, env, SLOW))
  }

  #[test]
  fn a_script_ends_with_its_status_or_signal() {
    assert_eq!(run_one("exit 0", Env::new()), ScriptStatus::Exited(0));
    assert_eq!(run_one("exit 3", Env::new()), ScriptStatus::Exited(3));
    assert_eq!(run_one("kill -9 $$", Env::new()), ScriptStatus::Killed(9));
    assert_eq!(run_one("/nonexistent/script", Env::new()), ScriptStatus::Exited(127));
    let nul = vec![("VPNGATEWAY".to_owned(), Some("a\0b".to_owned()))];
    assert!(matches!(run_one("exit 0", nul), ScriptStatus::NotStarted(_)));
  }

  #[test]
  fn it_leads_a_process_group_of_its_own() {
    let script = "[ $(cut -d ' ' -f 5 /proc/$$/stat) = $$ ]";
    assert_eq!(run_one(script, Env::new()), ScriptStatus::Exited(0));
  }

  #[test]
  fn its_environment_is_ours_with_the_list_on_top() {
    let set = |value: &str| Some(value.to_owned());
    assert_eq!(run_one("[ $reason = connect ]", Env::new()), ScriptStatus::Exited(0));
    let env = vec![
      ("INTERNAL_IP4_ADDRESS".to_owned(), set("10.0.0.1 $(exit 1)")),
      ("HOME".to_owned(), None),
    ];
    let script = r#"[ "$INTERNAL_IP4_ADDRESS" = '10.0.0.1 $(exit 1)' ] && [ -z "${HOME+x}" ] && [ -n "$PATH" ]"#;
    assert!(std::env::var_os("HOME").is_some() && std::env::var_os("PATH").is_some());
    assert_eq!(run_one(script, env), ScriptStatus::Exited(0));
  }

  #[test]
  fn a_program_has_the_other_end_and_ends_with_its_group() {
    // It sends the number of a child that ignores a polite end. bash writes it:
    // dash, the /bin/sh of Debian, redirects to descriptors 0 to 9 only.
    const PROGRAM: &str = r#"[ -z "${TUNDEV+x}${reason+x}" ] && [ "$KEPT" = 1 ] || exit 1
      (trap '' TERM; echo ready; exec sleep 60) & bash -c 'echo $0 >&$VPNFD' $!; wait"#;
    block_on(async {
      let env = vec![
        ("KEPT".to_owned(), Some("1".to_owned())),
        ("reason".to_owned(), Some("pre-init".to_owned())),
      ];
      let (program, mut tun) = Program::start(PROGRAM, env).unwrap();
      assert_eq!(tun.name, "(script)");
      timeout(Duration::from_secs(20), tun.readable())
        .await
        .expect("the program sends");
      let packet = tun.read().unwrap().unwrap();
      let child: u32 = std::str::from_utf8(packet.data()).unwrap().trim().parse().unwrap();
      assert!(!program.has_ended());
      let start = Instant::now();
      program.stop().await;
      assert!(start.elapsed() < PROGRAM_STOPS, "the shell ends at once");
      wait_until_gone(child);
    });
  }

  #[test]
  fn a_program_that_ends_is_noticed() {
    block_on(async {
      let (program, _tun) = Program::start("exit 0", Env::new()).unwrap();
      timeout(Duration::from_secs(20), program.ended()).await.unwrap();
      program.stop().await;
    });
  }
}
