//! Runs of the HIP wrapper, with the user, group and descriptors openconnect
//! gives it (design §7.4).

use std::{
  io,
  os::{
    fd::RawFd,
    unix::{ffi::OsStrExt as _, process::ExitStatusExt as _},
  },
  path::{Path, PathBuf},
  process::Stdio,
};

use gpst_core::{Bytes, core::HipError};
use tokio::{
  io::AsyncReadExt as _,
  process::{Child, ChildStdout, Command},
  sync::oneshot,
};
use uzers::os::unix::UserExt as _;

use crate::spec::SpecError;

/// The wrapper, ready to run.
#[derive(Debug, Clone)]
pub struct Wrapper {
  program: PathBuf,
  pub uid: u32,
  pub gid: u32,
  /// The user it changes to, with its home directory.
  changes_to: Option<PathBuf>,
}

impl Wrapper {
  /// Looks up `uid`. Like openconnect's crate, it refuses a user without a
  /// passwd entry, and group root for any user but root.
  pub fn new(program: &Path, uid: u32) -> Result<Wrapper, SpecError> {
    let user = uzers::get_user_by_uid(uid);
    let gid = group_of(uid, user.as_ref().map(uzers::User::primary_group_id))?;
    let changes_to = user.filter(|_| uid != uzers::get_current_uid());
    Ok(Wrapper {
      program: program.to_owned(),
      uid,
      gid,
      changes_to: changes_to.map(|user| user.home_dir().to_owned()),
    })
  }

  /// A shell changes the directory and becomes the wrapper. A spawn returns
  /// only after its exec, and on this thread nothing may wait for the file
  /// system of a user's home directory or of the wrapper: it can hang, also
  /// for want of this very tunnel.
  fn command(&self, args: &[String], app_version: &str) -> Command {
    let mut command = Command::new("/bin/sh");
    command
      .arg("-c")
      .arg(match self.changes_to {
        Some(_) => r#"cd -- "${HOME:?}" && exec "$0" "$@""#,
        None => r#"exec "$0" "$@""#,
      })
      .arg(&self.program)
      .args(args)
      .env("APP_VERSION", app_version)
      .stdout(Stdio::piped())
      .process_group(0);
    if let Some(home) = &self.changes_to {
      command
        .uid(self.uid)
        .gid(self.gid)
        .env("HOME", home)
        .stdin(Stdio::null())
        .stderr(Stdio::null());
    }
    // SAFETY: it makes system calls alone, which are safe between fork and
    // exec, and takes no lock.
    unsafe {
      command.pre_exec(|| {
        close_at_exec();
        Ok(())
      });
    }
    command
  }

  /// Runs it, and gives its report. When `stop` is dropped, its whole process
  /// group is killed and the result is None.
  pub async fn run(
    &self,
    args: &[String],
    app_version: &str,
    limit: usize,
    stop: oneshot::Receiver<()>,
  ) -> Option<Result<Bytes, HipError>> {
    let not_started = |error: io::Error| Some(Err(HipError::NotStarted(error.to_string())));
    let mut child = match self.command(args, app_version).spawn() {
      Ok(child) => child,
      Err(error) => return not_started(error),
    };
    let Some(stdout) = child.stdout.take() else {
      return not_started(io::ErrorKind::BrokenPipe.into());
    };
    let result = tokio::select! {
      result = report(&mut child, stdout, limit) => Some(result),
      _ = stop => None,
    };
    if !matches!(result, Some(Ok(_) | Err(HipError::Exited(_) | HipError::Killed(_)))) {
      // Not waited for yet, so its number is still its own.
      if let Some(pid) = child.id() {
        kill_group(pid, libc::SIGKILL);
      }
      drop(child.wait().await);
    }
    result
  }
}

/// Reads until every writer is gone, and only then waits: until then the
/// group can be killed by the number of its first process.
async fn report(child: &mut Child, stdout: ChildStdout, limit: usize) -> Result<Bytes, HipError> {
  let failed = |error: io::Error| HipError::NotStarted(error.to_string());
  let mut bytes = Vec::new();
  let most = u64::try_from(limit).unwrap_or(u64::MAX).saturating_add(1);
  stdout.take(most).read_to_end(&mut bytes).await.map_err(failed)?;
  if bytes.len() > limit {
    return Err(HipError::TooBig);
  }
  let status = child.wait().await.map_err(failed)?;
  match status.code() {
    Some(0) => Ok(bytes.into()),
    Some(code) => Err(HipError::Exited(code)),
    None => Err(HipError::Killed(status.signal().unwrap_or_default())),
  }
}

fn group_of(uid: u32, primary: Option<u32>) -> Result<u32, SpecError> {
  match primary {
    None => Err(SpecError::new(format!(
      "Cannot run the HIP/CSD wrapper as uid {uid}: it has no passwd entry"
    ))),
    Some(0) if uid != 0 => Err(SpecError::new(format!(
      "Refusing to run the HIP/CSD wrapper as uid {uid} with group root"
    ))),
    Some(gid) => Ok(gid),
  }
}

/// Signals the process group that `leader` leads. The caller has not waited
/// for `leader`, or the number could belong to another process.
pub fn kill_group(leader: u32, signal: libc::c_int) {
  if let Ok(group) = libc::pid_t::try_from(leader)
    && group > 1
  {
    // SAFETY: it only sends a signal.
    unsafe { libc::killpg(group, signal) };
  }
}

/// Lets no descriptor but the standard ones through the exec that follows.
fn close_at_exec() {
  const FIRST: libc::c_uint = 3;
  // SAFETY: system calls on numbers.
  unsafe {
    let all = libc::syscall(
      libc::SYS_close_range,
      FIRST,
      libc::c_uint::MAX,
      libc::CLOSE_RANGE_CLOEXEC,
    );
    if all == 0 {
      return;
    }
    // Before Linux 5.11.
    let most = libc::sysconf(libc::_SC_OPEN_MAX).clamp(0, 65_536);
    for fd in RawFd::from(3u8)..RawFd::try_from(most).unwrap_or(65_536) {
      let flags = libc::fcntl(fd, libc::F_GETFD);
      if flags >= 0 {
        libc::fcntl(fd, libc::F_SETFD, flags | libc::FD_CLOEXEC);
      }
    }
  }
}

/// `path` as text for a log line.
pub fn shown(path: &Path) -> String {
  String::from_utf8_lossy(path.as_os_str().as_bytes()).into_owned()
}

#[cfg(test)]
pub mod tests {
  use std::{
    fs,
    os::unix::fs::PermissionsExt as _,
    thread::sleep,
    time::{Duration, Instant},
  };

  use super::*;

  const LIMIT: usize = 1024 * 1024;

  /// Waits for the end of an orphan that was killed. Nobody here can reap it,
  /// so it may stay as a zombie.
  pub fn wait_until_gone(pid: u32) {
    let deadline = Instant::now() + Duration::from_secs(20);
    loop {
      let state = fs::read_to_string(format!("/proc/{pid}/stat")).unwrap_or_default();
      if state.is_empty() || state.contains(") Z ") || state.contains(") X ") {
        return;
      }
      assert!(Instant::now() < deadline, "it still runs: {state}");
      sleep(Duration::from_millis(1));
    }
  }

  fn wrapper(dir: &tempfile::TempDir, body: &str) -> Wrapper {
    let path = dir.path().join("wrapper.sh");
    fs::write(&path, format!("#!/bin/sh\n{body}\n")).unwrap();
    fs::set_permissions(&path, fs::Permissions::from_mode(0o755)).unwrap();
    Wrapper {
      program: path,
      uid: uzers::get_current_uid(),
      gid: uzers::get_current_gid(),
      changes_to: None,
    }
  }

  fn run(body: &str, args: &[&str]) -> Result<String, HipError> {
    let dir = tempfile::tempdir().unwrap();
    let args: Vec<String> = args.iter().map(|arg| (*arg).to_owned()).collect();
    run_it(&wrapper(&dir, body), &args)
  }

  fn run_it(wrapper: &Wrapper, args: &[String]) -> Result<String, HipError> {
    let runtime = tokio::runtime::Builder::new_current_thread().enable_all().build();
    let (_keep, stop) = oneshot::channel();
    let result = runtime.unwrap().block_on(wrapper.run(args, "6.3.0-33", LIMIT, stop));
    result.unwrap().map(|report| String::from_utf8(report.0).unwrap())
  }

  #[test]
  fn the_report_is_what_it_writes() {
    let report = run("printf '%s|%s' \"$APP_VERSION\" \"$*\"", &["--md5", "a b"]);
    assert_eq!(report.unwrap(), "6.3.0-33|--md5 a b");
    // A child of its own may write it.
    assert_eq!(run("(sleep 0.05; echo late) &", &[]).unwrap(), "late\n");
  }

  #[test]
  fn each_failure_has_its_kind() {
    assert_eq!(run("echo no; exit 4", &[]), Err(HipError::Exited(4)));
    assert_eq!(run("kill -9 $$", &[]), Err(HipError::Killed(9)));
    let zeros = |count: usize| run(&format!("head -c {count} /dev/zero | tr '\\0' x"), &[]);
    assert_eq!(zeros(LIMIT).unwrap().len(), LIMIT);
    assert_eq!(zeros(LIMIT + 1), Err(HipError::TooBig));
    // It never ends by itself.
    assert_eq!(run("yes", &[]), Err(HipError::TooBig));

    let dir = tempfile::tempdir().unwrap();
    let missing = Wrapper {
      program: "/nonexistent/wrapper".into(),
      ..wrapper(&dir, "")
    };
    assert_eq!(run_it(&missing, &[]), Err(HipError::Exited(127)), "as of the shell");
    // No command line can carry a NUL, so this does not even start.
    let result = run("echo report", &["a\0b"]);
    assert!(matches!(result, Err(HipError::NotStarted(_))), "{result:?}");
  }

  #[test]
  fn it_starts_in_the_home_directory_of_its_user() {
    let dir = tempfile::tempdir().unwrap();
    let home = dir.path().join("a home; exit 9");
    fs::create_dir(&home).unwrap();
    let mut wrapper = wrapper(&dir, "echo \"$HOME\"; pwd; echo \"$#:$1:$2\"; cat");
    wrapper.changes_to = Some(home.clone());
    let home = home.display();
    let args = ["$(exit 9)".to_owned(), "a  b".to_owned()];
    let report = run_it(&wrapper, &args).unwrap();
    assert_eq!(report, format!("{home}\n{home}\n2:$(exit 9):a  b\n"));

    // Without it nothing runs, as with openconnect.
    for home in ["/nonexistent/home", ""] {
      wrapper.changes_to = Some(home.into());
      let result = run_it(&wrapper, &[]);
      assert!(matches!(result, Err(HipError::Exited(1..))), "{home}: {result:?}");
    }
  }

  #[test]
  fn it_has_no_descriptor_but_its_own_no_blocked_signal_and_its_own_group() {
    let inherited = fs::File::open("/dev/null").unwrap();
    // SAFETY: the descriptor is ours, and only its flag changes.
    unsafe { libc::fcntl(std::os::fd::AsRawFd::as_raw_fd(&inherited), libc::F_SETFD, 0) };
    let report = run(
      "ls /proc/$$/fd | tr '\\n' ' '; grep SigBlk /proc/self/status; cut -d' ' -f1,5 /proc/$$/stat",
      &[],
    );
    let report = report.unwrap();
    let mut lines = report.lines();
    let first = lines.next().unwrap();
    let (descriptors, mask) = first.split_once("SigBlk:").unwrap();
    // The shell has its script open as well, close-on-exec, above 9.
    let open: Vec<u32> = descriptors.split_whitespace().map(|fd| fd.parse().unwrap()).collect();
    assert!(open.iter().all(|fd| *fd < 3 || *fd == 10 || *fd == 255), "{open:?}");
    assert_eq!(mask.trim(), "0000000000000000");
    let (pid, group) = lines.next().unwrap().split_once(' ').unwrap();
    assert_eq!(pid, group);
  }

  #[test]
  fn a_stop_kills_its_whole_group() {
    let dir = tempfile::tempdir().unwrap();
    let pids = dir.path().join("pids");
    let body = format!("trap '' TERM\nsleep 60 &\necho $$ $! >{}\nwait", pids.display());
    let wrapper = wrapper(&dir, &body);
    let runtime = tokio::runtime::Builder::new_current_thread().enable_all().build();
    let started = runtime.unwrap().block_on(async {
      let (keep, stop) = oneshot::channel();
      let run = tokio::spawn(async move { wrapper.run(&[], "1", LIMIT, stop).await });
      let started = loop {
        let text = fs::read_to_string(&pids).unwrap_or_default();
        if text.ends_with('\n') {
          break text;
        }
        tokio::time::sleep(Duration::from_millis(5)).await;
      };
      drop(keep);
      assert_eq!(run.await.unwrap(), None);
      started
    });
    for pid in started.split_whitespace() {
      wait_until_gone(pid.parse().unwrap());
    }
  }

  #[test]
  fn a_wrapper_starts_while_another_thread_logs() {
    // Between fork and exec nothing may take the lock of a logger.
    let lock = std::io::stderr().lock();
    let report = std::thread::spawn(|| run("echo fine", &[])).join();
    drop(lock);
    assert_eq!(report.unwrap().unwrap(), "fine\n");
  }

  #[test]
  fn a_non_root_user_never_keeps_group_root() {
    assert_eq!(group_of(0, Some(0)).unwrap(), 0);
    assert_eq!(group_of(1000, Some(1000)).unwrap(), 1000);
    let refused = group_of(1000, Some(0)).unwrap_err().to_string();
    assert_eq!(
      refused,
      "Refusing to run the HIP/CSD wrapper as uid 1000 with group root"
    );
    let unknown = group_of(1000, None).unwrap_err().to_string();
    assert_eq!(
      unknown,
      "Cannot run the HIP/CSD wrapper as uid 1000: it has no passwd entry"
    );
  }

  #[test]
  #[ignore = "it changes its user, so it needs root"]
  fn the_wrapper_runs_as_its_user() {
    let user = uzers::get_user_by_uid(65_534).expect("the user nobody");
    let wrapper = Wrapper {
      program: "/bin/sh".into(),
      uid: 65_534,
      gid: user.primary_group_id(),
      changes_to: Some("/".into()),
    };
    let args = [
      "-c".to_owned(),
      "id -u; id -G; echo $HOME; pwd; ls /proc/$$/fd | wc -l".to_owned(),
    ];
    let report = run_it(&wrapper, &args).unwrap();
    assert_eq!(report, format!("65534\n{}\n/\n/\n3\n", user.primary_group_id()));
  }
}
