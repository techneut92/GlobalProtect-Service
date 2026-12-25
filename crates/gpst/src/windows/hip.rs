//! The HIP report: on Windows code of this process writes it, where Linux runs
//! a program.

use std::sync::Arc;

use gpst_core::{Bytes, core::HipError};
use tokio::{sync::oneshot, task::spawn_blocking};

use crate::spec::HipWrapper;

/// The code that writes the report.
#[derive(Clone)]
pub struct Wrapper(pub HipWrapper);

impl Wrapper {
  /// Runs it, and gives its report. When `stop` is dropped, the result is None
  /// at once: nothing can end the code itself, and nobody hears what it says
  /// then.
  pub async fn run(
    &self,
    args: &[String],
    _app_version: &str,
    limit: usize,
    stop: oneshot::Receiver<()>,
  ) -> Option<Result<Bytes, HipError>> {
    let (report, args) = (Arc::clone(&self.0), args.to_vec());
    let result = tokio::select! {
      result = spawn_blocking(move || report(&args)) => result,
      _ = stop => return None,
    };
    Some(match result {
      Ok(Ok(report)) if report.len() > limit => Err(HipError::TooBig),
      Ok(Ok(report)) => Ok(report.into()),
      Ok(Err(error)) => Err(HipError::NotStarted(error)),
      // In a build that goes on after a panic. What it says can repeat a value
      // of the report.
      Err(_) => Err(HipError::NotStarted("it panicked".to_owned())),
    })
  }
}

#[cfg(test)]
mod tests {
  use super::*;

  const LIMIT: usize = 1024 * 1024;

  fn run(report: impl Fn(&[String]) -> Result<Vec<u8>, String> + Send + Sync + 'static) -> Result<String, HipError> {
    let runtime = tokio::runtime::Builder::new_current_thread().build().unwrap();
    let (_keep, stop) = oneshot::channel();
    let args = ["--md5".to_owned(), "a b".to_owned()];
    let result = runtime.block_on(Wrapper(Arc::new(report)).run(&args, "6.3.0-33", LIMIT, stop));
    result.unwrap().map(|report| String::from_utf8(report.0).unwrap())
  }

  #[test]
  fn the_report_is_what_the_code_gives_for_the_arguments() {
    assert_eq!(run(|args| Ok(args.join("|").into_bytes())).unwrap(), "--md5|a b");
  }

  #[test]
  fn each_failure_has_its_kind() {
    let of_size = |size: usize| run(move |_| Ok(vec![b'x'; size]));
    assert_eq!(of_size(LIMIT).unwrap().len(), LIMIT);
    assert_eq!(of_size(LIMIT + 1), Err(HipError::TooBig));
    assert_eq!(run(|_| Err("no".into())), Err(HipError::NotStarted("no".into())));
    assert_eq!(
      run(|_| panic!("secret")),
      Err(HipError::NotStarted("it panicked".into()))
    );
  }

  #[test]
  fn a_stop_does_not_wait_for_the_code() {
    let runtime = tokio::runtime::Builder::new_current_thread().build().unwrap();
    let (go, wait) = std::sync::mpsc::channel::<()>();
    let wait = std::sync::Mutex::new(wait);
    let wrapper = Wrapper(Arc::new(move |_| {
      let _ = wait.lock().unwrap().recv();
      Ok(Vec::new())
    }));
    let (keep, stop) = oneshot::channel();
    drop(keep);
    // It would wait for ever.
    assert_eq!(runtime.block_on(wrapper.run(&[], "1", LIMIT, stop)), None);
    drop(go);
  }
}
