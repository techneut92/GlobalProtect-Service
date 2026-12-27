use std::process::ExitCode;

fn main() -> std::io::Result<ExitCode> {
  #[cfg(windows)]
  gpservice::load_only_dlls_of_windows()?;
  Ok(run())
}

#[tokio::main]
async fn run() -> ExitCode {
  ExitCode::from(gpservice::run().await)
}
