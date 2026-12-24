#[cfg_attr(windows, path = "windows/cli.rs")]
mod cli;
#[cfg(target_os = "linux")]
mod connect;
#[cfg(target_os = "linux")]
mod disconnect;
#[cfg_attr(windows, path = "windows/hip.rs")]
mod hip;
#[cfg(unix)]
mod launch_gui;
#[cfg(target_os = "linux")]
mod session;
#[cfg(target_os = "linux")]
mod tunnel;

#[cfg(unix)]
pub(crate) const GP_CLIENT_LOCK_FILE: &str = "/var/run/gpclient.lock";

#[tokio::main]
async fn main() {
  cli::run().await;
}
