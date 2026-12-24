#[cfg_attr(windows, path = "windows/cli.rs")]
mod cli;
#[cfg(unix)]
mod connect;
#[cfg(unix)]
mod disconnect;
#[cfg_attr(windows, path = "windows/hip.rs")]
mod hip;
#[cfg(unix)]
mod launch_gui;
#[cfg(unix)]
mod session;
#[cfg(unix)]
mod tunnel;

#[cfg(unix)]
pub(crate) const GP_CLIENT_LOCK_FILE: &str = "/var/run/gpclient.lock";

#[tokio::main]
async fn main() {
  cli::run().await;
}
