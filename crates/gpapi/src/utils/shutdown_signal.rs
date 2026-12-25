use tokio::signal;

pub async fn shutdown_signal() {
  let ctrl_c = async {
    signal::ctrl_c().await.expect("failed to install Ctrl+C handler");
  };

  #[cfg(unix)]
  let terminate = async {
    signal::unix::signal(signal::unix::SignalKind::terminate())
      .expect("failed to install signal handler")
      .recv()
      .await;
  };
  // When the window closes, Windows gives the program 5 s to end by itself.
  #[cfg(windows)]
  let terminate = async {
    let mut stopped = signal::windows::ctrl_break().expect("failed to install Ctrl+Break handler");
    let mut closed = signal::windows::ctrl_close().expect("failed to install close handler");
    tokio::select! {
      _ = stopped.recv() => {},
      _ = closed.recv() => {},
    }
  };
  #[cfg(not(any(unix, windows)))]
  let terminate = std::future::pending::<()>();

  tokio::select! {
      _ = ctrl_c => {},
      _ = terminate => {},
  }
}
