// They change to the user behind sudo, which only Unix has.
#[cfg(unix)]
pub(crate) mod command_traits;
#[cfg(unix)]
mod desktop_session_env;

#[cfg(unix)]
pub mod auth_launcher;
pub mod hip_launcher;
#[cfg(unix)]
pub mod users;
