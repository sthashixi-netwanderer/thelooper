//! Native service entry points and access control for the local command channel.

#[cfg(any(windows, target_os = "macos", test))]
mod owner;

#[cfg(unix)]
mod unix;
#[cfg(target_os = "macos")]
pub use unix::adapter_present;
#[cfg(unix)]
pub use unix::{Listener, Stream, run};

#[cfg(windows)]
mod windows;
#[cfg(windows)]
pub use windows::{Listener, Stream, adapter_present, run};
