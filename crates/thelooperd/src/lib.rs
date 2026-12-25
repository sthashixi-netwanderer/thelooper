//! TheLooper privileged daemon library.
//!
//! The binary (`src/main.rs`) is a thin argument parser around this library so
//! that every subsystem can be exercised by unit and integration tests without
//! root privileges.

#[cfg(target_os = "linux")]
pub mod config;
#[cfg(target_os = "linux")]
pub mod daemon;
#[cfg(target_os = "linux")]
pub mod fw;
#[cfg(target_os = "linux")]
pub mod ipc;
pub mod machine;
#[cfg(target_os = "linux")]
pub mod recovery;
pub mod tor;
pub mod verify;
