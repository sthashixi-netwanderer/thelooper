mod config;
mod processes;
mod service;

mod platform;

fn main() -> std::io::Result<()> {
    if std::env::args_os().nth(1).as_deref() == Some("--check-bundle".as_ref()) {
        return processes::check_bundle(&processes::directory()?);
    }
    if !cfg!(any(windows, target_os = "macos")) {
        return Err(std::io::Error::other("Use thelooperd on Linux"));
    }
    platform::run()
}
