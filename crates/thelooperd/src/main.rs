#[cfg(target_os = "linux")]
mod linux;

#[cfg(target_os = "linux")]
fn main() {
    linux::main();
}

#[cfg(not(target_os = "linux"))]
fn main() -> std::process::ExitCode {
    eprintln!("thelooperd uses Linux nftables. Install the native TheLooper service for this OS.");
    std::process::ExitCode::FAILURE
}
