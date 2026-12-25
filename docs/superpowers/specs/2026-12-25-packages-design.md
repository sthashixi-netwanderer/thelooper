# Public repository and desktop builds

Publish TheLooper under `sthashixi-netwanderer/thelooper` on GitHub. Keep local session files, credentials and test captures out of Git. Use hosted Actions runners for real target builds. Deliver unsigned test artifacts with SHA-256 checksums, without publishing a stable release.

## Approaches

Use the existing Windows and macOS jobs and add Linux packages from a shared x86-64 build. A separate build per Linux distribution costs more and obscures differences in installed files. Use one compatible Linux baseline with package-specific dependencies and checks on Debian, Fedora and Arch. The AppImage needs a persistent location for its first-run helper because the mount is temporary. Keep the systemd routing service and desktop authorization model. Network tests must stay isolated.
