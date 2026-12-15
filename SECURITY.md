# Security & Code Signing Policy

## Privacy & Network Behavior
WinPare operates strictly offline on the local machine:
- Binds exclusively to `127.0.0.1` on an ephemeral localhost port with a random per-session CSRF token (`X-WinPare-Token`) required for API calls.
- The `WinPare.exe` binary makes zero outbound network connections, sends zero telemetry, and collects zero user data. Clicking "Check Updates" queries GitHub Releases directly from your browser.
- Contains zero obfuscation, zero `-ExecutionPolicy Bypass` flags, and drops zero `.ps1` or `.bat` scripts.

## Code Signing Policy (SignPath Foundation)
This repository publishes open-source Windows binaries intended for code signing via the [SignPath Foundation](https://signpath.org/) free open-source program:
- **Author & Maintainer (Approver):** Mohamed Zerouali (`@zeroualimohamed`)
- **Build System:** All official release binaries are compiled exclusively on GitHub-hosted `windows-latest` runners directly from unmodified source code via [`.github/workflows/release.yml`](./.github/workflows/release.yml).
- **License:** MIT License (100% open source, zero proprietary components).
- **Verification:** Every release ships with `SHA256SUMS.txt` generated during the public GitHub Actions workflow, and any user can reproduce the build locally using `build.bat` with Windows' built-in `.NET Framework 4.8` compiler (`csc.exe`).

## Reporting a Vulnerability
If you find a security issue or unsafe deletion/privilege bug in WinPare, please open a GitHub Security Advisory on `zeroualimohamed/WinPare` or report it directly via GitHub Issues with reproduction steps.
