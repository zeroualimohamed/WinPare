**WinPare v3.1.0** hardens every file, move, service, and local HTTP path while upgrading the Overview with real live hardware gauges, install-date app sorting, startup status sorting, master select/unselect checkboxes, and a cleaner merged action panel.

### Safety & Security Fixes
- **Strict cache & reparse-point validation:** Validates every root and ancestor directory, rejects junctions/symbolic links/reparse points, and verifies every target stays strictly inside its intended cache root.
- **Windows Update cleanup (`wuauserv` + `BITS`):** Captures the original running state of both services and restores both inside `try/finally` even if cleanup fails.
- **Safe installer cleanup:** Moves top-level `.exe`/`.msi`/`.msix`/`.msp` installers from Downloads to the **Windows Recycle Bin** instead of permanently deleting them, with an exact-match live preview count.
- **Separated driver packages vs shader caches:** Splits `AMD GPU Shader Caches` (`SAFE CACHE`) from `AMD Extracted Driver Packages (C:\AMD)` (`VERIFY FIRST`).
- **Admin timeout & move safety:** `RunAdminBatch()` never reports a timed-out elevated process as successful; `move_to_drive` aborts on existing destination folders, checks disk space margin, and flags partial moves.
- **Local HTTP hardening:** Strict `Host` and `Origin`/`Referer`/`Sec-Fetch-Site` validation on sensitive routes, plus `X-Content-Type-Options: nosniff` and `X-Frame-Options: DENY`.

### UI & Usability Improvements
- **Real 4-card segmented arc gauges:** Live CPU temperature/load (ACPI thermal zone), NVIDIA GPU temperature/VRAM (`nvidia-smi`), RAM, and Storage usage. No faked values (shows `N/A` when a sensor is unavailable).
- **Merged `Attention & Controls` panel:** Combines actionable diagnostics and quick controls (`Power Plan`, `Hiberfil`, `Empty Bin`, `DB toggles`, `Flush DNS`, `Battery Report`) into one tab.
- **Apps `Installed` date sorting:** Default `Newest First` sort using Registry `InstallDate` with folder-timestamp fallback (up to 150 apps).
- **Startup status sorting:** Filter and sort startup items (`Enabled First`, `Disabled First`, `Name A-Z`, `Scope`).
- **Master checkboxes & simplified toolbars:** One-click select/unselect all headers plus `Unselect all` pills across Caches, Apps, Services, and Tasks, alongside a live **dry-run preview confirmation modal**.
- **Softer Dark Mode & saved theme preference:** Reduced glare on dark surfaces and persisted Dark/Light choice across restarts.
