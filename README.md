# WinPare

A portable **~278 KB** Windows 10/11 diagnostic tool, live hardware monitor, storage explorer, cache cleaner, and app uninstaller in one single `.exe`.

No installer, no Electron, no runtime dependencies. Double-click it, use the local UI on `127.0.0.1`, and exit cleanly from the system tray.

![WinPare v3.1.0 dark mode overview](./docs/screenshots/v31-overview-dark.png)

## Key Features

- **Live Hardware Gauges & Action Center:** Real-time segmented arc gauges for CPU temperature/load (ACPI thermal zone), NVIDIA GPU temperature/VRAM (`nvidia-smi`), RAM, and disk usage, paired with a merged **Attention & Controls** panel (power plans, local DB toggles, quick repairs) and `Ctrl+K` Spotlight search.
- **Safety-Hardened Cache Cleaner & Storage Explorer:** Multi-threaded folder drill-down with a `[List | Treemap]` toggle, `>= 200 MB` large-file finder, overwrite-safe drive moves, master select/unselect checkboxes, and a live **dry-run preview modal** showing exact file counts and sizes before deleting. Junctions and symbolic links are strictly blocked; Downloads installers move to the Recycle Bin.
- **Win32 + Store App Uninstaller:** Lists classic and Microsoft Store (`AppX`) apps with native icons, **Installed date sorting (`Newest First`)**, bloat/duplicate flags, and on-demand **Winget** outdated app scanning and upgrades.
- **Startup, Services & Hardware Health:** Filter and sort startup items (**Enabled First** / Disabled First) with reversible `StartupApproved` toggles, manage 3rd-party services/tasks via UAC, and inspect SSD S.M.A.R.T. health and Windows Boot Time history.
- **Persistent Light & Dark Themes:** Soft graphite dark mode and Editorial light mode saved automatically across restarts.

<details>
<summary>More screenshots (Light mode, Storage, Apps, Startup)</summary>

![WinPare v3.1.0 light mode overview](./docs/screenshots/v31-overview-light.png)
![WinPare v3.1.0 storage and cache cleaner](./docs/screenshots/v31-storage.png)
![WinPare v3.1.0 apps and uninstaller](./docs/screenshots/v31-apps.png)
![WinPare v3.1.0 startup manager](./docs/screenshots/v31-startup.png)

</details>

## Safety & Verification

- **100% Local & Hardened:** Binds strictly to `127.0.0.1` with `Host`/`Origin` validation, `X-Frame-Options: DENY`, `X-Content-Type-Options: nosniff`, and a per-session CSRF token. Zero telemetry, zero background network calls (`WinPare.exe` makes no outbound connections; **Check Updates** queries GitHub Releases directly from your browser).
- **Safe Defaults:** Core Windows/Defender processes, junctions/reparse points, and active service folders are blocked automatically. Windows Update cleanup restores both `wuauserv` and `BITS` to their original states even if cleanup fails.
- **Transparent Builds:** Official releases are compiled from source via [GitHub Actions](./.github/workflows/release.yml) with `SHA256SUMS.txt`. See [SECURITY.md](./SECURITY.md) for our Privacy & Code Signing Policy.

## Download or Build

Download `WinPare.exe` from [Releases](https://github.com/zeroualimohamed/WinPare/releases) (verify with `SHA256SUMS.txt`), or compile locally in 2 seconds using Windows' built-in `.NET Framework 4.8` compiler (`csc.exe`):

```bat
git clone https://github.com/zeroualimohamed/WinPare.git
cd WinPare
build.bat
```

## Author & License

Built by **Mohamed Zerouali (`zrwlx`)** · [MIT License](./LICENSE)
