# WinPare

A portable ~230 KB Windows 10/11 diagnostic tool, storage explorer, cache cleaner, and app uninstaller in one single `.exe`.

No installer, no Electron, no runtime dependencies. Double-click it, use the local UI on `127.0.0.1`, and exit cleanly from the system tray.

![WinPare dark mode overview](./docs/screenshots/overview-dark.png)

## Key Features

- **Spotlight Studio & Floating Dock:** Centered `Ctrl+K` command palette, segmented capacity ribbon, single-focus health feed, and live CPU usage sparkline. Starts in **Elevated Graphite** dark mode with an Editorial light mode toggle.
- **Storage Explorer & Dry-Run Cache Cleaner:** Multi-threaded folder drill-down with a `[List | Treemap]` toggle, `>= 200 MB` large-file finder, safe drive moves, 26+ cache targets with `Quick Select...`, and dry-run file previews before deleting.
- **Win32 + Store App Uninstaller:** Lists classic and Microsoft Store (`AppX`) apps with native icons, flags bloat and duplicates, and supports on-demand **Winget** outdated app scanning and upgrades.
- **SSD S.M.A.R.T. Health & Boot History:** Inspects physical disk health, temperature, wear, and read/write errors via WMI alongside recent Windows boot times and startup delays.
- **Processes, Services & Startup:** Stop user processes, toggle local DB/OEM services in one UAC prompt, and reversibly disable `HKCU` startup items (`StartupApproved`).

<details>
<summary>More screenshots (Light mode, Storage, Apps, Startup &amp; Health)</summary>

![WinPare light mode overview](./docs/screenshots/overview-light.png)
![WinPare storage and cache cleaner](./docs/screenshots/storage-explorer.png)
![WinPare apps and uninstaller](./docs/screenshots/apps-uninstaller.png)
![WinPare startup and hardware health](./docs/screenshots/startup-health.png)

</details>

## Safety & Verification

- **100% Local:** Binds strictly to `127.0.0.1` with a per-session CSRF token. Zero telemetry, zero background network calls (`WinPare.exe` makes no outbound connections; **Updates** checks GitHub Releases directly from your browser).
- **Safe Defaults:** Core Windows/Defender processes and active service folders are protected automatically; Storage Explorer deletes go to the Recycle Bin.
- **Transparent Builds:** Official releases are compiled from source via [GitHub Actions](./.github/workflows/release.yml) with `SHA256SUMS.txt`. See [SECURITY.md](./SECURITY.md) for our Privacy & Code Signing Policy (SignPath Foundation).

## Download or Build

Download `WinPare.exe` from [Releases](https://github.com/zeroualimohamed/WinPare/releases) (verify with `SHA256SUMS.txt`), or compile locally in 2 seconds using Windows' built-in `.NET Framework 4.8` compiler (`csc.exe`):

```bat
git clone https://github.com/zeroualimohamed/WinPare.git
cd WinPare
build.bat
```

## Author & License

Built by **Mohamed Zerouali (`zrwlx`)** · [MIT License](./LICENSE)
