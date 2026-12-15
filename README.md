# WinPare

A portable ~195 KB Windows 10/11 diagnostic tool, storage explorer, cache cleaner, and app uninstaller in one single `.exe`.

No installer, no Electron, no runtime dependencies. Double-click it, use the local UI on `127.0.0.1`, and exit cleanly from the system tray.

![WinPare dark mode overview](./docs/screenshots/overview-dark.png)

## Key Features

- **Live System Overview:** Free storage breakdown, always-on 3s CPU/RAM sparkline, power plan switching, and actionable issues.
- **Storage Explorer & Cache Cleaner:** Multi-threaded folder drill-down, `>= 200 MB` large-file finder, safe drive moves, and 26+ cache targets filtered by safety tier (`Safe`, `Dev`, `Verify`) or size.
- **Win32 + Store App Uninstaller:** Lists classic and Microsoft Store (`AppX`) apps with native icons, flags bloat and duplicates, and launches official uninstallers.
- **Processes, Services & Startup:** Stop user processes, toggle heavy DB/3rd-party services in one UAC prompt, and disable `HKCU` startup entries reversibly (Task Manager `StartupApproved`).
- **Explorer-Style UI:** Click any column header to sort, click any item to open the Detail Inspector, switch Light/Dark themes, use manual **Check Updates**, or export a Markdown report.

<details>
<summary>More screenshots (Light mode, Apps, Storage)</summary>

![WinPare light mode overview](./docs/screenshots/overview-light.png)
![WinPare apps and uninstaller](./docs/screenshots/apps-uninstaller.png)
![WinPare storage explorer](./docs/screenshots/storage-explorer.png)

</details>

## Safety & Verification

- **100% Local:** Binds strictly to `127.0.0.1` with a per-session CSRF token. Zero telemetry, zero background network calls (`WinPare.exe` makes no outbound connections; clicking **Check Updates** queries GitHub Releases from your browser).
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
