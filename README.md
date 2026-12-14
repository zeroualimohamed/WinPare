# WinPare

A single-file Windows 10/11 diagnostic tool, storage explorer, and bloat uninstaller packed into one ~195 KB `.exe`.

No installer, no Electron, no Python runtime. Double-click it, it sits quietly in your system tray, opens a local page on `127.0.0.1`, and closes completely when you hit Quit.

## Why I built this

My laptop started feeling sluggish and my 512 GB SSD was down to 40 GB free. When I went looking for the cause, it turned out Windows was stuck on Power Saver while plugged in, two Oracle services from school were holding 5+ GB of committed RAM in the background, and nearly 20 GB of shader caches and abandoned download chunks were sitting in `AppData`.

Normally fixing that means grabbing four or five different tools (a disk analyzer, a cache cleaner, a startup inspector, an uninstaller) or downloading some ad-heavy "PC Booster" that tries to sell you a registry cleaner. I just wanted one tiny portable binary I could run on my own machine or send to a friend on Discord when their PC is crawling.

## Screenshots

Dark mode overview (storage donut, always-on 3s live CPU/RAM sparkline, actionable issues, and top memory apps with real Windows icons):

![WinPare dark mode overview](./docs/screenshots/overview-dark.png)

Light mode:

![WinPare light mode overview](./docs/screenshots/overview-light.png)

Win32 and Microsoft Store (`AppX`) uninstaller with real app icons, size-tier filters, clickable column sorting, and duplicate version detection:

![WinPare apps and uninstaller](./docs/screenshots/apps-uninstaller.png)

Storage explorer and large-file finder (`>= 200 MB` with file-type breakdown):

![WinPare storage explorer](./docs/screenshots/storage-explorer.png)

## What it does

Everything runs locally through native Win32/WMI calls and C# parallel directory scans.

- **Focused overview with live 3s telemetry.** Shows free disk space, live CPU/RAM load with a rolling sparkline (always on by default, pauseable in the sidebar), power plan controls, actionable issues, and top memory apps with their real extracted Windows icons.
- **Explorer-style sorting and Detail Inspector.** Click any column header (`Size`, `Application`, `RAM`, `State`, etc.) to sort ascending or descending. Click any row, memory bar, or the hardware summary bar to open a slide-over inspector with full paths, uninstall commands, and direct actions.
- **Cache cleaner with category and size tiers.** Scans 26+ common cache paths (Windows Temp, DirectX/NVIDIA/AMD/Intel shaders, Chrome/Edge/Brave/Opera caches, Spotify, Discord, Steam, Epic, Stremio, pip/uv, npm, Gradle, NuGet, Cargo, Windows Update downloads) and lets you filter or quick-select by safety tier (`Safe`, `Dev`, `Verify`) or size (`>= 1 GB`, `100 MB - 1 GB`, `< 100 MB`).
- **Storage explorer.** Multi-threaded folder drill-down plus a `>= 200 MB` big-file scanner with a file-type chart. You can open folders in Explorer, move heavy folders safely to a secondary drive (checks free space + 2 GB margin first), or send junk to the Recycle Bin.
- **Win32 + Store app uninstaller.** Pulls both classic Uninstall registry entries and Microsoft Store (`AppX`) packages with real native app icons, highlights known bloat/PUPs and duplicate versions, and launches the official uninstaller or `Remove-AppxPackage`.
- **Processes, services, and tasks.** Stops non-system processes, auto-detects installed databases (Oracle, MongoDB, PostgreSQL, MySQL) for quick Start/Stop buttons, and lets you flip heavy third-party services to Manual in a single UAC prompt.
- **Startup and repair tools.** Toggles `HKCU` startup entries using Windows Task Manager's `StartupApproved` flags (reversible, never deletes Run keys). Also includes quick buttons for Windows' built-in Battery Health Report, Flush DNS, DISM CheckHealth, and `sfc /scannow`.
- **Markdown report export.** Dumps your specs, drive space, findings, and top caches into a `.md` file if you want to send it to someone for troubleshooting.

## What it intentionally skips

There is no registry cleaner and no "RAM booster" button. Deleting random orphaned registry keys does not make Windows faster and regularly breaks things.

A few other guardrails baked into the backend:

- Binds strictly to `127.0.0.1` with a random per-session token on POST requests. No network calls, no telemetry.
- Hard-blocks deleting `C:\Windows`, `Program Files`, drive roots, user profile roots, and the install folder of any active third-party Windows service (discovered automatically).
- Any custom delete from the Storage Explorer goes to the Recycle Bin, not permanent deletion.
- Admin operations run inside an elevated native C# worker (`WinPare.exe --admin-worker`) via a single normal Windows UAC prompt (no temporary `.ps1` scripts, no PowerShell bypass), and log every step into the collapsible Activity Log at the bottom.
- System and Windows Defender processes/services are dynamically protected using Windows `SessionId == 0` and `C:\Windows\` path verification.

## Security & Build Verification

Every official release is compiled directly from `Program.cs` and `index.html` on Microsoft's GitHub-hosted `windows-latest` runners via [`.github/workflows/release.yml`](./.github/workflows/release.yml) and published with `SHA256SUMS.txt`.

- **Verify the download:** Compare `(Get-FileHash .\WinPare.exe -Algorithm SHA256).Hash` against `SHA256SUMS.txt` on the release page, or inspect the public Actions build log.
- **Note on antivirus & SmartScreen:** Because WinPare is a small unsigned indie `.NET` binary until SignPath Foundation open-source code signing is active, Windows SmartScreen or 2-3 generic static-ML scanners (such as `Trapmine` or `SecureAge`) may show low-confidence heuristics on new releases. All major signature engines (Microsoft Defender, BitDefender, Kaspersky, ESET, CrowdStrike, SentinelOne, Symantec) report clean. If you prefer not to run prebuilt binaries, you can compile locally in 2 seconds with `build.bat` below.
- See [SECURITY.md](./SECURITY.md) for the full Privacy & Code Signing Policy.

## Running it

Grab `WinPare.exe` from the [Releases](https://github.com/zeroualimohamed/WinPare/releases) page and double-click it.

Windows SmartScreen will probably show "Windows protected your PC" the first time because the binary isn't signed with a paid code-signing certificate. Hit **More info -> Run anyway**, or just compile it yourself in one second below.

## Building from source

You don't need Visual Studio or the .NET SDK. It compiles with the `.NET Framework 4.8` compiler (`csc.exe`) that already ships with Windows 10 and 11:

```bat
git clone https://github.com/zeroualimohamed/WinPare.git
cd WinPare
build.bat
```

`build.bat` embeds `index.html`, `winpare.ico`, and `app.manifest` straight into `WinPare.exe` on your Desktop.

## Author

Built by **Mohamed Zerouali (`zrwlx`)**.

## License

MIT. See [LICENSE](./LICENSE).
