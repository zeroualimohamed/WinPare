**WinPare v3.0.0** introduces a full Spotlight Studio UI redesign with an **Elevated Graphite** dark theme default, plus five new diagnostic and cleanup capabilities inside the same single offline `.exe`.

### What's new
- **Spotlight Studio & Floating Dock UI:** Centered `Ctrl+K` command palette, segmented capacity ribbon, simplified `CPU Usage` sparkline, clean `Quick Select...` dropdown toolbars, and zero-clipping fixed-layout tables. Always launches in **Elevated Graphite** dark mode with an Editorial light mode toggle.
- **Interactive Storage Treemap:** Switch between `[List | Treemap]` in `Storage Explorer` with auto-loading and click-to-drill blocks.
- **Dry-Run Cache Preview & Session Impact:** Click any cache row to sample its largest files (`/api/cache-preview`) before cleaning, plus a conditional `Session` badge tracking freed disk space and RAM.
- **SSD S.M.A.R.T. Health & Boot Time Telemetry:** Click `NVMe / Disk` or `Last Boot` for a structured S.M.A.R.T. health table (wear, temp, hours, read/write errors) and an SVG bar chart of recent boot durations plus Event 101 slow startup items.
- **On-Demand Winget App Updates:** Run **Check Updates** in `Apps` (`/api/winget-updates`) to surface outdated packages with one-click upgrades.

### Verification
- Compiled cleanly from source via GitHub Actions with `SHA256SUMS.txt`.
- `WinPare.exe` remains 100% offline with zero outbound network code (browser-side **Updates** button queries GitHub Releases directly).
