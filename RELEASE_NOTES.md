First public release of Diagnostik.

It's a single ~155 KB portable `.exe` for Windows 10/11 (built with .NET Framework 4.8, so nothing to install). Double-click it to open the local dashboard on `127.0.0.1` and close it anytime from the sidebar or system tray.

### Included in v2.1.0
- Light and dark Windows 11-style sidebar UI with 4 live SVG charts (drive breakdown donut, top memory consumers, CPU/RAM sparkline, and file-type distribution bar)
- Native Win32/WMI core scan + async parallel cache detector across 26+ browser, GPU, media, dev, and Windows cache locations
- Storage explorer with folder drill-down, `>= 200 MB` large-file finder, safe move to secondary drives, and reversible Recycle Bin deletion
- Win32 + Microsoft Store (`AppX`) uninstaller with bloat/PUP and duplicate version detection
- Live process killer, third-party service/scheduled task manager (single UAC batch + transcript log), and dynamic quick Start/Stop buttons for detected databases
- Reversible `HKCU` startup toggles (`StartupApproved`) plus built-in Battery Health Report, Flush DNS, DISM CheckHealth, and `sfc /scannow`
- Markdown diagnostic report export

### Checksum
- File: `Diagnostik.exe` (`159,232 bytes`)
- SHA-256: `CE658BF1AA0FFAD30DEEB2992250B380C8432AAD3C5C8F1C2D419B97ABA85B78`

```powershell
(Get-FileHash .\Diagnostik.exe -Algorithm SHA256).Hash
```

*Note: the binary is unsigned, so Windows SmartScreen may prompt on first run (More info -> Run anyway). Full source and `build.bat` are in this repo if you'd rather compile it yourself.*
