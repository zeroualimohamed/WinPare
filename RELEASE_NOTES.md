**WinPare v2.5.0** hardens security hygiene, removes PowerShell script dropping and encoded commands, speeds up full scans (~1.7s), adds complete Windows PE metadata and an official `app.manifest`, and introduces automated GitHub Actions release builds.

### What's new
- **Native elevated admin worker (`--admin-worker`):** Replaced temporary `.ps1` script dropping and `powershell.exe -ExecutionPolicy Bypass` with a pure C# elevated self-worker using `ServiceController`, `sc.exe`, `schtasks.exe`, `powercfg.exe`, `dism.exe`, and `sfc.exe`.
- **Pure C# Microsoft Store (`AppX`) scanner:** Reads installed Store packages and logos directly from the Windows Registry (`AppModel\Repository\Packages`) instead of spawning PowerShell with `-EncodedCommand`, cutting full scan time to ~1.7s.
- **Direct Win32 uninstaller launch:** Parses `UninstallString` cleanly and launches official uninstallers directly without hidden `cmd.exe /c` wrappers.
- **Dynamic system protection:** Protects core OS processes and services via Windows `SessionId == 0`, `C:\Windows\`, and Registry `ImagePath` inspection instead of hardcoded AV/system process strings.
- **Complete PE metadata & Windows 10/11 manifest:** Embedded `AssemblyInfo` (`2.5.0.0`) and `app.manifest` (`asInvoker`, Windows 10/11 compatibility, `PerMonitorV2` DPI awareness).
- **Reproducible GitHub Actions builds & SignPath readiness:** Added `.github/workflows/release.yml` (generates `WinPare.exe` + `SHA256SUMS.txt` on `windows-latest`) and `SECURITY.md` with our Code Signing Policy.
