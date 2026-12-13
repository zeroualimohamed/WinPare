**SysLens v2.2.0** (formerly Diagnostik).

Single-file portable Windows 10/11 diagnostic tool, storage explorer, and bloat uninstaller (~165 KB, zero dependencies).

### What's included
- **Rebranded to SysLens** with a new native Fluent optical-lens icon (`syslens.ico` + sidebar mark).
- **Real native Windows & Store app icons:** Cached local `/api/icon` endpoint extracts `.exe`/`.ico` icons for Win32 apps, running processes, services, and startup items, plus native PNG logos for Microsoft Store (`AppX`) packages.
- **Uncluttered 3-card overview:** Big storage donut, always-on 3s live CPU/RAM sparkline (`<15 ms` Win32 calls), direct quick actions in "Needs Attention", and a quiet collapsed Activity Log bar.
- **Win32 + Store uninstaller & 26+ cache detectors** plus multi-threaded Storage Explorer (`>= 200 MB` big-file hunter + file-type breakdown).

### Checksum
- File: `SysLens.exe` (`168,960 bytes`, ~165 KB)
- SHA-256: `DB20172E4C8D0CDF1438C62D78C9DAE3AB356961B976C73F40908CE1B662362A`

```powershell
(Get-FileHash .\SysLens.exe -Algorithm SHA256).Hash
```

*Note: the binary is unsigned, so Windows SmartScreen may ask for confirmation on first run (More info -> Run anyway). Full source and `build.bat` are included if you prefer compiling it locally.*
