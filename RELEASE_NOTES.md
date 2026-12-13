Big visual and usability cleanup in v2.2.0.

### What changed
- **Real native Windows & Store app icons:** Added a cached local `/api/icon` endpoint that extracts real `.exe`/`.ico` icons for Win32 apps, running processes, services, and startup entries, plus native PNG logos for Microsoft Store (`AppX`) packages.
- **Uncluttered 3-card overview:** Cut redundant summary rows and moved the Activity Log into a quiet collapsed bar (auto-expands when you run an action). Free disk space, live RAM/CPU, and actionable issues are now front and center.
- **Always-on 3s Live Pulse:** Live CPU/RAM monitoring and the rolling sparkline now run automatically on startup via `<15 ms` Win32 calls (clickable in the sidebar if you ever want to pause it).
- **Direct action shortcuts:** Issues in "Needs Attention" now link straight to fixing the power plan, stopping bloat processes, opening the cache cleaner, or filtering flagged bloat apps.

### Checksum
- File: `Diagnostik.exe` (`167,424 bytes`, ~163.5 KB)
- SHA-256: `E46C7CC2C9790910B81DCAACF84489F67977DF59383FA4A861DB2B08A4B9BA43`

```powershell
(Get-FileHash .\Diagnostik.exe -Algorithm SHA256).Hash
```
