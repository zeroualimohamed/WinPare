**SysLens v2.3.0** adds Windows Explorer-style clickable column sorting and a slide-over Detail Inspector drawer across the app.

### What's new
- **Clickable column sorting (`▼` / `▲`):** Click `Size`, `Application`, `Cache Location`, `RAM`, `Committed`, `CPU`, `Service`, `State`, or `Startup` directly in any table header to sort ascending or descending, synced with the toolbar sort selector.
- **Slide-over Detail Inspector:** Click any cache row, installed app, running process (including Overview's Top Memory Apps), service, startup entry, or the hardware footer bar to inspect full paths, uninstall commands, memory/CPU metrics, and direct actions in a clean Windows 11 slide-over panel (`Esc` or click outside to close).

### Checksum
- File: `SysLens.exe` (`196,608 bytes`, ~192 KB)
- SHA-256: `A9F41428F38016BDFF0727BC3C09879A2CDB0E8FC06FAC2AD12352A97EE6C74C`

```powershell
(Get-FileHash .\SysLens.exe -Algorithm SHA256).Hash
```
