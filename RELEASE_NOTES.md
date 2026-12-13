**SysLens v2.2.1** adds sorting, size-tier filters, and category quick-selectors across all major views.

### What's new
- **Cache Cleaner sorting, size tiers, and category selectors:** Filter by `Safe Only`, `Dev Caches`, `Verify First`, or `Admin & System`, filter by size tier (`>= 1 GB`, `100 MB - 1 GB`, `< 100 MB`), sort by size/safety/name, and 1-click Quick Select (`Safe`, `Dev`, `Verify`, `>= 1 GB`, `Clear`).
- **Apps & Uninstaller sorting and tiers:** Sort by `Bloat + Size`, `Largest First`, `Smallest First`, or `Name`, filter by size tier (`Huge >= 1 GB`, `Medium`, `Small`) or type (`Win32`, `Store`, `Bloat`, `Duplicate`), and Quick Select `Bloat`, `Store Bloat`, or `Duplicates`.
- **Storage Explorer, Processes, and Services sorting:** Instant client-side re-sorting and size-tier filtering in Storage Explorer without rescanning disk, plus sort selectors in Processes (Committed RAM / Working Set / CPU / Name) and Services (Running / Auto-Start / Category / Name + `Select Auto`).

### Checksum
- File: `SysLens.exe` (`180,224 bytes`, ~176 KB)
- SHA-256: `6BED57C61D7DF17F2A5EA8C9FDB06EA6BA0CEA1A068C91852143B494CABB604C`

```powershell
(Get-FileHash .\SysLens.exe -Algorithm SHA256).Hash
```
