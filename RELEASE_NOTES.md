**WinPare v2.6.0** adds a manual in-app update check powered directly by your browser (keeping the native binary 100% offline) and hardens local HTTP thread safety.

### What's new
- **Manual Check Updates button:** Added a **Check Updates** button in the sidebar footer that checks GitHub Releases directly from your browser (zero outbound network code in `WinPare.exe`) and displays an inline banner with a changelog preview and a 1-click direct download link when a newer version is available.
- **Thread-safe local HTTP server:** Isolated `JavaScriptSerializer` instances per HTTP request to prevent concurrency contention and added structured HTTP error logging (`%TEMP%\WinPareLogs\http_error.log`) with proper JSON 500 responses.
- **Clean static AV footprint:** Keeps the binary strictly offline (`3/69` ML-only on VirusTotal; Microsoft Defender, SentinelOne, BitDefender, CrowdStrike, and Kaspersky clean).
