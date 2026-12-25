using System;
using System.Collections;
using System.Collections.Concurrent;
using System.Collections.Generic;
using System.Diagnostics;
using System.Diagnostics.Eventing.Reader;
using System.Drawing;
using System.Drawing.Drawing2D;
using System.Drawing.Imaging;
using System.IO;
using System.Linq;
using System.Management;
using System.Net;
using System.Net.Sockets;
using System.Reflection;
using System.Runtime.InteropServices;
using System.Security.Cryptography;
using System.ServiceProcess;
using System.Text;
using System.Text.RegularExpressions;
using System.Threading;
using System.Threading.Tasks;
using System.Web.Script.Serialization;
using System.Windows.Forms;
using Microsoft.VisualBasic.FileIO;
using Microsoft.Win32;

[assembly: AssemblyTitle("WinPare")]
[assembly: AssemblyDescription("Lightweight native Windows 10/11 system diagnostic, storage explorer, cache cleaner, and app uninstaller.")]
[assembly: AssemblyConfiguration("Release")]
[assembly: AssemblyCompany("zrwlx (Mohamed Zerouali)")]
[assembly: AssemblyProduct("WinPare")]
[assembly: AssemblyCopyright("Copyright (c) 2026 Mohamed Zerouali (zrwlx) - MIT License")]
[assembly: AssemblyVersion("3.1.0.0")]
[assembly: AssemblyFileVersion("3.1.0.0")]

namespace WinPareApp
{
    public class CacheDef
    {
        public string Id;
        public string Label;
        public string[] Paths;
        public string Mode;
        public string Safety;
        public bool Admin;
        public string Note;
    }

    static class Program
    {
        public const string APP_VERSION = "3.1.0";
        private static readonly ConcurrentDictionary<string, string> IconIdToPath = new ConcurrentDictionary<string, string>(StringComparer.OrdinalIgnoreCase);
        private static readonly ConcurrentDictionary<string, byte[]> IconPngCache = new ConcurrentDictionary<string, byte[]>(StringComparer.OrdinalIgnoreCase);
        private static string SessionToken;
        private static int ActivePort;
        private static TcpListener Listener;
        private static volatile bool Running = true;
        private static NotifyIcon TrayIcon;
        private static readonly string UserHome = Environment.GetFolderPath(Environment.SpecialFolder.UserProfile);
        private static readonly string LocalAppData = Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData);
        private static readonly string RoamingAppData = Environment.GetFolderPath(Environment.SpecialFolder.ApplicationData);
        private static readonly string LogDir = Path.Combine(Path.GetTempPath(), "WinPareLogs");
        private static readonly string PortFile = Path.Combine(Path.GetTempPath(), "winpare_active.port");
        private static JavaScriptSerializer NewJson() { return new JavaScriptSerializer { MaxJsonLength = 32 * 1024 * 1024 }; }
        private static readonly JavaScriptSerializer Json = NewJson();

        private static readonly HashSet<string> ProtectedPaths = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        private static readonly HashSet<string> DynamicServicePaths = new HashSet<string>(StringComparer.OrdinalIgnoreCase);

        private static PerformanceCounter CpuCounter;
        private static readonly object SensorLock = new object();
        private static DateTime LastSensorReadUtc = DateTime.MinValue;
        private static Dictionary<string, object> CachedSensors = null;

        // Win32 Native Structs for sub-millisecond RAM & Recycle Bin queries
        [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Auto)]
        private class MEMORYSTATUSEX
        {
            public uint dwLength;
            public uint dwMemoryLoad;
            public ulong ullTotalPhys;
            public ulong ullAvailPhys;
            public ulong ullTotalPageFile;
            public ulong ullAvailPageFile;
            public ulong ullTotalVirtual;
            public ulong ullAvailVirtual;
            public ulong ullAvailExtendedVirtual;
            public MEMORYSTATUSEX() { dwLength = (uint)Marshal.SizeOf(typeof(MEMORYSTATUSEX)); }
        }

        [DllImport("kernel32.dll", CharSet = CharSet.Auto, SetLastError = true)]
        [return: MarshalAs(UnmanagedType.Bool)]
        private static extern bool GlobalMemoryStatusEx([In, Out] MEMORYSTATUSEX lpBuffer);

        [StructLayout(LayoutKind.Sequential, Pack = 4)]
        private struct SHQUERYRBINFO
        {
            public int cbSize;
            public long i64Size;
            public long i64NumItems;
        }

        [DllImport("shell32.dll", CharSet = CharSet.Unicode)]
        private static extern int SHQueryRecycleBin(string pszRootPath, ref SHQUERYRBINFO pSHQueryRBInfo);

        [DllImport("shell32.dll", CharSet = CharSet.Unicode)]
        private static extern uint SHEmptyRecycleBin(IntPtr hwnd, string pszRootPath, uint dwFlags);

        private static readonly HashSet<string> ProtectedShellNames = new HashSet<string>(StringComparer.OrdinalIgnoreCase)
        {
            "system", "idle", "registry", "memory compression",
            "dwm", "explorer", "audiodg", "fontdrvhost",
            "sihost", "taskhostw", "ctfmon", "runtimebroker", "searchhost",
            "shellexperiencehost", "startmenuexperiencehost",
            "nvdisplay.container", "nvcontainer", "amdrsserv", "winpare"
        };

        private static readonly string WindowsRootDir = (Environment.GetFolderPath(Environment.SpecialFolder.Windows) ?? @"C:\Windows").TrimEnd('\\') + "\\";

        private static bool IsProtectedProcess(Process p, string procName)
        {
            if (string.IsNullOrWhiteSpace(procName)) return true;
            if (ProtectedShellNames.Contains(procName)) return true;
            try
            {
                // All Session 0 processes are core Windows services or system daemons
                if (p.SessionId == 0) return true;
            }
            catch { return true; }
            try
            {
                string exe = p.MainModule != null ? p.MainModule.FileName : "";
                if (!string.IsNullOrEmpty(exe) && exe.StartsWith(WindowsRootDir, StringComparison.OrdinalIgnoreCase))
                    return true;
            }
            catch
            {
                // Processes whose MainModule cannot be queried are elevated or protected OS processes
                return true;
            }
            return false;
        }

        private static readonly string[] BloatProcessHints = new[]
        {
            "3utools", "mspcmanager", "mspcmanagercore", "mspcmanagerservice",
            "driverbooster", "accstd", "accsvc", "overwolf", "ccleaner",
            "wildtangent", "hpjumpstart"
        };

        private static readonly string[] BloatAppHints = new[]
        {
            "driver booster", "pc manager", "ccleaner",
            "overwolf", "acer care center", "bluestacks", "wildtangent",
            "wondershare", "opera gx", "iobit", "3utools", "bonjour"
        };

        private static readonly string[] DevProcessHints = new[]
        {
            "oracle", "tnslsnr", "mongod", "postgres", "mysqld", "mariadbd", "sqlservr",
            "vmware", "docker", "wsl", "java", "node", "python", "cursor", "code", "antigravity"
        };

        private static List<CacheDef> CacheCatalog;

        [STAThread]
        static void Main(string[] args)
        {
            if (args != null && args.Length >= 3 && string.Equals(args[0], "--admin-worker", StringComparison.OrdinalIgnoreCase))
            {
                int workerCode = RunAdminWorker(args[1], args[2]);
                Environment.ExitCode = workerCode;
                return;
            }

            bool noBrowser = args != null && args.Any(a => string.Equals(a, "--no-browser", StringComparison.OrdinalIgnoreCase));

            bool createdNew;
            using (var mutex = new Mutex(true, "Local\\WinPareStandaloneApp_v2", out createdNew))
            {
                if (!createdNew)
                {
                    try
                    {
                        if (File.Exists(PortFile))
                        {
                            int existingPort;
                            if (int.TryParse(File.ReadAllText(PortFile).Trim(), out existingPort) && existingPort > 0)
                            {
                                Process.Start("http://127.0.0.1:" + existingPort + "/");
                                return;
                            }
                        }
                    }
                    catch { }
                    MessageBox.Show("WinPare is already running in your system tray.", "WinPare", MessageBoxButtons.OK, MessageBoxIcon.Information);
                    return;
                }

                Directory.CreateDirectory(LogDir);
                SessionToken = GenerateToken();
                InitProtectedPaths();
                InitCacheCatalog();
                InitCpuCounter();

                if (!StartHttpServer())
                {
                    MessageBox.Show("Could not bind local server on 127.0.0.1.", "WinPare", MessageBoxButtons.OK, MessageBoxIcon.Error);
                    return;
                }

                try { File.WriteAllText(PortFile, ActivePort.ToString()); } catch { }

                Application.EnableVisualStyles();
                Application.SetCompatibleTextRenderingDefault(false);

                Icon appIcon = null;
                try { appIcon = Icon.ExtractAssociatedIcon(Application.ExecutablePath); } catch { }
                if (appIcon == null) appIcon = SystemIcons.Application;

                var menu = new ContextMenu();
                menu.MenuItems.Add("Open WinPare (127.0.0.1:" + ActivePort + ")", delegate { OpenBrowser(); });
                menu.MenuItems.Add("-");
                menu.MenuItems.Add("Quit WinPare", delegate { ShutdownApp(); });

                TrayIcon = new NotifyIcon
                {
                    Icon = appIcon,
                    Text = "WinPare v" + APP_VERSION + " by zrwlx (127.0.0.1:" + ActivePort + ")",
                    ContextMenu = menu,
                    Visible = true
                };
                TrayIcon.DoubleClick += delegate { OpenBrowser(); };

                if (!noBrowser) OpenBrowser();

                Application.Run();
                CleanupOnExit();
            }
        }

        private static void InitCpuCounter()
        {
            ThreadPool.QueueUserWorkItem(delegate
            {
                try
                {
                    CpuCounter = new PerformanceCounter("Processor", "% Processor Time", "_Total", true);
                    CpuCounter.NextValue();
                }
                catch { CpuCounter = null; }
            });
        }

        private static string GenerateToken()
        {
            byte[] buf = new byte[24];
            using (var rng = new RNGCryptoServiceProvider()) { rng.GetBytes(buf); }
            var sb = new StringBuilder(buf.Length * 2);
            foreach (byte b in buf) sb.Append(b.ToString("x2"));
            return sb.ToString();
        }

        private static void OpenBrowser()
        {
            try { Process.Start("http://127.0.0.1:" + ActivePort + "/"); } catch { }
        }

        private static void ShutdownApp()
        {
            Running = false;
            try { if (Listener != null) Listener.Stop(); } catch { }
            try { if (TrayIcon != null) { TrayIcon.Visible = false; TrayIcon.Dispose(); } } catch { }
            try { if (File.Exists(PortFile)) File.Delete(PortFile); } catch { }
            Application.Exit();
        }

        private static void CleanupOnExit()
        {
            Running = false;
            try { if (Listener != null) Listener.Stop(); } catch { }
            try { if (TrayIcon != null) { TrayIcon.Visible = false; TrayIcon.Dispose(); } } catch { }
            try { if (File.Exists(PortFile)) File.Delete(PortFile); } catch { }
        }

        private static void InitProtectedPaths()
        {
            string sysDrive = Path.GetPathRoot(Environment.SystemDirectory) ?? "C:\\";
            string winDir = Environment.GetFolderPath(Environment.SpecialFolder.Windows);
            string[] basePaths = new[]
            {
                sysDrive, winDir,
                Path.Combine(winDir, "System32"),
                Path.Combine(winDir, "Installer"),
                Path.Combine(winDir, "WinSxS"),
                Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles),
                Environment.GetFolderPath(Environment.SpecialFolder.ProgramFilesX86),
                Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData),
                Path.Combine(sysDrive, "Users"),
                UserHome,
                Environment.GetFolderPath(Environment.SpecialFolder.DesktopDirectory),
                Environment.GetFolderPath(Environment.SpecialFolder.MyDocuments),
                Path.Combine(UserHome, "Downloads"),
                Path.Combine(UserHome, "AppData"),
                LocalAppData, RoamingAppData
            };
            foreach (string p in basePaths)
            {
                if (!string.IsNullOrEmpty(p)) ProtectedPaths.Add(NormalizePath(p));
            }
            foreach (var d in DriveInfo.GetDrives()) ProtectedPaths.Add(NormalizePath(d.Name));
        }

        private static string NormalizePath(string path)
        {
            try
            {
                string full = Path.GetFullPath(path);
                if (full.Length > 3) full = full.TrimEnd('\\', '/');
                return full;
            }
            catch { return (path ?? "").TrimEnd('\\', '/'); }
        }

        private static bool IsProtectedPath(string path)
        {
            if (string.IsNullOrWhiteSpace(path)) return true;
            string norm = NormalizePath(path);
            if (ProtectedPaths.Contains(norm)) return true;
            if (DynamicServicePaths.Contains(norm)) return true;

            string winDir = NormalizePath(Environment.GetFolderPath(Environment.SpecialFolder.Windows));
            if (norm.Equals(winDir, StringComparison.OrdinalIgnoreCase) ||
                norm.StartsWith(winDir + "\\", StringComparison.OrdinalIgnoreCase))
                return true;

            foreach (string svcDir in DynamicServicePaths)
            {
                if (svcDir.Equals(norm, StringComparison.OrdinalIgnoreCase) ||
                    svcDir.StartsWith(norm + "\\", StringComparison.OrdinalIgnoreCase))
                    return true;
            }
            return false;
        }

        private static bool IsReparsePointPath(string path)
        {
            if (string.IsNullOrWhiteSpace(path)) return true;
            try
            {
                FileAttributes attrs = File.GetAttributes(path);
                return (attrs & FileAttributes.ReparsePoint) != 0;
            }
            catch
            {
                return true;
            }
        }

        private static bool HasReparsePointInChain(string fullPath)
        {
            if (string.IsNullOrWhiteSpace(fullPath)) return true;
            string cur = NormalizePath(fullPath);
            int guard = 0;
            while (!string.IsNullOrEmpty(cur) && cur.Length > 3 && guard < 128)
            {
                guard++;
                if (Directory.Exists(cur) || File.Exists(cur))
                {
                    if (IsReparsePointPath(cur)) return true;
                }
                string parent = null;
                try
                {
                    var di = Directory.GetParent(cur);
                    parent = di != null ? di.FullName : null;
                }
                catch { return true; }
                if (string.IsNullOrEmpty(parent) || string.Equals(parent, cur, StringComparison.OrdinalIgnoreCase))
                    break;
                cur = NormalizePath(parent);
            }
            return false;
        }

        private static bool IsPathInsideRoot(string candidatePath, string normalizedRoot)
        {
            if (string.IsNullOrWhiteSpace(candidatePath) || string.IsNullOrWhiteSpace(normalizedRoot))
                return false;
            string cand = NormalizePath(candidatePath);
            string root = NormalizePath(normalizedRoot);
            if (root.Length <= 3) return false;
            return cand.StartsWith(root + "\\", StringComparison.OrdinalIgnoreCase);
        }

        private static bool IsAllowedAdminSystemCache(string normalizedRoot)
        {
            string winDir = NormalizePath(Environment.GetFolderPath(Environment.SpecialFolder.Windows));
            string winTemp = NormalizePath(Path.Combine(winDir, "Temp"));
            string wuDownload = NormalizePath(Path.Combine(winDir, "SoftwareDistribution", "Download"));
            return normalizedRoot.Equals(winTemp, StringComparison.OrdinalIgnoreCase) ||
                   normalizedRoot.Equals(wuDownload, StringComparison.OrdinalIgnoreCase);
        }

        private static bool IsAllowedDownloadsInstallerRoot(string normalizedRoot)
        {
            string dl = NormalizePath(Path.Combine(UserHome, "Downloads"));
            return normalizedRoot.Equals(dl, StringComparison.OrdinalIgnoreCase);
        }

        private static bool ValidateCacheRoot(string path, bool allowAdminSystemTarget, bool allowDownloadsInstallers, out string normalizedRoot, out string reason)
        {
            normalizedRoot = "";
            reason = "";
            if (string.IsNullOrWhiteSpace(path))
            {
                reason = "Blocked: cache path is empty.";
                return false;
            }
            if (!Path.IsPathRooted(path))
            {
                reason = "Blocked: cache path must be absolute: " + path;
                return false;
            }
            try
            {
                normalizedRoot = NormalizePath(path);
            }
            catch (Exception ex)
            {
                reason = "Blocked: invalid path (" + ex.Message + "): " + path;
                return false;
            }
            if (normalizedRoot.Length <= 3)
            {
                reason = "Blocked: refusing to operate on a drive root: " + normalizedRoot;
                return false;
            }
            bool allowedAdmin = allowAdminSystemTarget && IsAllowedAdminSystemCache(normalizedRoot);
            bool allowedDl = allowDownloadsInstallers && IsAllowedDownloadsInstallerRoot(normalizedRoot);
            if (!allowedAdmin && !allowedDl && IsProtectedPath(normalizedRoot))
            {
                reason = "Blocked: protected system or active service path: " + normalizedRoot;
                return false;
            }
            if (!Directory.Exists(normalizedRoot))
            {
                reason = "Path does not exist: " + normalizedRoot;
                return false;
            }
            if (IsReparsePointPath(normalizedRoot) || HasReparsePointInChain(normalizedRoot))
            {
                reason = "Blocked: path or parent directory is a junction, symbolic link, or reparse point: " + normalizedRoot;
                return false;
            }
            return true;
        }

        private static bool ValidateCacheRoot(string path, bool allowAdminSystemTarget, out string normalizedRoot, out string reason)
        {
            return ValidateCacheRoot(path, allowAdminSystemTarget, false, out normalizedRoot, out reason);
        }

        private static bool IsInstallerExt(string ext)
        {
            string e = (ext ?? "").ToLowerInvariant();
            return e == ".exe" || e == ".msi" || e == ".msix" || e == ".msp";
        }

        private static void InitCacheCatalog()
        {
            string sysDrive = Path.GetPathRoot(Environment.SystemDirectory) ?? "C:\\";
            string winDir = Environment.GetFolderPath(Environment.SpecialFolder.Windows);
            string progData = Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData);
            string progFiles86 = Environment.GetFolderPath(Environment.SpecialFolder.ProgramFilesX86);

            CacheCatalog = new List<CacheDef>
            {
                new CacheDef {
                    Id = "user_temp", Label = "Windows User Temp",
                    Paths = new[] { Path.Combine(LocalAppData, "Temp") },
                    Mode = "empty_dir", Safety = "SAFE CACHE", Admin = false,
                    Note = "Temporary files created by apps. Locked files currently in use are safely skipped."
                },
                new CacheDef {
                    Id = "d3d_cache", Label = "DirectX Shader Cache",
                    Paths = new[] { Path.Combine(LocalAppData, "D3DSCache") },
                    Mode = "empty_dir", Safety = "SAFE CACHE", Admin = false,
                    Note = "Windows Direct3D shader cache (rebuilds automatically)."
                },
                new CacheDef {
                    Id = "nvidia_cache", Label = "NVIDIA Shader Caches (DX / GL / Optix)",
                    Paths = new[] {
                        Path.Combine(LocalAppData, "NVIDIA", "DXCache"),
                        Path.Combine(LocalAppData, "NVIDIA", "GLCache"),
                        Path.Combine(LocalAppData, "NVIDIA", "OptixCache")
                    },
                    Mode = "empty_dir", Safety = "SAFE CACHE", Admin = false,
                    Note = "GPU shader caches. Safe to clear; active shaders recompile automatically."
                },
                new CacheDef {
                    Id = "amd_shader_cache", Label = "AMD GPU Shader Caches",
                    Paths = new[] {
                        Path.Combine(LocalAppData, "AMD", "DxCache"),
                        Path.Combine(LocalAppData, "AMD", "GLCache")
                    },
                    Mode = "empty_dir", Safety = "SAFE CACHE", Admin = false,
                    Note = "Compiled GPU shader cache only. Rebuilds automatically when games or apps run."
                },
                new CacheDef {
                    Id = "amd_extracted_drivers", Label = "AMD Extracted Driver Packages (C:\\AMD)",
                    Paths = new[] {
                        Path.Combine(sysDrive, "AMD")
                    },
                    Mode = "empty_dir", Safety = "VERIFY FIRST", Admin = false,
                    Note = "Unpacked AMD driver setup packages, not temporary cache. Verify you do not need these installer files before deleting."
                },
                new CacheDef {
                    Id = "intel_cache", Label = "Intel Shader Cache",
                    Paths = new[] { Path.Combine(LocalAppData, "Intel", "ShaderCache") },
                    Mode = "empty_dir", Safety = "SAFE CACHE", Admin = false,
                    Note = "Intel graphics shader cache."
                },
                new CacheDef {
                    Id = "chrome_cache", Label = "Google Chrome Cache",
                    Paths = new[] {
                        Path.Combine(LocalAppData, "Google", "Chrome", "User Data", "Default", "Cache"),
                        Path.Combine(LocalAppData, "Google", "Chrome", "User Data", "Default", "Code Cache")
                    },
                    Mode = "empty_dir", Safety = "SAFE CACHE", Admin = false,
                    Note = "Web cache only. Bookmarks, passwords, cookies, and history remain untouched."
                },
                new CacheDef {
                    Id = "edge_cache", Label = "Microsoft Edge Cache",
                    Paths = new[] {
                        Path.Combine(LocalAppData, "Microsoft", "Edge", "User Data", "Default", "Cache"),
                        Path.Combine(LocalAppData, "Microsoft", "Edge", "User Data", "Default", "Code Cache")
                    },
                    Mode = "empty_dir", Safety = "SAFE CACHE", Admin = false,
                    Note = "Web cache only. Keeps bookmarks, logins, and cookies intact."
                },
                new CacheDef {
                    Id = "brave_cache", Label = "Brave Browser Cache",
                    Paths = new[] {
                        Path.Combine(LocalAppData, "BraveSoftware", "Brave-Browser", "User Data", "Default", "Cache"),
                        Path.Combine(LocalAppData, "BraveSoftware", "Brave-Browser", "User Data", "Default", "Code Cache")
                    },
                    Mode = "empty_dir", Safety = "SAFE CACHE", Admin = false,
                    Note = "Web cache only. Keeps bookmarks, logins, and cookies intact."
                },
                new CacheDef {
                    Id = "opera_cache", Label = "Opera / Opera GX Cache",
                    Paths = new[] {
                        Path.Combine(LocalAppData, "Opera Software", "Opera GX Stable", "Cache"),
                        Path.Combine(LocalAppData, "Opera Software", "Opera Stable", "Cache")
                    },
                    Mode = "empty_dir", Safety = "SAFE CACHE", Admin = false,
                    Note = "Opera web cache only."
                },
                new CacheDef {
                    Id = "spotify_cache", Label = "Spotify Local Audio Cache",
                    Paths = new[] { Path.Combine(LocalAppData, "Spotify", "Data") },
                    Mode = "empty_dir_kill_spotify", Safety = "SAFE CACHE", Admin = false,
                    Note = "Closes Spotify then clears local audio cache (keeps playlists & account)."
                },
                new CacheDef {
                    Id = "discord_cache", Label = "Discord Media & GPU Cache",
                    Paths = new[] {
                        Path.Combine(RoamingAppData, "discord", "Cache"),
                        Path.Combine(RoamingAppData, "discord", "Code Cache"),
                        Path.Combine(RoamingAppData, "discord", "GPUCache")
                    },
                    Mode = "empty_dir", Safety = "SAFE CACHE", Admin = false,
                    Note = "Cached Discord media/shaders (does not log you out)."
                },
                new CacheDef {
                    Id = "stremio_cache", Label = "Stremio Streaming Cache",
                    Paths = new[] { Path.Combine(LocalAppData, "Stremio", "stremio-cache") },
                    Mode = "empty_dir", Safety = "SAFE CACHE", Admin = false,
                    Note = "Temporary streaming video cache."
                },
                new CacheDef {
                    Id = "steam_cache", Label = "Steam Web & HTTP Cache",
                    Paths = new[] {
                        Path.Combine(LocalAppData, "Steam", "htmlcache"),
                        Path.Combine(progFiles86, "Steam", "appcache", "httpcache")
                    },
                    Mode = "empty_dir", Safety = "SAFE CACHE", Admin = false,
                    Note = "Steam store browser cache (never touches installed games or saves)."
                },
                new CacheDef {
                    Id = "epic_cache", Label = "Epic Games Launcher WebCache",
                    Paths = new[] { Path.Combine(LocalAppData, "EpicGamesLauncher", "Saved", "webcache") },
                    Mode = "empty_dir", Safety = "SAFE CACHE", Admin = false,
                    Note = "Launcher browser cache only."
                },
                new CacheDef {
                    Id = "crash_dumps", Label = "Application Crash Dumps",
                    Paths = new[] { Path.Combine(LocalAppData, "CrashDumps") },
                    Mode = "empty_dir", Safety = "SAFE CACHE", Admin = false,
                    Note = "Old application crash dump files."
                },
                new CacheDef {
                    Id = "pip_uv_cache", Label = "Python Package Caches (pip / uv)",
                    Paths = new[] { Path.Combine(LocalAppData, "pip", "cache"), Path.Combine(LocalAppData, "uv", "cache") },
                    Mode = "empty_dir", Safety = "DEV CACHE", Admin = false,
                    Note = "Downloaded Python wheel cache (re-downloads as needed)."
                },
                new CacheDef {
                    Id = "npm_cache", Label = "Node / npm / pnpm Caches",
                    Paths = new[] {
                        Path.Combine(LocalAppData, "npm-cache"),
                        Path.Combine(RoamingAppData, "npm-cache"),
                        Path.Combine(LocalAppData, "pnpm-cache")
                    },
                    Mode = "empty_dir", Safety = "DEV CACHE", Admin = false,
                    Note = "JavaScript package manager cache."
                },
                new CacheDef {
                    Id = "gradle_cache", Label = "Gradle Build Cache (.gradle\\caches)",
                    Paths = new[] { Path.Combine(UserHome, ".gradle", "caches") },
                    Mode = "empty_dir", Safety = "DEV CACHE", Admin = false,
                    Note = "Java/Android Gradle build cache (re-downloads on next build)."
                },
                new CacheDef {
                    Id = "nuget_cache", Label = ".NET NuGet Package Cache",
                    Paths = new[] { Path.Combine(UserHome, ".nuget", "packages") },
                    Mode = "empty_dir", Safety = "DEV CACHE", Admin = false,
                    Note = "Cached .NET NuGet packages (restores on next build)."
                },
                new CacheDef {
                    Id = "cargo_cache", Label = "Rust Cargo Registry Cache",
                    Paths = new[] { Path.Combine(UserHome, ".cargo", "registry", "cache") },
                    Mode = "empty_dir", Safety = "DEV CACHE", Admin = false,
                    Note = "Downloaded Rust crate archives."
                },
                new CacheDef {
                    Id = "neatdm_chunks", Label = "Neat Download Manager Chunks",
                    Paths = new[] { Path.Combine(RoamingAppData, "NeatDM") },
                    Mode = "empty_dir", Safety = "VERIFY FIRST", Admin = false,
                    Note = "Incomplete download chunks. Verify no paused downloads remain before clearing."
                },
                new CacheDef {
                    Id = "old_installers", Label = "Old Setup Installers (Downloads)",
                    Paths = new[] {
                        Path.Combine(UserHome, "Downloads", "Application"),
                        Path.Combine(UserHome, "Downloads")
                    },
                    Mode = "delete_installers_only", Safety = "VERIFY FIRST", Admin = false,
                    Note = "Moves top-level .exe/.msi/.msix/.msp installer files inside Downloads to the Windows Recycle Bin (keeps documents, zips, media, and subfolders)."
                },
                new CacheDef {
                    Id = "iobit_data", Label = "IObit Driver Booster Backups",
                    Paths = new[] { Path.Combine(progData, "IObit") },
                    Mode = "admin_delete", Safety = "ADMIN / UAC", Admin = true,
                    Note = "Driver Booster backups and download cache. Verify you do not need to roll back any driver before clearing."
                },
                new CacheDef {
                    Id = "win_update_cache", Label = "Windows Update Download Cache",
                    Paths = new[] { Path.Combine(winDir, "SoftwareDistribution", "Download") },
                    Mode = "admin_winupdate", Safety = "ADMIN / UAC", Admin = true,
                    Note = "Temporarily stops Windows Update (wuauserv) and BITS if running, clears SoftwareDistribution\\Download, then restores both services to their original state."
                },
                new CacheDef {
                    Id = "win_temp", Label = "Windows System Temp",
                    Paths = new[] { Path.Combine(winDir, "Temp") },
                    Mode = "admin_wintemp", Safety = "ADMIN / UAC", Admin = true,
                    Note = "System-wide temporary files in C:\\Windows\\Temp."
                },
                new CacheDef {
                    Id = "win_upgrade_leftovers", Label = "Windows Upgrade Leftovers ($GetCurrent / $WinREAgent / Windows.old)",
                    Paths = new[] {
                        Path.Combine(sysDrive, "$GetCurrent"),
                        Path.Combine(sysDrive, "$WinREAgent"),
                        Path.Combine(sysDrive, "Windows.old")
                    },
                    Mode = "disk_cleanup_only", Safety = "DISK CLEANUP", Admin = false,
                    Note = "Use official Windows Disk Cleanup -> Clean up system files to remove safely."
                }
            };
        }

        private static bool StartHttpServer()
        {
            int[] portsToTry = new[] { 8765, 8766, 8767, 0 };
            foreach (int p in portsToTry)
            {
                try
                {
                    var tcp = new TcpListener(IPAddress.Loopback, p);
                    tcp.Start();
                    Listener = tcp;
                    ActivePort = ((IPEndPoint)tcp.LocalEndpoint).Port;
                    var acceptThread = new Thread(AcceptLoop) { IsBackground = true };
                    acceptThread.Start();
                    return true;
                }
                catch { }
            }
            return false;
        }

        private static void AcceptLoop()
        {
            while (Running)
            {
                try
                {
                    TcpClient client = Listener.AcceptTcpClient();
                    ThreadPool.QueueUserWorkItem(delegate { HandleClient(client); });
                }
                catch { if (!Running) break; }
            }
        }

        private static void HandleClient(TcpClient client)
        {
            using (client)
            {
                client.ReceiveTimeout = 15000;
                client.SendTimeout = 60000;
                try
                {
                    using (NetworkStream ns = client.GetStream())
                    {
                        var req = ReadHttpRequest(ns);
                        if (req == null) return;

                        string hostHeader;
                        req.Headers.TryGetValue("host", out hostHeader);
                        if (!IsValidLocalHost(hostHeader))
                        {
                            WriteJson(ns, 403, new Dictionary<string, object> { { "error", "Forbidden: invalid Host header." } });
                            return;
                        }

                        string method = req.Method;
                        string rawPath = req.Path;
                        string pathOnly = rawPath;
                        string query = "";
                        int qIdx = rawPath.IndexOf('?');
                        if (qIdx >= 0)
                        {
                            pathOnly = rawPath.Substring(0, qIdx);
                            query = rawPath.Substring(qIdx + 1);
                        }

                        bool isSensitive = method == "POST" || pathOnly.StartsWith("/api/", StringComparison.OrdinalIgnoreCase);
                        if (isSensitive && !IsValidLocalOrigin(req))
                        {
                            WriteJson(ns, 403, new Dictionary<string, object> { { "error", "Forbidden: cross-origin request rejected." } });
                            return;
                        }

                        if (method == "GET" && (pathOnly == "/" || pathOnly == "/index.html"))
                        {
                            string html = LoadEmbeddedHtml()
                                .Replace("__WINPARE_TOKEN__", SessionToken)
                                .Replace("__APP_VERSION__", APP_VERSION);
                            WriteResponse(ns, 200, "text/html; charset=utf-8", Encoding.UTF8.GetBytes(html));
                            return;
                        }

                        if (method == "GET" && pathOnly == "/api/icon")
                        {
                            var qs = ParseQueryString(query);
                            string iconId = qs.ContainsKey("id") ? qs["id"] : "";
                            byte[] png = GetIconPngById(iconId);
                            if (png != null && png.Length > 0)
                                WriteIconPng(ns, png);
                            else
                                WriteResponse(ns, 404, "text/plain", new byte[0]);
                            return;
                        }

                        if (method == "GET" && pathOnly == "/api/pulse")
                        {
                            WriteJson(ns, 200, GetFastPulse());
                            return;
                        }

                        if (method == "GET" && pathOnly == "/api/scan")
                        {
                            WriteJson(ns, 200, ScanSystemNative());
                            return;
                        }

                        if (method == "GET" && pathOnly == "/api/caches")
                        {
                            var swc = Stopwatch.StartNew();
                            var cList = MeasureCachesParallel();
                            swc.Stop();
                            WriteJson(ns, 200, new Dictionary<string, object> {
                                { "caches", cList },
                                { "elapsedMs", swc.ElapsedMilliseconds }
                            });
                            return;
                        }

                        if (method == "GET" && pathOnly == "/api/cache-preview")
                        {
                            var qs = ParseQueryString(query);
                            string cid = qs.ContainsKey("id") ? qs["id"] : "";
                            WriteJson(ns, 200, PreviewCacheFiles(cid));
                            return;
                        }

                        if (method == "GET" && pathOnly == "/api/winget-updates")
                        {
                            WriteJson(ns, 200, QueryWingetUpdates());
                            return;
                        }

                        if (method == "GET" && pathOnly == "/api/explore")
                        {
                            var qs = ParseQueryString(query);
                            string target = qs.ContainsKey("path") ? qs["path"] : UserHome;
                            bool bigFilesMode = qs.ContainsKey("mode") && qs["mode"] == "bigfiles";
                            if (bigFilesMode)
                                WriteJson(ns, 200, FindLargestFiles(target, 200L * 1024 * 1024, 40));
                            else
                                WriteJson(ns, 200, ScanFolderBreakdown(target, 30));
                            return;
                        }

                        if (method == "POST")
                        {
                            string tok;
                            if (!req.Headers.TryGetValue("x-winpare-token", out tok) || tok != SessionToken)
                            {
                                WriteJson(ns, 403, new Dictionary<string, object> { { "error", "Invalid session token. Reload page." } });
                                return;
                            }

                            if (pathOnly == "/api/quit")
                            {
                                WriteJson(ns, 200, new Dictionary<string, object> { { "ok", true }, { "message", "Shutting down WinPare..." } });
                                ThreadPool.QueueUserWorkItem(delegate { Thread.Sleep(250); ShutdownApp(); });
                                return;
                            }

                            var bodyObj = string.IsNullOrWhiteSpace(req.Body)
                                ? new Dictionary<string, object>()
                                : NewJson().Deserialize<Dictionary<string, object>>(req.Body);

                            if (pathOnly == "/api/action")
                            {
                                var results = new List<object>();
                                if (bodyObj != null && bodyObj.ContainsKey("actions") && bodyObj["actions"] is ArrayList)
                                {
                                    foreach (var item in (ArrayList)bodyObj["actions"])
                                    {
                                        var act = item as Dictionary<string, object>;
                                        if (act != null) results.Add(ExecuteAction(act));
                                    }
                                }
                                WriteJson(ns, 200, new Dictionary<string, object> { { "results", results } });
                                return;
                            }

                            if (pathOnly == "/api/admin")
                            {
                                var ops = new List<Dictionary<string, object>>();
                                if (bodyObj != null && bodyObj.ContainsKey("ops") && bodyObj["ops"] is ArrayList)
                                {
                                    foreach (var item in (ArrayList)bodyObj["ops"])
                                    {
                                        var op = item as Dictionary<string, object>;
                                        if (op != null) ops.Add(op);
                                    }
                                }
                                WriteJson(ns, 200, RunAdminBatch(ops));
                                return;
                            }
                        }

                        WriteJson(ns, 404, new Dictionary<string, object> { { "error", "Not found" } });
                    }
                }
                catch (Exception ex)
                {
                    try
                    {
                        Directory.CreateDirectory(LogDir);
                        File.AppendAllText(Path.Combine(LogDir, "http_error.log"), DateTime.Now.ToString("s") + " " + ex.Message + Environment.NewLine);
                    }
                    catch { }
                    try
                    {
                        WriteJson(client.GetStream(), 500, new Dictionary<string, object> { { "ok", false }, { "message", "Internal server error: " + ex.Message } });
                    }
                    catch { }
                }
            }
        }

        private class HttpReq
        {
            public string Method;
            public string Path;
            public Dictionary<string, string> Headers = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
            public string Body = "";
        }

        private static HttpReq ReadHttpRequest(NetworkStream ns)
        {
            var ms = new MemoryStream();
            byte[] buf = new byte[4096];
            int headerEnd = -1;
            while (headerEnd < 0)
            {
                int n = ns.Read(buf, 0, buf.Length);
                if (n <= 0) return null;
                ms.Write(buf, 0, n);
                byte[] cur = ms.ToArray();
                headerEnd = FindHeaderEnd(cur);
                if (cur.Length > 65536 && headerEnd < 0) return null;
            }
            byte[] all = ms.ToArray();
            string headerText = Encoding.ASCII.GetString(all, 0, headerEnd);
            string[] lines = headerText.Split(new[] { "\r\n" }, StringSplitOptions.None);
            if (lines.Length == 0) return null;
            string[] parts = lines[0].Split(' ');
            if (parts.Length < 2) return null;

            var req = new HttpReq { Method = parts[0].ToUpperInvariant(), Path = parts[1] };
            for (int i = 1; i < lines.Length; i++)
            {
                int colon = lines[i].IndexOf(':');
                if (colon > 0)
                    req.Headers[lines[i].Substring(0, colon).Trim().ToLowerInvariant()] = lines[i].Substring(colon + 1).Trim();
            }
            int contentLen = 0;
            string clStr;
            if (req.Headers.TryGetValue("content-length", out clStr)) int.TryParse(clStr, out contentLen);
            int bodyStart = headerEnd + 4;
            int already = all.Length - bodyStart;
            if (contentLen > 0 && contentLen < 4 * 1024 * 1024)
            {
                byte[] bodyBytes = new byte[contentLen];
                int copied = Math.Min(already, contentLen);
                if (copied > 0) Buffer.BlockCopy(all, bodyStart, bodyBytes, 0, copied);
                int offset = copied;
                while (offset < contentLen)
                {
                    int n = ns.Read(bodyBytes, offset, contentLen - offset);
                    if (n <= 0) break;
                    offset += n;
                }
                req.Body = Encoding.UTF8.GetString(bodyBytes, 0, offset);
            }
            return req;
        }

        private static int FindHeaderEnd(byte[] data)
        {
            for (int i = 0; i <= data.Length - 4; i++)
                if (data[i] == 13 && data[i + 1] == 10 && data[i + 2] == 13 && data[i + 3] == 10) return i;
            return -1;
        }

        private static Dictionary<string, string> ParseQueryString(string query)
        {
            var dict = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
            if (string.IsNullOrEmpty(query)) return dict;
            foreach (string pair in query.Split('&'))
            {
                int eq = pair.IndexOf('=');
                if (eq > 0)
                    dict[Uri.UnescapeDataString(pair.Substring(0, eq).Replace('+', ' '))] =
                        Uri.UnescapeDataString(pair.Substring(eq + 1).Replace('+', ' '));
            }
            return dict;
        }

        private static void WriteIconPng(NetworkStream ns, byte[] body)
        {
            string hdr = string.Format(
                "HTTP/1.1 200 OK\r\nContent-Type: image/png\r\nContent-Length: {0}\r\nCache-Control: public, max-age=3600\r\nConnection: close\r\n\r\n",
                body.Length);
            byte[] hdrBytes = Encoding.ASCII.GetBytes(hdr);
            ns.Write(hdrBytes, 0, hdrBytes.Length);
            ns.Write(body, 0, body.Length);
            ns.Flush();
        }

        private static string RegisterIconPath(string rawPath)
        {
            if (string.IsNullOrWhiteSpace(rawPath)) return "";
            string clean = CleanIconSourcePath(rawPath);
            if (string.IsNullOrEmpty(clean) || !File.Exists(clean)) return "";

            string id = ShortHash(clean.ToLowerInvariant());
            IconIdToPath[id] = clean;
            return id;
        }

        private static string CleanIconSourcePath(string raw)
        {
            string s = raw.Trim();
            if (s.StartsWith("\""))
            {
                int end = s.IndexOf('"', 1);
                if (end > 1) s = s.Substring(1, end - 1);
            }
            // Strip ",0" or ",-101" icon resource index suffix
            int comma = s.LastIndexOf(',');
            if (comma > 0)
            {
                string tail = s.Substring(comma + 1).Trim();
                int dummy;
                if (int.TryParse(tail, out dummy)) s = s.Substring(0, comma).Trim();
            }
            s = s.Trim('"', ' ');
            // Expand environment vars like %ProgramFiles%
            if (s.Contains("%"))
            {
                try { s = Environment.ExpandEnvironmentVariables(s); } catch { }
            }
            if (File.Exists(s)) return s;
            // Try extracting .exe from command line
            string exe = ExtractExePath(raw);
            if (!string.IsNullOrEmpty(exe) && File.Exists(exe)) return exe;
            return "";
        }

        private static string ShortHash(string input)
        {
            using (var sha = SHA256.Create())
            {
                byte[] hash = sha.ComputeHash(Encoding.UTF8.GetBytes(input));
                var sb = new StringBuilder(12);
                for (int i = 0; i < 6; i++) sb.Append(hash[i].ToString("x2"));
                return sb.ToString();
            }
        }

        private static byte[] GetIconPngById(string id)
        {
            if (string.IsNullOrWhiteSpace(id)) return null;
            byte[] cached;
            if (IconPngCache.TryGetValue(id, out cached)) return cached;

            string filePath;
            if (!IconIdToPath.TryGetValue(id, out filePath) || !File.Exists(filePath)) return null;

            try
            {
                if (filePath.EndsWith(".png", StringComparison.OrdinalIgnoreCase))
                {
                    using (Image img = Image.FromFile(filePath))
                    using (Bitmap dst = new Bitmap(32, 32, PixelFormat.Format32bppArgb))
                    using (Graphics g = Graphics.FromImage(dst))
                    using (MemoryStream ms = new MemoryStream())
                    {
                        g.InterpolationMode = InterpolationMode.HighQualityBicubic;
                        g.SmoothingMode = SmoothingMode.HighQuality;
                        g.Clear(Color.Transparent);
                        g.DrawImage(img, 0, 0, 32, 32);
                        dst.Save(ms, ImageFormat.Png);
                        byte[] bytes = ms.ToArray();
                        IconPngCache[id] = bytes;
                        return bytes;
                    }
                }
                using (Icon ico = Icon.ExtractAssociatedIcon(filePath))
                {
                    if (ico == null) return null;
                    using (Bitmap rawBmp = ico.ToBitmap())
                    using (Bitmap dst = new Bitmap(32, 32, PixelFormat.Format32bppArgb))
                    using (Graphics g = Graphics.FromImage(dst))
                    using (MemoryStream ms = new MemoryStream())
                    {
                        g.InterpolationMode = InterpolationMode.HighQualityBicubic;
                        g.SmoothingMode = SmoothingMode.HighQuality;
                        g.Clear(Color.Transparent);
                        g.DrawImage(rawBmp, 0, 0, 32, 32);
                        dst.Save(ms, ImageFormat.Png);
                        byte[] bytes = ms.ToArray();
                        IconPngCache[id] = bytes;
                        return bytes;
                    }
                }
            }
            catch { return null; }
        }

        private static void WriteJson(NetworkStream ns, int code, object obj)
        {
            WriteResponse(ns, code, "application/json; charset=utf-8", Encoding.UTF8.GetBytes(NewJson().Serialize(obj)));
        }

        private static bool IsValidLocalHost(string hostHeader)
        {
            if (string.IsNullOrWhiteSpace(hostHeader)) return false;
            string h = hostHeader.Trim();
            return string.Equals(h, "127.0.0.1:" + ActivePort, StringComparison.OrdinalIgnoreCase) ||
                   string.Equals(h, "localhost:" + ActivePort, StringComparison.OrdinalIgnoreCase);
        }

        private static bool IsValidLocalOrigin(HttpReq req)
        {
            string expectedIp = "http://127.0.0.1:" + ActivePort;
            string expectedLocal = "http://localhost:" + ActivePort;

            string origin;
            if (req.Headers.TryGetValue("origin", out origin) && !string.IsNullOrWhiteSpace(origin))
            {
                string o = origin.Trim().TrimEnd('/');
                if (!string.Equals(o, expectedIp, StringComparison.OrdinalIgnoreCase) &&
                    !string.Equals(o, expectedLocal, StringComparison.OrdinalIgnoreCase))
                    return false;
            }

            string referer;
            if (req.Headers.TryGetValue("referer", out referer) && !string.IsNullOrWhiteSpace(referer))
            {
                string r = referer.Trim();
                bool okIp = string.Equals(r, expectedIp, StringComparison.OrdinalIgnoreCase) ||
                            r.StartsWith(expectedIp + "/", StringComparison.OrdinalIgnoreCase);
                bool okLocal = string.Equals(r, expectedLocal, StringComparison.OrdinalIgnoreCase) ||
                               r.StartsWith(expectedLocal + "/", StringComparison.OrdinalIgnoreCase);
                if (!okIp && !okLocal) return false;
            }

            string sfs;
            if (req.Headers.TryGetValue("sec-fetch-site", out sfs) &&
                string.Equals(sfs.Trim(), "cross-site", StringComparison.OrdinalIgnoreCase))
            {
                return false;
            }

            return true;
        }

        private static void WriteResponse(NetworkStream ns, int code, string contentType, byte[] body)
        {
            string status = code == 200 ? "OK" : (code == 403 ? "Forbidden" : (code == 404 ? "Not Found" : "Error"));
            string hdr = string.Format(
                "HTTP/1.1 {0} {1}\r\nContent-Type: {2}\r\nContent-Length: {3}\r\nCache-Control: no-store\r\nX-Content-Type-Options: nosniff\r\nX-Frame-Options: DENY\r\nConnection: close\r\n\r\n",
                code, status, contentType, body.Length);
            byte[] hdrBytes = Encoding.ASCII.GetBytes(hdr);
            ns.Write(hdrBytes, 0, hdrBytes.Length);
            ns.Write(body, 0, body.Length);
            ns.Flush();
        }

        private static string LoadEmbeddedHtml()
        {
            var asm = Assembly.GetExecutingAssembly();
            using (Stream s = asm.GetManifestResourceStream("WinPare.index.html"))
            {
                if (s != null) using (var sr = new StreamReader(s, Encoding.UTF8)) return sr.ReadToEnd();
            }
            return "<h1>WinPare embedded UI missing</h1>";
        }

        private static string RunCmd(string file, string args, int timeoutMs, out int exitCode)
        {
            var psi = new ProcessStartInfo
            {
                FileName = file,
                Arguments = args,
                UseShellExecute = false,
                RedirectStandardOutput = true,
                RedirectStandardError = true,
                StandardOutputEncoding = Encoding.UTF8,
                StandardErrorEncoding = Encoding.UTF8,
                CreateNoWindow = true
            };
            using (var p = Process.Start(psi))
            {
                var outSb = new StringBuilder();
                var errSb = new StringBuilder();
                p.OutputDataReceived += delegate(object s, DataReceivedEventArgs e) { if (e.Data != null) outSb.AppendLine(e.Data); };
                p.ErrorDataReceived += delegate(object s, DataReceivedEventArgs e) { if (e.Data != null) errSb.AppendLine(e.Data); };
                p.BeginOutputReadLine();
                p.BeginErrorReadLine();
                if (!p.WaitForExit(timeoutMs))
                {
                    try { p.Kill(); } catch { }
                    exitCode = -1;
                    return "Timeout";
                }
                p.WaitForExit();
                exitCode = p.ExitCode;
                string o = outSb.ToString().Trim();
                return string.IsNullOrEmpty(o) ? errSb.ToString().Trim() : o;
            }
        }

        private static Dictionary<string, object> QuerySensorsNative(bool forceRefresh)
        {
            lock (SensorLock)
            {
                if (!forceRefresh && CachedSensors != null && (DateTime.UtcNow - LastSensorReadUtc).TotalSeconds < 6.0)
                    return new Dictionary<string, object>(CachedSensors);
            }

            object cpuTempC = null;
            string gpuName = "";
            object gpuTempC = null;
            object gpuUtilPct = null;
            object gpuMemUsedMB = null;
            object gpuMemTotalMB = null;

            // 1. CPU / ACPI Thermal Zone temperature via CIMV2 (works without Admin on many laptops)
            try
            {
                using (var searcher = new ManagementObjectSearcher(@"root\CIMV2", "SELECT HighPrecisionTemperature, Temperature FROM Win32_PerfFormattedData_Counters_ThermalZoneInformation"))
                {
                    double maxC = -1;
                    foreach (ManagementObject o in searcher.Get())
                    {
                        double c = -1;
                        try
                        {
                            object hp = o["HighPrecisionTemperature"];
                            if (hp != null)
                            {
                                double hpv = Convert.ToDouble(hp);
                                if (hpv > 2000) c = (hpv / 10.0) - 273.15;
                            }
                        }
                        catch { }
                        if (c < 0)
                        {
                            try
                            {
                                object tv = o["Temperature"];
                                if (tv != null)
                                {
                                    double kv = Convert.ToDouble(tv);
                                    if (kv > 200) c = kv - 273.15;
                                }
                            }
                            catch { }
                        }
                        if (c >= 15.0 && c <= 115.0 && c > maxC) maxC = c;
                    }
                    if (maxC >= 15.0) cpuTempC = (int)Math.Round(maxC);
                }
            }
            catch { }

            // 2. NVIDIA GPU temperature & load via nvidia-smi (no Admin required)
            try
            {
                int rc;
                string outp = RunCmd("nvidia-smi.exe", "--query-gpu=name,temperature.gpu,utilization.gpu,memory.used,memory.total --format=csv,noheader,nounits", 2500, out rc);
                if (rc == 0 && !string.IsNullOrWhiteSpace(outp))
                {
                    string[] lines = outp.Split(new[] { "\r\n", "\n" }, StringSplitOptions.RemoveEmptyEntries);
                    if (lines.Length > 0)
                    {
                        string[] parts = lines[0].Split(',');
                        if (parts.Length >= 5)
                        {
                            gpuName = parts[0].Trim();
                            double tVal;
                            double uVal;
                            double muVal;
                            double mtVal;
                            if (double.TryParse(parts[1].Trim(), System.Globalization.NumberStyles.Float, System.Globalization.CultureInfo.InvariantCulture, out tVal) && tVal >= 0 && tVal <= 120)
                                gpuTempC = (int)Math.Round(tVal);
                            if (double.TryParse(parts[2].Trim(), System.Globalization.NumberStyles.Float, System.Globalization.CultureInfo.InvariantCulture, out uVal) && uVal >= 0 && uVal <= 100)
                                gpuUtilPct = (int)Math.Round(uVal);
                            if (double.TryParse(parts[3].Trim(), System.Globalization.NumberStyles.Float, System.Globalization.CultureInfo.InvariantCulture, out muVal) && muVal >= 0)
                                gpuMemUsedMB = (int)Math.Round(muVal);
                            if (double.TryParse(parts[4].Trim(), System.Globalization.NumberStyles.Float, System.Globalization.CultureInfo.InvariantCulture, out mtVal) && mtVal > 0)
                                gpuMemTotalMB = (int)Math.Round(mtVal);
                        }
                    }
                }
            }
            catch { }

            var snap = new Dictionary<string, object>
            {
                { "cpuTempC", cpuTempC },
                { "gpuName", gpuName },
                { "gpuTempC", gpuTempC },
                { "gpuUtilPct", gpuUtilPct },
                { "gpuMemUsedMB", gpuMemUsedMB },
                { "gpuMemTotalMB", gpuMemTotalMB }
            };

            lock (SensorLock)
            {
                CachedSensors = snap;
                LastSensorReadUtc = DateTime.UtcNow;
            }
            return new Dictionary<string, object>(snap);
        }

        // Ultra-fast <15ms telemetry pulse using pure Win32 APIs (no PowerShell!)
        private static Dictionary<string, object> GetFastPulse()
        {
            var mem = new MEMORYSTATUSEX();
            GlobalMemoryStatusEx(mem);
            double totalRam = Math.Round(mem.ullTotalPhys / 1073741824.0, 2);
            double availRam = Math.Round(mem.ullAvailPhys / 1073741824.0, 2);
            double usedPct = totalRam > 0 ? Math.Round((1.0 - (availRam / totalRam)) * 100.0, 1) : 0;
            double commitLimit = Math.Round(mem.ullTotalPageFile / 1073741824.0, 2);
            double commitUsed = Math.Round((mem.ullTotalPageFile - mem.ullAvailPageFile) / 1073741824.0, 2);

            double cpuPct = 0;
            try { if (CpuCounter != null) cpuPct = Math.Round(CpuCounter.NextValue(), 1); } catch { }

            var sensors = QuerySensorsNative(false);

            return new Dictionary<string, object>
            {
                { "cpuPct", cpuPct },
                { "ramTotalGB", totalRam },
                { "ramFreeGB", availRam },
                { "ramUsedPct", usedPct },
                { "commitUsedGB", commitUsed },
                { "commitLimitGB", commitLimit },
                { "cpuTempC", sensors["cpuTempC"] },
                { "gpuName", sensors["gpuName"] },
                { "gpuTempC", sensors["gpuTempC"] },
                { "gpuUtilPct", sensors["gpuUtilPct"] },
                { "gpuMemUsedMB", sensors["gpuMemUsedMB"] },
                { "gpuMemTotalMB", sensors["gpuMemTotalMB"] },
                { "timestamp", DateTime.Now.ToString("HH:mm:ss") }
            };
        }

        // Native C# full scan (zero PowerShell cold start — runs in parallel!)
        private static Dictionary<string, object> ScanSystemNative()
        {
            var sw = Stopwatch.StartNew();
            string sysDrive = Environment.GetEnvironmentVariable("SystemDrive") ?? "C:";
            string sysRoot = sysDrive + "\\";

            // Parallel task buckets
            Dictionary<string, object> hwInfo = null;
            List<Dictionary<string, object>> powerPlans = null;
            string activePowerGuid = "";
            string activePowerName = "Unknown";
            List<Dictionary<string, object>> processes = null;
            List<string> bloatRunning = new List<string>();
            List<Dictionary<string, object>> services = null;
            List<Dictionary<string, object>> dbToggles = null;
            HashSet<string> runningDbNames = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
            List<Dictionary<string, object>> caches = null;
            List<Dictionary<string, object>> startup = null;
            List<Dictionary<string, object>> installedApps = null;
            List<Dictionary<string, object>> tasks = null;
            List<Dictionary<string, object>> diskHealth = null;
            Dictionary<string, object> bootMetrics = null;
            Dictionary<string, object> sensors = null;

            Parallel.Invoke(
                () => { hwInfo = QueryHardwareWmi(); },
                () => { powerPlans = QueryPowerPlans(out activePowerGuid, out activePowerName); },
                () => { processes = QueryProcessesNative(out bloatRunning); },
                () => { services = QueryServicesNative(out dbToggles, out runningDbNames); },
                () => { startup = QueryStartupNative(); },
                () => { installedApps = QueryInstalledAppsNative(); },
                () => { tasks = QueryScheduledTasksFast(); },
                () => { diskHealth = QueryDiskHealth(); },
                () => { bootMetrics = QueryBootMetrics(); },
                () => { sensors = QuerySensorsNative(true); }
            );
            caches = new List<Dictionary<string, object>>();

            // Fast Win32 memory & Recycle Bin
            var pulse = GetFastPulse();
            var rbInfo = new SHQUERYRBINFO { cbSize = Marshal.SizeOf(typeof(SHQUERYRBINFO)) };
            long rbBytes = 0; long rbCount = 0;
            try
            {
                if (SHQueryRecycleBin(null, ref rbInfo) == 0)
                {
                    rbBytes = rbInfo.i64Size;
                    rbCount = rbInfo.i64NumItems;
                }
            }
            catch { }

            // Pagefile & hiberfil sizes via directory listing (reads metadata without locking)
            double pagefileGB = 0, hiberfilGB = 0;
            try
            {
                foreach (var f in new DirectoryInfo(sysRoot).GetFiles("*.sys"))
                {
                    if (f.Name.Equals("pagefile.sys", StringComparison.OrdinalIgnoreCase))
                        pagefileGB = Math.Round(f.Length / 1073741824.0, 2);
                    else if (f.Name.Equals("hiberfil.sys", StringComparison.OrdinalIgnoreCase))
                        hiberfilGB = Math.Round(f.Length / 1073741824.0, 2);
                }
            }
            catch { }

            // Logical volumes via DriveInfo
            var volumes = new List<Dictionary<string, object>>();
            double sysFreePct = 100, sysFreeGB = 0;
            foreach (var d in DriveInfo.GetDrives())
            {
                try
                {
                    if (!d.IsReady || d.TotalSize < 1073741824L) continue;
                    if (d.DriveType != DriveType.Fixed && d.DriveType != DriveType.Removable) continue;
                    string drv = d.Name.TrimEnd('\\');
                    double tot = Math.Round(d.TotalSize / 1073741824.0, 1);
                    double free = Math.Round(d.AvailableFreeSpace / 1073741824.0, 1);
                    double used = Math.Round((d.TotalSize - d.AvailableFreeSpace) / 1073741824.0, 1);
                    double fp = Math.Round((d.AvailableFreeSpace / (double)d.TotalSize) * 100.0, 1);
                    if (drv.Equals(sysDrive, StringComparison.OrdinalIgnoreCase))
                    {
                        sysFreePct = fp; sysFreeGB = free;
                    }
                    volumes.Add(new Dictionary<string, object> {
                        { "drive", drv },
                        { "label", d.VolumeLabel },
                        { "driveType", d.DriveType.ToString() },
                        { "totalGB", tot },
                        { "usedGB", used },
                        { "freeGB", free },
                        { "freePct", fp }
                    });
                }
                catch { }
            }

            // Build 4 Concrete Bottleneck Pillars + Findings (strict, verifiable, zero snake oil)
            double ramPct = Convert.ToDouble(pulse["ramUsedPct"]);
            double ramTotal = Convert.ToDouble(pulse["ramTotalGB"]);
            double commitUsed = Convert.ToDouble(pulse["commitUsedGB"]);
            bool isPowerSaver = activePowerName.ToLowerInvariant().Contains("power saver");

            var disksList = hwInfo.ContainsKey("disks") ? hwInfo["disks"] as List<Dictionary<string, object>> : new List<Dictionary<string, object>>();
            bool sysIsHdd = disksList.Any(dk => Convert.ToString(dk["media"]).Equals("HDD", StringComparison.OrdinalIgnoreCase) && !Convert.ToString(dk["bus"]).Equals("USB", StringComparison.OrdinalIgnoreCase));

            int enabledStartup = startup.Count(s => Convert.ToBoolean(s["enabled"]));
            int bloatAppsCount = installedApps.Count(a => Convert.ToBoolean(a["isBloat"]));

            var pillars = new List<Dictionary<string, object>>
            {
                new Dictionary<string, object> {
                    { "name", "Power & CPU" },
                    { "status", isPowerSaver ? "CRITICAL" : "PASS" },
                    { "summary", isPowerSaver ? "Power saver caps CPU boost" : activePowerName + " (" + pulse["cpuPct"] + "% CPU)" }
                },
                new Dictionary<string, object> {
                    { "name", "Memory & Swap" },
                    { "status", (ramPct >= 82 || ramTotal <= 8.5) ? "CRITICAL" : (ramPct >= 70 ? "WARN" : "PASS") },
                    { "summary", string.Format("{0}% RAM · {1} GB commit · {2} GB pagefile", ramPct, commitUsed, pagefileGB) }
                },
                new Dictionary<string, object> {
                    { "name", "Storage & Disk" },
                    { "status", (sysFreePct < 12 || sysIsHdd) ? "CRITICAL" : (sysFreePct < 18 ? "WARN" : "PASS") },
                    { "summary", string.Format("{0} {1} GB free ({2}%){3}", sysDrive, sysFreeGB, sysFreePct, sysIsHdd ? " · HDD detected" : "") }
                },
                new Dictionary<string, object> {
                    { "name", "Startup & Bloat" },
                    { "status", (bloatRunning.Count > 0 || enabledStartup > 6) ? "WARN" : "PASS" },
                    { "summary", string.Format("{0} enabled startup · {1} bloat proc · {2} bloat apps", enabledStartup, bloatRunning.Count, bloatAppsCount) }
                }
            };

            var findings = new List<Dictionary<string, object>>();
            if (isPowerSaver)
                findings.Add(MakeFinding("HIGH", "Power Plan throttled on Power saver", "CPU boost clocks are capped. Switch to Balanced in the Power Plan card."));
            if (sysIsHdd)
                findings.Add(MakeFinding("HIGH", "Internal mechanical HDD detected", "Running Windows on an HDD is a severe physical bottleneck. Migrating OS to an SSD is the #1 upgrade."));
            if (sysFreePct < 15.0)
                findings.Add(MakeFinding("HIGH", string.Format("System drive {0} is low ({1} GB / {2}% free)", sysDrive, sysFreeGB, sysFreePct), "SSDs slow down under 15% free space. Clean safe caches or archive large folders to another drive."));
            if (ramPct >= 75.0)
                findings.Add(MakeFinding("HIGH", string.Format("High RAM pressure ({0}% used, {1} GB committed)", ramPct, commitUsed), "Stop unused heavy apps or switch database/VM services to Manual."));
            if (runningDbNames.Count > 0)
                findings.Add(MakeFinding("MED", "Background database services running: " + string.Join(", ", runningDbNames), "Use the Quick DB Toggle buttons below the telemetry strip when not developing."));
            if (bloatRunning.Count > 0)
                findings.Add(MakeFinding("MED", "Bloat processes active: " + string.Join(", ", bloatRunning.Distinct()), "Stop them in Live Processes and uninstall via Tab 6 (Apps & Uninstaller)."));
            if (findings.Count == 0)
                findings.Add(MakeFinding("OK", "No critical bottlenecks detected", "Power plan, RAM pressure, and system drive headroom all look healthy."));

            sw.Stop();
            var result = new Dictionary<string, object>
            {
                { "version", APP_VERSION },
                { "scanMs", sw.ElapsedMilliseconds },
                { "userHome", UserHome },
                { "localAppData", LocalAppData },
                { "roamingAppData", RoamingAppData },
                { "sysDrive", sysDrive },
                { "model", hwInfo["model"] },
                { "os", hwInfo["os"] },
                { "cpuName", hwInfo["cpuName"] },
                { "cpuCores", hwInfo["cpuCores"] },
                { "cpuThreads", hwInfo["cpuThreads"] },
                { "cpuPct", pulse["cpuPct"] },
                { "cpuTempC", sensors != null ? sensors["cpuTempC"] : null },
                { "gpuName", sensors != null ? sensors["gpuName"] : "" },
                { "gpuTempC", sensors != null ? sensors["gpuTempC"] : null },
                { "gpuUtilPct", sensors != null ? sensors["gpuUtilPct"] : null },
                { "gpuMemUsedMB", sensors != null ? sensors["gpuMemUsedMB"] : null },
                { "gpuMemTotalMB", sensors != null ? sensors["gpuMemTotalMB"] : null },
                { "gpus", hwInfo["gpus"] },
                { "disks", disksList },
                { "uptimeHours", hwInfo["uptimeHours"] },
                { "batteryPct", hwInfo["batteryPct"] },
                { "onAC", hwInfo["onAC"] },
                { "activePowerGuid", activePowerGuid },
                { "activePowerName", activePowerName },
                { "powerPlans", powerPlans },
                { "ramTotalGB", pulse["ramTotalGB"] },
                { "ramFreeGB", pulse["ramFreeGB"] },
                { "ramUsedPct", pulse["ramUsedPct"] },
                { "commitUsedGB", pulse["commitUsedGB"] },
                { "commitLimitGB", pulse["commitLimitGB"] },
                { "pagefileGB", pagefileGB },
                { "hiberfilGB", hiberfilGB },
                { "recycleCount", rbCount },
                { "recycleGB", Math.Round(rbBytes / 1073741824.0, 2) },
                { "volumes", volumes },
                { "pillars", pillars },
                { "findings", findings },
                { "dbToggles", dbToggles },
                { "protectedServiceDirs", DynamicServicePaths.ToList() },
                { "caches", caches },
                { "processes", processes },
                { "services", services },
                { "startup", startup },
                { "installedApps", installedApps },
                { "tasks", tasks },
                { "diskHealth", diskHealth },
                { "bootMetrics", bootMetrics },
                { "timestamp", DateTime.Now.ToString("HH:mm:ss") }
            };
            return result;
        }

        private static Dictionary<string, object> MakeFinding(string sev, string title, string detail)
        {
            return new Dictionary<string, object> { { "severity", sev }, { "title", title }, { "detail", detail } };
        }

        private static Dictionary<string, object> QueryHardwareWmi()
        {
            string model = "Windows PC", osStr = Environment.OSVersion.ToString(), cpuName = "CPU";
            int cores = Environment.ProcessorCount, threads = Environment.ProcessorCount;
            double uptimeHours = Math.Round(Environment.TickCount / 3600000.0, 1);
            var gpus = new List<string>();
            var disks = new List<Dictionary<string, object>>();
            object batPct = null;
            bool onAC = true;

            try
            {
                using (var s = new ManagementObjectSearcher("SELECT Manufacturer, Model FROM Win32_ComputerSystem"))
                    foreach (ManagementObject o in s.Get()) { model = (Convert.ToString(o["Manufacturer"]) + " " + Convert.ToString(o["Model"])).Trim(); break; }
            }
            catch { }

            try
            {
                using (var s = new ManagementObjectSearcher("SELECT Caption, BuildNumber, LastBootUpTime FROM Win32_OperatingSystem"))
                    foreach (ManagementObject o in s.Get())
                    {
                        osStr = Convert.ToString(o["Caption"]).Trim() + " (Build " + Convert.ToString(o["BuildNumber"]) + ")";
                        string bootRaw = Convert.ToString(o["LastBootUpTime"]);
                        if (!string.IsNullOrEmpty(bootRaw))
                            uptimeHours = Math.Round((DateTime.Now - ManagementDateTimeConverter.ToDateTime(bootRaw)).TotalHours, 1);
                        break;
                    }
            }
            catch { }

            try
            {
                using (var s = new ManagementObjectSearcher("SELECT Name, NumberOfCores, NumberOfLogicalProcessors FROM Win32_Processor"))
                    foreach (ManagementObject o in s.Get())
                    {
                        cpuName = Convert.ToString(o["Name"]).Trim();
                        cores = Convert.ToInt32(o["NumberOfCores"]);
                        threads = Convert.ToInt32(o["NumberOfLogicalProcessors"]);
                        break;
                    }
            }
            catch { }

            try
            {
                using (var s = new ManagementObjectSearcher("SELECT Name FROM Win32_VideoController"))
                    foreach (ManagementObject o in s.Get())
                    {
                        string gn = Convert.ToString(o["Name"]).Trim();
                        if (!string.IsNullOrEmpty(gn)) gpus.Add(gn);
                    }
            }
            catch { }

            try
            {
                using (var s = new ManagementObjectSearcher(@"root\Microsoft\Windows\Storage", "SELECT FriendlyName, MediaType, BusType, HealthStatus, Size FROM MSFT_PhysicalDisk"))
                    foreach (ManagementObject o in s.Get())
                    {
                        int mt = o["MediaType"] != null ? Convert.ToInt32(o["MediaType"]) : 0;
                        string media = mt == 4 ? "SSD" : (mt == 3 ? "HDD" : "Disk");
                        int bt = o["BusType"] != null ? Convert.ToInt32(o["BusType"]) : 0;
                        string bus = bt == 17 ? "NVMe" : (bt == 11 ? "SATA" : (bt == 7 ? "USB" : "Bus" + bt));
                        int hs = o["HealthStatus"] != null ? Convert.ToInt32(o["HealthStatus"]) : 0;
                        string health = hs == 0 ? "Healthy" : (hs == 1 ? "Warning" : "Unhealthy");
                        long sz = o["Size"] != null ? Convert.ToInt64(o["Size"]) : 0;
                        disks.Add(new Dictionary<string, object> {
                            { "name", Convert.ToString(o["FriendlyName"]).Trim() },
                            { "media", media }, { "bus", bus }, { "health", health },
                            { "sizeGB", Math.Round(sz / 1073741824.0, 0) }
                        });
                    }
            }
            catch { }

            try
            {
                var ps = SystemInformation.PowerStatus;
                if (ps.BatteryChargeStatus != BatteryChargeStatus.NoSystemBattery)
                {
                    batPct = (int)Math.Round(ps.BatteryLifePercent * 100);
                    onAC = ps.PowerLineStatus == PowerLineStatus.Online;
                }
            }
            catch { }

            return new Dictionary<string, object> {
                { "model", model }, { "os", osStr }, { "cpuName", cpuName },
                { "cpuCores", cores }, { "cpuThreads", threads }, { "uptimeHours", uptimeHours },
                { "gpus", gpus }, { "disks", disks }, { "batteryPct", batPct }, { "onAC", onAC }
            };
        }

        private static List<Dictionary<string, object>> QueryPowerPlans(out string activeGuid, out string activeName)
        {
            activeGuid = "";
            activeName = "Unknown";
            var plans = new List<Dictionary<string, object>>();
            int rc;
            string txt = RunCmd("powercfg.exe", "/list", 5000, out rc);
            foreach (string line in txt.Split(new[] { "\r\n", "\n" }, StringSplitOptions.RemoveEmptyEntries))
            {
                var m = Regex.Match(line, @"GUID:\s+([0-9a-fA-F-]+)\s+\((.+?)\)(\s*\*)?$");
                if (m.Success)
                {
                    string g = m.Groups[1].Value;
                    string n = m.Groups[2].Value.Trim();
                    bool act = !string.IsNullOrEmpty(m.Groups[3].Value);
                    if (act) { activeGuid = g; activeName = n; }
                    plans.Add(new Dictionary<string, object> { { "guid", g }, { "name", n }, { "active", act } });
                }
            }
            return plans;
        }

        private static List<Dictionary<string, object>> QueryProcessesNative(out List<string> bloatRunning)
        {
            bloatRunning = new List<string>();
            var grouped = new Dictionary<string, double[]>(StringComparer.OrdinalIgnoreCase); // [count, wsBytes, privBytes, cpuSec]
            var procIcons = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
            var protectedNames = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
            foreach (var p in Process.GetProcesses())
            {
                try
                {
                    string name = p.ProcessName;
                    double ws = p.WorkingSet64;
                    double priv = p.PrivateMemorySize64;
                    double cpu = 0;
                    try { cpu = p.TotalProcessorTime.TotalSeconds; } catch { }
                    if (IsProtectedProcess(p, name)) protectedNames.Add(name);
                    if (!procIcons.ContainsKey(name))
                    {
                        try
                        {
                            string exe = p.MainModule != null ? p.MainModule.FileName : "";
                            string icoId = RegisterIconPath(exe);
                            if (!string.IsNullOrEmpty(icoId)) procIcons[name] = icoId;
                        }
                        catch { }
                    }
                    double[] arr;
                    if (!grouped.TryGetValue(name, out arr))
                    {
                        arr = new double[4];
                        grouped[name] = arr;
                    }
                    arr[0] += 1; arr[1] += ws; arr[2] += priv; arr[3] += cpu;
                }
                catch { }
                finally { try { p.Dispose(); } catch { } }
            }

            var list = new List<Dictionary<string, object>>();
            foreach (var kv in grouped.OrderByDescending(x => x.Value[2]).Take(30))
            {
                string name = kv.Key;
                string low = name.ToLowerInvariant();
                string cat; bool killable;
                if (protectedNames.Contains(name)) { cat = "ESSENTIAL"; killable = false; }
                else if (BloatProcessHints.Any(h => low.Contains(h))) { cat = "BLOAT"; killable = true; bloatRunning.Add(name); }
                else if (DevProcessHints.Any(h => low.Contains(h))) { cat = "DEV / DB"; killable = low != "oracle" && low != "mongod" && low != "postgres" && low != "mysqld" && low != "sqlservr"; }
                else { cat = "USER APP"; killable = true; }

                string ico;
                procIcons.TryGetValue(name, out ico);
                list.Add(new Dictionary<string, object> {
                    { "name", name },
                    { "count", (int)kv.Value[0] },
                    { "ramMB", Math.Round(kv.Value[1] / 1048576.0, 1) },
                    { "privateMB", Math.Round(kv.Value[2] / 1048576.0, 1) },
                    { "cpuSec", Math.Round(kv.Value[3], 1) },
                    { "category", cat },
                    { "killable", killable },
                    { "iconId", ico ?? "" }
                });
            }
            return list;
        }

        private static List<Dictionary<string, object>> QueryServicesNative(out List<Dictionary<string, object>> dbToggles, out HashSet<string> runningDbNames)
        {
            var list = new List<Dictionary<string, object>>();
            var dbGroups = new Dictionary<string, List<string>>(StringComparer.OrdinalIgnoreCase);
            runningDbNames = new HashSet<string>(StringComparer.OrdinalIgnoreCase);

            try
            {
                using (var s = new ManagementObjectSearcher("SELECT Name, DisplayName, State, StartMode, PathName FROM Win32_Service"))
                {
                    foreach (ManagementObject o in s.Get())
                    {
                        string pathName = Convert.ToString(o["PathName"] ?? "");
                        if (string.IsNullOrEmpty(pathName)) continue;
                        if (Regex.IsMatch(pathName, @"Windows\\(system32|SysWOW64)\\", RegexOptions.IgnoreCase) ||
                            pathName.IndexOf("Windows Defender", StringComparison.OrdinalIgnoreCase) >= 0)
                            continue;

                        string name = Convert.ToString(o["Name"] ?? "");
                        string disp = Convert.ToString(o["DisplayName"] ?? "");
                        string state = Convert.ToString(o["State"] ?? "");
                        string startMode = Convert.ToString(o["StartMode"] ?? "");

                        bool interesting = state == "Running" || startMode == "Auto" ||
                            Regex.IsMatch(name, @"Oracle|MongoDB|Postgres|MySQL|MariaDB|MSSQL|VMAuthd|VMUSBArb|SQLWriter|ACCSvc|PCManager|Bonjour|Apple Mobile", RegexOptions.IgnoreCase);
                        if (!interesting) continue;

                        // Auto-protect active service folders inside UserProfile
                        string exePath = ExtractExePath(pathName);
                        if (!string.IsNullOrEmpty(exePath))
                        {
                            try
                            {
                                string dir = Path.GetDirectoryName(exePath);
                                if (!string.IsNullOrEmpty(dir))
                                {
                                    string parentDir = Path.GetFileName(dir).Equals("bin", StringComparison.OrdinalIgnoreCase) ? Path.GetDirectoryName(dir) : dir;
                                    if (!string.IsNullOrEmpty(parentDir) && parentDir.StartsWith(UserHome, StringComparison.OrdinalIgnoreCase))
                                        DynamicServicePaths.Add(NormalizePath(parentDir));
                                }
                            }
                            catch { }
                        }

                        string combo = (name + " " + disp).ToLowerInvariant();
                        string cat;
                        if (combo.Contains("oracle")) { cat = "DEV / DB"; AddToGroup(dbGroups, "Oracle", name); if (state == "Running") runningDbNames.Add("Oracle"); }
                        else if (combo.Contains("mongo")) { cat = "DEV / DB"; AddToGroup(dbGroups, "MongoDB", name); if (state == "Running") runningDbNames.Add("MongoDB"); }
                        else if (combo.Contains("postgres")) { cat = "DEV / DB"; AddToGroup(dbGroups, "PostgreSQL", name); if (state == "Running") runningDbNames.Add("PostgreSQL"); }
                        else if (combo.Contains("mysql") || combo.Contains("mariadb")) { cat = "DEV / DB"; AddToGroup(dbGroups, "MySQL", name); if (state == "Running") runningDbNames.Add("MySQL"); }
                        else if (combo.Contains("sqlwriter") || combo.Contains("mssql") || combo.Contains("vmware") || combo.Contains("wsl") || combo.Contains("docker")) cat = "DEV / DB";
                        else if (combo.Contains("pcmanager") || combo.Contains("accsvc") || combo.Contains("acer care") || combo.Contains("iobit") || combo.Contains("driver") || combo.Contains("bonjour") || combo.Contains("apple mobile") || combo.Contains("overwolf") || combo.Contains("bluestacks") || combo.Contains("hp ")) cat = "BLOAT / OEM";
                        else if (combo.Contains("nvidia") || combo.Contains("amd") || combo.Contains("intel") || combo.Contains("realtek") || combo.Contains("nitro") || combo.Contains("predator")) cat = "HARDWARE";
                        else cat = "3RD PARTY";

                        list.Add(new Dictionary<string, object> {
                            { "Name", name }, { "DisplayName", disp }, { "State", state },
                            { "StartMode", startMode }, { "PathName", pathName }, { "category", cat },
                            { "iconId", RegisterIconPath(exePath) }
                        });
                    }
                }
            }
            catch { }

            list = list.OrderByDescending(x => Convert.ToString(x["State"]) == "Running").ThenBy(x => Convert.ToString(x["DisplayName"])).ToList();
            dbToggles = new List<Dictionary<string, object>>();
            foreach (var kv in dbGroups)
            {
                dbToggles.Add(new Dictionary<string, object> {
                    { "label", kv.Key }, { "services", kv.Value }, { "running", runningDbNames.Contains(kv.Key) }
                });
            }
            return list;
        }

        private static List<Dictionary<string, object>> MeasureCachesParallel()
        {
            var bag = new ConcurrentBag<Dictionary<string, object>>();
            Parallel.ForEach(CacheCatalog, new ParallelOptions { MaxDegreeOfParallelism = 8 }, cfg =>
            {
                int totalFiles = 0;
                long bytes = 0;
                int skippedReparse = 0;
                bool truncated = false;
                string blockedReason = "";
                var validPaths = new List<string>();
                bool isDiskCleanup = cfg.Mode == "disk_cleanup_only";

                if (isDiskCleanup)
                {
                    foreach (string p in cfg.Paths)
                    {
                        if (Directory.Exists(p) && !IsReparsePointPath(p))
                        {
                            validPaths.Add(p);
                            bytes += DirSizeBytes(p, false);
                        }
                    }
                }
                else
                {
                    foreach (string p in cfg.Paths)
                    {
                        string normRoot;
                        string err;
                        if (ValidateCacheRoot(p, cfg.Admin, cfg.Mode == "delete_installers_only", out normRoot, out err))
                        {
                            validPaths.Add(normRoot);
                        }
                        else if (Directory.Exists(p) && (IsReparsePointPath(p) || HasReparsePointInChain(p)))
                        {
                            validPaths.Add(NormalizePath(p));
                            if (string.IsNullOrEmpty(blockedReason)) blockedReason = err;
                        }
                    }
                    if (string.IsNullOrEmpty(blockedReason) || validPaths.Count > 0)
                    {
                        EnumerateCacheTargets(cfg, 0, out totalFiles, out bytes, out skippedReparse, out truncated, out blockedReason);
                    }
                }

                double mb = Math.Round(bytes / 1048576.0, 1);
                double gb = Math.Round(bytes / 1073741824.0, 2);
                if (validPaths.Count > 0 && (mb >= 1.0 || cfg.Id == "win_upgrade_leftovers" || !string.IsNullOrEmpty(blockedReason)))
                {
                    bag.Add(new Dictionary<string, object> {
                        { "id", cfg.Id }, { "label", cfg.Label }, { "paths", validPaths },
                        { "sizeBytes", bytes }, { "sizeMB", mb }, { "sizeGB", gb },
                        { "fileCount", totalFiles }, { "skippedReparse", skippedReparse },
                        { "truncated", truncated }, { "blockedReason", blockedReason },
                        { "mode", cfg.Mode }, { "safety", cfg.Safety }, { "admin", cfg.Admin }, { "note", cfg.Note }
                    });
                }
            });
            return bag.OrderByDescending(c => Convert.ToInt64(c["sizeBytes"])).ToList();
        }

        private static List<Dictionary<string, object>> QueryStartupNative()
        {
            var list = new List<Dictionary<string, object>>();
            ReadRunKey(Registry.CurrentUser, @"Software\Microsoft\Windows\CurrentVersion\Run", @"Software\Microsoft\Windows\CurrentVersion\Explorer\StartupApproved\Run", "HKCU", true, list);
            ReadRunKey(Registry.LocalMachine, @"Software\Microsoft\Windows\CurrentVersion\Run", @"Software\Microsoft\Windows\CurrentVersion\Explorer\StartupApproved\Run", "HKLM", false, list);
            ReadRunKey(Registry.LocalMachine, @"Software\WOW6432Node\Microsoft\Windows\CurrentVersion\Run", @"Software\Microsoft\Windows\CurrentVersion\Explorer\StartupApproved\Run32", "HKLM32", false, list);
            return list;
        }

        private static void ReadRunKey(RegistryKey hive, string runSub, string apprSub, string scope, bool canToggleNoAdmin, List<Dictionary<string, object>> outList)
        {
            try
            {
                using (var rk = hive.OpenSubKey(runSub, false))
                {
                    if (rk == null) return;
                    using (var ak = hive.OpenSubKey(apprSub, false))
                    {
                        foreach (string name in rk.GetValueNames())
                        {
                            if (string.IsNullOrEmpty(name)) continue;
                            string cmd = Convert.ToString(rk.GetValue(name) ?? "");
                            bool enabled = true;
                            if (ak != null)
                            {
                                var raw = ak.GetValue(name) as byte[];
                                if (raw != null && raw.Length > 0 && raw[0] != 2 && raw[0] != 6) enabled = false;
                            }
                            outList.Add(new Dictionary<string, object> {
                                { "name", name }, { "command", cmd }, { "scope", scope },
                                { "enabled", enabled }, { "toggleable", canToggleNoAdmin },
                                { "iconId", RegisterIconPath(cmd) }
                            });
                        }
                    }
                }
            }
            catch { }
        }

        private static List<Dictionary<string, object>> QueryInstalledAppsNative()
        {
            var seen = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
            var list = new List<Dictionary<string, object>>();
            ReadUninstallHive(Registry.LocalMachine, @"SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall", seen, list);
            ReadUninstallHive(Registry.LocalMachine, @"SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall", seen, list);
            ReadUninstallHive(Registry.CurrentUser, @"SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall", seen, list);

            // Also include common Microsoft Store / AppX apps (like Microsoft PC Manager, Clipchamp, Copilot, etc.)
            ReadAppxStoreApps(list);

            var nameCounts = new Dictionary<string, int>(StringComparer.OrdinalIgnoreCase);
            foreach (var app in list)
            {
                string dn = Convert.ToString(app["name"]).Trim();
                int c; nameCounts.TryGetValue(dn, out c); nameCounts[dn] = c + 1;
            }
            foreach (var app in list)
            {
                string dn = Convert.ToString(app["name"]).Trim();
                app["isDuplicate"] = nameCounts[dn] > 1;
            }

            return list.OrderByDescending(a => Convert.ToInt32(a["installDateNum"]))
                       .ThenByDescending(a => Convert.ToBoolean(a["isBloat"]))
                       .ThenByDescending(a => Convert.ToDouble(a["sizeMB"]))
                       .Take(150).ToList();
        }

        private static void ResolveInstallDate(string rawRegDate, string fallbackPath, out string dateStr, out int dateNum)
        {
            dateStr = "";
            dateNum = 0;
            string s = (rawRegDate ?? "").Trim();
            if (Regex.IsMatch(s, "^\\d{8}$"))
            {
                int y = int.Parse(s.Substring(0, 4));
                int m = int.Parse(s.Substring(4, 2));
                int d = int.Parse(s.Substring(6, 2));
                if (y >= 1995 && y <= 2035 && m >= 1 && m <= 12 && d >= 1 && d <= 31)
                {
                    dateStr = string.Format("{0:D4}-{1:D2}-{2:D2}", y, m, d);
                    dateNum = y * 10000 + m * 100 + d;
                    return;
                }
            }
            if (string.IsNullOrWhiteSpace(fallbackPath)) return;
            try
            {
                string target = fallbackPath.Trim().Trim('"');
                if (!Directory.Exists(target) && !File.Exists(target))
                {
                    string cleaned = CleanIconSourcePath(fallbackPath);
                    if (!string.IsNullOrEmpty(cleaned)) target = cleaned;
                }
                if (Directory.Exists(target))
                {
                    DateTime dt = Directory.GetLastWriteTime(target);
                    if (dt.Year >= 1995 && dt.Year <= 2035)
                    {
                        dateStr = dt.ToString("yyyy-MM-dd");
                        dateNum = dt.Year * 10000 + dt.Month * 100 + dt.Day;
                    }
                }
                else if (File.Exists(target))
                {
                    DateTime dt = File.GetLastWriteTime(target);
                    if (dt.Year >= 1995 && dt.Year <= 2035)
                    {
                        dateStr = dt.ToString("yyyy-MM-dd");
                        dateNum = dt.Year * 10000 + dt.Month * 100 + dt.Day;
                    }
                }
            }
            catch { }
        }

        private static string FindStoreAppLogo(string installLocation)
        {
            if (string.IsNullOrWhiteSpace(installLocation) || !Directory.Exists(installLocation)) return "";
            try
            {
                string assetsDir = Path.Combine(installLocation, "Assets");
                string searchRoot = Directory.Exists(assetsDir) ? assetsDir : installLocation;
                var pngs = new DirectoryInfo(searchRoot).EnumerateFiles("*.png", System.IO.SearchOption.AllDirectories)
                    .Where(f => f.Length > 200 && f.Length < 300000)
                    .Take(80)
                    .ToList();
                if (pngs.Count == 0) return "";
                var best = pngs.FirstOrDefault(f => f.Name.IndexOf("Square44x44Logo", StringComparison.OrdinalIgnoreCase) >= 0 && f.Name.IndexOf("targetsize-48", StringComparison.OrdinalIgnoreCase) >= 0)
                    ?? pngs.FirstOrDefault(f => f.Name.IndexOf("Square44x44Logo", StringComparison.OrdinalIgnoreCase) >= 0)
                    ?? pngs.FirstOrDefault(f => f.Name.IndexOf("StoreLogo", StringComparison.OrdinalIgnoreCase) >= 0)
                    ?? pngs.FirstOrDefault(f => f.Name.IndexOf("Square150x150Logo", StringComparison.OrdinalIgnoreCase) >= 0)
                    ?? pngs.FirstOrDefault(f => f.Name.IndexOf("Logo", StringComparison.OrdinalIgnoreCase) >= 0)
                    ?? pngs[0];
                return best != null ? best.FullName : "";
            }
            catch { return ""; }
        }

        private static void ReadAppxStoreApps(List<Dictionary<string, object>> list)
        {
            try
            {
                string[] storeBloatHints = new[] {
                    "pcmanager", "clipchamp", "bingnews", "bingweather", "solitaire",
                    "zunevideo", "zunemusic", "xbox", "copilot", "todos", "tiktok",
                    "instagram", "facebook", "spotify", "disney", "netflix", "candy",
                    "linkedin", "teams", "yourphone", "people", "feedbackhub", "gethelp"
                };

                string[] skipFrameworkHints = new[] {
                    "vclibs", "net.native", "ui.xaml", "windowsappruntime", "directx",
                    "services.store", "extension", "languageexperiencepack",
                    "heifimage", "hevcvideo", "vp9video", "webpimage", "rawimage", "av1video",
                    "storepurchaseapp", "windowsstore", "desktopappinstaller", "sechealthui",
                    "winappruntime", "microsoft.winget", "microsoft.webmedia"
                };

                const string repoPath = @"Software\Classes\Local Settings\Software\Microsoft\Windows\CurrentVersion\AppModel\Repository\Packages";
                using (var root = Registry.CurrentUser.OpenSubKey(repoPath, false))
                {
                    if (root == null) return;
                    var seenPkg = new HashSet<string>(StringComparer.OrdinalIgnoreCase);

                    foreach (string fullName in root.GetSubKeyNames())
                    {
                        try
                        {
                            using (var sk = root.OpenSubKey(fullName, false))
                            {
                                if (sk == null) continue;
                                string instLoc = Convert.ToString(sk.GetValue("PackageRootFolder") ?? "").Trim();
                                if (string.IsNullOrEmpty(instLoc) ||
                                    instLoc.IndexOf(@"\WindowsApps\", StringComparison.OrdinalIgnoreCase) < 0)
                                    continue;

                                string[] parts = fullName.Split('_');
                                string pkgName = parts.Length > 0 ? parts[0] : fullName;
                                string ver = parts.Length > 1 ? parts[1] : "";
                                if (string.IsNullOrEmpty(pkgName) || !seenPkg.Add(pkgName)) continue;

                                string low = pkgName.ToLowerInvariant();
                                if (skipFrameworkHints.Any(h => low.Contains(h))) continue;

                                string dispName = Convert.ToString(sk.GetValue("DisplayName") ?? "").Trim();
                                string friendly = dispName;
                                if (string.IsNullOrEmpty(friendly) || friendly.StartsWith("@{", StringComparison.Ordinal) || friendly.StartsWith("ms-resource:", StringComparison.OrdinalIgnoreCase))
                                {
                                    friendly = pkgName;
                                    int dot = friendly.LastIndexOf('.');
                                    if (dot > 0 && dot < friendly.Length - 1) friendly = friendly.Substring(dot + 1);
                                }

                                bool isBloat = storeBloatHints.Any(h => low.Contains(h));
                                string logoPath = FindStoreAppLogo(instLoc);
                                string sDate; int sDateNum;
                                ResolveInstallDate("", instLoc, out sDate, out sDateNum);
                                list.Add(new Dictionary<string, object> {
                                    { "name", friendly + " (Store App)" },
                                    { "publisher", pkgName },
                                    { "version", ver },
                                    { "sizeMB", 0.0 },
                                    { "installDate", sDate },
                                    { "installDateNum", sDateNum },
                                    { "uninstall", fullName },
                                    { "appType", "STORE" },
                                    { "isBloat", isBloat },
                                    { "iconId", RegisterIconPath(logoPath) }
                                });
                            }
                        }
                        catch { }
                    }
                }
            }
            catch { }
        }

        private static void ReadUninstallHive(RegistryKey hive, string subPath, HashSet<string> seen, List<Dictionary<string, object>> list)
        {
            try
            {
                using (var root = hive.OpenSubKey(subPath, false))
                {
                    if (root == null) return;
                    foreach (string skName in root.GetSubKeyNames())
                    {
                        try
                        {
                            using (var sk = root.OpenSubKey(skName, false))
                            {
                                if (sk == null) continue;
                                if (Convert.ToInt32(sk.GetValue("SystemComponent") ?? 0) == 1) continue;
                                string name = Convert.ToString(sk.GetValue("DisplayName") ?? "").Trim();
                                if (string.IsNullOrEmpty(name)) continue;
                                string uninst = Convert.ToString(sk.GetValue("UninstallString") ?? "").Trim();
                                if (string.IsNullOrEmpty(uninst)) continue;

                                string pub = Convert.ToString(sk.GetValue("Publisher") ?? "").Trim();
                                string ver = Convert.ToString(sk.GetValue("DisplayVersion") ?? "").Trim();
                                long kb = 0;
                                try { kb = Convert.ToInt64(sk.GetValue("EstimatedSize") ?? 0); } catch { }
                                string dedupKey = name + "|" + ver + "|" + uninst;
                                if (!seen.Add(dedupKey)) continue;

                                string low = (name + " " + pub).ToLowerInvariant();
                                bool isBloat = BloatAppHints.Any(h => low.Contains(h));

                                string dispIcon = Convert.ToString(sk.GetValue("DisplayIcon") ?? "").Trim();
                                string instLocWin = Convert.ToString(sk.GetValue("InstallLocation") ?? "").Trim();
                                string rawDate = Convert.ToString(sk.GetValue("InstallDate") ?? "").Trim();
                                string wDate; int wDateNum;
                                string dateFb = !string.IsNullOrEmpty(instLocWin) ? instLocWin : (!string.IsNullOrEmpty(dispIcon) ? dispIcon : uninst);
                                ResolveInstallDate(rawDate, dateFb, out wDate, out wDateNum);
                                string iconId = RegisterIconPath(dispIcon);
                                if (string.IsNullOrEmpty(iconId)) iconId = RegisterIconPath(uninst);

                                list.Add(new Dictionary<string, object> {
                                    { "name", name }, { "publisher", pub }, { "version", ver },
                                    { "sizeMB", Math.Round(kb / 1024.0, 1) },
                                    { "installDate", wDate },
                                    { "installDateNum", wDateNum },
                                    { "uninstall", uninst }, { "appType", "WIN32" }, { "isBloat", isBloat },
                                    { "iconId", iconId }
                                });
                            }
                        }
                        catch { }
                    }
                }
            }
            catch { }
        }

        private static List<Dictionary<string, object>> QueryScheduledTasksFast()
        {
            var list = new List<Dictionary<string, object>>();
            int rc;
            string csv = RunCmd("schtasks.exe", "/query /fo CSV /nh", 4000, out rc);
            if (rc != 0 || string.IsNullOrWhiteSpace(csv)) return list;
            var seen = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
            foreach (string line in csv.Split(new[] { "\r\n", "\n" }, StringSplitOptions.RemoveEmptyEntries))
            {
                var cols = ParseCsvLine(line);
                if (cols.Count < 3) continue;
                string fullName = cols[0];
                if (fullName.StartsWith("\\Microsoft\\Windows\\", StringComparison.OrdinalIgnoreCase) ||
                    fullName.StartsWith("\\SoftLanding\\", StringComparison.OrdinalIgnoreCase) ||
                    fullName.Equals("TaskName", StringComparison.OrdinalIgnoreCase))
                    continue;
                if (!seen.Add(fullName)) continue;
                string shortName = fullName.TrimStart('\\');
                int lastSlash = shortName.LastIndexOf('\\');
                if (lastSlash >= 0) shortName = shortName.Substring(lastSlash + 1);
                string status = cols[2];
                list.Add(new Dictionary<string, object> {
                    { "name", shortName }, { "path", fullName }, { "state", status }, { "action", fullName }
                });
            }
            return list.OrderBy(t => Convert.ToString(t["state"]) == "Disabled").ThenBy(t => Convert.ToString(t["name"])).Take(40).ToList();
        }

        private static List<string> ParseCsvLine(string line)
        {
            var res = new List<string>();
            var sb = new StringBuilder();
            bool inQ = false;
            for (int i = 0; i < line.Length; i++)
            {
                char c = line[i];
                if (c == '"')
                {
                    if (inQ && i + 1 < line.Length && line[i + 1] == '"') { sb.Append('"'); i++; }
                    else inQ = !inQ;
                }
                else if (c == ',' && !inQ) { res.Add(sb.ToString()); sb.Clear(); }
                else sb.Append(c);
            }
            res.Add(sb.ToString());
            return res;
        }

        private static void AddToGroup(Dictionary<string, List<string>> map, string key, string val)
        {
            List<string> list;
            if (!map.TryGetValue(key, out list)) { list = new List<string>(); map[key] = list; }
            if (!list.Contains(val)) list.Add(val);
        }

        private static string ExtractExePath(string rawPath)
        {
            if (string.IsNullOrWhiteSpace(rawPath)) return "";
            rawPath = rawPath.Trim();
            if (rawPath.StartsWith("\""))
            {
                int end = rawPath.IndexOf('"', 1);
                if (end > 1) return rawPath.Substring(1, end - 1);
            }
            int exeIdx = rawPath.IndexOf(".exe", StringComparison.OrdinalIgnoreCase);
            if (exeIdx > 0) return rawPath.Substring(0, exeIdx + 4);
            string[] toks = rawPath.Split(' ');
            return toks.Length > 0 ? toks[0] : "";
        }

        private static long DirSizeBytes(string path, bool installersOnly)
        {
            if (string.IsNullOrEmpty(path)) return 0;
            if (File.Exists(path)) { try { return new FileInfo(path).Length; } catch { return 0; } }
            if (!Directory.Exists(path)) return 0;
            if (installersOnly)
            {
                long sum = 0;
                foreach (var f in SafeFiles(new DirectoryInfo(path)))
                {
                    string ext = f.Extension.ToLowerInvariant();
                    if (ext == ".exe" || ext == ".msi" || ext == ".msix" || ext == ".msp")
                        try { sum += f.Length; } catch { }
                }
                return sum;
            }
            long total = 0; int seen = 0;
            var stack = new Stack<string>();
            stack.Push(path);
            while (stack.Count > 0)
            {
                string cur = stack.Pop();
                try
                {
                    var di = new DirectoryInfo(cur);
                    if ((di.Attributes & FileAttributes.ReparsePoint) != 0) continue;
                    foreach (var f in di.EnumerateFiles())
                    {
                        try { total += f.Length; } catch { }
                        seen++;
                        if (seen >= 400000) return total;
                    }
                    foreach (var sub in di.EnumerateDirectories())
                    {
                        try { if ((sub.Attributes & FileAttributes.ReparsePoint) == 0) stack.Push(sub.FullName); } catch { }
                    }
                }
                catch { }
            }
            return total;
        }

        private static Dictionary<string, object> ScanFolderBreakdown(string targetPath, int topN)
        {
            if (string.IsNullOrWhiteSpace(targetPath) || !Directory.Exists(targetPath))
                return new Dictionary<string, object> { { "error", "Folder does not exist: " + targetPath } };

            var di = new DirectoryInfo(targetPath);
            bool isSysRoot = NormalizePath(targetPath).Equals(NormalizePath(Path.GetPathRoot(Environment.SystemDirectory)), StringComparison.OrdinalIgnoreCase);
            var skipSysRoot = new HashSet<string>(StringComparer.OrdinalIgnoreCase) { "Windows", "System Volume Information", "$Recycle.Bin", "WindowsApps" };

            var dirs = new List<DirectoryInfo>();
            var files = new List<Dictionary<string, object>>();
            try
            {
                foreach (var sub in di.EnumerateDirectories())
                {
                    try
                    {
                        if ((sub.Attributes & FileAttributes.ReparsePoint) != 0) continue;
                        if (isSysRoot && skipSysRoot.Contains(sub.Name)) continue;
                        dirs.Add(sub);
                    }
                    catch { }
                }
                foreach (var f in di.EnumerateFiles())
                {
                    try
                    {
                        if (f.Length >= 15 * 1024 * 1024)
                        {
                            files.Add(new Dictionary<string, object> {
                                { "name", f.Name }, { "path", f.FullName }, { "type", "FILE" },
                                { "sizeBytes", f.Length }, { "sizeGB", Math.Round(f.Length / 1073741824.0, 2) },
                                { "sizeMB", Math.Round(f.Length / 1048576.0, 1) },
                                { "protected", IsProtectedPath(f.FullName) }
                            });
                        }
                    }
                    catch { }
                }
            }
            catch (Exception ex) { return new Dictionary<string, object> { { "error", ex.Message } }; }

            var bag = new ConcurrentBag<Dictionary<string, object>>();
            Parallel.ForEach(dirs, new ParallelOptions { MaxDegreeOfParallelism = 10 }, sub =>
            {
                long sz = DirSizeBytes(sub.FullName, false);
                bag.Add(new Dictionary<string, object> {
                    { "name", sub.Name }, { "path", sub.FullName }, { "type", "DIR" },
                    { "sizeBytes", sz }, { "sizeGB", Math.Round(sz / 1073741824.0, 2) },
                    { "sizeMB", Math.Round(sz / 1048576.0, 1) },
                    { "protected", IsProtectedPath(sub.FullName) }
                });
            });

            var combined = bag.Concat(files).OrderByDescending(x => Convert.ToInt64(x["sizeBytes"])).ToList();
            long totalBytes = combined.Sum(x => Convert.ToInt64(x["sizeBytes"]));

            return new Dictionary<string, object> {
                { "mode", "folders" },
                { "root", di.FullName },
                { "parent", di.Parent != null ? di.Parent.FullName : "" },
                { "totalGB", Math.Round(totalBytes / 1073741824.0, 2) },
                { "items", combined.Take(topN).ToList() },
                { "timestamp", DateTime.Now.ToString("HH:mm:ss") }
            };
        }

        // WizTree-inspired Largest Files Hunter + File-Type Breakdown
        private static Dictionary<string, object> FindLargestFiles(string targetPath, long minBytes, int topN)
        {
            if (string.IsNullOrWhiteSpace(targetPath) || !Directory.Exists(targetPath))
                return new Dictionary<string, object> { { "error", "Folder does not exist: " + targetPath } };

            var di = new DirectoryInfo(targetPath);
            bool isSysRoot = NormalizePath(targetPath).Equals(NormalizePath(Path.GetPathRoot(Environment.SystemDirectory)), StringComparison.OrdinalIgnoreCase);
            var skipSysRoot = new HashSet<string>(StringComparer.OrdinalIgnoreCase) { "Windows", "System Volume Information", "$Recycle.Bin", "WindowsApps" };

            var bigBag = new ConcurrentBag<Dictionary<string, object>>();
            var typeTotals = new ConcurrentDictionary<string, long>(StringComparer.OrdinalIgnoreCase);

            var seeds = new List<string>();
            foreach (var sub in SafeDirs(di))
            {
                if ((sub.Attributes & FileAttributes.ReparsePoint) != 0) continue;
                if (isSysRoot && skipSysRoot.Contains(sub.Name)) continue;
                seeds.Add(sub.FullName);
            }
            // Root files too
            foreach (var f in SafeFiles(di))
            {
                try
                {
                    long len = f.Length;
                    string cat = ClassifyExt(f.Extension);
                    typeTotals.AddOrUpdate(cat, len, (k, v) => v + len);
                    if (len >= minBytes) AddBigFile(bigBag, f, len);
                }
                catch { }
            }

            Parallel.ForEach(seeds, new ParallelOptions { MaxDegreeOfParallelism = 10 }, seed =>
            {
                var stack = new Stack<string>();
                stack.Push(seed);
                int seen = 0;
                while (stack.Count > 0 && seen < 350000)
                {
                    string cur = stack.Pop();
                    try
                    {
                        var cdi = new DirectoryInfo(cur);
                        if ((cdi.Attributes & FileAttributes.ReparsePoint) != 0) continue;
                        foreach (var f in cdi.EnumerateFiles())
                        {
                            try
                            {
                                long len = f.Length;
                                string cat = ClassifyExt(f.Extension);
                                typeTotals.AddOrUpdate(cat, len, (k, v) => v + len);
                                if (len >= minBytes) AddBigFile(bigBag, f, len);
                            }
                            catch { }
                            seen++;
                        }
                        foreach (var sub in cdi.EnumerateDirectories())
                        {
                            try { if ((sub.Attributes & FileAttributes.ReparsePoint) == 0) stack.Push(sub.FullName); } catch { }
                        }
                    }
                    catch { }
                }
            });

            var topFiles = bigBag.OrderByDescending(x => Convert.ToInt64(x["sizeBytes"])).Take(topN).ToList();
            long sumAll = typeTotals.Values.Sum();
            var breakdown = typeTotals.OrderByDescending(kv => kv.Value).Select(kv => new Dictionary<string, object> {
                { "category", kv.Key },
                { "sizeGB", Math.Round(kv.Value / 1073741824.0, 2) },
                { "pct", sumAll > 0 ? Math.Round((kv.Value / (double)sumAll) * 100.0, 1) : 0 }
            }).ToList();

            return new Dictionary<string, object> {
                { "mode", "bigfiles" },
                { "root", di.FullName },
                { "parent", di.Parent != null ? di.Parent.FullName : "" },
                { "totalGB", Math.Round(sumAll / 1073741824.0, 2) },
                { "items", topFiles },
                { "typeBreakdown", breakdown },
                { "timestamp", DateTime.Now.ToString("HH:mm:ss") }
            };
        }

        private static void AddBigFile(ConcurrentBag<Dictionary<string, object>> bag, FileInfo f, long len)
        {
            bag.Add(new Dictionary<string, object> {
                { "name", f.Name }, { "path", f.FullName }, { "type", "FILE" },
                { "sizeBytes", len }, { "sizeGB", Math.Round(len / 1073741824.0, 2) },
                { "sizeMB", Math.Round(len / 1048576.0, 1) },
                { "protected", IsProtectedPath(f.FullName) }
            });
        }

        private static string ClassifyExt(string ext)
        {
            string e = (ext ?? "").ToLowerInvariant();
            if (e == ".mp4" || e == ".mkv" || e == ".mov" || e == ".avi" || e == ".webm" || e == ".wmv") return "Videos";
            if (e == ".zip" || e == ".rar" || e == ".7z" || e == ".tar" || e == ".gz" || e == ".xz") return "Archives";
            if (e == ".iso" || e == ".vhdx" || e == ".vhd" || e == ".vmdk" || e == ".img" || e == ".ova") return "VM / Disk Images";
            if (e == ".exe" || e == ".msi" || e == ".msix" || e == ".msp") return "Installers / Binaries";
            if (e == ".pak" || e == ".bdt" || e == ".vpk" || e == ".unity3d" || e == ".wad") return "Game Assets";
            if (e == ".png" || e == ".jpg" || e == ".jpeg" || e == ".psd" || e == ".blend" || e == ".webp") return "Images / Creative";
            if (e == ".log" || e == ".tmp" || e == ".dmp" || e == ".cache") return "Logs / Temp";
            return "Other";
        }

        private static long EmptyDir(string path, out int deleted, out int skipped, out string blockedReason, bool allowAdminSystemTarget)
        {
            deleted = 0;
            skipped = 0;
            blockedReason = "";
            string normRoot;
            if (!ValidateCacheRoot(path, allowAdminSystemTarget, out normRoot, out blockedReason))
                return 0;
            return EmptyDirValidated(normRoot, normRoot, ref deleted, ref skipped);
        }

        private static long EmptyDirValidated(string currentDir, string normRoot, ref int deleted, ref int skipped)
        {
            if (IsReparsePointPath(currentDir))
            {
                skipped++;
                return 0;
            }
            string normCur = NormalizePath(currentDir);
            if (!normCur.Equals(normRoot, StringComparison.OrdinalIgnoreCase) &&
                !IsPathInsideRoot(normCur, normRoot))
            {
                skipped++;
                return 0;
            }

            long freed = 0;
            var di = new DirectoryInfo(normCur);
            foreach (var f in SafeFiles(di))
            {
                try
                {
                    if (!IsPathInsideRoot(f.FullName, normRoot) || (f.Attributes & FileAttributes.ReparsePoint) != 0)
                    {
                        skipped++;
                        continue;
                    }
                    long len = f.Length;
                    f.IsReadOnly = false;
                    f.Delete();
                    freed += len;
                    deleted++;
                }
                catch { skipped++; }
            }
            foreach (var sub in SafeDirs(di))
            {
                try
                {
                    if ((sub.Attributes & FileAttributes.ReparsePoint) != 0 || !IsPathInsideRoot(sub.FullName, normRoot))
                    {
                        // Never descend into or delete junctions/symlinks
                        skipped++;
                        continue;
                    }
                    freed += EmptyDirValidated(sub.FullName, normRoot, ref deleted, ref skipped);
                    try { sub.Delete(false); } catch { skipped++; }
                }
                catch { skipped++; }
            }
            return freed;
        }

        private static List<FileInfo> EnumerateCacheTargets(CacheDef cfg, int sampleLimit, out int totalFiles, out long totalBytes, out int skippedReparse, out bool truncated, out string blockedReason)
        {
            totalFiles = 0;
            totalBytes = 0;
            skippedReparse = 0;
            truncated = false;
            blockedReason = "";
            var samples = new List<FileInfo>();
            var seen = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
            bool installersOnly = cfg.Mode == "delete_installers_only";
            bool isDiskCleanup = cfg.Mode == "disk_cleanup_only";
            const int maxFiles = 100000;

            foreach (string rawRoot in cfg.Paths)
            {
                if (totalFiles >= maxFiles) { truncated = true; break; }
                string normRoot;
                string err;
                if (isDiskCleanup)
                {
                    if (!Directory.Exists(rawRoot) || IsReparsePointPath(rawRoot)) continue;
                    normRoot = NormalizePath(rawRoot);
                }
                else if (!ValidateCacheRoot(rawRoot, cfg.Admin, installersOnly, out normRoot, out err))
                {
                    if (Directory.Exists(rawRoot) || IsReparsePointPath(rawRoot))
                    {
                        skippedReparse++;
                        if (string.IsNullOrEmpty(blockedReason)) blockedReason = err;
                    }
                    continue;
                }

                if (installersOnly)
                {
                    // Exact match with cleanup action: top-level installer files only
                    foreach (var f in SafeFiles(new DirectoryInfo(normRoot)))
                    {
                        if (totalFiles >= maxFiles) { truncated = true; break; }
                        try
                        {
                            if (!IsPathInsideRoot(f.FullName, normRoot)) continue;
                            if ((f.Attributes & FileAttributes.ReparsePoint) != 0) { skippedReparse++; continue; }
                            if (!IsInstallerExt(f.Extension)) continue;
                            string nf = NormalizePath(f.FullName);
                            if (!seen.Add(nf)) continue;
                            totalFiles++;
                            totalBytes += f.Length;
                            if (sampleLimit > 0) samples.Add(f);
                        }
                        catch { }
                    }
                    continue;
                }

                var stack = new Stack<string>();
                stack.Push(normRoot);
                while (stack.Count > 0 && totalFiles < maxFiles)
                {
                    string cur = stack.Pop();
                    try
                    {
                        if (IsReparsePointPath(cur)) { skippedReparse++; continue; }
                        var di = new DirectoryInfo(cur);
                        foreach (var f in SafeFiles(di))
                        {
                            if (totalFiles >= maxFiles) { truncated = true; break; }
                            try
                            {
                                if (!IsPathInsideRoot(f.FullName, normRoot)) continue;
                                if ((f.Attributes & FileAttributes.ReparsePoint) != 0) { skippedReparse++; continue; }
                                string nf = NormalizePath(f.FullName);
                                if (!seen.Add(nf)) continue;
                                totalFiles++;
                                totalBytes += f.Length;
                                if (sampleLimit > 0) samples.Add(f);
                            }
                            catch { }
                        }
                        foreach (var sub in SafeDirs(di))
                        {
                            try
                            {
                                if ((sub.Attributes & FileAttributes.ReparsePoint) != 0 || !IsPathInsideRoot(sub.FullName, normRoot))
                                {
                                    skippedReparse++;
                                    continue;
                                }
                                stack.Push(sub.FullName);
                            }
                            catch { }
                        }
                    }
                    catch { }
                }
            }

            if (sampleLimit <= 0) return new List<FileInfo>();
            return samples.OrderByDescending(f => { try { return f.Length; } catch { return 0L; } }).Take(sampleLimit).ToList();
        }

        private static IEnumerable<FileInfo> SafeFiles(DirectoryInfo di) { try { return di.GetFiles(); } catch { return new FileInfo[0]; } }
        private static IEnumerable<DirectoryInfo> SafeDirs(DirectoryInfo di) { try { return di.GetDirectories(); } catch { return new DirectoryInfo[0]; } }

        private static Dictionary<string, object> ExecuteAction(Dictionary<string, object> act)
        {
            string ts = DateTime.Now.ToString("HH:mm:ss");
            string kind = Convert.ToString(act.ContainsKey("type") ? act["type"] : "");

            if (kind == "set_power")
            {
                string guid = Convert.ToString(act.ContainsKey("guid") ? act["guid"] : "");
                if (!Regex.IsMatch(guid, "^[0-9a-fA-F-]+$")) return ActionRes(false, ts, 0, "Invalid power plan GUID.");
                int rc;
                string outp = RunCmd("powercfg.exe", "/setactive " + guid, 8000, out rc);
                return ActionRes(rc == 0, ts, 0, rc == 0 ? "Power plan switched cleanly." : outp);
            }

            if (kind == "kill_process")
            {
                string name = Convert.ToString(act.ContainsKey("name") ? act["name"] : "");
                if (string.IsNullOrWhiteSpace(name) || ProtectedShellNames.Contains(name) || !Regex.IsMatch(name, "^[A-Za-z0-9._\\- ]+$"))
                    return ActionRes(false, ts, 0, "BLOCKED: Protected or invalid process: " + name);
                int stopped = 0;
                int blocked = 0;
                foreach (var p in Process.GetProcessesByName(name))
                {
                    try
                    {
                        if (IsProtectedProcess(p, name)) { blocked++; continue; }
                        p.Kill();
                        stopped++;
                    }
                    catch { }
                    finally { try { p.Dispose(); } catch { } }
                }
                if (stopped == 0 && blocked > 0)
                    return ActionRes(false, ts, 0, "BLOCKED: System or elevated process cannot be terminated: " + name);
                return ActionRes(true, ts, 0, string.Format("Stopped {0} instance(s) of {1}.", stopped, name));
            }

            if (kind == "empty_recycle_bin")
            {
                // SHERB_NOCONFIRMATION (1) | SHERB_NOPROGRESSUI (2) | SHERB_NOSOUND (4) = 7
                uint hr = SHEmptyRecycleBin(IntPtr.Zero, null, 7);
                return ActionRes(hr == 0 || hr == 0x8000FFFF, ts, 0, "Recycle Bin emptied.");
            }

            if (kind == "flush_dns")
            {
                int rc;
                string outp = RunCmd("ipconfig.exe", "/flushdns", 8000, out rc);
                return ActionRes(rc == 0, ts, 0, outp);
            }

            if (kind == "battery_report")
            {
                string outHtml = Path.Combine(LogDir, "battery-report.html");
                int rc;
                string outp = RunCmd("powercfg.exe", "/batteryreport /output \"" + outHtml + "\"", 15000, out rc);
                if (rc == 0 && File.Exists(outHtml))
                {
                    Process.Start(outHtml);
                    return ActionRes(true, ts, 0, "Battery health report generated and opened: " + outHtml);
                }
                return ActionRes(false, ts, 0, "Battery report unavailable (desktop PC or no battery): " + outp);
            }

            if (kind == "toggle_startup_hkcu")
            {
                string name = Convert.ToString(act.ContainsKey("name") ? act["name"] : "");
                bool enable = act.ContainsKey("enable") && Convert.ToBoolean(act["enable"]);
                if (string.IsNullOrWhiteSpace(name)) return ActionRes(false, ts, 0, "Missing startup entry name.");
                try
                {
                    using (var key = Registry.CurrentUser.CreateSubKey(@"Software\Microsoft\Windows\CurrentVersion\Explorer\StartupApproved\Run"))
                    {
                        // Standard Windows Task Manager 12-byte StartupApproved format: 02=enabled, 03=disabled
                        byte[] val = new byte[12];
                        val[0] = (byte)(enable ? 2 : 3);
                        key.SetValue(name, val, RegistryValueKind.Binary);
                    }
                    return ActionRes(true, ts, 0, string.Format("Startup entry '{0}' set to {1} (reversible via Task Manager).", name, enable ? "ENABLED" : "DISABLED"));
                }
                catch (Exception ex) { return ActionRes(false, ts, 0, "Failed to update StartupApproved: " + ex.Message); }
            }

            if (kind == "launch_uninstaller")
            {
                string appName = Convert.ToString(act.ContainsKey("name") ? act["name"] : "");
                string appType = Convert.ToString(act.ContainsKey("appType") ? act["appType"] : "WIN32");
                string pkgFull = Convert.ToString(act.ContainsKey("uninstall") ? act["uninstall"] : "");

                if (appType == "STORE")
                {
                    if (string.IsNullOrWhiteSpace(pkgFull) || !Regex.IsMatch(pkgFull, "^[A-Za-z0-9._\\-~]+$"))
                        return ActionRes(false, ts, 0, "Invalid Store package name.");
                    string esc = pkgFull.Replace("'", "''");
                    int rc;
                    string outp = RunCmd("powershell.exe", "-NoProfile -Command \"Remove-AppxPackage -Package '" + esc + "' -ErrorAction Stop\"", 45000, out rc);
                    return ActionRes(rc == 0, ts, 0, rc == 0 ? ("Uninstalled Store app: " + appName) : ("Uninstall failed: " + outp));
                }

                var apps = QueryInstalledAppsNative();
                var match = apps.FirstOrDefault(a => string.Equals(Convert.ToString(a["name"]), appName, StringComparison.OrdinalIgnoreCase));
                if (match == null) return ActionRes(false, ts, 0, "Installed app not found: " + appName);
                string cmd = Convert.ToString(match["uninstall"] ?? "").Trim();
                if (string.IsNullOrEmpty(cmd)) return ActionRes(false, ts, 0, "No official uninstaller registered for " + appName);
                try
                {
                    string exeFile;
                    string exeArgs;
                    SplitUninstallCommand(cmd, out exeFile, out exeArgs);
                    if (string.IsNullOrWhiteSpace(exeFile))
                        return ActionRes(false, ts, 0, "Could not parse uninstaller command for: " + appName);
                    Process.Start(new ProcessStartInfo { FileName = exeFile, Arguments = exeArgs, UseShellExecute = true });
                    return ActionRes(true, ts, 0, "Launched official uninstaller for: " + appName);
                }
                catch (Exception ex) { return ActionRes(false, ts, 0, "Could not launch uninstaller: " + ex.Message); }
            }

            if (kind == "open_tool")
            {
                string tool = Convert.ToString(act.ContainsKey("tool") ? act["tool"] : "");
                try
                {
                    if (tool == "disk_cleanup") { Process.Start("cleanmgr.exe", "/d " + (Environment.GetEnvironmentVariable("SystemDrive") ?? "C:")); return ActionRes(true, ts, 0, "Launched Windows Disk Cleanup."); }
                    if (tool == "installed_apps") { Process.Start("ms-settings:appsfeatures"); return ActionRes(true, ts, 0, "Opened Installed Apps."); }
                    if (tool == "startup_apps") { Process.Start("ms-settings:startupapps"); return ActionRes(true, ts, 0, "Opened Startup Apps."); }
                    if (tool == "task_manager") { Process.Start("taskmgr.exe"); return ActionRes(true, ts, 0, "Opened Task Manager."); }
                    if (tool == "resmon") { Process.Start("resmon.exe"); return ActionRes(true, ts, 0, "Opened Windows Resource Monitor."); }
                    if (tool == "open_folder")
                    {
                        string path = Convert.ToString(act.ContainsKey("path") ? act["path"] : "");
                        if (!string.IsNullOrEmpty(path) && (Directory.Exists(path) || File.Exists(path)))
                        {
                            string arg = File.Exists(path) ? "/select,\"" + path + "\"" : "\"" + path + "\"";
                            Process.Start("explorer.exe", arg);
                            return ActionRes(true, ts, 0, "Opened Explorer at " + path);
                        }
                        return ActionRes(false, ts, 0, "Path not found: " + path);
                    }
                }
                catch (Exception ex) { return ActionRes(false, ts, 0, ex.Message); }
            }

            if (kind == "clean_cache")
            {
                string cid = Convert.ToString(act.ContainsKey("id") ? act["id"] : "");
                var cfg = CacheCatalog.FirstOrDefault(c => c.Id == cid);
                if (cfg == null) return ActionRes(false, ts, 0, "Unknown cache id: " + cid);
                if (cfg.Admin || cfg.Mode == "disk_cleanup_only")
                    return ActionRes(false, ts, 0, "Use the dedicated UAC or Disk Cleanup action for: " + cfg.Label);

                if (cfg.Mode == "empty_dir_kill_spotify")
                {
                    foreach (var sp in Process.GetProcessesByName("Spotify")) { try { sp.Kill(); } catch { } }
                    Thread.Sleep(600);
                }

                if (cfg.Mode == "delete_installers_only")
                {
                    long freed = 0;
                    int del = 0;
                    int skip = 0;
                    var blockedMsgs = new List<string>();
                    var seen = new HashSet<string>(StringComparer.OrdinalIgnoreCase);

                    foreach (string folder in cfg.Paths)
                    {
                        if (!Directory.Exists(folder) && !IsReparsePointPath(folder)) continue;
                        string normRoot;
                        string err;
                        if (!ValidateCacheRoot(folder, false, true, out normRoot, out err))
                        {
                            blockedMsgs.Add(err);
                            continue;
                        }
                        foreach (var f in SafeFiles(new DirectoryInfo(normRoot)))
                        {
                            try
                            {
                                if (!IsPathInsideRoot(f.FullName, normRoot)) { skip++; continue; }
                                if ((f.Attributes & FileAttributes.ReparsePoint) != 0) { skip++; continue; }
                                if (!IsInstallerExt(f.Extension)) continue;
                                string nf = NormalizePath(f.FullName);
                                if (!seen.Add(nf)) continue;
                                long len = f.Length;
                                FileSystem.DeleteFile(f.FullName, UIOption.OnlyErrorDialogs, RecycleOption.SendToRecycleBin);
                                freed += len;
                                del++;
                            }
                            catch { skip++; }
                        }
                    }

                    double gb = Math.Round(freed / 1073741824.0, 2);
                    if (del == 0 && blockedMsgs.Count > 0)
                        return ActionRes(false, ts, 0, cfg.Label + ": " + string.Join(" | ", blockedMsgs));
                    if (del == 0 && skip > 0)
                        return ActionRes(false, ts, 0, string.Format("{0}: could not move {1} installer file(s) to Recycle Bin (files may be in use or permission was denied).", cfg.Label, skip));
                    string extra = blockedMsgs.Count > 0 ? (" Warning: " + string.Join(" | ", blockedMsgs)) : "";
                    return ActionRes(true, ts, gb, string.Format("{0}: moved {1} installer(s) to Recycle Bin (~{2} GB, {3} skipped).{4}", cfg.Label, del, gb, skip, extra));
                }

                long totalFreed = 0;
                int td = 0;
                int tsk = 0;
                var blocks = new List<string>();
                foreach (string p in cfg.Paths)
                {
                    if (!Directory.Exists(p) && !IsReparsePointPath(p)) continue;
                    int d, s;
                    string blockedReason;
                    totalFreed += EmptyDir(p, out d, out s, out blockedReason, false);
                    td += d;
                    tsk += s;
                    if (!string.IsNullOrEmpty(blockedReason)) blocks.Add(blockedReason);
                }
                double fgb = Math.Round(totalFreed / 1073741824.0, 2);
                if (td == 0 && blocks.Count > 0)
                    return ActionRes(false, ts, 0, cfg.Label + ": " + string.Join(" | ", blocks));
                if (td == 0 && tsk > 0)
                    return ActionRes(false, ts, 0, string.Format("{0}: no files deleted ({1} locked, reparse-point, or skipped).", cfg.Label, tsk));
                string warn = blocks.Count > 0 ? (" Warning: " + string.Join(" | ", blocks)) : "";
                return ActionRes(true, ts, fgb, string.Format("{0}: freed {1} GB ({2} deleted, {3} locked/skipped).{4}", cfg.Label, fgb, td, tsk, warn));
            }

            if (kind == "recycle_path")
            {
                string target = Convert.ToString(act.ContainsKey("path") ? act["path"] : "");
                if (IsProtectedPath(target))
                    return ActionRes(false, ts, 0, "BLOCKED: Protected system or active service path: " + target);
                if (!Directory.Exists(target) && !File.Exists(target))
                    return ActionRes(false, ts, 0, "Path not found: " + target);
                if (IsReparsePointPath(target) || HasReparsePointInChain(target))
                    return ActionRes(false, ts, 0, "BLOCKED: Refusing to recycle a junction, symbolic link, or path under a reparse point: " + target);
                try
                {
                    long bytes = DirSizeBytes(target, false);
                    if (Directory.Exists(target)) FileSystem.DeleteDirectory(target, UIOption.OnlyErrorDialogs, RecycleOption.SendToRecycleBin);
                    else if (File.Exists(target)) FileSystem.DeleteFile(target, UIOption.OnlyErrorDialogs, RecycleOption.SendToRecycleBin);
                    double gb = Math.Round(bytes / 1073741824.0, 2);
                    return ActionRes(true, ts, gb, string.Format("Sent to Recycle Bin: {0} (~{1} GB).", target, gb));
                }
                catch (Exception ex) { return ActionRes(false, ts, 0, "Recycle failed: " + ex.Message); }
            }

            if (kind == "move_to_drive")
            {
                string src = Convert.ToString(act.ContainsKey("path") ? act["path"] : "");
                string destDrive = Convert.ToString(act.ContainsKey("drive") ? act["drive"] : "");
                if (IsProtectedPath(src)) return ActionRes(false, ts, 0, "BLOCKED: Cannot move protected path: " + src);
                if (!Directory.Exists(src)) return ActionRes(false, ts, 0, "Source folder not found: " + src);
                if (IsReparsePointPath(src) || HasReparsePointInChain(src))
                    return ActionRes(false, ts, 0, "BLOCKED: Refusing to move a junction, symbolic link, or path under a reparse point: " + src);
                if (!Regex.IsMatch(destDrive, "^[A-Za-z]:\\\\?$")) return ActionRes(false, ts, 0, "Invalid target drive.");
                string root = destDrive.EndsWith("\\") ? destDrive : destDrive + "\\";
                string srcRoot = Path.GetPathRoot(src) ?? "";
                if (NormalizePath(srcRoot).Equals(NormalizePath(root), StringComparison.OrdinalIgnoreCase))
                    return ActionRes(false, ts, 0, "Source folder is already on drive " + root + ".");

                DriveInfo diDrive;
                try { diDrive = new DriveInfo(root); }
                catch (Exception ex) { return ActionRes(false, ts, 0, "Cannot access target drive " + root + ": " + ex.Message); }
                if (!diDrive.IsReady)
                    return ActionRes(false, ts, 0, "Target drive is not ready or disconnected: " + root);

                long srcBytes = DirSizeBytes(src, false);
                long marginBytes = 2L * 1024 * 1024 * 1024;
                long requiredBytes = srcBytes + marginBytes;
                if (diDrive.AvailableFreeSpace < requiredBytes)
                {
                    return ActionRes(false, ts, 0, string.Format(
                        "Insufficient free space on {0}. Need {1:F2} GB (including 2.00 GB safety margin), but only {2:F2} GB is available.",
                        root, requiredBytes / 1073741824.0, diDrive.AvailableFreeSpace / 1073741824.0));
                }

                string archiveRoot = Path.Combine(root, "WinPare_Archive");
                if (Directory.Exists(archiveRoot) && IsReparsePointPath(archiveRoot))
                    return ActionRes(false, ts, 0, "BLOCKED: Destination archive folder is a reparse point: " + archiveRoot);

                string dst = Path.Combine(archiveRoot, new DirectoryInfo(src).Name);
                if (Directory.Exists(dst) || File.Exists(dst))
                {
                    return ActionRes(false, ts, 0, "Move aborted to prevent overwriting existing files: destination already exists at " + dst + ". Rename or move the existing destination folder first.");
                }

                try { Directory.CreateDirectory(dst); }
                catch (Exception ex) { return ActionRes(false, ts, 0, "Failed to create destination folder: " + ex.Message); }

                int rc;
                string outp = RunCmd("robocopy.exe", string.Format("\"{0}\" \"{1}\" /E /MOVE /R:1 /W:1 /NFL /NDL /NJH /NJS /NP", src, dst), 300000, out rc);
                if (rc == -1)
                {
                    return ActionRes(false, ts, 0, "Move timed out after 5 minutes. Check both source (" + src + ") and destination (" + dst + ") before retrying.");
                }

                bool hasLeftovers = false;
                if (Directory.Exists(src))
                {
                    try { hasLeftovers = Directory.EnumerateFileSystemEntries(src).Any(); }
                    catch { hasLeftovers = true; }
                }

                if (rc >= 8 || hasLeftovers)
                {
                    string reason = rc >= 8
                        ? string.Format("Move failed or was only partially completed (robocopy exit {0}).", rc)
                        : string.Format("Move was partially completed: some files remain in the source folder (robocopy exit {0}).", rc);
                    string detail = string.IsNullOrWhiteSpace(outp) ? "" : (" Details: " + outp.Replace("\r\n", " ").Replace("\n", " "));
                    return ActionRes(false, ts, 0, reason + " Close any apps using files in " + src + " and verify both " + src + " and " + dst + "." + detail);
                }

                double gb = Math.Round(srcBytes / 1073741824.0, 2);
                return ActionRes(true, ts, gb, string.Format("Moved {0} -> {1} (robocopy exit {2}, ~{3} GB).", src, dst, rc, gb));
            }

            if (kind == "winget_upgrade")
            {
                string pkgId = Convert.ToString(act.ContainsKey("id") ? act["id"] : "").Trim();
                if (string.IsNullOrWhiteSpace(pkgId) || !Regex.IsMatch(pkgId, "^[A-Za-z0-9._\\-+]+$"))
                    return ActionRes(false, ts, 0, "Invalid Winget package ID.");
                int rc;
                string outp = RunCmd("winget.exe", "upgrade --id \"" + pkgId + "\" --exact --accept-package-agreements --accept-source-agreements --disable-interactivity", 180000, out rc);
                return ActionRes(rc == 0, ts, 0, rc == 0 ? ("Updated package via Winget: " + pkgId) : ("Winget update finished (" + rc + "): " + outp));
            }

            return ActionRes(false, ts, 0, "Unsupported action: " + kind);
        }

        private static Dictionary<string, object> ActionRes(bool ok, string ts, double freedGB, string msg)
        {
            return new Dictionary<string, object> { { "ok", ok }, { "time", ts }, { "freedGB", freedGB }, { "message", msg } };
        }

        private static void SplitUninstallCommand(string raw, out string file, out string args)
        {
            file = "";
            args = "";
            if (string.IsNullOrWhiteSpace(raw)) return;
            string s = raw.Trim();
            if (s.StartsWith("\""))
            {
                int endQuote = s.IndexOf('"', 1);
                if (endQuote > 1)
                {
                    file = s.Substring(1, endQuote - 1).Trim();
                    args = s.Substring(endQuote + 1).Trim();
                    return;
                }
            }
            int exeIdx = s.IndexOf(".exe", StringComparison.OrdinalIgnoreCase);
            if (exeIdx > 0)
            {
                int splitAt = exeIdx + 4;
                if (splitAt == s.Length || char.IsWhiteSpace(s[splitAt]))
                {
                    file = s.Substring(0, splitAt).Trim();
                    args = splitAt < s.Length ? s.Substring(splitAt).Trim() : "";
                    return;
                }
            }
            int sp = s.IndexOf(' ');
            if (sp > 0)
            {
                file = s.Substring(0, sp).Trim();
                args = s.Substring(sp + 1).Trim();
            }
            else
            {
                file = s;
                args = "";
            }
        }

        private static bool IsSystemProtectedService(string svcName)
        {
            if (string.IsNullOrWhiteSpace(svcName)) return true;
            try
            {
                using (var sk = Registry.LocalMachine.OpenSubKey(@"SYSTEM\CurrentControlSet\Services\" + svcName, false))
                {
                    if (sk == null) return true;
                    string img = Convert.ToString(sk.GetValue("ImagePath") ?? "").Trim();
                    if (string.IsNullOrEmpty(img)) return true;
                    string low = img.ToLowerInvariant();
                    if (low.Contains(@"\system32\") || low.Contains(@"\syswow64\") ||
                        low.Contains("windows defender") || low.Contains("svchost.exe") ||
                        low.StartsWith("system32\\") || low.StartsWith(@"\systemroot\"))
                        return true;
                }
            }
            catch { return true; }
            return false;
        }

        private static Dictionary<string, object> RunAdminBatch(List<Dictionary<string, object>> ops)
        {
            if (ops == null || ops.Count == 0)
                return new Dictionary<string, object> { { "ok", false }, { "timedOut", false }, { "message", "No valid admin ops requested." }, { "log", "" } };

            Directory.CreateDirectory(LogDir);
            string id = DateTime.Now.ToString("yyyyMMdd_HHmmss") + "_" + Guid.NewGuid().ToString("N").Substring(0, 8);
            string opsPath = Path.Combine(LogDir, "admin_ops_" + id + ".json");
            string logPath = Path.Combine(LogDir, "admin_" + id + ".log");

            File.WriteAllText(opsPath, NewJson().Serialize(ops), Encoding.UTF8);

            try
            {
                var psi = new ProcessStartInfo
                {
                    FileName = Application.ExecutablePath,
                    Arguments = string.Format("--admin-worker \"{0}\" \"{1}\"", opsPath, logPath),
                    Verb = "runas",
                    UseShellExecute = true
                };
                using (var p = Process.Start(psi))
                {
                    if (p == null)
                        return new Dictionary<string, object> { { "ok", false }, { "timedOut", false }, { "message", "Failed to start elevated worker process." }, { "log", "" } };

                    bool exited = p.WaitForExit(300000);
                    string logText = File.Exists(logPath) ? File.ReadAllText(logPath, Encoding.UTF8) : "";
                    if (!exited)
                    {
                        return new Dictionary<string, object> {
                            { "ok", false },
                            { "timedOut", true },
                            { "message", "Admin operation timed out after 5 minutes. The elevated worker may still be running; inspect the Activity Log before retrying." },
                            { "log", logText }
                        };
                    }

                    bool ok = p.ExitCode == 0;
                    return new Dictionary<string, object> {
                        { "ok", ok },
                        { "timedOut", false },
                        { "message", ok
                            ? string.Format("Completed {0} admin operation(s) via UAC.", ops.Count)
                            : "One or more admin operations failed. Open the Activity Log for details." },
                        { "log", logText }
                    };
                }
            }
            catch (Exception ex)
            {
                return new Dictionary<string, object> { { "ok", false }, { "timedOut", false }, { "message", "UAC canceled or failed: " + ex.Message }, { "log", "" } };
            }
            finally
            {
                try { if (File.Exists(opsPath)) File.Delete(opsPath); } catch { }
            }
        }

        private static int RunAdminWorker(string opsPath, string logPath)
        {
            var log = new StringBuilder();
            log.AppendLine("=== WINPARE ADMIN BATCH START ===");
            int succeeded = 0;
            int failed = 0;

            string normLogDir = NormalizePath(LogDir);
            if (!IsPathInsideRoot(logPath, normLogDir))
            {
                return 1;
            }

            try
            {
                if (!File.Exists(opsPath) || !IsPathInsideRoot(opsPath, normLogDir))
                {
                    log.AppendLine("[ERR] Operations file missing or outside log directory.");
                    File.WriteAllText(logPath, log.ToString(), Encoding.UTF8);
                    return 1;
                }

                string raw = File.ReadAllText(opsPath, Encoding.UTF8);
                var arr = NewJson().DeserializeObject(raw) as object[];
                if (arr == null)
                {
                    log.AppendLine("[ERR] Invalid operations payload.");
                    File.WriteAllText(logPath, log.ToString(), Encoding.UTF8);
                    return 1;
                }

                foreach (object item in arr)
                {
                    var op = item as Dictionary<string, object>;
                    if (op == null) continue;
                    string t = Convert.ToString(op.ContainsKey("type") ? op["type"] : "");

                    if (t == "service_set")
                    {
                        string svc = Convert.ToString(op.ContainsKey("name") ? op["name"] : "");
                        string mode = Convert.ToString(op.ContainsKey("startMode") ? op["startMode"] : "");
                        string stateOp = Convert.ToString(op.ContainsKey("stateOp") ? op["stateOp"] : "");
                        if (string.IsNullOrWhiteSpace(svc) || !Regex.IsMatch(svc, "^[A-Za-z0-9 ._()-]+$") || IsSystemProtectedService(svc))
                        {
                            log.AppendLine("[SKIP] Protected or invalid service: " + svc);
                            failed++;
                            continue;
                        }

                        if (mode == "Manual" || mode == "Automatic" || mode == "Disabled")
                        {
                            string scMode = mode == "Manual" ? "demand" : (mode == "Automatic" ? "auto" : "disabled");
                            int rc;
                            string o = RunCmd("sc.exe", string.Format("config \"{0}\" start= {1}", svc, scMode), 15000, out rc);
                            log.AppendLine(string.Format("[{0}] {1} -> {2} ({3})", rc == 0 ? "OK" : "ERR", svc, mode, o));
                            if (rc == 0) succeeded++; else failed++;
                        }

                        if (stateOp == "stop" || stateOp == "start")
                        {
                            try
                            {
                                using (var sc = new ServiceController(svc))
                                {
                                    if (stateOp == "stop" && sc.Status != ServiceControllerStatus.Stopped && sc.Status != ServiceControllerStatus.StopPending)
                                    {
                                        sc.Stop();
                                        sc.WaitForStatus(ServiceControllerStatus.Stopped, TimeSpan.FromSeconds(25));
                                        log.AppendLine("[OK] Stopped " + svc);
                                    }
                                    else if (stateOp == "start" && sc.Status != ServiceControllerStatus.Running && sc.Status != ServiceControllerStatus.StartPending)
                                    {
                                        sc.Start();
                                        sc.WaitForStatus(ServiceControllerStatus.Running, TimeSpan.FromSeconds(25));
                                        log.AppendLine("[OK] Started " + svc);
                                    }
                                    succeeded++;
                                }
                            }
                            catch (Exception ex)
                            {
                                log.AppendLine("[ERR] Service state change " + svc + ": " + ex.Message);
                                failed++;
                            }
                        }
                    }
                    else if (t == "task_toggle")
                    {
                        string tn = Convert.ToString(op.ContainsKey("name") ? op["name"] : "");
                        bool en = op.ContainsKey("enable") && Convert.ToBoolean(op["enable"]);
                        if (string.IsNullOrWhiteSpace(tn) || !Regex.IsMatch(tn, "^[A-Za-z0-9 ._(){}\\\\-]+$"))
                        {
                            log.AppendLine("[SKIP] Invalid task name: " + tn);
                            failed++;
                            continue;
                        }
                        int rc;
                        string flag = en ? "/Enable" : "/Disable";
                        string o = RunCmd("schtasks.exe", string.Format("/Change /TN \"{0}\" {1}", tn, flag), 15000, out rc);
                        log.AppendLine(string.Format("[{0}] schtasks {1}: {2} ({3})", rc == 0 ? "OK" : "ERR", flag, tn, o));
                        if (rc == 0) succeeded++; else failed++;
                    }
                    else if (t == "hiberfil")
                    {
                        bool en = op.ContainsKey("enable") && Convert.ToBoolean(op["enable"]);
                        int rc;
                        string arg = en ? "/h on" : "/h off";
                        string o = RunCmd("powercfg.exe", arg, 15000, out rc);
                        log.AppendLine(string.Format("[{0}] powercfg {1} {2}", rc == 0 ? "OK" : "ERR", arg, o));
                        if (rc == 0) succeeded++; else failed++;
                    }
                    else if (t == "admin_cache")
                    {
                        string cid = Convert.ToString(op.ContainsKey("id") ? op["id"] : "");
                        string sysRoot = Environment.GetFolderPath(Environment.SpecialFolder.Windows);
                        string progData = Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData);
                        if (cid == "iobit_data")
                        {
                            string p = Path.Combine(progData, "IObit");
                            int d, s;
                            string blocked;
                            long freed = EmptyDir(p, out d, out s, out blocked, false);
                            if (!string.IsNullOrEmpty(blocked))
                            {
                                log.AppendLine("[ERR] ProgramData\\IObit: " + blocked);
                                failed++;
                            }
                            else
                            {
                                log.AppendLine(string.Format("[OK] Cleaned ProgramData\\IObit ({0} deleted, {1} skipped, {2:F2} MB)", d, s, freed / 1048576.0));
                                succeeded++;
                            }
                        }
                        else if (cid == "win_update_cache")
                        {
                            bool wuWasRunning = GetServiceRunningState("wuauserv");
                            bool bitsWasRunning = GetServiceRunningState("bits");
                            bool cleanFailed = false;
                            bool restoreFailed = false;

                            try
                            {
                                string ctrlErr;
                                if (wuWasRunning)
                                {
                                    if (!TryControlService("wuauserv", false, out ctrlErr))
                                        log.AppendLine("[WARN] Could not stop wuauserv: " + ctrlErr);
                                }
                                if (bitsWasRunning)
                                {
                                    if (!TryControlService("bits", false, out ctrlErr))
                                        log.AppendLine("[WARN] Could not stop BITS: " + ctrlErr);
                                }

                                int d, s;
                                string blocked;
                                long freed = EmptyDir(Path.Combine(sysRoot, @"SoftwareDistribution\Download"), out d, out s, out blocked, true);
                                if (!string.IsNullOrEmpty(blocked))
                                {
                                    log.AppendLine("[ERR] Windows Update cache blocked: " + blocked);
                                    cleanFailed = true;
                                }
                                else
                                {
                                    log.AppendLine(string.Format("[OK] Cleaned Windows Update cache ({0} deleted, {1} skipped, {2:F2} MB)", d, s, freed / 1048576.0));
                                }
                            }
                            catch (Exception ex)
                            {
                                log.AppendLine("[ERR] Windows Update cleanup exception: " + ex.Message);
                                cleanFailed = true;
                            }
                            finally
                            {
                                string rErr;
                                if (wuWasRunning)
                                {
                                    if (TryControlService("wuauserv", true, out rErr))
                                        log.AppendLine("[OK] Restored wuauserv to Running.");
                                    else
                                    {
                                        log.AppendLine("[ERR] Failed to restore wuauserv: " + rErr);
                                        restoreFailed = true;
                                    }
                                }
                                else
                                {
                                    log.AppendLine("[INFO] wuauserv was originally stopped; left stopped.");
                                }

                                if (bitsWasRunning)
                                {
                                    if (TryControlService("bits", true, out rErr))
                                        log.AppendLine("[OK] Restored BITS to Running.");
                                    else
                                    {
                                        log.AppendLine("[ERR] Failed to restore BITS: " + rErr);
                                        restoreFailed = true;
                                    }
                                }
                                else
                                {
                                    log.AppendLine("[INFO] BITS was originally stopped; left stopped.");
                                }
                            }

                            if (cleanFailed || restoreFailed) failed++; else succeeded++;
                        }
                        else if (cid == "win_temp")
                        {
                            int d, s;
                            string blocked;
                            long freed = EmptyDir(Path.Combine(sysRoot, "Temp"), out d, out s, out blocked, true);
                            if (!string.IsNullOrEmpty(blocked))
                            {
                                log.AppendLine("[ERR] Windows\\Temp: " + blocked);
                                failed++;
                            }
                            else
                            {
                                log.AppendLine(string.Format("[OK] Cleaned Windows\\Temp ({0} deleted, {1} skipped, {2:F2} MB)", d, s, freed / 1048576.0));
                                succeeded++;
                            }
                        }
                        else
                        {
                            log.AppendLine("[SKIP] Unknown admin cache id: " + cid);
                            failed++;
                        }
                    }
                    else if (t == "sys_repair")
                    {
                        string which = Convert.ToString(op.ContainsKey("which") ? op["which"] : "");
                        int rc;
                        if (which == "dism_check")
                        {
                            log.AppendLine("--> Running DISM CheckHealth...");
                            string outp = RunCmd("dism.exe", "/Online /Cleanup-Image /CheckHealth", 120000, out rc);
                            log.AppendLine(outp);
                            if (rc == 0) succeeded++; else { log.AppendLine(rc == -1 ? "[ERR] DISM timed out." : "[ERR] DISM exited with code " + rc); failed++; }
                        }
                        else if (which == "sfc_scan")
                        {
                            log.AppendLine("--> Running System File Checker (sfc /scannow)...");
                            string outp = RunCmd("sfc.exe", "/scannow", 280000, out rc);
                            log.AppendLine(outp);
                            if (rc == 0) succeeded++; else { log.AppendLine(rc == -1 ? "[ERR] SFC timed out." : "[ERR] SFC exited with code " + rc); failed++; }
                        }
                    }
                }
            }
            catch (Exception ex)
            {
                log.AppendLine("[ERR] Worker exception: " + ex.Message);
                failed++;
            }

            log.AppendLine(string.Format("=== WINPARE ADMIN BATCH DONE (ok={0}, failed={1}) ===", succeeded, failed));
            try { File.WriteAllText(logPath, log.ToString(), Encoding.UTF8); } catch { }
            return (failed == 0 && succeeded > 0) ? 0 : 1;
        }

        private static bool GetServiceRunningState(string name)
        {
            try
            {
                using (var sc = new ServiceController(name))
                {
                    return sc.Status == ServiceControllerStatus.Running || sc.Status == ServiceControllerStatus.StartPending;
                }
            }
            catch
            {
                return false;
            }
        }

        private static bool TryControlService(string name, bool start, out string err)
        {
            err = "";
            try
            {
                using (var sc = new ServiceController(name))
                {
                    if (!start && sc.Status != ServiceControllerStatus.Stopped && sc.Status != ServiceControllerStatus.StopPending)
                    {
                        sc.Stop();
                        sc.WaitForStatus(ServiceControllerStatus.Stopped, TimeSpan.FromSeconds(20));
                    }
                    else if (start && sc.Status != ServiceControllerStatus.Running && sc.Status != ServiceControllerStatus.StartPending)
                    {
                        sc.Start();
                        sc.WaitForStatus(ServiceControllerStatus.Running, TimeSpan.FromSeconds(20));
                    }
                }
                return true;
            }
            catch (Exception ex)
            {
                err = ex.Message;
                return false;
            }
        }

        private static List<Dictionary<string, object>> QueryDiskHealth()
        {
            var result = new List<Dictionary<string, object>>();
            var relMap = new Dictionary<string, Dictionary<string, object>>(StringComparer.OrdinalIgnoreCase);

            try
            {
                var scope = new ManagementScope(@"\\.\root\Microsoft\Windows\Storage");
                scope.Connect();

                try
                {
                    using (var rs = new ManagementObjectSearcher(scope, new ObjectQuery("SELECT DeviceId, Temperature, Wear, PowerOnHours, ReadErrorsTotal, WriteErrorsTotal FROM MSFT_StorageReliabilityCounter")))
                    {
                        foreach (ManagementObject o in rs.Get())
                        {
                            string devId = Convert.ToString(o["DeviceId"] ?? "");
                            if (string.IsNullOrEmpty(devId)) continue;
                            relMap[devId] = new Dictionary<string, object>
                            {
                                { "temperatureC", o["Temperature"] != null ? (object)Convert.ToInt32(o["Temperature"]) : null },
                                { "wearPct", o["Wear"] != null ? (object)Convert.ToInt32(o["Wear"]) : null },
                                { "powerOnHours", o["PowerOnHours"] != null ? (object)Convert.ToInt64(o["PowerOnHours"]) : null },
                                { "readErrors", o["ReadErrorsTotal"] != null ? (object)Convert.ToInt64(o["ReadErrorsTotal"]) : null },
                                { "writeErrors", o["WriteErrorsTotal"] != null ? (object)Convert.ToInt64(o["WriteErrorsTotal"]) : null }
                            };
                        }
                    }
                }
                catch { }

                using (var ds = new ManagementObjectSearcher(scope, new ObjectQuery("SELECT DeviceId, FriendlyName, MediaType, HealthStatus, Size FROM MSFT_PhysicalDisk")))
                {
                    foreach (ManagementObject o in ds.Get())
                    {
                        string devId = Convert.ToString(o["DeviceId"] ?? "");
                        string name = Convert.ToString(o["FriendlyName"] ?? "Physical Disk").Trim();
                        int mt = 0;
                        int hs = -1;
                        long sz = 0;
                        try { mt = Convert.ToInt32(o["MediaType"] ?? 0); } catch { }
                        try { hs = Convert.ToInt32(o["HealthStatus"] ?? -1); } catch { }
                        try { sz = Convert.ToInt64(o["Size"] ?? 0); } catch { }

                        string media = mt == 4 ? "SSD" : (mt == 3 ? "HDD" : (mt == 5 ? "SCM" : "Disk"));
                        string health = hs == 0 ? "Healthy" : (hs == 1 ? "Warning" : (hs == 2 ? "Unhealthy" : "Unknown"));

                        Dictionary<string, object> rel = null;
                        if (!string.IsNullOrEmpty(devId)) relMap.TryGetValue(devId, out rel);

                        result.Add(new Dictionary<string, object>
                        {
                            { "deviceId", devId },
                            { "name", name },
                            { "mediaType", media },
                            { "health", health },
                            { "sizeGB", Math.Round(sz / 1073741824.0, 1) },
                            { "temperatureC", rel != null ? rel["temperatureC"] : null },
                            { "wearPct", rel != null ? rel["wearPct"] : null },
                            { "powerOnHours", rel != null ? rel["powerOnHours"] : null },
                            { "readErrors", rel != null ? rel["readErrors"] : null },
                            { "writeErrors", rel != null ? rel["writeErrors"] : null }
                        });
                    }
                }
            }
            catch { }

            return result;
        }

        private static string ExtractEventXmlData(string xml, string dataName)
        {
            if (string.IsNullOrEmpty(xml)) return "";
            var m = Regex.Match(xml, "<Data\\s+Name=['\"]" + Regex.Escape(dataName) + "['\"]>([^<]*)</Data>", RegexOptions.IgnoreCase);
            return m.Success ? m.Groups[1].Value.Trim() : "";
        }

        private static Dictionary<string, object> QueryBootMetrics()
        {
            var history = new List<Dictionary<string, object>>();
            var slowApps = new List<Dictionary<string, object>>();
            string source = "Diagnostics-Performance";
            double lastBootSec = 0;
            double avgBootSec = 0;

            try
            {
                var q100 = new EventLogQuery("Microsoft-Windows-Diagnostics-Performance/Operational", PathType.LogName, "*[System[(EventID=100)]]") { ReverseDirection = true };
                using (var reader = new EventLogReader(q100))
                {
                    EventRecord rec;
                    while ((rec = reader.ReadEvent()) != null && history.Count < 10)
                    {
                        using (rec)
                        {
                            string xml = rec.ToXml();
                            long ms;
                            if (long.TryParse(ExtractEventXmlData(xml, "BootTime"), out ms) && ms > 0)
                            {
                                double sec = Math.Round(ms / 1000.0, 1);
                                string dt = rec.TimeCreated.HasValue ? rec.TimeCreated.Value.ToString("yyyy-MM-dd HH:mm") : "";
                                history.Add(new Dictionary<string, object> { { "time", dt }, { "bootSec", sec }, { "bootMs", ms } });
                            }
                        }
                    }
                }

                var q101 = new EventLogQuery("Microsoft-Windows-Diagnostics-Performance/Operational", PathType.LogName, "*[System[(EventID=101)]]") { ReverseDirection = true };
                using (var reader = new EventLogReader(q101))
                {
                    EventRecord rec;
                    while ((rec = reader.ReadEvent()) != null && slowApps.Count < 6)
                    {
                        using (rec)
                        {
                            string xml = rec.ToXml();
                            string name = ExtractEventXmlData(xml, "FriendlyName");
                            if (string.IsNullOrEmpty(name)) name = ExtractEventXmlData(xml, "Name");
                            long ms;
                            long.TryParse(ExtractEventXmlData(xml, "TotalTime"), out ms);
                            if (!string.IsNullOrEmpty(name))
                            {
                                slowApps.Add(new Dictionary<string, object> {
                                    { "name", name },
                                    { "delayMs", ms },
                                    { "delaySec", Math.Round(ms / 1000.0, 2) }
                                });
                            }
                        }
                    }
                }
            }
            catch { }

            if (history.Count > 0)
            {
                lastBootSec = Convert.ToDouble(history[0]["bootSec"]);
                double sum = 0;
                foreach (var h in history) sum += Convert.ToDouble(h["bootSec"]);
                avgBootSec = Math.Round(sum / history.Count, 1);
            }
            else
            {
                source = "SystemEventLog";
                try
                {
                    var q6005 = new EventLogQuery("System", PathType.LogName, "*[System[(EventID=6005)]]") { ReverseDirection = true };
                    using (var reader = new EventLogReader(q6005))
                    {
                        EventRecord rec;
                        while ((rec = reader.ReadEvent()) != null && history.Count < 8)
                        {
                            using (rec)
                            {
                                string dt = rec.TimeCreated.HasValue ? rec.TimeCreated.Value.ToString("yyyy-MM-dd HH:mm") : "";
                                history.Add(new Dictionary<string, object> { { "time", dt }, { "bootSec", null }, { "bootMs", null } });
                            }
                        }
                    }
                }
                catch { }
            }

            return new Dictionary<string, object>
            {
                { "available", history.Count > 0 },
                { "source", source },
                { "lastBootSec", lastBootSec > 0 ? (object)lastBootSec : null },
                { "avgBootSec", avgBootSec > 0 ? (object)avgBootSec : null },
                { "history", history },
                { "slowApps", slowApps }
            };
        }

        private static Dictionary<string, object> PreviewCacheFiles(string cid)
        {
            var cfg = CacheCatalog.FirstOrDefault(c => string.Equals(c.Id, cid, StringComparison.OrdinalIgnoreCase));
            if (cfg == null)
                return new Dictionary<string, object> { { "ok", false }, { "message", "Unknown cache target." }, { "files", new object[0] } };

            int totalFiles;
            long totalBytes;
            int skippedReparse;
            bool truncated;
            string blockedReason;
            var sampled = EnumerateCacheTargets(cfg, 25, out totalFiles, out totalBytes, out skippedReparse, out truncated, out blockedReason);

            var top = sampled.Select(f => new Dictionary<string, object>
            {
                { "name", f.Name },
                { "path", f.FullName },
                { "sizeMB", Math.Round(f.Length / 1048576.0, 2) }
            }).ToList();

            string deletionMethod = cfg.Mode == "delete_installers_only"
                ? "recycle_bin"
                : (cfg.Mode == "disk_cleanup_only" ? "disk_cleanup" : "permanent");

            var validPaths = cfg.Paths.Where(p => Directory.Exists(p) || File.Exists(p)).Select(p => NormalizePath(p)).ToList();
            bool ok = string.IsNullOrEmpty(blockedReason) || totalFiles > 0;

            return new Dictionary<string, object>
            {
                { "ok", ok },
                { "id", cfg.Id },
                { "label", cfg.Label },
                { "safety", cfg.Safety },
                { "note", cfg.Note },
                { "admin", cfg.Admin },
                { "paths", validPaths },
                { "deletionMethod", deletionMethod },
                { "totalFiles", totalFiles },
                { "inspected", totalFiles },
                { "totalBytes", totalBytes },
                { "totalMB", Math.Round(totalBytes / 1048576.0, 2) },
                { "totalGB", Math.Round(totalBytes / 1073741824.0, 2) },
                { "skippedReparse", skippedReparse },
                { "truncated", truncated },
                { "blockedReason", blockedReason },
                { "files", top }
            };
        }

        private static Dictionary<string, object> QueryWingetUpdates()
        {
            var updates = new List<Dictionary<string, object>>();
            try
            {
                int rc;
                string raw = RunCmd("winget.exe", "upgrade --accept-source-agreements --disable-interactivity", 25000, out rc);
                if (string.IsNullOrWhiteSpace(raw))
                    return new Dictionary<string, object> { { "ok", false }, { "count", 0 }, { "updates", updates }, { "message", "Winget returned empty output." } };

                string[] lines = raw.Split(new[] { "\r\n", "\n" }, StringSplitOptions.RemoveEmptyEntries);
                int dashIdx = -1;
                for (int i = 0; i < lines.Length; i++)
                {
                    if (lines[i].TrimStart().StartsWith("----") && lines[i].Trim().Length >= 20)
                    {
                        dashIdx = i;
                        break;
                    }
                }

                if (dashIdx <= 0)
                    return new Dictionary<string, object> { { "ok", true }, { "count", 0 }, { "updates", updates }, { "message", "All Winget-tracked packages look up to date." } };

                string header = lines[dashIdx - 1];
                int idCol = header.IndexOf("Id", StringComparison.OrdinalIgnoreCase);
                int verCol = header.IndexOf("Version", StringComparison.OrdinalIgnoreCase);
                int availCol = header.IndexOf("Available", StringComparison.OrdinalIgnoreCase);
                int srcCol = header.IndexOf("Source", StringComparison.OrdinalIgnoreCase);

                for (int i = dashIdx + 1; i < lines.Length; i++)
                {
                    string ln = lines[i];
                    string tr = ln.Trim();
                    if (string.IsNullOrEmpty(tr) || tr.IndexOf("upgrades available", StringComparison.OrdinalIgnoreCase) >= 0) continue;

                    string name = "", id = "", curV = "", newV = "", src = "";
                    if (idCol > 0 && verCol > idCol && availCol > verCol && ln.Length > availCol)
                    {
                        name = ln.Substring(0, idCol).Trim();
                        id = ln.Substring(idCol, verCol - idCol).Trim();
                        curV = ln.Substring(verCol, availCol - verCol).Trim();
                        if (srcCol > availCol && ln.Length > srcCol)
                        {
                            newV = ln.Substring(availCol, srcCol - availCol).Trim();
                            src = ln.Substring(srcCol).Trim();
                        }
                        else
                        {
                            newV = ln.Substring(availCol).Trim();
                        }
                    }
                    else
                    {
                        string[] cols = Regex.Split(tr, "\\s{2,}");
                        if (cols.Length >= 4)
                        {
                            name = cols[0]; id = cols[1]; curV = cols[2]; newV = cols[3];
                            if (cols.Length >= 5) src = cols[4];
                        }
                    }

                    if (!string.IsNullOrWhiteSpace(id) && !string.IsNullOrWhiteSpace(newV))
                    {
                        updates.Add(new Dictionary<string, object>
                        {
                            { "name", name },
                            { "id", id },
                            { "currentVersion", curV },
                            { "availableVersion", newV },
                            { "source", src }
                        });
                    }
                }

                return new Dictionary<string, object>
                {
                    { "ok", true },
                    { "count", updates.Count },
                    { "updates", updates },
                    { "message", updates.Count > 0 ? string.Format("Found {0} package update(s) via Winget.", updates.Count) : "No outdated packages reported by Winget." }
                };
            }
            catch (Exception ex)
            {
                return new Dictionary<string, object> { { "ok", false }, { "count", 0 }, { "updates", updates }, { "message", "Winget check failed: " + ex.Message } };
            }
        }
    }
}
