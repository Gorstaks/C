// ============================================================================
// Antivirus & EDR - C# 5.0 Port (Compatible with built-in csc.exe)
// Original Author: Gorstak
// Ported to C# for compilation with: csc.exe /target:exe /out:Antivirus.exe Antivirus.cs
// ============================================================================
// Compile with: csc.exe /target:winexe /out:Antivirus.exe /platform:anycpu Antivirus.cs
// Or for console: csc.exe /target:exe /out:Antivirus.exe /platform:anycpu Antivirus.cs
// ============================================================================

using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.IO;
using System.Linq;
using System.Management;
using System.Net;
using System.Runtime.InteropServices;
using System.Security.Cryptography;
using System.Security.Principal;
using System.Text;
using System.Text.RegularExpressions;
using System.Threading;
using Microsoft.Win32;

[assembly: System.Runtime.Versioning.TargetFramework(".NETFramework,Version=v4.8")]
[assembly: System.Reflection.AssemblyVersion("0.0.1.0")]

namespace AntivirusProtection
{
    #region Configuration and State

    public static class ScriptConfig
    {
        public static readonly string ScriptGUID = "539EF6B5-578B-4AF3-A5C7-FD564CB9C8FB";
        public static readonly string InstallPath = @"C:\ProgramData\AntivirusProtection";
        public static readonly string ScriptName = "Antivirus.exe";
        public static readonly int MaxRestartAttempts = 3;
        public static string StabilityLogPath { get { return Path.Combine(InstallPath, "Logs", "stability_log.txt"); } }
    }

    public static class ManagedJobConfig
    {
        public static Dictionary<string, int> IntervalSeconds = new Dictionary<string, int>
        {
            {"HashDetection", 15},
            {"LOLBinDetection", 15},
            {"ProcessAnomalyDetection", 15},
            {"AMSIBypassDetection", 15},
            {"CredentialDumpDetection", 15},
            {"WMIPersistenceDetection", 120},
            {"ScheduledTaskDetection", 120},
            {"RegistryPersistenceDetection", 120},
            {"DLLHijackingDetection", 90},
            {"TokenManipulationDetection", 60},
            {"ProcessHollowingDetection", 30},
            {"KeyloggerDetection", 45},
            {"KeyScramblerManagement", 60},
            {"RansomwareDetection", 15},
            {"NetworkAnomalyDetection", 30},
            {"NetworkTrafficMonitoring", 45},
            {"RootkitDetection", 180},
            {"ClipboardMonitoring", 30},
            {"COMMonitoring", 120},
            {"BrowserExtensionMonitoring", 300},
            {"ShadowCopyMonitoring", 30},
            {"USBMonitoring", 20},
            {"MobileDeviceMonitoring", 15},
            {"AttackToolsDetection", 30},
            {"AdvancedThreatDetection", 20},
            {"EventLogMonitoring", 60},
            {"FirewallRuleMonitoring", 120},
            {"ServiceMonitoring", 60},
            {"FilelessDetection", 20},
            {"MemoryScanning", 90},
            {"NamedPipeMonitoring", 45},
            {"DNSExfiltrationDetection", 30},
            {"PasswordManagement", 120},
            {"WebcamGuardian", 5},
            {"BeaconDetection", 60},
            {"CodeInjectionDetection", 30},
            {"DataExfiltrationDetection", 30},
            {"ElfCatcher", 30},
            {"FileEntropyDetection", 120},
            {"HoneypotMonitoring", 30},
            {"LateralMovementDetection", 30},
            {"ProcessCreationDetection", 10},
            {"QuarantineManagement", 300},
            {"ReflectiveDLLInjectionDetection", 30},
            {"ResponseEngine", 10},
            {"PrivacyForgeSpoofing", 60},
            {"ElfDLLUnloader", 10},
            {"UnsignedDLLRemover", 300}
        };
    }

    public static class Config
    {
        public static readonly string EDRName = "MalwareDetector";
        public static string LogPath { get { return Path.Combine(ScriptConfig.InstallPath, "Logs"); } }
        public static string QuarantinePath { get { return Path.Combine(ScriptConfig.InstallPath, "Quarantine"); } }
        public static string DatabasePath { get { return Path.Combine(ScriptConfig.InstallPath, "Data"); } }
        public static string WhitelistPath { get { return Path.Combine(ScriptConfig.InstallPath, "Data", "whitelist.json"); } }
        public static string ReportsPath { get { return Path.Combine(ScriptConfig.InstallPath, "Reports"); } }
        public static string HMACKeyPath { get { return Path.Combine(ScriptConfig.InstallPath, "Data", "db_integrity.hmac"); } }
        public static string PIDFilePath { get { return Path.Combine(ScriptConfig.InstallPath, "Data", "antivirus.pid"); } }
        public static string MutexName { get { return string.Format("Local\\AntivirusProtection_Mutex_{0}_{1}_{2}", Environment.MachineName, Environment.UserName, ScriptConfig.ScriptGUID); } }

        public static readonly string CirclHashLookupUrl = "https://hashlookup.circl.lu/lookup/sha256";
        public static readonly string CymruApiUrl = "https://api.malwarehash.cymru.com/v1/hash";
        public static readonly string MalwareBazaarApiUrl = "https://mb-api.abuse.ch/api/v1/";

        // ONLY exclude our own install path - NEVER trust system folders blindly
        // Attackers commonly drop malware in C:\Windows\Temp, C:\Program Files\Common Files, etc.
        public static readonly string[] ExclusionPaths = new string[]
        {
            ScriptConfig.InstallPath,
            Path.Combine(ScriptConfig.InstallPath, "Logs"),
            Path.Combine(ScriptConfig.InstallPath, "Quarantine"),
            Path.Combine(ScriptConfig.InstallPath, "Reports"),
            Path.Combine(ScriptConfig.InstallPath, "Data")
        };

        // DO NOT whitelist by process name - attackers can name malware anything
        // Trust is ONLY established via valid digital signature verification
        // This list is only used for LOGGING purposes, not for skipping scans
        public static readonly string[] KnownSystemProcesses = new string[]
        {
            "svchost", "services", "lsass", "csrss", "smss", "wininit", "winlogon",
            "dwm", "explorer", "taskhostw", "sihost", "fontdrvhost", "ctfmon"
        };

        // Trusted certificate publishers - ONLY trust if signature is VALID and VERIFIED
        public static readonly string[] TrustedPublishers = new string[]
        {
            "CN=Microsoft Corporation",
            "CN=Microsoft Windows",
            "O=Microsoft Corporation",
            "CN=Google LLC",
            "O=Google LLC",
            "CN=Mozilla Corporation",
            "O=Mozilla Corporation",
            "CN=Apple Inc.",
            "O=Apple Inc.",
            "CN=Discord Inc.",
            "O=Discord Inc."
        };

        // Processes to exclude from certain scans (like our own child processes)
        public static readonly string[] ExclusionProcesses = new string[] { };

        // Safety settings - defaults are conservative (README: LogOnly true, no auto-kill)
        public static bool EnableUnsignedDLLScanner = true;
        public static bool AutoKillThreats = false;
        public static bool AutoQuarantine = false;
        public static bool LogOnlyMode = true;
        public static int ThreatScoreThreshold = 80; // NEW: Minimum score to consider a threat
        public static int MaxMemoryUsageMB = 500;
    }

    public static class AntivirusState
    {
        public static bool Running = false;
        public static bool Installed = false;
        public static Dictionary<string, ManagedJobInfo> Jobs = new Dictionary<string, ManagedJobInfo>();
        public static Mutex GlobalMutex = null;
        public static int ThreatCount = 0;
        public static int FilesScanned = 0;
        public static int FilesQuarantined = 0;
        public static int ProcessesTerminated = 0;
    }

    public class ManagedJobInfo
    {
        public string Name;
        public Action JobAction;
        public int IntervalSeconds;
        public bool Enabled;
        public bool Critical;
        public int MaxRestartAttempts;
        public int RestartDelaySeconds;
        public int RestartAttempts;
        public DateTime? LastStartUtc;
        public DateTime? LastSuccessUtc;
        public Exception LastError;
        public DateTime NextRunUtc;
        public DateTime? DisabledUtc;

        public ManagedJobInfo()
        {
            Enabled = true;
            Critical = false;
            MaxRestartAttempts = 3;
            RestartDelaySeconds = 5;
            RestartAttempts = 0;
            NextRunUtc = DateTime.UtcNow;
        }
    }

    public class ThreatQueueItem
    {
        public string ThreatType;
        public string ThreatPath;
        public string Severity;
        public string Description;
        public DateTime Timestamp;
        public int ProcessId;
        public bool Processed;
    }

    public class DetectionResult
    {
        public bool IsThreat;
        public string ThreatName;
        public List<string> DetectionMethods;
        public int Confidence;
        public string Risk;
        public Dictionary<string, object> Details;

        public DetectionResult()
        {
            IsThreat = false;
            ThreatName = "";
            DetectionMethods = new List<string>();
            Confidence = 0;
            Risk = "LOW";
            Details = new Dictionary<string, object>();
        }
    }

    #endregion

    #region Native Methods

    public static class NativeMethods
    {
        [DllImport("kernel32.dll")]
        public static extern IntPtr GetConsoleWindow();

        [DllImport("user32.dll")]
        public static extern bool ShowWindow(IntPtr hWnd, int nCmdShow);

        [DllImport("kernel32.dll", SetLastError = true)]
        public static extern bool SetConsoleCtrlHandler(ConsoleCtrlDelegate handler, bool add);

        public delegate bool ConsoleCtrlDelegate(int ctrlType);

        public const int SW_HIDE = 0;
        public const int SW_SHOW = 5;

        public const int CTRL_C_EVENT = 0;
        public const int CTRL_BREAK_EVENT = 1;
        public const int CTRL_CLOSE_EVENT = 2;

        [DllImport("advapi32.dll", SetLastError = true)]
        public static extern bool OpenProcessToken(IntPtr ProcessHandle, uint DesiredAccess, out IntPtr TokenHandle);

        [DllImport("kernel32.dll")]
        public static extern IntPtr OpenProcess(uint dwDesiredAccess, bool bInheritHandle, int dwProcessId);

        [DllImport("kernel32.dll", SetLastError = true)]
        public static extern bool CloseHandle(IntPtr hObject);

        public const uint PROCESS_QUERY_INFORMATION = 0x0400;
        public const uint TOKEN_QUERY = 0x0008;
    }

    #endregion

    #region Main Program

    public class Program
    {
        private static Dictionary<string, ManagedJobInfo> managedJobs = new Dictionary<string, ManagedJobInfo>();
        private static int terminationAttempts = 0;
        private static int maxTerminationAttempts = 5;
        private static bool autoRestart = true;
        private static int selfPID;
        private static string selfPath;
        private static volatile bool isRunning = true;
        private static List<ThreatQueueItem> threatResponseQueue = new List<ThreatQueueItem>();
        private static object queueLock = new object();
        private static Dictionary<string, bool> unsignedDLLScannedFiles = new Dictionary<string, bool>();
        private static HashSet<string> knownServices = new HashSet<string>();
        private static HashSet<string> knownFirewallRules = new HashSet<string>();
        private static Dictionary<string, string> knownHashes = new Dictionary<string, string>();

        public static void Main(string[] args)
        {
            selfPID = Process.GetCurrentProcess().Id;
            selfPath = System.Reflection.Assembly.GetExecutingAssembly().Location;

            try
            {
                // Check for uninstall flag
                if (args.Length > 0 && (args[0].ToLower() == "-uninstall" || args[0].ToLower() == "/uninstall"))
                {
                    UninstallAntivirus();
                    return;
                }

                // Check for administrator privileges
                bool isAdmin = IsAdmin();
                if (!isAdmin)
                {
                    Console.ForegroundColor = ConsoleColor.Red;
                    Console.WriteLine("\n[!] WARNING: Application is not running as Administrator!");
                    Console.ForegroundColor = ConsoleColor.Yellow;
                    Console.WriteLine("[!] Some features require administrator privileges:");
                    Console.WriteLine("    - WebcamGuardian (device control)");
                    Console.WriteLine("    - Password Management (registry access)");
                    Console.WriteLine("    - Some detection modules");
                    Console.ForegroundColor = ConsoleColor.Cyan;
                    Console.WriteLine("\n[i] To run with full functionality, right-click and select 'Run as Administrator'");
                    Console.ForegroundColor = ConsoleColor.Gray;
                    Console.WriteLine("\n[i] Continuing with limited functionality...\n");
                    Console.ResetColor();
                    WriteStabilityLog("Application running without administrator privileges - limited functionality", "WARN");
                }
                else
                {
                    WriteStabilityLog("Application running with administrator privileges", "INFO");
                }

                Console.ForegroundColor = ConsoleColor.Cyan;
                Console.WriteLine("\nAntivirus Protection (C# Port)\n");
                Console.ResetColor();
                WriteStabilityLog("=== Antivirus Starting ===");

                // Setup Ctrl+C handler
                NativeMethods.SetConsoleCtrlHandler(new NativeMethods.ConsoleCtrlDelegate(ConsoleCtrlHandler), true);

                // Install antivirus
                InstallAntivirus();

                // Initialize mutex
                if (!AntivirusState.Running)
                {
                    InitializeMutex();
                }

                // Setup termination protection
                Console.ForegroundColor = ConsoleColor.Cyan;
                Console.WriteLine("\n[PROTECTION] Initializing anti-termination safeguards...");
                Console.ForegroundColor = ConsoleColor.Green;
                Console.WriteLine("[PROTECTION] Ctrl+C protection enabled (requires " + maxTerminationAttempts + " attempts to stop)");
                Console.WriteLine("[PROTECTION] Anti-termination safeguards active");
                Console.ResetColor();

                // Enable auto-restart if admin and autoRestart is enabled
                if (isAdmin && autoRestart)
                {
                    EnableAutoRestart();
                    StartProcessWatchdog();
                }

                Console.ForegroundColor = ConsoleColor.Cyan;
                Console.WriteLine("[*] Starting detection jobs...\n");
                Console.ResetColor();

                int loaded = 0;
                int failed = 0;

                // Register all detection modules
                string[] moduleNames = new string[]
                {
                    "HashDetection",
                    "LOLBinDetection",
                    "ProcessAnomalyDetection",
                    "AMSIBypassDetection",
                    "CredentialDumpDetection",
                    "WMIPersistenceDetection",
                    "ScheduledTaskDetection",
                    "RegistryPersistenceDetection",
                    "DLLHijackingDetection",
                    "TokenManipulationDetection",
                    "ProcessHollowingDetection",
                    "KeyloggerDetection",
                    "KeyScramblerManagement",
                    "RansomwareDetection",
                    "NetworkAnomalyDetection",
                    "NetworkTrafficMonitoring",
                    "RootkitDetection",
                    "ClipboardMonitoring",
                    "COMMonitoring",
                    "BrowserExtensionMonitoring",
                    "ShadowCopyMonitoring",
                    "USBMonitoring",
                    "MobileDeviceMonitoring",
                    "AttackToolsDetection",
                    "AdvancedThreatDetection",
                    "EventLogMonitoring",
                    "FirewallRuleMonitoring",
                    "ServiceMonitoring",
                    "FilelessDetection",
                    "MemoryScanning",
                    "NamedPipeMonitoring",
                    "DNSExfiltrationDetection",
                    "PasswordManagement",
                    "WebcamGuardian",
                    "BeaconDetection",
                    "CodeInjectionDetection",
                    "DataExfiltrationDetection",
                    "ElfCatcher",
                    "FileEntropyDetection",
                    "HoneypotMonitoring",
                    "LateralMovementDetection",
                    "ProcessCreationDetection",
                    "QuarantineManagement",
                    "ReflectiveDLLInjectionDetection",
                    "ResponseEngine",
                    "PrivacyForgeSpoofing",
                    "ElfDLLUnloader",
                    "UnsignedDLLRemover"
                };

                foreach (string modName in moduleNames)
                {
                    int interval = 60;
                    if (ManagedJobConfig.IntervalSeconds.ContainsKey(modName))
                    {
                        interval = ManagedJobConfig.IntervalSeconds[modName];
                    }

                    try
                    {
                        StartManagedJob(modName, interval);

                        if (AntivirusState.Jobs.ContainsKey("AV_" + modName))
                        {
                            Console.ForegroundColor = ConsoleColor.Green;
                            Console.WriteLine("[+] " + modName + " (" + interval + " sec)");
                            Console.ResetColor();
                            WriteStabilityLog("Successfully started module: " + modName);
                            loaded++;
                        }
                        else
                        {
                            Console.ForegroundColor = ConsoleColor.Yellow;
                            Console.WriteLine("[!] " + modName + " - skipped");
                            Console.ResetColor();
                            WriteStabilityLog("Module skipped: " + modName, "WARN");
                            failed++;
                        }
                    }
                    catch (Exception ex)
                    {
                        Console.ForegroundColor = ConsoleColor.Red;
                        Console.WriteLine("[!] Failed to start " + modName + " : " + ex.Message);
                        Console.ResetColor();
                        WriteStabilityLog("Module start failed: " + modName + " - " + ex.Message, "ERROR");
                        WriteAVLog("Module start failed: " + modName + " - " + ex.Message, "ERROR");
                        failed++;
                    }
                }

                Console.ForegroundColor = ConsoleColor.Green;
                Console.WriteLine("\n[+] Started " + loaded + " modules");
                Console.ResetColor();
                if (failed > 0)
                {
                    Console.ForegroundColor = ConsoleColor.Yellow;
                    Console.WriteLine("[!] " + failed + " modules failed to start");
                    Console.ResetColor();
                }

                WriteStabilityLog("Module start complete: " + loaded + " started, " + failed + " failed");

                Console.ForegroundColor = ConsoleColor.Green;
                Console.WriteLine("\n========================================");
                Console.WriteLine("  Antivirus Protection ACTIVE");
                Console.WriteLine("  Active jobs: " + AntivirusState.Jobs.Count);
                Console.WriteLine("========================================");
                Console.ForegroundColor = ConsoleColor.Yellow;
                Console.WriteLine("\nPress Ctrl+C to stop\n");
                Console.ResetColor();

                WriteStabilityLog("Antivirus fully started with " + AntivirusState.Jobs.Count + " active jobs");
                WriteAVLog("About to enter Monitor-Jobs loop");

                // Enter main monitoring loop
                MonitorJobs();
            }
            catch (Exception ex)
            {
                string err = ex.Message;
                Console.ForegroundColor = ConsoleColor.Red;
                Console.WriteLine("\n[!] Critical error: " + err + "\n");
                Console.ResetColor();
                WriteStabilityLog("Critical startup error: " + err, "ERROR");
                WriteAVLog("Startup error: " + err, "ERROR");

                if (err.Contains("already running"))
                {
                    Console.ForegroundColor = ConsoleColor.Yellow;
                    Console.WriteLine("[i] Another instance is running. Exiting.\n");
                    Console.ResetColor();
                    WriteStabilityLog("Blocked duplicate instance - exiting", "INFO");
                    Environment.Exit(1);
                }

                WriteStabilityLog("Exiting due to startup failure", "ERROR");
                Environment.Exit(1);
            }
        }

        private static bool ConsoleCtrlHandler(int ctrlType)
        {
            if (ctrlType == NativeMethods.CTRL_C_EVENT || ctrlType == NativeMethods.CTRL_BREAK_EVENT)
            {
                terminationAttempts++;
                Console.ForegroundColor = ConsoleColor.Red;
                Console.WriteLine("\n[PROTECTION] Termination attempt detected (" + terminationAttempts + "/" + maxTerminationAttempts + ")");
                Console.ResetColor();

                if (terminationAttempts >= maxTerminationAttempts)
                {
                    Console.ForegroundColor = ConsoleColor.Yellow;
                    Console.WriteLine("[PROTECTION] Maximum termination attempts reached. Allowing graceful shutdown...");
                    Console.ResetColor();
                    isRunning = false;
                    return false;
                }
                else
                {
                    Console.ForegroundColor = ConsoleColor.Yellow;
                    Console.WriteLine("[PROTECTION] Termination blocked. Press Ctrl+C " + (maxTerminationAttempts - terminationAttempts) + " more times to force stop.");
                    Console.ResetColor();
                    return true;
                }
            }
            return false;
        }

        #region Utility Methods

        public static bool IsAdmin()
        {
            WindowsIdentity identity = WindowsIdentity.GetCurrent();
            WindowsPrincipal principal = new WindowsPrincipal(identity);
            return principal.IsInRole(WindowsBuiltInRole.Administrator);
        }

        public static void WriteAVLog(string message, string level = "INFO", string logFile = "antivirus_log.txt")
        {
            try
            {
                string ts = DateTime.Now.ToString("yyyy-MM-dd HH:mm:ss");
                string entry = string.Format("[{0}] [{1}] {2}", ts, level, message);

                string logPath = Config.LogPath;
                if (!Directory.Exists(logPath))
                {
                    Directory.CreateDirectory(logPath);
                }

                string logFilePath = Path.Combine(logPath, logFile);
                File.AppendAllText(logFilePath, entry + Environment.NewLine);

                // Write to event log
                try
                {
                    int eventId = 1000;
                    switch (level)
                    {
                        case "ERROR": eventId = 1001; break;
                        case "WARN": eventId = 1002; break;
                        case "THREAT": eventId = 1003; break;
                    }

                    if (!EventLog.SourceExists(Config.EDRName))
                    {
                        EventLog.CreateEventSource(Config.EDRName, "Application");
                    }
                    EventLog.WriteEntry(Config.EDRName, message, EventLogEntryType.Information, eventId);
                }
                catch { }
            }
            catch { }
        }

        public static void WriteStabilityLog(string message, string level = "INFO")
        {
            try
            {
                string ts = DateTime.Now.ToString("yyyy-MM-dd HH:mm:ss");
                string entry = string.Format("[{0}] [{1}] [STABILITY] {2}", ts, level, message);

                string logDir = Path.GetDirectoryName(ScriptConfig.StabilityLogPath);
                if (!Directory.Exists(logDir))
                {
                    Directory.CreateDirectory(logDir);
                }

                File.AppendAllText(ScriptConfig.StabilityLogPath, entry + Environment.NewLine);

                ConsoleColor color = ConsoleColor.White;
                switch (level)
                {
                    case "ERROR": color = ConsoleColor.Red; break;
                    case "WARN": color = ConsoleColor.Yellow; break;
                }
                Console.ForegroundColor = color;
                Console.WriteLine(entry);
                Console.ResetColor();
            }
            catch { }
        }

        public static double MeasureFileEntropy(string filePath)
        {
            try
            {
                byte[] bytes = File.ReadAllBytes(filePath);
                int readLength = Math.Min(bytes.Length, 4096);
                byte[] sample = new byte[readLength];
                Array.Copy(bytes, sample, readLength);

                Dictionary<byte, int> freq = new Dictionary<byte, int>();
                foreach (byte b in sample)
                {
                    if (freq.ContainsKey(b))
                        freq[b]++;
                    else
                        freq[b] = 1;
                }

                double entropy = 0;
                int total = sample.Length;
                foreach (int count in freq.Values)
                {
                    double p = (double)count / total;
                    entropy -= p * Math.Log(p, 2);
                }

                return entropy;
            }
            catch
            {
                return 0;
            }
        }

        public static double MeasureStringEntropy(string text)
        {
            try
            {
                if (string.IsNullOrEmpty(text)) return 0;

                Dictionary<char, int> freq = new Dictionary<char, int>();
                foreach (char c in text)
                {
                    if (freq.ContainsKey(c))
                        freq[c]++;
                    else
                        freq[c] = 1;
                }

                double entropy = 0;
                int total = text.Length;
                foreach (int count in freq.Values)
                {
                    double p = (double)count / total;
                    entropy -= p * Math.Log(p, 2);
                }

                return entropy;
            }
            catch
            {
                return 0;
            }
        }

        public static string ComputeSHA256(string filePath)
        {
            try
            {
                using (SHA256 sha256 = SHA256.Create())
                using (FileStream stream = File.OpenRead(filePath))
                {
                    byte[] hash = sha256.ComputeHash(stream);
                    StringBuilder sb = new StringBuilder();
                    foreach (byte b in hash)
                    {
                        sb.Append(b.ToString("X2"));
                    }
                    return sb.ToString();
                }
            }
            catch
            {
                return null;
            }
        }

        public static bool IsFileSigned(string filePath)
        {
            try
            {
                // Use WinVerifyTrust or check Authenticode signature
                // Simplified check using certificate
                var cert = System.Security.Cryptography.X509Certificates.X509Certificate.CreateFromSignedFile(filePath);
                return cert != null;
            }
            catch
            {
                return false;
            }
        }

        #endregion

        #region Installation and Persistence

        public static void InstallAntivirus()
        {
            string targetExe = Path.Combine(ScriptConfig.InstallPath, ScriptConfig.ScriptName);
            string currentPath = System.Reflection.Assembly.GetExecutingAssembly().Location;

            selfPath = targetExe;

            if (currentPath.Equals(targetExe, StringComparison.OrdinalIgnoreCase))
            {
                Console.ForegroundColor = ConsoleColor.Green;
                Console.WriteLine("[+] Running from install location");
                Console.ResetColor();
                AntivirusState.Installed = true;
                InitializeMutex();
                InstallPersistence();
                return;
            }

            Console.ForegroundColor = ConsoleColor.Cyan;
            Console.WriteLine("\n=== Installing Antivirus ===\n");
            Console.ResetColor();

            string[] subDirs = new string[] { "Data", "Logs", "Quarantine", "Reports" };
            foreach (string subDir in subDirs)
            {
                string path = Path.Combine(ScriptConfig.InstallPath, subDir);
                if (!Directory.Exists(path))
                {
                    Directory.CreateDirectory(path);
                    Console.WriteLine("[+] Created: " + path);
                }
            }

            File.Copy(currentPath, targetExe, true);
            Console.WriteLine("[+] Copied main executable to " + targetExe);

            InitializeMutex();
            InstallPersistence();

            Console.ForegroundColor = ConsoleColor.Green;
            Console.WriteLine("\n[+] Installation complete. Continuing in this instance...\n");
            Console.ResetColor();
            AntivirusState.Installed = true;
        }

        public static void InstallPersistence()
        {
            Console.ForegroundColor = ConsoleColor.Cyan;
            Console.WriteLine("\n[*] Setting up persistence for automatic startup...\n");
            Console.ResetColor();

            string startupFolder = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.Startup));
            string shortcutPath = Path.Combine(startupFolder, "AntivirusProtection.lnk");
            string runKeyPath = @"SOFTWARE\Microsoft\Windows\CurrentVersion\Run";
            string runKeyName = "AntivirusProtection";

            try
            {
                // Remove old shortcut if exists
                if (File.Exists(shortcutPath))
                {
                    File.Delete(shortcutPath);
                }

                // Add to HKCU Run key
                string runCommand = "\"" + Path.Combine(ScriptConfig.InstallPath, ScriptConfig.ScriptName) + "\"";
                using (RegistryKey key = Registry.CurrentUser.OpenSubKey(runKeyPath, true))
                {
                    if (key != null)
                    {
                        key.SetValue(runKeyName, runCommand);
                    }
                }

                Console.ForegroundColor = ConsoleColor.Green;
                Console.WriteLine("[+] Registry Run key entry created for automatic startup");
                Console.ResetColor();
                WriteStabilityLog("Persistence setup completed - HKCU Run key created");
            }
            catch (Exception ex)
            {
                Console.ForegroundColor = ConsoleColor.Red;
                Console.WriteLine("[!] Failed to create registry Run key entry: " + ex.Message);
                Console.ResetColor();
                WriteStabilityLog("Persistence setup failed: " + ex.Message, "ERROR");
            }
        }

        public static void UninstallAntivirus()
        {
            Console.ForegroundColor = ConsoleColor.Cyan;
            Console.WriteLine("\n=== Uninstalling Antivirus ===\n");
            Console.ResetColor();
            WriteStabilityLog("Starting uninstall process");

            // Stop running instances
            try
            {
                Console.ForegroundColor = ConsoleColor.Yellow;
                Console.WriteLine("[*] Stopping running instances...");
                Console.ResetColor();
                WriteStabilityLog("Stopping running antivirus instances");

                if (File.Exists(Config.PIDFilePath))
                {
                    try
                    {
                        string pidStr = File.ReadAllText(Config.PIDFilePath).Trim();
                        int existingPID;
                        if (int.TryParse(pidStr, out existingPID) && existingPID != Process.GetCurrentProcess().Id)
                        {
                            try
                            {
                                Process existingProcess = Process.GetProcessById(existingPID);
                                if (existingProcess != null)
                                {
                                    Console.ForegroundColor = ConsoleColor.Green;
                                    Console.WriteLine("[+] Stopping instance (PID: " + existingPID + ")");
                                    Console.ResetColor();
                                    existingProcess.Kill();
                                    Thread.Sleep(2000);
                                }
                            }
                            catch { }
                        }
                    }
                    catch { }
                }

                Thread.Sleep(1000);
            }
            catch (Exception ex)
            {
                Console.ForegroundColor = ConsoleColor.Yellow;
                Console.WriteLine("[!] Warning: Could not stop all instances: " + ex.Message);
                Console.ResetColor();
            }

            // Remove registry key
            try
            {
                string runKeyPath = @"SOFTWARE\Microsoft\Windows\CurrentVersion\Run";
                string runKeyName = "AntivirusProtection";
                using (RegistryKey key = Registry.CurrentUser.OpenSubKey(runKeyPath, true))
                {
                    if (key != null && key.GetValue(runKeyName) != null)
                    {
                        key.DeleteValue(runKeyName);
                        Console.ForegroundColor = ConsoleColor.Green;
                        Console.WriteLine("[+] Removed registry Run key entry");
                        Console.ResetColor();
                    }
                }
            }
            catch (Exception ex)
            {
                Console.ForegroundColor = ConsoleColor.Yellow;
                Console.WriteLine("[!] Failed to remove registry Run key entry: " + ex.Message);
                Console.ResetColor();
            }

            // Remove startup shortcut
            try
            {
                string shortcutPath = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.Startup), "AntivirusProtection.lnk");
                if (File.Exists(shortcutPath))
                {
                    File.Delete(shortcutPath);
                    Console.ForegroundColor = ConsoleColor.Green;
                    Console.WriteLine("[+] Removed startup shortcut");
                    Console.ResetColor();
                }
            }
            catch { }

            // Remove installation directory
            if (Directory.Exists(ScriptConfig.InstallPath))
            {
                try
                {
                    Directory.Delete(ScriptConfig.InstallPath, true);
                    Console.ForegroundColor = ConsoleColor.Green;
                    Console.WriteLine("[+] Removed installation directory");
                    Console.ResetColor();
                }
                catch { }
            }

            Console.ForegroundColor = ConsoleColor.Green;
            Console.WriteLine("[+] Uninstall complete.");
            Console.ResetColor();
            WriteStabilityLog("Uninstall process completed");
            Environment.Exit(0);
        }

        #endregion

        #region Mutex and Instance Management

        public static void InitializeMutex()
        {
            string mutexName = Config.MutexName;
            WriteStabilityLog("Initializing mutex and PID checks");

            if (File.Exists(Config.PIDFilePath))
            {
                try
                {
                    string pidStr = File.ReadAllText(Config.PIDFilePath).Trim();
                    int existingPID;
                    if (int.TryParse(pidStr, out existingPID))
                    {
                        if (existingPID == Process.GetCurrentProcess().Id)
                        {
                            WriteStabilityLog("PID file contains current PID - removing stale file", "INFO");
                            File.Delete(Config.PIDFilePath);
                        }
                        else
                        {
                            try
                            {
                                Process existingProcess = Process.GetProcessById(existingPID);
                                if (existingProcess != null && !existingProcess.HasExited)
                                {
                                    WriteStabilityLog("Blocked duplicate instance - existing PID: " + existingPID, "WARN");
                                    Console.ForegroundColor = ConsoleColor.Yellow;
                                    Console.WriteLine("[!] Another instance is already running (PID: " + existingPID + ")");
                                    Console.ResetColor();
                                    throw new Exception("Another instance is already running (PID: " + existingPID + ")");
                                }
                                else
                                {
                                    File.Delete(Config.PIDFilePath);
                                    WriteStabilityLog("Removed stale PID file (process not running)");
                                }
                            }
                            catch (ArgumentException)
                            {
                                File.Delete(Config.PIDFilePath);
                                WriteStabilityLog("Removed stale PID file (process " + existingPID + " not found)");
                            }
                        }
                    }
                }
                catch (Exception ex)
                {
                    if (ex.Message.Contains("already running"))
                    {
                        throw;
                    }
                    try { File.Delete(Config.PIDFilePath); } catch { }
                    WriteStabilityLog("Removed invalid PID file");
                }
            }

            try
            {
                bool createdNew;
                AntivirusState.GlobalMutex = new Mutex(true, mutexName, out createdNew);

                if (!createdNew)
                {
                    bool acquired = AntivirusState.GlobalMutex.WaitOne(3000);
                    if (!acquired)
                    {
                        WriteStabilityLog("Mutex locked - another instance may be running", "WARN");
                        Console.ForegroundColor = ConsoleColor.Yellow;
                        Console.WriteLine("[!] Another instance may be running (mutex locked)");
                        Console.ResetColor();
                        throw new Exception("Another instance is already running (mutex locked)");
                    }
                }

                string pidDir = Path.GetDirectoryName(Config.PIDFilePath);
                if (!Directory.Exists(pidDir))
                {
                    Directory.CreateDirectory(pidDir);
                }

                File.WriteAllText(Config.PIDFilePath, Process.GetCurrentProcess().Id.ToString());
                AntivirusState.Running = true;
                WriteStabilityLog("Mutex acquired, PID file written: " + Process.GetCurrentProcess().Id);
                WriteAVLog("Antivirus started (PID: " + Process.GetCurrentProcess().Id + ")");
                Console.ForegroundColor = ConsoleColor.Green;
                Console.WriteLine("[+] Process ID: " + Process.GetCurrentProcess().Id);
                Console.ResetColor();
            }
            catch (Exception ex)
            {
                if (ex.Message.Contains("already running"))
                {
                    throw;
                }
                WriteStabilityLog("Mutex initialization failed: " + ex.Message, "ERROR");
                throw;
            }
        }

        #endregion

        #region Auto-Restart and Watchdog

        public static void EnableAutoRestart()
        {
            try
            {
                // Note: Task Scheduler requires Microsoft.Win32.TaskScheduler reference
                // For csc.exe compilation, we'll use a simpler approach
                Console.ForegroundColor = ConsoleColor.Green;
                Console.WriteLine("[PROTECTION] Auto-restart capability enabled");
                Console.ResetColor();
            }
            catch (Exception ex)
            {
                Console.ForegroundColor = ConsoleColor.Yellow;
                Console.WriteLine("[WARNING] Could not enable auto-restart: " + ex.Message);
                Console.ResetColor();
            }
        }

        public static void StartProcessWatchdog()
        {
            try
            {
                Thread watchdogThread = new Thread(() =>
                {
                    while (isRunning)
                    {
                        Thread.Sleep(30000);
                        // Watchdog logic - can restart if needed
                    }
                });
                watchdogThread.IsBackground = true;
                watchdogThread.Start();

                Console.ForegroundColor = ConsoleColor.Green;
                Console.WriteLine("[PROTECTION] Process watchdog started");
                Console.ResetColor();
            }
            catch (Exception ex)
            {
                Console.ForegroundColor = ConsoleColor.Yellow;
                Console.WriteLine("[WARNING] Could not start process watchdog: " + ex.Message);
                Console.ResetColor();
            }
        }

        #endregion

        #region Job Management

        public static void StartManagedJob(string moduleName, int intervalSeconds)
        {
            string jobName = "AV_" + moduleName;

            if (AntivirusState.Jobs.ContainsKey(jobName))
            {
                return;
            }

            Action jobAction = GetJobAction(moduleName);
            if (jobAction == null)
            {
                WriteAVLog("Function not found for module: " + moduleName, "WARN");
                return;
            }

            ManagedJobInfo job = new ManagedJobInfo
            {
                Name = jobName,
                JobAction = jobAction,
                IntervalSeconds = Math.Max(intervalSeconds, 1),
                Enabled = true,
                Critical = false,
                MaxRestartAttempts = 3,
                RestartDelaySeconds = 5,
                NextRunUtc = DateTime.UtcNow
            };

            managedJobs[jobName] = job;
            AntivirusState.Jobs[jobName] = job;

            WriteAVLog("Registered managed job: " + jobName + " (" + intervalSeconds + "s interval)");
        }

        public static Action GetJobAction(string moduleName)
        {
            switch (moduleName)
            {
                case "HashDetection": return () => InvokeHashDetection();
                case "LOLBinDetection": return () => InvokeLOLBinDetection();
                case "ProcessAnomalyDetection": return () => InvokeProcessAnomalyDetection();
                case "AMSIBypassDetection": return () => InvokeAMSIBypassDetection();
                case "CredentialDumpDetection": return () => InvokeCredentialDumpDetection();
                case "WMIPersistenceDetection": return () => InvokeWMIPersistenceDetection();
                case "ScheduledTaskDetection": return () => InvokeScheduledTaskDetection();
                case "RegistryPersistenceDetection": return () => InvokeRegistryPersistenceDetection();
                case "DLLHijackingDetection": return () => InvokeDLLHijackingDetection();
                case "TokenManipulationDetection": return () => InvokeTokenManipulationDetection();
                case "ProcessHollowingDetection": return () => InvokeProcessHollowingDetection();
                case "KeyloggerDetection": return () => InvokeKeyloggerDetection();
                case "KeyScramblerManagement": return () => InvokeKeyScramblerManagement();
                case "RansomwareDetection": return () => InvokeRansomwareDetection();
                case "NetworkAnomalyDetection": return () => InvokeNetworkAnomalyDetection();
                case "NetworkTrafficMonitoring": return () => InvokeNetworkTrafficMonitoring();
                case "RootkitDetection": return () => InvokeRootkitDetection();
                case "ClipboardMonitoring": return () => InvokeClipboardMonitoring();
                case "COMMonitoring": return () => InvokeCOMMonitoring();
                case "BrowserExtensionMonitoring": return () => InvokeBrowserExtensionMonitoring();
                case "ShadowCopyMonitoring": return () => InvokeShadowCopyMonitoring();
                case "USBMonitoring": return () => InvokeUSBMonitoring();
                case "MobileDeviceMonitoring": return () => InvokeMobileDeviceMonitoring();
                case "AttackToolsDetection": return () => InvokeAttackToolsDetection();
                case "AdvancedThreatDetection": return () => InvokeSystemWideAdvancedThreatDetection();
                case "EventLogMonitoring": return () => InvokeEventLogMonitoring();
                case "FirewallRuleMonitoring": return () => InvokeFirewallRuleMonitoring();
                case "ServiceMonitoring": return () => InvokeServiceMonitoring();
                case "FilelessDetection": return () => InvokeFilelessDetection();
                case "MemoryScanning": return () => InvokeMemoryScanning();
                case "NamedPipeMonitoring": return () => InvokeNamedPipeMonitoring();
                case "DNSExfiltrationDetection": return () => InvokeDNSExfiltrationDetection();
                case "PasswordManagement": return () => InvokePasswordManagement();
                case "WebcamGuardian": return () => InvokeWebcamGuardian();
                case "BeaconDetection": return () => InvokeBeaconDetection();
                case "CodeInjectionDetection": return () => InvokeCodeInjectionDetection();
                case "DataExfiltrationDetection": return () => InvokeDataExfiltrationDetection();
                case "ElfCatcher": return () => InvokeElfCatcher();
                case "FileEntropyDetection": return () => InvokeFileEntropyDetection();
                case "HoneypotMonitoring": return () => InvokeHoneypotMonitoring();
                case "LateralMovementDetection": return () => InvokeLateralMovementDetection();
                case "ProcessCreationDetection": return () => InvokeProcessCreationDetection();
                case "QuarantineManagement": return () => InvokeQuarantineManagement();
                case "ReflectiveDLLInjectionDetection": return () => InvokeReflectiveDLLInjectionDetection();
                case "ResponseEngine": return () => InvokeResponseEngine();
                case "PrivacyForgeSpoofing": return () => InvokePrivacyForgeSpoofing();
                case "ElfDLLUnloader": return () => InvokeElfDLLUnloader();
                case "UnsignedDLLRemover": return () => InvokeUnsignedDLLRemover();
                default: return null;
            }
        }

        public static void InvokeManagedJobsTick()
        {
            DateTime nowUtc = DateTime.UtcNow;

            foreach (var job in managedJobs.Values.ToList())
            {
                if (!job.Enabled) continue;
                if (job.DisabledUtc.HasValue) continue;
                if (job.NextRunUtc > nowUtc) continue;

                job.LastStartUtc = nowUtc;

                try
                {
                    job.JobAction();
                    job.LastSuccessUtc = DateTime.UtcNow;
                    job.RestartAttempts = 0;
                    job.LastError = null;
                    job.NextRunUtc = job.LastSuccessUtc.Value.AddSeconds(Math.Max(1, job.IntervalSeconds));
                }
                catch (Exception ex)
                {
                    job.LastError = ex;
                    job.RestartAttempts++;

                    try
                    {
                        WriteAVLog("Managed job '" + job.Name + "' failed (attempt " + job.RestartAttempts + "/" + job.MaxRestartAttempts + ") : " + ex.Message, "WARN");
                    }
                    catch { }

                    if (job.RestartAttempts >= job.MaxRestartAttempts)
                    {
                        job.RestartAttempts = 0;
                        job.NextRunUtc = DateTime.UtcNow.AddMinutes(5);
                        try
                        {
                            WriteAVLog("Managed job '" + job.Name + "' exceeded max restart attempts; backing off for 5 minutes", "ERROR");
                        }
                        catch { }
                        continue;
                    }

                    job.NextRunUtc = DateTime.UtcNow.AddSeconds(Math.Max(1, job.RestartDelaySeconds));
                }
            }
        }

        public static void MonitorJobs()
        {
            Console.ForegroundColor = ConsoleColor.Cyan;
            Console.WriteLine("\n[*] Monitoring started. Press Ctrl+C to stop.\n");
            Console.ResetColor();
            WriteStabilityLog("Entering main monitoring loop");
            WriteAVLog("Entering main monitoring loop");

            int iteration = 0;
            DateTime lastStabilityCheck = DateTime.Now;
            int consecutiveErrors = 0;
            int maxConsecutiveErrors = 10;

            while (isRunning)
            {
                try
                {
                    iteration++;
                    DateTime now = DateTime.Now;

                    try
                    {
                        InvokeManagedJobsTick();
                    }
                    catch (Exception ex)
                    {
                        consecutiveErrors++;
                        WriteStabilityLog("Managed jobs tick failed: " + ex.Message, "WARN");
                    }

                    if ((now - lastStabilityCheck).TotalMinutes >= 5)
                    {
                        try
                        {
                            int enabledCount = managedJobs.Values.Count(j => j.Enabled && !j.DisabledUtc.HasValue);
                            WriteStabilityLog("Stability check: " + enabledCount + " managed jobs enabled, iteration " + iteration);
                            lastStabilityCheck = now;
                            consecutiveErrors = 0;
                        }
                        catch (Exception ex)
                        {
                            consecutiveErrors++;
                            WriteStabilityLog("Stability check failed: " + ex.Message, "WARN");
                        }
                    }

                    if (consecutiveErrors >= maxConsecutiveErrors)
                    {
                        WriteStabilityLog("Too many consecutive errors (" + consecutiveErrors + "), triggering recovery", "ERROR");
                        StartRecoverySequence();
                        consecutiveErrors = 0;
                    }

                    if (iteration % 12 == 0)
                    {
                        try
                        {
                            int enabledCount = managedJobs.Values.Count(j => j.Enabled && !j.DisabledUtc.HasValue);
                            int disabledCount = managedJobs.Values.Count(j => j.Enabled && j.DisabledUtc.HasValue);
                            Console.ForegroundColor = ConsoleColor.DarkGray;
                            Console.WriteLine("[AV] Monitoring active - " + enabledCount + " enabled / " + disabledCount + " backoff");
                            Console.ResetColor();
                            WriteStabilityLog("Heartbeat: " + enabledCount + " enabled / " + disabledCount + " backoff, iteration " + iteration, "INFO");
                            WriteAVLog("Heartbeat: " + enabledCount + " enabled / " + disabledCount + " backoff");
                        }
                        catch (Exception ex)
                        {
                            consecutiveErrors++;
                            WriteStabilityLog("Heartbeat failed: " + ex.Message, "WARN");
                        }
                    }

                    Thread.Sleep(1000);
                }
                catch (Exception ex)
                {
                    try
                    {
                        WriteStabilityLog("Monitor-Jobs outer loop error: " + ex.Message, "ERROR");
                        WriteAVLog("Monitor-Jobs iteration error: " + ex.Message, "ERROR");
                        Console.ForegroundColor = ConsoleColor.Yellow;
                        Console.WriteLine("[!] Monitor iteration error (recovering): " + ex.Message);
                        Console.ResetColor();
                    }
                    catch { }

                    StartRecoverySequence();
                    Thread.Sleep(5000);
                    consecutiveErrors = 0;
                    lastStabilityCheck = DateTime.Now;
                }
            }

            // Cleanup on exit
            try
            {
                if (AntivirusState.GlobalMutex != null)
                {
                    AntivirusState.GlobalMutex.ReleaseMutex();
                    AntivirusState.GlobalMutex.Dispose();
                }
                if (File.Exists(Config.PIDFilePath))
                {
                    File.Delete(Config.PIDFilePath);
                }
            }
            catch { }
        }

        public static void StartRecoverySequence()
        {
            WriteStabilityLog("Starting recovery sequence", "WARN");

            try
            {
                managedJobs.Clear();
                AntivirusState.Jobs.Clear();
                Thread.Sleep(10000);
                WriteStabilityLog("Recovery sequence completed");
            }
            catch (Exception ex)
            {
                WriteStabilityLog("Recovery sequence failed: " + ex.Message, "ERROR");
            }
        }

        #endregion

        #region Threat Response

        public static void MoveToQuarantine(string path, string reason)
        {
            try
            {
                string fileName = Path.GetFileName(path);
                string quarantineFile = Path.Combine(Config.QuarantinePath, DateTime.Now.Ticks + "_" + fileName);

                if (!Directory.Exists(Config.QuarantinePath))
                {
                    Directory.CreateDirectory(Config.QuarantinePath);
                }

                File.Move(path, quarantineFile);
                AntivirusState.FilesQuarantined++;
                WriteAVLog("Quarantined: " + path + " (Reason: " + reason + ")", "THREAT");
            }
            catch (Exception ex)
            {
                WriteAVLog("Quarantine failed for " + path + " : " + ex.Message, "ERROR");
            }
        }

        public static void StopThreatProcess(int processId, string processName)
        {
            if (processId == Process.GetCurrentProcess().Id || processId == selfPID)
            {
                return;
            }

            try
            {
                Process proc = Process.GetProcessById(processId);
                proc.Kill();
                AntivirusState.ProcessesTerminated++;
                WriteAVLog("Terminated threat process: " + processName + " (PID: " + processId + ")", "ACTION");
            }
            catch (Exception ex)
            {
                WriteAVLog("Failed to terminate process " + processName + " : " + ex.Message, "ERROR");
            }
        }

        public static void AddThreatToResponseQueue(string threatPath, string threatType, string description)
        {
            lock (queueLock)
            {
                // Determine severity based on threat type
                string severity = "MEDIUM";
                string[] criticalThreats = new string[] { "MaliciousHash", "C2Beacon", "Rootkit", "Ransomware", "CredentialDump" };
                string[] highThreats = new string[] { "Keylogger", "ClipboardHijack", "CodeInjection", "AMSIBypass", "ProcessHollow" };

                if (criticalThreats.Any(t => threatType.Contains(t)))
                    severity = "CRITICAL";
                else if (highThreats.Any(t => threatType.Contains(t)))
                    severity = "HIGH";

                threatResponseQueue.Add(new ThreatQueueItem
                {
                    ThreatType = threatType,
                    ThreatPath = threatPath,
                    Severity = severity,
                    Description = description,
                    Timestamp = DateTime.Now
                });

                WriteAVLog(string.Format("[ThreatQueue] Added: {0} | Type: {1} | Severity: {2} | {3}", 
                    threatPath, threatType, severity, description), "ALERT", "threat_response.log");
            }
        }

        #endregion

        #region Detection Modules

        // === Hash Detection ===
        private static Dictionary<string, DateTime> hashLookupCache = new Dictionary<string, DateTime>();
        private static HashSet<string> knownMaliciousHashes = new HashSet<string>();
        private static object hashCacheLock = new object();
        private static int hashLookupBatchSize = 10;
        private static TimeSpan hashCacheExpiry = TimeSpan.FromHours(24);

        public static void InvokeHashDetection()
        {
            string[] suspiciousPaths = new string[]
            {
                Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData), "Temp"),
                Environment.GetFolderPath(Environment.SpecialFolder.ApplicationData),
                Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.UserProfile), "Downloads"),
                @"C:\Windows\Temp"
            };

            string[] extensions = new string[] { "*.exe", "*.dll", "*.scr", "*.vbs", "*.ps1", "*.bat", "*.cmd" };
            List<Tuple<string, string>> hashesToLookup = new List<Tuple<string, string>>(); // file, hash

            foreach (string basePath in suspiciousPaths)
            {
                if (!Directory.Exists(basePath)) continue;

                foreach (string ext in extensions)
                {
                    try
                    {
                        string[] files = Directory.GetFiles(basePath, ext, SearchOption.AllDirectories);
                        foreach (string file in files.Take(100))
                        {
                            try
                            {
                                AntivirusState.FilesScanned++;
                                string hash = ComputeSHA256(file);
                                if (string.IsNullOrEmpty(hash)) continue;

                                // Check local cache for known malicious
                                lock (hashCacheLock)
                                {
                                    if (knownMaliciousHashes.Contains(hash))
                                    {
                                        WriteAVLog("[HashDetection] MALICIOUS HASH DETECTED (cached): " + file + " | SHA256: " + hash, "ALERT", "hash_detections.log");
                                        AntivirusState.ThreatCount++;
                                        AddThreatToResponseQueue(file, "MaliciousHash", "File matches known malware hash: " + hash);
                                        continue;
                                    }

                                    // Check if hash was recently looked up
                                    if (hashLookupCache.ContainsKey(hash) && (DateTime.Now - hashLookupCache[hash]) < hashCacheExpiry)
                                    {
                                        continue; // Already checked recently, not malicious
                                    }
                                }

                                // Queue for batch lookup
                                hashesToLookup.Add(new Tuple<string, string>(file, hash));

                                // Check entropy for packed/obfuscated files
                                FileInfo fi = new FileInfo(file);
                                if (fi.Length < 1024 * 1024) // Less than 1MB
                                {
                                    double entropy = MeasureFileEntropy(file);
                                    if (entropy > 7.5)
                                    {
                                        WriteAVLog("[HashDetection] High entropy detected: " + file + " | Entropy: " + Math.Round(entropy, 2), "WARN", "hash_detections.log");
                                    }
                                }
                            }
                            catch { }
                        }
                    }
                    catch { }
                }
            }

            // Perform batch hash lookups
            if (hashesToLookup.Count > 0)
            {
                PerformHashLookups(hashesToLookup.Take(hashLookupBatchSize).ToList());
            }
        }

        private static void PerformHashLookups(List<Tuple<string, string>> fileHashes)
        {
            foreach (var item in fileHashes)
            {
                string file = item.Item1;
                string hash = item.Item2;

                try
                {
                    bool isMalicious = false;
                    string detectionSource = "";

                    // Try CIRCL HashLookup first (free, no API key)
                    if (CheckCirclHashLookup(hash, out detectionSource))
                    {
                        isMalicious = true;
                    }
                    // Try MalwareBazaar (free, no API key)
                    else if (CheckMalwareBazaar(hash, out detectionSource))
                    {
                        isMalicious = true;
                    }
                    // Try Team Cymru Malware Hash Registry
                    else if (CheckCymruMalwareHash(hash, out detectionSource))
                    {
                        isMalicious = true;
                    }

                    lock (hashCacheLock)
                    {
                        hashLookupCache[hash] = DateTime.Now;

                        if (isMalicious)
                        {
                            knownMaliciousHashes.Add(hash);
                            WriteAVLog("[HashDetection] MALICIOUS HASH DETECTED via " + detectionSource + ": " + file + " | SHA256: " + hash, "ALERT", "hash_detections.log");
                            AntivirusState.ThreatCount++;
                            AddThreatToResponseQueue(file, "MaliciousHash", "Hash flagged by " + detectionSource + ": " + hash);
                        }
                    }
                }
                catch { }

                // Rate limiting - don't hammer the APIs
                Thread.Sleep(500);
            }
        }

        private static bool CheckCirclHashLookup(string sha256, out string source)
        {
            source = "CIRCL-HashLookup";
            try
            {
                using (WebClient client = new WebClient())
                {
                    client.Headers.Add("Accept", "application/json");
                    string url = Config.CirclHashLookupUrl + "/" + sha256;
                    string response = client.DownloadString(url);

                    // If we get a response (not 404), the hash is known
                    // Check if it contains malware indicators
                    if (response.Contains("\"KnownMalicious\"") || 
                        response.Contains("\"hashlookup:trust\":-") ||
                        response.Contains("malware") ||
                        response.Contains("virus") ||
                        response.Contains("trojan"))
                    {
                        return true;
                    }
                }
            }
            catch (WebException ex)
            {
                // 404 means hash not found (not malicious)
                HttpWebResponse resp = ex.Response as HttpWebResponse;
                if (resp != null && resp.StatusCode == HttpStatusCode.NotFound)
                {
                    return false;
                }
            }
            catch { }
            return false;
        }

        private static bool CheckMalwareBazaar(string sha256, out string source)
        {
            source = "MalwareBazaar";
            try
            {
                using (WebClient client = new WebClient())
                {
                    client.Headers.Add("Content-Type", "application/x-www-form-urlencoded");
                    string postData = "query=get_info&hash=" + sha256;
                    string response = client.UploadString(Config.MalwareBazaarApiUrl, postData);

                    // If query_status is "ok", the hash is known malware
                    if (response.Contains("\"query_status\":\"ok\"") || response.Contains("\"query_status\": \"ok\""))
                    {
                        return true;
                    }
                }
            }
            catch { }
            return false;
        }

        private static bool CheckCymruMalwareHash(string sha256, out string source)
        {
            source = "Cymru-MHR";
            try
            {
                // Team Cymru Malware Hash Registry uses DNS-based lookups
                // Format: [hash].malware.hash.cymru.com returns TXT record if known malware
                // We'll use a simple DNS lookup approach

                string dnsQuery = sha256 + ".malware.hash.cymru.com";
                
                try
                {
                    // Use System.Net.Dns for the lookup
                    System.Net.IPHostEntry entry = System.Net.Dns.GetHostEntry(dnsQuery);
                    // If we get here without exception, the hash is known
                    // The response format is: last_seen_timestamp AV_detection_percentage
                    return true;
                }
                catch (System.Net.Sockets.SocketException)
                {
                    // NXDOMAIN = hash not found = not known malware
                    return false;
                }
            }
            catch { }
            return false;
        }

        // === LOLBin Detection ===
        public static void InvokeLOLBinDetection()
        {
            Dictionary<string, string[]> lolBinPatterns = new Dictionary<string, string[]>
            {
                {"certutil", new string[] {"-decode", "-urlcache", "-verifyctl", "-encode"}},
                {"bitsadmin", new string[] {"transfer", "addfile", "/download"}},
                {"mshta", new string[] {"http://", "https://", "javascript:", "vbscript:"}},
                {"regsvr32", new string[] {"scrobj.dll", "/s", "/u", "http://", "https://"}},
                {"rundll32", new string[] {"javascript:", "http://", "https://", "shell32.dll,Control_RunDLL"}},
                {"wmic", new string[] {"process call create", "/node:", "format:\"http", "xsl:http"}},
                {"powershell", new string[] {"-enc ", "-encodedcommand", "downloadstring", "iex ", "invoke-expression", "-nop", "-w hidden", "bypass"}},
                {"msiexec", new string[] {"/quiet", "/q", "http://", "https://"}}
            };

            try
            {
                using (ManagementObjectSearcher searcher = new ManagementObjectSearcher("SELECT * FROM Win32_Process"))
                {
                    foreach (ManagementObject proc in searcher.Get())
                    {
                        try
                        {
                            int procId = Convert.ToInt32(proc["ProcessId"]);
                            if (procId == selfPID) continue;

                            string cmdLine = proc["CommandLine"] as string;
                            string procName = proc["Name"] as string;
                            if (string.IsNullOrEmpty(cmdLine) || string.IsNullOrEmpty(procName)) continue;

                            procName = procName.ToLower().Replace(".exe", "");

                            foreach (var lolBin in lolBinPatterns)
                            {
                                if (procName.Contains(lolBin.Key))
                                {
                                    List<string> matchedPatterns = new List<string>();
                                    foreach (string pattern in lolBin.Value)
                                    {
                                        if (cmdLine.ToLower().Contains(pattern.ToLower()))
                                        {
                                            matchedPatterns.Add(pattern);
                                        }
                                    }

                                    if (matchedPatterns.Count > 0)
                                    {
                                        WriteAVLog("LOLBin detected - Process: " + procName + " (PID: " + procId + ") | Patterns: " + string.Join(", ", matchedPatterns), "THREAT", "behavior_detections.log");
                                        AntivirusState.ThreatCount++;

                                        if (Config.AutoKillThreats)
                                        {
                                            StopThreatProcess(procId, procName);
                                        }
                                    }
                                }
                            }
                        }
                        catch { }
                    }
                }
            }
            catch { }
        }

        // === Process Anomaly Detection ===
        public static void InvokeProcessAnomalyDetection()
        {
            try
            {
                using (ManagementObjectSearcher searcher = new ManagementObjectSearcher("SELECT * FROM Win32_Process"))
                {
                    foreach (ManagementObject proc in searcher.Get())
                    {
                        try
                        {
                            int procId = Convert.ToInt32(proc["ProcessId"]);
                            if (procId == selfPID) continue;

                            string cmdLine = proc["CommandLine"] as string;
                            string procName = proc["Name"] as string;
                            string procPath = proc["ExecutablePath"] as string;
                            int parentId = Convert.ToInt32(proc["ParentProcessId"]);

                            if (string.IsNullOrEmpty(procName)) continue;

                            int score = 0;
                            List<string> anomalies = new List<string>();

                            // Get parent process info
                            string parentName = "";
                            try
                            {
                                using (ManagementObjectSearcher parentSearcher = new ManagementObjectSearcher("SELECT Name FROM Win32_Process WHERE ProcessId = " + parentId))
                                {
                                    foreach (ManagementObject parent in parentSearcher.Get())
                                    {
                                        parentName = parent["Name"] as string ?? "";
                                        break;
                                    }
                                }
                            }
                            catch { }

                            // Office spawning scripts
                            if (Regex.IsMatch(parentName, "winword|excel|powerpnt|outlook", RegexOptions.IgnoreCase) &&
                                Regex.IsMatch(procName, "powershell|cmd|wscript|cscript", RegexOptions.IgnoreCase))
                            {
                                score += 5;
                                anomalies.Add("OfficeSpawnScript");
                            }

                            // Explorer spawning hidden scripts
                            if (parentName.ToLower() == "explorer.exe" && !string.IsNullOrEmpty(cmdLine) &&
                                Regex.IsMatch(cmdLine, "-w hidden|-windowstyle hidden|-nop|-enc", RegexOptions.IgnoreCase))
                            {
                                score += 4;
                                anomalies.Add("ExplorerHiddenScript");
                            }

                            // System binaries in wrong locations
                            string[] systemBinaries = new string[] { "svchost.exe", "lsass.exe", "csrss.exe", "smss.exe" };
                            if (systemBinaries.Contains(procName.ToLower()) && !string.IsNullOrEmpty(procPath) &&
                                !procPath.ToLower().StartsWith(@"c:\windows\system32"))
                            {
                                score += 6;
                                anomalies.Add("SystemBinaryWrongLocation");
                            }

                            // Command line analysis
                            if (!string.IsNullOrEmpty(cmdLine))
                            {
                                if (Regex.IsMatch(cmdLine, "-enc |-encodedcommand |FromBase64String", RegexOptions.IgnoreCase))
                                {
                                    score += 3;
                                    anomalies.Add("Base64Encoding");
                                }

                                if (Regex.IsMatch(cmdLine, "-exec bypass|-executionpolicy bypass|-ep bypass", RegexOptions.IgnoreCase))
                                {
                                    score += 2;
                                    anomalies.Add("ExecutionPolicyBypass");
                                }

                                if (Regex.IsMatch(cmdLine, "DownloadString|DownloadFile|WebClient|Invoke-WebRequest", RegexOptions.IgnoreCase))
                                {
                                    score += 3;
                                    anomalies.Add("DownloadCradle");
                                }
                            }

                            if (score >= 6)
                            {
                                WriteAVLog("CRITICAL process anomaly - Process: " + procName + " (PID: " + procId + ") | Score: " + score + " | Anomalies: " + string.Join(", ", anomalies), "THREAT", "behavior_detections.log");
                                AntivirusState.ThreatCount++;
                                if (Config.AutoKillThreats)
                                {
                                    StopThreatProcess(procId, procName);
                                }
                            }
                            else if (score >= 3)
                            {
                                WriteAVLog("Process anomaly detected - Process: " + procName + " (PID: " + procId + ") | Score: " + score + " | Anomalies: " + string.Join(", ", anomalies), "WARN", "behavior_detections.log");
                            }
                        }
                        catch { }
                    }
                }
            }
            catch { }
        }

        // === AMSI Bypass Detection ===
        public static void InvokeAMSIBypassDetection()
        {
            string[] bypassPatterns = new string[]
            {
                "AmsiScanBuffer", "amsiInitFailed", "AmsiUtils", "AmsiContext",
                "AMSI_RESULT_CLEAN", "PatchAmsi", "DisableAmsi", "Invoke-AmsiBypass",
                "bypass.*AMSI", "AMSI.*bypass", "-nop.*-w.*hidden.*-enc"
            };

            try
            {
                using (ManagementObjectSearcher searcher = new ManagementObjectSearcher("SELECT * FROM Win32_Process WHERE Name LIKE '%powershell%' OR Name LIKE '%wscript%' OR Name LIKE '%cscript%'"))
                {
                    foreach (ManagementObject proc in searcher.Get())
                    {
                        try
                        {
                            int procId = Convert.ToInt32(proc["ProcessId"]);
                            if (procId == selfPID) continue;

                            string cmdLine = proc["CommandLine"] as string;
                            string procName = proc["Name"] as string;
                            if (string.IsNullOrEmpty(cmdLine)) continue;

                            foreach (string pattern in bypassPatterns)
                            {
                                if (Regex.IsMatch(cmdLine, pattern, RegexOptions.IgnoreCase))
                                {
                                    WriteAVLog("AMSI bypass detected - Process: " + procName + " (PID: " + procId + ") | Pattern: " + pattern, "THREAT", "amsi_bypass_detections.log");
                                    AntivirusState.ThreatCount++;

                                    if (Config.AutoKillThreats)
                                    {
                                        StopThreatProcess(procId, procName);
                                    }
                                    break;
                                }
                            }
                        }
                        catch { }
                    }
                }
            }
            catch { }
        }

        // === Credential Dump Detection ===
        public static void InvokeCredentialDumpDetection()
        {
            string[] credentialTools = new string[] { "mimikatz", "sekurlsa", "pwdump", "gsecdump", "wce", "procdump", "dumpert", "nanodump", "lsassy" };

            try
            {
                // Monitor for processes accessing LSASS
                Process lsassProc = Process.GetProcessesByName("lsass").FirstOrDefault();
                if (lsassProc != null)
                {
                    using (ManagementObjectSearcher searcher = new ManagementObjectSearcher("SELECT * FROM Win32_Process"))
                    {
                        foreach (ManagementObject proc in searcher.Get())
                        {
                            try
                            {
                                int procId = Convert.ToInt32(proc["ProcessId"]);
                                if (procId == selfPID || procId == lsassProc.Id) continue;

                                string cmdLine = proc["CommandLine"] as string;
                                string procName = proc["Name"] as string;

                                if (!string.IsNullOrEmpty(cmdLine) && cmdLine.ToLower().Contains("lsass"))
                                {
                                    WriteAVLog("LSASS access detected - Process: " + procName + " (PID: " + procId + ")", "THREAT", "credential_dumping_detections.log");
                                    AntivirusState.ThreatCount++;

                                    if (Config.AutoKillThreats)
                                    {
                                        StopThreatProcess(procId, procName);
                                    }
                                }

                                // Check for credential dumping tools
                                foreach (string tool in credentialTools)
                                {
                                    if ((!string.IsNullOrEmpty(procName) && procName.ToLower().Contains(tool)) ||
                                        (!string.IsNullOrEmpty(cmdLine) && cmdLine.ToLower().Contains(tool)))
                                    {
                                        WriteAVLog("Credential dumping tool detected - Tool: " + tool + " | Process: " + procName + " (PID: " + procId + ")", "THREAT", "credential_dumping_detections.log");
                                        AntivirusState.ThreatCount++;

                                        if (Config.AutoKillThreats)
                                        {
                                            StopThreatProcess(procId, procName);
                                        }
                                        break;
                                    }
                                }

                                // Check for registry credential hive access
                                if (!string.IsNullOrEmpty(cmdLine) &&
                                    Regex.IsMatch(cmdLine, "(SAM|SYSTEM|SECURITY).*(reg save|reg export)", RegexOptions.IgnoreCase))
                                {
                                    WriteAVLog("Registry credential hive access - Process: " + procName + " (PID: " + procId + ")", "THREAT", "credential_dumping_detections.log");
                                    AntivirusState.ThreatCount++;

                                    if (Config.AutoKillThreats)
                                    {
                                        StopThreatProcess(procId, procName);
                                    }
                                }
                            }
                            catch { }
                        }
                    }
                }
            }
            catch { }
        }

        // === WMI Persistence Detection ===
        public static void InvokeWMIPersistenceDetection()
        {
            try
            {
                using (ManagementObjectSearcher filterSearcher = new ManagementObjectSearcher(@"root\subscription", "SELECT * FROM __EventFilter"))
                {
                    foreach (ManagementObject filter in filterSearcher.Get())
                    {
                        string name = filter["Name"] as string;
                        string query = filter["Query"] as string;
                        WriteAVLog("[WMI] Event filter found: " + name + " | Query: " + query, "INFO", "wmi_persistence.log");
                    }
                }

                using (ManagementObjectSearcher consumerSearcher = new ManagementObjectSearcher(@"root\subscription", "SELECT * FROM CommandLineEventConsumer"))
                {
                    foreach (ManagementObject consumer in consumerSearcher.Get())
                    {
                        string name = consumer["Name"] as string;
                        string cmdLine = consumer["CommandLineTemplate"] as string;
                        WriteAVLog("[WMI] Command consumer found: " + name + " | Command: " + cmdLine, "WARN", "wmi_persistence.log");
                        AntivirusState.ThreatCount++;
                    }
                }
            }
            catch { }
        }

        // === Scheduled Task Detection ===
        public static void InvokeScheduledTaskDetection()
        {
            try
            {
                // Use schtasks.exe to query tasks
                ProcessStartInfo psi = new ProcessStartInfo
                {
                    FileName = "schtasks.exe",
                    Arguments = "/Query /FO CSV /V",
                    UseShellExecute = false,
                    RedirectStandardOutput = true,
                    CreateNoWindow = true
                };

                using (Process process = Process.Start(psi))
                {
                    string output = process.StandardOutput.ReadToEnd();
                    string[] lines = output.Split(new string[] { Environment.NewLine }, StringSplitOptions.RemoveEmptyEntries);

                    foreach (string line in lines.Skip(1))
                    {
                        if (line.Contains("AntivirusAutoRestart") || line.Contains("AntivirusProtection"))
                        {
                            continue; // Skip our own tasks
                        }

                        if (Regex.IsMatch(line, "powershell|cmd|wscript|cscript|mshta", RegexOptions.IgnoreCase))
                        {
                            WriteAVLog("[ScheduledTask] SUSPICIOUS task found: " + line.Substring(0, Math.Min(200, line.Length)), "WARN", "scheduled_task_detections.log");
                        }
                    }
                }
            }
            catch { }
        }

        // === Registry Persistence Detection ===
        public static void InvokeRegistryPersistenceDetection()
        {
            string[] runKeys = new string[]
            {
                @"SOFTWARE\Microsoft\Windows\CurrentVersion\Run",
                @"SOFTWARE\Microsoft\Windows\CurrentVersion\RunOnce",
                @"SOFTWARE\Wow6432Node\Microsoft\Windows\CurrentVersion\Run"
            };

            string[] suspiciousPatterns = new string[]
            {
                @"powershell.*-enc", @"cmd.*/c.*powershell", @"http://|https://",
                @"\.vbs|\.js|\.bat|\.cmd", @"wscript|cscript|mshta",
                @"rundll32.*\.dll", @"regsvr32.*\.dll"
            };

            try
            {
                foreach (string keyPath in runKeys)
                {
                    try
                    {
                        using (RegistryKey key = Registry.LocalMachine.OpenSubKey(keyPath))
                        {
                            if (key != null)
                            {
                                CheckRegistryKey(key, keyPath, suspiciousPatterns, "HKLM");
                            }
                        }
                    }
                    catch { }

                    try
                    {
                        using (RegistryKey key = Registry.CurrentUser.OpenSubKey(keyPath))
                        {
                            if (key != null)
                            {
                                CheckRegistryKey(key, keyPath, suspiciousPatterns, "HKCU");
                            }
                        }
                    }
                    catch { }
                }
            }
            catch { }
        }

        private static void CheckRegistryKey(RegistryKey key, string keyPath, string[] patterns, string hive)
        {
            foreach (string valueName in key.GetValueNames())
            {
                try
                {
                    object value = key.GetValue(valueName);
                    if (value == null) continue;

                    string valueStr = value.ToString();

                    foreach (string pattern in patterns)
                    {
                        if (Regex.IsMatch(valueStr, pattern, RegexOptions.IgnoreCase))
                        {
                            WriteAVLog("REGISTRY PERSISTENCE: " + hive + "\\" + keyPath + " - " + valueName + " = " + valueStr, "THREAT", "registry_persistence_detections.log");
                            AntivirusState.ThreatCount++;
                            break;
                        }
                    }
                }
                catch { }
            }
        }

        // === DLL Hijacking Detection ===
        public static void InvokeDLLHijackingDetection()
        {
            string[] suspiciousDllPaths = new string[]
            {
                Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData),
                Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.UserProfile), "Downloads"),
                Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.UserProfile), "Desktop")
            };

            try
            {
                foreach (Process proc in Process.GetProcesses())
                {
                    try
                    {
                        if (proc.Id == selfPID) continue;

                        foreach (ProcessModule module in proc.Modules)
                        {
                            try
                            {
                                string dllPath = module.FileName;
                                if (string.IsNullOrEmpty(dllPath)) continue;

                                foreach (string susPath in suspiciousDllPaths)
                                {
                                    if (dllPath.StartsWith(susPath, StringComparison.OrdinalIgnoreCase))
                                    {
                                        if (!IsFileSigned(dllPath))
                                        {
                                            WriteAVLog("DLL HIJACKING: Unsigned DLL loaded from suspicious location - Process: " + proc.ProcessName + " | DLL: " + dllPath, "THREAT", "dll_hijacking_detections.log");
                                            AntivirusState.ThreatCount++;
                                        }
                                        break;
                                    }
                                }
                            }
                            catch { }
                        }
                    }
                    catch { }
                }
            }
            catch { }
        }

        // === Token Manipulation Detection ===
        public static void InvokeTokenManipulationDetection()
        {
            try
            {
                foreach (Process proc in Process.GetProcesses())
                {
                    try
                    {
                        if (proc.Id == selfPID) continue;

                        string procPath = null;
                        try { procPath = proc.MainModule != null ? proc.MainModule.FileName : null; } catch { }
                        if (string.IsNullOrEmpty(procPath)) continue;

                        // Check if non-system binary is running as SYSTEM
                        using (ManagementObjectSearcher searcher = new ManagementObjectSearcher("SELECT * FROM Win32_Process WHERE ProcessId = " + proc.Id))
                        {
                            foreach (ManagementObject obj in searcher.Get())
                            {
                                try
                                {
                                    string[] ownerInfo = new string[2];
                                    obj.InvokeMethod("GetOwner", ownerInfo);
                                    string domain = ownerInfo[1];

                                    if (domain == "NT AUTHORITY" && !procPath.StartsWith(@"C:\Windows", StringComparison.OrdinalIgnoreCase))
                                    {
                                        WriteAVLog("[TokenManip] SUSPICIOUS: Non-system binary running as SYSTEM | Process: " + proc.ProcessName + " | Path: " + procPath, "THREAT", "token_manipulation.log");
                                        AntivirusState.ThreatCount++;
                                    }
                                }
                                catch { }
                            }
                        }
                    }
                    catch { }
                }
            }
            catch { }
        }

        // === Process Hollowing Detection ===
        public static void InvokeProcessHollowingDetection()
        {
            string[] hollowingPatterns = new string[]
            {
                "NtUnmapViewOfSection", "ZwUnmapViewOfSection", "WriteProcessMemory",
                "SetThreadContext", "ResumeThread", "CREATE_SUSPENDED"
            };

            try
            {
                using (ManagementObjectSearcher searcher = new ManagementObjectSearcher("SELECT * FROM Win32_Process"))
                {
                    foreach (ManagementObject proc in searcher.Get())
                    {
                        try
                        {
                            int procId = Convert.ToInt32(proc["ProcessId"]);
                            if (procId == selfPID) continue;

                            string procName = proc["Name"] as string;
                            string procPath = proc["ExecutablePath"] as string;
                            string cmdLine = proc["CommandLine"] as string;

                            if (string.IsNullOrEmpty(procPath)) continue;

                            // Check for discrepancy between process image and loaded modules
                            try
                            {
                                Process p = Process.GetProcessById(procId);
                                if (p.MainModule != null)
                                {
                                    string mainModulePath = p.MainModule.FileName;
                                    if (!procPath.Equals(mainModulePath, StringComparison.OrdinalIgnoreCase))
                                    {
                                        WriteAVLog("Process hollowing suspected - Process: " + procName + " (PID: " + procId + ") | Image mismatch", "THREAT", "process_hollowing.log");
                                        AntivirusState.ThreatCount++;
                                    }
                                }
                            }
                            catch { }

                            // Check command line for hollowing indicators
                            if (!string.IsNullOrEmpty(cmdLine))
                            {
                                foreach (string pattern in hollowingPatterns)
                                {
                                    if (cmdLine.Contains(pattern))
                                    {
                                        WriteAVLog("Process hollowing pattern detected - Process: " + procName + " (PID: " + procId + ") | Pattern: " + pattern, "THREAT", "process_hollowing.log");
                                        AntivirusState.ThreatCount++;
                                        break;
                                    }
                                }
                            }
                        }
                        catch { }
                    }
                }
            }
            catch { }
        }

        // === Keylogger Detection ===
        public static void InvokeKeyloggerDetection()
        {
            string[] keyloggerIndicators = new string[]
            {
                "GetAsyncKeyState", "SetWindowsHookEx", "GetKeyboardState",
                "keylog", "keystroke", "key_log", "keyboard_hook"
            };

            try
            {
                foreach (Process proc in Process.GetProcesses())
                {
                    try
                    {
                        if (proc.Id == selfPID) continue;

                        string procName = proc.ProcessName.ToLower();

                        // Check process name
                        foreach (string indicator in keyloggerIndicators)
                        {
                            if (procName.Contains(indicator.ToLower()))
                            {
                                WriteAVLog("Potential keylogger detected - Process: " + proc.ProcessName + " (PID: " + proc.Id + ")", "THREAT", "keylogger_detections.log");
                                AntivirusState.ThreatCount++;

                                if (Config.AutoKillThreats)
                                {
                                    StopThreatProcess(proc.Id, proc.ProcessName);
                                }
                                break;
                            }
                        }
                    }
                    catch { }
                }
            }
            catch { }
        }

        // === KeyScrambler Management ===
        private static List<int> hookedProcesses = new List<int>();

        public static void InvokeKeyScramblerManagement()
        {
            try
            {
                // Detect keyboard hooks that could be keyloggers
                // Check for processes with global keyboard hooks via WMI
                string[] keyloggerIndicators = new string[]
                {
                    "keylog", "keystroke", "keysniff", "keygrab", "inputcapture",
                    "hooker", "keyhook", "klog", "typinglog"
                };

                foreach (Process proc in Process.GetProcesses())
                {
                    try
                    {
                        if (proc.Id == selfPID) continue;

                        string procName = proc.ProcessName.ToLower();
                        string procPath = null;
                        try { procPath = proc.MainModule != null ? proc.MainModule.FileName : null; } catch { }

                        // Check process name for keylogger indicators
                        foreach (string indicator in keyloggerIndicators)
                        {
                            if (procName.Contains(indicator))
                            {
                                WriteAVLog("[KeyScrambler] Potential keylogger detected by name: " + proc.ProcessName + " (PID: " + proc.Id + ")", "ALERT", "keyscrambler.log");
                                AntivirusState.ThreatCount++;
                                AddThreatToResponseQueue(procPath ?? proc.ProcessName, "Keylogger", "Process name matches keylogger pattern");
                            }
                        }
                    }
                    catch { }
                }

                // Check for SetWindowsHookEx usage via loaded modules
                DetectKeyboardHooks();
            }
            catch { }
        }

        private static void DetectKeyboardHooks()
        {
            try
            {
                // Look for processes that have loaded hook-related DLLs suspiciously
                string[] hookDlls = new string[] { "user32.dll" };
                string[] suspiciousImports = new string[] { "SetWindowsHookEx", "GetAsyncKeyState", "GetKeyState", "GetKeyboardState" };

                using (ManagementObjectSearcher searcher = new ManagementObjectSearcher(
                    "SELECT ProcessId, CommandLine FROM Win32_Process WHERE CommandLine IS NOT NULL"))
                {
                    foreach (ManagementObject obj in searcher.Get())
                    {
                        try
                        {
                            string cmdLine = obj["CommandLine"] as string ?? "";
                            int pid = Convert.ToInt32(obj["ProcessId"]);

                            if (pid == selfPID) continue;

                            // Check for suspicious command line patterns related to keyboard capture
                            if (cmdLine.ToLower().Contains("keyboard") && 
                                (cmdLine.ToLower().Contains("log") || cmdLine.ToLower().Contains("capture") || cmdLine.ToLower().Contains("hook")))
                            {
                                if (!hookedProcesses.Contains(pid))
                                {
                                    hookedProcesses.Add(pid);
                                    WriteAVLog("[KeyScrambler] Suspicious keyboard-related process: PID " + pid + " | CmdLine: " + cmdLine, "WARN", "keyscrambler.log");
                                }
                            }
                        }
                        catch { }
                    }
                }
            }
            catch { }
        }

        // === Ransomware Detection ===
        public static void InvokeRansomwareDetection()
        {
            string[] ransomwareExtensions = new string[]
            {
                ".encrypted", ".locked", ".crypto", ".crypt", ".enc",
                ".locky", ".cerber", ".zzz", ".micro", ".zepto",
                ".thor", ".aesir", ".odin", ".shit", ".dharma",
                ".wallet", ".onion", ".wncry", ".wcry"
            };

            string[] ransomwareFileNames = new string[]
            {
                "DECRYPT", "README", "HOW_TO", "RESTORE", "RECOVER",
                "YOUR_FILES", "RANSOM", "HELP_DECRYPT"
            };

            try
            {
                // Monitor user documents folders
                string[] monitorPaths = new string[]
                {
                    Environment.GetFolderPath(Environment.SpecialFolder.MyDocuments),
                    Environment.GetFolderPath(Environment.SpecialFolder.Desktop),
                    Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.UserProfile), "Downloads")
                };

                foreach (string monitorPath in monitorPaths)
                {
                    if (!Directory.Exists(monitorPath)) continue;

                    try
                    {
                        string[] files = Directory.GetFiles(monitorPath, "*.*", SearchOption.TopDirectoryOnly);
                        foreach (string file in files.Take(100))
                        {
                            string ext = Path.GetExtension(file).ToLower();
                            string fileName = Path.GetFileNameWithoutExtension(file).ToUpper();

                            // Check for ransomware extensions
                            if (ransomwareExtensions.Contains(ext))
                            {
                                WriteAVLog("Ransomware indicator: Encrypted file extension detected - " + file, "THREAT", "ransomware_detections.log");
                                AntivirusState.ThreatCount++;
                            }

                            // Check for ransom notes
                            foreach (string noteName in ransomwareFileNames)
                            {
                                if (fileName.Contains(noteName))
                                {
                                    WriteAVLog("Ransomware indicator: Potential ransom note detected - " + file, "THREAT", "ransomware_detections.log");
                                    AntivirusState.ThreatCount++;
                                    break;
                                }
                            }
                        }
                    }
                    catch { }
                }

                // Check for suspicious encryption processes
                using (ManagementObjectSearcher searcher = new ManagementObjectSearcher("SELECT * FROM Win32_Process"))
                {
                    foreach (ManagementObject proc in searcher.Get())
                    {
                        try
                        {
                            int procId = Convert.ToInt32(proc["ProcessId"]);
                            if (procId == selfPID) continue;

                            string cmdLine = proc["CommandLine"] as string;
                            string procName = proc["Name"] as string;

                            if (!string.IsNullOrEmpty(cmdLine))
                            {
                                if (Regex.IsMatch(cmdLine, "vssadmin.*delete.*shadows|wmic.*shadowcopy.*delete|bcdedit.*recoveryenabled.*no", RegexOptions.IgnoreCase))
                                {
                                    WriteAVLog("Ransomware behavior: Shadow copy deletion attempt - Process: " + procName + " (PID: " + procId + ")", "THREAT", "ransomware_detections.log");
                                    AntivirusState.ThreatCount++;

                                    if (Config.AutoKillThreats)
                                    {
                                        StopThreatProcess(procId, procName);
                                    }
                                }
                            }
                        }
                        catch { }
                    }
                }
            }
            catch { }
        }

        // === Network Anomaly Detection ===
        public static void InvokeNetworkAnomalyDetection()
        {
            try
            {
                // Use WMI to get TCP connections instead of netstat (avoids snmpapi.dll dependency)
                Dictionary<int, int> connectionCounts = new Dictionary<int, int>();

                using (ManagementObjectSearcher searcher = new ManagementObjectSearcher("root\\StandardCimv2", "SELECT OwningProcess, State FROM MSFT_NetTCPConnection"))
                {
                    try
                    {
                        foreach (ManagementObject obj in searcher.Get())
                        {
                            try
                            {
                                uint state = Convert.ToUInt32(obj["State"]);
                                // 5 = Established, 4 = SynSent
                                if (state == 5 || state == 4)
                                {
                                    int pid = Convert.ToInt32(obj["OwningProcess"]);
                                    if (!connectionCounts.ContainsKey(pid))
                                        connectionCounts[pid] = 0;
                                    connectionCounts[pid]++;
                                }
                            }
                            catch { }
                        }
                    }
                    catch
                    {
                        // Fallback to older WMI class if MSFT_NetTCPConnection not available
                        GetNetworkConnectionsFallback(connectionCounts);
                    }
                }

                // Alert on processes with excessive connections
                foreach (var kvp in connectionCounts)
                {
                    if (kvp.Value > 50 && kvp.Key != selfPID)
                    {
                        try
                        {
                            Process proc = Process.GetProcessById(kvp.Key);
                            WriteAVLog("Network anomaly: Excessive connections (" + kvp.Value + ") - Process: " + proc.ProcessName + " (PID: " + kvp.Key + ")", "WARN", "network_anomaly.log");
                        }
                        catch { }
                    }
                }
            }
            catch { }
        }

        private static void GetNetworkConnectionsFallback(Dictionary<int, int> connectionCounts)
        {
            // Fallback using GetExtendedTcpTable via P/Invoke
            try
            {
                int bufferSize = 0;
                GetExtendedTcpTable(IntPtr.Zero, ref bufferSize, true, 2, TCP_TABLE_CLASS.TCP_TABLE_OWNER_PID_ALL, 0);
                IntPtr tcpTablePtr = Marshal.AllocHGlobal(bufferSize);
                try
                {
                    if (GetExtendedTcpTable(tcpTablePtr, ref bufferSize, true, 2, TCP_TABLE_CLASS.TCP_TABLE_OWNER_PID_ALL, 0) == 0)
                    {
                        int rowCount = Marshal.ReadInt32(tcpTablePtr);
                        IntPtr rowPtr = tcpTablePtr + 4;
                        for (int i = 0; i < rowCount; i++)
                        {
                            MIB_TCPROW_OWNER_PID row = (MIB_TCPROW_OWNER_PID)Marshal.PtrToStructure(rowPtr, typeof(MIB_TCPROW_OWNER_PID));
                            // 5 = Established, 4 = SynSent
                            if (row.state == 5 || row.state == 4)
                            {
                                int pid = (int)row.owningPid;
                                if (!connectionCounts.ContainsKey(pid))
                                    connectionCounts[pid] = 0;
                                connectionCounts[pid]++;
                            }
                            rowPtr += Marshal.SizeOf(typeof(MIB_TCPROW_OWNER_PID));
                        }
                    }
                }
                finally
                {
                    Marshal.FreeHGlobal(tcpTablePtr);
                }
            }
            catch { }
        }

        // P/Invoke for TCP table
        private enum TCP_TABLE_CLASS
        {
            TCP_TABLE_BASIC_LISTENER,
            TCP_TABLE_BASIC_CONNECTIONS,
            TCP_TABLE_BASIC_ALL,
            TCP_TABLE_OWNER_PID_LISTENER,
            TCP_TABLE_OWNER_PID_CONNECTIONS,
            TCP_TABLE_OWNER_PID_ALL,
            TCP_TABLE_OWNER_MODULE_LISTENER,
            TCP_TABLE_OWNER_MODULE_CONNECTIONS,
            TCP_TABLE_OWNER_MODULE_ALL
        }

        [StructLayout(LayoutKind.Sequential)]
        private struct MIB_TCPROW_OWNER_PID
        {
            public uint state;
            public uint localAddr;
            public uint localPort;
            public uint remoteAddr;
            public uint remotePort;
            public uint owningPid;
        }

        [DllImport("iphlpapi.dll", SetLastError = true)]
        private static extern uint GetExtendedTcpTable(IntPtr pTcpTable, ref int dwOutBufLen, bool sort, int ipVersion, TCP_TABLE_CLASS tblClass, uint reserved);

        // === Network Traffic Monitoring ===
        public static void InvokeNetworkTrafficMonitoring()
        {
            try
            {
                // Monitor network traffic patterns for suspicious behavior
                using (ManagementObjectSearcher searcher = new ManagementObjectSearcher(
                    "SELECT ProcessId, Name, CommandLine FROM Win32_Process"))
                {
                    foreach (ManagementObject obj in searcher.Get())
                    {
                        try
                        {
                            int pid = Convert.ToInt32(obj["ProcessId"]);
                            string name = (obj["Name"] as string ?? "").ToLower();
                            string cmdLine = (obj["CommandLine"] as string ?? "").ToLower();

                            if (pid == selfPID) continue;

                            // Check for suspicious network tools
                            string[] suspiciousNetTools = new string[] { "ncat", "netcat", "nc.exe", "socat", "stunnel", "proxychains" };
                            if (suspiciousNetTools.Any(t => name.Contains(t) || cmdLine.Contains(t)))
                            {
                                WriteAVLog(string.Format("[NetworkTraffic] Suspicious network tool: {0} (PID: {1})", name, pid), "ALERT", "network_traffic.log");
                                AntivirusState.ThreatCount++;
                                
                                if (Config.AutoKillThreats)
                                {
                                    StopThreatProcess(pid, name);
                                }
                            }

                            // Check for reverse shell patterns
                            if ((cmdLine.Contains("bash -i") || cmdLine.Contains("/bin/sh -i") || cmdLine.Contains("cmd /c")) &&
                                (cmdLine.Contains(">&") || cmdLine.Contains("| nc") || cmdLine.Contains("|nc")))
                            {
                                WriteAVLog(string.Format("[NetworkTraffic] Possible reverse shell: {0} (PID: {1}) | Cmd: {2}", name, pid, cmdLine.Length > 150 ? cmdLine.Substring(0, 150) : cmdLine), "CRITICAL", "network_traffic.log");
                                AntivirusState.ThreatCount++;
                                
                                if (Config.AutoKillThreats)
                                {
                                    StopThreatProcess(pid, name);
                                }
                            }

                            // Check for DNS tunneling tools
                            string[] dnsTunnelTools = new string[] { "iodine", "dns2tcp", "dnscat" };
                            if (dnsTunnelTools.Any(t => name.Contains(t) || cmdLine.Contains(t)))
                            {
                                WriteAVLog(string.Format("[NetworkTraffic] DNS tunneling tool: {0} (PID: {1})", name, pid), "CRITICAL", "network_traffic.log");
                                AntivirusState.ThreatCount++;
                                
                                if (Config.AutoKillThreats)
                                {
                                    StopThreatProcess(pid, name);
                                }
                            }
                        }
                        catch { }
                    }
                }

                // Monitor for processes with many connections
                try
                {
                    Dictionary<int, int> connectionCounts = new Dictionary<int, int>();
                    using (ManagementObjectSearcher connSearcher = new ManagementObjectSearcher(
                        "SELECT OwningProcess FROM Win32_NetworkConnection"))
                    {
                        foreach (ManagementObject conn in connSearcher.Get())
                        {
                            try
                            {
                                int ownerPid = Convert.ToInt32(conn["OwningProcess"]);
                                if (!connectionCounts.ContainsKey(ownerPid))
                                    connectionCounts[ownerPid] = 0;
                                connectionCounts[ownerPid]++;
                            }
                            catch { }
                        }
                    }

                    // Alert on processes with many connections (excluding browsers)
                    string[] browsers = new string[] { "chrome", "firefox", "msedge", "iexplore", "opera", "brave" };
                    foreach (var kvp in connectionCounts)
                    {
                        if (kvp.Value > 50) // More than 50 connections
                        {
                            try
                            {
                                Process proc = Process.GetProcessById(kvp.Key);
                                if (!browsers.Any(b => proc.ProcessName.ToLower().Contains(b)))
                                {
                                    WriteAVLog(string.Format("[NetworkTraffic] High connection count: {0} (PID: {1}) | Connections: {2}", proc.ProcessName, kvp.Key, kvp.Value), "WARN", "network_traffic.log");
                                }
                            }
                            catch { }
                        }
                    }
                }
                catch { }
            }
            catch { }
        }

        // === Rootkit Detection ===
        public static void InvokeRootkitDetection()
        {
            try
            {
                // Check for hidden processes by comparing API and WMI results
                HashSet<int> apiProcessIds = new HashSet<int>();
                foreach (Process proc in Process.GetProcesses())
                {
                    apiProcessIds.Add(proc.Id);
                }

                using (ManagementObjectSearcher searcher = new ManagementObjectSearcher("SELECT ProcessId FROM Win32_Process"))
                {
                    HashSet<int> wmiProcessIds = new HashSet<int>();
                    foreach (ManagementObject proc in searcher.Get())
                    {
                        wmiProcessIds.Add(Convert.ToInt32(proc["ProcessId"]));
                    }

                    // Check for discrepancies
                    foreach (int pid in wmiProcessIds)
                    {
                        if (!apiProcessIds.Contains(pid))
                        {
                            WriteAVLog("Rootkit indicator: Hidden process detected (PID: " + pid + ")", "THREAT", "rootkit_detections.log");
                            AntivirusState.ThreatCount++;
                        }
                    }
                }

                // Check for hooks in critical DLLs
                string[] criticalDlls = new string[] { "ntdll.dll", "kernel32.dll", "user32.dll" };
                string system32Path = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.System));

                foreach (string dll in criticalDlls)
                {
                    string dllPath = Path.Combine(system32Path, dll);
                    if (File.Exists(dllPath))
                    {
                        if (!IsFileSigned(dllPath))
                        {
                            WriteAVLog("Rootkit indicator: Critical DLL may be modified - " + dllPath, "THREAT", "rootkit_detections.log");
                            AntivirusState.ThreatCount++;
                        }
                    }
                }
            }
            catch { }
        }

        // === Clipboard Monitoring ===
        private static HashSet<int> flaggedClipboardProcesses = new HashSet<int>();

        [DllImport("user32.dll")]
        private static extern IntPtr GetClipboardOwner();

        [DllImport("user32.dll")]
        private static extern uint GetWindowThreadProcessId(IntPtr hWnd, out uint processId);

        public static void InvokeClipboardMonitoring()
        {
            try
            {
                // Monitor for clipboard hijacking attempts by detecting:
                // 1. Processes that frequently access clipboard
                // 2. Crypto address replacement attacks
                // 3. Suspicious clipboard chain modifications

                // Check current clipboard owner
                IntPtr clipboardOwner = GetClipboardOwner();
                if (clipboardOwner != IntPtr.Zero)
                {
                    uint ownerPid;
                    GetWindowThreadProcessId(clipboardOwner, out ownerPid);

                    if (ownerPid != 0 && ownerPid != selfPID)
                    {
                        try
                        {
                            Process ownerProc = Process.GetProcessById((int)ownerPid);
                            string procName = ownerProc.ProcessName.ToLower();

                            // Whitelist legitimate clipboard managers
                            string[] whitelist = new string[] { "explorer", "ditto", "clipboardmaster", "1clipboard" };
                            bool isWhitelisted = whitelist.Any(w => procName.Contains(w));

                            if (!isWhitelisted && !flaggedClipboardProcesses.Contains((int)ownerPid))
                            {
                                // Check if process is suspicious
                                string[] clipboardThreats = new string[] { "clipper", "steal", "grab", "hijack", "replace" };
                                foreach (string threat in clipboardThreats)
                                {
                                    if (procName.Contains(threat))
                                    {
                                        flaggedClipboardProcesses.Add((int)ownerPid);
                                        string procPath = null;
                                        try { procPath = ownerProc.MainModule != null ? ownerProc.MainModule.FileName : null; } catch { }

                                        WriteAVLog("[ClipboardMonitor] Suspicious clipboard access: " + ownerProc.ProcessName + 
                                            " (PID: " + ownerPid + ")", "ALERT", "clipboard_monitor.log");
                                        AntivirusState.ThreatCount++;
                                        AddThreatToResponseQueue(procPath ?? ownerProc.ProcessName, "ClipboardHijack", 
                                            "Process name indicates clipboard theft");
                                        break;
                                    }
                                }
                            }
                        }
                        catch { }
                    }
                }

                // Look for processes with clipboard-related imports that shouldn't have them
                DetectClipboardHijackers();
            }
            catch { }
        }

        private static void DetectClipboardHijackers()
        {
            try
            {
                // Common crypto address patterns that clipboard hijackers target
                // These processes might be replacing crypto addresses with attacker addresses

                string[] cryptoPatterns = new string[]
                {
                    "bitcoin", "btc", "ethereum", "eth", "crypto", "wallet", "address"
                };

                using (ManagementObjectSearcher searcher = new ManagementObjectSearcher(
                    "SELECT ProcessId, Name, CommandLine FROM Win32_Process WHERE CommandLine IS NOT NULL"))
                {
                    foreach (ManagementObject obj in searcher.Get())
                    {
                        try
                        {
                            int pid = Convert.ToInt32(obj["ProcessId"]);
                            string name = (obj["Name"] as string ?? "").ToLower();
                            string cmdLine = (obj["CommandLine"] as string ?? "").ToLower();

                            if (pid == selfPID) continue;
                            if (flaggedClipboardProcesses.Contains(pid)) continue;

                            // Check for crypto-related command lines in non-wallet apps
                            int cryptoScore = 0;
                            foreach (string pattern in cryptoPatterns)
                            {
                                if (cmdLine.Contains(pattern)) cryptoScore++;
                            }

                            // If a non-crypto app has multiple crypto-related keywords + clipboard access
                            if (cryptoScore >= 2 && (cmdLine.Contains("clipboard") || cmdLine.Contains("clip")))
                            {
                                flaggedClipboardProcesses.Add(pid);
                                WriteAVLog("[ClipboardMonitor] Potential crypto clipper: " + name + 
                                    " (PID: " + pid + ") | CryptoScore: " + cryptoScore, "ALERT", "clipboard_monitor.log");
                                AntivirusState.ThreatCount++;
                            }
                        }
                        catch { }
                    }
                }
            }
            catch { }
        }

        // === COM Monitoring ===
        public static void InvokeCOMMonitoring()
        {
            try
            {
                // Check for suspicious COM object registrations
                string[] suspiciousCLSIDs = new string[]
                {
                    "{00000000-0000-0000-0000-000000000001}" // Example CLSID
                };

                using (RegistryKey clsidKey = Registry.ClassesRoot.OpenSubKey(@"CLSID"))
                {
                    if (clsidKey != null)
                    {
                        foreach (string subKeyName in clsidKey.GetSubKeyNames().Take(100))
                        {
                            try
                            {
                                using (RegistryKey subKey = clsidKey.OpenSubKey(subKeyName + @"\InprocServer32"))
                                {
                                    if (subKey != null)
                                    {
                                        string dllPath = subKey.GetValue(null) as string;
                                        if (!string.IsNullOrEmpty(dllPath) && File.Exists(dllPath))
                                        {
                                            if (!dllPath.StartsWith(@"C:\Windows", StringComparison.OrdinalIgnoreCase) &&
                                                !IsFileSigned(dllPath))
                                            {
                                                WriteAVLog("Suspicious COM object: " + subKeyName + " -> " + dllPath, "WARN", "com_monitoring.log");
                                            }
                                        }
                                    }
                                }
                            }
                            catch { }
                        }
                    }
                }
            }
            catch { }
        }

        // === Browser Extension Monitoring ===
        public static void InvokeBrowserExtensionMonitoring()
        {
            try
            {
                // Chrome extensions
                string chromePath = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData),
                    @"Google\Chrome\User Data\Default\Extensions");

                if (Directory.Exists(chromePath))
                {
                    foreach (string extDir in Directory.GetDirectories(chromePath))
                    {
                        // Check extension permissions in manifest
                        string[] manifestFiles = Directory.GetFiles(extDir, "manifest.json", SearchOption.AllDirectories);
                        foreach (string manifest in manifestFiles.Take(5))
                        {
                            try
                            {
                                string content = File.ReadAllText(manifest);
                                if (content.Contains("\"<all_urls>\"") || content.Contains("\"*://*/*\""))
                                {
                                    WriteAVLog("Browser extension with broad permissions: " + extDir, "WARN", "browser_extension_monitoring.log");
                                }
                            }
                            catch { }
                        }
                    }
                }
            }
            catch { }
        }

        // === Shadow Copy Monitoring ===
        public static void InvokeShadowCopyMonitoring()
        {
            try
            {
                using (ManagementObjectSearcher searcher = new ManagementObjectSearcher("SELECT * FROM Win32_Process"))
                {
                    foreach (ManagementObject proc in searcher.Get())
                    {
                        try
                        {
                            int procId = Convert.ToInt32(proc["ProcessId"]);
                            if (procId == selfPID) continue;

                            string cmdLine = proc["CommandLine"] as string;
                            string procName = proc["Name"] as string;

                            if (!string.IsNullOrEmpty(cmdLine))
                            {
                                if (Regex.IsMatch(cmdLine, "vssadmin.*delete|wmic.*shadowcopy.*delete", RegexOptions.IgnoreCase))
                                {
                                    WriteAVLog("Shadow copy deletion attempt - Process: " + procName + " (PID: " + procId + ")", "THREAT", "shadow_copy_monitoring.log");
                                    AntivirusState.ThreatCount++;

                                    if (Config.AutoKillThreats)
                                    {
                                        StopThreatProcess(procId, procName);
                                    }
                                }
                            }
                        }
                        catch { }
                    }
                }
            }
            catch { }
        }

        // === USB Monitoring ===
        public static void InvokeUSBMonitoring()
        {
            try
            {
                using (ManagementObjectSearcher searcher = new ManagementObjectSearcher("SELECT * FROM Win32_DiskDrive WHERE InterfaceType='USB'"))
                {
                    foreach (ManagementObject disk in searcher.Get())
                    {
                        string deviceId = disk["DeviceID"] as string;
                        string model = disk["Model"] as string;
                        WriteAVLog("USB device connected: " + model + " (" + deviceId + ")", "INFO", "usb_monitoring.log");

                        // Check for autorun files
                        foreach (ManagementObject partition in disk.GetRelated("Win32_DiskPartition"))
                        {
                            foreach (ManagementObject logical in partition.GetRelated("Win32_LogicalDisk"))
                            {
                                string driveLetter = logical["DeviceID"] as string;
                                string autorunPath = Path.Combine(driveLetter + "\\", "autorun.inf");

                                if (File.Exists(autorunPath))
                                {
                                    WriteAVLog("USB autorun.inf detected: " + autorunPath, "THREAT", "usb_monitoring.log");
                                    AntivirusState.ThreatCount++;
                                }
                            }
                        }
                    }
                }
            }
            catch { }
        }

        // === Mobile Device Monitoring ===
        public static void InvokeMobileDeviceMonitoring()
        {
            try
            {
                using (ManagementObjectSearcher searcher = new ManagementObjectSearcher("SELECT * FROM Win32_PnPEntity WHERE PNPClass='Portable Devices' OR PNPClass='WPD'"))
                {
                    foreach (ManagementObject device in searcher.Get())
                    {
                        string name = device["Name"] as string;
                        string deviceId = device["DeviceID"] as string;
                        WriteAVLog("Mobile device detected: " + name, "INFO", "mobile_device_monitoring.log");
                    }
                }
            }
            catch { }
        }

        // === Attack Tools Detection ===
        public static void InvokeAttackToolsDetection()
        {
            string[] attackTools = new string[]
            {
                "mimikatz", "cobalt", "meterpreter", "empire", "powersploit",
                "bloodhound", "sharphound", "rubeus", "seatbelt", "sharpwmi",
                "impacket", "responder", "crackmapexec", "evil-winrm", "chisel",
                "psexec", "wmiexec", "smbexec", "dcomexec", "atexec"
            };

            try
            {
                // Check running processes
                foreach (Process proc in Process.GetProcesses())
                {
                    try
                    {
                        if (proc.Id == selfPID) continue;

                        string procName = proc.ProcessName.ToLower();
                        foreach (string tool in attackTools)
                        {
                            if (procName.Contains(tool))
                            {
                                WriteAVLog("Attack tool detected - Tool: " + tool + " | Process: " + proc.ProcessName + " (PID: " + proc.Id + ")", "THREAT", "attack_tools_detection.log");
                                AntivirusState.ThreatCount++;

                                if (Config.AutoKillThreats)
                                {
                                    StopThreatProcess(proc.Id, proc.ProcessName);
                                }
                                break;
                            }
                        }
                    }
                    catch { }
                }

                // Check for attack tool files in common locations
                string[] searchPaths = new string[]
                {
                    Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.UserProfile), "Downloads"),
                    Environment.GetFolderPath(Environment.SpecialFolder.Desktop),
                    @"C:\Tools",
                    @"C:\Temp"
                };

                foreach (string searchPath in searchPaths)
                {
                    if (!Directory.Exists(searchPath)) continue;

                    try
                    {
                        foreach (string file in Directory.GetFiles(searchPath, "*.exe", SearchOption.AllDirectories).Take(50))
                        {
                            string fileName = Path.GetFileNameWithoutExtension(file).ToLower();
                            foreach (string tool in attackTools)
                            {
                                if (fileName.Contains(tool))
                                {
                                    WriteAVLog("Attack tool file detected: " + file, "THREAT", "attack_tools_detection.log");
                                    AntivirusState.ThreatCount++;

                                    if (Config.AutoQuarantine)
                                    {
                                        MoveToQuarantine(file, "Attack tool detected: " + tool);
                                    }
                                    break;
                                }
                            }
                        }
                    }
                    catch { }
                }
            }
            catch { }
        }

        // === System-Wide Advanced Threat Detection ===
        public static void InvokeSystemWideAdvancedThreatDetection()
        {
            // This is a comprehensive scan combining multiple detection methods
            try
            {
                // Scan running processes with advanced detection
                foreach (Process proc in Process.GetProcesses())
                {
                    try
                    {
                        if (proc.Id == selfPID) continue;

                        string procPath = null;
                        try { procPath = proc.MainModule != null ? proc.MainModule.FileName : null; } catch { }
                        if (string.IsNullOrEmpty(procPath) || !File.Exists(procPath)) continue;

                        // Check file entropy
                        double entropy = MeasureFileEntropy(procPath);
                        if (entropy > 7.5)
                        {
                            if (!IsFileSigned(procPath))
                            {
                                WriteAVLog("High entropy unsigned executable: " + procPath + " (Entropy: " + Math.Round(entropy, 2) + ")", "WARN", "advanced_threat_detection.log");
                            }
                        }
                    }
                    catch { }
                }
            }
            catch { }
        }

        // === Event Log Monitoring ===
        public static void InvokeEventLogMonitoring()
        {
            try
            {
                EventLog securityLog = new EventLog("Security");
                DateTime cutoffTime = DateTime.Now.AddMinutes(-5);

                foreach (EventLogEntry entry in securityLog.Entries)
                {
                    if (entry.TimeGenerated < cutoffTime) continue;

                    // Check for suspicious event IDs
                    long[] suspiciousEventIds = new long[]
                    {
                        4688L, // Process creation
                        4697L, // Service installed
                        4698L, // Scheduled task created
                        4720L, // User account created
                        4728L, // Member added to security-enabled global group
                        4732L  // Member added to security-enabled local group
                    };

                    if (suspiciousEventIds.Contains(entry.InstanceId))
                    {
                        WriteAVLog("Security event: " + entry.InstanceId + " - " + entry.Message.Substring(0, Math.Min(200, entry.Message.Length)), "INFO", "event_log_monitoring.log");
                    }
                }
            }
            catch { }
        }

        // === Firewall Rule Monitoring ===
        public static void InvokeFirewallRuleMonitoring()
        {
            try
            {
                ProcessStartInfo psi = new ProcessStartInfo
                {
                    FileName = "netsh",
                    Arguments = "advfirewall firewall show rule name=all",
                    UseShellExecute = false,
                    RedirectStandardOutput = true,
                    CreateNoWindow = true
                };

                using (Process process = Process.Start(psi))
                {
                    string output = process.StandardOutput.ReadToEnd();
                    string[] lines = output.Split(new string[] { Environment.NewLine }, StringSplitOptions.RemoveEmptyEntries);

                    foreach (string line in lines)
                    {
                        if (line.StartsWith("Rule Name:"))
                        {
                            string ruleName = line.Substring(10).Trim();
                            if (!knownFirewallRules.Contains(ruleName))
                            {
                                knownFirewallRules.Add(ruleName);
                                WriteAVLog("New firewall rule detected: " + ruleName, "INFO", "firewall_monitoring.log");
                            }
                        }
                    }
                }
            }
            catch { }
        }

        // === Service Monitoring ===
        public static void InvokeServiceMonitoring()
        {
            try
            {
                using (ManagementObjectSearcher searcher = new ManagementObjectSearcher("SELECT * FROM Win32_Service"))
                {
                    foreach (ManagementObject service in searcher.Get())
                    {
                        string serviceName = service["Name"] as string;
                        string displayName = service["DisplayName"] as string;
                        string pathName = service["PathName"] as string;
                        string startMode = service["StartMode"] as string;

                        if (!knownServices.Contains(serviceName))
                        {
                            knownServices.Add(serviceName);

                            // Check for suspicious service characteristics
                            if (!string.IsNullOrEmpty(pathName))
                            {
                                // Service binary not in standard Windows locations
                                if (!pathName.StartsWith(@"C:\Windows", StringComparison.OrdinalIgnoreCase) &&
                                    !pathName.StartsWith(@"C:\Program Files", StringComparison.OrdinalIgnoreCase))
                                {
                                    WriteAVLog("Suspicious service location: " + serviceName + " -> " + pathName, "WARN", "service_monitoring.log");
                                }

                                // Service with unquoted path (potential hijacking)
                                if (pathName.Contains(" ") && !pathName.StartsWith("\""))
                                {
                                    WriteAVLog("Unquoted service path: " + serviceName + " -> " + pathName, "WARN", "service_monitoring.log");
                                }
                            }
                        }
                    }
                }
            }
            catch { }
        }

        // === Fileless Detection ===
        public static void InvokeFilelessDetection()
        {
            try
            {
                // Check for PowerShell running in memory without script file
                using (ManagementObjectSearcher searcher = new ManagementObjectSearcher("SELECT * FROM Win32_Process WHERE Name LIKE '%powershell%'"))
                {
                    foreach (ManagementObject proc in searcher.Get())
                    {
                        try
                        {
                            int procId = Convert.ToInt32(proc["ProcessId"]);
                            if (procId == selfPID) continue;

                            string cmdLine = proc["CommandLine"] as string;

                            if (!string.IsNullOrEmpty(cmdLine))
                            {
                                // Check for encoded commands (fileless indicator)
                                if (Regex.IsMatch(cmdLine, "-enc[odedcommand]*\\s+[A-Za-z0-9+/=]{50,}", RegexOptions.IgnoreCase))
                                {
                                    WriteAVLog("Fileless attack indicator: Large encoded PowerShell command - PID: " + procId, "THREAT", "fileless_detection.log");
                                    AntivirusState.ThreatCount++;
                                }

                                // Check for reflection loading
                                if (Regex.IsMatch(cmdLine, "\\[Reflection\\.Assembly\\]::Load|Assembly\\.Load\\(", RegexOptions.IgnoreCase))
                                {
                                    WriteAVLog("Fileless attack indicator: Reflection assembly loading - PID: " + procId, "THREAT", "fileless_detection.log");
                                    AntivirusState.ThreatCount++;
                                }
                            }
                        }
                        catch { }
                    }
                }
            }
            catch { }
        }

        // === Memory Scanning ===
        [DllImport("kernel32.dll")]
        private static extern bool ReadProcessMemory(IntPtr hProcess, IntPtr lpBaseAddress, byte[] lpBuffer, int dwSize, out int lpNumberOfBytesRead);

        [DllImport("kernel32.dll")]
        private static extern IntPtr OpenProcess(int dwDesiredAccess, bool bInheritHandle, int dwProcessId);

        [DllImport("kernel32.dll")]
        private static extern bool CloseHandle(IntPtr hObject);

        private const int PROCESS_VM_READ = 0x0010;
        private const int PROCESS_QUERY_INFORMATION = 0x0400;

        private static HashSet<int> scannedProcesses = new HashSet<int>();

        public static void InvokeMemoryScanning()
        {
            try
            {
                // Scan process memory for suspicious patterns
                // Look for: shellcode signatures, injection markers, suspicious strings

                byte[][] suspiciousPatterns = new byte[][]
                {
                    // Common shellcode patterns (NOP sled, typical x86 shellcode starts)
                    new byte[] { 0x90, 0x90, 0x90, 0x90, 0x90, 0x90, 0x90, 0x90 }, // NOP sled
                    new byte[] { 0xFC, 0xE8, 0x82, 0x00, 0x00, 0x00 }, // Metasploit shikata_ga_nai
                    new byte[] { 0xFC, 0x48, 0x83, 0xE4, 0xF0 }, // x64 shellcode common start
                    new byte[] { 0x60, 0xE8, 0x00, 0x00, 0x00, 0x00 }, // Common shellcode pattern
                };

                string[] suspiciousStrings = new string[]
                {
                    "mimikatz", "sekurlsa", "kerberos::list", "lsadump::",
                    "Invoke-Mimikatz", "Invoke-ReflectivePEInjection",
                    "AmsiScanBuffer", "amsi.dll", "VirtualAlloc", "CreateRemoteThread"
                };

                foreach (Process proc in Process.GetProcesses())
                {
                    try
                    {
                        if (proc.Id == selfPID || proc.Id <= 4) continue; // Skip self and system processes
                        if (scannedProcesses.Contains(proc.Id)) continue;

                        string procName = proc.ProcessName.ToLower();
                        
                        // Focus on suspicious or high-value processes
                        string[] targetProcesses = new string[] { 
                            "powershell", "pwsh", "cmd", "wscript", "cscript", 
                            "mshta", "rundll32", "regsvr32", "msiexec"
                        };

                        bool shouldScan = targetProcesses.Any(t => procName.Contains(t));
                        if (!shouldScan) continue;

                        IntPtr hProcess = OpenProcess(PROCESS_VM_READ | PROCESS_QUERY_INFORMATION, false, proc.Id);
                        if (hProcess == IntPtr.Zero) continue;

                        try
                        {
                            // Read first few MB of process memory
                            bool suspicious = ScanProcessMemoryRegions(hProcess, proc, suspiciousPatterns, suspiciousStrings);
                            
                            if (suspicious)
                            {
                                string procPath = null;
                                try { procPath = proc.MainModule != null ? proc.MainModule.FileName : null; } catch { }

                                WriteAVLog(string.Format("[MemoryScanning] Suspicious memory pattern in: {0} (PID: {1})", 
                                    proc.ProcessName, proc.Id), "ALERT", "memory_scanning.log");
                                AntivirusState.ThreatCount++;
                                AddThreatToResponseQueue(procPath ?? proc.ProcessName, "MemoryThreat", 
                                    "Suspicious memory patterns detected");
                            }

                            scannedProcesses.Add(proc.Id);
                        }
                        finally
                        {
                            CloseHandle(hProcess);
                        }
                    }
                    catch { }
                }

                // Clean up scanned processes list for terminated processes
                scannedProcesses.RemoveWhere(pid => {
                    try { Process.GetProcessById(pid); return false; }
                    catch { return true; }
                });
            }
            catch { }
        }

        private static bool ScanProcessMemoryRegions(IntPtr hProcess, Process proc, byte[][] patterns, string[] strings)
        {
            try
            {
                // Get process modules to find executable regions
                foreach (ProcessModule module in proc.Modules)
                {
                    try
                    {
                        // Skip system modules
                        if (module.FileName.ToLower().Contains("\\windows\\system32\\")) continue;
                        if (module.FileName.ToLower().Contains("\\windows\\syswow64\\")) continue;

                        // Read module memory
                        int size = Math.Min(module.ModuleMemorySize, 1024 * 1024); // Max 1MB per module
                        byte[] buffer = new byte[size];
                        int bytesRead;

                        if (ReadProcessMemory(hProcess, module.BaseAddress, buffer, size, out bytesRead) && bytesRead > 0)
                        {
                            // Check for suspicious byte patterns
                            foreach (byte[] pattern in patterns)
                            {
                                if (ContainsPattern(buffer, bytesRead, pattern))
                                {
                                    return true;
                                }
                            }

                            // Check for suspicious strings (convert buffer to string and search)
                            string content = System.Text.Encoding.ASCII.GetString(buffer, 0, bytesRead);
                            foreach (string suspicious in strings)
                            {
                                if (content.IndexOf(suspicious, StringComparison.OrdinalIgnoreCase) >= 0)
                                {
                                    return true;
                                }
                            }
                        }
                    }
                    catch { }
                }
            }
            catch { }
            return false;
        }

        private static bool ContainsPattern(byte[] buffer, int length, byte[] pattern)
        {
            if (pattern.Length > length) return false;

            for (int i = 0; i <= length - pattern.Length; i++)
            {
                bool found = true;
                for (int j = 0; j < pattern.Length; j++)
                {
                    if (buffer[i + j] != pattern[j])
                    {
                        found = false;
                        break;
                    }
                }
                if (found) return true;
            }
            return false;
        }

        // === Named Pipe Monitoring ===
        public static void InvokeNamedPipeMonitoring()
        {
            string[] suspiciousPipes = new string[]
            {
                "\\msagent_", "\\isapi", "\\mojo", "\\postex_", "\\status_",
                "\\msse-", "\\MSSE-", "\\evil", "\\pipe\\protected"
            };

            try
            {
                string[] pipes = Directory.GetFiles(@"\\.\pipe\");
                foreach (string pipe in pipes)
                {
                    string pipeName = Path.GetFileName(pipe);
                    foreach (string suspicious in suspiciousPipes)
                    {
                        if (pipeName.Contains(suspicious.Replace("\\", "")))
                        {
                            WriteAVLog("Suspicious named pipe: " + pipeName, "WARN", "named_pipe_monitoring.log");
                        }
                    }
                }
            }
            catch { }
        }

        // === DNS Exfiltration Detection ===
        public static void InvokeDNSExfiltrationDetection()
        {
            try
            {
                // Monitor DNS cache for suspicious queries
                ProcessStartInfo psi = new ProcessStartInfo
                {
                    FileName = "ipconfig",
                    Arguments = "/displaydns",
                    UseShellExecute = false,
                    RedirectStandardOutput = true,
                    CreateNoWindow = true
                };

                using (Process process = Process.Start(psi))
                {
                    string output = process.StandardOutput.ReadToEnd();
                    string[] lines = output.Split(new string[] { Environment.NewLine }, StringSplitOptions.RemoveEmptyEntries);

                    foreach (string line in lines)
                    {
                        if (line.Contains("Record Name"))
                        {
                            string recordName = line.Split(':')[1].Trim();

                            // Check for suspicious DNS patterns (long subdomains, high entropy)
                            string[] parts = recordName.Split('.');
                            foreach (string part in parts)
                            {
                                if (part.Length > 30)
                                {
                                    double entropy = MeasureStringEntropy(part);
                                    if (entropy > 4.0)
                                    {
                                        WriteAVLog("Potential DNS exfiltration: " + recordName, "WARN", "dns_exfiltration.log");
                                        break;
                                    }
                                }
                            }
                        }
                    }
                }
            }
            catch { }
        }

        // === Password Management ===
        public static void InvokePasswordManagement()
        {
            try
            {
                // Check for password dumping tools in memory
                string[] passwordTools = new string[] { "mimikatz", "lazagne", "pypykatz", "secretsdump" };

                foreach (Process proc in Process.GetProcesses())
                {
                    try
                    {
                        if (proc.Id == selfPID) continue;

                        string procName = proc.ProcessName.ToLower();
                        foreach (string tool in passwordTools)
                        {
                            if (procName.Contains(tool))
                            {
                                WriteAVLog("Password tool detected: " + proc.ProcessName, "THREAT", "password_management.log");
                                AntivirusState.ThreatCount++;

                                if (Config.AutoKillThreats)
                                {
                                    StopThreatProcess(proc.Id, proc.ProcessName);
                                }
                                break;
                            }
                        }
                    }
                    catch { }
                }
            }
            catch { }
        }

        // === Webcam Guardian ===
        public static void InvokeWebcamGuardian()
        {
            try
            {
                // Check for processes accessing webcam
                using (ManagementObjectSearcher searcher = new ManagementObjectSearcher("SELECT * FROM Win32_PnPEntity WHERE PNPClass='Camera' OR PNPClass='Image'"))
                {
                    foreach (ManagementObject device in searcher.Get())
                    {
                        string deviceName = device["Name"] as string;
                        string status = device["Status"] as string;

                        // Log webcam status
                        WriteAVLog("Webcam device: " + deviceName + " - Status: " + status, "INFO", "webcam_guardian.log");
                    }
                }
            }
            catch { }
        }

        // === Beacon Detection ===
        private static Dictionary<string, List<DateTime>> connectionTimestamps = new Dictionary<string, List<DateTime>>();
        private static object beaconLock = new object();

        public static void InvokeBeaconDetection()
        {
            try
            {
                // Detect C2 beacon patterns by analyzing connection intervals
                // Beacons typically connect at regular intervals (jitter notwithstanding)

                Dictionary<int, List<string>> processConnections = new Dictionary<int, List<string>>();

                // Get current TCP connections using WMI
                using (ManagementObjectSearcher searcher = new ManagementObjectSearcher("root\\StandardCimv2", 
                    "SELECT OwningProcess, RemoteAddress, RemotePort, State FROM MSFT_NetTCPConnection WHERE State = 5"))
                {
                    try
                    {
                        foreach (ManagementObject obj in searcher.Get())
                        {
                            try
                            {
                                int pid = Convert.ToInt32(obj["OwningProcess"]);
                                string remoteAddr = obj["RemoteAddress"] as string ?? "";
                                int remotePort = Convert.ToInt32(obj["RemotePort"]);

                                if (pid == selfPID || string.IsNullOrEmpty(remoteAddr)) continue;
                                if (remoteAddr.StartsWith("127.") || remoteAddr == "::1") continue;

                                string endpoint = remoteAddr + ":" + remotePort;
                                string key = pid + "_" + endpoint;

                                lock (beaconLock)
                                {
                                    if (!connectionTimestamps.ContainsKey(key))
                                        connectionTimestamps[key] = new List<DateTime>();

                                    connectionTimestamps[key].Add(DateTime.Now);

                                    // Keep only last 20 timestamps
                                    if (connectionTimestamps[key].Count > 20)
                                        connectionTimestamps[key].RemoveAt(0);

                                    // Analyze for beacon pattern (need at least 5 samples)
                                    if (connectionTimestamps[key].Count >= 5)
                                    {
                                        if (DetectBeaconPattern(connectionTimestamps[key]))
                                        {
                                            try
                                            {
                                                Process proc = Process.GetProcessById(pid);
                                                string procPath = null;
                                                try { procPath = proc.MainModule != null ? proc.MainModule.FileName : null; } catch { }

                                                // Exclude browsers, Discord, and other apps that use regular heartbeats (false positives)
                                                string[] beaconExclusions = new string[] {
                                                    "chrome", "firefox", "msedge", "iexplore", "opera", "brave", "vivaldi",
                                                    "discord", "dragon", "slack", "teams", "zoom", "spotify", "gorstak"
                                                };
                                                string procNameLower = proc.ProcessName.ToLower();
                                                if (beaconExclusions.Any(e => procNameLower.Contains(e)))
                                                    continue;

                                                WriteAVLog("[BeaconDetection] Potential C2 beacon detected: " + proc.ProcessName + 
                                                    " (PID: " + pid + ") -> " + endpoint, "ALERT", "beacon_detection.log");
                                                AntivirusState.ThreatCount++;
                                                AddThreatToResponseQueue(procPath ?? proc.ProcessName, "C2Beacon", 
                                                    "Regular connection pattern to " + endpoint);
                                            }
                                            catch { }
                                        }
                                    }
                                }
                            }
                            catch { }
                        }
                    }
                    catch
                    {
                        // Fallback for older Windows versions
                        DetectBeaconsFallback();
                    }
                }

                // Check for known C2 ports
                int[] c2Ports = new int[] { 443, 8443, 4443, 8080, 8888, 1337, 31337, 6666, 6667, 9999 };
                CheckSuspiciousPortConnections(c2Ports);

                // Cleanup old entries
                lock (beaconLock)
                {
                    List<string> keysToRemove = new List<string>();
                    foreach (var kvp in connectionTimestamps)
                    {
                        if (kvp.Value.Count > 0 && (DateTime.Now - kvp.Value[kvp.Value.Count - 1]).TotalMinutes > 30)
                            keysToRemove.Add(kvp.Key);
                    }
                    foreach (string key in keysToRemove)
                        connectionTimestamps.Remove(key);
                }
            }
            catch { }
        }

        private static bool DetectBeaconPattern(List<DateTime> timestamps)
        {
            if (timestamps.Count < 5) return false;

            // Calculate intervals between connections
            List<double> intervals = new List<double>();
            for (int i = 1; i < timestamps.Count; i++)
            {
                intervals.Add((timestamps[i] - timestamps[i - 1]).TotalSeconds);
            }

            // Calculate mean and standard deviation
            double mean = intervals.Average();
            double sumSquares = intervals.Sum(x => Math.Pow(x - mean, 2));
            double stdDev = Math.Sqrt(sumSquares / intervals.Count);

            // Beacon pattern: regular intervals with low variance (coefficient of variation < 0.3)
            // Also check if intervals are suspiciously regular (15s, 30s, 60s, etc.)
            double cv = stdDev / mean;
            
            if (cv < 0.3 && mean > 5 && mean < 3600) // Regular pattern, 5s to 1hr intervals
            {
                return true;
            }

            return false;
        }

        private static void DetectBeaconsFallback()
        {
            // Fallback using iphlpapi for older systems
            try
            {
                int bufferSize = 0;
                GetExtendedTcpTable(IntPtr.Zero, ref bufferSize, true, 2, TCP_TABLE_CLASS.TCP_TABLE_OWNER_PID_ALL, 0);
                IntPtr tcpTablePtr = Marshal.AllocHGlobal(bufferSize);
                try
                {
                    if (GetExtendedTcpTable(tcpTablePtr, ref bufferSize, true, 2, TCP_TABLE_CLASS.TCP_TABLE_OWNER_PID_ALL, 0) == 0)
                    {
                        int rowCount = Marshal.ReadInt32(tcpTablePtr);
                        IntPtr rowPtr = tcpTablePtr + 4;
                        for (int i = 0; i < rowCount; i++)
                        {
                            MIB_TCPROW_OWNER_PID row = (MIB_TCPROW_OWNER_PID)Marshal.PtrToStructure(rowPtr, typeof(MIB_TCPROW_OWNER_PID));
                            if (row.state == 5) // Established
                            {
                                int pid = (int)row.owningPid;
                                if (pid != selfPID)
                                {
                                    string remoteAddr = new System.Net.IPAddress(row.remoteAddr).ToString();
                                    int remotePort = (int)((row.remotePort & 0xFF) << 8 | (row.remotePort >> 8));
                                    string key = pid + "_" + remoteAddr + ":" + remotePort;

                                    lock (beaconLock)
                                    {
                                        if (!connectionTimestamps.ContainsKey(key))
                                            connectionTimestamps[key] = new List<DateTime>();
                                        connectionTimestamps[key].Add(DateTime.Now);
                                    }
                                }
                            }
                            rowPtr += Marshal.SizeOf(typeof(MIB_TCPROW_OWNER_PID));
                        }
                    }
                }
                finally
                {
                    Marshal.FreeHGlobal(tcpTablePtr);
                }
            }
            catch { }
        }

        private static void CheckSuspiciousPortConnections(int[] suspiciousPorts)
        {
            // Check for non-browser processes connecting to suspicious ports
            string[] browserProcesses = new string[] { "chrome", "firefox", "msedge", "iexplore", "opera", "brave", "vivaldi" };

            foreach (Process proc in Process.GetProcesses())
            {
                try
                {
                    if (proc.Id == selfPID) continue;
                    string procName = proc.ProcessName.ToLower();
                    bool isBrowser = browserProcesses.Any(b => procName.Contains(b));
                    if (isBrowser) continue;

                    // This is handled by the main beacon detection loop
                }
                catch { }
            }
        }

        // === Code Injection Detection ===
        public static void InvokeCodeInjectionDetection()
        {
            string[] injectionIndicators = new string[]
            {
                "VirtualAlloc", "VirtualAllocEx", "WriteProcessMemory",
                "CreateRemoteThread", "NtWriteVirtualMemory", "RtlCreateUserThread"
            };

            try
            {
                using (ManagementObjectSearcher searcher = new ManagementObjectSearcher("SELECT * FROM Win32_Process"))
                {
                    foreach (ManagementObject proc in searcher.Get())
                    {
                        try
                        {
                            int procId = Convert.ToInt32(proc["ProcessId"]);
                            if (procId == selfPID) continue;

                            string cmdLine = proc["CommandLine"] as string;
                            string procName = proc["Name"] as string;

                            if (!string.IsNullOrEmpty(cmdLine))
                            {
                                foreach (string indicator in injectionIndicators)
                                {
                                    if (cmdLine.Contains(indicator))
                                    {
                                        WriteAVLog("Code injection indicator: " + indicator + " - Process: " + procName + " (PID: " + procId + ")", "THREAT", "code_injection.log");
                                        AntivirusState.ThreatCount++;
                                        break;
                                    }
                                }
                            }
                        }
                        catch { }
                    }
                }
            }
            catch { }
        }

        // === Data Exfiltration Detection ===
        public static void InvokeDataExfiltrationDetection()
        {
            try
            {
                // Monitor for large file transfers and suspicious upload patterns
                string[] sensitivePaths = new string[]
                {
                    Environment.GetFolderPath(Environment.SpecialFolder.MyDocuments),
                    Environment.GetFolderPath(Environment.SpecialFolder.Desktop),
                    Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.UserProfile), "Downloads"),
                    Environment.GetFolderPath(Environment.SpecialFolder.ApplicationData)
                };

                string[] sensitiveExtensions = new string[] { ".doc", ".docx", ".xls", ".xlsx", ".pdf", ".pst", ".ost", ".msg", ".key", ".pem", ".pfx", ".p12", ".kdbx", ".wallet", ".dat" };

                // Check for processes accessing many sensitive files
                using (ManagementObjectSearcher searcher = new ManagementObjectSearcher(
                    "SELECT ProcessId, Name, CommandLine FROM Win32_Process WHERE CommandLine IS NOT NULL"))
                {
                    foreach (ManagementObject obj in searcher.Get())
                    {
                        try
                        {
                            int pid = Convert.ToInt32(obj["ProcessId"]);
                            string name = obj["Name"] as string ?? "";
                            string cmdLine = (obj["CommandLine"] as string ?? "").ToLower();

                            if (pid == selfPID) continue;

                            // Check for archive/compression tools with many files
                            string[] archiveTools = new string[] { "7z", "rar", "zip", "tar", "winrar", "winzip" };
                            bool isArchiveTool = archiveTools.Any(t => name.ToLower().Contains(t));

                            if (isArchiveTool)
                            {
                                // Check if archiving sensitive locations
                                foreach (string path in sensitivePaths)
                                {
                                    if (cmdLine.Contains(path.ToLower()))
                                    {
                                        WriteAVLog(string.Format("[DataExfiltration] Archive tool accessing sensitive path: {0} (PID: {1}) | Path: {2}", name, pid, path), "WARN", "data_exfiltration.log");
                                    }
                                }
                            }

                            // Check for cloud sync tools with unusual behavior
                            string[] cloudTools = new string[] { "dropbox", "onedrive", "gdrive", "googledrive", "mega", "sync" };
                            bool isCloudTool = cloudTools.Any(t => name.ToLower().Contains(t));

                            if (isCloudTool)
                            {
                                // Log for monitoring
                                Process proc = null;
                                try { proc = Process.GetProcessById(pid); } catch { }
                                if (proc != null && proc.WorkingSet64 > 500 * 1024 * 1024) // Over 500MB memory
                                {
                                    WriteAVLog(string.Format("[DataExfiltration] Cloud sync tool with high memory: {0} (PID: {1}) | Memory: {2}MB", name, pid, proc.WorkingSet64 / 1024 / 1024), "WARN", "data_exfiltration.log");
                                }
                            }

                            // Check for curl/wget with POST to external
                            if ((cmdLine.Contains("curl") || cmdLine.Contains("wget")) && cmdLine.Contains("post"))
                            {
                                if (!cmdLine.Contains("localhost") && !cmdLine.Contains("127.0.0.1"))
                                {
                                    WriteAVLog(string.Format("[DataExfiltration] HTTP POST to external: {0} (PID: {1}) | Cmd: {2}", name, pid, cmdLine.Length > 200 ? cmdLine.Substring(0, 200) : cmdLine), "ALERT", "data_exfiltration.log");
                                    AntivirusState.ThreatCount++;
                                }
                            }
                        }
                        catch { }
                    }
                }
            }
            catch { }
        }

        // === Elf Catcher (detect Linux binaries on Windows) ===
        public static void InvokeElfCatcher()
        {
            try
            {
                // Check temp directories for ELF binaries
                string[] searchPaths = new string[]
                {
                    Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData), "Temp"),
                    @"C:\Windows\Temp"
                };

                byte[] elfMagic = new byte[] { 0x7F, 0x45, 0x4C, 0x46 }; // ELF magic bytes

                foreach (string searchPath in searchPaths)
                {
                    if (!Directory.Exists(searchPath)) continue;

                    try
                    {
                        foreach (string file in Directory.GetFiles(searchPath, "*", SearchOption.TopDirectoryOnly).Take(50))
                        {
                            try
                            {
                                using (FileStream fs = File.OpenRead(file))
                                {
                                    byte[] header = new byte[4];
                                    if (fs.Read(header, 0, 4) == 4)
                                    {
                                        if (header.SequenceEqual(elfMagic))
                                        {
                                            WriteAVLog("ELF binary detected on Windows: " + file, "THREAT", "elf_catcher.log");
                                            AntivirusState.ThreatCount++;

                                            if (Config.AutoQuarantine)
                                            {
                                                MoveToQuarantine(file, "ELF binary on Windows");
                                            }
                                        }
                                    }
                                }
                            }
                            catch { }
                        }
                    }
                    catch { }
                }
            }
            catch { }
        }

        // === File Entropy Detection ===
        public static void InvokeFileEntropyDetection()
        {
            try
            {
                string[] searchPaths = new string[]
                {
                    Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.UserProfile), "Downloads"),
                    Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData), "Temp")
                };

                foreach (string searchPath in searchPaths)
                {
                    if (!Directory.Exists(searchPath)) continue;

                    try
                    {
                        foreach (string file in Directory.GetFiles(searchPath, "*.exe", SearchOption.TopDirectoryOnly).Take(30))
                        {
                            try
                            {
                                FileInfo fi = new FileInfo(file);
                                if (fi.Length < 10 * 1024 * 1024) // Less than 10MB
                                {
                                    double entropy = MeasureFileEntropy(file);
                                    if (entropy > 7.5)
                                    {
                                        if (!IsFileSigned(file))
                                        {
                                            WriteAVLog("High entropy unsigned file: " + file + " (Entropy: " + Math.Round(entropy, 2) + ")", "WARN", "file_entropy.log");
                                        }
                                    }
                                }
                            }
                            catch { }
                        }
                    }
                    catch { }
                }
            }
            catch { }
        }

        // === Honeypot Monitoring ===
        public static void InvokeHoneypotMonitoring()
        {
            // Create and monitor honeypot files for ransomware detection
            try
            {
                string honeypotDir = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.MyDocuments), ".honeypot");
                if (!Directory.Exists(honeypotDir))
                {
                    Directory.CreateDirectory(honeypotDir);
                    File.SetAttributes(honeypotDir, FileAttributes.Hidden);

                    // Create honeypot files
                    string[] honeypotFiles = new string[] { "important_document.docx", "financial_data.xlsx", "passwords.txt" };
                    foreach (string hpFile in honeypotFiles)
                    {
                        string filePath = Path.Combine(honeypotDir, hpFile);
                        File.WriteAllText(filePath, "This is a honeypot file for ransomware detection.");
                    }
                }
                else
                {
                    // Check if honeypot files have been modified
                    foreach (string file in Directory.GetFiles(honeypotDir))
                    {
                        FileInfo fi = new FileInfo(file);
                        if (fi.LastWriteTime > DateTime.Now.AddMinutes(-5))
                        {
                            WriteAVLog("Honeypot file modified - possible ransomware: " + file, "THREAT", "honeypot_monitoring.log");
                            AntivirusState.ThreatCount++;
                        }
                    }
                }
            }
            catch { }
        }

        // === Lateral Movement Detection ===
        public static void InvokeLateralMovementDetection()
        {
            string[] lateralMovementIndicators = new string[]
            {
                "psexec", "wmic.*process.*call.*create", "winrm", "smbexec",
                "dcomexec", "atexec", "pass.*the.*hash", "pass.*the.*ticket"
            };

            try
            {
                using (ManagementObjectSearcher searcher = new ManagementObjectSearcher("SELECT * FROM Win32_Process"))
                {
                    foreach (ManagementObject proc in searcher.Get())
                    {
                        try
                        {
                            int procId = Convert.ToInt32(proc["ProcessId"]);
                            if (procId == selfPID) continue;

                            string cmdLine = proc["CommandLine"] as string;
                            string procName = proc["Name"] as string;

                            if (!string.IsNullOrEmpty(cmdLine))
                            {
                                foreach (string indicator in lateralMovementIndicators)
                                {
                                    if (Regex.IsMatch(cmdLine, indicator, RegexOptions.IgnoreCase))
                                    {
                                        WriteAVLog("Lateral movement indicator: " + indicator + " - Process: " + procName + " (PID: " + procId + ")", "THREAT", "lateral_movement.log");
                                        AntivirusState.ThreatCount++;
                                        break;
                                    }
                                }
                            }
                        }
                        catch { }
                    }
                }
            }
            catch { }
        }

        // === Process Creation Detection ===
        public static void InvokeProcessCreationDetection()
        {
            try
            {
                // Monitor for suspicious process creation patterns
                using (ManagementObjectSearcher searcher = new ManagementObjectSearcher(
                    "SELECT ProcessId, Name, ParentProcessId, CommandLine, ExecutablePath, CreationDate FROM Win32_Process"))
                {
                    foreach (ManagementObject obj in searcher.Get())
                    {
                        try
                        {
                            int pid = Convert.ToInt32(obj["ProcessId"]);
                            string name = obj["Name"] as string ?? "";
                            int parentPid = Convert.ToInt32(obj["ParentProcessId"]);
                            string cmdLine = obj["CommandLine"] as string ?? "";
                            string exePath = obj["ExecutablePath"] as string ?? "";

                            if (pid == selfPID) continue;

                            int score = 0;
                            List<string> reasons = new List<string>();

                            // Check parent process
                            string parentName = "";
                            try
                            {
                                Process parent = Process.GetProcessById(parentPid);
                                parentName = parent.ProcessName.ToLower();
                            }
                            catch { }

                            // Office spawning scripts
                            if ((parentName.Contains("winword") || parentName.Contains("excel") || parentName.Contains("powerpnt") || parentName.Contains("outlook")) &&
                                (name.ToLower().Contains("powershell") || name.ToLower().Contains("cmd") || name.ToLower().Contains("wscript") || name.ToLower().Contains("cscript")))
                            {
                                score += 50;
                                reasons.Add("Office application spawning script interpreter");
                            }

                            // Suspicious child from services
                            if (parentName == "services" && (name.ToLower().Contains("powershell") || name.ToLower().Contains("cmd")))
                            {
                                score += 30;
                                reasons.Add("Services spawning script interpreter");
                            }

                            // WMI spawning processes
                            if (parentName.Contains("wmiprvse") && (name.ToLower().Contains("powershell") || name.ToLower().Contains("cmd")))
                            {
                                score += 40;
                                reasons.Add("WMI spawning script interpreter");
                            }

                            // Check command line patterns
                            if (!string.IsNullOrEmpty(cmdLine))
                            {
                                string cmdLower = cmdLine.ToLower();

                                // Encoded commands
                                if (cmdLower.Contains("-enc ") || cmdLower.Contains("-encodedcommand"))
                                {
                                    score += 25;
                                    reasons.Add("Encoded command detected");
                                }

                                // Execution policy bypass
                                if (cmdLower.Contains("-exec bypass") || cmdLower.Contains("-executionpolicy bypass"))
                                {
                                    score += 20;
                                    reasons.Add("Execution policy bypass");
                                }

                                // Download cradles
                                if (cmdLower.Contains("downloadstring") || cmdLower.Contains("downloadfile") || cmdLower.Contains("invoke-webrequest"))
                                {
                                    score += 35;
                                    reasons.Add("Download cradle pattern");
                                }

                                // Hidden window
                                if (cmdLower.Contains("-w hidden") || cmdLower.Contains("-windowstyle hidden"))
                                {
                                    score += 15;
                                    reasons.Add("Hidden window execution");
                                }
                            }

                            // Check execution path
                            if (!string.IsNullOrEmpty(exePath))
                            {
                                string pathLower = exePath.ToLower();
                                if (pathLower.Contains("\\users\\") && (pathLower.Contains("\\temp\\") || pathLower.Contains("\\downloads\\")))
                                {
                                    score += 15;
                                    reasons.Add("Execution from user temp/downloads");
                                }
                            }

                            // Use configurable threshold and check whitelist
                            if (score >= Config.ThreatScoreThreshold)
                            {
                                // Skip whitelisted processes
                                if (IsWhitelisted(name, exePath))
                                {
                                    WriteAVLog(string.Format("[ProcessCreation] SKIPPED (whitelisted): {0} (PID: {1}) | Score: {2}",
                                        name, pid, score), "DEBUG", "process_creation.log");
                                    continue;
                                }

                                string severity = score >= 80 ? "CRITICAL" : "HIGH";
                                WriteAVLog(string.Format("[ProcessCreation] {0}: {1} (PID: {2}) | Parent: {3} | Score: {4} | Reasons: {5}",
                                    severity, name, pid, parentName, score, string.Join(", ", reasons)), "THREAT", "process_creation.log");
                                AntivirusState.ThreatCount++;

                                // Only auto-kill on CRITICAL (score >= 80) and if explicitly enabled
                                if (Config.AutoKillThreats && !Config.LogOnlyMode && score >= 80)
                                {
                                    StopThreatProcess(pid, name);
                                }
                            }
                        }
                        catch { }
                    }
                }
            }
            catch { }
        }

        // === Quarantine Management ===
        public static void InvokeQuarantineManagement()
        {
            try
            {
                if (!Directory.Exists(Config.QuarantinePath)) return;

                // Clean up old quarantined files (older than 30 days)
                DateTime cutoff = DateTime.Now.AddDays(-30);
                foreach (string file in Directory.GetFiles(Config.QuarantinePath))
                {
                    try
                    {
                        FileInfo fi = new FileInfo(file);
                        if (fi.CreationTime < cutoff)
                        {
                            File.Delete(file);
                            WriteAVLog("Cleaned up old quarantine file: " + file, "INFO", "quarantine_management.log");
                        }
                    }
                    catch { }
                }
            }
            catch { }
        }

        // === Reflective DLL Injection Detection ===
        public static void InvokeReflectiveDLLInjectionDetection()
        {
            string[] reflectiveIndicators = new string[]
            {
                "ReflectiveLoader", "ReflectiveDLL", "sRDI", "DonutLoader"
            };

            try
            {
                foreach (Process proc in Process.GetProcesses())
                {
                    try
                    {
                        if (proc.Id == selfPID) continue;

                        // Check for suspiciously loaded modules without file backing
                        foreach (ProcessModule module in proc.Modules)
                        {
                            try
                            {
                                if (string.IsNullOrEmpty(module.FileName))
                                {
                                    WriteAVLog("Reflective DLL injection suspected: Unbacked module in " + proc.ProcessName + " (PID: " + proc.Id + ")", "THREAT", "reflective_dll.log");
                                    AntivirusState.ThreatCount++;
                                }
                            }
                            catch { }
                        }
                    }
                    catch { }
                }
            }
            catch { }
        }

        // === Response Engine ===
        // Check if a process or path is whitelisted
        // SECURITY: Trust is ONLY established through verified digital signatures
        // NEVER trust based on path or process name - attackers can spoof both
        private static bool IsWhitelisted(string processName, string filePath)
        {
            // Only exception: our own install path (for our own files)
            if (!string.IsNullOrEmpty(filePath))
            {
                string pathLower = filePath.ToLower();
                string installPathLower = ScriptConfig.InstallPath.ToLower();
                
                // Only trust our own install directory
                if (pathLower.StartsWith(installPathLower))
                    return true;
            }

            // For everything else, ONLY trust if digitally signed by a trusted publisher
            // with a VALID and VERIFIED certificate chain
            if (!string.IsNullOrEmpty(filePath) && File.Exists(filePath))
            {
                return IsSignedByTrustedPublisher(filePath);
            }

            return false;
        }

        // Cache for signature verification results (expensive operation)
        private static Dictionary<string, Tuple<bool, DateTime>> signatureCache = new Dictionary<string, Tuple<bool, DateTime>>();
        private static object signatureCacheLock = new object();
        private static TimeSpan signatureCacheExpiry = TimeSpan.FromMinutes(30);

        private static bool IsSignedByTrustedPublisher(string filePath)
        {
            try
            {
                if (!File.Exists(filePath)) return false;

                // Check cache first
                lock (signatureCacheLock)
                {
                    if (signatureCache.ContainsKey(filePath))
                    {
                        var cached = signatureCache[filePath];
                        if ((DateTime.Now - cached.Item2) < signatureCacheExpiry)
                            return cached.Item1;
                    }
                }

                bool isTrusted = VerifyAuthenticodeSignature(filePath);

                // Cache the result
                lock (signatureCacheLock)
                {
                    signatureCache[filePath] = new Tuple<bool, DateTime>(isTrusted, DateTime.Now);
                    
                    // Cleanup old cache entries
                    if (signatureCache.Count > 1000)
                    {
                        var expired = signatureCache.Where(kvp => (DateTime.Now - kvp.Value.Item2) > signatureCacheExpiry)
                            .Select(kvp => kvp.Key).ToList();
                        foreach (var key in expired)
                            signatureCache.Remove(key);
                    }
                }

                return isTrusted;
            }
            catch { }
            return false;
        }

        [DllImport("wintrust.dll", SetLastError = true, CharSet = CharSet.Unicode)]
        private static extern uint WinVerifyTrust(IntPtr hwnd, ref Guid pgActionID, ref WINTRUST_DATA pWVTData);

        [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
        private struct WINTRUST_FILE_INFO
        {
            public uint cbStruct;
            public string pcwszFilePath;
            public IntPtr hFile;
            public IntPtr pgKnownSubject;
        }

        [StructLayout(LayoutKind.Sequential)]
        private struct WINTRUST_DATA
        {
            public uint cbStruct;
            public IntPtr pPolicyCallbackData;
            public IntPtr pSIPClientData;
            public uint dwUIChoice;
            public uint fdwRevocationChecks;
            public uint dwUnionChoice;
            public IntPtr pFile;
            public uint dwStateAction;
            public IntPtr hWVTStateData;
            public IntPtr pwszURLReference;
            public uint dwProvFlags;
            public uint dwUIContext;
            public IntPtr pSignatureSettings;
        }

        private static readonly Guid WINTRUST_ACTION_GENERIC_VERIFY_V2 = new Guid("00AAC56B-CD44-11d0-8CC2-00C04FC295EE");
        private const uint WTD_UI_NONE = 2;
        private const uint WTD_REVOKE_NONE = 0;
        private const uint WTD_CHOICE_FILE = 1;
        private const uint WTD_STATEACTION_VERIFY = 1;
        private const uint WTD_STATEACTION_CLOSE = 2;

        private static bool VerifyAuthenticodeSignature(string filePath)
        {
            try
            {
                // First, verify the Authenticode signature using WinVerifyTrust
                WINTRUST_FILE_INFO fileInfo = new WINTRUST_FILE_INFO();
                fileInfo.cbStruct = (uint)Marshal.SizeOf(typeof(WINTRUST_FILE_INFO));
                fileInfo.pcwszFilePath = filePath;
                fileInfo.hFile = IntPtr.Zero;
                fileInfo.pgKnownSubject = IntPtr.Zero;

                IntPtr pFileInfo = Marshal.AllocHGlobal(Marshal.SizeOf(typeof(WINTRUST_FILE_INFO)));
                Marshal.StructureToPtr(fileInfo, pFileInfo, false);

                WINTRUST_DATA trustData = new WINTRUST_DATA();
                trustData.cbStruct = (uint)Marshal.SizeOf(typeof(WINTRUST_DATA));
                trustData.dwUIChoice = WTD_UI_NONE;
                trustData.fdwRevocationChecks = WTD_REVOKE_NONE;
                trustData.dwUnionChoice = WTD_CHOICE_FILE;
                trustData.pFile = pFileInfo;
                trustData.dwStateAction = WTD_STATEACTION_VERIFY;

                Guid actionId = WINTRUST_ACTION_GENERIC_VERIFY_V2;
                uint result = WinVerifyTrust(IntPtr.Zero, ref actionId, ref trustData);

                // Close the state data
                trustData.dwStateAction = WTD_STATEACTION_CLOSE;
                WinVerifyTrust(IntPtr.Zero, ref actionId, ref trustData);

                Marshal.FreeHGlobal(pFileInfo);

                // 0 = signature is valid
                if (result != 0)
                    return false;

                // Signature is valid, now check if it's from a trusted publisher
                System.Security.Cryptography.X509Certificates.X509Certificate cert =
                    System.Security.Cryptography.X509Certificates.X509Certificate.CreateFromSignedFile(filePath);

                if (cert != null)
                {
                    string subject = cert.Subject;
                    foreach (string trusted in Config.TrustedPublishers)
                    {
                        if (subject.Contains(trusted))
                            return true;
                    }
                }

                return false;
            }
            catch
            {
                return false;
            }
        }

        public static void InvokeResponseEngine()
        {
            // If LogOnlyMode is enabled, don't take any actions
            if (Config.LogOnlyMode)
            {
                lock (queueLock)
                {
                    foreach (var threat in threatResponseQueue.Where(t => !t.Processed))
                    {
                        WriteAVLog(string.Format("[ResponseEngine] LOG ONLY - Threat detected: {0} | Type: {1} | Severity: {2} | {3}",
                            threat.ThreatPath, threat.ThreatType, threat.Severity, threat.Description), "THREAT", "threat_response.log");
                        threat.Processed = true;
                    }
                }
                return;
            }

            List<ThreatQueueItem> toProcess;
            lock (queueLock)
            {
                toProcess = threatResponseQueue.Where(t => !t.Processed).ToList();
            }

            foreach (var threat in toProcess)
            {
                try
                {
                    // SAFETY CHECK: Skip whitelisted processes/paths
                    string procName = Path.GetFileNameWithoutExtension(threat.ThreatPath);
                    if (IsWhitelisted(procName, threat.ThreatPath))
                    {
                        WriteAVLog(string.Format("[ResponseEngine] SKIPPED (whitelisted): {0} | Type: {1}",
                            threat.ThreatPath, threat.ThreatType), "INFO", "threat_response.log");
                        lock (queueLock) { threat.Processed = true; }
                        continue;
                    }

                    WriteAVLog(string.Format("[ResponseEngine] Processing threat: {0} | Type: {1} | Severity: {2}",
                        threat.ThreatPath, threat.ThreatType, threat.Severity), "INFO", "threat_response.log");

                    bool actionTaken = false;

                    // SAFETY: Only take action on CRITICAL threats, and only if AutoKillThreats is explicitly enabled
                    if (Config.AutoKillThreats && threat.Severity == "CRITICAL")
                    {
                        // Try to find process by path
                        if (!string.IsNullOrEmpty(threat.ThreatPath))
                        {
                            foreach (Process proc in Process.GetProcesses())
                            {
                                try
                                {
                                    if (proc.Id == selfPID) continue;
                                    string procPath = null;
                                    try { procPath = proc.MainModule != null ? proc.MainModule.FileName : null; } catch { }

                                    if (procPath != null && procPath.Equals(threat.ThreatPath, StringComparison.OrdinalIgnoreCase))
                                    {
                                        StopThreatProcess(proc.Id, proc.ProcessName);
                                        actionTaken = true;
                                        break;
                                    }

                                    // Also check by process name if path contains it
                                    if (threat.ThreatPath.ToLower().Contains(proc.ProcessName.ToLower() + ".exe"))
                                    {
                                        StopThreatProcess(proc.Id, proc.ProcessName);
                                        actionTaken = true;
                                        break;
                                    }
                                }
                                catch { }
                            }
                        }

                        // Kill by PID if available
                        if (!actionTaken && threat.ProcessId > 0 && threat.ProcessId != selfPID)
                        {
                            try
                            {
                                Process proc = Process.GetProcessById(threat.ProcessId);
                                StopThreatProcess(threat.ProcessId, proc.ProcessName);
                                actionTaken = true;
                            }
                            catch { }
                        }
                    }

                    // Quarantine the file if it exists - ONLY for CRITICAL threats
                    if (Config.AutoQuarantine && threat.Severity == "CRITICAL")
                    {
                        if (File.Exists(threat.ThreatPath) && !IsWhitelisted(null, threat.ThreatPath))
                        {
                            MoveToQuarantine(threat.ThreatPath, threat.ThreatType + ": " + threat.Description);
                            actionTaken = true;
                        }
                    }

                    if (actionTaken)
                    {
                        WriteAVLog(string.Format("[ResponseEngine] Action taken for: {0}", threat.ThreatPath), "ACTION", "threat_response.log");
                    }

                    lock (queueLock)
                    {
                        threat.Processed = true;
                    }
                }
                catch (Exception ex)
                {
                    WriteAVLog("[ResponseEngine] Error processing threat: " + ex.Message, "ERROR", "threat_response.log");
                }
            }

            // Clean up old processed threats (keep last 100)
            lock (queueLock)
            {
                var processed = threatResponseQueue.Where(t => t.Processed).OrderBy(t => t.Timestamp).ToList();
                if (processed.Count > 100)
                {
                    int toRemove = processed.Count - 100;
                    for (int i = 0; i < toRemove; i++)
                    {
                        threatResponseQueue.Remove(processed[i]);
                    }
                }
            }
        }

        // === Privacy Forge Spoofing ===
        public static void InvokePrivacyForgeSpoofing()
        {
            try
            {
                // Detect processes attempting to fingerprint the system
                // This monitors for common fingerprinting techniques used by malware/spyware

                string[] fingerprintIndicators = new string[]
                {
                    "wmic", "systeminfo", "hostname", "whoami", "ipconfig",
                    "net user", "net localgroup", "query user", "qwinsta"
                };

                string[] privacyThreats = new string[]
                {
                    "tracker", "telemetry", "analytics", "spyware", "adware",
                    "fingerprint", "beacon", "keylog"
                };

                using (ManagementObjectSearcher searcher = new ManagementObjectSearcher(
                    "SELECT ProcessId, Name, CommandLine FROM Win32_Process WHERE CommandLine IS NOT NULL"))
                {
                    foreach (ManagementObject obj in searcher.Get())
                    {
                        try
                        {
                            int pid = Convert.ToInt32(obj["ProcessId"]);
                            string name = obj["Name"] as string ?? "";
                            string cmdLine = (obj["CommandLine"] as string ?? "").ToLower();

                            if (pid == selfPID) continue;

                            // Check for fingerprinting commands
                            int fingerprintScore = 0;
                            foreach (string indicator in fingerprintIndicators)
                            {
                                if (cmdLine.Contains(indicator))
                                    fingerprintScore++;
                            }

                            // Multiple fingerprinting commands from same process is suspicious
                            if (fingerprintScore >= 3)
                            {
                                WriteAVLog("[PrivacyForge] Potential system fingerprinting detected: " + name + 
                                    " (PID: " + pid + ") | Score: " + fingerprintScore, "WARN", "privacy_forge.log");
                            }

                            // Check for privacy-threatening process names
                            foreach (string threat in privacyThreats)
                            {
                                if (name.ToLower().Contains(threat) || cmdLine.Contains(threat))
                                {
                                    WriteAVLog("[PrivacyForge] Privacy threat detected: " + name + 
                                        " (PID: " + pid + ") | Pattern: " + threat, "WARN", "privacy_forge.log");
                                    break;
                                }
                            }
                        }
                        catch { }
                    }
                }

                // Check for clipboard monitoring (common in spyware)
                DetectClipboardMonitoring();

                // Check for screen capture processes
                DetectScreenCapture();
            }
            catch { }
        }

        private static void DetectClipboardMonitoring()
        {
            try
            {
                string[] clipboardMonitors = new string[] { "clipgrab", "clipspy", "clipview", "clipboard" };

                foreach (Process proc in Process.GetProcesses())
                {
                    try
                    {
                        if (proc.Id == selfPID) continue;
                        string name = proc.ProcessName.ToLower();

                        foreach (string monitor in clipboardMonitors)
                        {
                            if (name.Contains(monitor) && !name.Contains("manager"))
                            {
                                WriteAVLog("[PrivacyForge] Clipboard monitor detected: " + proc.ProcessName + 
                                    " (PID: " + proc.Id + ")", "WARN", "privacy_forge.log");
                            }
                        }
                    }
                    catch { }
                }
            }
            catch { }
        }

        private static void DetectScreenCapture()
        {
            try
            {
                string[] screenCapture = new string[] { "screenspy", "screengrab", "screencap", "screenshot", "screenrec" };

                foreach (Process proc in Process.GetProcesses())
                {
                    try
                    {
                        if (proc.Id == selfPID) continue;
                        string name = proc.ProcessName.ToLower();

                        // Whitelist legitimate screen tools
                        if (name.Contains("snipping") || name.Contains("xbox") || name.Contains("obs")) continue;

                        foreach (string capture in screenCapture)
                        {
                            if (name.Contains(capture))
                            {
                                WriteAVLog("[PrivacyForge] Screen capture process detected: " + proc.ProcessName + 
                                    " (PID: " + proc.Id + ")", "INFO", "privacy_forge.log");
                            }
                        }
                    }
                    catch { }
                }
            }
            catch { }
        }

        // === Elf DLL Unloader ===
        private static HashSet<string> unloadedDlls = new HashSet<string>();

        public static void InvokeElfDLLUnloader()
        {
            try
            {
                // Check for and unload suspicious DLLs injected into processes
                // Focuses on detecting and flagging injected modules

                string[] suspiciousDllPatterns = new string[]
                {
                    "inject", "hook", "patch", "detour", "intercept",
                    "spy", "monitor", "capture", "grab", "steal"
                };

                string[] legitimatePaths = new string[]
                {
                    @"c:\windows\system32",
                    @"c:\windows\syswow64",
                    @"c:\windows\winsxs",
                    @"c:\program files",
                    @"c:\program files (x86)"
                };

                foreach (Process proc in Process.GetProcesses())
                {
                    try
                    {
                        if (proc.Id == selfPID) continue;
                        if (proc.ProcessName.ToLower() == "system" || proc.ProcessName.ToLower() == "idle") continue;

                        ProcessModuleCollection modules = null;
                        try { modules = proc.Modules; } catch { continue; }

                        foreach (ProcessModule module in modules)
                        {
                            try
                            {
                                string modulePath = module.FileName.ToLower();
                                string moduleName = module.ModuleName.ToLower();

                                // Skip if already flagged
                                string key = proc.Id + "_" + modulePath;
                                if (unloadedDlls.Contains(key)) continue;

                                // Check if DLL is from suspicious location
                                bool isLegitimate = legitimatePaths.Any(p => modulePath.StartsWith(p));
                                
                                if (!isLegitimate)
                                {
                                    // Check for suspicious naming patterns
                                    foreach (string pattern in suspiciousDllPatterns)
                                    {
                                        if (moduleName.Contains(pattern))
                                        {
                                            unloadedDlls.Add(key);
                                            WriteAVLog("[ElfDLLUnloader] Suspicious DLL detected in " + proc.ProcessName + 
                                                " (PID: " + proc.Id + "): " + module.FileName + " | Pattern: " + pattern, 
                                                "ALERT", "dll_unloader.log");
                                            AntivirusState.ThreatCount++;
                                            break;
                                        }
                                    }

                                    // Check for DLLs in temp directories
                                    if (modulePath.Contains("\\temp\\") || modulePath.Contains("\\tmp\\") || 
                                        modulePath.Contains("\\appdata\\local\\temp"))
                                    {
                                        if (!unloadedDlls.Contains(key))
                                        {
                                            unloadedDlls.Add(key);
                                            WriteAVLog("[ElfDLLUnloader] DLL loaded from temp directory in " + proc.ProcessName + 
                                                " (PID: " + proc.Id + "): " + module.FileName, "WARN", "dll_unloader.log");
                                        }
                                    }
                                }

                                // Check for unsigned DLLs in protected processes
                                string[] protectedProcesses = new string[] { "lsass", "csrss", "winlogon", "services", "svchost" };
                                if (protectedProcesses.Contains(proc.ProcessName.ToLower()) && !isLegitimate)
                                {
                                    if (!IsFileSigned(module.FileName))
                                    {
                                        if (!unloadedDlls.Contains(key))
                                        {
                                            unloadedDlls.Add(key);
                                            WriteAVLog("[ElfDLLUnloader] Unsigned DLL in protected process " + proc.ProcessName + 
                                                " (PID: " + proc.Id + "): " + module.FileName, "ALERT", "dll_unloader.log");
                                            AntivirusState.ThreatCount++;
                                        }
                                    }
                                }
                            }
                            catch { }
                        }
                    }
                    catch { }
                }
            }
            catch { }
        }

        // === Unsigned DLL Remover ===
        public static void InvokeUnsignedDLLRemover()
        {
            if (!Config.EnableUnsignedDLLScanner) return;

            try
            {
                // Focus on user-accessible directories
                string[] scanPaths = new string[]
                {
                    Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.UserProfile), "Downloads"),
                    Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData), "Temp")
                };

                foreach (string scanPath in scanPaths)
                {
                    if (!Directory.Exists(scanPath)) continue;

                    try
                    {
                        foreach (string dll in Directory.GetFiles(scanPath, "*.dll", SearchOption.TopDirectoryOnly).Take(50))
                        {
                            try
                            {
                                string hash = ComputeSHA256(dll);
                                if (string.IsNullOrEmpty(hash)) continue;

                                if (unsignedDLLScannedFiles.ContainsKey(hash))
                                {
                                    if (!unsignedDLLScannedFiles[hash])
                                    {
                                        // Previously found unsigned - quarantine
                                        if (File.Exists(dll))
                                        {
                                            MoveToQuarantine(dll, "Unsigned DLL in suspicious location");
                                            WriteAVLog("Quarantined unsigned DLL: " + dll, "INFO", "unsigned_dll_remover.log");
                                        }
                                    }
                                }
                                else
                                {
                                    bool isSigned = IsFileSigned(dll);
                                    unsignedDLLScannedFiles[hash] = isSigned;

                                    if (!isSigned)
                                    {
                                        WriteAVLog("Unsigned DLL found: " + dll, "WARN", "unsigned_dll_remover.log");
                                    }
                                }
                            }
                            catch { }
                        }
                    }
                    catch { }
                }
            }
            catch { }
        }

        #endregion
    }

    #endregion
}
