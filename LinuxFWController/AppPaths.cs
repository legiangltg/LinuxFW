using System;
using System.IO;
using System.Reflection;

namespace LinuxFWController
{
    internal static class AppPaths
    {
        public static string ExecutablePath { get; } = Assembly.GetExecutingAssembly().Location;
        public static string BaseDir { get; } = Path.GetDirectoryName(ExecutablePath) ?? AppContext.BaseDirectory;
        public static string DataPath { get; } = Path.Combine(BaseDir, "Data");
        public static string LogsPath { get; } = Path.Combine(DataPath, "logs");
        public static string BackupsPath { get; } = Path.Combine(DataPath, "backups");
        public static string ConfigFilePath { get; } = Path.Combine(DataPath, "config.json");
        public static string PasswordFilePath { get; } = Path.Combine(DataPath, "pwd.hash");
        public static string HostsBlocklistCachePath { get; } = Path.Combine(DataPath, "blocklist-hosts.txt");
        public static string BundledDistPath { get; } = Path.Combine(BaseDir, "linuxfw-dist");

        public static string GetHistoryFilePath(string hostId)
        {
            string safe = string.IsNullOrWhiteSpace(hostId) ? "default" : hostId.Trim();
            foreach (char c in Path.GetInvalidFileNameChars())
                safe = safe.Replace(c, '_');
            return Path.Combine(DataPath, $"history-{safe}.jsonl");
        }

        static AppPaths()
        {
            Directory.CreateDirectory(DataPath);
            Directory.CreateDirectory(LogsPath);
            Directory.CreateDirectory(BackupsPath);
        }
    }
}
