using System;
using System.IO;
using System.IO.Compression;
using System.Linq;

namespace LinuxFWController
{
    internal static class PortableBackupHelper
    {
        internal static void CreateBackupZip(string zipPath)
        {
            string tempDir = Path.Combine(Path.GetTempPath(), "UfwCtlBackup_" + Guid.NewGuid().ToString("N"));
            Directory.CreateDirectory(tempDir);
            try
            {
                if (File.Exists(AppPaths.ConfigFilePath))
                    File.Copy(AppPaths.ConfigFilePath, Path.Combine(tempDir, Path.GetFileName(AppPaths.ConfigFilePath)), true);
                if (File.Exists(AppPaths.HostsBlocklistCachePath))
                    File.Copy(AppPaths.HostsBlocklistCachePath, Path.Combine(tempDir, Path.GetFileName(AppPaths.HostsBlocklistCachePath)), true);

                foreach (string histFile in Directory.GetFiles(AppPaths.DataPath, "ufw-history-*.jsonl"))
                    File.Copy(histFile, Path.Combine(tempDir, Path.GetFileName(histFile)), true);

                if (File.Exists(zipPath))
                    File.Delete(zipPath);

                ZipFile.CreateFromDirectory(tempDir, zipPath, CompressionLevel.Optimal, false);
            }
            finally
            {
                try { Directory.Delete(tempDir, true); } catch { }
            }
        }

        internal static void AutoRotateBackup(int keepMax = 10)
        {
            try
            {
                string file = Path.Combine(AppPaths.BackupsPath, $"ufw-auto-{DateTime.Now:yyyyMMdd-HHmmss}.zip");
                CreateBackupZip(file);
                var existing = new DirectoryInfo(AppPaths.BackupsPath).GetFiles("ufw-auto-*.zip")
                    .OrderByDescending(f => f.CreationTimeUtc)
                    .ToArray();
                for (int i = keepMax; i < existing.Length; ++i)
                {
                    try { existing[i].Delete(); } catch { }
                }
            }
            catch { }
        }

        internal static void SafeExtractZipToDirectory(string zipPath, string destinationDir)
        {
            string fullDestRoot = Path.GetFullPath(destinationDir);
            if (!fullDestRoot.EndsWith(Path.DirectorySeparatorChar.ToString(), StringComparison.Ordinal))
                fullDestRoot += Path.DirectorySeparatorChar;

            using var archive = ZipFile.OpenRead(zipPath);
            foreach (var entry in archive.Entries)
            {
                string destPath = Path.GetFullPath(Path.Combine(fullDestRoot, entry.FullName));
                if (!destPath.StartsWith(fullDestRoot, StringComparison.OrdinalIgnoreCase))
                    throw new InvalidDataException($"Blocked unsafe zip entry path: {entry.FullName}");

                if (string.IsNullOrEmpty(entry.Name))
                {
                    Directory.CreateDirectory(destPath);
                    continue;
                }
                string? parent = Path.GetDirectoryName(destPath);
                if (!string.IsNullOrEmpty(parent)) Directory.CreateDirectory(parent);
                entry.ExtractToFile(destPath, overwrite: true);
            }
        }

        internal static AppConfig RestoreBackupZip(string zipPath)
        {
            string tempDir = Path.Combine(Path.GetTempPath(), "UfwCtlRestore_" + Guid.NewGuid().ToString("N"));
            Directory.CreateDirectory(tempDir);
            try
            {
                SafeExtractZipToDirectory(zipPath, tempDir);
                string cfgSrc = Path.Combine(tempDir, Path.GetFileName(AppPaths.ConfigFilePath));
                if (File.Exists(cfgSrc))
                    File.Copy(cfgSrc, AppPaths.ConfigFilePath, true);

                string hostsSrc = Path.Combine(tempDir, Path.GetFileName(AppPaths.HostsBlocklistCachePath));
                if (File.Exists(hostsSrc))
                    File.Copy(hostsSrc, AppPaths.HostsBlocklistCachePath, true);

                foreach (string hist in Directory.GetFiles(tempDir, "ufw-history-*.jsonl"))
                    File.Copy(hist, Path.Combine(AppPaths.DataPath, Path.GetFileName(hist)), true);

                return AppConfigStore.Load();
            }
            finally
            {
                try { Directory.Delete(tempDir, true); } catch { }
            }
        }
    }
}

