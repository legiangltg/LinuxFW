using System;
using System.Threading;
using System.Windows.Forms;

namespace LinuxFWController
{
    internal static class Program
    {
        internal static bool RestartOnQuit { get; set; }

        [STAThread]
        private static void Main()
        {
            using (var mutex = new Mutex(true, "LinuxFWControllerPortableSingleton", out bool created))
            {
                if (!created)
                {
                    MessageBox.Show("LinuxFW Controller is already running.", "LinuxFW Controller", MessageBoxButtons.OK, MessageBoxIcon.Information);
                    return;
                }
                Application.EnableVisualStyles();
                Application.SetCompatibleTextRenderingDefault(false);
                var cfg = AppConfigStore.Load();
                if (PasswordLock.HasPassword) PasswordLock.Locked = true;
                using var main = new MainForm(cfg);
                Application.Run(main);
            }
            if (RestartOnQuit)
            {
                try { System.Diagnostics.Process.Start(AppPaths.ExecutablePath); } catch { }
            }
        }
    }
}
