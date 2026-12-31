using System;
using System.Runtime.InteropServices;
using System.Threading;
using System.Windows.Forms;

namespace LinuxFWController
{
    internal static class Program
    {
        internal static bool RestartOnQuit { get; set; }

        [DllImport("user32.dll")]
        private static extern bool SetProcessDPIAware();

        [STAThread]
        private static void Main()
        {
            try { SetProcessDPIAware(); } catch { }
            Application.EnableVisualStyles();
            Application.SetCompatibleTextRenderingDefault(false);
            Application.SetUnhandledExceptionMode(UnhandledExceptionMode.CatchException);
            Application.ThreadException += (_, e) =>
            {
                Utils.LogError("UI ThreadException", e.Exception);
                MessageBox.Show(e.Exception.Message, "LinuxFW Controller", MessageBoxButtons.OK, MessageBoxIcon.Error);
            };
            AppDomain.CurrentDomain.UnhandledException += (_, e) =>
            {
                if (e.ExceptionObject is Exception ex) Utils.LogError("UnhandledException", ex);
            };

            var cfg = AppConfigStore.Load();
            using (var mutex = new Mutex(true, "LinuxFWControllerPortableSingleton", out bool created))
            using (var wakeEvent = new EventWaitHandle(false, EventResetMode.AutoReset, "LinuxFWControllerShowMainEvent"))
            {
                if (!created)
                {
                    try
                    {
                        using var existing = EventWaitHandle.OpenExisting("LinuxFWControllerShowMainEvent");
                        existing.Set();
                    }
                    catch
                    {
                        MessageBox.Show(Utils.T("LinuxFW Controller is already running.", "LinuxFW Controller đang chạy (xem ở thanh tác vụ hoặc khay hệ thống)."), "LinuxFW Controller", MessageBoxButtons.OK, MessageBoxIcon.Information);
                    }
                    return;
                }
                if (PasswordLock.HasPassword) PasswordLock.Locked = true;
                using var main = new MainForm(cfg);
                RegisteredWaitHandle? waitReg = ThreadPool.RegisterWaitForSingleObject(wakeEvent, (_, _) => main.BringToFrontFromExternalSignal(), null, -1, executeOnlyOnce: false);
                try
                {
                    Application.Run(main);
                }
                finally
                {
                    waitReg.Unregister(null);
                }
            }
            if (RestartOnQuit)
            {
                try { System.Diagnostics.Process.Start(AppPaths.ExecutablePath); } catch { }
            }
        }
    }
}
