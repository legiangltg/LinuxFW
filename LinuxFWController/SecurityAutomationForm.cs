using System;
using System.Drawing;
using System.Threading.Tasks;
using System.Windows.Forms;

namespace LinuxFWController
{
    internal sealed class SecurityAutomationForm : Form
    {
        private readonly SshLinuxFwClient Ssh;
        private readonly LinuxFwServerConfig ServerCfg;

        private readonly CheckBox chkAutoBan, chkProtectLan, chkWebhook, chkAlertBan, chkAlertHash, chkAlertScan;
        private readonly NumericUpDown numThresh, numWindowSec, numBanMins, numCooldownSec;
        private readonly TextBox txtBanWhitelist, txtWebhookUrl;

        public SecurityAutomationForm(LinuxFwServerConfig serverCfg, AppConfig uiCfg, SshLinuxFwClient ssh)
        {
            ServerCfg = serverCfg;
            Ssh = ssh;
            this.Text = Utils.T("Auto-Ban & Security Webhook Alerts - LinuxFW", "Tự động Cấm IP & Cảnh báo Webhook - LinuxFW");
            this.Icon = AppIcons.ShieldBlue;
            this.FormBorderStyle = FormBorderStyle.FixedDialog;
            this.MaximizeBox = false;
            this.MinimizeBox = false;
            this.StartPosition = FormStartPosition.CenterParent;
            this.ClientSize = new Size(545, 456);

            // Group 1: Auto-Ban Brute Force
            var grpBan = new GroupBox { Text = Utils.T("Fail2Ban-Style Auto-Ban (Brute-Force / Port Scan)", "Tự động cấm IP tấn công / Brute-Force"), Location = new Point(12, 12), Size = new Size(521, 188) };
            chkAutoBan = new CheckBox { Text = Utils.T("Enable automatic temporary IP ban on repeated blocked hits", "Bật tự động cấm IP tạm thời khi bị chặn lặp lại nhiều lần"), Location = new Point(14, 24), AutoSize = true, Checked = serverCfg.AutoBan.Enabled };

            grpBan.Controls.Add(new Label { Text = Utils.T("Threshold (hits):", "Số lần chặn:"), Location = new Point(14, 58), AutoSize = true });
            numThresh = new NumericUpDown { Location = new Point(135, 55), Width = 75, Minimum = 3, Maximum = 1000, Value = Math.Max(3, Math.Min(1000, serverCfg.AutoBan.Threshold)) };

            grpBan.Controls.Add(new Label { Text = Utils.T("Window (sec):", "Trong (giây):"), Location = new Point(240, 58), AutoSize = true });
            numWindowSec = new NumericUpDown { Location = new Point(350, 55), Width = 75, Minimum = 5, Maximum = 3600, Value = Math.Max(5, Math.Min(3600, serverCfg.AutoBan.WindowSec)) };

            grpBan.Controls.Add(new Label { Text = Utils.T("Ban duration (mins):", "Thời gian cấm (phút):"), Location = new Point(14, 90), AutoSize = true });
            numBanMins = new NumericUpDown { Location = new Point(165, 87), Width = 75, Minimum = 1, Maximum = 10080, Value = Math.Max(1, Math.Min(10080, serverCfg.AutoBan.DurationMins)) };

            chkProtectLan = new CheckBox { Text = Utils.T("Protect LAN / private subnets from Auto-Ban", "Không tự cấm dải LAN / nội bộ (chống tự khóa)"), Location = new Point(14, 118), AutoSize = true, Checked = !serverCfg.AutoBan.AllowBanLan };

            grpBan.Controls.Add(new Label { Text = Utils.T("Whitelist IPs:", "IP miễn trừ:"), Location = new Point(14, 150), AutoSize = true });
            txtBanWhitelist = new TextBox { Location = new Point(110, 147), Width = 288, Text = serverCfg.AutoBan.WhitelistIps ?? "" };
            Utils.SetPlaceholder(txtBanWhitelist, "e.g. 203.0.113.10, 10.0.0.0/8");
            var btnAddMyIp = new Button { Text = Utils.T("+ My SSH IP", "+ IP máy này"), Location = new Point(404, 146), Size = new Size(103, 25), Enabled = Ssh.IsConnected };
            btnAddMyIp.Click += async (_, _) => await AddCurrentSshIpAsync(btnAddMyIp);

            grpBan.Controls.AddRange(new Control[] { chkAutoBan, numThresh, numWindowSec, numBanMins, chkProtectLan, txtBanWhitelist, btnAddMyIp });

            // Group 2: Webhook Alerts
            var grpHook = new GroupBox { Text = Utils.T("Webhook Alerts (Telegram / Discord / Slack / JSON)", "Cảnh báo bảo mật qua Webhook (Telegram / Discord / Slack)"), Location = new Point(12, 208), Size = new Size(521, 198) };
            chkWebhook = new CheckBox { Text = Utils.T("Enable real-time Webhook security alerts from linuxfw daemon", "Bật gửi cảnh báo tức thì từ daemon linuxfw"), Location = new Point(14, 24), AutoSize = true, Checked = serverCfg.Webhook.Enabled };

            grpHook.Controls.Add(new Label { Text = "Webhook URL:", Location = new Point(14, 56), AutoSize = true });
            txtWebhookUrl = new TextBox { Location = new Point(110, 53), Width = 395, Text = serverCfg.Webhook.Url ?? "" };

            var lblHint = new Label
            {
                Text = Utils.T("Telegram example: https://api.telegram.org/bot<TOKEN>/sendMessage?chat_id=<CHAT_ID>", "Ví dụ Telegram: https://api.telegram.org/bot<TOKEN>/sendMessage?chat_id=<CHAT_ID>"),
                Location = new Point(14, 80),
                Size = new Size(492, 18),
                ForeColor = SystemColors.GrayText,
                AutoEllipsis = true
            };

            chkAlertBan = new CheckBox { Text = Utils.T("Alert on Auto-Ban triggered", "Cảnh báo khi Auto-Ban khóa IP"), Location = new Point(14, 104), AutoSize = true, Checked = serverCfg.Webhook.AlertOnAutoBan };
            chkAlertHash = new CheckBox { Text = Utils.T("Alert on Exe SHA-256 Hash Guard mismatch", "Cảnh báo khi Hash Guard phát hiện file bị sửa"), Location = new Point(14, 130), AutoSize = true, Checked = serverCfg.Webhook.AlertOnHashGuard };
            chkAlertScan = new CheckBox { Text = Utils.T("Alert on port-scan / brute-force bursts", "Cảnh báo khi có dấu hiệu dò quét cổng"), Location = new Point(14, 156), AutoSize = true, Checked = serverCfg.Webhook.AlertOnPortScan };

            grpHook.Controls.Add(new Label { Text = Utils.T("Cooldown (s):", "Giãn cách (s):"), Location = new Point(325, 158), AutoSize = true });
            numCooldownSec = new NumericUpDown { Location = new Point(425, 154), Width = 80, Minimum = 5, Maximum = 3600, Value = Math.Max(5, Math.Min(3600, serverCfg.Webhook.MinIntervalSec)) };

            grpHook.Controls.AddRange(new Control[] { chkWebhook, txtWebhookUrl, lblHint, chkAlertBan, chkAlertHash, chkAlertScan, numCooldownSec });

            var btnTest = new Button { Text = Utils.T("Test Webhook", "Gửi thử Webhook"), Location = new Point(12, 416), Size = new Size(140, 30), Enabled = Ssh.IsConnected };
            btnTest.Click += async (_, _) => await TestWebhookAsync(btnTest);

            var btnOk = new Button { Text = Utils.T("Save", "Lưu"), Location = new Point(338, 416), Size = new Size(94, 30) };
            btnOk.Click += (_, _) => OnSave();
            var btnCancel = new Button { Text = Utils.T("Cancel", "Hủy"), DialogResult = DialogResult.Cancel, Location = new Point(440, 416), Size = new Size(93, 30) };
            this.AcceptButton = btnOk;
            this.CancelButton = btnCancel;

            Controls.AddRange(new Control[] { grpBan, grpHook, btnTest, btnOk, btnCancel });
            Utils.ApplyTheme(this, uiCfg);
        }

        private async Task TestWebhookAsync(Button btn)
        {
            string url = txtWebhookUrl.Text.Trim();
            if (string.IsNullOrEmpty(url))
            {
                MessageBox.Show(this, Utils.T("Enter Webhook URL first.", "Vui lòng nhập Webhook URL trước."), "LinuxFW Controller");
                return;
            }
            btn.Enabled = false;
            try
            {
                await Ssh.TestWebhookAsync(url);
                MessageBox.Show(this, Utils.T("Webhook delivered successfully from Linux host!", "Đã gửi thử Webhook thành công từ máy chủ Linux!"), "LinuxFW Controller", MessageBoxButtons.OK, MessageBoxIcon.Information);
            }
            catch (Exception ex) { MessageBox.Show(this, ex.Message, "LinuxFW Controller", MessageBoxButtons.OK, MessageBoxIcon.Error); }
            finally { if (!IsDisposed) btn.Enabled = Ssh.IsConnected; }
        }

        private async Task AddCurrentSshIpAsync(Button btn)
        {
            if (!Ssh.IsConnected) return;
            btn.Enabled = false;
            try
            {
                var r = await Ssh.RunCommandAsync("printf '%s' \"${SSH_CLIENT%% *}\"", asRoot: false, timeoutSec: 8);
                string ip = (r.StdOut ?? "").Trim();
                if (string.IsNullOrEmpty(ip))
                {
                    var r2 = await Ssh.RunCommandAsync("who am i 2>/dev/null | sed -n 's/.*(\\(.*\\)).*/\\1/p' | head -n1", asRoot: false, timeoutSec: 8);
                    ip = (r2.StdOut ?? "").Trim();
                }
                if (IsDisposed) return;
                if (string.IsNullOrEmpty(ip))
                {
                    MessageBox.Show(this, Utils.T("Could not detect current SSH client IP.", "Không xác định được IP SSH đang kết nối."), "LinuxFW Controller");
                    return;
                }
                var cur = txtBanWhitelist.Text.Split(new[] { ',', ';', ' ' }, StringSplitOptions.RemoveEmptyEntries);
                if (!System.Linq.Enumerable.Contains(cur, ip, StringComparer.OrdinalIgnoreCase))
                    txtBanWhitelist.Text = string.IsNullOrWhiteSpace(txtBanWhitelist.Text) ? ip : $"{txtBanWhitelist.Text.Trim()}, {ip}";
            }
            catch (Exception ex) { if (!IsDisposed) MessageBox.Show(this, ex.Message, "LinuxFW Controller"); }
            finally { if (!IsDisposed) btn.Enabled = Ssh.IsConnected; }
        }

        private void OnSave()
        {
            ServerCfg.AutoBan.Enabled = chkAutoBan.Checked;
            ServerCfg.AutoBan.Threshold = (int)numThresh.Value;
            ServerCfg.AutoBan.WindowSec = (int)numWindowSec.Value;
            ServerCfg.AutoBan.DurationMins = (int)numBanMins.Value;
            ServerCfg.AutoBan.AllowBanLan = !chkProtectLan.Checked;
            ServerCfg.AutoBan.WhitelistIps = txtBanWhitelist.Text.Trim();

            ServerCfg.Webhook.Enabled = chkWebhook.Checked;
            ServerCfg.Webhook.Url = txtWebhookUrl.Text.Trim();
            ServerCfg.Webhook.AlertOnAutoBan = chkAlertBan.Checked;
            ServerCfg.Webhook.AlertOnHashGuard = chkAlertHash.Checked;
            ServerCfg.Webhook.AlertOnPortScan = chkAlertScan.Checked;
            ServerCfg.Webhook.MinIntervalSec = (int)numCooldownSec.Value;
            DialogResult = DialogResult.OK;
            Close();
        }
    }
}
