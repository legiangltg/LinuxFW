using System;
using System.Collections.Generic;
using System.Drawing;
using System.Linq;
using System.Threading.Tasks;
using System.Windows.Forms;

namespace LinuxFWController
{
    internal sealed class DiagnosticsForm : Form
    {
        private readonly AppConfig Config;
        private readonly SshLinuxFwClient Ssh;
        private readonly ComboBox cmbDir, cmbProto;
        private readonly CheckBox chkDockerForward;
        private readonly TextBox txtApp, txtService, txtRemoteIp, txtLocalPort, txtRemotePort, txtIface, txtRawView;
        private readonly Label lblEvalVerdict;

        public DiagnosticsForm(AppConfig cfg, SshLinuxFwClient ssh)
        {
            Config = cfg;
            Ssh = ssh;
            this.Text = Utils.T("Packet Simulator & Live Firewall Audit - LinuxFW", "Giả lập kiểm tra Rule & Xem nftables - LinuxFW");
            this.Icon = AppIcons.ShieldBlue;
            this.StartPosition = FormStartPosition.CenterParent;
            this.ClientSize = new Size(880, 560);
            this.MinimumSize = new Size(720, 440);
            this.KeyPreview = true;

            var tabs = new TabControl { Location = new Point(12, 12), Size = new Size(856, 496), Anchor = AnchorStyles.Top | AnchorStyles.Bottom | AnchorStyles.Left | AnchorStyles.Right };

            // Tab 1: Packet Simulator
            var tpSim = new TabPage(Utils.T("Packet Rule Simulator (Eval)", "Giả lập kiểm tra gói tin (Eval)"));
            int y = 16;
            tpSim.Controls.Add(new Label { Text = Utils.T("Direction / Proto:", "Chiều / Giao thức:"), Location = new Point(14, y + 3), AutoSize = true });
            cmbDir = new ComboBox { Location = new Point(150, y), Width = 155, DropDownStyle = ComboBoxStyle.DropDownList };
            cmbDir.Items.AddRange(new object[]
            {
                Utils.T("⬇ Inbound (IN)", "⬇ Chiều Vào (IN)"),
                Utils.T("⬆ Outbound (OUT)", "⬆ Chiều Ra (OUT)")
            });
            cmbDir.SelectedIndex = 0;
            cmbProto = new ComboBox { Location = new Point(312, y), Width = 106, DropDownStyle = ComboBoxStyle.DropDownList };
            cmbProto.Items.AddRange(new object[] { "TCP", "UDP", "RAW" }); cmbProto.SelectedIndex = 0;
            chkDockerForward = new CheckBox { Text = Utils.T("Docker Forwarded Packet", "Gói Docker Forward"), Location = new Point(432, y + 2), AutoSize = true };
            y += 34;

            tpSim.Controls.Add(new Label { Text = Utils.T("Exe Path:", "Đường dẫn App:"), Location = new Point(14, y + 3), AutoSize = true });
            txtApp = new TextBox { Location = new Point(150, y), Width = 420 };
            y += 32;

            tpSim.Controls.Add(new Label { Text = Utils.T("Service Unit:", "Dịch vụ systemd:"), Location = new Point(14, y + 3), AutoSize = true });
            txtService = new TextBox { Location = new Point(150, y), Width = 420 };
            y += 32;

            tpSim.Controls.Add(new Label { Text = Utils.T("Remote IP:", "IP nguồn / đích:"), Location = new Point(14, y + 3), AutoSize = true });
            txtRemoteIp = new TextBox { Location = new Point(150, y), Width = 240, Text = "8.8.8.8" };
            tpSim.Controls.Add(new Label { Text = Utils.T("Interface:", "Card:"), Location = new Point(402, y + 3), AutoSize = true });
            txtIface = new TextBox { Location = new Point(450, y), Width = 120, Text = "eth0" };
            y += 32;

            tpSim.Controls.Add(new Label { Text = Utils.T("Local Port:", "Cổng nội bộ:"), Location = new Point(14, y + 3), AutoSize = true });
            txtLocalPort = new TextBox { Location = new Point(150, y), Width = 140, Text = "3005" };
            tpSim.Controls.Add(new Label { Text = Utils.T("Remote Port:", "Cổng từ xa:"), Location = new Point(304, y + 3), AutoSize = true });
            txtRemotePort = new TextBox { Location = new Point(400, y), Width = 170, Text = "443" };
            y += 40;

            var btnEval = new Button { Text = Utils.T("Run Simulation", "Kiểm tra kết quả (Eval)"), Location = new Point(150, y), Size = new Size(200, 32), Image = AppIcons.InfoBitmap, TextImageRelation = TextImageRelation.ImageBeforeText };
            btnEval.Click += async (_, _) => await RunEvalAsync();
            y += 46;

            lblEvalVerdict = new Label { Location = new Point(14, y), Size = new Size(810, 120), Font = new Font(this.Font.FontFamily, 10.5f, FontStyle.Bold), BorderStyle = BorderStyle.FixedSingle, Padding = new Padding(10), Anchor = AnchorStyles.Top | AnchorStyles.Left | AnchorStyles.Right };
            tpSim.Controls.AddRange(new Control[] { cmbDir, cmbProto, chkDockerForward, txtApp, txtService, txtRemoteIp, txtIface, txtLocalPort, txtRemotePort, btnEval, lblEvalVerdict });

            // Tab 2: Raw nftables / UFW / firewalld / Docker
            var tpRaw = new TabPage(Utils.T("Live nftables / UFW / Docker", "Xem nftables / UFW / Docker"));
            txtRawView = new TextBox { Location = new Point(8, 8), Size = new Size(832, 416), Anchor = AnchorStyles.Top | AnchorStyles.Bottom | AnchorStyles.Left | AnchorStyles.Right, Multiline = true, ReadOnly = true, ScrollBars = ScrollBars.Both, WordWrap = false, Font = new Font("Consolas", 9f) };
            var btnRefreshRaw = new Button { Text = Utils.T("Refresh Raw State", "Tải lại từ Linux"), Location = new Point(8, 430), Size = new Size(160, 28), Anchor = AnchorStyles.Bottom | AnchorStyles.Left };
            btnRefreshRaw.Click += async (_, _) => await LoadRawAsync();
            var btnCopyRaw = new Button { Text = Utils.T("Copy All", "Sao chép"), Location = new Point(176, 430), Size = new Size(110, 28), Anchor = AnchorStyles.Bottom | AnchorStyles.Left };
            btnCopyRaw.Click += (_, _) => { if (!string.IsNullOrEmpty(txtRawView.Text)) Clipboard.SetText(txtRawView.Text); };
            tpRaw.Controls.AddRange(new Control[] { txtRawView, btnRefreshRaw, btnCopyRaw });

            tabs.TabPages.AddRange(new[] { tpSim, tpRaw });
            var btnClose = new Button { Text = Utils.T("Close", "Đóng"), DialogResult = DialogResult.OK, Location = new Point(774, 518), Size = new Size(94, 30), Anchor = AnchorStyles.Bottom | AnchorStyles.Right };
            this.CancelButton = btnClose;

            Controls.AddRange(new Control[] { tabs, btnClose });
            this.KeyDown += async (_, e) => { if (e.KeyCode == Keys.F5) { e.Handled = true; await LoadRawAsync(); } };
            Utils.ApplyTheme(this, cfg);
            _ = LoadRawAsync();
        }

        private async Task RunEvalAsync()
        {
            if (!Ssh.IsConnected) return;
            int.TryParse(txtLocalPort.Text.Trim(), out int lp);
            int.TryParse(txtRemotePort.Text.Trim(), out int rp);
            try
            {
                var res = await Ssh.EvalPacketAsync(new PacketSimulateContext
                {
                    Direction = cmbDir.SelectedIndex == 1 ? "Out" : "In",
                    Protocol = cmbProto.SelectedItem?.ToString() ?? "TCP",
                    IsForwarded = chkDockerForward.Checked,
                    ExePath = txtApp.Text.Trim(),
                    ServiceUnit = txtService.Text.Trim(),
                    RemoteIP = txtRemoteIp.Text.Trim(),
                    LocalPort = lp,
                    RemotePort = rp,
                    InterfaceName = txtIface.Text.Trim()
                });
                bool dark = Utils.IsDarkModeActive(Config);
                lblEvalVerdict.ForeColor = res.Allow
                    ? (dark ? Color.LightGreen : Color.ForestGreen)
                    : (dark ? Color.LightCoral : Color.Crimson);
                lblEvalVerdict.Text = Utils.T(
                    $"Verdict: {(res.Allow ? "ALLOW" : "BLOCK")}\nReason: {res.ReasonLabel}\nWeight: {res.Weight} | Matched Rule ID: {(string.IsNullOrEmpty(res.MatchedID) ? "(default)" : res.MatchedID)}",
                    $"Kết quả: {(res.Allow ? "CHO PHÉP (ALLOW)" : "CHẶN (BLOCK)")}\nLý do khớp: {res.ReasonLabel}\nTrọng số: {res.Weight} | Rule ID: {(string.IsNullOrEmpty(res.MatchedID) ? "(mặc định)" : res.MatchedID)}");
            }
            catch (Exception ex) { lblEvalVerdict.Text = ex.Message; }
        }

        private async Task LoadRawAsync()
        {
            if (!Ssh.IsConnected) { txtRawView.Text = Utils.T("SSH not connected.", "Chưa kết nối SSH."); return; }
            try
            {
                string raw = await Ssh.InspectRawFirewallAsync();
                if (!IsDisposed) txtRawView.Text = raw.Replace("\r\n", "\n").Replace("\n", "\r\n");
            }
            catch (Exception ex) { if (!IsDisposed) txtRawView.Text = ex.Message; }
        }
    }

    internal sealed class SnapshotsAndSyncForm : Form
    {
        private readonly AppConfig Config;
        private readonly SshLinuxFwClient Ssh;
        private readonly LinuxFwServerConfig CurrentServerConfig;
        private readonly ListView lvSnaps, lvHosts;
        private readonly CheckBox chkPushApps, chkPushLan, chkPushBlocklists, chkPushSched, chkPushSec;
        private readonly TextBox txtSyncLog;

        public bool RolledBack { get; private set; }

        public SnapshotsAndSyncForm(LinuxFwServerConfig serverCfg, AppConfig uiCfg, SshLinuxFwClient ssh)
        {
            CurrentServerConfig = serverCfg;
            Config = uiCfg;
            Ssh = ssh;
            this.Text = Utils.T("Server Rollback Snapshots & Multi-Server Sync - LinuxFW", "Khôi phục Snapshot & Đồng bộ nhiều Server - LinuxFW");
            this.Icon = AppIcons.ShieldBlue;
            this.StartPosition = FormStartPosition.CenterParent;
            this.ClientSize = new Size(820, 520);
            this.MinimumSize = new Size(700, 440);
            this.KeyPreview = true;

            var tabs = new TabControl { Location = new Point(12, 12), Size = new Size(796, 456), Anchor = AnchorStyles.Top | AnchorStyles.Bottom | AnchorStyles.Left | AnchorStyles.Right };

            // Tab 1: Server Snapshots
            var tpSnap = new TabPage(Utils.T("Linux Config Snapshots (Rollback)", "Khôi phục cấu hình Linux (Snapshots)"));
            lvSnaps = new ListView { Location = new Point(8, 8), Size = new Size(772, 372), Anchor = AnchorStyles.Top | AnchorStyles.Bottom | AnchorStyles.Left | AnchorStyles.Right, View = View.Details, FullRowSelect = true, GridLines = true };
            lvSnaps.Columns.Add(Utils.T("Snapshot File", "Tên Snapshot"), 310);
            lvSnaps.Columns.Add(Utils.T("Saved At (Local)", "Thời điểm lưu"), 200);
            lvSnaps.Columns.Add(Utils.T("Size", "Dung lượng"), 120);
            var btnRollback = new Button { Text = Utils.T("Rollback Selected Snapshot", "Khôi phục bản đã chọn"), Location = new Point(8, 388), Size = new Size(210, 30), Anchor = AnchorStyles.Bottom | AnchorStyles.Left, Image = AppIcons.RefreshBitmap, TextImageRelation = TextImageRelation.ImageBeforeText };
            btnRollback.Click += async (_, _) => await RollbackAsync();
            var btnRefSnap = new Button { Text = Utils.T("Refresh", "Làm mới"), Location = new Point(226, 388), Size = new Size(100, 30), Anchor = AnchorStyles.Bottom | AnchorStyles.Left };
            btnRefSnap.Click += async (_, _) => await LoadSnapshotsAsync();
            tpSnap.Controls.AddRange(new Control[] { lvSnaps, btnRollback, btnRefSnap });

            // Tab 2: Push rules to other servers
            var tpSync = new TabPage(Utils.T("Push Rules to Other Linux Servers", "Đồng bộ quy tắc sang Server khác"));
            tpSync.Controls.Add(new Label { Text = Utils.T("Target SSH hosts (keeps each server's SSH port & mode):", "Chọn máy chủ đích (giữ nguyên cổng SSH bảo vệ & mode riêng):"), Location = new Point(10, 10), AutoSize = true });
            lvHosts = new ListView { Location = new Point(10, 32), Size = new Size(770, 168), Anchor = AnchorStyles.Top | AnchorStyles.Bottom | AnchorStyles.Left | AnchorStyles.Right, View = View.Details, CheckBoxes = true, FullRowSelect = true, GridLines = true };
            lvHosts.Columns.Add("Host", 320); lvHosts.Columns.Add("SSH Port", 90); lvHosts.Columns.Add("Safe SSH", 90);
            var activeId = Config.GetActiveHost()?.Id;
            foreach (var h in Config.Hosts)
            {
                if (h.Id == activeId) continue;
                lvHosts.Items.Add(new ListViewItem(new[] { h.ToString(), h.Port.ToString(), h.ProtectedSshPort.ToString() }) { Tag = h });
            }

            var flpPush = new FlowLayoutPanel { Location = new Point(10, 208), Size = new Size(770, 50), Anchor = AnchorStyles.Bottom | AnchorStyles.Left | AnchorStyles.Right, WrapContents = true, Padding = new Padding(0) };
            chkPushApps = new CheckBox { Text = Utils.T("App & Port Rules", "Quy tắc App & Cổng"), AutoSize = true, Checked = true, Margin = new Padding(0, 2, 12, 2) };
            chkPushLan = new CheckBox { Text = "IP / LAN / GeoIP + Docker", AutoSize = true, Checked = true, Margin = new Padding(0, 2, 12, 2) };
            chkPushBlocklists = new CheckBox { Text = "Blocklists", AutoSize = true, Checked = true, Margin = new Padding(0, 2, 12, 2) };
            chkPushSched = new CheckBox { Text = Utils.T("Schedules", "Lịch trình"), AutoSize = true, Checked = true, Margin = new Padding(0, 2, 12, 2) };
            chkPushSec = new CheckBox { Text = Utils.T("Ping / Auto-Ban & Webhook", "Ping / Auto-Ban & Webhook"), AutoSize = true, Checked = false, Margin = new Padding(0, 2, 0, 2) };
            flpPush.Controls.AddRange(new Control[] { chkPushApps, chkPushLan, chkPushBlocklists, chkPushSched, chkPushSec });

            var btnPush = new Button { Text = Utils.T("Push to Checked Servers", "Đẩy quy tắc sang các Server đã chọn"), Location = new Point(10, 264), Size = new Size(270, 30), Anchor = AnchorStyles.Bottom | AnchorStyles.Left, Image = AppIcons.AddBitmap, TextImageRelation = TextImageRelation.ImageBeforeText };
            btnPush.Click += async (_, _) => await PushToTargetsAsync(btnPush);

            txtSyncLog = new TextBox { Location = new Point(10, 300), Size = new Size(770, 118), Anchor = AnchorStyles.Bottom | AnchorStyles.Left | AnchorStyles.Right, Multiline = true, ReadOnly = true, ScrollBars = ScrollBars.Vertical };
            tpSync.Controls.AddRange(new Control[] { lvHosts, flpPush, btnPush, txtSyncLog });

            tabs.TabPages.AddRange(new[] { tpSnap, tpSync });
            var btnClose = new Button { Text = Utils.T("Close", "Đóng"), DialogResult = DialogResult.OK, Location = new Point(714, 478), Size = new Size(94, 30), Anchor = AnchorStyles.Bottom | AnchorStyles.Right };
            this.CancelButton = btnClose;

            Controls.AddRange(new Control[] { tabs, btnClose });
            this.KeyDown += async (_, e) => { if (e.KeyCode == Keys.F5) { e.Handled = true; await LoadSnapshotsAsync(); } };
            Utils.ApplyTheme(this, uiCfg, lvSnaps, lvHosts);
            _ = LoadSnapshotsAsync();
        }

        private async Task LoadSnapshotsAsync()
        {
            if (!Ssh.IsConnected) return;
            try
            {
                var snaps = await Ssh.ListServerBackupsAsync();
                if (IsDisposed) return;
                lvSnaps.BeginUpdate(); lvSnaps.Items.Clear();
                foreach (var s in snaps)
                    lvSnaps.Items.Add(new ListViewItem(new[] { s.Name, s.ModTime.ToLocalTime().ToString("yyyy-MM-dd HH:mm:ss"), Utils.FormatByteCount(s.SizeBytes) }) { Tag = s });
                lvSnaps.EndUpdate();
            }
            catch { }
        }

        private async Task RollbackAsync()
        {
            if (!Ssh.IsConnected || lvSnaps.SelectedItems.Count != 1 || lvSnaps.SelectedItems[0].Tag is not ConfigSnapshotInfo snap) return;
            if (MessageBox.Show(this, Utils.T($"Restore server firewall config from snapshot '{snap.Name}'?", $"Khôi phục cấu hình tường lửa từ snapshot '{snap.Name}'?"), "LinuxFW Controller", MessageBoxButtons.YesNo, MessageBoxIcon.Question) != DialogResult.Yes)
                return;
            try
            {
                await Ssh.RestoreServerBackupAsync(snap.Name);
                RolledBack = true;
                MessageBox.Show(this, Utils.T("Snapshot restored and applied!", "Đã khôi phục snapshot và áp dụng thành công!"), "LinuxFW Controller", MessageBoxButtons.OK, MessageBoxIcon.Information);
            }
            catch (Exception ex) { MessageBox.Show(this, ex.Message, "LinuxFW Controller", MessageBoxButtons.OK, MessageBoxIcon.Error); }
        }

        private async Task PushToTargetsAsync(Button btn)
        {
            var targets = new List<SshHostProfile>();
            foreach (ListViewItem li in lvHosts.CheckedItems)
                if (li.Tag is SshHostProfile h) targets.Add(h);
            if (targets.Count == 0)
            {
                MessageBox.Show(this, Utils.T("Check at least one target server.", "Vui lòng tích chọn ít nhất 1 máy chủ đích."), "LinuxFW Controller");
                return;
            }
            btn.Enabled = false;
            txtSyncLog.Clear();
            try
            {
                foreach (var h in targets)
                {
                    txtSyncLog.AppendText($"-> {h} ... ");
                    try
                    {
                        using var cli = new SshLinuxFwClient();
                        await cli.ConnectAsync(h);
                        var st = await cli.GetStatusAsync();
                        var dst = st.Config;
                        FleetSyncHelper.CopySelectedSections(
                            CurrentServerConfig, dst,
                            apps: chkPushApps.Checked,
                            lan: chkPushLan.Checked,
                            docker: chkPushLan.Checked,
                            blocklists: chkPushBlocklists.Checked,
                            schedules: chkPushSched.Checked,
                            security: chkPushSec.Checked,
                            keepTargetSshAndMode: true);
                        await cli.PushServerConfigAsync(dst, markMutation: false);
                        txtSyncLog.AppendText("OK\r\n");
                    }
                    catch (Exception ex)
                    {
                        txtSyncLog.AppendText($"FAILED: {ex.Message}\r\n");
                    }
                }
            }
            finally { if (!IsDisposed) btn.Enabled = true; }
        }
    }
}
