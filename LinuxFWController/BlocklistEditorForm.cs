using System;
using System.Collections.Generic;
using System.Drawing;
using System.IO;
using System.Runtime.InteropServices;
using System.Text;
using System.Threading.Tasks;
using System.Windows.Forms;

namespace LinuxFWController
{
    internal sealed class BlocklistEditorForm : Form
    {
        private const int EM_LINESCROLL = 0x00B6;
        private const int EM_GETFIRSTVISIBLELINE = 0x00CE;

        [DllImport("user32.dll", CharSet = CharSet.Auto)]
        private static extern IntPtr SendMessage(IntPtr hWnd, int msg, IntPtr wParam, IntPtr lParam);

        private sealed class IntervalOption
        {
            public int Hours { get; }
            private readonly string Label;
            public IntervalOption(int hours, string label) { Hours = hours; Label = label; }
            public override string ToString() => Label;
        }

        private readonly AppConfig Config;
        private readonly SshLinuxFwClient Ssh;

        private readonly CheckBox chkEnableBlocklists;
        private readonly Label lblStatus;
        private readonly TabControl tabs;

        // Tab 1: Domains / Hosts
        private readonly CheckBox chkEnableHosts;
        private readonly TextBox txtAddDomain, txtSearch, txtHosts;
        private readonly Button btnAddDomain, btnFindNext, btnRemoveMatching, btnImportUrlHosts, btnImportFileHosts;
        private readonly Label lblHostsStats;

        // Tab 2: Ports & IPs
        private readonly CheckBox chkEnablePortBlocklist;
        private readonly TextBox txtPorts, txtIps;
        private readonly Button btnDefaultPorts, btnImportUrlIps, btnImportFileIps;

        // Tab 3: Subscriptions & Auto-Update
        private readonly ComboBox cmbAutoUpdate;
        private readonly ListView listSubs;
        private readonly Button btnSubAdd, btnSubRemove, btnSubUpdateNow;
        private readonly List<BlocklistSubscription> WorkingSubscriptions = new();
        private bool SuppressSubEvents;

        private readonly Button btnReload, btnSave;

        public BlocklistEditorForm(AppConfig cfg, SshLinuxFwClient ssh)
        {
            Config = cfg;
            Ssh = ssh;
            BlocklistSyncHelper.EnsureDefaultFeeds(Config.Subscriptions);

            this.Text = Utils.T("Blocklists & Domains Editor - LinuxFW", "Soạn thảo Blocklists & Tên miền - LinuxFW");
            this.Icon = AppIcons.ShieldBlue;
            this.StartPosition = FormStartPosition.CenterParent;
            this.ClientSize = new Size(910, 620);
            this.MinimumSize = new Size(780, 500);
            this.KeyPreview = true;

            chkEnableBlocklists = new CheckBox
            {
                Text = Utils.T("Enable \"Block from Blocklists\" (In & Out)", "Bật \"Chặn thêm từ Blocklists\" (Chiều Vào & Chiều Ra)"),
                Location = new Point(14, 12),
                AutoSize = true
            };
            chkEnableBlocklists.CheckedChanged += (_, _) => UpdateEnabledState();

            lblStatus = new Label
            {
                Location = new Point(420, 14),
                Size = new Size(476, 20),
                Anchor = AnchorStyles.Top | AnchorStyles.Left | AnchorStyles.Right,
                TextAlign = ContentAlignment.MiddleRight,
                AutoEllipsis = true
            };

            tabs = new TabControl
            {
                Location = new Point(12, 40),
                Size = new Size(886, 526),
                Anchor = AnchorStyles.Top | AnchorStyles.Bottom | AnchorStyles.Left | AnchorStyles.Right
            };

            var tpDom = new TabPage(Utils.T("Domain / Hosts Blocklist (/etc/hosts)", "Danh sách Tên miền / Hosts (/etc/hosts)"));
            var tpIpPort = new TabPage(Utils.T("Ports & IP Blocklists", "Danh sách chặn Cổng & IP"));
            var tpSubs = new TabPage(Utils.T("URL Subscriptions & Auto-Update", "Nguồn URL tự cập nhật"));
            tabs.TabPages.AddRange(new[] { tpDom, tpIpPort, tpSubs });

            // --- Tab 1: Domains / Hosts ---
            chkEnableHosts = new CheckBox
            {
                Text = Utils.T("Enable Domain / Hosts blocklist (blocks Outbound DNS on Linux /etc/hosts)", "Bật danh sách chặn Tên miền / Hosts (chặn phân giải DNS chiều Ra trên /etc/hosts)"),
                Location = new Point(10, 10),
                AutoSize = true
            };

            tpDom.Controls.Add(new Label { Text = Utils.T("Add domain:", "Thêm miền:"), Location = new Point(10, 41), AutoSize = true });
            txtAddDomain = new TextBox { Location = new Point(92, 38), Size = new Size(246, 23) };
            Utils.SetPlaceholder(txtAddDomain, Utils.T("e.g. ads.example.com", "vd: ads.example.com"));
            txtAddDomain.KeyDown += (_, e) =>
            {
                if (e.KeyCode == Keys.Enter) { e.Handled = true; e.SuppressKeyPress = true; AddDomainFromInput(); }
            };
            btnAddDomain = new Button { Text = Utils.T("Add Domain", "Thêm tên miền"), Location = new Point(344, 37), Size = new Size(102, 25) };
            btnAddDomain.Click += (_, _) => AddDomainFromInput();

            tpDom.Controls.Add(new Label { Text = Utils.T("Search:", "Tìm:"), Location = new Point(458, 41), AutoSize = true });
            txtSearch = new TextBox { Location = new Point(504, 38), Size = new Size(166, 23), Anchor = AnchorStyles.Top | AnchorStyles.Left | AnchorStyles.Right };
            Utils.SetPlaceholder(txtSearch, Utils.T("Find domain... (Ctrl+F / F3)", "Tìm tên miền... (Ctrl+F / F3)"));
            txtSearch.KeyDown += (_, e) =>
            {
                if (e.KeyCode == Keys.Enter || e.KeyCode == Keys.F3) { e.Handled = true; e.SuppressKeyPress = true; FindNextInHosts(); }
            };
            btnFindNext = new Button { Text = Utils.T("Find Next", "Tìm tiếp"), Location = new Point(676, 37), Size = new Size(88, 25), Anchor = AnchorStyles.Top | AnchorStyles.Right };
            btnFindNext.Click += (_, _) => FindNextInHosts();
            btnRemoveMatching = new Button { Text = Utils.T("Remove Match", "Xóa dòng khớp"), Location = new Point(770, 37), Size = new Size(98, 25), Anchor = AnchorStyles.Top | AnchorStyles.Right };
            btnRemoveMatching.Click += (_, _) => RemoveMatchingLines();

            lblHostsStats = new Label
            {
                Location = new Point(10, 69),
                Size = new Size(495, 18),
                Anchor = AnchorStyles.Top | AnchorStyles.Left | AnchorStyles.Right,
                AutoEllipsis = true
            };
            var btnLoadBuiltIn = new Button { Text = Utils.T("Built-in Defaults", "Nạp mặc định"), Location = new Point(512, 66), Size = new Size(140, 25), Anchor = AnchorStyles.Top | AnchorStyles.Right };
            btnLoadBuiltIn.Click += (_, _) => LoadBuiltInDefaults();
            btnImportUrlHosts = new Button { Text = Utils.T("Load URL...", "Tải từ URL..."), Location = new Point(658, 66), Size = new Size(106, 25), Anchor = AnchorStyles.Top | AnchorStyles.Right };
            btnImportUrlHosts.Click += async (_, _) => await ImportHostsFromUrlAsync();
            btnImportFileHosts = new Button { Text = Utils.T("Import File...", "Nhập tệp..."), Location = new Point(770, 66), Size = new Size(98, 25), Anchor = AnchorStyles.Top | AnchorStyles.Right };
            btnImportFileHosts.Click += (_, _) => ImportHostsFromFile();

            txtHosts = new TextBox
            {
                Location = new Point(10, 96),
                Size = new Size(858, 394),
                Anchor = AnchorStyles.Top | AnchorStyles.Bottom | AnchorStyles.Left | AnchorStyles.Right,
                Multiline = true,
                WordWrap = false,
                ScrollBars = ScrollBars.Both,
                AcceptsReturn = true,
                AcceptsTab = true,
                HideSelection = false,
                MaxLength = 0,
                Font = new Font("Consolas", 9.5f)
            };
            txtHosts.TextChanged += (_, _) => UpdateHostsStatsLabel();
            txtHosts.KeyDown += (_, e) =>
            {
                if (e.KeyCode == Keys.F3) { e.Handled = true; e.SuppressKeyPress = true; FindNextInHosts(); }
            };

            tpDom.Controls.AddRange(new Control[]
            {
                chkEnableHosts, txtAddDomain, btnAddDomain, txtSearch, btnFindNext, btnRemoveMatching,
                lblHostsStats, btnLoadBuiltIn, btnImportUrlHosts, btnImportFileHosts, txtHosts
            });

            // --- Tab 2: Ports & IPs ---
            var tlpIpTop = new TableLayoutPanel
            {
                Location = new Point(12, 8),
                Size = new Size(854, 28),
                Anchor = AnchorStyles.Top | AnchorStyles.Left | AnchorStyles.Right,
                ColumnCount = 3,
                RowCount = 1,
                BackColor = Color.Transparent
            };
            tlpIpTop.ColumnStyles.Add(new ColumnStyle(SizeType.Percent, 100f));
            tlpIpTop.ColumnStyles.Add(new ColumnStyle(SizeType.AutoSize));
            tlpIpTop.ColumnStyles.Add(new ColumnStyle(SizeType.AutoSize));
            chkEnablePortBlocklist = new CheckBox
            {
                Text = Utils.T("Enable Kernel Port Blocklist (In & Out, TCP + UDP)", "Bật Cổng chặn tầng kernel nftables (Vào & Ra, TCP+UDP)"),
                Dock = DockStyle.Fill,
                AutoEllipsis = true
            };
            btnDefaultPorts = new Button { Text = Utils.T("Fill Malware Ports", "Nạp cổng nguy hiểm"), AutoSize = true, MinimumSize = new Size(138, 26), Height = 26, Margin = new Padding(6, 0, 6, 0) };
            btnDefaultPorts.Click += (_, _) => FillDefaultMalwarePorts();
            btnImportUrlIps = new Button { Text = Utils.T("Load IP URL...", "Tải IP từ URL..."), AutoSize = true, MinimumSize = new Size(138, 26), Height = 26, Margin = new Padding(0) };
            btnImportUrlIps.Click += async (_, _) => await ImportIpsFromUrlAsync();
            tlpIpTop.Controls.Add(chkEnablePortBlocklist, 0, 0);
            tlpIpTop.Controls.Add(btnDefaultPorts, 1, 0);
            tlpIpTop.Controls.Add(btnImportUrlIps, 2, 0);

            tpIpPort.Controls.Add(new Label
            {
                Text = Utils.T("Blocked Ports (comma-separated ports or ranges, e.g. 23,135,445,6000-6100):", "Cổng chặn tùy chỉnh (cổng hoặc dải cổng cách bằng dấu phẩy, vd: 23,135,445,6000-6100):"),
                Location = new Point(12, 42),
                Size = new Size(852, 18),
                Anchor = AnchorStyles.Top | AnchorStyles.Left | AnchorStyles.Right,
                AutoEllipsis = true
            });
            txtPorts = new TextBox { Location = new Point(12, 62), Size = new Size(852, 23), Anchor = AnchorStyles.Top | AnchorStyles.Left | AnchorStyles.Right };
            Utils.SetPlaceholder(txtPorts, "23,135,445,6000-6100");

            tpIpPort.Controls.Add(new Label
            {
                Text = Utils.T("Blocked IPs / CIDRs (In & Out, one per line or comma-separated, e.g. 203.0.113.5 or 198.51.100.0/24):", "IP / Dải CIDR chặn tùy chỉnh (In & Out, mỗi dòng một mục hoặc cách bằng dấu phẩy):"),
                Location = new Point(12, 96),
                Size = new Size(714, 18),
                Anchor = AnchorStyles.Top | AnchorStyles.Left | AnchorStyles.Right,
                AutoEllipsis = true
            });
            btnImportFileIps = new Button { Text = Utils.T("Import IP File...", "Nhập tệp IP..."), Location = new Point(734, 92), Size = new Size(130, 24), Anchor = AnchorStyles.Top | AnchorStyles.Right };
            btnImportFileIps.Click += (_, _) => ImportIpsFromFile();

            txtIps = new TextBox
            {
                Location = new Point(12, 120),
                Size = new Size(852, 368),
                Anchor = AnchorStyles.Top | AnchorStyles.Bottom | AnchorStyles.Left | AnchorStyles.Right,
                Multiline = true,
                WordWrap = false,
                ScrollBars = ScrollBars.Both,
                AcceptsReturn = true,
                Font = new Font("Consolas", 9.5f)
            };

            tpIpPort.Controls.AddRange(new Control[] { tlpIpTop, txtPorts, btnImportFileIps, txtIps });

            // --- Tab 3: Subscriptions ---
            var tlpSubTop = new TableLayoutPanel
            {
                Location = new Point(12, 8),
                Size = new Size(854, 30),
                Anchor = AnchorStyles.Top | AnchorStyles.Left | AnchorStyles.Right,
                ColumnCount = 5,
                RowCount = 1,
                BackColor = Color.Transparent
            };
            tlpSubTop.ColumnStyles.Add(new ColumnStyle(SizeType.AutoSize));
            tlpSubTop.ColumnStyles.Add(new ColumnStyle(SizeType.Percent, 100f));
            tlpSubTop.ColumnStyles.Add(new ColumnStyle(SizeType.AutoSize));
            tlpSubTop.ColumnStyles.Add(new ColumnStyle(SizeType.AutoSize));
            tlpSubTop.ColumnStyles.Add(new ColumnStyle(SizeType.AutoSize));

            var lblAutoUpd = new Label { Text = Utils.T("Auto-update schedule:", "Lịch tự cập nhật:"), AutoSize = true, Margin = new Padding(0, 6, 8, 0) };
            cmbAutoUpdate = new ComboBox { Dock = DockStyle.Fill, MaximumSize = new Size(260, 26), DropDownStyle = ComboBoxStyle.DropDownList, Margin = new Padding(0, 2, 10, 0) };
            cmbAutoUpdate.Items.AddRange(new object[]
            {
                new IntervalOption(0, Utils.T("Manual only", "Chỉ cập nhật thủ công")),
                new IntervalOption(24, Utils.T("Daily (every 24 hours)", "Hàng ngày (mỗi 24 giờ)")),
                new IntervalOption(168, Utils.T("Weekly (every 7 days)", "Hàng tuần (mỗi 7 ngày)"))
            });

            btnSubAdd = new Button { Text = Utils.T("Add Subscription...", "Thêm URL..."), AutoSize = true, MinimumSize = new Size(118, 26), Height = 26, Margin = new Padding(0, 1, 6, 0) };
            btnSubAdd.Click += (_, _) => AddSubscription();
            btnSubRemove = new Button { Text = Utils.T("Remove", "Xóa"), AutoSize = true, MinimumSize = new Size(74, 26), Height = 26, Margin = new Padding(0, 1, 6, 0) };
            btnSubRemove.Click += (_, _) => RemoveSelectedSubscriptions();
            btnSubUpdateNow = new Button { Text = Utils.T("Update Now", "Cập nhật ngay"), AutoSize = true, MinimumSize = new Size(114, 26), Height = 26, Margin = new Padding(0, 1, 0, 0) };
            btnSubUpdateNow.Click += async (_, _) => await SyncAllAsync();

            tlpSubTop.Controls.Add(lblAutoUpd, 0, 0);
            tlpSubTop.Controls.Add(cmbAutoUpdate, 1, 0);
            tlpSubTop.Controls.Add(btnSubAdd, 2, 0);
            tlpSubTop.Controls.Add(btnSubRemove, 3, 0);
            tlpSubTop.Controls.Add(btnSubUpdateNow, 4, 0);

            listSubs = new ListView
            {
                Location = new Point(12, 44),
                Size = new Size(854, 446),
                Anchor = AnchorStyles.Top | AnchorStyles.Bottom | AnchorStyles.Left | AnchorStyles.Right,
                View = View.Details,
                CheckBoxes = true,
                FullRowSelect = true,
                GridLines = true,
                HideSelection = false,
                MultiSelect = true
            };
            listSubs.Columns.Add(Utils.T("Name", "Tên nguồn"), 210);
            listSubs.Columns.Add(Utils.T("Target", "Loại"), 120);
            listSubs.Columns.Add("URL", 280);
            listSubs.Columns.Add(Utils.T("Last Updated", "Cập nhật gần nhất"), 135);
            listSubs.Columns.Add(Utils.T("Last Added", "Mục mới thêm"), 95);
            listSubs.ItemChecked += (_, e) =>
            {
                if (!SuppressSubEvents && e.Item.Tag is BlocklistSubscription sub)
                    sub.Enabled = e.Item.Checked;
            };
            Utils.SetDoubleBuffering(listSubs, true);
            ListViewSortHelper.Attach(listSubs, col => col switch { 3 => SortColumnKind.DateTime, 4 => SortColumnKind.Numeric, _ => SortColumnKind.Text });

            tpSubs.Controls.AddRange(new Control[] { tlpSubTop, listSubs });

            // --- Bottom buttons ---
            btnReload = new Button { Text = Utils.T("Reload", "Tải lại"), Location = new Point(12, 578), Size = new Size(96, 30), Anchor = AnchorStyles.Bottom | AnchorStyles.Left };
            btnReload.Click += async (_, _) => await LoadDataAsync();
            btnSave = new Button { Text = Utils.T("Save && Apply", "Lưu && Áp dụng"), Location = new Point(674, 578), Size = new Size(124, 30), Anchor = AnchorStyles.Bottom | AnchorStyles.Right, Image = AppIcons.AddBitmap, TextImageRelation = TextImageRelation.ImageBeforeText };
            btnSave.Click += async (_, _) => await SaveAndApplyAsync();
            var btnClose = new Button { Text = Utils.T("Close", "Đóng"), DialogResult = DialogResult.OK, Location = new Point(806, 578), Size = new Size(92, 30), Anchor = AnchorStyles.Bottom | AnchorStyles.Right };
            this.CancelButton = btnClose;

            Controls.AddRange(new Control[] { chkEnableBlocklists, lblStatus, tabs, btnReload, btnSave, btnClose });
            this.KeyDown += (_, e) =>
            {
                if (e.Control && e.KeyCode == Keys.F) { e.Handled = true; tabs.SelectedIndex = 0; txtSearch.Focus(); txtSearch.SelectAll(); }
            };
            Utils.ApplyTheme(this, cfg, listSubs);
            _ = LoadDataAsync();
        }

        private async Task LoadDataAsync()
        {
            WorkingSubscriptions.Clear();
            foreach (var s in Config.Subscriptions)
                WorkingSubscriptions.Add(Utils.DeepClone(s));
            SelectIntervalValue(Config.BlocklistSyncHours);
            RefreshSubscriptionsList();

            string hostsText = BlocklistSyncHelper.EnsureDefaultHostsCache();

            if (!Ssh.IsConnected)
            {
                txtHosts.Text = hostsText.Replace("\r\n", "\n").Replace("\n", "\r\n");
                chkEnableBlocklists.Checked = true;
                chkEnableHosts.Checked = true;
                chkEnablePortBlocklist.Checked = true;
                lblStatus.Text = Utils.T("Offline (SSH disconnected - showing cached Hosts)", "Chưa kết nối SSH (đang hiện Hosts lưu cục bộ)");
                UpdateHostsStatsLabel();
                UpdateEnabledState();
                return;
            }

            try
            {
                var st = await Ssh.GetStatusAsync();
                string remoteEtc = await Ssh.ReadRemoteFileAsync("/etc/hosts");
                if (IsDisposed) return;

                var bl = st.Config.Blocklists;
                chkEnableBlocklists.Checked = bl.EnableBlocklists;
                chkEnableHosts.Checked = bl.EnableHostsBlocklist;
                chkEnablePortBlocklist.Checked = bl.EnablePortBlocklist;
                txtPorts.Text = bl.CustomBlockedPorts ?? string.Empty;
                txtIps.Text = FormatIpsMultiline(bl.CustomBlockedIps ?? string.Empty);

                string remoteSection = BlocklistSyncHelper.ExtractCustomBlockSection(remoteEtc);
                if (!string.IsNullOrWhiteSpace(remoteSection))
                {
                    hostsText = remoteSection;
                    File.WriteAllText(AppPaths.HostsBlocklistCachePath, hostsText);
                }

                txtHosts.Text = hostsText.Replace("\r\n", "\n").Replace("\n", "\r\n");
                bool activeHosts = bl.EnableBlocklists && bl.EnableHostsBlocklist;
                lblStatus.Text = activeHosts
                    ? Utils.T("Blocklists Active (/etc/hosts + nftables)", "Blocklists ĐANG BẬT (/etc/hosts + nftables)")
                    : Utils.T("Hosts Blocklist Paused (cache preserved)", "Hosts Blocklist đang TẠM TẮT (vẫn giữ danh sách)");
            }
            catch (Exception ex)
            {
                if (!IsDisposed) lblStatus.Text = ex.Message;
            }
            UpdateHostsStatsLabel();
            UpdateEnabledState();
        }

        private void UpdateEnabledState()
        {
            bool m = chkEnableBlocklists.Checked;
            chkEnableHosts.Enabled = m;
            chkEnablePortBlocklist.Enabled = m;
            txtPorts.Enabled = m;
            txtIps.Enabled = m;
            btnDefaultPorts.Enabled = m;
            btnImportUrlIps.Enabled = m;
            btnImportFileIps.Enabled = m;
            cmbAutoUpdate.Enabled = m;
            listSubs.Enabled = m;
            btnSubAdd.Enabled = m;
            btnSubRemove.Enabled = m;
            btnSubUpdateNow.Enabled = m;
        }

        private void UpdateHostsStatsLabel()
        {
            int cnt = BlocklistSyncHelper.ParseDomainEntries(txtHosts.Text).Count;
            lblHostsStats.Text = Utils.T(
                $"{cnt:N0} domain entries   |   Cache: {Path.GetFileName(AppPaths.HostsBlocklistCachePath)}",
                $"{cnt:N0} tên miền   |   Cache: {Path.GetFileName(AppPaths.HostsBlocklistCachePath)}");
        }

        private void AddDomainFromInput()
        {
            string raw = txtAddDomain.Text.Trim();
            if (raw.Length == 0) return;

            string updated = BlocklistSyncHelper.AddDomainLine(txtHosts.Text, raw, out bool dup, out string dom);
            if (dup)
            {
                MessageBox.Show(this, Utils.T($"'{dom}' is already in the domain blocklist.", $"'{dom}' đã có trong danh sách chặn tên miền."), "LinuxFW Controller", MessageBoxButtons.OK, MessageBoxIcon.Information);
                return;
            }
            txtHosts.Text = updated.Replace("\r\n", "\n").Replace("\n", "\r\n");
            txtAddDomain.Clear();
            txtHosts.SelectionStart = 0;
            txtHosts.ScrollToCaret();
        }

        private void FindNextInHosts()
        {
            string query = txtSearch.Text.Trim();
            string text = txtHosts.Text;
            if (query.Length == 0 || text.Length == 0) return;

            int start = txtHosts.SelectionStart + txtHosts.SelectionLength;
            if (start < 0 || start >= text.Length) start = 0;
            int idx = text.IndexOf(query, start, StringComparison.OrdinalIgnoreCase);
            if (idx < 0 && start > 0) idx = text.IndexOf(query, 0, StringComparison.OrdinalIgnoreCase);

            if (idx >= 0)
            {
                txtHosts.Select(idx, query.Length);
                int line = txtHosts.GetLineFromCharIndex(idx);
                if (txtHosts.IsHandleCreated)
                {
                    int firstVisible = (int)SendMessage(txtHosts.Handle, EM_GETFIRSTVISIBLELINE, IntPtr.Zero, IntPtr.Zero);
                    int delta = Math.Max(0, line - 3) - firstVisible;
                    if (delta != 0) SendMessage(txtHosts.Handle, EM_LINESCROLL, IntPtr.Zero, (IntPtr)delta);
                }
                txtHosts.ScrollToCaret();
                lblHostsStats.Text = Utils.T($"Found '{query}' on line {line + 1:N0}", $"Tìm thấy '{query}' ở dòng {line + 1:N0}");
            }
            else
            {
                UpdateHostsStatsLabel();
                MessageBox.Show(this, Utils.T($"'{query}' was not found.", $"Không tìm thấy '{query}'."), "LinuxFW Controller", MessageBoxButtons.OK, MessageBoxIcon.Information);
            }
        }

        private void RemoveMatchingLines()
        {
            string query = txtSearch.Text.Trim();
            if (query.Length == 0)
            {
                MessageBox.Show(this, Utils.T("Enter text in the Search box to remove matching lines.", "Nhập từ khóa vào ô Tìm để xóa các dòng khớp."), "LinuxFW Controller", MessageBoxButtons.OK, MessageBoxIcon.Information);
                return;
            }
            var kept = new List<string>();
            int removed = 0;
            using (var sr = new StringReader(txtHosts.Text))
            {
                string? line;
                while ((line = sr.ReadLine()) != null)
                {
                    if (line.IndexOf(query, StringComparison.OrdinalIgnoreCase) >= 0) removed++;
                    else kept.Add(line);
                }
            }
            if (removed == 0)
            {
                MessageBox.Show(this, Utils.T($"No lines matched '{query}'.", $"Không có dòng nào khớp '{query}'."), "LinuxFW Controller", MessageBoxButtons.OK, MessageBoxIcon.Information);
                return;
            }
            if (MessageBox.Show(this, Utils.T($"Remove {removed:N0} line(s) matching '{query}'?", $"Xóa {removed:N0} dòng chứa '{query}'?"), "LinuxFW Controller", MessageBoxButtons.YesNo, MessageBoxIcon.Question) == DialogResult.Yes)
                txtHosts.Text = string.Join("\r\n", kept);
        }

        private void LoadBuiltInDefaults()
        {
            string builtIn = BlocklistSyncHelper.ReadBuiltInDefaultHosts();
            if (string.IsNullOrWhiteSpace(builtIn))
            {
                MessageBox.Show(this, Utils.T("Built-in default hosts file not found.", "Không tìm thấy tệp hosts mặc định."), "LinuxFW Controller", MessageBoxButtons.OK, MessageBoxIcon.Warning);
                return;
            }
            txtHosts.Text = BlocklistSyncHelper.MergeDownloadedHostsText(txtHosts.Text, builtIn, "LinuxFW Built-in Defaults", out int added)
                .Replace("\r\n", "\n").Replace("\n", "\r\n");
            chkEnableBlocklists.Checked = true;
            chkEnableHosts.Checked = true;
            lblStatus.Text = Utils.T($"Merged +{added:N0} built-in domains. Click 'Save & Apply' to push.", $"Đã nạp thêm +{added:N0} tên miền mặc định. Bấm 'Lưu & Áp dụng' để đẩy lên Linux.");
        }

        private void ImportHostsFromFile()
        {
            using var ofd = new OpenFileDialog { Filter = "Hosts / Text (*.*)|*.*|Text (*.txt)|*.txt", CheckFileExists = true };
            if (ofd.ShowDialog(this) != DialogResult.OK) return;
            try
            {
                string content = File.ReadAllText(ofd.FileName, Encoding.UTF8);
                txtHosts.Text = BlocklistSyncHelper.MergeDownloadedHostsText(txtHosts.Text, content, Path.GetFileName(ofd.FileName), out int added)
                    .Replace("\r\n", "\n").Replace("\n", "\r\n");
                MessageBox.Show(this, Utils.T($"Imported {added:N0} new domain(s).", $"Đã nhập thêm {added:N0} tên miền mới."), "LinuxFW Controller", MessageBoxButtons.OK, MessageBoxIcon.Information);
            }
            catch (Exception ex) { MessageBox.Show(this, ex.Message, "LinuxFW Controller", MessageBoxButtons.OK, MessageBoxIcon.Error); }
        }

        private async Task ImportHostsFromUrlAsync()
        {
            string? url = PromptUrlDialog(Utils.T("Download Domain / Hosts Blocklist", "Tải danh sách Tên miền / Hosts từ URL"), new[]
            {
                ("StevenBlack Unified Hosts (Ads + Malware)", "https://raw.githubusercontent.com/StevenBlack/hosts/master/hosts"),
                ("AdGuard DNS Filter (Hosts)", "https://v.firebog.net/hosts/AdguardDNS.txt")
            });
            if (string.IsNullOrWhiteSpace(url)) return;
            string? dl = await DownloadWithWaitAsync(url!);
            if (dl == null || IsDisposed) return;
            txtHosts.Text = BlocklistSyncHelper.MergeDownloadedHostsText(txtHosts.Text, dl, url!, out int added)
                .Replace("\r\n", "\n").Replace("\n", "\r\n");
            if (added > 0) { chkEnableBlocklists.Checked = true; chkEnableHosts.Checked = true; }
            lblStatus.Text = Utils.T($"Imported +{added:N0} domains. Click 'Save & Apply' to push.", $"Đã thêm +{added:N0} tên miền. Bấm 'Lưu & Áp dụng' để đẩy lên Linux.");
        }

        private async Task ImportIpsFromUrlAsync()
        {
            string? url = PromptUrlDialog(Utils.T("Download IP / CIDR Blocklist", "Tải danh sách IP / CIDR từ URL"), new[]
            {
                ("Spamhaus DROP (IPv4 CIDR)", "https://www.spamhaus.org/drop/drop.txt"),
                ("Emerging Threats Compromised IPs", "https://rules.emergingthreats.net/blockrules/compromised-ips.txt")
            });
            if (string.IsNullOrWhiteSpace(url)) return;
            string? dl = await DownloadWithWaitAsync(url!);
            if (dl == null || IsDisposed) return;
            string merged = BlocklistSyncHelper.MergeDownloadedIpsText(txtIps.Text, dl, out int added);
            if (added > 0) { txtIps.Text = FormatIpsMultiline(merged); chkEnableBlocklists.Checked = true; }
            lblStatus.Text = Utils.T($"Imported +{added:N0} IPs/CIDRs. Click 'Save & Apply' to push.", $"Đã thêm +{added:N0} IP/CIDR. Bấm 'Lưu & Áp dụng' để đẩy lên Linux.");
        }

        private void ImportIpsFromFile()
        {
            using var ofd = new OpenFileDialog { Filter = "Text / IP list (*.*)|*.*", CheckFileExists = true };
            if (ofd.ShowDialog(this) != DialogResult.OK) return;
            try
            {
                string merged = BlocklistSyncHelper.MergeDownloadedIpsText(txtIps.Text, File.ReadAllText(ofd.FileName, Encoding.UTF8), out int added);
                txtIps.Text = FormatIpsMultiline(merged);
                MessageBox.Show(this, Utils.T($"Imported {added:N0} new IP/CIDR entries.", $"Đã nhập thêm {added:N0} IP/CIDR mới."), "LinuxFW Controller", MessageBoxButtons.OK, MessageBoxIcon.Information);
            }
            catch (Exception ex) { MessageBox.Show(this, ex.Message, "LinuxFW Controller", MessageBoxButtons.OK, MessageBoxIcon.Error); }
        }

        private void FillDefaultMalwarePorts()
        {
            var cur = new HashSet<string>(txtPorts.Text.Split(new[] { ',' }, StringSplitOptions.RemoveEmptyEntries));
            foreach (string p in BlocklistSyncHelper.DefaultMalwarePorts.Split(',')) cur.Add(p.Trim());
            txtPorts.Text = string.Join(",", cur);
        }

        private async Task<string?> DownloadWithWaitAsync(string url)
        {
            Cursor old = Cursor;
            Cursor = Cursors.WaitCursor;
            try { return await BlocklistSyncHelper.DownloadTextAsync(url); }
            catch (Exception ex)
            {
                if (!IsDisposed) MessageBox.Show(this, ex.Message, "LinuxFW Controller", MessageBoxButtons.OK, MessageBoxIcon.Warning);
                return null;
            }
            finally { if (!IsDisposed) Cursor = old; }
        }

        private void AddSubscription()
        {
            using var dlg = new Form
            {
                Text = Utils.T("Add Blocklist Subscription", "Thêm nguồn Blocklist tự cập nhật"),
                Icon = AppIcons.ShieldBlue,
                FormBorderStyle = FormBorderStyle.FixedDialog,
                MaximizeBox = false,
                MinimizeBox = false,
                StartPosition = FormStartPosition.CenterParent,
                ClientSize = new Size(520, 220)
            };
            var presets = new (string Name, bool IsDomains, string Url)[]
            {
                ("StevenBlack Unified Hosts (Domains)", true, "https://raw.githubusercontent.com/StevenBlack/hosts/master/hosts"),
                ("AdGuard DNS Filter (Domains)", true, "https://v.firebog.net/hosts/AdguardDNS.txt"),
                ("Spamhaus DROP (IP/CIDR)", false, "https://www.spamhaus.org/drop/drop.txt"),
                ("Emerging Threats Compromised IPs (IP)", false, "https://rules.emergingthreats.net/blockrules/compromised-ips.txt")
            };
            dlg.Controls.Add(new Label { Text = Utils.T("Preset:", "Mẫu gợi ý:"), Location = new Point(12, 14), AutoSize = true });
            var cmbPreset = new ComboBox { Location = new Point(12, 34), Width = 496, DropDownStyle = ComboBoxStyle.DropDownList };
            foreach (var p in presets) cmbPreset.Items.Add(p.Name);
            cmbPreset.Items.Add(Utils.T("Custom URL...", "Tự nhập URL..."));

            dlg.Controls.Add(new Label { Text = Utils.T("Name:", "Tên:"), Location = new Point(12, 64), AutoSize = true });
            var txtName = new TextBox { Location = new Point(12, 82), Width = 310 };
            dlg.Controls.Add(new Label { Text = Utils.T("Type:", "Loại:"), Location = new Point(334, 64), AutoSize = true });
            var cmbKind = new ComboBox { Location = new Point(334, 82), Width = 174, DropDownStyle = ComboBoxStyle.DropDownList };
            cmbKind.Items.AddRange(new object[] { Utils.T("Domains / Hosts", "Tên miền / Hosts"), "IP / CIDR" });
            dlg.Controls.Add(new Label { Text = "URL:", Location = new Point(12, 114), AutoSize = true });
            var txtUrl = new TextBox { Location = new Point(12, 132), Width = 496 };

            cmbPreset.SelectedIndexChanged += (_, _) =>
            {
                if (cmbPreset.SelectedIndex >= 0 && cmbPreset.SelectedIndex < presets.Length)
                {
                    var p = presets[cmbPreset.SelectedIndex];
                    txtName.Text = p.Name;
                    cmbKind.SelectedIndex = p.IsDomains ? 0 : 1;
                    txtUrl.Text = p.Url;
                }
                else { txtName.Clear(); txtUrl.Clear(); cmbKind.SelectedIndex = 0; }
            };
            cmbPreset.SelectedIndex = 0;

            var btnOk = new Button { Text = Utils.T("Add", "Thêm"), DialogResult = DialogResult.OK, Location = new Point(328, 174), Size = new Size(88, 28) };
            var btnCan = new Button { Text = Utils.T("Cancel", "Hủy"), DialogResult = DialogResult.Cancel, Location = new Point(422, 174), Size = new Size(86, 28) };
            dlg.AcceptButton = btnOk; dlg.CancelButton = btnCan;
            dlg.Controls.AddRange(new Control[] { cmbPreset, txtName, cmbKind, txtUrl, btnOk, btnCan });
            Utils.ApplyTheme(dlg, Config);
            if (dlg.ShowDialog(this) != DialogResult.OK) return;

            string u = txtUrl.Text.Trim();
            if (!Uri.TryCreate(u, UriKind.Absolute, out _))
            {
                MessageBox.Show(this, Utils.T("Please enter a valid URL.", "Vui lòng nhập URL hợp lệ."), "LinuxFW Controller", MessageBoxButtons.OK, MessageBoxIcon.Warning);
                return;
            }
            WorkingSubscriptions.Add(new BlocklistSubscription
            {
                Name = string.IsNullOrWhiteSpace(txtName.Text) ? u : txtName.Text.Trim(),
                Url = u,
                IsDomains = cmbKind.SelectedIndex == 0,
                Enabled = true
            });
            RefreshSubscriptionsList();
        }

        private void RemoveSelectedSubscriptions()
        {
            if (listSubs.SelectedItems.Count == 0) return;
            foreach (ListViewItem it in listSubs.SelectedItems)
                if (it.Tag is BlocklistSubscription sub) WorkingSubscriptions.Remove(sub);
            RefreshSubscriptionsList();
        }

        private async Task SyncAllAsync()
        {
            var enabled = new List<BlocklistSubscription>();
            foreach (var s in WorkingSubscriptions) if (s.Enabled && !string.IsNullOrWhiteSpace(s.Url)) enabled.Add(s);
            if (enabled.Count == 0)
            {
                MessageBox.Show(this, Utils.T("No enabled subscriptions to update.", "Không có nguồn URL nào đang bật."), "LinuxFW Controller", MessageBoxButtons.OK, MessageBoxIcon.Information);
                return;
            }

            btnSubUpdateNow.Enabled = false;
            Cursor old = Cursor;
            Cursor = Cursors.WaitCursor;
            string prevStatus = lblStatus.Text;
            int doms = 0, ips = 0, idx = 0;
            var failures = new List<string>();
            try
            {
                foreach (var s in enabled)
                {
                    idx++;
                    lblStatus.Text = Utils.T($"Downloading ({idx}/{enabled.Count}): {s.Name}...", $"Đang tải ({idx}/{enabled.Count}): {s.Name}...");
                    try
                    {
                        string dl = await BlocklistSyncHelper.DownloadTextAsync(s.Url);
                        if (IsDisposed) return;
                        s.LastUpdatedUtc = DateTime.UtcNow;
                        if (s.IsDomains)
                        {
                            txtHosts.Text = BlocklistSyncHelper.MergeDownloadedHostsText(txtHosts.Text, dl, s.Name, out int c).Replace("\r\n", "\n").Replace("\n", "\r\n");
                            s.LastEntryCount = c;
                            doms += c;
                        }
                        else
                        {
                            string merged = BlocklistSyncHelper.MergeDownloadedIpsText(txtIps.Text, dl, out int c);
                            if (c > 0) txtIps.Text = FormatIpsMultiline(merged);
                            s.LastEntryCount = c;
                            ips += c;
                        }
                    }
                    catch (Exception ex) { failures.Add($"- {s.Name}: {ex.Message}"); }
                }
                if (doms > 0) chkEnableHosts.Checked = true;
                if (doms > 0 || ips > 0) chkEnableBlocklists.Checked = true;
                RefreshSubscriptionsList();
                string summary = Utils.T($"Synced: +{doms:N0} domains, +{ips:N0} IPs/CIDRs, {failures.Count} error(s).\nClick 'Save & Apply' to push to Linux.", $"Đã tải xong: +{doms:N0} tên miền, +{ips:N0} IP/CIDR, {failures.Count} lỗi.\nBấm 'Lưu & Áp dụng' để đẩy lên Linux.");
                if (failures.Count > 0)
                    summary += "\n\n" + string.Join("\n", failures);
                MessageBox.Show(this, summary, "LinuxFW Controller", MessageBoxButtons.OK, failures.Count > 0 ? MessageBoxIcon.Warning : MessageBoxIcon.Information);
            }
            finally { if (!IsDisposed) { Cursor = old; lblStatus.Text = prevStatus; btnSubUpdateNow.Enabled = chkEnableBlocklists.Checked; } }
        }

        private async Task SaveAndApplyAsync()
        {
            if (!BlocklistSyncHelper.TryNormalizePortsText(txtPorts.Text, out string normPorts))
            {
                tabs.SelectedIndex = 1;
                MessageBox.Show(this, Utils.T("Invalid blocked ports format (e.g. 23,445,6000-6100).", "Định dạng cổng chặn không hợp lệ (vd: 23,445,6000-6100)."), "LinuxFW Controller", MessageBoxButtons.OK, MessageBoxIcon.Warning);
                return;
            }
            if (!BlocklistSyncHelper.TryParseCustomIpsText(txtIps.Text, out string normIps))
            {
                tabs.SelectedIndex = 1;
                MessageBox.Show(this, Utils.T("Invalid blocked IP/CIDR format.", "Định dạng IP / CIDR không hợp lệ."), "LinuxFW Controller", MessageBoxButtons.OK, MessageBoxIcon.Warning);
                return;
            }

            string hostsLf = txtHosts.Text.Replace("\r\n", "\n");
            File.WriteAllText(AppPaths.HostsBlocklistCachePath, hostsLf);

            Config.BlocklistSyncHours = (cmbAutoUpdate.SelectedItem is IntervalOption opt) ? opt.Hours : 24;
            Config.Subscriptions.Clear();
            foreach (var s in WorkingSubscriptions) Config.Subscriptions.Add(Utils.DeepClone(s));
            AppConfigStore.Save(Config);

            if (!Ssh.IsConnected)
            {
                lblStatus.Text = Utils.T("Saved locally (connect SSH to push to Linux).", "Đã lưu cục bộ (kết nối SSH để đẩy lên Linux).");
                return;
            }

            btnSave.Enabled = false;
            try
            {
                var st = await Ssh.GetStatusAsync();
                st.Config.Blocklists.EnableBlocklists = chkEnableBlocklists.Checked;
                st.Config.Blocklists.EnableHostsBlocklist = chkEnableHosts.Checked;
                st.Config.Blocklists.EnablePortBlocklist = chkEnablePortBlocklist.Checked;
                st.Config.Blocklists.CustomBlockedPorts = normPorts;
                st.Config.Blocklists.CustomBlockedIps = normIps;
                await Ssh.PushServerConfigAsync(st.Config);

                bool hostsActive = chkEnableBlocklists.Checked && chkEnableHosts.Checked;
                string remoteEtc = await Ssh.ReadRemoteFileAsync("/etc/hosts");
                await Ssh.WriteRemoteFileAsync("/etc/hosts", BlocklistSyncHelper.SpliceIntoRemoteEtcHosts(remoteEtc, hostsLf, hostsActive));

                if (IsDisposed || Disposing) return;
                lblStatus.Text = Utils.T("Blocklists saved & applied to Linux!", "Đã lưu và áp dụng Blocklists lên Linux!");
                MessageBox.Show(this, Utils.T("Blocklists saved and applied to Linux (/etc/hosts + nftables).", "Đã lưu và áp dụng Blocklists lên máy chủ Linux (/etc/hosts + nftables)."), "LinuxFW Controller", MessageBoxButtons.OK, MessageBoxIcon.Information);
            }
            catch (Exception ex) { if (!IsDisposed && !Disposing) MessageBox.Show(this, ex.Message, "LinuxFW Controller", MessageBoxButtons.OK, MessageBoxIcon.Error); }
            finally { if (!IsDisposed) btnSave.Enabled = true; }
        }

        private string? PromptUrlDialog(string title, (string Name, string Url)[] presets)
        {
            using var dlg = new Form
            {
                Text = title,
                Icon = AppIcons.ShieldBlue,
                FormBorderStyle = FormBorderStyle.FixedDialog,
                MaximizeBox = false,
                MinimizeBox = false,
                StartPosition = FormStartPosition.CenterParent,
                ClientSize = new Size(520, 155)
            };
            dlg.Controls.Add(new Label { Text = Utils.T("Preset source:", "Nguồn gợi ý:"), Location = new Point(12, 14), AutoSize = true });
            var cmb = new ComboBox { Location = new Point(12, 34), Width = 496, DropDownStyle = ComboBoxStyle.DropDownList };
            foreach (var p in presets) cmb.Items.Add(p.Name);
            cmb.Items.Add(Utils.T("Custom URL...", "Nhập URL tùy chỉnh..."));
            dlg.Controls.Add(new Label { Text = "URL:", Location = new Point(12, 66), AutoSize = true });
            var txtUrl = new TextBox { Location = new Point(12, 84), Width = 496 };
            cmb.SelectedIndexChanged += (_, _) =>
            {
                if (cmb.SelectedIndex >= 0 && cmb.SelectedIndex < presets.Length) txtUrl.Text = presets[cmb.SelectedIndex].Url;
                else txtUrl.Clear();
            };
            if (presets.Length > 0) cmb.SelectedIndex = 0;

            var btnOk = new Button { Text = Utils.T("Download", "Tải về"), DialogResult = DialogResult.OK, Location = new Point(328, 116), Size = new Size(88, 28) };
            var btnCan = new Button { Text = Utils.T("Cancel", "Hủy"), DialogResult = DialogResult.Cancel, Location = new Point(422, 116), Size = new Size(86, 28) };
            dlg.AcceptButton = btnOk; dlg.CancelButton = btnCan;
            dlg.Controls.AddRange(new Control[] { cmb, txtUrl, btnOk, btnCan });
            Utils.ApplyTheme(dlg, Config);
            return dlg.ShowDialog(this) == DialogResult.OK ? txtUrl.Text.Trim() : null;
        }

        private void SelectIntervalValue(int hours)
        {
            for (int i = 0; i < cmbAutoUpdate.Items.Count; i++)
                if (cmbAutoUpdate.Items[i] is IntervalOption o && o.Hours == hours) { cmbAutoUpdate.SelectedIndex = i; return; }
            if (cmbAutoUpdate.Items.Count > 0) cmbAutoUpdate.SelectedIndex = 0;
        }

        private void RefreshSubscriptionsList()
        {
            SuppressSubEvents = true;
            listSubs.BeginUpdate();
            try
            {
                listSubs.Items.Clear();
                foreach (var s in WorkingSubscriptions)
                {
                    var li = new ListViewItem(string.IsNullOrWhiteSpace(s.Name) ? s.Url : s.Name) { Checked = s.Enabled, Tag = s };
                    li.SubItems.Add(s.IsDomains ? Utils.T("Domains / Hosts", "Tên miền / Hosts") : "IP / CIDR");
                    li.SubItems.Add(s.Url);
                    li.SubItems.Add(s.LastUpdatedUtc > DateTime.MinValue ? s.LastUpdatedUtc.ToLocalTime().ToString("yyyy-MM-dd HH:mm") : Utils.T("Never", "Chưa tải"));
                    li.SubItems.Add(s.LastEntryCount.ToString());
                    listSubs.Items.Add(li);
                }
            }
            finally { listSubs.EndUpdate(); SuppressSubEvents = false; }
        }

        private static string FormatIpsMultiline(string raw)
        {
            var lines = new List<string>();
            foreach (var p in (raw ?? "").Split(new[] { ',', ';', '\r', '\n' }, StringSplitOptions.RemoveEmptyEntries))
            {
                string t = p.Trim();
                if (t.Length > 0) lines.Add(t);
            }
            return string.Join(Environment.NewLine, lines);
        }
    }
}
