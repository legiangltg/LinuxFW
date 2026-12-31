using System;
using System.Collections.Generic;
using System.Drawing;
using System.IO;
using System.Net;
using System.Threading.Tasks;
using System.Windows.Forms;

namespace LinuxFWController
{
    internal sealed class GeoIpCountryDialog : Form
    {
        private static readonly string[] BuiltInCountries =
        {
            "vn - Vietnam",
            "cn - China",
            "ru - Russia",
            "us - United States",
            "kr - South Korea",
            "jp - Japan",
            "sg - Singapore",
            "de - Germany",
            "fr - France",
            "gb - United Kingdom",
            "tw - Taiwan",
            "in - India",
            "br - Brazil",
            "nl - Netherlands"
        };

        private readonly AppConfig Config;
        private readonly bool IsNativeMode;
        private readonly CheckedListBox chkCountries;
        private readonly TextBox txtFilter, txtCustomCodes, txtPorts;
        private readonly ComboBox cmbAction, cmbProto;
        private readonly Label lblStatus;
        private readonly Button btnDownload;
        private readonly HashSet<string> SelectedEntries = new(StringComparer.OrdinalIgnoreCase);
        private bool SuppressCheckSync;

        public List<LanIpRule> CreatedRules { get; } = new();

        public GeoIpCountryDialog(AppConfig cfg, bool isNativeMode = false)
        {
            Config = cfg;
            IsNativeMode = isNativeMode;
            this.Text = Utils.T("GeoIP Country Blocklist / Allowlist - LinuxFW", "Chặn / Mở theo Quốc gia (GeoIP) - LinuxFW");
            this.Icon = AppIcons.ShieldBlue;
            this.FormBorderStyle = FormBorderStyle.FixedDialog;
            this.MaximizeBox = false;
            this.MinimizeBox = false;
            this.StartPosition = FormStartPosition.CenterParent;
            this.ClientSize = new Size(490, 474);

            Controls.Add(new Label { Text = Utils.T("Select countries (IPv4 CIDR zones):", "Chọn quốc gia (dải IPv4 CIDR):"), Location = new Point(12, 12), AutoSize = true });
            txtFilter = new TextBox { Location = new Point(12, 34), Width = 286 };
            Utils.SetPlaceholder(txtFilter, Utils.T("Filter country code or name...", "Lọc mã hoặc tên quốc gia..."));
            txtFilter.TextChanged += (_, _) => PopulateCountryList();

            var btnSelAll = new Button { Text = Utils.T("Select All", "Chọn hết"), Location = new Point(304, 33), Size = new Size(84, 24) };
            var btnClear = new Button { Text = Utils.T("Clear", "Bỏ hết"), Location = new Point(392, 33), Size = new Size(84, 24) };

            chkCountries = new CheckedListBox { Location = new Point(12, 64), Size = new Size(464, 178), CheckOnClick = true };
            btnSelAll.Click += (_, _) => { for (int i = 0; i < chkCountries.Items.Count; i++) chkCountries.SetItemChecked(i, true); };
            btnClear.Click += (_, _) => { SelectedEntries.Clear(); for (int i = 0; i < chkCountries.Items.Count; i++) chkCountries.SetItemChecked(i, false); };
            chkCountries.ItemCheck += (_, e) =>
            {
                if (SuppressCheckSync) return;
                string item = chkCountries.Items[e.Index]?.ToString() ?? "";
                if (e.NewValue == CheckState.Checked) SelectedEntries.Add(item);
                else SelectedEntries.Remove(item);
            };
            PopulateCountryList();

            Controls.Add(new Label { Text = Utils.T("Extra 2-letter ISO codes (comma-separated):", "Mã quốc gia thêm (vd: ua,id,th):"), Location = new Point(12, 252), AutoSize = true });
            txtCustomCodes = new TextBox { Location = new Point(12, 272), Width = 464 };
            Utils.SetPlaceholder(txtCustomCodes, "ua, id, th");

            Controls.Add(new Label { Text = Utils.T("Action:", "Hành động:"), Location = new Point(12, 306), AutoSize = true });
            cmbAction = new ComboBox { Location = new Point(12, 326), Width = 464, DropDownStyle = ComboBoxStyle.DropDownList };
            cmbAction.Items.AddRange(new object[]
            {
                Utils.T("⇅ Block Inbound & Outbound (All Ports)", "⇅ Chặn cả Chiều Vào & Chiều Ra (Mọi cổng)"),
                Utils.T("⬇ Block Inbound Only (IN)", "⬇ Chỉ chặn Chiều Vào (IN)"),
                Utils.T("⬇ Allow Inbound Only (IN)", "⬇ Cho phép Chiều Vào (Allow IN)"),
                Utils.T("⬆ Block Outbound Only (OUT)", "⬆ Chỉ chặn Chiều Ra (OUT)"),
                Utils.T("⬆ Allow Outbound Only (OUT)", "⬆ Cho phép Chiều Ra (Allow OUT)")
            });
            cmbAction.SelectedIndex = 0;

            Controls.Add(new Label { Text = Utils.T("Protocol / Ports (blank = all):", "Giao thức / Cổng (trống = tất cả):"), Location = new Point(12, 358), AutoSize = true });
            cmbProto = new ComboBox { Location = new Point(12, 378), Width = 120, DropDownStyle = ComboBoxStyle.DropDownList };
            cmbProto.Items.AddRange(new object[] { "any", "tcp", "udp", "tcpudp" });
            cmbProto.SelectedIndex = 0;
            txtPorts = new TextBox { Location = new Point(140, 378), Width = 336 };
            Utils.SetPlaceholder(txtPorts, "80,443");

            lblStatus = new Label { Location = new Point(12, 412), Size = new Size(464, 18), AutoEllipsis = true };

            btnDownload = new Button { Text = Utils.T("Download & Apply", "Tải CIDR & Áp dụng"), Location = new Point(220, 434), Size = new Size(156, 28), Image = AppIcons.AddBitmap, TextImageRelation = TextImageRelation.ImageBeforeText };
            btnDownload.Click += async (_, _) => await DownloadAndBuildAsync();
            var btnCancel = new Button { Text = Utils.T("Cancel", "Hủy"), DialogResult = DialogResult.Cancel, Location = new Point(384, 434), Size = new Size(92, 28) };
            this.AcceptButton = btnDownload;
            this.CancelButton = btnCancel;

            Controls.AddRange(new Control[] { txtFilter, btnSelAll, btnClear, chkCountries, txtCustomCodes, cmbAction, cmbProto, txtPorts, lblStatus, btnDownload, btnCancel });
            Utils.ApplyTheme(this, cfg);
        }

        private void PopulateCountryList()
        {
            string q = txtFilter.Text.Trim();
            SuppressCheckSync = true;
            chkCountries.BeginUpdate();
            chkCountries.Items.Clear();
            foreach (var c in BuiltInCountries)
            {
                if (q.Length > 0 && c.IndexOf(q, StringComparison.OrdinalIgnoreCase) < 0) continue;
                int idx = chkCountries.Items.Add(c);
                if (SelectedEntries.Contains(c)) chkCountries.SetItemChecked(idx, true);
            }
            chkCountries.EndUpdate();
            SuppressCheckSync = false;
        }

        private async Task DownloadAndBuildAsync()
        {
            var codes = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
            foreach (string s in SelectedEntries)
            {
                int sp = s.IndexOf(' ');
                string cc = (sp > 0 ? s.Substring(0, sp) : s).Trim().ToLowerInvariant();
                if (cc.Length == 2) codes.Add(cc);
            }
            foreach (string tok in txtCustomCodes.Text.Split(new[] { ',', ';', ' ' }, StringSplitOptions.RemoveEmptyEntries))
            {
                string cc = tok.Trim().ToLowerInvariant();
                if (cc.Length == 2) codes.Add(cc);
            }
            if (codes.Count == 0)
            {
                MessageBox.Show(this, Utils.T("Select at least one country code.", "Vui lòng chọn ít nhất 1 quốc gia."), "LinuxFW Controller", MessageBoxButtons.OK, MessageBoxIcon.Warning);
                return;
            }
            if (!PortRuleHelper.IsValidPortSpec(txtPorts.Text, allowStar: false))
            {
                MessageBox.Show(this, Utils.T("Invalid port format.", "Định dạng cổng không hợp lệ."), "LinuxFW Controller", MessageBoxButtons.OK, MessageBoxIcon.Warning);
                return;
            }

            btnDownload.Enabled = false;
            Cursor old = Cursor; Cursor = Cursors.WaitCursor;
            try
            {
                string ports = txtPorts.Text.Trim();
                string proto = cmbProto.SelectedItem?.ToString() ?? "any";
                (string inAct, string outAct) = cmbAction.SelectedIndex switch
                {
                    1 => ("Block", "Default"),
                    2 => ("Allow", "Default"),
                    3 => ("Default", "Block"),
                    4 => ("Default", "Allow"),
                    _ => ("Block", "Block")
                };

                foreach (string cc in codes)
                {
                    lblStatus.Text = Utils.T($"Downloading GeoIP zone for {cc.ToUpperInvariant()}...", $"Đang tải dải IP quốc gia {cc.ToUpperInvariant()}...");
                    string url = $"https://www.ipdeny.com/ipblocks/data/countries/{cc}.zone";
                    string raw = await BlocklistSyncHelper.DownloadTextAsync(url);
                    var cidrs = BlocklistSyncHelper.ParseCidrs(raw);
                    if (cidrs.Count == 0) continue;

                    CreatedRules.Add(new LanIpRule
                    {
                        Id = $"geoip-{cc}-{DateTime.UtcNow.Ticks}",
                        Enabled = true,
                        Address = string.Join(",", cidrs),
                        Protocol = proto,
                        InboundAction = inAct,
                        InboundPorts = (inAct != "Default" && !string.IsNullOrEmpty(ports)) ? ports : null,
                        OutboundAction = outAct,
                        OutboundPorts = (outAct != "Default" && !string.IsNullOrEmpty(ports)) ? ports : null,
                        Note = $"[GeoIP: {cc.ToUpperInvariant()}] ({cidrs.Count} CIDRs)"
                    });
                }

                if (CreatedRules.Count == 0)
                {
                    MessageBox.Show(this, Utils.T("No valid CIDR entries were downloaded.", "Không tải được dải CIDR hợp lệ nào."), "LinuxFW Controller", MessageBoxButtons.OK, MessageBoxIcon.Warning);
                    return;
                }
                if (IsNativeMode)
                {
                    int totalCidrs = 0;
                    foreach (var r in CreatedRules)
                        totalCidrs += r.Address.Split(new[] { ',' }, StringSplitOptions.RemoveEmptyEntries).Length;
                    if (totalCidrs > 40 && MessageBox.Show(this,
                        Utils.T($"Native UFW / firewalld mode is active without linuxfw.\nApplying {totalCidrs:N0} GeoIP CIDRs individually over UFW/firewalld CLI may be very slow or time out (install linuxfw to use fast kernel nftables sets).\n\nContinue applying anyway?",
                                $"Máy chủ đang chạy chế độ Native UFW / firewalld (chưa cài linuxfw).\nĐẩy {totalCidrs:N0} dải CIDR GeoIP từng dòng qua lệnh UFW/firewalld có thể rất chậm hoặc quá hạn timeout (khuyến nghị cài linuxfw để dùng nftables set).\n\nVẫn tiếp tục áp dụng?"),
                        "LinuxFW Controller", MessageBoxButtons.YesNo, MessageBoxIcon.Warning, MessageBoxDefaultButton.Button2) != DialogResult.Yes)
                    {
                        CreatedRules.Clear();
                        return;
                    }
                }
                DialogResult = DialogResult.OK;
                Close();
            }
            catch (Exception ex)
            {
                if (!IsDisposed) MessageBox.Show(this, ex.Message, "LinuxFW Controller", MessageBoxButtons.OK, MessageBoxIcon.Error);
            }
            finally { if (!IsDisposed) { Cursor = old; btnDownload.Enabled = true; } }
        }
    }
}
