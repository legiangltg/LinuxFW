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
        private readonly AppConfig Config;
        private readonly CheckedListBox chkCountries;
        private readonly TextBox txtCustomCodes, txtPorts;
        private readonly ComboBox cmbAction, cmbProto;
        private readonly Label lblStatus;
        private readonly Button btnDownload;

        public List<LanIpRule> CreatedRules { get; } = new();

        public GeoIpCountryDialog(AppConfig cfg)
        {
            Config = cfg;
            this.Text = Utils.T("GeoIP Country Blocklist / Allowlist - LinuxFW", "Chặn / Mở theo Quốc gia (GeoIP) - LinuxFW");
            this.Icon = AppIcons.ShieldBlue;
            this.FormBorderStyle = FormBorderStyle.FixedDialog;
            this.MaximizeBox = false;
            this.MinimizeBox = false;
            this.StartPosition = FormStartPosition.CenterParent;
            this.ClientSize = new Size(490, 440);

            Controls.Add(new Label { Text = Utils.T("Select countries (IPv4 CIDR zones):", "Chọn quốc gia (dải IPv4 CIDR):"), Location = new Point(12, 12), AutoSize = true });
            chkCountries = new CheckedListBox { Location = new Point(12, 34), Size = new Size(464, 178), CheckOnClick = true };
            chkCountries.Items.AddRange(new object[]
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
            });

            Controls.Add(new Label { Text = Utils.T("Extra 2-letter ISO codes (comma-separated):", "Mã quốc gia thêm (vd: ua,id,th):"), Location = new Point(12, 222), AutoSize = true });
            txtCustomCodes = new TextBox { Location = new Point(12, 242), Width = 464 };

            Controls.Add(new Label { Text = Utils.T("Action:", "Hành động:"), Location = new Point(12, 276), AutoSize = true });
            cmbAction = new ComboBox { Location = new Point(12, 296), Width = 464, DropDownStyle = ComboBoxStyle.DropDownList };
            cmbAction.Items.AddRange(new object[]
            {
                Utils.T("Block Inbound & Outbound (All Ports)", "Chặn cả Chiều Vào & Chiều Ra (Mọi cổng)"),
                Utils.T("Block Inbound Only (Selected Ports or All)", "Chỉ chặn Chiều Vào (IN)"),
                Utils.T("Allow Inbound (Selected Ports or All)", "Cho phép Chiều Vào (Allow IN)")
            });
            cmbAction.SelectedIndex = 0;

            Controls.Add(new Label { Text = Utils.T("Protocol / Ports (blank = all):", "Giao thức / Cổng (trống = tất cả):"), Location = new Point(12, 328), AutoSize = true });
            cmbProto = new ComboBox { Location = new Point(12, 348), Width = 120, DropDownStyle = ComboBoxStyle.DropDownList };
            cmbProto.Items.AddRange(new object[] { "any", "tcp", "udp", "tcpudp" });
            cmbProto.SelectedIndex = 0;
            txtPorts = new TextBox { Location = new Point(140, 348), Width = 336 };

            lblStatus = new Label { Location = new Point(12, 382), Size = new Size(464, 18), AutoEllipsis = true };

            btnDownload = new Button { Text = Utils.T("Download & Apply", "Tải CIDR & Áp dụng"), Location = new Point(220, 404), Size = new Size(156, 28), Image = AppIcons.AddBitmap, TextImageRelation = TextImageRelation.ImageBeforeText };
            btnDownload.Click += async (_, _) => await DownloadAndBuildAsync();
            var btnCancel = new Button { Text = Utils.T("Cancel", "Hủy"), DialogResult = DialogResult.Cancel, Location = new Point(384, 404), Size = new Size(92, 28) };
            this.CancelButton = btnCancel;

            Controls.AddRange(new Control[] { chkCountries, txtCustomCodes, cmbAction, cmbProto, txtPorts, lblStatus, btnDownload, btnCancel });
            Utils.ApplyTheme(this, cfg);
        }

        private async Task DownloadAndBuildAsync()
        {
            var codes = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
            foreach (var it in chkCountries.CheckedItems)
            {
                string s = it?.ToString() ?? "";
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
                string inAct = cmbAction.SelectedIndex == 2 ? "Allow" : "Block";
                string outAct = cmbAction.SelectedIndex == 0 ? "Block" : "Default";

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
                        InboundPorts = string.IsNullOrEmpty(ports) ? null : ports,
                        OutboundAction = outAct,
                        OutboundPorts = (outAct == "Block" && !string.IsNullOrEmpty(ports)) ? ports : null,
                        Note = $"[GeoIP: {cc.ToUpperInvariant()}] ({cidrs.Count} CIDRs)"
                    });
                }

                if (CreatedRules.Count == 0)
                {
                    MessageBox.Show(this, Utils.T("No valid CIDR entries were downloaded.", "Không tải được dải CIDR hợp lệ nào."), "LinuxFW Controller", MessageBoxButtons.OK, MessageBoxIcon.Warning);
                    return;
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
