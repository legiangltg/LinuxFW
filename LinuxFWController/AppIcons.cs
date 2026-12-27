using System;
using System.Drawing;
using System.Drawing.Drawing2D;

namespace LinuxFWController
{
    internal static class AppIcons
    {
        public static Icon ShieldGreen { get; } = CreateShieldIcon(Color.FromArgb(46, 160, 67), Color.FromArgb(24, 110, 42));
        public static Icon ShieldRed { get; } = CreateShieldIcon(Color.FromArgb(215, 58, 73), Color.FromArgb(145, 28, 38));
        public static Icon ShieldYellow { get; } = CreateShieldIcon(Color.FromArgb(227, 179, 65), Color.FromArgb(165, 118, 22));
        public static Icon ShieldGrey { get; } = CreateShieldIcon(Color.FromArgb(128, 134, 145), Color.FromArgb(80, 86, 96));
        public static Icon ShieldBlue { get; } = CreateShieldIcon(Color.FromArgb(56, 139, 253), Color.FromArgb(25, 88, 185));

        public static Bitmap AddBitmap { get; } = CreateSymbolBitmap(Color.FromArgb(46, 160, 67), "+");
        public static Bitmap RemoveBitmap { get; } = CreateSymbolBitmap(Color.FromArgb(215, 58, 73), "-");
        public static Bitmap EditBitmap { get; } = CreateSymbolBitmap(Color.FromArgb(56, 139, 253), "âœŽ");
        public static Bitmap InfoBitmap { get; } = CreateSymbolBitmap(Color.FromArgb(65, 140, 220), "i");
        public static Bitmap RefreshBitmap { get; } = CreateSymbolBitmap(Color.FromArgb(90, 150, 210), "â†»");
        public static Bitmap CopyBitmap { get; } = CreateSymbolBitmap(Color.FromArgb(120, 130, 145), "â");
        public static Bitmap ShieldRedBitmap { get; } = ShieldRed.ToBitmap();
        public static Bitmap ShieldGreenBitmap { get; } = ShieldGreen.ToBitmap();

        private static Icon CreateShieldIcon(Color fill, Color border)
        {
            using var bmp = new Bitmap(32, 32);
            using (var g = Graphics.FromImage(bmp))
            {
                g.SmoothingMode = SmoothingMode.AntiAlias;
                g.Clear(Color.Transparent);

                PointF[] pts =
                {
                    new(16, 2),
                    new(28, 7),
                    new(27, 17),
                    new(16, 30),
                    new(5, 17),
                    new(4, 7)
                };

                using var path = new GraphicsPath();
                path.AddPolygon(pts);
                using var brush = new LinearGradientBrush(new Rectangle(0, 0, 32, 32), fill, border, 90f);
                using var pen = new Pen(Color.FromArgb(220, Color.White), 1.5f);
                g.FillPath(brush, path);
                g.DrawPath(pen, path);

                using var font = new Font("Segoe UI", 8.5f, FontStyle.Bold);
                using var sf = new StringFormat { Alignment = StringAlignment.Center, LineAlignment = StringAlignment.Center };
                g.DrawString("U", font, Brushes.White, new RectangleF(0, 1, 32, 28), sf);
            }
            return Icon.FromHandle(bmp.GetHicon());
        }

        private static Bitmap CreateSymbolBitmap(Color bg, string text)
        {
            var bmp = new Bitmap(16, 16);
            using (var g = Graphics.FromImage(bmp))
            {
                g.SmoothingMode = SmoothingMode.AntiAlias;
                g.Clear(Color.Transparent);
                using var brush = new SolidBrush(bg);
                g.FillEllipse(brush, 1, 1, 14, 14);
                using var font = new Font("Segoe UI", 9f, FontStyle.Bold, GraphicsUnit.Pixel);
                using var sf = new StringFormat { Alignment = StringAlignment.Center, LineAlignment = StringAlignment.Center };
                g.DrawString(text, font, Brushes.White, new RectangleF(0, 0, 16, 16), sf);
            }
            return bmp;
        }
    }
}

