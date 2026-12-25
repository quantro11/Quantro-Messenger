using System;
using System.Diagnostics;
using System.Drawing;
using System.Drawing.Drawing2D;
using System.IO;
using System.Reflection;
using System.Text;
using System.Windows.Forms;
using Microsoft.Win32;

[assembly: AssemblyTitle("Quantro Messenger")]
[assembly: AssemblyDescription("Post-Quantum End-to-End Encrypted Desktop Messenger (ML-KEM-768 + RSA-4096)")]
[assembly: AssemblyCompany("Quantro")]
[assembly: AssemblyProduct("Quantro Messenger")]
[assembly: AssemblyCopyright("Copyright (c) 2026 Quantro")]
[assembly: AssemblyVersion("26.6.0.0")]
[assembly: AssemblyFileVersion("26.6.0.0")]

namespace QuantroMessenger
{
    internal static class Program
    {
        internal const string AppVersion = "26.6.0";
        internal const string BaseUrl = "https://quantro-messenger.vercel.app/";

        [STAThread]
        private static void Main(string[] args)
        {
            Application.EnableVisualStyles();
            Application.SetCompatibleTextRenderingDefault(false);

            bool launchMode = false;
            string deepLink = null;
            if (args != null)
            {
                foreach (string a in args)
                {
                    if (string.Equals(a, "--launch", StringComparison.OrdinalIgnoreCase)) launchMode = true;
                    else
                    {
                        string safeDeep = SanitizeDeepLinkUrl(a);
                        if (safeDeep != null)
                        {
                            launchMode = true;
                            deepLink = safeDeep;
                        }
                    }
                }
            }

            if (launchMode)
            {
                LaunchApp(deepLink ?? BaseUrl);
                return;
            }

            Application.Run(new SetupForm());
        }

        internal static string SanitizeDeepLinkUrl(string raw)
        {
            if (string.IsNullOrWhiteSpace(raw)) return null;
            string s = raw.Trim();
            if (s.Length > 512) return null;
            // Block all CLI argument injection characters (quotes, spaces, backticks, control chars)
            foreach (char ch in s)
            {
                if (ch <= 0x20 || ch == '"' || ch == '\'' || ch == '`' || ch == '\\' || ch == '<' || ch == '>')
                {
                    return null;
                }
            }
            Uri parsed;
            if (!Uri.TryCreate(s, UriKind.Absolute, out parsed)) return null;
            if (!string.Equals(parsed.Scheme, Uri.UriSchemeHttps, StringComparison.OrdinalIgnoreCase)) return null;
            if (!string.Equals(parsed.Host, "quantro-messenger.vercel.app", StringComparison.OrdinalIgnoreCase)) return null;
            if (!parsed.IsDefaultPort) return null;
            return parsed.AbsoluteUri;
        }

        internal static void LaunchApp(string targetUrl)
        {
            string profileDir = Path.Combine(
                Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData),
                "QuantroMessenger",
                "Profile"
            );
            try { Directory.CreateDirectory(profileDir); } catch { }

            string engine = FindChromiumEngine();
            if (!string.IsNullOrEmpty(engine))
            {
                string arguments = string.Format(
                    "--app=\"{0}\" --user-data-dir=\"{1}\" --window-size=1180,780 --class=QuantroMessenger --no-first-run --no-default-browser-check",
                    targetUrl,
                    profileDir
                );
                try
                {
                    Process.Start(new ProcessStartInfo
                    {
                        FileName = engine,
                        Arguments = arguments,
                        UseShellExecute = false,
                        WorkingDirectory = profileDir
                    });
                    return;
                }
                catch { }
            }

            try
            {
                Process.Start(new ProcessStartInfo { FileName = targetUrl, UseShellExecute = true });
            }
            catch (Exception ex)
            {
                MessageBox.Show("Quantro Messenger başlatılamadı: " + ex.Message, "Quantro Messenger", MessageBoxButtons.OK, MessageBoxIcon.Error);
            }
        }

        internal static string FindChromiumEngine()
        {
            string pf = Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles);
            string pf86 = Environment.GetFolderPath(Environment.SpecialFolder.ProgramFilesX86);
            string local = Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData);

            string[] candidates = new[]
            {
                Path.Combine(pf86, @"Microsoft\Edge\Application\msedge.exe"),
                Path.Combine(pf, @"Microsoft\Edge\Application\msedge.exe"),
                Path.Combine(pf, @"Google\Chrome\Application\chrome.exe"),
                Path.Combine(pf86, @"Google\Chrome\Application\chrome.exe"),
                Path.Combine(local, @"Google\Chrome\Application\chrome.exe"),
                Path.Combine(pf, @"BraveSoftware\Brave-Browser\Application\brave.exe"),
                Path.Combine(local, @"BraveSoftware\Brave-Browser\Application\brave.exe")
            };

            foreach (string path in candidates)
            {
                if (!string.IsNullOrEmpty(path) && File.Exists(path)) return path;
            }
            return null;
        }

        internal static string BuildReadmeText(string installDir)
        {
            StringBuilder sb = new StringBuilder();
            sb.AppendLine("============================================================");
            sb.AppendLine("  QUANTRO MESSENGER v" + AppVersion + " — WINDOWS MASAUSTU");
            sb.AppendLine("============================================================");
            sb.AppendLine();
            sb.AppendLine("Kurulum Klasoru : " + installDir);
            sb.AppendLine("Web & Bulut     : " + BaseUrl);
            sb.AppendLine();
            sb.AppendLine("GUVENLIK VE SIFRELEME");
            sb.AppendLine("- NIST FIPS 203 ML-KEM-768 + RSA-OAEP-4096 + AES-256-GCM E2EE");
            sb.AppendLine("- ECDH P-256 Double Ratchet ile ileri/geri gizlilik (PFS/PCS)");
            sb.AppendLine("- Zero-Knowledge Bulut Anahtar Yedegi (PBKDF2 310K + AES-GCM)");
            sb.AppendLine("- Izole masaustu profili (%LOCALAPPDATA%\\QuantroMessenger\\Profile):");
            sb.AppendLine("  Normal tarayici gecmisinizi temizleseniz bile oturumunuz ve");
            sb.AppendLine("  cihaz ici E2EE anahtarlariniz korunur.");
            sb.AppendLine();
            sb.AppendLine("OZELLIKLER");
            sb.AppendLine("- 1'e 1 ve 6 kisilik Grup Sesli/Goruntulu Konferans (Cloudflare TURN)");
            sb.AppendLine("- 3 sekmeli Medya / Belge / Baglanti galerisi & @Bahsetme");
            sb.AppendLine("- Kalkanli gizli odalar, tek seferlik medya, canli konum");
            sb.AppendLine("- Yeni .exe indirmeden otomatik uygulama ici (OTA) guncelleme");
            sb.AppendLine();
            sb.AppendLine("KALDIRMA");
            sb.AppendLine("Kurulum klasorunu ve masaustu/baslat kisayollarini silmeniz");
            sb.AppendLine("yeterlidir. Sistem dosyalarina hicbir eklenti yuklenmez.");
            return sb.ToString();
        }
    }

    internal sealed class LogoCanvas : Control
    {
        public LogoCanvas()
        {
            SetStyle(ControlStyles.AllPaintingInWmPaint | ControlStyles.OptimizedDoubleBuffer | ControlStyles.UserPaint, true);
            Size = new Size(48, 48);
        }

        protected override void OnPaint(PaintEventArgs e)
        {
            Graphics g = e.Graphics;
            g.SmoothingMode = SmoothingMode.AntiAlias;
            g.PixelOffsetMode = PixelOffsetMode.HighQuality;

            RectangleF r = new RectangleF(1, 1, Width - 2, Height - 2);
            using (GraphicsPath sq = RoundedRect(r, 12))
            using (LinearGradientBrush bg = new LinearGradientBrush(r, Color.FromArgb(24, 29, 40), Color.FromArgb(10, 12, 18), 45f))
            using (Pen rim = new Pen(Color.FromArgb(46, 255, 255, 255), 1.2f))
            {
                g.FillPath(bg, sq);
                g.DrawPath(rim, sq);
            }

            float cx = Width / 2f;
            float cy = Height / 2f;
            float outer = Width * 0.27f;
            using (Pen ringPen = new Pen(Color.FromArgb(248, 250, 252), Width * 0.105f))
            {
                g.DrawEllipse(ringPen, cx - outer, cy - outer, outer * 2f, outer * 2f);
            }
            using (Pen cutPen = new Pen(Color.FromArgb(10, 12, 18), Width * 0.115f))
            {
                g.DrawLine(cutPen, cx + outer * 0.22f, cy + outer * 0.22f, cx + outer * 0.96f, cy + outer * 0.96f);
            }
            using (Pen tailPen = new Pen(Color.FromArgb(248, 250, 252), Width * 0.105f))
            {
                tailPen.StartCap = LineCap.Round;
                tailPen.EndCap = LineCap.Round;
                g.DrawLine(tailPen, cx + outer * 0.28f, cy + outer * 0.28f, cx + outer * 0.92f, cy + outer * 0.92f);
            }
        }

        private static GraphicsPath RoundedRect(RectangleF bounds, float radius)
        {
            float d = radius * 2f;
            GraphicsPath path = new GraphicsPath();
            path.AddArc(bounds.X, bounds.Y, d, d, 180, 90);
            path.AddArc(bounds.Right - d, bounds.Y, d, d, 270, 90);
            path.AddArc(bounds.Right - d, bounds.Bottom - d, d, d, 0, 90);
            path.AddArc(bounds.X, bounds.Bottom - d, d, d, 90, 90);
            path.CloseFigure();
            return path;
        }
    }

    internal sealed class SetupForm : Form
    {
        private readonly Color BgMain = Color.FromArgb(11, 13, 18);
        private readonly Color BgCard = Color.FromArgb(20, 24, 34);
        private readonly Color BorderSubtle = Color.FromArgb(40, 46, 62);
        private readonly Color TextPrimary = Color.FromArgb(248, 250, 252);
        private readonly Color TextMuted = Color.FromArgb(148, 163, 184);

        private TextBox txtPath;
        private CheckBox chkDesktop;
        private CheckBox chkStartMenu;
        private CheckBox chkAutoStart;
        private CheckBox chkLaunchAfter;
        private ProgressBar progressBar;
        private Label lblStatus;
        private Button btnInstall;
        private Button btnReadme;
        private Button btnBrowse;
        private string installedExePath;

        public SetupForm()
        {
            Text = "Quantro Messenger — Kurulum Sihirbazı";
            ClientSize = new Size(560, 470);
            FormBorderStyle = FormBorderStyle.FixedDialog;
            MaximizeBox = false;
            StartPosition = FormStartPosition.CenterScreen;
            BackColor = BgMain;
            ForeColor = TextPrimary;
            Font = new Font("Segoe UI", 9.5f, FontStyle.Regular);
            try { Icon = Icon.ExtractAssociatedIcon(Assembly.GetExecutingAssembly().Location); } catch { }

            BuildUi();
        }

        private void BuildUi()
        {
            // Header
            LogoCanvas logo = new LogoCanvas { Location = new Point(26, 22), Size = new Size(48, 48) };
            Controls.Add(logo);

            Label lblTitle = new Label
            {
                Text = "Quantro Messenger",
                Font = new Font("Segoe UI Semibold", 15f, FontStyle.Bold),
                ForeColor = TextPrimary,
                AutoSize = true,
                Location = new Point(88, 22)
            };
            Controls.Add(lblTitle);

            Label lblSub = new Label
            {
                Text = "v" + Program.AppVersion + " · Post-Kuantum Uçtan Uca Şifreli Masaüstü Uygulaması",
                Font = new Font("Segoe UI", 9f),
                ForeColor = TextMuted,
                AutoSize = true,
                Location = new Point(90, 50)
            };
            Controls.Add(lblSub);

            // Card 1: Install Path
            Panel pathCard = CreateCard(26, 90, 508, 92);
            Label lblDir = new Label
            {
                Text = "Kurulum Klasörü",
                Font = new Font("Segoe UI Semibold", 9.5f),
                ForeColor = TextPrimary,
                AutoSize = true,
                Location = new Point(16, 12)
            };
            pathCard.Controls.Add(lblDir);

            string defaultDir = Path.Combine(
                Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData),
                "QuantroMessenger"
            );
            txtPath = new TextBox
            {
                Text = defaultDir,
                Location = new Point(16, 40),
                Size = new Size(374, 28),
                BackColor = BgMain,
                ForeColor = TextPrimary,
                BorderStyle = BorderStyle.FixedSingle,
                Font = new Font("Consolas", 9.2f)
            };
            pathCard.Controls.Add(txtPath);

            btnBrowse = CreateSecondaryButton("Gözat...", 400, 38, 92, 28);
            btnBrowse.Click += OnBrowseClick;
            pathCard.Controls.Add(btnBrowse);
            Controls.Add(pathCard);

            // Card 2: Options
            Panel optCard = CreateCard(26, 196, 508, 152);
            Label lblOpt = new Label
            {
                Text = "Kurulum ve Kısayol Seçenekleri",
                Font = new Font("Segoe UI Semibold", 9.5f),
                ForeColor = TextPrimary,
                AutoSize = true,
                Location = new Point(16, 12)
            };
            optCard.Controls.Add(lblOpt);

            chkDesktop = CreateCheck("Masaüstüne kısayol ekle", 16, 42, true);
            chkStartMenu = CreateCheck("Başlat Menüsüne ekle (Başlangıca sabitlenebilir)", 16, 68, true);
            chkAutoStart = CreateCheck("Windows başlangıcında otomatik başlat", 16, 94, false);
            chkLaunchAfter = CreateCheck("Kurulum tamamlandığında Quantro Messenger'ı başlat", 16, 120, true);
            optCard.Controls.AddRange(new Control[] { chkDesktop, chkStartMenu, chkAutoStart, chkLaunchAfter });
            Controls.Add(optCard);

            // Progress & Status
            progressBar = new ProgressBar
            {
                Location = new Point(26, 366),
                Size = new Size(508, 10),
                Minimum = 0,
                Maximum = 100,
                Value = 0,
                Style = ProgressBarStyle.Continuous
            };
            Controls.Add(progressBar);

            lblStatus = new Label
            {
                Text = "Hazır · Kurulum yalnızca 15–40 KB disk alanı kullanır.",
                ForeColor = TextMuted,
                Font = new Font("Segoe UI", 8.8f),
                AutoSize = true,
                Location = new Point(26, 382)
            };
            Controls.Add(lblStatus);

            // Footer Buttons
            btnReadme = CreateSecondaryButton("README Aç", 26, 412, 118, 36);
            btnReadme.Click += OnReadmeClick;
            Controls.Add(btnReadme);

            Button btnCancel = CreateSecondaryButton("Vazgeç", 282, 412, 92, 36);
            btnCancel.Click += (s, e) => Close();
            Controls.Add(btnCancel);

            btnInstall = new Button
            {
                Text = "Kurulumu Başlat",
                Location = new Point(384, 412),
                Size = new Size(150, 36),
                BackColor = Color.FromArgb(248, 250, 252),
                ForeColor = Color.FromArgb(11, 13, 18),
                FlatStyle = FlatStyle.Flat,
                Font = new Font("Segoe UI Semibold", 9.5f),
                Cursor = Cursors.Hand
            };
            btnInstall.FlatAppearance.BorderSize = 0;
            btnInstall.Click += OnInstallClick;
            Controls.Add(btnInstall);
        }

        private Panel CreateCard(int x, int y, int w, int h)
        {
            Panel p = new Panel { Location = new Point(x, y), Size = new Size(w, h), BackColor = BgCard };
            p.Paint += (s, e) =>
            {
                using (Pen pen = new Pen(BorderSubtle, 1))
                {
                    e.Graphics.DrawRectangle(pen, 0, 0, p.Width - 1, p.Height - 1);
                }
            };
            return p;
        }

        private CheckBox CreateCheck(string text, int x, int y, bool isChecked)
        {
            return new CheckBox
            {
                Text = text,
                Location = new Point(x, y),
                AutoSize = true,
                Checked = isChecked,
                ForeColor = TextPrimary,
                BackColor = BgCard,
                Font = new Font("Segoe UI", 9.2f)
            };
        }

        private Button CreateSecondaryButton(string text, int x, int y, int w, int h)
        {
            Button b = new Button
            {
                Text = text,
                Location = new Point(x, y),
                Size = new Size(w, h),
                BackColor = BgCard,
                ForeColor = TextPrimary,
                FlatStyle = FlatStyle.Flat,
                Font = new Font("Segoe UI", 9.2f),
                Cursor = Cursors.Hand
            };
            b.FlatAppearance.BorderColor = BorderSubtle;
            b.FlatAppearance.BorderSize = 1;
            return b;
        }

        private void OnBrowseClick(object sender, EventArgs e)
        {
            using (FolderBrowserDialog dlg = new FolderBrowserDialog())
            {
                dlg.Description = "Quantro Messenger kurulum klasörünü seçin";
                dlg.SelectedPath = txtPath.Text;
                if (dlg.ShowDialog(this) == DialogResult.OK && !string.IsNullOrEmpty(dlg.SelectedPath))
                {
                    txtPath.Text = dlg.SelectedPath;
                }
            }
        }

        private void OnReadmeClick(object sender, EventArgs e)
        {
            string dir = (txtPath.Text ?? string.Empty).Trim();
            string readmeText = Program.BuildReadmeText(dir);

            using (Form rf = new Form())
            {
                rf.Text = "Quantro Messenger — README";
                rf.ClientSize = new Size(520, 380);
                rf.StartPosition = FormStartPosition.CenterParent;
                rf.FormBorderStyle = FormBorderStyle.FixedDialog;
                rf.MaximizeBox = false;
                rf.BackColor = BgMain;
                rf.ForeColor = TextPrimary;

                TextBox box = new TextBox
                {
                    Multiline = true,
                    ReadOnly = true,
                    ScrollBars = ScrollBars.Vertical,
                    Text = readmeText,
                    Location = new Point(16, 16),
                    Size = new Size(488, 304),
                    BackColor = BgCard,
                    ForeColor = TextPrimary,
                    BorderStyle = BorderStyle.FixedSingle,
                    Font = new Font("Consolas", 9.2f)
                };
                rf.Controls.Add(box);

                Button btnClose = CreateSecondaryButton("Kapat", 412, 332, 92, 32);
                btnClose.Click += (s2, e2) => rf.Close();
                rf.Controls.Add(btnClose);
                rf.ShowDialog(this);
            }
        }

        private void OnInstallClick(object sender, EventArgs e)
        {
            if (!string.IsNullOrEmpty(installedExePath))
            {
                Program.LaunchApp(Program.BaseUrl);
                Close();
                return;
            }

            string targetDir = (txtPath.Text ?? string.Empty).Trim();
            if (string.IsNullOrEmpty(targetDir))
            {
                MessageBox.Show("Lütfen geçerli bir kurulum klasörü seçin.", "Quantro Messenger", MessageBoxButtons.OK, MessageBoxIcon.Warning);
                return;
            }

            try
            {
                btnInstall.Enabled = false;
                btnBrowse.Enabled = false;

                lblStatus.Text = "Kurulum klasörü hazırlanıyor...";
                progressBar.Value = 20;
                Application.DoEvents();
                Directory.CreateDirectory(targetDir);

                string selfExe = Assembly.GetExecutingAssembly().Location;
                string destExe = Path.Combine(targetDir, "QuantroMessenger.exe");
                if (!string.Equals(Path.GetFullPath(selfExe), Path.GetFullPath(destExe), StringComparison.OrdinalIgnoreCase))
                {
                    File.Copy(selfExe, destExe, true);
                }

                lblStatus.Text = "README.txt yazılıyor...";
                progressBar.Value = 45;
                Application.DoEvents();
                File.WriteAllText(Path.Combine(targetDir, "README.txt"), Program.BuildReadmeText(targetDir), new UTF8Encoding(false));

                if (chkDesktop.Checked)
                {
                    lblStatus.Text = "Masaüstü kısayolu oluşturuluyor...";
                    progressBar.Value = 65;
                    Application.DoEvents();
                    string desktopLnk = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.DesktopDirectory), "Quantro Messenger.lnk");
                    CreateShortcut(desktopLnk, destExe, "--launch", targetDir, "Quantro Messenger — Post-Kuantum E2EE Mesajlaşma");
                }

                if (chkStartMenu.Checked)
                {
                    lblStatus.Text = "Başlat Menüsü kısayolu ekleniyor...";
                    progressBar.Value = 80;
                    Application.DoEvents();
                    string startLnk = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.Programs), "Quantro Messenger.lnk");
                    CreateShortcut(startLnk, destExe, "--launch", targetDir, "Quantro Messenger — Post-Kuantum E2EE Mesajlaşma");
                }

                lblStatus.Text = "Başlangıç ayarları yapılandırılıyor...";
                progressBar.Value = 92;
                Application.DoEvents();
                ConfigureAutoStart(destExe, chkAutoStart.Checked);

                progressBar.Value = 100;
                installedExePath = destExe;
                lblStatus.Text = "Kurulum tamamlandı ✓ (" + targetDir + ")";
                lblStatus.ForeColor = Color.FromArgb(52, 211, 153);
                btnInstall.Text = "Uygulamayı Başlat";
                btnInstall.Enabled = true;

                if (chkLaunchAfter.Checked)
                {
                    Program.LaunchApp(Program.BaseUrl);
                    Close();
                }
            }
            catch (Exception ex)
            {
                btnInstall.Enabled = true;
                btnBrowse.Enabled = true;
                lblStatus.Text = "Kurulum hatası: " + ex.Message;
                lblStatus.ForeColor = Color.FromArgb(248, 113, 113);
                MessageBox.Show("Kurulum sırasında hata oluştu:\n" + ex.Message, "Quantro Messenger", MessageBoxButtons.OK, MessageBoxIcon.Error);
            }
        }

        private static void CreateShortcut(string shortcutPath, string targetExe, string args, string workDir, string desc)
        {
            Type shellType = Type.GetTypeFromProgID("WScript.Shell");
            if (shellType == null) return;
            object shell = Activator.CreateInstance(shellType);
            object shortcut = shellType.InvokeMember("CreateShortcut", BindingFlags.InvokeMethod, null, shell, new object[] { shortcutPath });
            Type scType = shortcut.GetType();
            scType.InvokeMember("TargetPath", BindingFlags.SetProperty, null, shortcut, new object[] { targetExe });
            scType.InvokeMember("Arguments", BindingFlags.SetProperty, null, shortcut, new object[] { args });
            scType.InvokeMember("WorkingDirectory", BindingFlags.SetProperty, null, shortcut, new object[] { workDir });
            scType.InvokeMember("IconLocation", BindingFlags.SetProperty, null, shortcut, new object[] { targetExe + ",0" });
            scType.InvokeMember("Description", BindingFlags.SetProperty, null, shortcut, new object[] { desc });
            scType.InvokeMember("Save", BindingFlags.InvokeMethod, null, shortcut, null);
        }

        private static void ConfigureAutoStart(string destExe, bool enable)
        {
            using (RegistryKey key = Registry.CurrentUser.OpenSubKey(@"Software\Microsoft\Windows\CurrentVersion\Run", true))
            {
                if (key == null) return;
                if (enable) key.SetValue("QuantroMessenger", "\"" + destExe + "\" --launch");
                else key.DeleteValue("QuantroMessenger", false);
            }
        }
    }
}
