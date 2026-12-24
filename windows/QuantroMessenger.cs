using System;
using System.Diagnostics;
using System.IO;
using System.Reflection;
using System.Threading;
using System.Windows.Forms;

[assembly: AssemblyTitle("Quantro Messenger")]
[assembly: AssemblyDescription("Post-Quantum End-to-End Encrypted Desktop Messenger (ML-KEM-768 + RSA-4096)")]
[assembly: AssemblyCompany("Quantro")]
[assembly: AssemblyProduct("Quantro Messenger")]
[assembly: AssemblyCopyright("Copyright (c) 2026 Quantro")]
[assembly: AssemblyVersion("26.5.0.0")]
[assembly: AssemblyFileVersion("26.5.0.0")]

namespace QuantroMessenger
{
    internal static class Program
    {
        private const string BaseUrl = "https://quantro-messenger.vercel.app/";

        [STAThread]
        private static void Main(string[] args)
        {
            Application.EnableVisualStyles();
            Application.SetCompatibleTextRenderingDefault(false);

            string targetUrl = ResolveTargetUrl(args);
            string profileDir = Path.Combine(
                Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData),
                "QuantroMessenger",
                "Profile"
            );

            try
            {
                Directory.CreateDirectory(profileDir);
            }
            catch
            {
                // Ignore if profile directory already exists or is restricted
            }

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
                    ProcessStartInfo psi = new ProcessStartInfo
                    {
                        FileName = engine,
                        Arguments = arguments,
                        UseShellExecute = false,
                        WorkingDirectory = profileDir
                    };
                    Process.Start(psi);
                    return;
                }
                catch
                {
                    // Fall through to default shell browser
                }
            }

            try
            {
                Process.Start(new ProcessStartInfo
                {
                    FileName = targetUrl,
                    UseShellExecute = true
                });
            }
            catch (Exception ex)
            {
                MessageBox.Show(
                    "Quantro Messenger başlatılamadı: " + ex.Message,
                    "Quantro Messenger",
                    MessageBoxButtons.OK,
                    MessageBoxIcon.Error
                );
            }
        }

        private static string ResolveTargetUrl(string[] args)
        {
            if (args != null && args.Length > 0)
            {
                string raw = (args[0] ?? string.Empty).Trim();
                if (raw.StartsWith("https://quantro-messenger.vercel.app", StringComparison.OrdinalIgnoreCase))
                {
                    return raw;
                }
            }
            return BaseUrl;
        }

        private static string FindChromiumEngine()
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
                if (!string.IsNullOrEmpty(path) && File.Exists(path))
                {
                    return path;
                }
            }
            return null;
        }
    }
}
