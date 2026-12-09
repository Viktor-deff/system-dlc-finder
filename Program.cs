using System;
using System.IO;
using System.Reflection;
using System.Runtime.Versioning;
using System.Text;
using System.Windows;

[assembly: AssemblyTitle("System DLC Finder")]
[assembly: AssemblyProduct("System DLC Finder")]
[assembly: AssemblyDescription("Проверка компьютера на чит System DLC")]
[assembly: AssemblyVersion("1.3.0.0")]
[assembly: AssemblyFileVersion("1.3.0.0")]
[assembly: AssemblyInformationalVersion("1.3")]
[assembly: TargetFramework(".NETFramework,Version=v4.8", FrameworkDisplayName = ".NET Framework 4.8")]

namespace SdlcFinder
{
	static class Program
	{
		[STAThread]
		static int Main(string[] args)
		{
			string mplog = Arg(args, "--mplog-dir");
			string report = Arg(args, "--report");
			if (report != null) return Headless(report, mplog);

			var app = new Application { ShutdownMode = ShutdownMode.OnMainWindowClose };
			app.DispatcherUnhandledException += (s, e) =>
			{
				e.Handled = true;
				MessageBox.Show(e.Exception.Message, "System DLC Finder", MessageBoxButton.OK, MessageBoxImage.Warning);
			};
			try
			{
				var ui = new MainWindow(mplog);
				app.Run(ui.Window);
			}
			catch (Exception e)
			{
				MessageBox.Show("Окно не открылось: " + e.Message, "System DLC Finder", MessageBoxButton.OK, MessageBoxImage.Error);
				return 3;
			}
			return 0;
		}

		// the same checks without a window, the report goes to the given file
		static int Headless(string path, string mplog)
		{
			var s = new Scanner();
			if (mplog != null) s.MplogDir = mplog;
			s.Run();
			File.WriteAllText(path, ReportText.Build(s), new UTF8Encoding(true));
			switch (s.Verdict)
			{
				case Verdict.Found:
				case Verdict.Injected: return 2;
				case Verdict.Traces: return 1;
				default: return 0;
			}
		}

		static string Arg(string[] args, string name)
		{
			int i = Array.IndexOf(args, name);
			return i >= 0 && i + 1 < args.Length ? args[i + 1] : null;
		}
	}
}
