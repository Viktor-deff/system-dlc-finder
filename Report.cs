using System;
using System.IO;
using System.Text;

namespace SdlcFinder
{
	static class ReportText
	{
		public const string Blind = "Чего проверка не увидит: игру и программу с лоадером уже закрыли, Защитник выключен, а Дискорд не был запущен.";

		public static string Build(Scanner s)
		{
			var sb = new StringBuilder();
			sb.AppendLine("System DLC Finder " + Scanner.Version);
			sb.AppendLine("Проверка: " + s.Started.ToString("dd.MM.yyyy HH:mm:ss") + Took(s));
			sb.AppendLine("Компьютер: " + s.Machine + ", пользователь " + s.User);
			sb.AppendLine("Система: " + s.Os);
			sb.AppendLine("Права администратора: " + (s.Admin ? "есть" : "нет, часть проверок пропущена"));
			sb.AppendLine();
			sb.AppendLine("================ ИТОГ ================");
			sb.AppendLine(s.VerdictTitle.ToUpperInvariant());
			sb.AppendLine(s.VerdictText);
			if (s.Proofs.Count > 0)
			{
				sb.AppendLine();
				sb.AppendLine("Доказательства:");
				for (int i = 0; i < s.Proofs.Count; i++) sb.AppendLine("  " + (i + 1) + ". " + s.Proofs[i]);
			}
			if (s.Clues.Count > 0)
			{
				sb.AppendLine();
				sb.AppendLine("Следы:");
				for (int i = 0; i < s.Clues.Count; i++) sb.AppendLine("  " + (i + 1) + ". " + s.Clues[i]);
			}
			if (s.Verdict == Verdict.Traces || s.Verdict == Verdict.Clean)
			{
				sb.AppendLine();
				sb.AppendLine(Blind);
			}
			sb.AppendLine();
			sb.AppendLine("=============== ПОДРОБНО ===============");
			foreach (var step in s.Steps)
			{
				sb.AppendLine();
				sb.AppendLine("[" + step.Number + "/" + s.Steps.Count + "] " + step.Title + (string.IsNullOrEmpty(step.Summary) ? "" : ": " + step.Summary));
				foreach (var f in step.Findings)
				{
					sb.AppendLine("  " + Tag(f.Mark) + " " + f.Text);
					if (!string.IsNullOrEmpty(f.Explain)) sb.AppendLine("       " + f.Explain);
					foreach (var d in f.Details) sb.AppendLine("       " + d);
				}
			}
			return sb.ToString();
		}

		static string Took(Scanner s)
		{
			if (s.Finished < s.Started) return "";
			return ", заняла " + Math.Max(1, (int)Math.Round((s.Finished - s.Started).TotalSeconds)) + " с";
		}

		static string Tag(Mark m)
		{
			switch (m)
			{
				case Mark.Proof: return "[!]";
				case Mark.Clue: return "[~]";
				case Mark.Note: return "[?]";
				case Mark.Ok: return "[ok]";
				default: return "[i]";
			}
		}

		// next to the exe first, the desktop and temp when that folder is read only
		public static string Save(string text, DateTime when)
		{
			string name = "SDLC-Finder-" + when.ToString("yyyyMMdd-HHmmss") + ".txt";
			foreach (var dir in new[] { AppDomain.CurrentDomain.BaseDirectory, Environment.GetFolderPath(Environment.SpecialFolder.Desktop), Path.GetTempPath() })
			{
				try
				{
					string path = Path.Combine(dir, name);
					File.WriteAllText(path, text, new UTF8Encoding(true));
					return path;
				}
				catch { }
			}
			return null;
		}
	}
}
