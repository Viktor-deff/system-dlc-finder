using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.Globalization;
using System.IO;
using System.Linq;
using System.Management;
using System.Runtime.InteropServices;
using System.Security.Principal;
using System.Text;

// Read only: it never writes into other processes and never changes the system.
// The only file it creates is its own report next to the exe.
namespace SdlcFinder
{
	// order matters: a step shows its worst mark
	enum Mark { Info, Ok, Note, Clue, Proof }

	enum Verdict { Found, Injected, Traces, Clean }

	class Finding
	{
		public readonly Mark Mark;
		public readonly string Text;
		public string Explain;
		public readonly List<string> Details = new List<string>();

		public Finding(Mark mark, string text) { Mark = mark; Text = text; }

		public Finding Why(string text) { Explain = text; return this; }
		public Finding With(params string[] lines) { Details.AddRange(lines); return this; }
	}

	class Step
	{
		public readonly int Number;
		public readonly string Title, Hint;
		public readonly double Weight;
		public readonly Action<Step> Work;
		public List<Finding> Findings = new List<Finding>();
		public string Summary;
		public Mark Status;
		public bool Done;

		public Step(int number, string title, string hint, double weight, Action<Step> work)
		{
			Number = number; Title = title; Hint = hint; Weight = weight; Work = work;
		}

		public Finding Add(Mark mark, string text)
		{
			var f = new Finding(mark, text);
			Findings.Add(f);
			return f;
		}

		public void Finish()
		{
			Findings = Findings.OrderByDescending(f => f.Mark).ToList();
			Status = Findings.Count == 0 ? Mark.Info : Findings[0].Mark;
			if (string.IsNullOrEmpty(Summary)) Summary = Status == Mark.Ok ? "Чисто" : "";
			Done = true;
		}
	}

	class Region { public long Base, Size, AllocBase; public uint Protect, Type; }

	class Needle
	{
		public string Word; public byte[] Bytes;
		public Needle(string word, byte[] bytes) { Word = word; Bytes = bytes; }
	}

	class Hit { public int Count; public long First; public bool InHiddenImage; }

	class Taint { public DateTime Time; public string Victim, Reason; public int VictimPid; public bool Original; }

	class Scanner
	{
		public const string Version = "1.3";
		const string LoaderDiscordId = "432980957394370572";

		// strings that only System DLC has: the cheat dll and its loader dll
		static readonly string[] Signatures = {
			"SYSTEMDLC-HWID", "SystemLoader.Native", "systemloader_run", "systemloader_security_check", "systemdlc-artifact", "safemode_clean.dll"
		};
		// the cosmetics server of the visual Pulse Visuals. System DLC talks to it too, so these strings alone do not tell the two apart
		static readonly string[] PulseStrings = { "PulseCosmetics/", "cosmetics.pulsevisuals.pro", "cosmetics-eu.pulsevisuals.pro" };

		static bool IsPulse(string word) { return Array.IndexOf(PulseStrings, word) >= 0; }

		static readonly string[] GameNames = { "javaw", "java" };

		// programs that normally run as admin or inject overlays on their own
		static readonly string[] KnownOverlays = {
			"discordhookhelper64.exe", "discordhookhelper.exe", "inject-helper64-v2.exe", "inject-helper64.exe", "inject-helper32.exe",
			"gameoverlayui.exe", "rtsshooksloader64.exe", "rtss.exe", "nvsphelper64.exe", "nvcontainer.exe", "obs64.exe", "overwolf.exe", "msiafterburner.exe",
			"lunar client.exe", "tl.exe", "tlauncher.exe", "legacylauncher.exe", "minecraftlauncher.exe", "minecraft.exe", "badlion client.exe", "feather launcher.exe"
		};
		static readonly string[] AdminToolNames = {
			"anydesk", "processhacker", "systeminformer", "procexp", "procexp64", "taskmgr", "cmd", "powershell", "pwsh", "conhost", "openconsole",
			"windowsterminal", "mmc", "regedit", "everything", "winprefetchview", "lastactivityview", "journaltrace", "rudesktop", "rustdesk", "sdlc-finder"
		};
		static readonly string[] VendorFolders = {
			"\\nvidia corporation\\", "\\lenovo\\", "\\asus\\", "\\msi\\", "\\intel\\", "\\realtek\\", "\\amd\\", "\\razer\\", "\\logitech\\",
			"\\corsair\\", "\\steelseries\\", "\\common files\\", "\\windows defender\\", "\\microsoft\\"
		};

		public string MplogDir = @"C:\ProgramData\Microsoft\Windows Defender\Support";
		public readonly List<Step> Steps = new List<Step>();
		public readonly List<string> Proofs = new List<string>();
		public readonly List<string> Clues = new List<string>();
		public bool SystemDlcInMemory, GameInjected;
		public readonly bool Admin;
		public readonly string Machine, User, Os;
		public DateTime Started, Finished;

		public event Action<Step> StepStarted, StepFinished;
		public event Action<double> Progress;

		// tests only: lets a normal process stand in for a program running as admin, matched by its path
		internal Predicate<string> TreatAsElevated = null;

		Step current;
		double doneWeight, totalWeight;

		public Scanner()
		{
			Steps.Add(new Step(1, "Память игры и программ", "игра и все программы, запущенные от админа", 55, CheckMemory));
			Steps.Add(new Step(2, "Лог Защитника Windows", "кто влезал в игру и в другие программы", 12, CheckDefender));
			Steps.Add(new Step(3, "Лог Дискорда", "лоадер узнаёт у Дискорда ID игрока", 3, CheckDiscord));
			Steps.Add(new Step(4, "DNS кэш", "адреса серверов чита", 5, CheckDns));
			Steps.Add(new Step(5, "Браузеры", "история, в том числе удалённая", 15, CheckBrowsers));
			Steps.Add(new Step(6, "Prefetch", "запуски Python и игры за неделю", 6, CheckPrefetch));
			Steps.Add(new Step(7, "Разделы диска", "маленький раздел FAT32 из их гайда", 4, CheckVolumes));
			foreach (var s in Steps) totalWeight += s.Weight;
			Machine = Environment.MachineName;
			User = Environment.UserName;
			Os = WindowsVersion();
			Admin = new WindowsPrincipal(WindowsIdentity.GetCurrent()).IsInRole(WindowsBuiltInRole.Administrator);
			Started = DateTime.Now;
		}

		public Verdict Verdict
		{
			get { return SystemDlcInMemory ? Verdict.Found : GameInjected ? Verdict.Injected : Clues.Count > 0 ? Verdict.Traces : Verdict.Clean; }
		}

		public string VerdictTitle
		{
			get
			{
				switch (Verdict)
				{
					case Verdict.Found: return "Найден System DLC";
					case Verdict.Injected: return "Найден инжект в игру";
					case Verdict.Traces: return "Прямых доказательств нет";
					default: return "Следов System DLC не найдено";
				}
			}
		}

		public string VerdictText
		{
			get
			{
				string proofs = Proofs.Count + " " + Plural(Proofs.Count, "доказательство", "доказательства", "доказательств");
				string clues = Clues.Count + " " + Plural(Clues.Count, "след", "следа", "следов");
				switch (Verdict)
				{
					case Verdict.Found: return Clues.Count > 0 ? proofs + " и " + clues : proofs;
					case Verdict.Injected: return "Чужая программа влезала в игру. " + Capital(Clues.Count > 0 ? proofs + " и " + clues : proofs);
					case Verdict.Traces: return "Но на компьютере есть " + clues + " System DLC";
					default: return Admin ? "Все проверки чистые" : "Часть проверок пропущена: нет прав администратора";
				}
			}
		}

		public void Run()
		{
			Started = DateTime.Now;
			try { Process.EnterDebugMode(); } catch { }
			foreach (var s in Steps)
			{
				current = s;
				if (StepStarted != null) StepStarted(s);
				Tick(0);
				try { s.Work(s); }
				catch (Exception e)
				{
					s.Add(Mark.Note, "Проверка не удалась").With(e.Message);
					if (string.IsNullOrEmpty(s.Summary)) s.Summary = "Ошибка";
				}
				s.Finish();
				doneWeight += s.Weight;
				current = null;
				Tick(0);
				if (StepFinished != null) StepFinished(s);
			}
			Finished = DateTime.Now;
		}

		void Tick(double fraction)
		{
			var handler = Progress;
			if (handler == null) return;
			double now = doneWeight + (current != null ? current.Weight * Math.Max(0, Math.Min(1, fraction)) : 0);
			handler(now / totalWeight);
		}

		// memory

		class Target
		{
			public int Pid, Il;
			public string Name, Started;
			public bool Game, Usual;
			public IntPtr Handle;
			public List<Region> Regions;
			public Dictionary<long, bool> Hidden;
			public readonly List<Region> ToScan = new List<Region>();
			public long Bytes;

			public string Who { get { return Name + ".exe"; } }
			public string Meta { get { return "pid " + Pid + (Started != null ? ", запущен " + Started : "") + (Il == 3 ? ", от админа" : ""); } }
		}

		void CheckMemory(Step step)
		{
			var me = Process.GetCurrentProcess();
			int self = me.Id, mySession = me.SessionId;
			var needles = new List<Needle>();
			foreach (var w in Signatures.Concat(PulseStrings))
			{
				needles.Add(new Needle(w, Encoding.ASCII.GetBytes(w)));
				needles.Add(new Needle(w, Encoding.Unicode.GetBytes(w)));
			}

			var targets = new List<Target>();
			var odd = new List<string>();
			var common = new List<string>();
			int denied = 0, games = 0, elevatedRead = 0;
			foreach (var p in Process.GetProcesses())
			{
				using (p)
				{
					int pid = p.Id;
					if (pid == 0 || pid == 4 || pid == self) continue;
					string name = SafeName(p);
					bool game = Array.IndexOf(GameNames, name.ToLowerInvariant()) >= 0;
					int il = Native.Integrity(pid);
					bool mine = SafeSession(p) == mySession;
					string path = null;
					bool elevatedUser = mine && il == 3;
					if (mine && !elevatedUser && TreatAsElevated != null) { path = Native.ImagePath(pid); elevatedUser = TreatAsElevated(path); }
					if (!game && !elevatedUser) continue;
					if (path == null) path = Native.ImagePath(pid);

					// the loader goes into any program running as admin, so every one of them is listed and read
					bool usual = IsWindowsOrVendor(path) || IsAdminTool(name);
					if (elevatedUser && !game) (usual ? common : odd).Add(name + ".exe (" + pid + ")");

					IntPtr h = Native.OpenProcess(Native.Query | Native.VmRead, false, pid);
					if (h == IntPtr.Zero) { if (game || (elevatedUser && !usual)) denied++; continue; }
					var regions = Regions(h);
					var hidden = HiddenCodeAllocations(h, regions);
					if (game) games++; else elevatedRead++;
					if (!game && hidden.Count == 0) { Native.CloseHandle(h); continue; }

					var t = new Target { Pid = pid, Il = il, Name = name, Started = StartedAt(p), Game = game, Usual = usual, Handle = h, Regions = regions, Hidden = hidden };
					foreach (var r in regions)
					{
						if (!ReadableRegion(r)) continue;
						if (game ? r.Type != Native.MemImage : hidden.ContainsKey(r.AllocBase)) { t.ToScan.Add(r); t.Bytes += r.Size; }
					}
					targets.Add(t);
				}
			}

			long total = 0, done = 0;
			foreach (var t in targets) total += t.Bytes;
			// what the summary line names: proofs first, then the softer finds
			var found = new List<string>();
			var weak = new List<string>();
			try
			{
				foreach (var t in targets)
				{
					long before = done;
					var hits = Scan(t.Handle, t.ToScan, needles, t.Hidden, read => { if (total > 0) Tick((double)(before + read) / total); });
					done += t.Bytes;
					Describe(step, t, hits, found, weak);
				}
			}
			finally
			{
				foreach (var t in targets) Native.CloseHandle(t.Handle);
			}

			if (games == 0)
				step.Add(Mark.Info, "Игра (javaw.exe) сейчас не запущена, её память не проверить").Why("Следы чита после анхука живут только в памяти запущенной игры.");
			if (denied > 0)
				step.Add(Mark.Note, "Не удалось открыть процессов: " + denied).Why(Admin ? "Возможно, их защищает античит или антивирус." : "Нужны права администратора.");
			int elevated = odd.Count + common.Count;
			if (elevated > 0)
			{
				odd.Sort(StringComparer.OrdinalIgnoreCase);
				common.Sort(StringComparer.OrdinalIgnoreCase);
				var list = step.Add(odd.Count > 0 ? Mark.Note : Mark.Info, "Программы, запущенные от админа: " + elevated + ", проверена каждая")
					.Why("Лоадер System DLC вкалывают в любую программу, запущенную от админа. Обычные программы так не запускают, на них стоит посмотреть первыми.");
				if (odd.Count > 0) list.Details.Add("Обычные программы: " + string.Join(", ", odd));
				if (common.Count > 0) list.Details.Add("Системные, драйверы и инструменты: " + string.Join(", ", common));
			}
			else
				step.Add(Mark.Info, "Программ, запущенных от админа, нет").Why("Значит, лоадеру сейчас негде сидеть.");
			step.Add(Mark.Info, "Прочитано процессов игры: " + games + ", программ от админа: " + elevatedRead);

			found.AddRange(weak);
			if (found.Count > 0) step.Summary = Capital(string.Join(", ", found));
			else if (games == 0) step.Summary = "Игра не запущена";
			else if (elevated > 0) step.Summary = "Чисто, проверено программ от админа: " + elevated;
			else step.Summary = "Чисто";
		}

		void Describe(Step step, Target t, Dictionary<string, Hit> hits, List<string> found, List<string> weak)
		{
			// a DLL mapped by hand, with no module entry: that is how any injected loader or cheat looks, whatever its strings say
			var dlls = new List<string>();
			foreach (var kv in t.Hidden)
			{
				if (!kv.Value) continue;
				long size = 0;
				foreach (var r in t.Regions) if (r.AllocBase == kv.Key) size += r.Size;
				dlls.Add("скрытая DLL: адрес 0x" + kv.Key.ToString("X") + ", " + (size >> 10) + " КБ");
			}

			// System DLC's own strings prove it. The Pulse server alone proves it only inside a DLL mapped by hand into the game:
			// the visual Pulse Visuals is an ordinary mod and talks to the same server
			bool inImage = hits.Values.Any(h => h.InHiddenImage);
			bool proven = hits.Keys.Any(k => !IsPulse(k)) || (t.Game && inImage);
			if (proven)
			{
				SystemDlcInMemory = true;
				Finding f;
				if (t.Game && inImage)
				{
					f = step.Add(Mark.Proof, "System DLC сейчас вколот в игру " + t.Who).Why("Чит работает в игре прямо сейчас.");
					Proofs.Add("System DLC вколот в игру прямо сейчас: " + t.Who + " (" + t.Meta + ")");
					found.Add("чит в " + t.Who);
				}
				else if (t.Game)
				{
					f = step.Add(Mark.Proof, "В памяти игры " + t.Who + " остались следы System DLC после анхука")
						.Why("Чит был вколот в этот запуск игры. Кнопка Clean эти строки не стирает, они живут, пока игру не перезапустят.");
					Proofs.Add("Следы System DLC в памяти игры после анхука: " + t.Who + " (" + t.Meta + "). Чит был вколот в этот запуск игры");
					found.Add("следы чита в " + t.Who);
				}
				else
				{
					f = step.Add(Mark.Proof, "Лоадер System DLC спрятан в программе " + t.Who)
						.Why("Лоадер вкалывают в любую программу, запущенную от админа, здесь это " + t.Who + ". Он живёт в ней, пока её не закроют, кнопка Clean его не убирает.");
					Proofs.Add("Лоадер System DLC спрятан в " + t.Who + " (" + t.Meta + ")");
					found.Add("лоадер в " + t.Who);
				}
				f.Details.Add(t.Meta);
				f.Details.AddRange(HitLines(hits));
			}
			else if (hits.Count > 0 && t.Game)
			{
				// only the Pulse server in the game: the visual itself, or what System DLC leaves after unhook
				string pulse = PulseInGame(t.Pid);
				Finding f;
				if (pulse != null)
					f = step.Add(Mark.Note, "В игре " + t.Who + " стоит Pulse Visuals, в памяти адрес его сервера косметики")
						.Why("Pulse Visuals это визуалка, а не System DLC. Сервер косметики у них общий, поэтому по этим строкам их не отличить. Вкалывали ли что-то в игру, покажет лог Защитника.");
				else
				{
					f = step.Add(Mark.Clue, "В памяти игры " + t.Who + " адрес сервера Pulse, а Pulse Visuals в этой игре нет")
						.Why("Этот сервер косметики общий у визуалки Pulse Visuals и у System DLC. Мода Pulse Visuals в этой игре не видно, поэтому строки, скорее всего, остались от System DLC после анхука. Проверь моды игры: косметику Pulse может нести и другая визуалка.");
					Clues.Add("В памяти игры адрес сервера Pulse без мода Pulse Visuals: " + t.Who + " (" + t.Meta + "). Так остаётся после System DLC");
					weak.Add("сервер Pulse в " + t.Who);
				}
				f.Details.Add(t.Meta);
				if (pulse != null) f.Details.Add("Pulse Visuals: " + pulse);
				f.Details.AddRange(HitLines(hits));
			}
			else if (hits.Count > 0)
			{
				// the Pulse server in hidden code of a program running as admin, without the loader's own strings
				var f = step.Add(t.Usual ? Mark.Note : Mark.Clue, "Скрытый код с адресом сервера Pulse в программе " + t.Who)
					.Why("Код вколот вручную, в обход Windows, в программу, запущенную от админа. Строк лоадера System DLC в нём нет, но адрес сервера Pulse есть. Обычные программы так код не грузят.");
				f.Details.Add(t.Meta);
				f.Details.AddRange(HitLines(hits));
				f.Details.AddRange(dlls);
				if (!t.Usual)
				{
					Clues.Add("Скрытый код с адресом сервера Pulse в программе " + t.Who + " (" + t.Meta + ")");
					weak.Add("скрытый код в " + t.Who);
				}
				dlls.Clear();
			}

			if (dlls.Count > 0)
			{
				var info = new List<string> { t.Meta };
				info.AddRange(dlls);
				if (proven)
					step.Add(Mark.Note, "Скрытые DLL без имени в " + t.Who + ": " + dlls.Count).Why("Их вкололи вручную, в обход Windows.").With(info.ToArray());
				else if (t.Game)
				{
					GameInjected = true;
					step.Add(Mark.Proof, "В игре " + t.Who + " скрытая DLL без имени")
						.Why("Её вкололи вручную, в обход Windows. Обычные моды и оверлеи так не грузятся.")
						.With(info.ToArray());
					Proofs.Add("В игре скрытая DLL без имени, вколота вручную: " + t.Who + " (" + t.Meta + ")");
					found.Add("скрытая DLL в " + t.Who);
				}
				else if (t.Usual)
				{
					// system and driver programs: shown, but kept out of the verdict
					step.Add(Mark.Note, "Скрытая DLL без имени в " + t.Who)
						.Why("Её вкололи вручную, в обход Windows. Это системная или драйверная программа, такое у них изредка бывает и без читов, но лоадер мог сесть и сюда.")
						.With(info.ToArray());
				}
				else
				{
					step.Add(Mark.Clue, "Скрытая DLL без имени в программе " + t.Who)
						.Why("Её вкололи вручную, в обход Windows, в программу, запущенную от админа. Так выглядит вколотый лоадер, даже если строк System DLC в нём нет. Обычные программы так DLL не грузят.")
						.With(info.ToArray());
					Clues.Add("Скрытая DLL без имени в программе " + t.Who + " (" + t.Meta + "). Так выглядит вколотый лоадер");
					weak.Add("скрытая DLL в " + t.Who);
				}
			}
			if (t.Game || dlls.Count > 0 || hits.Count > 0)
				foreach (var th in BareThreads(t.Pid, t.Regions))
					step.Add(Mark.Note, "Поток с кодом не из DLL в " + t.Who).With(th);
			if (t.Game && hits.Count == 0 && dlls.Count == 0) step.Add(Mark.Ok, "Игра " + t.Who + ": следов System DLC нет").With(t.Meta);
		}

		static IEnumerable<string> HitLines(Dictionary<string, Hit> hits)
		{
			return hits.Select(kv => kv.Key + ": " + Times(kv.Value.Count) + ", адрес 0x" + kv.Value.First.ToString("X") + (kv.Value.InHiddenImage ? ", внутри скрытой DLL" : ", в куче процесса"));
		}

		// Pulse Visuals in this game: its own folder in the command line, or a pulse jar among the mods of the game folder
		static string PulseInGame(int pid)
		{
			string cmd = Native.CommandLine(pid);
			if (string.IsNullOrEmpty(cmd)) return null;
			int at = cmd.IndexOf("pulsevisual", StringComparison.OrdinalIgnoreCase);
			if (at >= 0) return "в запуске игры " + Around(cmd, at);
			string dir = GameDir(cmd);
			if (dir == null) return null;
			try
			{
				foreach (var jar in Directory.GetFiles(Path.Combine(dir, "mods"), "*.jar"))
					if (NameWords(Path.GetFileNameWithoutExtension(jar)).Contains("pulse")) return jar;
			}
			catch { }
			return null;
		}

		static string GameDir(string cmd)
		{
			int i = cmd.IndexOf("--gameDir", StringComparison.OrdinalIgnoreCase);
			if (i < 0) return null;
			string rest = cmd.Substring(i + 9).TrimStart();
			if (rest.Length == 0) return null;
			if (rest[0] == '"') { int e = rest.IndexOf('"', 1); return e > 1 ? rest.Substring(1, e - 1) : null; }
			int sp = rest.IndexOf(' ');
			return sp < 0 ? rest : rest.Substring(0, sp);
		}

		// the one argument around a match, never the whole command line: it holds the game's access token
		static string Around(string s, int at)
		{
			int a = at, b = at;
			while (a > 0 && s[a - 1] != ' ' && s[a - 1] != '"' && s[a - 1] != '=') a--;
			while (b < s.Length && s[b] != ' ' && s[b] != '"' && s[b] != ';') b++;
			string arg = s.Substring(a, b - a);
			return arg.Length > 160 ? arg.Substring(0, 160) + "..." : arg;
		}

		static List<string> NameWords(string s)
		{
			var res = new List<string>();
			var sb = new StringBuilder();
			foreach (char c in s.ToLowerInvariant())
			{
				if (char.IsLetterOrDigit(c)) { sb.Append(c); continue; }
				if (sb.Length > 0) { res.Add(sb.ToString()); sb.Clear(); }
			}
			if (sb.Length > 0) res.Add(sb.ToString());
			return res;
		}

		static List<Region> Regions(IntPtr h)
		{
			var list = new List<Region>();
			long a = 0; int size = Marshal.SizeOf(typeof(Native.MBI));
			while (a < 0x7FFFFFFFFFFF)
			{
				Native.MBI m;
				if (Native.VirtualQueryEx(h, new IntPtr(a), out m, size) == 0) break;
				long rs = m.RegionSize.ToInt64();
				if (rs <= 0) break;
				if (m.State == Native.MemCommit) list.Add(new Region { Base = m.BaseAddress.ToInt64(), Size = rs, AllocBase = m.AllocationBase.ToInt64(), Protect = m.Protect, Type = m.Type });
				a = m.BaseAddress.ToInt64() + rs;
			}
			return list;
		}

		static bool ReadableRegion(Region r) { return r.Protect != 0 && (r.Protect & 0x01) == 0 && (r.Protect & 0x100) == 0; }

		// private allocations that contain executable memory; value says whether the allocation starts with an MZ header
		static Dictionary<long, bool> HiddenCodeAllocations(IntPtr h, List<Region> regions)
		{
			var res = new Dictionary<long, bool>();
			foreach (var r in regions)
			{
				if (r.Type != Native.MemPrivate || !Native.Executable(r.Protect) || res.ContainsKey(r.AllocBase)) continue;
				var head = new byte[2]; IntPtr got;
				bool mz = Native.ReadProcessMemory(h, new IntPtr(r.AllocBase), head, new IntPtr(2), out got) && head[0] == 0x4D && head[1] == 0x5A;
				res[r.AllocBase] = mz;
			}
			return res;
		}

		static Dictionary<string, Hit> Scan(IntPtr h, List<Region> regions, List<Needle> needles, Dictionary<long, bool> hiddenBases, Action<long> progress)
		{
			var table = new List<Needle>[256];
			int maxLen = 0;
			foreach (var n in needles)
			{
				int b = n.Bytes[0];
				if (table[b] == null) table[b] = new List<Needle>();
				table[b].Add(n);
				if (n.Bytes.Length > maxLen) maxLen = n.Bytes.Length;
			}
			var hits = new Dictionary<string, Hit>();
			const int Chunk = 16 << 20;
			var buf = new byte[Chunk + maxLen];
			long readSoFar = 0, reported = 0;
			foreach (var r in regions)
			{
				bool mz, inHidden = hiddenBases.TryGetValue(r.AllocBase, out mz) && mz;
				for (long off = 0; off < r.Size; off += Chunk)
				{
					long want = Math.Min(Chunk + maxLen, r.Size - off);
					IntPtr got;
					Native.ReadProcessMemory(h, new IntPtr(r.Base + off), buf, new IntPtr(want), out got);
					readSoFar += Math.Min(Chunk, r.Size - off);
					if (progress != null && readSoFar - reported >= (8 << 20)) { reported = readSoFar; progress(readSoFar); }
					int len = (int)got.ToInt64();
					if (len <= 0) continue;
					int limit = Math.Min(len, Chunk);
					for (int i = 0; i < limit; i++)
					{
						var list = table[buf[i]];
						if (list == null) continue;
						for (int j = 0; j < list.Count; j++)
						{
							byte[] nb = list[j].Bytes;
							if (i + nb.Length > len) continue;
							int k = 1;
							while (k < nb.Length && buf[i + k] == nb[k]) k++;
							if (k < nb.Length) continue;
							Hit hit;
							if (!hits.TryGetValue(list[j].Word, out hit)) { hit = new Hit { First = r.Base + off + i }; hits[list[j].Word] = hit; }
							hit.Count++;
							if (inHidden) hit.InHiddenImage = true;
						}
					}
				}
			}
			if (progress != null) progress(readSoFar);
			return hits;
		}

		static List<string> BareThreads(int pid, List<Region> regions)
		{
			var res = new List<string>();
			var images = regions.Where(r => r.Type == Native.MemImage).ToList();
			IntPtr snap = Native.CreateToolhelp32Snapshot(4, 0);
			var e = new Native.THREADENTRY32(); e.dwSize = (uint)Marshal.SizeOf(typeof(Native.THREADENTRY32));
			if (Native.Thread32First(snap, ref e))
			{
				do
				{
					if (e.th32OwnerProcessID != pid) continue;
					IntPtr th = Native.OpenThread(0x0040, false, e.th32ThreadID);
					if (th == IntPtr.Zero) continue;
					IntPtr start; long created = 0, x, k, u;
					bool ok = Native.NtQueryInformationThread(th, 9, out start, IntPtr.Size, IntPtr.Zero) == 0;
					Native.GetThreadTimes(th, out created, out x, out k, out u);
					Native.CloseHandle(th);
					long s = start.ToInt64();
					if (!ok || s == 0) continue;
					if (images.Any(r => s >= r.Base && s < r.Base + r.Size)) continue;
					res.Add("поток " + e.th32ThreadID + " с адреса 0x" + s.ToString("X") + ", создан " + (created > 0 ? DateTime.FromFileTime(created).ToString("dd.MM HH:mm:ss") : "?"));
				} while (Native.Thread32Next(snap, ref e));
			}
			Native.CloseHandle(snap);
			return res;
		}

		// Defender log

		class Injection { public DateTime Time; public string Victim, By, Origin; public int Pid; }

		void CheckDefender(Step step)
		{
			bool off = DefenderStatus(step);
			string[] files;
			try { files = Directory.GetFiles(MplogDir, "MPLog-*.log"); }
			catch (UnauthorizedAccessException) { step.Add(Mark.Note, "Лог Защитника не прочитать: нужны права администратора"); step.Summary = "Нет доступа"; return; }
			catch (Exception e) { step.Add(Mark.Note, "Лог Защитника не прочитать").With(e.Message); step.Summary = "Лог недоступен"; return; }
			if (files.Length == 0) { step.Add(Mark.Note, "Логов Защитника нет").Why("Защитник выключен, или стоит другой антивирус."); step.Summary = "Лога нет"; return; }

			var events = new List<Taint>();
			var seen = new HashSet<string>();
			for (int i = 0; i < files.Length; i++)
			{
				Tick((double)i / files.Length);
				try
				{
					using (var fs = new FileStream(files[i], FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete))
					using (var sr = new StreamReader(fs, Encoding.Unicode, true))
					{
						string line;
						while ((line = sr.ReadLine()) != null)
						{
							if (line.IndexOf("tainted", StringComparison.Ordinal) < 0) continue;
							var t = ParseTaint(line);
							if (t != null && seen.Add(line)) events.Add(t);
						}
					}
				}
				catch (Exception e) { step.Add(Mark.Note, "Файл лога не прочитан: " + Path.GetFileName(files[i])).With(e.Message); }
			}
			events.Sort((a, b) => a.Time.CompareTo(b.Time));

			// the "is tainted" line and the "originally tainted" line of one injection share the timestamp
			var injections = new List<Injection>();
			var byKey = new Dictionary<string, Injection>();
			var python = new List<Taint>();
			var overlays = new List<string>();
			int others = 0;
			foreach (var t in events)
			{
				string victim = Path.GetFileName(t.Victim), reason = Path.GetFileName(t.Reason);
				bool victimIsGame = IsGameFile(victim);
				bool byOverlay = Array.IndexOf(KnownOverlays, reason.ToLowerInvariant()) >= 0;
				if (victimIsGame && !byOverlay)
				{
					string key = t.Time.Ticks + "|" + t.Victim.ToLowerInvariant();
					Injection inj;
					if (!byKey.TryGetValue(key, out inj)) { inj = new Injection { Time = t.Time, Victim = victim }; byKey[key] = inj; injections.Add(inj); }
					if (t.VictimPid > 0) inj.Pid = t.VictimPid;
					if (t.Original) inj.Origin = t.Reason; else inj.By = t.Reason;
				}
				else if (IsPython(reason)) python.Add(t);
				else if (victimIsGame) { if (!overlays.Contains(reason)) overlays.Add(reason); }
				else others++;
			}

			// System DLC starts in Python: its script puts the loader into some program, and that program puts the cheat into the game.
			// Only that chain proves the cheat. Anti-cheats of other games and check tools touch every process, they are only noted;
			// any other program is a clue for the moderator to look at
			var chain = new List<Injection>();
			var odd = new List<Injection>();
			var calm = new List<Injection>();
			foreach (var inj in injections)
			{
				string by = FileOrEmpty(inj.By), origin = FileOrEmpty(inj.Origin);
				bool fromPython = IsPython(origin) || IsPython(by)
					|| python.Any(p => SameText(Path.GetFileName(p.Victim), by) && p.Time <= inj.Time && inj.Time - p.Time <= TimeSpan.FromHours(12));
				if (fromPython) chain.Add(inj);
				else if (Calm(inj.By) && (inj.Origin == null || SameText(inj.Origin, inj.By) || Calm(inj.Origin))) calm.Add(inj);
				else odd.Add(inj);
			}

			foreach (var g in chain.GroupBy(i => FileOrEmpty(i.By).ToLowerInvariant()))
			{
				GameInjected = true;
				var list = g.ToList();
				string by = FileOrEmpty(list[0].By);
				string head = (by.Length > 0 ? by + " влезал в игру " : "В игру влезала чужая программа ") + Times(list.Count) + ", цепочка началась с Python";
				var f = step.Add(Mark.Proof, head)
					.Why("Так запускается System DLC: скрипт с их сайта выполняют в Python от админа, Python вкалывает лоадер в программу, а она вкалывает чит в игру. Защитник Windows записал эту цепочку.");
				foreach (var inj in list.Take(12)) f.Details.Add(Stamp(inj.Time) + "  в " + inj.Victim + (inj.Pid > 0 ? " (pid " + inj.Pid + ")" : ""));
				if (list.Count > 12) f.Details.Add("и ещё " + (list.Count - 12));
				if (list[0].By != null) f.Details.Add("Программа: " + list[0].By);
				string start = list.Select(i => i.Origin).FirstOrDefault(o => o != null && IsPython(Path.GetFileName(o)));
				if (start != null) f.Details.Add("Цепочка началась с: " + start);
				Proofs.Add("Защитник Windows: " + head + " (" + Moments(list.Select(i => i.Time)) + ")");
			}

			foreach (var g in odd.GroupBy(i => FileOrEmpty(i.By).ToLowerInvariant()))
			{
				var list = g.ToList();
				string by = FileOrEmpty(list[0].By);
				string head = (by.Length > 0 ? by : "Чужая программа") + " влезал в игру " + Times(list.Count);
				var f = step.Add(Mark.Clue, head)
					.Why("Защитник Windows записал, что эта программа вмешивалась в процесс игры. Так вкалывают читы, но так же делают античиты других игр, оверлеи и программы записи. Цепочки из Python, как у System DLC, здесь нет. Посмотри, что это за программа.");
				foreach (var inj in list.Take(12))
					f.Details.Add(Stamp(inj.Time) + "  в " + inj.Victim + (inj.Pid > 0 ? " (pid " + inj.Pid + ")" : "")
						+ (inj.Origin != null && !SameText(inj.Origin, inj.By) ? ", цепочка началась с " + Path.GetFileName(inj.Origin) : ""));
				if (list.Count > 12) f.Details.Add("и ещё " + (list.Count - 12));
				if (list[0].By != null) f.Details.Add("Программа: " + list[0].By);
				Clues.Add("Защитник Windows: " + head + " (" + Moments(list.Select(i => i.Time)) + ")");
			}

			if (calm.Count > 0)
				step.Add(Mark.Info, "В игру заглядывали античиты, игры и программы проверки: " + string.Join(", ", calm.Select(i => FileOrEmpty(i.By)).Distinct(StringComparer.OrdinalIgnoreCase)))
					.Why("Античиты других игр (например Rust, Valorant, Fortnite) и программы удалённого доступа трогают все процессы подряд. Защитник это записывает, но к читам это отношения не имеет.")
					.With(calm.GroupBy(i => i.By ?? "?", StringComparer.OrdinalIgnoreCase).Select(g => g.Key + ": " + Times(g.Count()) + " (" + Moments(g.Select(i => i.Time)) + ")").ToArray());

			foreach (var g in python.GroupBy(t => Path.GetFileName(t.Victim).ToLowerInvariant()))
			{
				var list = g.ToList();
				string victim = Path.GetFileName(list[0].Victim);
				var f = step.Add(Mark.Clue, "Python влезал в " + victim + ": " + Times(list.Count))
					.Why("Так запускают лоадер System DLC: скрипт с их сайта выполняют в Python от админа, и он вкалывает лоадер в любую программу, запущенную от админа.");
				foreach (var t in list) f.Details.Add(Stamp(t.Time) + "  " + Path.GetFileName(t.Reason) + " влез в " + victim + (t.VictimPid > 0 ? " (pid " + t.VictimPid + ")" : ""));
				f.Details.Add("Python: " + list[list.Count - 1].Reason);
				Clues.Add("Защитник Windows: Python влезал в " + victim + " " + Times(list.Count) + " (" + Moments(list.Select(t => t.Time)) + "). Так запускают лоадер System DLC");
			}

			if (overlays.Count > 0)
				step.Add(Mark.Info, "В игру влезали оверлеи: " + string.Join(", ", overlays)).Why("Это нормально: так работают оверлеи Дискорда, Steam и программ записи.");
			if (chain.Count == 0 && odd.Count == 0 && python.Count == 0)
				step.Add(Mark.Ok, "Чужие программы в игру не влезали, Python не влезал в программы").With("Файлов лога: " + files.Length);
			if (others > 0)
				step.Add(Mark.Info, "Других записей о вмешательстве: " + others).Why("Это программы, которые трогают друг друга. К игре и Python они отношения не имеют.");
			if (events.Count > 0)
				step.Add(Mark.Info, "Время записей переведено из UTC в местное");

			if (chain.Count > 0) step.Summary = "Цепочка из Python в игру: " + Times(chain.Count);
			else if (odd.Count > 0) step.Summary = "В игру влезали: " + string.Join(", ", odd.Select(i => FileOrEmpty(i.By)).Where(s => s.Length > 0).Distinct(StringComparer.OrdinalIgnoreCase));
			else if (python.Count > 0) step.Summary = "Python влезал в " + string.Join(", ", python.Select(t => Path.GetFileName(t.Victim)).Distinct(StringComparer.OrdinalIgnoreCase));
			else if (off) step.Summary = "Чисто, но Защитник выключен";
			else step.Summary = "Чисто";
		}

		bool DefenderStatus(Step step)
		{
			bool off = false;
			try
			{
				Wmi(@"root\Microsoft\Windows\Defender", "SELECT AntivirusEnabled, RealTimeProtectionEnabled FROM MSFT_MpComputerStatus", m =>
				{
					bool rt = Convert.ToBoolean(m["RealTimeProtectionEnabled"]), av = Convert.ToBoolean(m["AntivirusEnabled"]);
					if (rt && av) { step.Add(Mark.Info, "Защитник Windows работает, защита в реальном времени включена"); return; }
					off = true;
					step.Add(Mark.Note, "Защитник Windows выключен или работает не полностью")
						.Why("Пока он выключен, новых записей в его логе нет.")
						.With("Антивирус: " + (av ? "вкл" : "выкл") + ", защита в реальном времени: " + (rt ? "вкл" : "выкл"));
				});
			}
			catch { step.Add(Mark.Info, "Состояние Защитника узнать не удалось"); }
			try
			{
				var names = new List<string>();
				Wmi(@"root\SecurityCenter2", "SELECT displayName FROM AntiVirusProduct", m => names.Add(Convert.ToString(m["displayName"])));
				if (names.Count > 0) step.Add(Mark.Info, "Антивирусы в системе: " + string.Join(", ", names));
			}
			catch { }
			return off;
		}

		static Taint ParseTaint(string line)
		{
			if (line.Length < 24 || line.IndexOf("Engine:Process ", StringComparison.Ordinal) < 0) return null;
			DateTime utc;
			if (!DateTime.TryParseExact(line.Substring(0, 23), "yyyy-MM-ddTHH:mm:ss.fff", CultureInfo.InvariantCulture, DateTimeStyles.AssumeUniversal | DateTimeStyles.AdjustToUniversal, out utc)) return null;
			int v = line.IndexOf("Engine:Process ", StringComparison.Ordinal) + 15;
			int end = line.Length;
			foreach (var stop in new[] { " (PPID:", " originally tainted", " is tainted" })
			{
				int i = line.IndexOf(stop, v, StringComparison.Ordinal);
				if (i > 0 && i < end) end = i;
			}
			int r = line.IndexOf("TaintReason:", StringComparison.Ordinal);
			if (r < 0) return null;
			r += 12;
			int rEnd = line.IndexOf(',', r); if (rEnd < 0) rEnd = line.Length;
			var t = new Taint { Time = utc.ToLocalTime(), Victim = line.Substring(v, end - v).Trim(), Reason = line.Substring(r, rEnd - r).Trim(), Original = line.Contains("originally tainted") };
			int p = line.IndexOf("(PPID:", StringComparison.Ordinal);
			if (p > 0)
			{
				int q = line.IndexOf(':', p + 6);
				int pid; if (q > p && int.TryParse(line.Substring(p + 6, q - p - 6), out pid)) t.VictimPid = pid;
			}
			return t;
		}

		// Discord logs

		class DiscordRun { public DateTime Time; public string App; }

		void CheckDiscord(Step step)
		{
			var runs = new List<DiscordRun>();
			var seen = new HashSet<string>();
			var withRuns = new List<string>();
			int files = 0;
			foreach (var profile in UserProfiles())
				foreach (var app in new[] { "discord", "discordcanary", "discordptb" })
				{
					string dir = Path.Combine(profile, @"AppData\Roaming\" + app + @"\logs");
					if (!Directory.Exists(dir)) continue;
					foreach (var f in SafeFiles(dir, "renderer_js*.log"))
					{
						files++;
						try
						{
							using (var fs = new FileStream(f, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete))
							using (var sr = new StreamReader(fs, Encoding.UTF8))
							{
								string line;
								while ((line = sr.ReadLine()) != null)
								{
									if (line.Length < 21 || line[0] != '[' || !line.Contains(LoaderDiscordId) || !line.Contains("Socket Opened")) continue;
									DateTime when;
									if (!DateTime.TryParseExact(line.Substring(1, 19), "yyyy-MM-dd HH:mm:ss", CultureInfo.InvariantCulture, DateTimeStyles.None, out when)) continue;
									if (seen.Add(when.Ticks + app)) runs.Add(new DiscordRun { Time = when, App = app });
									if (!withRuns.Contains(f)) withRuns.Add(f);
								}
							}
						}
						catch (Exception e) { step.Add(Mark.Note, "Лог Дискорда не прочитан: " + Path.GetFileName(f)).With(e.Message); }
					}
				}

			if (files == 0) { step.Add(Mark.Info, "Логов Дискорда на компьютере нет"); step.Summary = "Дискорда нет"; return; }
			if (runs.Count == 0) { step.Add(Mark.Ok, "Лоадер System DLC к Дискорду не подключался").With("Проверено логов: " + files); step.Summary = "Чисто"; return; }

			runs.Sort((a, b) => a.Time.CompareTo(b.Time));
			// the loader borrows the Discord ID of Fortnite: with Fortnite on the computer the lines are most likely Fortnite itself
			bool fortnite = FortniteInstalled();
			var found = fortnite
				? step.Add(Mark.Note, "В логе Дискорда ID Fortnite: " + Times(runs.Count))
					.Why("Этот ID у Fortnite, и лоадер System DLC представляется им же. Fortnite на этом ПК установлен, поэтому строки, скорее всего, от него. Сами по себе они ничего не доказывают.")
				: step.Add(Mark.Clue, "Лоадер System DLC подключался к Дискорду " + Times(runs.Count))
					.Why("Так лоадер узнаёт Discord ID игрока, представляясь приложением " + LoaderDiscordId + " (это ID Fortnite, а Fortnite на этом ПК не установлен). Это видно, в какую бы программу его ни вкололи, если Дискорд был запущен.");
			foreach (var r in runs) found.Details.Add(Stamp(r.Time) + (r.App != "discord" ? "  (" + r.App + ")" : ""));
			foreach (var f in withRuns) found.Details.Add("лог: " + f);
			if (fortnite) { step.Summary = "Только ID Fortnite: " + Times(runs.Count); return; }
			bool epic = Directory.Exists(@"C:\Program Files\Epic Games") || Directory.Exists(@"C:\Program Files (x86)\Epic Games");
			if (epic)
				step.Add(Mark.Note, "Стоит Epic Games").Why("ID " + LoaderDiscordId + " принадлежит Fortnite. Самого Fortnite не нашлось, но если игрок в него играл, такие строки бывают и без чита.");
			Clues.Add("Лог Дискорда: лоадер System DLC подключался " + Times(runs.Count) + " (" + Moments(runs.Select(r => r.Time)) + ")");
			step.Summary = runs.Count + " " + Plural(runs.Count, "запуск", "запуска", "запусков") + " лоадера";
		}

		// DNS

		void CheckDns(Step step)
		{
			string output = RunAndRead("ipconfig", "/displaydns");
			if (output == null) { step.Add(Mark.Note, "ipconfig не запустился"); step.Summary = "Не проверено"; return; }
			if (output.IndexOf("elevation", StringComparison.OrdinalIgnoreCase) >= 0 || output.IndexOf("повышени", StringComparison.OrdinalIgnoreCase) >= 0)
			{ step.Add(Mark.Note, "Для DNS кэша нужны права администратора"); step.Summary = "Нет доступа"; return; }
			// systemdlc is the cheat's own name; the Pulse server is shared with the visual Pulse Visuals
			var own = new SortedSet<string>();
			var pulse = new SortedSet<string>();
			foreach (var raw in output.Split('\n'))
			{
				string l = raw.Trim().ToLowerInvariant();
				foreach (var w in new[] { "pulsevisuals", "systemdlc" })
				{
					int i = l.IndexOf(w, StringComparison.Ordinal);
					if (i < 0) continue;
					int s = l.LastIndexOf(' ', i) + 1;
					int e = l.IndexOf(' ', i); if (e < 0) e = l.Length;
					(w == "systemdlc" ? own : pulse).Add(l.Substring(s, e - s));
				}
			}
			if (own.Count == 0 && pulse.Count == 0) { step.Add(Mark.Ok, "Адресов System DLC в DNS кэше нет").Why("Записи в кэше живут недолго."); step.Summary = "Чисто"; return; }
			if (own.Count > 0)
			{
				step.Add(Mark.Clue, "В DNS кэше адреса System DLC").Why("Компьютер недавно обращался к серверам чита.").With(own.ToArray());
				Clues.Add("DNS кэш: " + string.Join(", ", own));
			}
			if (pulse.Count > 0)
				step.Add(Mark.Note, "В DNS кэше адреса сервера Pulse").Why("К этому серверу косметики ходит и визуалка Pulse Visuals, и System DLC, поэтому сам по себе он ничего не доказывает.").With(pulse.ToArray());
			step.Summary = own.Count > 0 ? "Адреса серверов чита" : "Только сервер Pulse";
		}

		// browsers: raw search, so deleted history that is still inside the database files is found too

		class BrowserFile { public string Browser, Root, Path, Owner; }

		void CheckBrowsers(Step step)
		{
			var profiles = UserProfiles();
			var files = new List<BrowserFile>();
			foreach (var profile in profiles) files.AddRange(BrowserFiles(profile));

			// systemdlc is the cheat's site; pulsevisuals is the site of the visual, shown apart and never as the cheat
			var hits = new Dictionary<string, List<string>>();
			var order = new List<string>();
			var pulseHits = new Dictionary<string, List<string>>();
			var pulseOrder = new List<string>();
			int locked = 0, read = 0;
			for (int i = 0; i < files.Count; i++)
			{
				Tick((double)i / files.Count);
				var bf = files[i];
				byte[] data;
				try
				{
					using (var fs = new FileStream(bf.Path, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete))
					{
						if (fs.Length > 512L << 20) continue;
						data = new byte[fs.Length];
						int got = 0;
						while (got < data.Length) { int n = fs.Read(data, got, data.Length - got); if (n <= 0) break; got += n; }
					}
				}
				catch (IOException) { locked++; continue; }
				catch (UnauthorizedAccessException) { locked++; continue; }
				read++;
				int own = CountAscii(data, "systemdlc"), pulse = CountAscii(data, "pulsevisuals");
				if (own == 0 && pulse == 0) continue;
				// another Windows user on the same computer gets named
				string label = bf.Browser + (SameText(bf.Owner, Environment.UserName) ? "" : " (" + bf.Owner + ")");
				string where = bf.Path.Substring(bf.Root.Length).TrimStart('\\') + ": ";
				if (own > 0)
				{
					if (!hits.ContainsKey(label)) { hits[label] = new List<string>(); order.Add(label); }
					hits[label].Add(where + "systemdlc " + Times(own));
				}
				if (pulse > 0)
				{
					if (!pulseHits.ContainsKey(label)) { pulseHits[label] = new List<string>(); pulseOrder.Add(label); }
					pulseHits[label].Add(where + "pulsevisuals " + Times(pulse));
				}
			}

			foreach (var label in order)
			{
				step.Add(Mark.Clue, "System DLC в истории " + label).Why("Поиск идёт по файлам целиком, поэтому находятся и удалённые записи.").With(hits[label].ToArray());
				Clues.Add("Браузер: System DLC в истории " + label + ", в том числе удалённые записи");
			}
			foreach (var label in pulseOrder)
				step.Add(Mark.Note, "Сайт Pulse Visuals в истории " + label).Why("Это сайт визуалки. Сервер косметики у неё общий с System DLC, но сам сайт ничего не доказывает.").With(pulseHits[label].ToArray());
			if (order.Count == 0) step.Add(Mark.Ok, "Следов systemdlc в браузерах нет").With("Проверено файлов: " + read);
			if (locked > 0) step.Add(Mark.Note, "Файлов занято браузером: " + locked).Why("Чтобы проверить и их, закрой браузеры и запусти проверку снова.");
			step.Summary = order.Count > 0 ? "System DLC в истории " + string.Join(", ", order) : pulseOrder.Count > 0 ? "Только сайт Pulse Visuals" : locked > 0 ? "Чисто, но часть файлов занята" : "Чисто";
		}

		static IEnumerable<BrowserFile> BrowserFiles(string profile)
		{
			string owner = Path.GetFileName(profile);
			string local = Path.Combine(profile, @"AppData\Local"), roaming = Path.Combine(profile, @"AppData\Roaming");
			var userDataDirs = new[] {
				Path.Combine(local, @"Google\Chrome\User Data"), Path.Combine(local, @"Microsoft\Edge\User Data"),
				Path.Combine(local, @"BraveSoftware\Brave-Browser\User Data"), Path.Combine(local, @"Yandex\YandexBrowser\User Data"),
				Path.Combine(local, @"Vivaldi\User Data"), Path.Combine(local, @"Chromium\User Data"),
				Path.Combine(roaming, @"Opera Software\Opera Stable"), Path.Combine(roaming, @"Opera Software\Opera GX Stable")
			};
			// no passwords and no cookies: only history like files, so the check never looks like a stealer
			var names = new[] { "History", "History-journal", "Top Sites", "Shortcuts", "Favicons", "Network Action Predictor" };
			var res = new List<BrowserFile>();
			foreach (var ud in userDataDirs)
			{
				if (!Directory.Exists(ud)) continue;
				string browser = BrowserName(ud);
				var dirs = new List<string> { ud };
				try
				{
					foreach (var d in Directory.GetDirectories(ud))
					{
						string n = Path.GetFileName(d);
						if (n == "Default" || n.StartsWith("Profile ") || n == "Guest Profile") dirs.Add(d);
					}
				}
				catch { }
				foreach (var pr in dirs)
				{
					foreach (var n in names)
					{
						string f = Path.Combine(pr, n);
						if (File.Exists(f)) res.Add(new BrowserFile { Browser = browser, Root = ud, Path = f, Owner = owner });
					}
					string sessions = Path.Combine(pr, "Sessions");
					if (Directory.Exists(sessions))
						foreach (var f in SafeFiles(sessions, "*")) res.Add(new BrowserFile { Browser = browser, Root = ud, Path = f, Owner = owner });
				}
			}
			string ff = Path.Combine(roaming, @"Mozilla\Firefox\Profiles");
			if (Directory.Exists(ff))
			{
				string[] ffProfiles;
				try { ffProfiles = Directory.GetDirectories(ff); } catch { ffProfiles = new string[0]; }
				foreach (var pr in ffProfiles)
					foreach (var n in new[] { "places.sqlite", "places.sqlite-wal", "favicons.sqlite" })
					{
						string f = Path.Combine(pr, n);
						if (File.Exists(f)) res.Add(new BrowserFile { Browser = "Firefox", Root = ff, Path = f, Owner = owner });
					}
			}
			return res;
		}

		static string BrowserName(string dir)
		{
			string f = dir.ToLowerInvariant();
			if (f.Contains("\\google\\chrome")) return "Chrome";
			if (f.Contains("\\microsoft\\edge")) return "Edge";
			if (f.Contains("brave")) return "Brave";
			if (f.Contains("yandex")) return "Яндекс Браузера";
			if (f.Contains("opera gx")) return "Opera GX";
			if (f.Contains("opera")) return "Opera";
			if (f.Contains("vivaldi")) return "Vivaldi";
			if (f.Contains("chromium")) return "Chromium";
			return "браузера";
		}

		static int CountAscii(byte[] data, string word)
		{
			byte[] w = Encoding.ASCII.GetBytes(word);
			int count = 0;
			for (int i = 0; i <= data.Length - w.Length; i++)
			{
				int k = 0;
				while (k < w.Length && (data[i + k] | 0x20) == w[k]) k++;
				if (k == w.Length) { count++; i += w.Length - 1; }
			}
			return count;
		}

		// prefetch

		void CheckPrefetch(Step step)
		{
			string dir = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.Windows), "Prefetch");
			string[] files;
			try { files = Directory.GetFiles(dir, "*.pf"); }
			catch (UnauthorizedAccessException) { step.Add(Mark.Note, "Prefetch не прочитать: нужны права администратора"); step.Summary = "Нет доступа"; return; }
			catch (Exception e) { step.Add(Mark.Note, "Prefetch не прочитать").With(e.Message); step.Summary = "Недоступен"; return; }
			if (files.Length == 0) { step.Add(Mark.Note, "Prefetch пустой").Why("Так бывает после чистки или если Prefetch выключен."); step.Summary = "Пустой"; return; }

			DateTime since = DateTime.Now.AddDays(-7);
			// the same second shows up twice when a launcher starts a second javaw right away
			var runs = new SortedDictionary<string, int>(StringComparer.Ordinal);
			int pythonRuns = 0, gameRuns = 0;
			foreach (var f in files)
			{
				string n = Path.GetFileName(f).ToUpperInvariant();
				int dash = n.LastIndexOf('-');
				if (dash <= 0) continue;
				string exe = n.Substring(0, dash);
				bool python = exe == "PYTHON.EXE" || exe == "PYTHONW.EXE" || exe == "PY.EXE" || exe == "PYW.EXE";
				bool game = exe == "JAVAW.EXE" || exe == "JAVA.EXE";
				if (!python && !game) continue;
				List<DateTime> times;
				try { times = PrefetchRuns(f); } catch { continue; }
				foreach (var t in times)
				{
					if (t < since) continue;
					string key = t.ToString("yyyy-MM-dd HH:mm:ss") + "|" + (python ? "Python" : "игра") + "|" + exe;
					int c; runs.TryGetValue(key, out c); runs[key] = c + 1;
					if (python) pythonRuns++; else gameRuns++;
				}
			}
			if (runs.Count == 0) { step.Add(Mark.Info, "Запусков Python и игры за неделю нет"); step.Summary = "Запусков нет"; return; }

			var list = step.Add(Mark.Info, "Запуски Python и игры за неделю")
				.Why("Python перед заходом в игру это повод присмотреться, но сам по себе не доказательство.");
			foreach (var kv in runs)
			{
				var p = kv.Key.Split('|');
				DateTime t = DateTime.ParseExact(p[0], "yyyy-MM-dd HH:mm:ss", CultureInfo.InvariantCulture);
				list.Details.Add(Stamp(t) + "  " + p[1].PadRight(6) + "  " + p[2] + (kv.Value > 1 ? ", " + kv.Value + " " + Plural(kv.Value, "запуск", "запуска", "запусков") : ""));
			}
			step.Summary = "Python: " + pythonRuns + ", игра: " + gameRuns;
		}

		static List<DateTime> PrefetchRuns(string file)
		{
			byte[] raw = File.ReadAllBytes(file), data = raw;
			if (raw.Length > 8 && raw[0] == 0x4D && raw[1] == 0x41 && raw[2] == 0x4D)
			{
				int size = BitConverter.ToInt32(raw, 4);
				uint ws, fs; Native.RtlGetCompressionWorkSpaceSize(4, out ws, out fs);
				var work = new byte[ws]; var output = new byte[size];
				var input = new byte[raw.Length - 8]; Array.Copy(raw, 8, input, 0, input.Length);
				int final;
				if (Native.RtlDecompressBufferEx(4, output, size, input, input.Length, out final, work) != 0) throw new IOException("decompress");
				data = output;
			}
			var res = new List<DateTime>();
			if (data.Length < 0xC0 || Encoding.ASCII.GetString(data, 4, 4) != "SCCA") return res;
			for (int i = 0; i < 8; i++)
			{
				long ft = BitConverter.ToInt64(data, 0x80 + i * 8);
				if (ft > 0) res.Add(DateTime.FromFileTime(ft));
			}
			return res;
		}

		// their guide keeps the loader on a separate 60 MB FAT32 partition

		void CheckVolumes(Step step)
		{
			var found = new List<string>();
			Wmi(@"root\cimv2", "SELECT DriveLetter, Label, FileSystem, Capacity, SystemVolume, DriveType FROM Win32_Volume", m =>
			{
				string fsName = Convert.ToString(m["FileSystem"]);
				ulong cap = m["Capacity"] == null ? 0 : Convert.ToUInt64(m["Capacity"]);
				bool system = m["SystemVolume"] != null && Convert.ToBoolean(m["SystemVolume"]);
				uint type = m["DriveType"] == null ? 0 : Convert.ToUInt32(m["DriveType"]);
				if (type != 3 || system || cap == 0 || cap > (1UL << 30)) return;
				if (fsName != "FAT" && fsName != "FAT32" && fsName != "exFAT") return;
				string letter = Convert.ToString(m["DriveLetter"]);
				string what = "Раздел " + fsName + " на " + (cap >> 20) + " МБ";
				step.Add(Mark.Clue, "Маленький " + what.Substring(0, 1).ToLowerInvariant() + what.Substring(1))
					.Why("Их гайд советует держать лоадер на отдельном разделе примерно в 60 МБ.")
					.With(string.IsNullOrEmpty(letter) ? "Без буквы диска" : "Диск " + letter, "Метка: «" + Convert.ToString(m["Label"]) + "»");
				Clues.Add("Подозрительный раздел " + fsName + " на " + (cap >> 20) + " МБ" + (string.IsNullOrEmpty(letter) ? " без буквы" : " " + letter));
				found.Add(what);
			});
			if (found.Count == 0) { step.Add(Mark.Ok, "Подозрительных маленьких разделов FAT32 нет"); step.Summary = "Чисто"; }
			else step.Summary = string.Join(", ", found);
		}

		// helpers

		public static string Plural(int n, string one, string few, string many)
		{
			int a = Math.Abs(n) % 100, b = a % 10;
			if (a > 10 && a < 20) return many;
			if (b == 1) return one;
			if (b >= 2 && b <= 4) return few;
			return many;
		}

		static string Times(int n) { return n + " " + Plural(n, "раз", "раза", "раз"); }

		static string Stamp(DateTime t) { return t.ToString("dd.MM.yyyy HH:mm:ss"); }

		// short list of moments for the verdict, the newest ones when there are many
		static string Moments(IEnumerable<DateTime> times)
		{
			var list = times.OrderBy(t => t).Select(t => t.ToString("dd.MM HH:mm")).ToList();
			if (list.Count <= 6) return string.Join(", ", list);
			return "последние: " + string.Join(", ", list.Skip(list.Count - 6));
		}

		static string Capital(string s) { return string.IsNullOrEmpty(s) ? s : char.ToUpperInvariant(s[0]) + s.Substring(1); }

		static string FileOrEmpty(string path) { return string.IsNullOrEmpty(path) ? "" : Path.GetFileName(path); }

		static bool SameText(string a, string b) { return string.Equals(a, b, StringComparison.OrdinalIgnoreCase); }

		static void Wmi(string scope, string query, Action<ManagementBaseObject> each)
		{
			using (var s = new ManagementObjectSearcher(scope, query))
			{
				s.Options.Timeout = TimeSpan.FromSeconds(15);
				using (var results = s.Get())
					foreach (ManagementBaseObject m in results)
						using (m) each(m);
			}
		}

		static string WindowsVersion()
		{
			try
			{
				using (var k = Microsoft.Win32.Registry.LocalMachine.OpenSubKey(@"SOFTWARE\Microsoft\Windows NT\CurrentVersion"))
				{
					string build = Convert.ToString(k.GetValue("CurrentBuild"));
					string name = Convert.ToString(k.GetValue("ProductName"));
					int b; if (int.TryParse(build, out b) && b >= 22000) name = name.Replace("Windows 10", "Windows 11");
					return name + " " + Convert.ToString(k.GetValue("DisplayVersion")) + " (сборка " + build + ")";
				}
			}
			catch { return "Windows " + Environment.OSVersion.Version; }
		}

		static string SafeName(Process p) { try { return p.ProcessName; } catch { return "?"; } }
		static int SafeSession(Process p) { try { return p.SessionId; } catch { return -1; } }
		static string StartedAt(Process p) { try { return p.StartTime.ToString("dd.MM HH:mm"); } catch { return null; } }

		static bool IsGameFile(string file) { string f = file.ToLowerInvariant(); return f == "javaw.exe" || f == "java.exe"; }
		static bool IsPython(string file) { string f = file.ToLowerInvariant(); return f == "python.exe" || f == "pythonw.exe" || f == "py.exe" || f == "pyw.exe"; }

		static bool IsWindowsOrVendor(string path)
		{
			if (string.IsNullOrEmpty(path)) return true;
			string p = path.ToLowerInvariant();
			if (p.StartsWith(Environment.GetFolderPath(Environment.SpecialFolder.Windows).ToLowerInvariant() + "\\")) return true;
			foreach (var v in VendorFolders) if (p.Contains(v)) return true;
			return false;
		}

		static bool IsAdminTool(string name) { return Array.IndexOf(AdminToolNames, name.ToLowerInvariant()) >= 0; }

		// programs that touch every process for their own reasons: other games and their anti-cheats, remote access,
		// process viewers, Windows itself and the check programs. Script hosts like cmd and powershell are not among them
		static readonly string[] CalmFolders = {
			"\\steamapps\\common\\", "\\epic games\\", "\\riot games\\", "\\riot vanguard\\", "\\easyanticheat", "\\battleye\\", "\\faceit",
			"\\ubisoft\\", "\\ubisoft game launcher\\", "\\electronic arts\\", "\\ea games\\", "\\rockstar games\\", "\\battle.net\\", "\\blizzard",
			"\\wargaming", "\\gaijin\\", "\\windows defender\\"
		};
		static readonly string[] CalmNames = {
			"easyanticheat.exe", "easyanticheat_eos.exe", "beservice.exe", "beservice_x64.exe", "vgc.exe", "faceit.exe", "faceitservice.exe",
			"anydesk.exe", "rudesktop.exe", "rustdesk.exe", "teamviewer.exe", "processhacker.exe", "systeminformer.exe", "procexp.exe", "procexp64.exe",
			"taskmgr.exe", "msmpeng.exe", "mpcmdrun.exe", "werfault.exe", "csrss.exe", "svchost.exe", "lsass.exe", "services.exe", "wininit.exe",
			"zoomix-checker.exe", "sdlc-finder.exe"
		};

		static bool Calm(string path)
		{
			if (string.IsNullOrEmpty(path)) return false;
			string low = path.ToLowerInvariant();
			if (Array.IndexOf(CalmNames, Path.GetFileName(low)) >= 0) return true;
			foreach (var f in CalmFolders) if (low.Contains(f)) return true;
			return false;
		}

		// Fortnite uses the same Discord ID as the loader, so with Fortnite installed those log lines prove nothing
		static bool FortniteInstalled()
		{
			try
			{
				string manifests = @"C:\ProgramData\Epic\EpicGamesLauncher\Data\Manifests";
				if (Directory.Exists(manifests))
					foreach (var f in Directory.GetFiles(manifests, "*.item"))
						if (File.ReadAllText(f).IndexOf("Fortnite", StringComparison.OrdinalIgnoreCase) >= 0) return true;
			}
			catch { }
			foreach (var dir in new[] { @"C:\Program Files\Epic Games\Fortnite", @"C:\Program Files (x86)\Epic Games\Fortnite", @"D:\Epic Games\Fortnite", @"D:\Program Files\Epic Games\Fortnite" })
				if (Directory.Exists(dir)) return true;
			return false;
		}

		static List<string> UserProfiles()
		{
			string root = Path.Combine(Path.GetPathRoot(Environment.GetFolderPath(Environment.SpecialFolder.Windows)), "Users");
			var res = new List<string>();
			try
			{
				foreach (var d in Directory.GetDirectories(root))
				{
					string n = Path.GetFileName(d).ToLowerInvariant();
					if (n == "public" || n == "default" || n == "default user" || n == "all users") continue;
					res.Add(d);
				}
			}
			catch { res.Add(Environment.GetFolderPath(Environment.SpecialFolder.UserProfile)); }
			return res;
		}

		static string[] SafeFiles(string dir, string pattern)
		{
			try { return Directory.GetFiles(dir, pattern); } catch { return new string[0]; }
		}

		static string RunAndRead(string exe, string args)
		{
			try
			{
				var psi = new ProcessStartInfo(exe, args) { UseShellExecute = false, RedirectStandardOutput = true, RedirectStandardError = true, CreateNoWindow = true };
				var oem = Encoding.GetEncoding(CultureInfo.CurrentCulture.TextInfo.OEMCodePage);
				psi.StandardOutputEncoding = oem;
				psi.StandardErrorEncoding = oem;
				using (var p = Process.Start(psi))
				{
					string o = p.StandardOutput.ReadToEnd() + p.StandardError.ReadToEnd();
					p.WaitForExit(15000);
					return o;
				}
			}
			catch { return null; }
		}
	}
}
