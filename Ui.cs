using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.Linq;
using System.Reflection;
using System.Runtime.InteropServices;
using System.Threading.Tasks;
using System.Windows;
using System.Windows.Controls;
using System.Windows.Controls.Primitives;
using System.Windows.Input;
using System.Windows.Interop;
using System.Windows.Markup;
using System.Windows.Media;
using System.Windows.Media.Animation;
using System.Windows.Media.Effects;
using System.Windows.Shapes;
using System.Windows.Threading;

namespace SdlcFinder
{
	class MainWindow
	{
		public readonly Window Window;
		public readonly FrameworkElement Root;

		readonly string mplogDir;
		readonly TextBlock pcText, winText, timeText, adminText, verdictTitle, verdictSub, progressText, noteText, reportLine, copyLabel;
		readonly Border adminBadge, verdictCard, verdictTint;
		readonly Grid verdictIcon;
		readonly FrameworkElement progressArea, proofBlock, clueBlock;
		readonly ProgressBar progress;
		readonly StackPanel proofList, clueList, stepsPanel;
		readonly Button copyButton, openButton, rerunButton;
		readonly ScrollViewer scroll;

		Scanner scanner;
		readonly Dictionary<Step, StepRow> rows = new Dictionary<Step, StepRow>();
		string reportText, reportPath;
		DateTime lastProgress;
		bool running;

		public MainWindow(string mplogDir)
		{
			this.mplogDir = mplogDir;
			using (var stream = Assembly.GetExecutingAssembly().GetManifestResourceStream("SdlcFinder.MainWindow.xaml"))
				Root = (FrameworkElement)XamlReader.Load(stream);

			pcText = Find<TextBlock>("PcText");
			winText = Find<TextBlock>("WinText");
			timeText = Find<TextBlock>("TimeText");
			adminText = Find<TextBlock>("AdminText");
			adminBadge = Find<Border>("AdminBadge");
			verdictCard = Find<Border>("VerdictCard");
			verdictTint = Find<Border>("VerdictTint");
			verdictIcon = Find<Grid>("VerdictIcon");
			verdictTitle = Find<TextBlock>("VerdictTitle");
			verdictSub = Find<TextBlock>("VerdictSub");
			progressArea = Find<FrameworkElement>("ProgressArea");
			progress = Find<ProgressBar>("Progress");
			progressText = Find<TextBlock>("ProgressText");
			proofBlock = Find<FrameworkElement>("ProofBlock");
			proofList = Find<StackPanel>("ProofList");
			clueBlock = Find<FrameworkElement>("ClueBlock");
			clueList = Find<StackPanel>("ClueList");
			noteText = Find<TextBlock>("NoteText");
			stepsPanel = Find<StackPanel>("StepsPanel");
			scroll = Find<ScrollViewer>("Scroll");
			reportLine = Find<TextBlock>("ReportLine");
			copyButton = Find<Button>("CopyButton");
			copyLabel = Find<TextBlock>("CopyLabel");
			openButton = Find<Button>("OpenButton");
			rerunButton = Find<Button>("RerunButton");

			Window = new Window { Title = "System DLC Finder", Content = Root, Background = Look.Brush("#0C0E12") };
			var area = SystemParameters.WorkArea;
			Window.Width = Math.Min(1040, area.Width - 40);
			Window.Height = Math.Min(820, area.Height - 40);
			Window.MinWidth = Math.Min(760, Window.Width);
			Window.MinHeight = Math.Min(540, Window.Height);
			Window.WindowStartupLocation = WindowStartupLocation.CenterScreen;
			Window.SourceInitialized += delegate { DarkCaption(); };
			Window.Loaded += delegate { Start(); };

			copyButton.Click += delegate { Copy(); };
			openButton.Click += delegate { OpenReport(); };
			rerunButton.Click += delegate { if (!running) Start(); };
		}

		T Find<T>(string name) where T : class
		{
			var found = Root.FindName(name) as T;
			if (found == null) throw new InvalidOperationException("В разметке нет элемента " + name);
			return found;
		}

		void Start()
		{
			var s = new Scanner();
			if (mplogDir != null) s.MplogDir = mplogDir;
			BeginScan(s);
			var ui = Window.Dispatcher;
			s.StepStarted += step => ui.BeginInvoke(new Action(() => StepStarted(step)));
			s.StepFinished += step => ui.BeginInvoke(new Action(() => StepFinished(step)));
			s.Progress += value =>
			{
				var now = DateTime.UtcNow;
				if ((now - lastProgress).TotalMilliseconds < 40) return;
				lastProgress = now;
				ui.BeginInvoke(new Action(() => SetProgress(value)));
			};
			Task.Factory.StartNew(s.Run, TaskCreationOptions.LongRunning)
				.ContinueWith(t => ui.BeginInvoke(new Action(() => Finish(t.Exception))));
		}

		public void BeginScan(Scanner s)
		{
			scanner = s;
			running = true;
			reportText = null;
			reportPath = null;

			pcText.Text = s.Machine + ", пользователь " + s.User;
			winText.Text = s.Os;
			timeText.Text = "Проверка " + s.Started.ToString("dd.MM.yyyy HH:mm:ss");
			if (s.Admin) Badge("Права админа", Look.Green);
			else Badge("Без прав админа", Look.Yellow);

			rows.Clear();
			stepsPanel.Children.Clear();
			foreach (var step in s.Steps)
			{
				var row = new StepRow(step);
				rows[step] = row;
				stepsPanel.Children.Add(row.Card);
			}

			verdictTitle.Text = "Идёт проверка";
			verdictTitle.Foreground = Look.Text;
			verdictSub.Text = "Готовлюсь";
			SetIcon(Look.Spinner(60, 1.8));
			Tint(Look.Violet, 0x1E);
			progress.BeginAnimation(RangeBase.ValueProperty, null);
			progress.Value = 0;
			progressText.Text = "0%";
			progressArea.Visibility = Visibility.Visible;
			proofBlock.Visibility = Visibility.Collapsed;
			clueBlock.Visibility = Visibility.Collapsed;
			noteText.Visibility = Visibility.Collapsed;
			copyButton.IsEnabled = false;
			openButton.IsEnabled = false;
			rerunButton.IsEnabled = false;
			reportLine.Text = "Отчёт сохранится рядом с программой";
			scroll.ScrollToTop();
		}

		public void StepStarted(Step step)
		{
			rows[step].SetRunning();
			verdictSub.Text = "Шаг " + step.Number + " из " + scanner.Steps.Count + ": " + step.Title;
		}

		public void StepFinished(Step step)
		{
			rows[step].SetDone();
			double done = scanner.Steps.Where(x => x.Done).Sum(x => x.Weight), all = scanner.Steps.Sum(x => x.Weight);
			SetProgress(done / all);
		}

		public void SetProgress(double value)
		{
			double target = Math.Max(progress.Value, Math.Min(100, value * 100));
			progress.BeginAnimation(RangeBase.ValueProperty, new DoubleAnimation(target, TimeSpan.FromMilliseconds(220)));
			progressText.Text = (int)Math.Round(target) + "%";
		}

		public void Finish(Exception error)
		{
			running = false;
			rerunButton.IsEnabled = true;
			progressArea.Visibility = Visibility.Collapsed;
			if (error != null)
			{
				var inner = error is AggregateException && error.InnerException != null ? error.InnerException : error;
				verdictTitle.Text = "Проверка не завершилась";
				verdictTitle.Foreground = Look.Brush(Look.Light(Look.Yellow));
				verdictSub.Text = inner.Message;
				SetIcon(Look.Hero(Mark.Note));
				Tint(Look.Yellow, 0x22);
				return;
			}

			reportText = ReportText.Build(scanner);
			reportPath = ReportText.Save(reportText, scanner.Started);
			reportLine.Text = reportPath != null ? "Отчёт: " + reportPath : "Отчёт сохранить не удалось, но его можно скопировать";
			copyButton.IsEnabled = true;
			openButton.IsEnabled = reportPath != null;
			ShowVerdict();
		}

		void ShowVerdict()
		{
			var s = scanner;
			Mark mark = s.Verdict == Verdict.Found || s.Verdict == Verdict.Injected ? Mark.Proof : s.Verdict == Verdict.Traces ? Mark.Clue : Mark.Ok;
			Color color = Look.Of(mark);
			verdictTitle.Text = s.VerdictTitle;
			verdictTitle.Foreground = Look.Brush(Look.Light(color));
			verdictSub.Text = s.VerdictText;
			SetIcon(Look.Hero(mark));
			Tint(color, 0x2C);

			proofList.Children.Clear();
			foreach (var p in s.Proofs) proofList.Children.Add(Bullet(p, Look.Red));
			proofBlock.Visibility = s.Proofs.Count > 0 ? Visibility.Visible : Visibility.Collapsed;

			clueList.Children.Clear();
			foreach (var c in s.Clues) clueList.Children.Add(Bullet(c, Look.Orange));
			clueBlock.Visibility = s.Clues.Count > 0 ? Visibility.Visible : Visibility.Collapsed;

			bool weak = s.Verdict == Verdict.Traces || s.Verdict == Verdict.Clean;
			noteText.Text = weak ? ReportText.Blind : "";
			noteText.Visibility = weak ? Visibility.Visible : Visibility.Collapsed;
		}

		static FrameworkElement Bullet(string text, Color color)
		{
			var g = new Grid { Margin = new Thickness(0, 0, 0, 8) };
			g.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(18) });
			g.ColumnDefinitions.Add(new ColumnDefinition());
			var dot = new Ellipse { Width = 6, Height = 6, Fill = Look.Brush(color), VerticalAlignment = VerticalAlignment.Top, HorizontalAlignment = HorizontalAlignment.Left, Margin = new Thickness(1, 7, 0, 0) };
			var tb = new TextBlock { Text = text, TextWrapping = TextWrapping.Wrap, Foreground = Look.Text };
			Grid.SetColumn(tb, 1);
			g.Children.Add(dot);
			g.Children.Add(tb);
			return g;
		}

		void SetIcon(FrameworkElement icon)
		{
			verdictIcon.Children.Clear();
			verdictIcon.Children.Add(icon);
		}

		void Tint(Color c, byte alpha)
		{
			var g = new LinearGradientBrush { StartPoint = new Point(0, 0), EndPoint = new Point(1, 1) };
			g.GradientStops.Add(new GradientStop(Color.FromArgb(alpha, c.R, c.G, c.B), 0));
			g.GradientStops.Add(new GradientStop(Color.FromArgb(0, c.R, c.G, c.B), 0.65));
			verdictTint.Background = g;
			verdictCard.BorderBrush = Look.Brush(c, 0x50);
		}

		void Badge(string text, Color c)
		{
			adminText.Text = text;
			adminText.Foreground = Look.Brush(Look.Light(c));
			adminBadge.Background = Look.Brush(c, 0x1C);
			adminBadge.BorderBrush = Look.Brush(c, 0x55);
		}

		void Copy()
		{
			if (reportText == null) return;
			for (int i = 0; i < 5; i++)
			{
				try
				{
					Clipboard.SetText(reportText);
					copyLabel.Text = "Скопировано";
					var timer = new DispatcherTimer { Interval = TimeSpan.FromSeconds(1.6) };
					timer.Tick += delegate { timer.Stop(); copyLabel.Text = "Скопировать отчёт"; };
					timer.Start();
					return;
				}
				catch (ExternalException) { System.Threading.Thread.Sleep(60); }
			}
		}

		void OpenReport()
		{
			if (reportPath == null) return;
			try { Process.Start(new ProcessStartInfo(reportPath) { UseShellExecute = true }); }
			catch
			{
				try { Process.Start("notepad.exe", "\"" + reportPath + "\""); } catch { }
			}
		}

		// dark title bar on Windows 10, and on Windows 11 the caption takes the window color
		void DarkCaption()
		{
			try
			{
				IntPtr hwnd = new WindowInteropHelper(Window).Handle;
				int on = 1;
				if (Native.DwmSetWindowAttribute(hwnd, 20, ref on, 4) != 0) Native.DwmSetWindowAttribute(hwnd, 19, ref on, 4);
				int caption = 0x00120E0C, text = 0x00F2ECE9, border = 0x00342722;
				Native.DwmSetWindowAttribute(hwnd, 35, ref caption, 4);
				Native.DwmSetWindowAttribute(hwnd, 36, ref text, 4);
				Native.DwmSetWindowAttribute(hwnd, 34, ref border, 4);
			}
			catch { }
		}
	}

	class StepRow
	{
		public readonly Border Card;
		readonly Step step;
		readonly Grid head, icon;
		readonly TextBlock title, summary;
		readonly Path chevron;
		readonly RotateTransform turn;
		readonly StackPanel details;
		bool expandable, expanded;

		static readonly Brush Normal = Look.Brush("#11141A"), Hover = Look.Brush("#161A22");
		static readonly FontFamily Mono = new FontFamily("Cascadia Mono, Consolas");

		public StepRow(Step step)
		{
			this.step = step;
			Card = new Border { CornerRadius = new CornerRadius(12), Background = Normal, BorderBrush = Look.Brush("#1D2230"), BorderThickness = new Thickness(1), Margin = new Thickness(0, 0, 0, 8) };
			var stack = new StackPanel();

			head = new Grid { Background = Brushes.Transparent, Margin = new Thickness(16, 12, 18, 12) };
			head.ColumnDefinitions.Add(new ColumnDefinition { Width = GridLength.Auto });
			head.ColumnDefinitions.Add(new ColumnDefinition());
			head.ColumnDefinitions.Add(new ColumnDefinition { Width = GridLength.Auto });
			head.ColumnDefinitions.Add(new ColumnDefinition { Width = GridLength.Auto });

			icon = new Grid { Width = 26, Height = 26, VerticalAlignment = VerticalAlignment.Center };
			var texts = new StackPanel { Margin = new Thickness(14, 0, 14, 0), VerticalAlignment = VerticalAlignment.Center };
			title = new TextBlock { Text = step.Title, FontSize = 14.5, FontWeight = FontWeights.SemiBold, TextTrimming = TextTrimming.CharacterEllipsis };
			var hint = new TextBlock { Text = step.Hint, FontSize = 12, Foreground = Look.Muted, Margin = new Thickness(0, 1, 0, 0), TextTrimming = TextTrimming.CharacterEllipsis };
			texts.Children.Add(title);
			texts.Children.Add(hint);
			Grid.SetColumn(texts, 1);

			summary = new TextBlock { FontSize = 13, VerticalAlignment = VerticalAlignment.Center, TextAlignment = TextAlignment.Right, TextTrimming = TextTrimming.CharacterEllipsis, MaxWidth = 380 };
			Grid.SetColumn(summary, 2);

			turn = new RotateTransform(0);
			chevron = new Path
			{
				Data = Geometry.Parse("M3.5,1 L7.5,5 L3.5,9"),
				Width = 10, Height = 10,
				Stroke = Look.Muted, StrokeThickness = 1.6,
				StrokeStartLineCap = PenLineCap.Round, StrokeEndLineCap = PenLineCap.Round, StrokeLineJoin = PenLineJoin.Round,
				VerticalAlignment = VerticalAlignment.Center, Margin = new Thickness(14, 0, 0, 0),
				RenderTransformOrigin = new Point(0.5, 0.5), RenderTransform = turn
			};
			Grid.SetColumn(chevron, 3);

			head.Children.Add(icon);
			head.Children.Add(texts);
			head.Children.Add(summary);
			head.Children.Add(chevron);

			details = new StackPanel { Margin = new Thickness(56, 0, 22, 8), Visibility = Visibility.Collapsed };
			stack.Children.Add(head);
			stack.Children.Add(details);
			Card.Child = stack;

			head.MouseLeftButtonUp += delegate { if (expandable) Expand(!expanded, true); };
			Card.MouseEnter += delegate { if (expandable) Card.Background = Hover; };
			Card.MouseLeave += delegate { Card.Background = Normal; };

			SetPending();
		}

		public void SetPending()
		{
			SetIcon(Look.Pending(22));
			title.Foreground = Look.Text2;
			summary.Text = "ждёт";
			summary.Foreground = Look.Muted;
			expandable = false;
			chevron.Visibility = Visibility.Hidden;
			Expand(false, false);
		}

		public void SetRunning()
		{
			SetIcon(Look.Spinner(22, 2.6));
			title.Foreground = Look.Text;
			summary.Text = "проверяю";
			summary.Foreground = Look.Brush(Look.Light(Look.Violet));
		}

		public void SetDone()
		{
			SetIcon(Look.Badge(step.Status, 24));
			title.Foreground = Look.Text;
			summary.Text = step.Summary;
			summary.Foreground = step.Status == Mark.Info ? Look.Text2 : Look.Brush(Look.Light(Look.Of(step.Status)));

			details.Children.Clear();
			foreach (var f in step.Findings) details.Children.Add(FindingView(f));
			expandable = step.Findings.Count > 0;
			chevron.Visibility = expandable ? Visibility.Visible : Visibility.Hidden;
			head.Cursor = expandable ? Cursors.Hand : null;
			if (step.Status == Mark.Proof) Expand(true, false);
		}

		void SetIcon(FrameworkElement e)
		{
			icon.Children.Clear();
			icon.Children.Add(e);
		}

		void Expand(bool on, bool animate)
		{
			expanded = on;
			details.Visibility = on ? Visibility.Visible : Visibility.Collapsed;
			turn.BeginAnimation(RotateTransform.AngleProperty, new DoubleAnimation(on ? 90 : 0, TimeSpan.FromMilliseconds(animate ? 160 : 0)));
		}

		static FrameworkElement FindingView(Finding f)
		{
			var g = new Grid { Margin = new Thickness(0, 0, 0, 12) };
			g.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(18) });
			g.ColumnDefinitions.Add(new ColumnDefinition());
			var dot = new Ellipse { Width = 7, Height = 7, Fill = Look.Brush(Look.Of(f.Mark)), VerticalAlignment = VerticalAlignment.Top, HorizontalAlignment = HorizontalAlignment.Left, Margin = new Thickness(0, 6.5, 0, 0) };
			var body = new StackPanel();
			Grid.SetColumn(body, 1);
			body.Children.Add(new TextBlock
			{
				Text = f.Text,
				TextWrapping = TextWrapping.Wrap,
				Foreground = f.Mark == Mark.Info ? Look.Text2 : Look.Text,
				FontWeight = f.Mark >= Mark.Clue ? FontWeights.SemiBold : FontWeights.Normal
			});
			if (!string.IsNullOrEmpty(f.Explain))
				body.Children.Add(new TextBlock { Text = f.Explain, TextWrapping = TextWrapping.Wrap, FontSize = 12.5, Foreground = Look.Text2, Margin = new Thickness(0, 2, 0, 0) });
			if (f.Details.Count > 0)
			{
				var lines = new StackPanel();
				foreach (var d in f.Details)
					lines.Children.Add(new TextBlock { Text = d, TextWrapping = TextWrapping.Wrap, FontFamily = Mono, FontSize = 12, Foreground = Look.Text2, Margin = new Thickness(0, 1, 0, 1) });
				body.Children.Add(new Border
				{
					Background = Look.Brush("#0C0F14"),
					BorderBrush = Look.Brush("#1B202B"),
					BorderThickness = new Thickness(1),
					CornerRadius = new CornerRadius(8),
					Padding = new Thickness(12, 7, 12, 7),
					Margin = new Thickness(0, 7, 0, 0),
					Child = lines
				});
			}
			g.Children.Add(dot);
			g.Children.Add(body);
			return g;
		}
	}

	static class Look
	{
		public static readonly Color Red = Hex("#FF4D5E"), Orange = Hex("#FB923C"), Yellow = Hex("#F5C542"), Green = Hex("#34D399"), Gray = Hex("#8B95A7"), Violet = Hex("#8B7CF6");
		public static readonly Brush Text = Brush("#E9ECF2"), Text2 = Brush("#A9B1C1"), Muted = Brush("#6F788B");

		public static Color Hex(string hex) { return (Color)ColorConverter.ConvertFromString(hex); }

		public static Brush Brush(string hex) { return Brush(Hex(hex)); }

		public static Brush Brush(Color c)
		{
			var b = new SolidColorBrush(c);
			b.Freeze();
			return b;
		}

		public static Brush Brush(Color c, byte alpha) { return Brush(Color.FromArgb(alpha, c.R, c.G, c.B)); }

		public static Color Light(Color c)
		{
			return Color.FromRgb((byte)(c.R + (255 - c.R) * 0.18), (byte)(c.G + (255 - c.G) * 0.18), (byte)(c.B + (255 - c.B) * 0.18));
		}

		public static Color Of(Mark m)
		{
			switch (m)
			{
				case Mark.Proof: return Red;
				case Mark.Clue: return Orange;
				case Mark.Note: return Yellow;
				case Mark.Ok: return Green;
				default: return Gray;
			}
		}

		// small status icon: tinted circle with a glyph, drawn on a 24 unit grid
		public static FrameworkElement Badge(Mark m, double size)
		{
			Color c = Of(m);
			var canvas = new Canvas { Width = 24, Height = 24 };
			canvas.Children.Add(new Ellipse { Width = 24, Height = 24, Fill = Brush(c, 0x26), Stroke = Brush(c, 0x77), StrokeThickness = 1 });
			Glyph(canvas, m, Brush(Light(c)), 2.2);
			return new Viewbox { Width = size, Height = size, Child = canvas };
		}

		// big verdict icon: solid circle with a glow and a white glyph
		public static FrameworkElement Hero(Mark m)
		{
			Color c = Of(m);
			var canvas = new Canvas { Width = 24, Height = 24 };
			var fill = new LinearGradientBrush(Light(Light(c)), c, new Point(0, 0), new Point(1, 1));
			fill.Freeze();
			canvas.Children.Add(new Ellipse { Width = 24, Height = 24, Fill = fill });
			Glyph(canvas, m, Brushes.White, 2.1);
			return new Viewbox
			{
				Width = 60, Height = 60, Child = canvas,
				Effect = new DropShadowEffect { Color = c, BlurRadius = 30, ShadowDepth = 0, Opacity = 0.6 }
			};
		}

		public static FrameworkElement Pending(double size)
		{
			var canvas = new Canvas { Width = 24, Height = 24 };
			canvas.Children.Add(new Ellipse { Width = 24, Height = 24, Stroke = Brush("#2B3140"), StrokeThickness = 1.6 });
			return new Viewbox { Width = size, Height = size, Child = canvas };
		}

		public static FrameworkElement Spinner(double size, double thickness)
		{
			var canvas = new Canvas { Width = 24, Height = 24 };
			canvas.Children.Add(new Ellipse { Width = 24, Height = 24, Stroke = Brush("#252B3A"), StrokeThickness = thickness });
			double r = 12 - thickness / 2, a = 115 * Math.PI / 180;
			var figure = new PathFigure { StartPoint = new Point(12, 12 - r) };
			figure.Segments.Add(new ArcSegment(new Point(12 + r * Math.Sin(a), 12 - r * Math.Cos(a)), new Size(r, r), 0, false, SweepDirection.Clockwise, true));
			var geometry = new PathGeometry();
			geometry.Figures.Add(figure);
			var stroke = new LinearGradientBrush(Hex("#A78BFA"), Hex("#3B82F6"), new Point(0, 0), new Point(1, 1));
			var turn = new RotateTransform(0, 12, 12);
			canvas.Children.Add(new Path
			{
				Data = geometry, Stroke = stroke, StrokeThickness = thickness,
				StrokeStartLineCap = PenLineCap.Round, StrokeEndLineCap = PenLineCap.Round,
				RenderTransform = turn
			});
			turn.BeginAnimation(RotateTransform.AngleProperty, new DoubleAnimation(0, 360, TimeSpan.FromSeconds(0.9)) { RepeatBehavior = RepeatBehavior.Forever });
			return new Viewbox { Width = size, Height = size, Child = canvas };
		}

		static void Glyph(Canvas canvas, Mark m, Brush brush, double stroke)
		{
			if (m == Mark.Ok)
			{
				canvas.Children.Add(Line("M7.4,12.4 L10.6,15.6 L16.8,9.2", brush, stroke));
			}
			else if (m == Mark.Info)
			{
				canvas.Children.Add(Line("M12,11.2 L12,16.8", brush, stroke));
				canvas.Children.Add(Dot(12, 7.6, stroke * 0.62, brush));
			}
			else
			{
				canvas.Children.Add(Line("M12,7 L12,13.2", brush, stroke));
				canvas.Children.Add(Dot(12, 16.8, stroke * 0.62, brush));
			}
		}

		static Path Line(string data, Brush brush, double thickness)
		{
			return new Path
			{
				Data = Geometry.Parse(data), Stroke = brush, StrokeThickness = thickness,
				StrokeStartLineCap = PenLineCap.Round, StrokeEndLineCap = PenLineCap.Round, StrokeLineJoin = PenLineJoin.Round
			};
		}

		static Ellipse Dot(double x, double y, double r, Brush brush)
		{
			var e = new Ellipse { Width = r * 2, Height = r * 2, Fill = brush };
			Canvas.SetLeft(e, x - r);
			Canvas.SetTop(e, y - r);
			return e;
		}
	}
}
