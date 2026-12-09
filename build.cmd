@echo off
cd /d "%~dp0"
set FW=%WINDIR%\Microsoft.NET\Framework64\v4.0.30319
"%FW%\csc.exe" /nologo /codepage:65001 /target:winexe /platform:anycpu /optimize+ /win32manifest:app.manifest /win32icon:app.ico /resource:MainWindow.xaml,SdlcFinder.MainWindow.xaml /r:System.Management.dll /r:System.Xaml.dll /r:"%FW%\WPF\WindowsBase.dll" /r:"%FW%\WPF\PresentationCore.dll" /r:"%FW%\WPF\PresentationFramework.dll" /out:sdlc-finder.exe Program.cs Scanner.cs Report.cs Ui.cs Native.cs
