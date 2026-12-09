using System;
using System.Runtime.InteropServices;
using System.Text;

namespace SdlcFinder
{
	static class Native
	{
		[StructLayout(LayoutKind.Sequential)]
		public struct MBI { public IntPtr BaseAddress, AllocationBase; public uint AllocationProtect; public ushort PartitionId; public IntPtr RegionSize; public uint State, Protect, Type; }

		[StructLayout(LayoutKind.Sequential)]
		public struct THREADENTRY32 { public uint dwSize, cntUsage, th32ThreadID, th32OwnerProcessID; public int tpBasePri, tpDeltaPri; public uint dwFlags; }

		[DllImport("kernel32.dll", SetLastError = true)] public static extern IntPtr OpenProcess(uint access, bool inherit, int pid);
		[DllImport("kernel32.dll")] public static extern bool CloseHandle(IntPtr h);
		[DllImport("kernel32.dll")] public static extern int VirtualQueryEx(IntPtr h, IntPtr addr, out MBI info, int len);
		[DllImport("kernel32.dll")] public static extern bool ReadProcessMemory(IntPtr h, IntPtr addr, byte[] buf, IntPtr size, out IntPtr read);
		[DllImport("kernel32.dll", CharSet = CharSet.Unicode)] public static extern bool QueryFullProcessImageNameW(IntPtr h, int flags, StringBuilder s, ref int n);
		[DllImport("kernel32.dll")] public static extern IntPtr CreateToolhelp32Snapshot(uint flags, uint pid);
		[DllImport("kernel32.dll")] public static extern bool Thread32First(IntPtr snap, ref THREADENTRY32 e);
		[DllImport("kernel32.dll")] public static extern bool Thread32Next(IntPtr snap, ref THREADENTRY32 e);
		[DllImport("kernel32.dll")] public static extern IntPtr OpenThread(uint access, bool inherit, uint tid);
		[DllImport("kernel32.dll")] public static extern bool GetThreadTimes(IntPtr h, out long c, out long e, out long k, out long u);
		[DllImport("ntdll.dll")] public static extern int NtQueryInformationThread(IntPtr h, int cls, out IntPtr value, int len, IntPtr ret);
		[DllImport("advapi32.dll")] public static extern bool OpenProcessToken(IntPtr h, uint access, out IntPtr token);
		[DllImport("advapi32.dll")] public static extern bool GetTokenInformation(IntPtr token, int cls, IntPtr buf, int len, out int ret);
		[DllImport("advapi32.dll")] public static extern IntPtr GetSidSubAuthorityCount(IntPtr sid);
		[DllImport("advapi32.dll")] public static extern IntPtr GetSidSubAuthority(IntPtr sid, uint index);
		[DllImport("ntdll.dll")] public static extern uint RtlGetCompressionWorkSpaceSize(ushort format, out uint bufWs, out uint fragWs);
		[DllImport("ntdll.dll")] public static extern uint RtlDecompressBufferEx(ushort format, byte[] outBuf, int outSize, byte[] inBuf, int inSize, out int finalSize, byte[] workspace);
		[DllImport("dwmapi.dll")] public static extern int DwmSetWindowAttribute(IntPtr hwnd, int attr, ref int value, int size);

		public const uint QueryLimited = 0x1000, Query = 0x0400, VmRead = 0x0010;

		[DllImport("ntdll.dll")] static extern int NtQueryInformationProcess(IntPtr h, int cls, IntPtr buf, int len, out int ret);

		// the command line of a process (ProcessCommandLineInformation, Windows 8.1 and newer)
		public static string CommandLine(int pid)
		{
			IntPtr h = OpenProcess(QueryLimited, false, pid);
			if (h == IntPtr.Zero) return null;
			try
			{
				int len;
				NtQueryInformationProcess(h, 60, IntPtr.Zero, 0, out len);
				if (len <= 0 || len > 1 << 20) return null;
				IntPtr buf = Marshal.AllocHGlobal(len);
				try
				{
					if (NtQueryInformationProcess(h, 60, buf, len, out len) != 0) return null;
					// UNICODE_STRING: length in bytes, max length, then the pointer to the text
					int bytes = Marshal.ReadInt16(buf) & 0xFFFF;
					IntPtr text = Marshal.ReadIntPtr(buf, IntPtr.Size);
					return text == IntPtr.Zero ? null : Marshal.PtrToStringUni(text, bytes / 2);
				}
				finally { Marshal.FreeHGlobal(buf); }
			}
			catch { return null; }
			finally { CloseHandle(h); }
		}
		public const uint MemCommit = 0x1000, MemPrivate = 0x20000, MemImage = 0x1000000;

		public static string ImagePath(int pid)
		{
			IntPtr h = OpenProcess(QueryLimited, false, pid);
			if (h == IntPtr.Zero) return "";
			var sb = new StringBuilder(1024); int n = sb.Capacity;
			string path = QueryFullProcessImageNameW(h, 0, sb, ref n) ? sb.ToString() : "";
			CloseHandle(h);
			return path;
		}

		// 0 unknown, 1 low, 2 medium, 3 high (admin), 4 system
		public static int Integrity(int pid)
		{
			IntPtr h = OpenProcess(QueryLimited, false, pid);
			if (h == IntPtr.Zero) return 0;
			int level = 0; IntPtr tok;
			if (OpenProcessToken(h, 8, out tok))
			{
				IntPtr buf = Marshal.AllocHGlobal(256); int ret;
				if (GetTokenInformation(tok, 25, buf, 256, out ret))
				{
					IntPtr sid = Marshal.ReadIntPtr(buf);
					int count = Marshal.ReadByte(GetSidSubAuthorityCount(sid));
					int rid = Marshal.ReadInt32(GetSidSubAuthority(sid, (uint)(count - 1)));
					level = rid >= 0x4000 ? 4 : rid >= 0x3000 ? 3 : rid >= 0x2000 ? 2 : 1;
				}
				Marshal.FreeHGlobal(buf); CloseHandle(tok);
			}
			CloseHandle(h);
			return level;
		}

		public static bool Executable(uint protect) { return (protect & 0xF0) != 0; }
	}
}
