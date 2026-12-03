using System;
using System.ComponentModel;
using System.Diagnostics;
using System.IO;
using System.Runtime.InteropServices;
using System.Text;
using Microsoft.Win32.SafeHandles;

// Experimental process-lifecycle probe. Not an MCP transport or release boundary.
internal static class SupervisorProbe {
    const uint CREATE_SUSPENDED = 0x4, CREATE_UNICODE_ENVIRONMENT = 0x400, CREATE_NO_WINDOW = 0x08000000;
    const uint JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE = 0x2000, INFINITE = 0xffffffff;
    [StructLayout(LayoutKind.Sequential, CharSet=CharSet.Unicode)] struct STARTUPINFO {
        public int cb; public string reserved, desktop, title; public int x,y,xsize,ysize,xcount,ycount,fill,flags; public short show, reserved2; public IntPtr reservedPtr, stdin, stdout, stderr;
    }
    [StructLayout(LayoutKind.Sequential)] struct PROCESS_INFORMATION { public IntPtr process, thread; public int pid, tid; }
    [StructLayout(LayoutKind.Sequential)] struct BASIC_LIMIT {
        public long perProcessTime, perJobTime; public uint flags; public UIntPtr minWorkingSet, maxWorkingSet; public uint activeProcessLimit; public UIntPtr affinity; public uint priorityClass, schedulingClass;
    }
    [StructLayout(LayoutKind.Sequential)] struct IO_COUNTERS { public ulong readOps, writeOps, otherOps, readBytes, writeBytes, otherBytes; }
    [StructLayout(LayoutKind.Sequential)] struct EXTENDED_LIMIT { public BASIC_LIMIT basic; public IO_COUNTERS io; public UIntPtr processMemory, jobMemory, peakProcessMemory, peakJobMemory; }
    [DllImport("kernel32.dll", SetLastError=true, CharSet=CharSet.Unicode)] static extern SafeFileHandle CreateJobObject(IntPtr security, string name);
    [DllImport("kernel32.dll", SetLastError=true)] static extern bool SetInformationJobObject(SafeFileHandle job, int infoClass, ref EXTENDED_LIMIT info, int length);
    [DllImport("kernel32.dll", SetLastError=true, CharSet=CharSet.Unicode)] static extern bool CreateProcess(string app, StringBuilder command, IntPtr pa, IntPtr ta, bool inherit, uint flags, IntPtr env, string cwd, ref STARTUPINFO startup, out PROCESS_INFORMATION process);
    [DllImport("kernel32.dll", SetLastError=true)] static extern bool AssignProcessToJobObject(SafeFileHandle job, IntPtr process);
    [DllImport("kernel32.dll", SetLastError=true)] static extern uint ResumeThread(IntPtr thread);
    [DllImport("kernel32.dll", SetLastError=true)] static extern bool TerminateProcess(IntPtr process, uint code);
    [DllImport("kernel32.dll", SetLastError=true)] static extern uint WaitForSingleObject(IntPtr handle, uint milliseconds);
    [DllImport("kernel32.dll", SetLastError=true)] static extern bool GetExitCodeProcess(IntPtr process, out uint code);
    [DllImport("kernel32.dll")] static extern bool CloseHandle(IntPtr handle);
    static void Require(bool ok, string operation) { if (!ok) throw new Win32Exception(Marshal.GetLastWin32Error(), operation); }
    // Windows command-line quoting preserves arbitrary literal argv values.
    static string Quote(string s) {
        var b = new StringBuilder("\""); int slashes = 0;
        foreach (char c in s) { if (c == '\\') { slashes++; continue; } if (c == '"') { b.Append('\\', slashes * 2 + 1); b.Append('"'); } else { b.Append('\\', slashes); b.Append(c); } slashes = 0; }
        b.Append('\\', slashes * 2); b.Append('"'); return b.ToString();
    }
    static int Main(string[] args) {
        if (args.Length == 0 || !System.Text.RegularExpressions.Regex.IsMatch(args[0], @"^[A-Za-z]:\\") || !File.Exists(args[0]) || args[0].StartsWith("\\\\")) { Console.Error.WriteLine("Absolute local executable required"); return 2; }
        PROCESS_INFORMATION pi = new PROCESS_INFORMATION(); bool created = false, assigned = false;
        IntPtr env = IntPtr.Zero;
        try {
            using (SafeFileHandle job = CreateJobObject(IntPtr.Zero, null)) {
                Require(!job.IsInvalid, "CreateJobObject");
                var limits = new EXTENDED_LIMIT(); limits.basic.flags = JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE;
                Require(SetInformationJobObject(job, 9, ref limits, Marshal.SizeOf(typeof(EXTENDED_LIMIT))), "SetInformationJobObject");
                var command = new StringBuilder(Quote(args[0])); for (int i = 1; i < args.Length; i++) command.Append(' ').Append(Quote(args[i]));
                string root = Environment.GetEnvironmentVariable("SystemRoot"); if (String.IsNullOrEmpty(root)) throw new InvalidOperationException("SystemRoot unavailable");
                env = Marshal.StringToHGlobalUni("SystemRoot=" + root + "\0\0");
                var si = new STARTUPINFO(); si.cb = Marshal.SizeOf(typeof(STARTUPINFO));
                Require(CreateProcess(args[0], command, IntPtr.Zero, IntPtr.Zero, false, CREATE_SUSPENDED | CREATE_UNICODE_ENVIRONMENT | CREATE_NO_WINDOW, env, Path.GetDirectoryName(args[0]), ref si, out pi), "CreateProcess"); created = true;
                Require(AssignProcessToJobObject(job, pi.process), "AssignProcessToJobObject"); assigned = true;
                if (ResumeThread(pi.thread) == 0xffffffff) throw new Win32Exception(Marshal.GetLastWin32Error(), "ResumeThread");
                Console.WriteLine(pi.pid); Console.Out.Flush();
                Require(WaitForSingleObject(pi.process, INFINITE) == 0, "WaitForSingleObject");
                uint code; Require(GetExitCodeProcess(pi.process, out code), "GetExitCodeProcess"); return unchecked((int)code);
            }
        } catch (Exception e) { Console.Error.WriteLine(e.Message); return 1; }
        finally { if (created && !assigned) TerminateProcess(pi.process, 1); if (pi.thread != IntPtr.Zero) CloseHandle(pi.thread); if (pi.process != IntPtr.Zero) CloseHandle(pi.process); if (env != IntPtr.Zero) Marshal.FreeHGlobal(env); }
    }
}


