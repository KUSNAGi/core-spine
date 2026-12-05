using System;
using System.ComponentModel;
using System.IO;
using System.Runtime.InteropServices;
using System.Text;
using Microsoft.Win32.SafeHandles;

// Native transport foundation. Not yet connected to the policy proxy.
public sealed class SupervisedTransport : IDisposable {
    const uint CREATE_SUSPENDED = 4, CREATE_UNICODE_ENVIRONMENT = 0x400, EXTENDED_STARTUPINFO_PRESENT = 0x80000, CREATE_NO_WINDOW = 0x08000000;
    const uint KILL_ON_CLOSE = 0x2000, HANDLE_FLAG_INHERIT = 1, STARTF_USESTDHANDLES = 0x100;
    const long HANDLE_LIST = 0x00020002;
    [StructLayout(LayoutKind.Sequential)] struct SECURITY_ATTRIBUTES { public int length; public IntPtr descriptor; public int inherit; }
    [StructLayout(LayoutKind.Sequential, CharSet=CharSet.Unicode)] struct STARTUPINFO { public int cb; public string reserved, desktop, title; public int x,y,xsize,ysize,xcount,ycount,fill,flags; public short show, reserved2; public IntPtr reservedPtr, stdin, stdout, stderr; }
    [StructLayout(LayoutKind.Sequential)] struct STARTUPINFOEX { public STARTUPINFO startup; public IntPtr attributes; }
    [StructLayout(LayoutKind.Sequential)] struct PROCESS_INFORMATION { public IntPtr process, thread; public int pid, tid; }
    [StructLayout(LayoutKind.Sequential)] struct BASIC_LIMIT { public long processTime,jobTime; public uint flags; public UIntPtr min,max; public uint active; public UIntPtr affinity; public uint priority,scheduling; }
    [StructLayout(LayoutKind.Sequential)] struct IO_COUNTERS { public ulong a,b,c,d,e,f; }
    [StructLayout(LayoutKind.Sequential)] struct EXTENDED_LIMIT { public BASIC_LIMIT basic; public IO_COUNTERS io; public UIntPtr a,b,c,d; }
    [DllImport("kernel32.dll", SetLastError=true)] static extern bool CreatePipe(out SafeFileHandle read, out SafeFileHandle write, ref SECURITY_ATTRIBUTES security, uint size);
    [DllImport("kernel32.dll", SetLastError=true)] static extern bool SetHandleInformation(SafeFileHandle h, uint mask, uint flags);
    [DllImport("kernel32.dll", SetLastError=true, CharSet=CharSet.Unicode)] static extern SafeFileHandle CreateJobObject(IntPtr security, string name);
    [DllImport("kernel32.dll", SetLastError=true)] static extern bool SetInformationJobObject(SafeFileHandle job, int infoClass, ref EXTENDED_LIMIT info, int length);
    [DllImport("kernel32.dll", SetLastError=true)] static extern bool InitializeProcThreadAttributeList(IntPtr list, int count, int flags, ref IntPtr size);
    [DllImport("kernel32.dll", SetLastError=true)] static extern bool UpdateProcThreadAttribute(IntPtr list, uint flags, IntPtr attribute, IntPtr value, IntPtr size, IntPtr previous, IntPtr returned);
    [DllImport("kernel32.dll")] static extern void DeleteProcThreadAttributeList(IntPtr list);
    [DllImport("kernel32.dll", SetLastError=true, CharSet=CharSet.Unicode)] static extern bool CreateProcess(string app, StringBuilder command, IntPtr pa, IntPtr ta, bool inherit, uint flags, IntPtr env, string cwd, ref STARTUPINFOEX startup, out PROCESS_INFORMATION process);
    [DllImport("kernel32.dll", SetLastError=true)] static extern bool AssignProcessToJobObject(SafeFileHandle job, IntPtr process);
    [DllImport("kernel32.dll", SetLastError=true)] static extern uint ResumeThread(IntPtr thread);
    [DllImport("kernel32.dll", SetLastError=true)] static extern bool TerminateProcess(IntPtr process, uint code);
    [DllImport("kernel32.dll")] static extern bool CloseHandle(IntPtr handle);
    static void Require(bool value, string name) { if (!value) throw new Win32Exception(Marshal.GetLastWin32Error(), name); }
    static string Quote(string s) { var b = new StringBuilder("\""); int n = 0; foreach(char c in s) { if(c == '\\') { n++; continue; } if(c == '"') { b.Append('\\', n*2+1); b.Append('"'); } else { b.Append('\\',n); b.Append(c); } n=0; } b.Append('\\',n*2); b.Append('"'); return b.ToString(); }
    SafeFileHandle job, childProcess;
    public FileStream Input { get; private set; }
    public FileStream Output { get; private set; }
    public FileStream Error { get; private set; }
    public int ProcessId { get; private set; }
    SupervisedTransport() {}
    // Prototype: caller supplies executable; trusted target binding is still required.
    public static SupervisedTransport StartPrototype(string executable, string workspace) {
        return Start(executable,workspace,null);
    }
    public static SupervisedTransport StartNodeFixture(string executable,string workspace,string script) {
        if(Path.GetFileName(executable)!="node.exe" || !Path.IsPathRooted(script) || !File.Exists(script))
            throw new ArgumentException("fixed Node fixture required");
        return Start(executable,workspace,script);
    }
    static SupervisedTransport Start(string executable,string workspace,string script) {
        if (String.IsNullOrEmpty(executable) || !System.Text.RegularExpressions.Regex.IsMatch(executable, @"^[A-Za-z]:\\") || !File.Exists(executable)) throw new ArgumentException("absolute local executable required");
        if (String.IsNullOrEmpty(workspace) || !System.Text.RegularExpressions.Regex.IsMatch(workspace, @"^[A-Za-z]:\\")) throw new ArgumentException("absolute local workspace required");
        SafeFileHandle inRead=null,inWrite=null,outRead=null,outWrite=null,errRead=null,errWrite=null,job=null; PROCESS_INFORMATION pi = new PROCESS_INFORMATION(); bool created=false,assigned=false,initialized=false; IntPtr list=IntPtr.Zero,handles=IntPtr.Zero,env=IntPtr.Zero;
        try {
            var sa = new SECURITY_ATTRIBUTES(); sa.length=Marshal.SizeOf(typeof(SECURITY_ATTRIBUTES)); sa.inherit=1;
            Require(CreatePipe(out inRead,out inWrite,ref sa,0),"CreatePipe stdin");
            Require(CreatePipe(out outRead,out outWrite,ref sa,0),"CreatePipe stdout");
            Require(CreatePipe(out errRead,out errWrite,ref sa,0),"CreatePipe stderr");
            Require(SetHandleInformation(inWrite,HANDLE_FLAG_INHERIT,0),"stdin parent handle");
            Require(SetHandleInformation(outRead,HANDLE_FLAG_INHERIT,0),"stdout parent handle");
            Require(SetHandleInformation(errRead,HANDLE_FLAG_INHERIT,0),"stderr parent handle");
            job=CreateJobObject(IntPtr.Zero,null); Require(!job.IsInvalid,"CreateJobObject");
            var limits=new EXTENDED_LIMIT(); limits.basic.flags=KILL_ON_CLOSE; Require(SetInformationJobObject(job,9,ref limits,Marshal.SizeOf(typeof(EXTENDED_LIMIT))),"SetInformationJobObject");
            IntPtr size=IntPtr.Zero; InitializeProcThreadAttributeList(IntPtr.Zero,1,0,ref size); if (size == IntPtr.Zero) throw new Win32Exception(Marshal.GetLastWin32Error(),"attribute size");
            list=Marshal.AllocHGlobal(size); Require(InitializeProcThreadAttributeList(list,1,0,ref size),"attribute list"); initialized=true;
            handles=Marshal.AllocHGlobal(IntPtr.Size*3); Marshal.WriteIntPtr(handles,0,inRead.DangerousGetHandle()); Marshal.WriteIntPtr(handles,IntPtr.Size,outWrite.DangerousGetHandle()); Marshal.WriteIntPtr(handles,IntPtr.Size*2,errWrite.DangerousGetHandle());
            Require(UpdateProcThreadAttribute(list,0,new IntPtr(HANDLE_LIST),handles,new IntPtr(IntPtr.Size*3),IntPtr.Zero,IntPtr.Zero),"handle list");
            var si=new STARTUPINFOEX(); si.startup.cb=Marshal.SizeOf(typeof(STARTUPINFOEX)); si.startup.flags=(int)STARTF_USESTDHANDLES; si.startup.stdin=inRead.DangerousGetHandle(); si.startup.stdout=outWrite.DangerousGetHandle(); si.startup.stderr=errWrite.DangerousGetHandle(); si.attributes=list;
            string root=Environment.GetEnvironmentVariable("SystemRoot"); if(String.IsNullOrEmpty(root)) throw new InvalidOperationException("SystemRoot unavailable"); env=Marshal.StringToHGlobalUni("SystemRoot="+root+"\0\0");
            var command=new StringBuilder(Quote(executable)+" "+(script==null?"":Quote(script)+" ")+Quote(workspace));
            Require(CreateProcess(executable,command,IntPtr.Zero,IntPtr.Zero,true,CREATE_SUSPENDED|CREATE_UNICODE_ENVIRONMENT|EXTENDED_STARTUPINFO_PRESENT|CREATE_NO_WINDOW,env,Path.GetDirectoryName(executable),ref si,out pi),"CreateProcess"); created=true;
            Require(AssignProcessToJobObject(job,pi.process),"AssignProcessToJobObject"); assigned=true;
            if(ResumeThread(pi.thread)==0xffffffff) throw new Win32Exception(Marshal.GetLastWin32Error(),"ResumeThread");
            inRead.Dispose(); inRead=null; outWrite.Dispose(); outWrite=null; errWrite.Dispose(); errWrite=null;
            var result=new SupervisedTransport(); result.job=job; job=null; result.childProcess=new SafeFileHandle(pi.process,true); pi.process=IntPtr.Zero; result.ProcessId=pi.pid;
            try {
                result.Input=new FileStream(inWrite,FileAccess.Write,1,false); inWrite=null; result.Output=new FileStream(outRead,FileAccess.Read,4096,false); outRead=null; result.Error=new FileStream(errRead,FileAccess.Read,4096,false); errRead=null;
                return result;
            } catch { result.Dispose(); throw; }
        } finally {
            if(created && !assigned) TerminateProcess(pi.process,1); if(pi.thread!=IntPtr.Zero) CloseHandle(pi.thread); if(pi.process!=IntPtr.Zero) CloseHandle(pi.process);
            if(job!=null) job.Dispose(); if(inRead!=null) inRead.Dispose(); if(inWrite!=null) inWrite.Dispose(); if(outRead!=null) outRead.Dispose(); if(outWrite!=null) outWrite.Dispose(); if(errRead!=null) errRead.Dispose(); if(errWrite!=null) errWrite.Dispose();
            if(initialized) DeleteProcThreadAttributeList(list); if(list!=IntPtr.Zero) Marshal.FreeHGlobal(list); if(handles!=IntPtr.Zero) Marshal.FreeHGlobal(handles); if(env!=IntPtr.Zero) Marshal.FreeHGlobal(env);
        }
    }
    public void Dispose() { if(job!=null) { job.Dispose(); job=null; } if(Input!=null) Input.Dispose(); if(Output!=null) Output.Dispose(); if(Error!=null) Error.Dispose(); if(childProcess!=null) childProcess.Dispose(); }
}
