using System;
using System.Collections.Generic;
using System.ComponentModel;
using System.IO;
using System.Runtime.InteropServices;
using System.Text;
using Microsoft.Win32.SafeHandles;

// Experimental directory-handle inspection only. Not a state store: it does
// not verify ACLs, create or open files, or authorize reads or writes.
public static class StateStoreDirectoryProbe {
    const uint READ_ATTRIBUTES = 0x80, SHARE_READ_WRITE = 3, OPEN_EXISTING = 3;
    const uint BACKUP_SEMANTICS = 0x02000000, OPEN_REPARSE_POINT = 0x00200000;
    const uint DIRECTORY = 0x10, REPARSE_POINT = 0x400;
    [StructLayout(LayoutKind.Sequential)] struct FILETIME { public uint low, high; }
    [StructLayout(LayoutKind.Sequential)] struct INFO {
        public uint attributes; public FILETIME creation, access, write; public uint volume, sizeHigh, sizeLow, links, indexHigh, indexLow;
    }
    [DllImport("kernel32.dll", CharSet=CharSet.Unicode, SetLastError=true)] static extern SafeFileHandle CreateFile(string name, uint access, uint share, IntPtr security, uint disposition, uint flags, IntPtr template);
    [DllImport("kernel32.dll", SetLastError=true)] static extern bool GetFileInformationByHandle(SafeFileHandle handle, out INFO info);
    [DllImport("kernel32.dll", CharSet=CharSet.Unicode, SetLastError=true)] static extern uint GetFinalPathNameByHandle(SafeFileHandle handle, StringBuilder path, uint length, uint flags);
    [DllImport("kernel32.dll", CharSet=CharSet.Unicode, SetLastError=true)] static extern bool GetVolumeInformationByHandleW(SafeFileHandle handle, StringBuilder volumeName, uint volumeNameSize, IntPtr serial, IntPtr maxComponent, IntPtr flags, StringBuilder filesystem, uint filesystemSize);
    static void Check(bool value, string action) { if (!value) throw new Win32Exception(Marshal.GetLastWin32Error(), action); }
    public static int InspectExistingDirectory(string path) { return InspectDirectory(path, null); }
    static int InspectDirectory(string path, Action<SafeFileHandle> action) {
        if (String.IsNullOrEmpty(path) || !System.Text.RegularExpressions.Regex.IsMatch(path, @"^[A-Za-z]:\\") || path.IndexOf('/') >= 0) throw new ArgumentException("absolute local path required");
        string[] parts = path.Substring(3).Split(new[] {'\\'}, StringSplitOptions.RemoveEmptyEntries);
        foreach (string part in parts) if (part == "." || part == ".." || part.IndexOf(':') >= 0 || part.EndsWith(".") || part.EndsWith(" ")) throw new ArgumentException("unsafe component");
        var handles = new List<SafeFileHandle>();
        try {
            string current = path.Substring(0, 3);
            for (int i = -1; i < parts.Length; i++) {
                if (i >= 0) current = Path.Combine(current, parts[i]);
                var handle = CreateFile(current, READ_ATTRIBUTES, SHARE_READ_WRITE, IntPtr.Zero, OPEN_EXISTING, BACKUP_SEMANTICS | OPEN_REPARSE_POINT, IntPtr.Zero);
                if (handle.IsInvalid) { int error = Marshal.GetLastWin32Error(); handle.Dispose(); throw new Win32Exception(error, "open component"); }
                handles.Add(handle);
                INFO info; Check(GetFileInformationByHandle(handle, out info), "inspect component");
                if ((info.attributes & REPARSE_POINT) != 0 || (info.attributes & DIRECTORY) == 0) throw new InvalidOperationException("unsafe directory component");
                var final = new StringBuilder(32768); uint length = GetFinalPathNameByHandle(handle, final, (uint)final.Capacity, 0);
                Check(length > 0 && length < final.Capacity, "final path");
                string actual = final.ToString(); if (!actual.StartsWith(@"\\?\")) throw new InvalidOperationException("nonlocal path");
                if (!String.Equals(actual.Substring(4).TrimEnd('\\'), current.TrimEnd('\\'), StringComparison.OrdinalIgnoreCase)) throw new InvalidOperationException("path mismatch");
                var filesystem = new StringBuilder(256); Check(GetVolumeInformationByHandleW(handle, null, 0, IntPtr.Zero, IntPtr.Zero, IntPtr.Zero, filesystem, (uint)filesystem.Capacity), "filesystem");
                if (!String.Equals(filesystem.ToString(), "NTFS", StringComparison.OrdinalIgnoreCase)) throw new InvalidOperationException("NTFS required");
            }
            if (action != null) action(handles[handles.Count - 1]);
            return handles.Count;
        } finally { foreach (var h in handles) h.Dispose(); }
    }
    // No public storage entry point until handle-relative file creation and
    // security descriptor verification are implemented and validated.
    // InspectDirectory deliberately offers only a private scoped callback.
}



// Handle-relative protected state storage. Only ciphertext is accepted here.
public static class ProtectedStateStore {
    const uint GENERIC_READ=0x80000000, GENERIC_WRITE=0x40000000, READ_CONTROL=0x20000, SYNCHRONIZE=0x100000;
    const uint READ_ATTRIBUTES=0x80, SHARE_RW=3, OPEN_EXISTING=3, BACKUP=0x02000000, OPEN_REPARSE=0x00200000;
    const uint FILE_DIRECTORY_FILE=1, FILE_SYNCHRONOUS_IO_NONALERT=0x20, FILE_NON_DIRECTORY_FILE=0x40, FILE_OPEN_REPARSE_POINT=0x200000;
    const uint FILE_OPEN=1, FILE_OPEN_IF=3, OBJ_CASE_INSENSITIVE=0x40;
    const uint ATTR_DIRECTORY=0x10, ATTR_REPARSE=0x400;
    [StructLayout(LayoutKind.Sequential)] struct UNICODE_STRING { public ushort Length, MaximumLength; public IntPtr Buffer; }
    [StructLayout(LayoutKind.Sequential)] struct OBJECT_ATTRIBUTES { public int Length; public IntPtr RootDirectory, ObjectName; public uint Attributes; public IntPtr SecurityDescriptor, SecurityQualityOfService; }
    [StructLayout(LayoutKind.Sequential)] struct IO_STATUS_BLOCK { public IntPtr Status, Information; }
    [StructLayout(LayoutKind.Sequential)] struct FILETIME { public uint low, high; }
    [StructLayout(LayoutKind.Sequential)] struct INFO { public uint attributes; public FILETIME creation, access, write; public uint volume, sizeHigh, sizeLow, links, indexHigh, indexLow; }
    [DllImport("kernel32.dll", CharSet=CharSet.Unicode, SetLastError=true)] static extern SafeFileHandle CreateFile(string name,uint access,uint share,IntPtr security,uint disposition,uint flags,IntPtr template);
    [DllImport("kernel32.dll", SetLastError=true)] static extern bool GetFileInformationByHandle(SafeFileHandle h,out INFO info);
    [DllImport("kernel32.dll", CharSet=CharSet.Unicode, SetLastError=true)] static extern bool GetVolumeInformationByHandleW(SafeFileHandle h,StringBuilder name,uint n,IntPtr serial,IntPtr max,IntPtr flags,StringBuilder fs,uint fslen);
    [DllImport("ntdll.dll")] static extern int NtCreateFile(out SafeFileHandle h,uint access,ref OBJECT_ATTRIBUTES oa,out IO_STATUS_BLOCK io,IntPtr allocation,uint attributes,uint share,uint disposition,uint options,IntPtr ea,uint eaLength);
    [DllImport("ntdll.dll")] static extern uint RtlNtStatusToDosError(int status);
    [DllImport("advapi32.dll", SetLastError=true)] static extern uint GetSecurityInfo(SafeFileHandle h,uint objectType,uint securityInfo,out IntPtr owner,out IntPtr group,out IntPtr dacl,out IntPtr sacl,out IntPtr descriptor);
    [DllImport("advapi32.dll", SetLastError=true)] static extern uint GetSecurityDescriptorLength(IntPtr descriptor);
    [DllImport("advapi32.dll", CharSet=CharSet.Unicode, SetLastError=true)] static extern bool ConvertStringSecurityDescriptorToSecurityDescriptor(string sddl,uint revision,out IntPtr descriptor,out uint size);
    [DllImport("kernel32.dll")] static extern IntPtr LocalFree(IntPtr p);
    static void Check(bool ok,string message) { if (!ok) throw new Win32Exception(Marshal.GetLastWin32Error(),message); }
    static INFO Inspect(SafeFileHandle h,bool directory) {
        INFO info; Check(GetFileInformationByHandle(h,out info),"file information");
        if ((info.attributes & ATTR_REPARSE)!=0 || (((info.attributes & ATTR_DIRECTORY)!=0) != directory)) throw new InvalidOperationException("unsafe object type");
        if (!directory && info.links != 1) throw new InvalidOperationException("hard link rejected");
        return info;
    }
    static void CheckAcl(SafeFileHandle h, bool requireProtected) {
        IntPtr owner,group,dacl,sacl,descriptor; uint status=GetSecurityInfo(h,1,5,out owner,out group,out dacl,out sacl,out descriptor);
        if (status!=0) throw new Win32Exception((int)status,"security information");
        try {
            if (descriptor==IntPtr.Zero || dacl==IntPtr.Zero) throw new InvalidOperationException("missing security descriptor");
            byte[] bytes=new byte[GetSecurityDescriptorLength(descriptor)]; Marshal.Copy(descriptor,bytes,0,bytes.Length);
            var sd=new System.Security.AccessControl.RawSecurityDescriptor(bytes,0);
            var user=System.Security.Principal.WindowsIdentity.GetCurrent().User;
            if (sd.Owner==null || !sd.Owner.Equals(user) || sd.DiscretionaryAcl==null || sd.DiscretionaryAcl.Count==0) throw new InvalidOperationException("owner or ACL rejected");
            if (requireProtected && (sd.ControlFlags & System.Security.AccessControl.ControlFlags.DiscretionaryAclProtected)==0) throw new InvalidOperationException("parent ACL must be protected");
            bool allowed=false;
            foreach (System.Security.AccessControl.GenericAce generic in sd.DiscretionaryAcl) {
                var ace=generic as System.Security.AccessControl.CommonAce;
                if (ace==null || ace.AceQualifier!=System.Security.AccessControl.AceQualifier.AccessAllowed || !ace.SecurityIdentifier.Equals(user)) throw new InvalidOperationException("untrusted ACL entry");
                allowed=true;
            }
            if (!allowed) throw new InvalidOperationException("empty ACL");
        } finally { if (descriptor!=IntPtr.Zero) LocalFree(descriptor); }
    }
    static SafeFileHandle OpenRelative(SafeFileHandle root,string name,bool directory,bool create,IntPtr descriptor,out ulong disposition) {
        IntPtr chars=Marshal.StringToHGlobalUni(name), unicode=IntPtr.Zero;
        try {
            var u=new UNICODE_STRING {Length=checked((ushort)(name.Length*2)),MaximumLength=checked((ushort)(name.Length*2)),Buffer=chars};
            unicode=Marshal.AllocHGlobal(Marshal.SizeOf(typeof(UNICODE_STRING))); Marshal.StructureToPtr(u,unicode,false);
            var oa=new OBJECT_ATTRIBUTES {Length=Marshal.SizeOf(typeof(OBJECT_ATTRIBUTES)),RootDirectory=root.DangerousGetHandle(),ObjectName=unicode,Attributes=OBJ_CASE_INSENSITIVE,SecurityDescriptor=descriptor};
            IO_STATUS_BLOCK io; SafeFileHandle h; int status=NtCreateFile(out h,(directory ? READ_ATTRIBUTES : GENERIC_READ|GENERIC_WRITE)|READ_CONTROL|SYNCHRONIZE,ref oa,out io,IntPtr.Zero,0,directory ? SHARE_RW : 0,create ? FILE_OPEN_IF : FILE_OPEN,(directory ? FILE_DIRECTORY_FILE : FILE_NON_DIRECTORY_FILE)|FILE_OPEN_REPARSE_POINT|FILE_SYNCHRONOUS_IO_NONALERT,IntPtr.Zero,0);
            if (status<0) { if (h!=null) h.Dispose(); throw new Win32Exception((int)RtlNtStatusToDosError(status),"open relative object"); }
            disposition=unchecked((ulong)io.Information.ToInt64()); return h;
        } finally { if (unicode!=IntPtr.Zero) Marshal.FreeHGlobal(unicode); Marshal.FreeHGlobal(chars); }
    }
    static List<SafeFileHandle> OpenTree(string path) {
        if (String.IsNullOrEmpty(path) || !System.Text.RegularExpressions.Regex.IsMatch(path,@"^[A-Za-z]:\\") || path.IndexOf('/')>=0) throw new ArgumentException("absolute local path required");
        string[] parts=path.Substring(3).Split(new[]{'\\'},StringSplitOptions.RemoveEmptyEntries);
        foreach (string part in parts) if (part=="." || part==".." || part.IndexOf(':')>=0 || part.EndsWith(".") || part.EndsWith(" ")) throw new ArgumentException("unsafe component");
        var list=new List<SafeFileHandle>();
        try {
            var root=CreateFile(path.Substring(0,3),READ_ATTRIBUTES|READ_CONTROL,SHARE_RW,IntPtr.Zero,OPEN_EXISTING,BACKUP|OPEN_REPARSE,IntPtr.Zero);
            if (root.IsInvalid) { int e=Marshal.GetLastWin32Error(); root.Dispose(); throw new Win32Exception(e,"open root"); }
            list.Add(root); Inspect(root,true);
            var fs=new StringBuilder(256); Check(GetVolumeInformationByHandleW(root,null,0,IntPtr.Zero,IntPtr.Zero,IntPtr.Zero,fs,(uint)fs.Capacity),"filesystem");
            if (!String.Equals(fs.ToString(),"NTFS",StringComparison.OrdinalIgnoreCase)) throw new InvalidOperationException("NTFS required");
            foreach (string part in parts) { ulong ignored; var h=OpenRelative(list[list.Count-1],part,true,false,IntPtr.Zero,out ignored); list.Add(h); Inspect(h,true); }
            return list;
        } catch { foreach (var h in list) h.Dispose(); throw; }
    }
    public static byte[] GetOrCreate(string stateDir,string fixtureDir,byte[] candidate) {
        if (candidate==null || candidate.Length==0 || candidate.Length>65536) throw new ArgumentException("invalid ciphertext candidate");
        var state=OpenTree(stateDir); List<SafeFileHandle> fixture=null; IntPtr descriptor=IntPtr.Zero;
        try {
            fixture=OpenTree(fixtureDir); var fi=Inspect(fixture[fixture.Count-1],true);
            foreach (var h in state) { var si=Inspect(h,true); if (si.volume==fi.volume && si.indexHigh==fi.indexHigh && si.indexLow==fi.indexLow) throw new InvalidOperationException("state directory inside fixture"); }
            var parent=state[state.Count-1]; CheckAcl(parent,true);
            string user=System.Security.Principal.WindowsIdentity.GetCurrent().User.Value;
            uint size; Check(ConvertStringSecurityDescriptorToSecurityDescriptor("O:"+user+"D:P(A;;FA;;;"+user+")",1,out descriptor,out size),"security descriptor");
            ulong disposition=0; SafeFileHandle opened=null;
            for (int attempt=0; attempt<100; attempt++) {
                try { opened=OpenRelative(parent,"key.dpapi",false,true,descriptor,out disposition); break; }
                catch (Win32Exception e) { if (e.NativeErrorCode!=32 || attempt==99) throw; System.Threading.Thread.Sleep(20); }
            }
            using (var file=opened) {
                var info=Inspect(file,false); CheckAcl(file,false);
                if (disposition!=1 && disposition!=2) throw new InvalidOperationException("unexpected create disposition");
                using (var stream=new FileStream(file,FileAccess.ReadWrite,4096,false)) {
                    if (disposition==2) { stream.Write(candidate,0,candidate.Length); stream.Flush(true); return (byte[])candidate.Clone(); }
                    if (stream.Length<=0 || stream.Length>65536) throw new InvalidOperationException("invalid protected state length");
                    byte[] result=new byte[(int)stream.Length]; int total=0; while (total<result.Length) { int n=stream.Read(result,total,result.Length-total); if (n==0) throw new EndOfStreamException(); total+=n; } return result;
                }
            }
        } finally { if (descriptor!=IntPtr.Zero) LocalFree(descriptor); if (fixture!=null) foreach (var h in fixture) h.Dispose(); foreach (var h in state) h.Dispose(); }
    }
    // Fixture directory ACL and object identity are verified while retained
    // ancestor and object handles remain open for the entire operation.
    public static string ReadFixtureNote(string fixtureDir) {
        var dirs=OpenTree(fixtureDir);
        try {
            var parent=dirs[dirs.Count-1]; CheckAcl(parent,true); ulong disposition;
            using (var file=OpenRelative(parent,"note.txt",false,false,IntPtr.Zero,out disposition)) {
                Inspect(file,false); CheckAcl(file,false);
                using (var stream=new FileStream(file,FileAccess.ReadWrite,4096,false)) {
                    if (stream.Length>16384) throw new InvalidOperationException("fixture note too large");
                    byte[] bytes=new byte[(int)stream.Length]; int pos=0;
                    while (pos<bytes.Length) { int n=stream.Read(bytes,pos,bytes.Length-pos); if(n==0) throw new EndOfStreamException(); pos+=n; }
                    return new UTF8Encoding(false,true).GetString(bytes);
                }
            }
        } finally { foreach(var h in dirs) h.Dispose(); }
    }
    public static void WriteFixtureReceipt(string fixtureDir,string text) {
        if (text==null) throw new ArgumentException("text required");
        byte[] bytes=new UTF8Encoding(false,true).GetBytes(text);
        if (bytes.Length==0 || bytes.Length>4096) throw new ArgumentException("invalid receipt length");
        var dirs=OpenTree(fixtureDir); IntPtr descriptor=IntPtr.Zero;
        try {
            var parent=dirs[dirs.Count-1]; CheckAcl(parent,true);
            string user=System.Security.Principal.WindowsIdentity.GetCurrent().User.Value; uint size;
            Check(ConvertStringSecurityDescriptorToSecurityDescriptor("O:"+user+"D:P(A;;FA;;;"+user+")",1,out descriptor,out size),"security descriptor");
            ulong disposition;
            using (var file=OpenRelative(parent,"receipt.txt",false,true,descriptor,out disposition)) {
                Inspect(file,false); CheckAcl(file,false);
                if (disposition!=1 && disposition!=2) throw new InvalidOperationException("unexpected create disposition");
                using (var stream=new FileStream(file,FileAccess.ReadWrite,4096,false)) {
                    stream.SetLength(0); stream.Write(bytes,0,bytes.Length); stream.Flush(true);
                }
            }
        } finally { if(descriptor!=IntPtr.Zero) LocalFree(descriptor); foreach(var h in dirs) h.Dispose(); }
    }
}
