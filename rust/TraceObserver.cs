using System;
using System.Linq;
using System.Runtime.InteropServices;
using System.Security.Principal;
using System.Collections.Generic;

// Both directions consume the same ETW session. Ambiguous candidates stay unpaired.
public sealed class UsbRustObserver : IDisposable {
    readonly UsbAuditTransferMatcher inbound, outbound;
    readonly UsbAuditShellQueue shell = new UsbAuditShellQueue();
    readonly UsbAuditKernelTrace trace;
    public UsbRustObserver(string[] usb, string[] local, int ignorePid) {
        inbound = new UsbAuditTransferMatcher(usb,local,ignorePid,ObserveUsbWrite);
        outbound = new UsbAuditTransferMatcher(local,usb,ignorePid,(pid,ticks,path)=>RememberWriter(pid,ticks));
        shell.UpdateRoots(usb,local);
        trace = new UsbAuditKernelTrace("LocalUsbAuditRustFileTrace",
            (id,pid,t,obj,key,path,bytes) => {
                inbound.OnFile(id,pid,t,obj,key,path,bytes);
                outbound.OnFile(id,pid,t,obj,key,path,bytes);
            }, () => { inbound.OnLoss(); outbound.OnLoss(); },shell);
    }
    public void UpdateRoots(string[] usb,string[] local){
        inbound.UpdateRoots(usb,local);outbound.UpdateRoots(local,usb);shell.UpdateRoots(usb,local);
    }
    sealed class AuditRef {
        public string Path, Account, ActorSid;
        public int ProcessId, Mask;
        public long Ticks, Number;
    }
    public sealed class Observation {
        public UsbAuditTransferMatcher.Pair Pair;
        public string Account, ActorSid, Access, AccountSource;
        public long[] Records;
    }
    readonly List<AuditRef> audited = new List<AuditRef>();
    public void Audit(string path,int process,long ticks,int mask,long number,string account,string actorSid) {
        audited.RemoveAll(e=>e.Ticks<DateTime.UtcNow.AddSeconds(-55).Ticks);
        if((mask&7)!=0 && audited.Count<4096) {
            audited.Add(new AuditRef { Path=path,ProcessId=process,Ticks=ticks,Number=number,
                Mask=mask,Account=account,ActorSid=actorSid });
        }
        if((mask&1)!=0) {inbound.RecordAuditedRead(path,process,ticks);outbound.RecordAuditedRead(path,process,ticks);}
        if((mask&6)!=0) {inbound.RecordAuditedUsbWrite(path,process,ticks,number);outbound.RecordAuditedUsbWrite(path,process,ticks,number);}
    }
    public string Counters(){return inbound.Statistics()+" / "+outbound.Statistics();}
    public bool IsRunning { get {return trace.IsRunning;} }
    public string ShellStatus { get {return trace.ShellStatus;} }
    public bool TakeLoss(){return inbound.TakeLoss() | outbound.TakeLoss();}
    public bool TakeShellLoss(){return shell.TakeLoss();}
    public UsbAuditShellOperation[] DrainShell(){return shell.Drain();}
    public Observation ShellIdentity(int pid,long ticks){
        var result=new Observation();
        var owner=ReadProcessOwner(pid,ticks,ticks);
        if(owner!=null)SetOwner(result,owner);
        return result;
    }
    public Observation[] Drain(){
        var now=DateTime.UtcNow.Ticks;
        return inbound.Drain(now).Concat(outbound.Drain(now)).Select(WithAuditIdentity).ToArray();
    }
    Observation WithAuditIdentity(UsbAuditTransferMatcher.Pair pair) {
        var result=new Observation { Pair=pair };
        var source=audited.FindLast(e=>e.ProcessId==pair.ProcessId && e.Ticks==pair.ReadTicks &&
            (e.Mask&1)!=0 && String.Equals(e.Path,pair.SourceNt,StringComparison.OrdinalIgnoreCase));
        if(source!=null) pair.SecurityReadId=source.Number;

        // Only use successful Windows 4663 records for the same process, file and access.
        // A short timing window joins the Security record to its corresponding ETW operation.
        var candidates=audited.Where(e=>e.ProcessId==pair.ProcessId && (
            MatchesAccess(e,pair.SourceNt,pair.ReadTicks,1,pair.SecurityReadId) ||
            MatchesAccess(e,pair.DestinationNt,pair.WriteTicks,6,pair.SecurityWriteId))).ToArray();
        if(candidates.Length==0){
            if(!ApplyRememberedOwner(result))ResolveProcessOwner(result);
            return result;
        }
        if(candidates.Any(e=>String.IsNullOrWhiteSpace(e.ActorSid) ||
            String.IsNullOrWhiteSpace(e.Account))) return result;
        var identity=candidates[0];
        if(candidates.Any(e=>!String.Equals(e.ActorSid,identity.ActorSid,StringComparison.OrdinalIgnoreCase)))
            return result;
        result.Account=identity.Account;
        result.ActorSid=identity.ActorSid;
        bool read=candidates.Any(e=>MatchesAccess(e,pair.SourceNt,pair.ReadTicks,1,pair.SecurityReadId));
        bool write=candidates.Any(e=>MatchesAccess(e,pair.DestinationNt,pair.WriteTicks,6,pair.SecurityWriteId));
        result.Access=read && write ? "readWrite" : (read ? "read" : "write");
        result.Records=candidates.Select(e=>e.Number).Distinct().OrderBy(n=>n).ToArray();
        return result;
    }
    [DllImport("kernel32.dll")]
    static extern IntPtr OpenProcess(uint access, bool inherit, int processId);
    [DllImport("kernel32.dll")]
    static extern bool GetProcessTimes(IntPtr process, out long creation, out long exit, out long kernel, out long user);
    [DllImport("advapi32.dll")]
    static extern bool OpenProcessToken(IntPtr process, uint access, out IntPtr token);
    [DllImport("kernel32.dll")]
    static extern bool CloseHandle(IntPtr handle);

    sealed class ProcessOwner {
        public string Sid;
        public long Creation, Observed;
    }
    public sealed class FileWrite {
        public int ProcessId;
        public long Ticks;
        public string Path, Sid;
    }
    readonly Dictionary<Tuple<int,string>,FileWrite> usbWrites=new Dictionary<Tuple<int,string>,FileWrite>();
    void ObserveUsbWrite(int pid,long ticks,string path){
        lock(usbWrites){
            var key=Tuple.Create(pid,path);
            FileWrite previous;
            if(usbWrites.TryGetValue(key,out previous))return; // Coalesce repeated writes within the polling batch.
            if(usbWrites.Count>=512)return;
            var owner=ReadProcessOwner(pid,ticks,ticks);
            if(owner==null)return;
            lock(writers){
                if(writers.ContainsKey(pid) || writers.Count<1024)writers[pid]=owner;
            }
            usbWrites[key]=new FileWrite {ProcessId=pid,Ticks=ticks,Path=path,Sid=owner.Sid};
        }
    }
    public FileWrite[] DrainUsbWrites(){
        lock(usbWrites){
            var entries=usbWrites.Values.ToArray();
            usbWrites.Clear();
            return entries;
        }
    }
    readonly Dictionary<int,ProcessOwner> writers=new Dictionary<int,ProcessOwner>();
    void RememberWriter(int pid,long ticks){
        lock(writers){
            ProcessOwner prior;
            if(writers.TryGetValue(pid,out prior) && ticks>=prior.Observed &&
                ticks-prior.Observed<TimeSpan.TicksPerSecond)return;
            if(writers.Count>=1024 && !writers.ContainsKey(pid))
                foreach(var expired in writers.Where(e=>ticks-e.Value.Observed>TimeSpan.TicksPerMinute).Select(e=>e.Key).ToArray())writers.Remove(expired);
            if(writers.Count>=1024 && !writers.ContainsKey(pid))return;
            var owner=ReadProcessOwner(pid,ticks,ticks);
            if(owner!=null)writers[pid]=owner;
        }
    }
    bool ApplyRememberedOwner(Observation result){
        var pair=result.Pair;
        ProcessOwner owner;
        if(writers==null)return false;
        lock(writers){
            if(!writers.TryGetValue(pair.ProcessId,out owner) ||
                Math.Min(pair.ReadTicks,pair.WriteTicks)<owner.Creation ||
                Math.Max(pair.ReadTicks,pair.WriteTicks)>owner.Observed)return false;
        }
        SetOwner(result,owner);
        return true;
    }
    static void SetOwner(Observation result,ProcessOwner owner){
        var sid=new SecurityIdentifier(owner.Sid);
        result.ActorSid=owner.Sid;
        try {result.Account=sid.Translate(typeof(NTAccount)).Value;}
        catch(IdentityNotMappedException){result.Account=owner.Sid;}
        result.AccountSource="processToken";
    }
    static void ResolveProcessOwner(Observation result){
        var pair=result.Pair;
        var owner=ReadProcessOwner(pair.ProcessId,Math.Min(pair.ReadTicks,pair.WriteTicks),Math.Max(pair.ReadTicks,pair.WriteTicks));
        if(owner!=null)SetOwner(result,owner);
    }
    static ProcessOwner ReadProcessOwner(int pid,long earliest,long latest){
        var process=OpenProcess(0x1000,false,pid); // PROCESS_QUERY_LIMITED_INFORMATION
        if(process==IntPtr.Zero)return null;
        try {
            long creation, exit, kernel, user;
            // Check the creation time and read the token through the same handle.
            if(!GetProcessTimes(process,out creation,out exit,out kernel,out user) ||
                creation<=0 || DateTime.FromFileTimeUtc(creation).Ticks>earliest ||
                (exit>0 && DateTime.FromFileTimeUtc(exit).Ticks<latest))return null;
            IntPtr token;
            if(!OpenProcessToken(process,0x0008,out token))return null; // TOKEN_QUERY
            try {
                using(var identity=new WindowsIdentity(token)){
                    if(identity.User==null)return null;
                    return new ProcessOwner {Sid=identity.User.Value,Creation=DateTime.FromFileTimeUtc(creation).Ticks,Observed=latest};
                }
            } finally {CloseHandle(token);}
        } finally {CloseHandle(process);}
    }

    static bool MatchesAccess(AuditRef entry,string path,long ticks,int mask,long recordId) {
        return (entry.Mask&mask)!=0 && String.Equals(entry.Path,path,StringComparison.OrdinalIgnoreCase) &&
            (entry.Number==recordId || Math.Abs(entry.Ticks-ticks)<=TimeSpan.TicksPerSecond);
    }
    public void Dispose(){trace.Dispose();}
}
