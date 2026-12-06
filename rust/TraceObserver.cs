using System;
using System.Linq;
using System.Collections.Generic;

// Both directions consume the same ETW session. Ambiguous candidates stay unpaired.
public sealed class UsbRustObserver : IDisposable {
    readonly UsbAuditTransferMatcher inbound, outbound;
    readonly UsbAuditShellQueue shell = new UsbAuditShellQueue();
    readonly UsbAuditKernelTrace trace;
    public UsbRustObserver(string[] usb, string[] local, int ignorePid) {
        inbound = new UsbAuditTransferMatcher(usb,local,ignorePid);
        outbound = new UsbAuditTransferMatcher(local,usb,ignorePid);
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
        public string Account, ActorSid, Access;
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
        if(candidates.Length==0 || candidates.Any(e=>String.IsNullOrWhiteSpace(e.ActorSid) ||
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
    static bool MatchesAccess(AuditRef entry,string path,long ticks,int mask,long recordId) {
        return (entry.Mask&mask)!=0 && String.Equals(entry.Path,path,StringComparison.OrdinalIgnoreCase) &&
            (entry.Number==recordId || Math.Abs(entry.Ticks-ticks)<=TimeSpan.TicksPerSecond);
    }
    public void Dispose(){trace.Dispose();}
}
