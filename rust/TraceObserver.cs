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
    sealed class ReadRef { public string Path; public int Pid; public long Ticks, Number; }
    readonly List<ReadRef> audited = new List<ReadRef>();
    public void Audit(string path,int process,long ticks,int mask,long number) {
        audited.RemoveAll(e=>e.Ticks<DateTime.UtcNow.AddSeconds(-55).Ticks);
        if((mask&1)!=0 && audited.Count<4096) {audited.Add(new ReadRef {Path=path,Pid=process,Ticks=ticks,Number=number});inbound.RecordAuditedRead(path,process,ticks);outbound.RecordAuditedRead(path,process,ticks);}
        if((mask&6)!=0) {inbound.RecordAuditedUsbWrite(path,process,ticks,number);outbound.RecordAuditedUsbWrite(path,process,ticks,number);}
    }
    public string Counters(){return inbound.Statistics()+" / "+outbound.Statistics();}
    public bool IsRunning { get {return trace.IsRunning;} }
    public string ShellStatus { get {return trace.ShellStatus;} }
    public bool TakeLoss(){return inbound.TakeLoss() | outbound.TakeLoss();}
    public bool TakeShellLoss(){return shell.TakeLoss();}
    public UsbAuditShellOperation[] DrainShell(){return shell.Drain();}
    public UsbAuditTransferMatcher.Pair[] Drain(){
        var now=DateTime.UtcNow.Ticks;
        var pairs=inbound.Drain(now).Concat(outbound.Drain(now)).ToArray();
        foreach(var pair in pairs){
            var source=audited.FindLast(r=>r.Pid==pair.ProcessId && r.Ticks==pair.ReadTicks &&
                String.Equals(r.Path,pair.SourceNt,StringComparison.OrdinalIgnoreCase));
            if(source!=null)pair.SecurityReadId=source.Number;
        }
        return pairs;
    }
    public void Dispose(){trace.Dispose();}
}
