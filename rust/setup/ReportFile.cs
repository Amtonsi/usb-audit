using System;
using System.IO;
using System.Text;
using System.Threading;

static class ReportFile {
    internal static string Read(string path) {
        // The report producer replaces the finished HTML atomically.
        // Keep reading the opened generation without blocking publication of the next one.
        for(int attempt=0;;attempt++) {
            try {
                using(var stream=new FileStream(path,FileMode.Open,FileAccess.Read,FileShare.ReadWrite|FileShare.Delete))
                using(var reader=new StreamReader(stream,Encoding.UTF8,true))
                    return reader.ReadToEnd();
            } catch(IOException error) {
                if(attempt>=5 || !IsSharingError(error))throw;
                Thread.Sleep(50*(attempt+1));
            }
        }
    }

    static bool IsSharingError(IOException error) {
        int code=error.HResult & 0xffff;
        return code==32 || code==33;
    }
}
