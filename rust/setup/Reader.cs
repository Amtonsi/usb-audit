using System;
using System.IO;
using System.Linq;
using System.Text;
using System.Text.RegularExpressions;
using System.Diagnostics;
using System.Drawing;
using System.Windows.Forms;
using System.Web.Script.Serialization;
using System.Collections.Generic;
using System.ComponentModel;
using System.Security.Principal;
using System.Threading.Tasks;
using Microsoft.Win32;

class Reader : Form {
    readonly string report;
    readonly Label status=new Label {Dock=DockStyle.Fill,Padding=new Padding(20),AutoSize=false};
    static readonly Regex blocks=new Regex("<script type=\"application/octet-stream\" class=\"log-source\" data-name=\"([^\"]+)\">[^<]*</script>");
    static string SourceName(Match m){return Encoding.UTF8.GetString(Convert.FromBase64String(m.Groups[1].Value));}
    internal static string SelectArchive(string html,string name){
        bool found=false;
        var scoped=blocks.Replace(html,m=>{if(SourceName(m)!=name)return "";found=true;return m.Value;});
        if(!found)throw new IOException("Архив отсутствует в отчёте.");
        var codec=new JavaScriptSerializer();
        return Regex.Replace(scoped,"(<script type=\"application/octet-stream\" id=\"report-meta\">)([^<]*)(</script>)",m=>{
            var meta=codec.Deserialize<Dictionary<string,object>>(Encoding.UTF8.GetString(Convert.FromBase64String(m.Groups[2].Value)));
            meta["scope"]="archive";meta["archive"]=name.Substring("Archive/".Length);
            return m.Groups[1].Value+Convert.ToBase64String(Encoding.UTF8.GetBytes(codec.Serialize(meta)))+m.Groups[3].Value;
        });
    }
    static Button Button(string text,Action click){var b=new Button{Text=text,AutoSize=true,Height=32};b.Click+=(s,e)=>{try{click();}catch(Exception ex){MessageBox.Show(ex.Message,"USB-Audit");}};return b;}
    static void Open(string path){Process.Start(new ProcessStartInfo(path){UseShellExecute=true});}
    static void Save(string html){using(var dlg=new SaveFileDialog{Filter="Журнал HTML|*.html",FileName="Журнал USB.html"})if(dlg.ShowDialog()==DialogResult.OK)File.WriteAllText(dlg.FileName,html,Encoding.UTF8);}
    const string Registration=@"HKEY_LOCAL_MACHINE\SOFTWARE\UsbAuditRustSetup";
    static string RegisteredScript(){
        string folder=Registry.GetValue(Registration,"InstallDir",null) as string;
        if(String.IsNullOrEmpty(folder) ||
            !String.Equals(folder,Path.GetDirectoryName(Application.ExecutablePath),StringComparison.OrdinalIgnoreCase))return null;
        return Path.Combine(folder,"USB-Audit-Archive.ps1");
    }
    static bool CanManageArchives(){
        using(var identity=WindowsIdentity.GetCurrent()){
            return String.Equals(Registry.GetValue(Registration,"ManagerSid",null) as string,identity.User.Value,StringComparison.Ordinal)
                && RegisteredScript()!=null;
        }
    }
    bool CanManageReport(){
        string data=Registry.GetValue(Registration,"DataDir",null) as string;
        return RegisteredScript()!=null && Registry.GetValue(Registration,"ManagerSid",null) is string && !String.IsNullOrEmpty(data) &&
            String.Equals(Path.GetFullPath(report),Path.Combine(data,@"Reports\USB-Audit.html"),StringComparison.OrdinalIgnoreCase);
    }
    static string ArchiveName(string source){
        const string prefix="Archive/";
        if(source==null || !source.StartsWith(prefix,StringComparison.Ordinal))
            throw new ArgumentException("Выберите архив.");
        string name=source.Substring(prefix.Length);
        if(!name.EndsWith(".jsonl",StringComparison.Ordinal) || name.Length<=5 || name.Length>255 ||
            name.StartsWith("-",StringComparison.Ordinal) || name.IndexOfAny(Path.GetInvalidFileNameChars())>=0)
            throw new ArgumentException("Недопустимое имя архива.");
        return name;
    }
    static async Task<bool> RunArchiveOperation(string source){
        string arguments=source==null?"--archive":"--delete-archive \""+ArchiveName(source)+"\"";
        var info=new ProcessStartInfo(Application.ExecutablePath,arguments){UseShellExecute=true,Verb="runas"};
        try {
            using(var process=Process.Start(info)){
                await Task.Run(()=>process.WaitForExit());
                return process.ExitCode==0;
            }
        } catch(Win32Exception ex){
            if(ex.NativeErrorCode==1223)return false;
            throw;
        }
    }
    static int ManageArchive(string source){
        if(!CanManageArchives() || !new WindowsPrincipal(WindowsIdentity.GetCurrent()).IsInRole(WindowsBuiltInRole.Administrator))
            throw new UnauthorizedAccessException("Управление архивами требует прав администратора, выбранного при установке.");
        string script=RegisteredScript();
        if(!File.Exists(script))throw new FileNotFoundException("Компонент управления архивами отсутствует. Переустановите USB-Audit.");
        string action=source==null?"Archive":"DeleteArchive -ArchiveName \""+ArchiveName("Archive/"+source)+"\"";
        string shell=Path.Combine(Environment.SystemDirectory,@"WindowsPowerShell\v1.0\powershell.exe");
        var info=new ProcessStartInfo(shell,"-NoProfile -NonInteractive -ExecutionPolicy Bypass -File \""+script+"\" -ManageFromReader -Action "+action){
            UseShellExecute=false,CreateNoWindow=true,RedirectStandardError=true};
        using(var process=Process.Start(info)){
            string error=process.StandardError.ReadToEnd();
            process.WaitForExit();
            if(process.ExitCode!=0)throw new InvalidOperationException(String.IsNullOrWhiteSpace(error)?"Не удалось выполнить операцию с архивом.":error.Trim());
        }
        return 0;
    }
    Reader(string path){
        report=path;Text="USB-Audit — журнал USB";Font=new Font("Segoe UI",10);ClientSize=new Size(680,165);StartPosition=FormStartPosition.CenterScreen;
        var bar=new FlowLayoutPanel{Dock=DockStyle.Bottom,Height=57,Padding=new Padding(12,4,0,0)};
        var archive=new Button{Text="Перенести в архив",AutoSize=true,Height=32,Enabled=CanManageReport()};
        archive.Click+=async (sender,args)=>{
            if(MessageBox.Show(this,"Перенести все активные записи в защищённый архив? Сбор продолжится после краткого перезапуска службы.",
                "USB-Audit",MessageBoxButtons.YesNo,MessageBoxIcon.Question,MessageBoxDefaultButton.Button2)!=DialogResult.Yes)return;
            archive.Enabled=false;
            try {
                if(await RunArchiveOperation(null))
                    MessageBox.Show(this,"Активные записи перенесены. Архив можно открыть в разделе «Архивы…».","USB-Audit");
            } catch(Exception ex){MessageBox.Show(this,ex.Message,"USB-Audit");}
            finally {if(!IsDisposed)archive.Enabled=CanManageReport();}
        };
        bar.Controls.AddRange(new Control[]{Button("Открыть журнал",()=>Open(report)),Button("Сохранить копию…",()=>Save(ReportFile.Read(report))),Button("Архивы…",Archives),archive});
        Controls.Add(status);Controls.Add(bar);Activated+=(sender,args)=>status.Text=File.Exists(report)?"Журнал USB"+Environment.NewLine+"Обновлён "+File.GetLastWriteTime(report).ToString("g"):"Ожидание первого отчёта службы USB-Audit.";
    }
    void Archives(){
        string html=null;
        using(var f=new Form{Text="Архивы журнала USB",Font=Font,ClientSize=new Size(610,320),StartPosition=FormStartPosition.CenterParent}){
            var list=new ListBox{Dock=DockStyle.Fill};
            var caption=new Label{Dock=DockStyle.Top,Height=32};
            var tools=new FlowLayoutPanel{Dock=DockStyle.Bottom,Height=48};
            var open=Button("Открыть архив",()=>{string dir=Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData),"UsbAuditRust","Reader");Directory.CreateDirectory(dir);string p=Path.Combine(dir,"Archive.html");File.WriteAllText(p,SelectArchive(html,(string)list.SelectedItem),Encoding.UTF8);Open(p);});
            var save=Button("Сохранить копию…",()=>Save(SelectArchive(html,(string)list.SelectedItem)));
            var delete=new Button{Text="Удалить архив",AutoSize=true,Height=32};
            bool busy=false;
            Action updateButtons=()=>{
                open.Enabled=save.Enabled=!busy && list.SelectedIndex>=0;
                delete.Enabled=open.Enabled && CanManageReport();
            };
            Action<string> reload=removed=>{
                html=ReportFile.Read(report);
                list.Items.Clear();
                list.Items.AddRange(blocks.Matches(html).Cast<Match>().Select(SourceName).Where(n=>n!=removed && n.StartsWith("Archive/",StringComparison.Ordinal)).OrderByDescending(n=>n).ToArray());
                caption.Text=list.Items.Count==0?"Закрытых архивов пока нет.":"Закрытые архивы";
                updateButtons();
            };
            delete.Click+=async (sender,args)=>{
                string selected=(string)list.SelectedItem;
                if(MessageBox.Show(f,"Удалить выбранный архив вместе с его записями?\n\n"+selected,
                    "USB-Audit",MessageBoxButtons.YesNo,MessageBoxIcon.Warning,MessageBoxDefaultButton.Button2)!=DialogResult.Yes)return;
                busy=true;
                updateButtons();
                try {
                    if(await RunArchiveOperation(selected))reload(selected);
                }
                catch(Exception ex){MessageBox.Show(f,ex.Message,"USB-Audit");}
                finally {busy=false;updateButtons();}
            };
            f.FormClosing+=(sender,args)=>args.Cancel=busy;
            list.SelectedIndexChanged+=(sender,args)=>updateButtons();
            list.DoubleClick+=(sender,args)=>{if(open.Enabled)open.PerformClick();};
            tools.Controls.AddRange(new Control[]{open,save,delete});
            f.Controls.Add(list);f.Controls.Add(tools);f.Controls.Add(caption);
            reload(null);
            f.ShowDialog(this);
        }
    }
    [STAThread] static int Main(string[] args){
        Application.EnableVisualStyles();
        try {
            if(args.Length==1 && args[0]=="--archive")return ManageArchive(null);
            if(args.Length==2 && args[0]=="--delete-archive")return ManageArchive(args[1]);
            Application.Run(new Reader(args.Length==1?args[0]:Path.Combine(AppDomain.CurrentDomain.BaseDirectory,@"Data\Reports\USB-Audit.html")));
            return 0;
        } catch(Exception ex){MessageBox.Show(ex.Message,"USB-Audit",MessageBoxButtons.OK,MessageBoxIcon.Error);return 1;}
    }
}
