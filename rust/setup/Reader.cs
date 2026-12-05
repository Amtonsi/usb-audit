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
    Reader(string path){
        report=path;Text="USB-Audit — журнал USB";Font=new Font("Segoe UI",10);ClientSize=new Size(590,165);StartPosition=FormStartPosition.CenterScreen;
        var bar=new FlowLayoutPanel{Dock=DockStyle.Bottom,Height=57,Padding=new Padding(12,4,0,0)};
        bar.Controls.AddRange(new Control[]{Button("Открыть журнал",()=>Open(report)),Button("Сохранить копию…",()=>Save(File.ReadAllText(report))),Button("Архивы…",Archives)});
        Controls.Add(status);Controls.Add(bar);Activated+=(s,e)=>status.Text=File.Exists(report)?"Журнал USB"+Environment.NewLine+"Обновлён "+File.GetLastWriteTime(report).ToString("g"):"Ожидание первого отчёта службы USB-Audit.";
    }
    void Archives(){
        string html=File.ReadAllText(report);
        using(var f=new Form{Text="Архивы журнала USB",Font=Font,ClientSize=new Size(610,320),StartPosition=FormStartPosition.CenterParent}){
            var list=new ListBox{Dock=DockStyle.Fill};list.Items.AddRange(blocks.Matches(html).Cast<Match>().Select(SourceName).Where(n=>n.StartsWith("Archive/",StringComparison.Ordinal)).OrderByDescending(n=>n).ToArray());
            var tools=new FlowLayoutPanel{Dock=DockStyle.Bottom,Height=48};
            var open=Button("Открыть архив",()=>{string dir=Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData),"UsbAuditRust","Reader");Directory.CreateDirectory(dir);string p=Path.Combine(dir,"Archive.html");File.WriteAllText(p,SelectArchive(html,(string)list.SelectedItem),Encoding.UTF8);Open(p);});
            var save=Button("Сохранить копию…",()=>Save(SelectArchive(html,(string)list.SelectedItem)));
            open.Enabled=save.Enabled=false;list.SelectedIndexChanged+=(s,e)=>open.Enabled=save.Enabled=list.SelectedIndex>=0;
            list.DoubleClick+=(s,e)=>open.PerformClick();tools.Controls.AddRange(new Control[]{open,save});
            f.Controls.Add(list);f.Controls.Add(tools);f.Controls.Add(new Label{Dock=DockStyle.Top,Height=32,Text=list.Items.Count==0?"Закрытых архивов пока нет.":"Закрытые архивы"});f.ShowDialog(this);
        }
    }
    [STAThread] static void Main(string[] args){Application.EnableVisualStyles();Application.Run(new Reader(args.Length==1?args[0]:Path.Combine(AppDomain.CurrentDomain.BaseDirectory,@"Data\Reports\USB-Audit.html")));}
}
