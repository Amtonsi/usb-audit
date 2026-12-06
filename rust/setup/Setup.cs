using System;
using System.Diagnostics;
using System.Collections.Generic;
using System.Management;
using System.Drawing;
using System.IO;
using System.Reflection;
using System.Text;
using System.Text.RegularExpressions;
using System.Security.Principal;
using Microsoft.Win32;
using System.Windows.Forms;
using System.Web.Script.Serialization;

class Setup {
    static void Extract(string name,string folder) {
        using(var src=Assembly.GetExecutingAssembly().GetManifestResourceStream(name))
        using(var dst=new FileStream(Path.Combine(folder,name),FileMode.CreateNew,FileAccess.Write,FileShare.None))
            src.CopyTo(dst);
    }
    static string[] LocalAccounts() {
        var accounts=new SortedSet<string>(StringComparer.CurrentCultureIgnoreCase);
        using(var query=new ManagementObjectSearcher("SELECT Domain,Name FROM Win32_UserAccount WHERE LocalAccount=True AND Disabled=False"))
        using(var results=query.Get()) {
            foreach(ManagementObject item in results) {
                using(item) accounts.Add((string)item["Domain"]+"\\"+(string)item["Name"]);
            }
        }
        return new List<string>(accounts).ToArray();
    }

    static string ChooseAccount(Form owner,string current,string hintText) {
        using(var dialog=new Form {Text="Выбор учётной записи",ClientSize=new Size(490,330),StartPosition=FormStartPosition.CenterParent,MinimizeBox=false,MaximizeBox=false,FormBorderStyle=FormBorderStyle.FixedDialog,Font=owner.Font}) {
            var hint=new Label {Left=16,Top=15,Width=456,Height=30,Text=hintText};
            var list=new ListBox {Left=16,Top=51,Width=456,Height=155};
            var value=new TextBox {Left=16,Top=218,Width=456,Text=current,AccessibleName="Учётная запись для чтения"};
            var status=new Label {Left=16,Top=248,Width=456,Height=30,Text="Загрузка локальных учётных записей…"};
            var ok=new Button {Left=248,Top=286,Width=105,Height=29,Text="Выбрать"};
            var cancel=new Button {Left=365,Top=286,Width=105,Height=29,Text="Отмена",DialogResult=DialogResult.Cancel};
            list.SelectedIndexChanged+=(s,e)=>{if(list.SelectedItem!=null)value.Text=(string)list.SelectedItem;};
            ok.Click+=(s,e)=>{
                string selected=value.Text.Trim();
                if(selected.Length==0){status.Text="Введите или выберите учётную запись Windows.";return;}
                try {
                    new NTAccount(selected).Translate(typeof(SecurityIdentifier));
                    dialog.DialogResult=DialogResult.OK;
                } catch(IdentityNotMappedException) {
                    status.Text="Учётная запись Windows не найдена.";
                }
            };
            list.DoubleClick+=(s,e)=>{if(list.SelectedItem!=null)ok.PerformClick();};
            dialog.Shown+=async (s,e)=>{
                try {
                    string[] accounts=await System.Threading.Tasks.Task.Run(()=>LocalAccounts());
                    if(dialog.IsDisposed)return;
                    list.Items.AddRange(accounts);
                    int index=list.FindStringExact(current);
                    if(index>=0)list.SelectedIndex=index;
                    status.Text="Можно также ввести имя пользователя или группы вручную.";
                } catch(ManagementException) {
                    if(!dialog.IsDisposed)status.Text="Введите имя пользователя или группы вручную.";
                } catch(UnauthorizedAccessException) {
                    if(!dialog.IsDisposed)status.Text="Введите имя пользователя или группы вручную.";
                }
            };
            dialog.AcceptButton=ok;
            dialog.CancelButton=cancel;
            dialog.Controls.AddRange(new Control[]{hint,list,value,status,ok,cancel});
            return dialog.ShowDialog(owner)==DialogResult.OK ? value.Text.Trim() : current;
        }
    }

    static void ShowGuide(Form owner) {
        try {
            string dir=Path.Combine(Path.GetTempPath(),"USB-Audit-Guide-"+Guid.NewGuid().ToString("N"));
            Directory.CreateDirectory(dir);
            Extract("USB-Audit-Guide.html",dir);
            Process.Start(new ProcessStartInfo(Path.Combine(dir,"USB-Audit-Guide.html")){UseShellExecute=true});
        } catch(Exception error) {
            MessageBox.Show(owner,error.Message,"Руководство USB-Audit");
        }
    }

    const string SetupKey=@"HKEY_LOCAL_MACHINE\SOFTWARE\UsbAuditRustSetup";
    static string RegisteredPath(string name) {
        return Registry.GetValue(SetupKey,name,null) as string;
    }

    static string DesktopLink() {
        string folder=Environment.GetFolderPath(Environment.SpecialFolder.DesktopDirectory);
        if (String.IsNullOrEmpty(folder) || !Directory.Exists(folder))
            throw new IOException("Папка рабочего стола недоступна.");
        return Path.Combine(folder,"USB-Audit.lnk");
    }

    static dynamic OpenShortcut(string path) {
        dynamic shell=Activator.CreateInstance(Type.GetTypeFromProgID("WScript.Shell"));
        return shell.CreateShortcut(path);
    }

    static bool IsReaderShortcut(string path,string target) {
        if (!File.Exists(path)) return false;
        dynamic link=OpenShortcut(path);
        return String.Equals((string)link.TargetPath,target,StringComparison.OrdinalIgnoreCase);
    }

    static void CreateDesktopLink(string target,string report) {
        string path=DesktopLink();
        if (File.Exists(path) && !IsReaderShortcut(path,target))
            throw new IOException("На рабочем столе уже есть другой ярлык USB-Audit.");
        dynamic link=OpenShortcut(path);
        link.TargetPath=target;
        link.Arguments=Quote(report);
        link.WorkingDirectory=Path.GetDirectoryName(target);
        link.Description="Просмотр журнала и архивов USB-Audit";
        link.Save();
    }

    static string Quote(string value) {
        if (value.IndexOf('"')>=0) throw new ArgumentException("Недопустимая кавычка в параметре.");
        int trailing=value.Length-value.TrimEnd('\\').Length;
        return "\""+value+new String('\\',trailing)+"\"";
    }

    // Elevated maintenance leaves the interactive user's Desktop shortcut in their own profile.
    static System.Threading.Tasks.Task<bool> RunElevated(bool deleting,string path,string account,string manager,bool windowsAudit) {
        return RunElevatedCommand(deleting ? "--remove-installed" : "--install-service "+Quote(path)+" "+Quote(account)+" "+Quote(manager)+(windowsAudit?" audit-on":" audit-off")+" --show-usb-status");
    }

    static async System.Threading.Tasks.Task<bool> RunElevatedCommand(string arguments) {
        var info=new ProcessStartInfo(Application.ExecutablePath,arguments){UseShellExecute=true,Verb="runas"};
        using(var child=Process.Start(info)) {
            await System.Threading.Tasks.Task.Run(()=>child.WaitForExit());
            return child.ExitCode==0;
        }
    }

    static string ManageService(bool deleting,string path,string account,string manager,string archive=null,bool windowsAudit=false,bool showUsbStatus=false,string maintenance=null) {
        if (!new WindowsPrincipal(WindowsIdentity.GetCurrent()).IsInRole(WindowsBuiltInRole.Administrator))
            throw new InvalidOperationException("Для управления службой требуются права администратора.");
        string dir=Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles),"UsbAudit-Setup-"+Guid.NewGuid().ToString("N"));
        string[] resources={"Manage-Service.ps1","usb-audit.exe","USB-Audit-Reader.exe","USB-Audit-Guide.html","Installed-Releases.json","Uninstall-UsbAudit.ps1"};
        Directory.CreateDirectory(dir);
        try {
            foreach(var name in resources) Extract(name,dir);
            string ps=Path.Combine(Environment.SystemDirectory,@"WindowsPowerShell\v1.0\powershell.exe");
            string command="-NoProfile -NonInteractive -ExecutionPolicy Bypass -File "+Quote(Path.Combine(dir,"Manage-Service.ps1"));
            if(maintenance!=null) {
                command+=" -Action "+maintenance;
            } else if(archive!=null) {
                command+=" -Action DeleteArchive -ArchiveName "+Quote(archive);
            } else if(deleting) {
                command+=" -Action Remove";
            } else {
                command+=" -Action Install -Binary "+Quote(Path.Combine(dir,"usb-audit.exe"))+" -InstallDir "+Quote(path);
                command+=" -ManagerAccount "+Quote(manager);
                if(account.Length>0) command+=" -ReportReader "+Quote(account);
                if(windowsAudit)command+=" -ConfigureWindowsAudit";
                if(showUsbStatus)command+=" -ReportUsbSetupStatus";
            }
            var info=new ProcessStartInfo(ps,command){
                UseShellExecute=false,CreateNoWindow=true,RedirectStandardError=true,RedirectStandardOutput=true,
                StandardErrorEncoding=System.Text.Encoding.GetEncoding(System.Globalization.CultureInfo.CurrentCulture.TextInfo.OEMCodePage)
            };
            using(var child=Process.Start(info)){
                var stdout=child.StandardOutput.ReadToEndAsync();
                string error=child.StandardError.ReadToEnd();
                child.WaitForExit();
                string output=stdout.GetAwaiter().GetResult();
                if(child.ExitCode!=0) throw new InvalidOperationException(error);
                if(showUsbStatus) {
                    const string prefix="USB-AUDIT-SETUP-STATUS:";
                    using(var lines=new StringReader(output)) {
                        for(string line=lines.ReadLine();line!=null;line=lines.ReadLine()){
                            if(!line.StartsWith(prefix,StringComparison.Ordinal))continue;
                            string status=Encoding.UTF8.GetString(Convert.FromBase64String(line.Substring(prefix.Length)));
                            MessageBox.Show(status,"USB-Audit — проверка USB",MessageBoxButtons.OK,MessageBoxIcon.Information);
                            break;
                        }
                    }
                }
                return output;
            }
        } finally {
            foreach(var name in resources) File.Delete(Path.Combine(dir,name));
            Directory.Delete(dir);
        }
    }

    public sealed class Installation {
        public string Family { get; set; }
        public string Version { get; set; }
        public string Path { get; set; }
        public bool Partial { get; set; }

        public override string ToString() {
            string edition=Family=="rust"?"2.x (служба)":"1.x (планировщик)";
            string label=String.IsNullOrEmpty(Version)?edition+", точная версия неизвестна":Version+" · "+edition;
            return label+(Partial?" · незавершённая установка":"")+Environment.NewLine+Path;
        }
    }

    static string DetectInstallations() {
        string output=ManageService(false,"","","",maintenance:"Detect").Trim();
        return Encoding.UTF8.GetString(Convert.FromBase64String(output));
    }

    static bool RemoveInstalled() {
        var entries=new JavaScriptSerializer().Deserialize<Installation[]>(DetectInstallations());
        if(entries.Length==0) {
            MessageBox.Show("Установленные версии USB-Audit не найдены.","USB-Audit");
            return false;
        }
        using(var dialog=new Form {Text="USB-Audit — удаление",ClientSize=new Size(650,246),
            StartPosition=FormStartPosition.CenterScreen,Font=new Font("Segoe UI",10),MaximizeBox=false,MinimizeBox=false}) {
            var list=new ListBox {Left=16,Top=48,Width=615,Height=120,AccessibleName="Установленные версии"};
            foreach(var entry in entries) list.Items.Add(entry.ToString().Replace(Environment.NewLine," · "));
            list.SelectedIndex=0;
            var remove=new Button {Left=360,Top=185,Width=132,Height=32,Text="Удалить",DialogResult=DialogResult.OK};
            var cancel=new Button {Left=505,Top=185,Width=126,Height=32,Text="Отмена",DialogResult=DialogResult.Cancel};
            dialog.Controls.AddRange(new Control[] {new Label {Left=16,Top=12,Width=615,Height=30,
                Text="Выберите установленную версию. Журнал и архивы сохранятся."},list,remove,cancel});
            dialog.CancelButton=cancel;
            if(dialog.ShowDialog()!=DialogResult.OK)return false;
            var selected=entries[list.SelectedIndex];
            switch(selected.Family) {
                case "legacy": ManageService(false,"","","",maintenance:"RemoveLegacy"); break;
                case "rust": ManageService(true,"","",""); break;
                default: throw new InvalidOperationException("Неизвестный тип установки USB-Audit.");
            }
            return true;
        }
    }

    static void ManageArchives() {
        var identity=WindowsIdentity.GetCurrent();
        if(!new WindowsPrincipal(identity).IsInRole(WindowsBuiltInRole.Administrator) ||
           !String.Equals(RegisteredPath("ManagerSid"),identity.User.Value,StringComparison.Ordinal)) {
            throw new InvalidOperationException("Архивы может удалять только администратор, выбранный при установке.");
        }
        string directory=RegisteredPath("DataDir");
        if(String.IsNullOrEmpty(directory))throw new InvalidOperationException("Служба USB-Audit не установлена.");
        string report=ReportFile.Read(Path.Combine(directory,@"Reports\USB-Audit.html"));
        var names=new SortedSet<string>(StringComparer.Ordinal);
        foreach(Match item in Regex.Matches(report,"class=\"log-source\" data-name=\"([^\"]+)\"")) {
            string source=Encoding.UTF8.GetString(Convert.FromBase64String(item.Groups[1].Value));
            if(source.StartsWith("Archive/",StringComparison.Ordinal))names.Add(source.Substring("Archive/".Length));
        }
        using(var dialog=new Form{Text="USB-Audit — удаление архива",ClientSize=new Size(600,290),StartPosition=FormStartPosition.CenterScreen,Font=new Font("Segoe UI",10),MaximizeBox=false,MinimizeBox=false}) {
            var hint=new Label{Left=16,Top=14,Width=565,Height=30,Text=names.Count>0?"Выберите закрытый архив для удаления.":"Закрытых архивов нет."};
            var list=new ListBox{Left=16,Top=50,Width=565,Height=172,AccessibleName="Закрытые архивы"};
            list.Items.AddRange(new List<string>(names).ToArray());
            var delete=new Button{Left=300,Top=241,Width=145,Height=32,Text="Удалить архив",Enabled=false};
            var close=new Button{Left=452,Top=241,Width=130,Height=32,Text="Закрыть",DialogResult=DialogResult.Cancel};
            list.SelectedIndexChanged+=(sender,e)=>delete.Enabled=list.SelectedItem!=null;
            delete.Click+=async (sender,e)=>{
                string name=list.SelectedItem as string;
                if(name==null || MessageBox.Show(dialog,"Удалить архив «"+name+"» и его записи? Восстановление через программу невозможно.","USB-Audit",MessageBoxButtons.YesNo,MessageBoxIcon.Warning,MessageBoxDefaultButton.Button2)!=DialogResult.Yes)return;
                delete.Enabled=close.Enabled=list.Enabled=dialog.ControlBox=false;
                try {
                    await System.Threading.Tasks.Task.Run(()=>ManageService(false,"","","",name));
                    list.Items.Remove(name);
                    hint.Text="Архив удалён. Запись об удалении появится в активном журнале.";
                } catch(Exception error) {
                    MessageBox.Show(dialog,error.Message,"USB-Audit",MessageBoxButtons.OK,MessageBoxIcon.Error);
                } finally {
                    close.Enabled=list.Enabled=dialog.ControlBox=true;
                    delete.Enabled=list.SelectedItem!=null;
                }
            };
            dialog.CancelButton=close;
            dialog.Controls.AddRange(new Control[]{hint,list,delete,close});
            dialog.ShowDialog();
        }
    }

    [STAThread] static int Main(string[] args){
        if(args.Length!=0) {
            try {
                if(args.Length==1 && args[0]=="--remove-service") ManageService(true,"","","");
                else if(args.Length==1 && args[0]=="--remove-legacy") ManageService(false,"","","",maintenance:"RemoveLegacy");
                else if(args.Length==1 && args[0]=="--detect-installations") Console.WriteLine(DetectInstallations());
                else if(args.Length==1 && args[0]=="--remove-installed") {
                    Application.EnableVisualStyles();
                    return RemoveInstalled()?0:2;
                }
                else if(args.Length==1 && args[0]=="--manage-archives") {Application.EnableVisualStyles();ManageArchives();}
                else if((args.Length==5 || (args.Length==6 && args[5]=="--show-usb-status")) &&
                    args[0]=="--install-service" && (args[4]=="audit-on" || args[4]=="audit-off"))
                    ManageService(false,args[1],args[2],args[3],windowsAudit:args[4]=="audit-on",showUsbStatus:args.Length==6);
                else throw new ArgumentException("Неизвестная команда установщика.");
                return 0;
            } catch(Exception error) {
                MessageBox.Show(error.Message,"USB-Audit",MessageBoxButtons.OK,MessageBoxIcon.Error);
                return 1;
            }
        }
        Application.EnableVisualStyles();
        var f=new Form { Text="USB-Audit — установка", ClientSize=new Size(540,474),StartPosition=FormStartPosition.CenterScreen,FormBorderStyle=FormBorderStyle.FixedDialog,MaximizeBox=false };
        f.Font=new Font("Segoe UI",10);
        var title=new Label {Text="USB-Audit для локального АРМ",Left=22,Top=20,Width=490,Height=32,Font=new Font("Segoe UI",16)};
        string currentAccount=WindowsIdentity.GetCurrent().Name;
        var managerLabel=new Label {Text="Администратор установки и удаления",Left=22,Top=73,Width=500};
        var manager=new TextBox {Left=22,Top=102,Width=382,Text=currentAccount};
        var chooseManager=new Button {Left=412,Top=99,Width=100,Height=28,Text="Выбрать…",AccessibleName="Выбрать администратора"};
        chooseManager.Click+=(sender,eventArgs)=>manager.Text=ChooseAccount(f,manager.Text,"Выберите учётную запись администратора Windows.");
        f.Controls.AddRange(new Control[]{managerLabel,manager,chooseManager});
        var label=new Label {Text="Кому разрешить читать HTML-журнал (пользователь или группа)",Left=22,Top=138,Width=500};
        var reader=new TextBox {Left=22,Top=167,Width=382,Text=Environment.UserDomainName+"\\"+Environment.UserName};
        var chooseReader=new Button {Left=412,Top=164,Width=100,Height=28,Text="Выбрать…",AccessibleName="Выбрать читателя"};
        chooseReader.Click+=(sender,eventArgs)=>reader.Text=ChooseAccount(f,reader.Text,"Выберите пользователя или группу для чтения журнала.");
        var state=new Label {Left=22,Top=354,Width=490,Height=52,Text="Для установки и удаления потребуются права администратора Windows."};
        var install=new Button {Left=205,Top=414,Width=145,Height=32,Text="Установить"};
        var remove=new Button {Left=357,Top=414,Width=155,Height=32,Text="Удалить ПО"};
        f.Controls.AddRange(new Control[]{title,label,reader,chooseReader,state,install,remove});
        string programFiles=Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles);
        var location=new TextBox{Left=22,Top=241,Width=395,AccessibleName="Папка установки",Text=Path.Combine(programFiles,"USB-Audit-Rust")};
        var browse=new Button{Left=423,Top=239,Width=90,Text="Обзор…"};
        browse.Click+=(s,e)=>{using(var picker=new FolderBrowserDialog{Description="Папка программы внутри Program Files",SelectedPath=programFiles})if(picker.ShowDialog(f)==DialogResult.OK)location.Text=picker.SelectedPath;};
        var desktop=new CheckBox{Left=22,Top=279,Width=470,Text="Создать ярлык журнала на моём рабочем столе",Checked=true};
        var windowsAudit=new CheckBox{Left=22,Top=309,Width=470,Text="Настроить аудит Windows для USB-Audit",Checked=true};
        f.Controls.AddRange(new Control[]{new Label{Left=22,Top=213,Width=490,Text="Папка установки"},location,browse,desktop,windowsAudit});
        var help=new Button{Left=22,Top=414,Width=157,Height=32,Text="Руководство"};
        help.Click+=(sender,eventArgs)=>ShowGuide(f);
        var archives=new Button{Left=188,Top=414,Width=162,Height=32,Text="Удалить архив…"};
        archives.Click+=async (sender,eventArgs)=>{
            archives.Enabled=install.Enabled=remove.Enabled=false;
            try {await RunElevatedCommand("--manage-archives");}
            catch(System.ComponentModel.Win32Exception error) {
                if(error.NativeErrorCode!=1223)MessageBox.Show(f,error.Message,"USB-Audit");
            } finally {archives.Enabled=install.Enabled=remove.Enabled=true;}
        };
        f.Controls.AddRange(new Control[]{help,archives});
        Action refresh=()=>{
            string installed=RegisteredPath("InstallDir");
            string old=Path.Combine(programFiles,"USB-Audit-Rust");
            bool exists=installed!=null || File.Exists(Path.Combine(old,"usb-audit.exe")) ||
                Microsoft.Win32.Registry.GetValue(@"HKEY_LOCAL_MACHINE\SYSTEM\CurrentControlSet\Services\UsbAuditRust","ImagePath",null)!=null;
            install.Visible=!exists; archives.Visible=exists;
            chooseManager.Enabled=manager.Enabled=chooseReader.Enabled=reader.Enabled=browse.Enabled=desktop.Enabled=windowsAudit.Enabled=location.Enabled=!exists;
            if(exists) {
                location.Text=installed??old;
                string savedManager=RegisteredPath("ManagerSid");
                manager.Text="Не задан в прежней версии";
                if(!String.IsNullOrEmpty(savedManager)) {
                    try {manager.Text=new SecurityIdentifier(savedManager).Translate(typeof(NTAccount)).Value;}
                    catch(IdentityNotMappedException) {manager.Text=savedManager;}
                }
            } else if(!manager.Enabled || manager.Text=="Не задан в прежней версии") {
                manager.Text=currentAccount;
            }
        };
        refresh();
        if(archives.Visible)state.Text="USB-Audit уже установлен. Можно удалить программу и сохранить историю.";
        Action<bool> run=async deleting=>{
            string account=reader.Text.Trim();
            string owner=manager.Text.Trim();
            string destination=location.Text.Trim().TrimEnd('\\');
            if(!deleting && (destination.Length==0 || destination.IndexOfAny(Path.GetInvalidPathChars())>=0 || !Path.IsPathRooted(destination))){
                MessageBox.Show(f,"Укажите полный путь к папке установки.","USB-Audit");
                return;
            }
            if(!deleting && account.Length>0){try{new System.Security.Principal.NTAccount(account).Translate(typeof(System.Security.Principal.SecurityIdentifier));}catch(Exception e){MessageBox.Show(f,e.Message);return;}}
            if(!deleting) {
                try {
                    var selected=new NTAccount(owner).Translate(typeof(SecurityIdentifier));
                    if(selected.Equals(new SecurityIdentifier(WellKnownSidType.BuiltinAdministratorsSid,null)))
                        throw new ArgumentException("Выберите конкретную учётную запись администратора, а не группу.");
                } catch(Exception error) {
                    MessageBox.Show(f,"Укажите учётную запись администратора Windows. "+error.Message,"USB-Audit");
                    return;
                }
            }
            archives.Enabled=install.Enabled=remove.Enabled=browse.Enabled=desktop.Enabled=windowsAudit.Enabled=reader.Enabled=chooseReader.Enabled=manager.Enabled=chooseManager.Enabled=location.Enabled=false;f.ControlBox=false;
            bool serviceChanged=false;
            try {
                string target=Path.Combine(deleting ? (RegisteredPath("InstallDir") ?? destination) : destination,"USB-Audit-Reader.exe");
                string personalLink=null;
                if(deleting) {
                    string folder=Environment.GetFolderPath(Environment.SpecialFolder.DesktopDirectory);
                    if(!String.IsNullOrEmpty(folder)) personalLink=Path.Combine(folder,"USB-Audit.lnk");
                } else if(desktop.Checked) {
                    personalLink=DesktopLink();
                    if(File.Exists(personalLink) && !IsReaderShortcut(personalLink,target))
                        throw new IOException("На рабочем столе уже есть другой ярлык USB-Audit. Переименуйте его или снимите отметку о создании ярлыка.");
                }
                state.Text=deleting?"Удаление программы…":"Установка службы…";
                if(!await RunElevated(deleting,destination,account,owner,windowsAudit.Checked)) {
                    state.Text="Операция не завершена.";
                    return;
                }
                serviceChanged=true;
                if(deleting) {
                    if(personalLink!=null && !File.Exists(target) && IsReaderShortcut(personalLink,target)) File.Delete(personalLink);
                    manager.Text=currentAccount;
                    state.Text="Программа удалена. История сохранена. Можно выбрать папку и установить снова.";
                } else {
                    if(desktop.Checked) {
                        string binary=Path.Combine(RegisteredPath("InstallDir"),"USB-Audit-Reader.exe");
                        string report=Path.Combine(RegisteredPath("DataDir"),@"Reports\USB-Audit.html");
                        CreateDesktopLink(binary,report);
                    }
                    state.Text="Служба установлена. HTML-журнал появится после первого цикла.";
                }
            } catch(Exception error) {
                state.Text=serviceChanged ? (deleting?"Программа удалена. Проверьте ярлык.":"Служба установлена. Ярлык не создан.") : "Операция не завершена.";
                MessageBox.Show(f,error.Message,"USB-Audit");
            } finally {
                archives.Enabled=install.Enabled=remove.Enabled=f.ControlBox=true;
                refresh();
            }
        };
        install.Click+=(s,e)=>run(false);remove.Click+=(s,e)=>run(true);Application.Run(f);
        return 0;
    }
}
