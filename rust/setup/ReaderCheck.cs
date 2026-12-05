using System;
using System.IO;
using System.Text;
class ReaderCheck{
 static void Main(string[] args){
 string h=File.ReadAllText(args[0]);
 string active=Convert.ToBase64String(Encoding.UTF8.GetBytes("Active/events.jsonl"));
 string name="Archive/test.jsonl",archive=Convert.ToBase64String(Encoding.UTF8.GetBytes(name));
 string tag="<script type=\"application/octet-stream\" class=\"log-source\" data-name=\"";
 h=h.Replace(tag+active,tag+archive+"\">e30K</script>"+tag+active);
 string selected=Reader.SelectArchive(h,name);
 if(selected.Contains(tag+active)||!selected.Contains(tag+archive))throw new Exception("Wrong archive scope");
 try{Reader.SelectArchive(h,"missing");throw new Exception("Missing archive accepted");}catch(IOException){}
 Console.WriteLine("PASS archive isolation and missing archive");
 }
}
