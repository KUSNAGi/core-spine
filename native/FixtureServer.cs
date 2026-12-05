using System;
using System.Collections;
using System.Collections.Generic;
using System.IO;
using System.Text;
using System.Web.Script.Serialization;

// Standalone synthetic MCP fixture. Run the compiled executable directly with
// exactly one trusted, restricted fixture directory argument.
public static class FixtureServer {
    static readonly UTF8Encoding Utf8 = new UTF8Encoding(false, true);
    static readonly JavaScriptSerializer Json = new JavaScriptSerializer { MaxJsonLength = 65536, RecursionLimit = 64 };
    static readonly Stream Input = Console.OpenStandardInput(), Output = Console.OpenStandardOutput();
    static byte[] ReadFrame() {
        using (var b=new MemoryStream()) {
            while (true) {
                int c=Input.ReadByte(); if(c<0) { if(b.Length!=0) throw new InvalidDataException(); return null; }
                if(c==10) { var data=b.ToArray(); if(data.Length>0 && data[data.Length-1]==13) Array.Resize(ref data,data.Length-1); return data; }
                if(b.Length>=65536) throw new InvalidDataException(); b.WriteByte((byte)c);
            }
        }
    }
    static void Send(object value) {
        byte[] bytes=Utf8.GetBytes(Json.Serialize(value)+"\n"); if(bytes.Length>65537) throw new InvalidDataException();
        Output.Write(bytes,0,bytes.Length); Output.Flush();
    }
    static Dictionary<string,object> Obj(object v) { return v as Dictionary<string,object>; }
    static bool Keys(Dictionary<string,object> o,params string[] names) {
        if(o==null || o.Count!=names.Length) return false; foreach(string n in names) if(!o.ContainsKey(n)) return false; return true;
    }
    static object Success(object id,object result) { return new {jsonrpc="2.0",id=id,result=result}; }
    static object Error(object id,int code,string message) { return new {jsonrpc="2.0",id=id,error=new {code=code,message=message}}; }
    static object Content(string text) { return new {content=new object[]{new {type="text",text=text}}}; }
    static int ScalarLength(string text) {
        int count=0; for(int i=0;i<text.Length;i++,count++) if(Char.IsHighSurrogate(text[i])) { if(i+1>=text.Length || !Char.IsLowSurrogate(text[++i])) return -1; } else if(Char.IsLowSurrogate(text[i])) return -1;
        return count;
    }
    public static int Main(string[] args) {
        if(args.Length!=1) return 2; string fixture=args[0]; bool initialized=false;
        try {
            byte[] frame;
            while((frame=ReadFrame())!=null) {
                var req=Obj(Json.DeserializeObject(Utf8.GetString(frame)));
                if(req==null || !req.ContainsKey("jsonrpc") || !(req["jsonrpc"] is string) || (string)req["jsonrpc"]!="2.0" || !req.ContainsKey("method") || !(req["method"] is string)) return 3;
                object id=null; bool hasId=req.TryGetValue("id",out id); string method=(string)req["method"];
                if(hasId && !(id is string) && !(id is int) && !(id is long)) return 3;
                if(!hasId) { if(method!="notifications/initialized") return 3; continue; }
                try {
                    if(method=="initialize") {
                        var p=req.ContainsKey("params") ? Obj(req["params"]) : null;
                        if(initialized || p==null || !p.ContainsKey("protocolVersion") || !(p["protocolVersion"] is string) || (string)p["protocolVersion"]!="2025-11-25") { Send(Error(id,-32602,"Invalid request")); continue; }
                        initialized=true; Send(Success(id,new {protocolVersion="2025-11-25",capabilities=new {tools=new {}},serverInfo=new {name="core-spine-fixture",version="1"}})); continue;
                    }
                    if(!initialized) { Send(Error(id,-32002,"Not initialized")); continue; }
                    if(method=="tools/list") {
                        Send(Success(id,new {tools=new object[]{
                            new {name="read_note",inputSchema=new {type="object",properties=new {path=new {type="string"}},required=new[]{"path"},additionalProperties=false}},
                            new {name="write_receipt",inputSchema=new {type="object",properties=new {path=new {type="string"},text=new {type="string"}},required=new[]{"path","text"},additionalProperties=false}}
                        }})); continue;
                    }
                    if(method!="tools/call") { Send(Error(id,-32601,"Method not found")); continue; }
                    var pcall=req.ContainsKey("params") ? Obj(req["params"]) : null;
                    if(!Keys(pcall,"name","arguments") || !(pcall["name"] is string)) { Send(Error(id,-32602,"Invalid arguments")); continue; }
                    var a=Obj(pcall["arguments"]); string name=(string)pcall["name"];
                    if(name=="read_note" && Keys(a,"path") && (a["path"] as string)=="note.txt") { Send(Success(id,Content(ProtectedStateStore.ReadFixtureNote(fixture)))); continue; }
                    if(name=="write_receipt" && Keys(a,"path","text") && (a["path"] as string)=="receipt.txt" && a["text"] is string) {
                        string text=(string)a["text"]; int count=ScalarLength(text);
                        if(count>=1 && count<=1024) { ProtectedStateStore.WriteFixtureReceipt(fixture,text); Send(Success(id,Content("Receipt saved."))); continue; }
                    }
                    Send(Error(id,-32602,"Invalid arguments"));
                } catch { Send(Error(id,-32603,"Fixture operation failed")); }
            }
            return 0;
        } catch (Exception e) { Console.Error.WriteLine(e.GetType().FullName); return 3; }
    }
}
