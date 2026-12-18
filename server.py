#!/usr/bin/env python3
"""PatchRadar web app (stdlib, sem dependências). python3 server.py -> http://localhost:8788"""
import base64, json
from http.server import BaseHTTPRequestHandler, HTTPServer
from analyzer import analyze, SCOPE, embedded_prompt

HTML = """<!doctype html><html lang=pt-BR><head><meta charset=utf-8>
<meta name=viewport content="width=device-width,initial-scale=1"><title>PatchRadar</title>
<style>body{font-family:system-ui;background:#0b0714;color:#eee;max-width:900px;margin:auto;padding:20px}
h1{color:#b388ff}button{background:#7c3aed;color:#fff;border:0;padding:12px 20px;border-radius:8px;font-size:16px}
input{width:100%;padding:10px;margin:8px 0;border-radius:8px}pre{white-space:pre-wrap;background:#17102a;padding:16px;border-radius:8px;overflow:auto}
.warn{background:#2a1a00;padding:12px;border-radius:8px}</style></head><body>
<h1>PatchRadar — CyberHuntLab</h1>
<p>Envie o .zip do repositório. Análise estática determinística, sem executar seu código, sem inventar PoC/patch.</p>
<p class=warn>Regra de ouro: sem PoC reproduzível, achado é backlog — nunca pronto para PR. Sem merge, sem recompensa.</p>
<label>URL do repositório (para escopo)<input id=repo placeholder="https://github.com/kubernetes/kubernetes"></label>
<label>Pacote (UM por vez, ex.: pkg/apis/admission — vazio = ZIP inteiro)<input id=pkg placeholder="pkg/..."></label>
<p><a href="/api/prompt" style="color:#b388ff">Prompt embutido: PatchRadar + pesquisador sênior K8s</a></p>
<input type=file id=f accept=.zip>
<button onclick=go()>Analisar</button> <button onclick=dl()>Baixar relatório .md</button>
<p id=st></p><pre id=out></pre>
<script>let report='';
async function go(){const file=document.getElementById('f').files[0];if(!file){alert('Escolha o ZIP');return}
document.getElementById('st').textContent='Analisando...';
const buf=await file.arrayBuffer();let bin='';const b=new Uint8Array(buf);
for(let i=0;i<b.length;i+=32768)bin+=String.fromCharCode.apply(null,b.subarray(i,i+32768));
const r=await fetch('/api/analyze',{method:'POST',headers:{'Content-Type':'application/json'},
body:JSON.stringify({repo_url:document.getElementById('repo').value,package_path:document.getElementById('pkg').value,data_b64:btoa(bin)})});
const j=await r.json();if(j.error){document.getElementById('out').textContent='Erro: '+j.error;return}
report=j.report_md;document.getElementById('st').textContent=j.meta.stages.join(' → ')+' | Escopo: '+j.meta.scope;
document.getElementById('out').textContent=report}
function dl(){const a=document.createElement('a');a.href=URL.createObjectURL(new Blob([report],{type:'text/markdown'}));a.download='patchradar-relatorio.md';a.click()}
</script></body></html>"""

class H(BaseHTTPRequestHandler):
    def log_message(self,*a): pass
    def send_json(self,obj,code=200):
        body=json.dumps(obj,ensure_ascii=False).encode()
        self.send_response(code);self.send_header("Content-Type","application/json; charset=utf-8")
        self.send_header("Content-Length",str(len(body)));self.end_headers();self.wfile.write(body)
    def do_GET(self):
        if self.path=="/api/scope": return self.send_json(SCOPE)
        if self.path=="/api/health": return self.send_json({"ok":True,"app":"PatchRadar","mode":"package","prompt_file":"prompts/prompt-patchradar-pesquisador-k8s.md"})
        if self.path=="/api/prompt":
            body=embedded_prompt().encode();self.send_response(200)
            self.send_header("Content-Type","text/markdown; charset=utf-8");self.send_header("Content-Length",str(len(body)))
            self.end_headers();self.wfile.write(body);return
        body=HTML.encode();self.send_response(200)
        self.send_header("Content-Type","text/html; charset=utf-8");self.send_header("Content-Length",str(len(body)))
        self.end_headers();self.wfile.write(body)
    def do_POST(self):
        if self.path!="/api/analyze": return self.send_json({"error":"rota não existe"},404)
        try:
            n=int(self.headers.get("Content-Length",0))
            if n>80*1024*1024: return self.send_json({"error":"upload acima do limite"},413)
            payload=json.loads(self.rfile.read(n))
            data=base64.b64decode(payload["data_b64"])
            return self.send_json(analyze(data,payload.get("repo_url",""),payload.get("package_path","")))
        except Exception as e:
            return self.send_json({"error":str(e)},400)

if __name__=="__main__":
    print("PatchRadar em http://localhost:8788")
    HTTPServer(("127.0.0.1",8788),H).serve_forever()
