#!/usr/bin/env python3
"""PatchRadar core: safe ZIP ingest, inventory, deterministic detectors, triage, report.
Stdlib only. Never executes uploaded code. Never invents PoC/patch: verify=NOT RUN,
so no finding is PR-ready until a human reproduces it (golden rule)."""
import hashlib, io, json, math, os, re, zipfile
from collections import Counter

MAX_ZIP = 50 * 1024 * 1024
MAX_FILES = 20000
MAX_RATIO = 100
IGNORE_DIRS = {"vendor","node_modules","testdata",".git","third_party"}
IGNORE_SUFFIX = ("_test.go",".min.js",".map")
GENERATED = ("zz_generated", ".pb.go")
TEXT_EXT = {".go",".py",".js",".ts",".tsx",".java",".rb",".php",".yaml",".yml",".json",".toml",".tf",".sh",".md",".txt",".mod",".sum"}

SCOPE = {
 "allowed_orgs":["kubernetes"],"allowed_repos":["kubernetes/kubernetes"],
 "denied_paths":["vendor/","third_party/"],
 "denied_categories":["community","container-escape","linux-kernel","external-dependency","etcd","third-party-cloud"],
 "min_severity_to_submit":"medium","max_files_per_patch":10,
 "reward_reference_usd":[100,1000],"requires_merge":True,"dco_signoff":True}

# rule: id, regex, title, cwe, severity, confidence, cvss_vector, mitigation words in context
RULES = [
 ("tls.insecure-skip-verify", r"InsecureSkipVerify\s*:\s*true", "TLS InsecureSkipVerify", "CWE-295","high",55,
  "CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:H/I:H/A:N",
  ["inspection","healthcheck","probe","localhost","127.0.0.1","documented","getclientcertificate"]),
 ("exec.shell", r'exec\.Command(?:Context)?\([^)]*"(?:sh|bash)"\s*,\s*"-c"', "Shell exec (sh -c)", "CWE-78","high",70,
  "CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:H", []),
 ("exec.variable-binary", r"exec\.Command(?:Context)?\(\s*(?:ctx\s*,\s*)?[a-zA-Z_][\w.]*\s*[,)]", "exec.Command binário variável", "CWE-78","medium",40,
  "CVSS:3.1/AV:L/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:H",
  ["editor","plugin","kubeconfig","lookpath","getsubids"]),
 ("path.traversal", r"(?:os\.(?:ReadFile|WriteFile|Open|Create|Remove)|ioutil\.ReadFile)\(", "Acesso a arquivo por caminho (revisar origem)", "CWE-22","medium",35,
  "CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:N/A:N",
  ["securejoin","hasprefix","filepath.clean","validatepath","cachefilename","getpoddir","/proc","cgroup","tmpdir"]),
 ("sql.sprintf", r'(?:Sprintf|fmt\.Sprintf)\([^)]*(?:SELECT|INSERT|UPDATE|DELETE)\b', "SQL montado com Sprintf", "CWE-89","high",75,
  "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:N", []),
 ("crypto.weak-rand", r"\brand\.(?:Intn|Int|Read|Shuffle)\(", "math/rand (revisar se é token/segredo)", "CWE-338","medium",30,
  "CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:H/I:N/A:N",
  ["jitter","backoff","shuffle","randomizer","sample","offset","perm"]),
 ("secret.hardcoded", r'(?i)(?:password|secret|token|api[_-]?key)\s*[:=]\s*"[^"]{8,}"', "Segredo hardcoded (revisar)", "CWE-798","high",50,
  "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:N",
  ["placeholder","example","abcdef","0123456789","redacted","test","fake","dummy"]),
 ("k8s.privileged", r"privileged\s*:\s*true", "Container privileged", "CWE-250","high",65,
  "CVSS:3.1/AV:L/AC:L/PR:L/UI:N/S:C/C:H/I:H/A:H", ["calico","cni","kube-proxy"]),
 ("k8s.hostpath", r"hostPath\s*:", "Volume hostPath", "CWE-552","medium",50,
  "CVSS:3.1/AV:L/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:N", []),
 ("k8s.hostnetwork", r"hostNetwork\s*:\s*true", "hostNetwork true", "CWE-668","medium",55,
  "CVSS:3.1/AV:L/AC:L/PR:L/UI:N/S:U/C:H/I:N/A:N", []),
 ("rbac.wildcard", r'verbs\s*:\s*\[\s*"\*"\s*\]|resources\s*:\s*\[\s*"\*"\s*\]', "RBAC wildcard", "CWE-862","high",60,
  "CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:H", []),
 ("symlink.walk-chown", r"os\.(?:Chown|Chmod)\(", "Chown/Chmod por caminho (revisar symlink/TOCTOU)", "CWE-367","medium",40,
  "CVSS:3.1/AV:L/AC:H/PR:L/UI:N/S:U/C:N/I:H/A:N", ["lchown","o_nofollow","dirfd"]),
]


# Guidance per rule: impact / minimal correction / preconditions / effort.
# These are SUGGESTIONS for a human to prove, never a generated patch.
GUIDANCE = {
 "tls.insecure-skip-verify": ("MITM se credencial trafegar nesta conexão","usar CA do cluster (RootCAs) em vez de InsecureSkipVerify","atacante na rede entre cliente e servidor + credencial enviada","medio"),
 "exec.shell": ("injeção de comando se argumento vier de entrada externa","exec.Command sem shell, argumentos separados e validados","entrada externa alcançando o argumento do sh -c","medio"),
 "exec.variable-binary": ("execução de binário controlado por quem controla a variável","fixar binário/allowlist e validar origem","variável do binário sob controle de atacante, não do admin","medio"),
 "path.traversal": ("leitura/escrita fora do diretório esperado","SecureJoin + checagem de prefixo após Clean","caminho com ../ vindo de entrada externa","baixo"),
 "sql.sprintf": ("SQL injection","query parametrizada (placeholder), nunca Sprintf com input","input externo no trecho interpolado","baixo"),
 "crypto.weak-rand": ("token/segredo previsível se for uso sensível","crypto/rand para token/segredo","valor gerado usado como credencial/token","baixo"),
 "secret.hardcoded": ("credencial vazada no código","remover segredo, rotacionar, ler de Secret/env","segredo real e válido (não placeholder/teste)","baixo"),
 "k8s.privileged": ("escape de container / acesso ao host","remover privileged ou justificar CNI/sistema","pod comum conseguindo usar este manifesto","medio"),
 "k8s.hostpath": ("acesso a arquivos do node","volume projetado/emptyDir ou hostPath restrito e justificado","pod sem privilégio montando caminho sensível do host","medio"),
 "k8s.hostnetwork": ("acesso à rede do node, bypass de NetworkPolicy","remover hostNetwork salvo componente de sistema","pod comum com hostNetwork","baixo"),
 "rbac.wildcard": ("privilégio excessivo, escalação via RBAC","verbs/resources mínimos, sem *","ServiceAccount alcançável por workload comum","medio"),
 "symlink.walk-chown": ("Chown/Chmod seguindo symlink para fora do volume (TOCTOU)","O_NOFOLLOW/dirfd, Lchown, não seguir symlink","atacante escreve symlink no caminho percorrido como root","alto"),
}

def cvss31_base_score(vector):
    """Real CVSS 3.1 base score from vector (official formula)."""
    m=dict(kv.split(":") for kv in vector.replace("CVSS:3.1/","").split("/") if ":" in kv)
    AV={"N":0.85,"A":0.62,"L":0.55,"P":0.2}[m["AV"]]; AC={"L":0.77,"H":0.44}[m["AC"]]
    UI={"N":0.85,"R":0.62}[m["UI"]]
    PR_U={"N":0.85,"L":0.62,"H":0.27}; PR_C={"N":0.85,"L":0.68,"H":0.5}
    PR=(PR_C if m["S"]=="C" else PR_U)[m["PR"]]
    CIA={"N":0,"L":0.22,"H":0.56}
    C,I,A=CIA[m["C"]],CIA[m["I"]],CIA[m["A"]]
    iss=1-((1-C)*(1-I)*(1-A))
    if m["S"]=="U": impact=6.42*iss
    else: impact=7.52*(iss-0.029)-3.25*((iss-0.02)**15) if iss>0 else 0
    exploit=8.22*AV*AC*PR*UI
    if impact<=0: return 0.0
    raw=(impact+exploit) if m["S"]=="U" else 1.08*(impact+exploit)
    return math.ceil(min(raw,10)*10)/10

def enclosing_function(lines, line):
    for i in range(min(line,len(lines))-1,-1,-1):
        m=re.match(r"func\s+(?:\([^)]*\)\s*)?([A-Za-z_]\w*)\s*\(",lines[i])
        if m: return m.group(1), i+1
    return None, None

def find_callers(files, func, own_file, own_line):
    """Real callers in the ZIP by symbol search. Empty = say so, never invent."""
    if not func: return []
    pat=re.compile(r"\b"+re.escape(func)+r"\s*\(")
    out=[]
    for path,content in sorted(files.items()):
        for n,text in enumerate(content.splitlines(),1):
            if path==own_file and n==own_line: continue
            if re.match(r"func\s+(?:\([^)]*\)\s*)?"+re.escape(func)+r"\s*\(",text): continue
            if pat.search(text): out.append(f"{path}:{n}")
            if len(out)>=10: return out
    return out

PROMPT_PATH=os.path.join(os.path.dirname(os.path.abspath(__file__)),"prompts","prompt-patchradar-pesquisador-k8s.md")
def embedded_prompt():
    try:
        with open(PROMPT_PATH,encoding="utf-8") as fh: return fh.read()
    except OSError:
        return "PROMPT NÃO ENCONTRADO no pacote (prompts/prompt-patchradar-pesquisador-k8s.md) — declarado, não inventado."

def scope_status(repo_url):
    u=(repo_url or "").lower()
    if "github.com/kubernetes/" in u: return "IN SCOPE","org kubernetes"
    if u: return "OUT OF SCOPE","repo fora de github.com/kubernetes (scope.json)"
    return "UNKNOWN","repo_url não informado; não inventamos escopo"

def safe_ingest(data: bytes):
    if len(data)>MAX_ZIP: raise ValueError(f"ZIP acima de {MAX_ZIP//1024//1024} MB (limite desta versão)")
    sha=hashlib.sha256(data).hexdigest()
    try: zf=zipfile.ZipFile(io.BytesIO(data))
    except zipfile.BadZipFile: raise ValueError("Arquivo não é ZIP válido")
    infos=zf.infolist()
    if len(infos)>MAX_FILES: raise ValueError(f"Mais de {MAX_FILES} arquivos")
    seen=set(); files={}; rejected=[]
    stats={'generated':0,'external_dependency':0,'test':0,'non_text':0,'discarded_explicit':[]}
    total_comp=sum(i.compress_size for i in infos) or 1
    total_raw=sum(i.file_size for i in infos)
    if total_raw/total_comp>MAX_RATIO and total_raw>10*1024*1024:
        raise ValueError("Razão de descompressão suspeita (possível zip bomb)")
    for i in infos:
        name=i.filename.replace("\\","/")
        if name.endswith("/"): continue
        mode=(i.external_attr>>16)&0o170000
        if mode==0o120000: rejected.append((name,"symlink")); continue
        parts=[p for p in name.split("/") if p not in ("",".")]
        if name.startswith("/") or ".." in parts: rejected.append((name,"zip-slip")); continue
        low=name.lower()
        if low in seen: rejected.append((name,"duplicado case-insensitive")); continue
        seen.add(low)
        if any(p in IGNORE_DIRS for p in parts): stats['external_dependency']+=1; continue
        if any(g in name for g in GENERATED): stats['generated']+=1; continue
        if name.endswith(IGNORE_SUFFIX): stats['test']+=1; continue
        ext=os.path.splitext(name)[1].lower()
        if ext not in TEXT_EXT and os.path.basename(name) not in ("Dockerfile","go.mod"): stats['non_text']+=1; continue
        if i.file_size>2*1024*1024: rejected.append((name,">2MB ignorado")); continue
        try: files[name]=zf.read(i).decode("utf-8","replace")
        except Exception as e: rejected.append((name,str(e)))
    return sha, files, rejected, stats

def inventory(files):
    langs=Counter(os.path.splitext(f)[1] or "(sem ext)" for f in files)
    stacks=[]
    sig={"go.mod":"Go","package.json":"Node","Chart.yaml":"Helm","Dockerfile":"Docker","requirements.txt":"Python","pom.xml":"Java/Maven"}
    for f in files:
        b=os.path.basename(f)
        if b in sig and sig[b] not in stacks: stacks.append(sig[b])
    surfaces=[]
    pats={"HTTP handler":r"HandleFunc|http\.Handler","exec":r"exec\.Command","RBAC":r"ClusterRole|RoleBinding",
          "webhook":r"ValidatingWebhook|MutatingWebhook","deserialização":r"json\.Unmarshal|yaml\.Unmarshal"}
    for label,pat in pats.items():
        n=sum(1 for c in files.values() if re.search(pat,c))
        if n: surfaces.append({"surface":label,"files":n})
    pkgs=sorted({os.path.dirname(f) or "." for f in files if f.endswith(".go")})
    return {"packages":pkgs[:200],"files_indexed":len(files),"languages":dict(langs.most_common(12)),"stacks":stacks,"attack_surfaces":surfaces}

def detect(files, all_files=None):
    all_files=all_files or files
    findings=[]
    for path,content in sorted(files.items()):
        lines=content.splitlines()
        for rid,pat,title,cwe,sev,conf,cvss,mitig in RULES:
            for m in re.finditer(pat,content):
                line=content[:m.start()].count("\n")+1
                ctx="\n".join(lines[max(0,line-4):line+3]).lower()
                hit=[w for w in mitig if w in ctx]
                status="NAO ENVIAR" if hit else "BACKLOG"
                c=conf-(30 if hit else 0)
                snippet=lines[line-1].strip()[:200] if line-1<len(lines) else ""
                fp=hashlib.sha256(f"{rid}|{path}|{line}|{snippet}".encode()).hexdigest()[:16]
                func,func_line=enclosing_function(lines,line)
                callers=find_callers(all_files,func,path,func_line or line)
                impact,correction,precond,effort=GUIDANCE.get(rid,("a provar","a definir com prova","a provar","medio"))
                findings.append({"id":fp,"rule":rid,"title":title,"cwe":cwe,"severity":sev,
                    "confidence":max(c,5),"file":path,"line":line,"snippet":snippet,
                    "function":func or "NÃO IDENTIFICADA (fora de função ou não-Go)",
                    "call_flow":callers or ["não encontrado no ZIP — falta contexto, não inventamos chamador"],
                    "reachability":"NÃO CONFIRMADA automaticamente: ler chamadores e provar entrada externa/fronteira de confiança",
                    "preconditions":precond,"impact":impact,
                    "poc":"NOT RUN","poc_minimo_sugerido":"teste/script local que falha no HEAD demonstrando: "+precond+" (roteiro, não prova)",
                    "correction_suggested":correction,"patch":"NOT GENERATED",
                    "test_proof":"NOT RUN — teste no mesmo pacote que falha antes e passa depois do patch mínimo",
                    "effort":effort,
                    "cvss_vector":cvss,"cvss_score":cvss31_base_score(cvss),
                    "cvss_note":"score calculado pela fórmula CVSS 3.1; vetor proposto por regra, conferir contra impacto provado",
                    "status":status,
                    "missing_context":[] if callers else ["chamadores/origem do dado não encontrados no ZIP"],
                    "reason":("contexto mitigado/documentado: "+", ".join(hit)) if hit else "sem PoC reproduzível: backlog, nunca pronto para PR",
                    "verify":"NOT RUN"})
    # dedupe exact
    uniq={f["id"]:f for f in findings}
    out=sorted(uniq.values(),key=lambda f:(-f["confidence"],f["file"],f["line"]))
    return out

def report_md(meta, inv, findings):
    backlog=[f for f in findings if f["status"]=="BACKLOG"]
    noise=[f for f in findings if f["status"]!="BACKLOG"]
    d=meta.get("discards",{})
    L=[f"# PatchRadar — relatório por pacote (PatchRadar + pesquisador sênior K8s)","","## Resumo honesto",
       f"- ZIP sha256: `{meta['sha256']}`",f"- Escopo: **{meta['scope']}** ({meta['scope_reason']})",
       f"- Modo pacote: `{meta.get('package_path') or '(ZIP inteiro — prefira UM pacote por vez)'}`",
       f"- Arquivos indexados: {inv['files_indexed']} | pacotes Go: {len(inv.get('packages',[]))} | stacks: {', '.join(inv['stacks']) or 'não detectada'}",
       f"- Candidatos backlog: {len(backlog)} | descartados por contexto: {len(noise)}",
       "- **Prontos para PR: 0.** Sem PoC reproduzível (verify NOT RUN, código enviado nunca é executado), nenhum achado vira PR. Regra de ouro.",
       "- Patch: NOT GENERATED. Zero invenção de linha, símbolo, CVE ou comportamento de API.",
       "- Recompensa: sem merge no upstream, sem pagamento. Nenhuma promessa de merge ou valor.","","## Candidatos (backlog — um pacote por vez, ler grafo de chamadas)"]
    if not backlog: L.append("\nNenhum candidato. Os detectores não acharam nada reportável neste pacote/ZIP — não significa que não tem bug.")
    for f in backlog:
        L+=["",f"### {f['title']} — `{f['file']}:{f['line']}`",
            f"- Arquivo:linha: `{f['file']}:{f['line']}` | função: `{f['function']}` | regra {f['rule']}",
            f"- Trecho real: `{f['snippet']}`",
            f"- Fluxo de chamada (chamadores reais no ZIP): {'; '.join(f['call_flow'])}",
            f"- Alcançabilidade: {f['reachability']}",
            f"- Pré-condições a provar: {f['preconditions']}",
            f"- Impacto (se provado): {f['impact']}",
            f"- PoC mínimo: {f['poc']} — sugerido: {f['poc_minimo_sugerido']}",
            f"- Correção mínima sugerida (não é patch): {f['correction_suggested']} | Patch: NOT GENERATED",
            f"- Teste que prova: {f['test_proof']}",
            f"- Classificação: severidade proposta {f['severity']} | CVSS 3.1 {f['cvss_score']} `{f['cvss_vector']}` ({f['cvss_note']}) | {f['cwe']} | confiança {f['confidence']}/100 | esforço {f['effort']}",
            f"- Falta contexto: {'; '.join(f['missing_context']) or 'chamadores encontrados; falta PoC e prova de entrada externa'}",
            "- Status: BACKLOG. Próximo passo humano: provar entrada de atacante, reproduzir local (falha no HEAD, passa com patch), checar duplicidade issue/PR/CVE."]
    L+=["","## Descartes explícitos (não enviar)"]
    for f in noise[:50]:
        L.append(f"- `{f['file']}:{f['line']}` {f['title']} — {f['reason']}")
    L+=[f"- Código gerado ignorado: {d.get('generated',0)} arquivo(s) (zz_generated/.pb.go)",
        f"- Dependência externa/vendor ignorada: {d.get('external_dependency',0)} arquivo(s)",
        f"- Teste/testdata ignorado: {d.get('test',0)} arquivo(s)",
        f"- Fora do pacote selecionado: {d.get('outside_package',0)} arquivo(s)",
        "- Já corrigido no HEAD: NOT CHECKED (sem acesso ao upstream aqui; nunca afirmamos sem checar)",
        "- Estilo/docs/typo: fora das regras, não reportado",
        "","## Se um candidato confirmar (modelo de PR, preencher só com prova real)",
        "- Commit: `<pacote>: <verbo imperativo>` + `git commit -s` (DCO), CLA CNCF se aplicável",
        "- Testes do pacote, gofmt/go vet limpos, um problema por PR, release note",
        "- Patch mínimo idiomático, `git apply --check` verificado — nada disso foi gerado aqui.",
        "","## Prompt embutido","- `prompts/prompt-patchradar-pesquisador-k8s.md` (também em `/api/prompt`): PatchRadar + pesquisador sênior, juntos."]
    return "\n".join(L)+"\n"

def _in_package(path, package_path):
    pkg=package_path.strip().strip("/")
    if not pkg: return True
    return path==pkg or path.startswith(pkg+"/") or ("/"+pkg+"/") in ("/"+path)

def analyze(data: bytes, repo_url="", package_path=""):
    sha,files,rejected,stats=safe_ingest(data)
    scoped={k:v for k,v in files.items() if _in_package(k,package_path)}
    if package_path and not scoped:
        raise ValueError(f"Pacote '{package_path}' sem arquivos indexados neste ZIP. Pacotes Go vistos: "+
                         ", ".join(sorted({os.path.dirname(f) for f in files if f.endswith('.go')})[:20]) or "nenhum")
    inv=inventory(scoped); findings=detect(scoped, all_files=files)
    scope,reason=scope_status(repo_url)
    discards=dict(stats); discards["outside_package"]=len(files)-len(scoped)
    meta={"sha256":sha,"scope":scope,"scope_reason":reason,"rejected":rejected[:50],
          "package_path":package_path or None,"discards":discards,
          "prompt_file":"prompts/prompt-patchradar-pesquisador-k8s.md",
          "stages":["ingest:OK","inventory:OK","detect:OK","triage:OK","verify:NOT RUN","patch:NOT GENERATED","report:OK"]}
    return {"meta":meta,"inventory":inv,"findings":findings,"report_md":report_md(meta,inv,findings),
            "scope_json":SCOPE,"prompt":embedded_prompt()}
