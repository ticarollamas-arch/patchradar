import io, os, sys, unittest, zipfile
sys.path.insert(0, os.path.join(os.path.dirname(__file__),".."))
from analyzer import analyze

def mkzip(files):
    buf=io.BytesIO()
    with zipfile.ZipFile(buf,"w") as z:
        for k,v in files.items(): z.writestr(k,v)
    return buf.getvalue()

class T(unittest.TestCase):
    def test_zip_slip_rejected(self):
        r=analyze(mkzip({"../evil.go":"package x","a.go":"package a"}))
        self.assertTrue(any("zip-slip" in x[1] for x in r["meta"]["rejected"]))
    def test_placeholder_not_backlog(self):
        r=analyze(mkzip({"a.go":'package a\nvar PlaceholderToken = "abcdef0123456789" // placeholder\n'}))
        self.assertFalse([f for f in r["findings"] if f["status"]=="BACKLOG" and f["rule"]=="secret.hardcoded"])
    def test_documented_tls_downgraded(self):
        r=analyze(mkzip({"a.go":"package a\n// inspection healthcheck localhost\nvar c = &tls.Config{InsecureSkipVerify: true}\n"}))
        self.assertTrue(all(f["status"]=="NAO ENVIAR" for f in r["findings"]))
    def test_sql_backlog_not_pr_ready(self):
        r=analyze(mkzip({"a.go":'package a\nq := fmt.Sprintf("SELECT * FROM t WHERE id=%s", id)\n'}),
                  "https://github.com/kubernetes/kubernetes")
        self.assertEqual(r["meta"]["scope"],"IN SCOPE")
        self.assertTrue(any(f["status"]=="BACKLOG" for f in r["findings"]))
        self.assertIn("Prontos para PR: 0", r["report_md"])
        self.assertIn("NOT RUN", r["report_md"])
    def test_clean_zero(self):
        r=analyze(mkzip({"a.go":"package a\nfunc Add(a,b int) int { return a+b }\n"}))
        self.assertEqual(r["findings"],[])
        self.assertIn("Nenhum candidato", r["report_md"])
    def test_privileged_yaml(self):
        r=analyze(mkzip({"pod.yaml":"securityContext:\n  privileged: true\n"}))
        self.assertTrue(any(f["rule"]=="k8s.privileged" for f in r["findings"]))
if __name__=="__main__": unittest.main()

class T2(unittest.TestCase):
    def test_prompt_embedded_together(self):
        r=analyze(mkzip({"a.go":"package a\n"}))
        self.assertIn("PatchRadar",r["prompt"]); self.assertIn("UM pacote por vez",r["prompt"])
        self.assertIn("Zero invenção",r["prompt"])
        self.assertTrue(os.path.exists(os.path.join(os.path.dirname(__file__),"..","prompts","prompt-patchradar-pesquisador-k8s.md")))
    def test_package_mode_filters_and_fields(self):
        files={"pkg/a/a.go":'package a\nfunc Query(id string){ q:=fmt.Sprintf("SELECT * FROM t WHERE id=%s",id); _=q }\n',
               "pkg/b/b.go":'package b\nfunc Other(id string){ q:=fmt.Sprintf("SELECT * FROM t WHERE id=%s",id); _=q }\n',
               "pkg/a/caller.go":"package a\nfunc Handler(){ Query(\"1\") }\n"}
        r=analyze(mkzip(files),"https://github.com/kubernetes/kubernetes","pkg/a")
        back=[f for f in r["findings"] if f["status"]=="BACKLOG"]
        self.assertTrue(back and all(f["file"].startswith("pkg/a/") for f in back))
        f=back[0]
        for k in ("call_flow","preconditions","poc_minimo_sugerido","impact","correction_suggested","test_proof","cvss_score","cwe","confidence","effort","missing_context"):
            self.assertIn(k,f)
        self.assertTrue(any("caller.go" in c for c in f["call_flow"]))
        self.assertIn("Descartes explícitos",r["report_md"]); self.assertIn("NOT CHECKED",r["report_md"])
        self.assertGreaterEqual(r["meta"]["discards"]["outside_package"],1)
    def test_cvss_real_score(self):
        from analyzer import cvss31_base_score
        self.assertEqual(cvss31_base_score("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"),9.8)
        self.assertEqual(cvss31_base_score("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:N"),0.0)
    def test_package_missing_clear_error(self):
        with self.assertRaises(ValueError): analyze(mkzip({"a.go":"package a\n"}),"","pkg/naoexiste")
    def test_generated_and_vendor_discards_counted(self):
        r=analyze(mkzip({"x/zz_generated_a.go":"package x\n","vendor/y/y.go":"package y\n","a.go":"package a\n"}))
        self.assertEqual(r["meta"]["discards"]["generated"],1)
        self.assertEqual(r["meta"]["discards"]["external_dependency"],1)
