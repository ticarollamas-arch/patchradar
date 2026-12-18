# PatchRadar — CyberHuntLab

Web app funcional de análise estática para Patch Rewards (Kubernetes/open source).
Não é mockup: sobe servidor, recebe ZIP, analisa e devolve relatório Markdown.

## Rodar (Kali/PC, sem instalar nada — Python 3 puro)
```
unzip PatchRadar.zip && cd PatchRadar
python3 server.py
```
Abra http://localhost:8788 , informe a URL do repositório, o **pacote (UM por vez, ex.: `pkg/apis/admission`)**, escolha o .zip, clique Analisar, baixe o relatório .md.

## O que faz de verdade
- Ingestão segura: zip-slip, symlink, duplicado case-insensitive, zip bomb (razão), limite 50 MB / 20 mil arquivos.
- Inventário: arquivos, linguagens, stacks (go.mod, package.json, Chart.yaml...), superfícies de ataque.
- Detectores determinísticos: TLS InsecureSkipVerify, exec shell/variável, path traversal, SQL Sprintf,
  math/rand, segredo hardcoded, privileged/hostPath/hostNetwork, RBAC wildcard, Chown/Chmod symlink.
- Contexto antes de classificar: placeholder, inspeção/healthcheck documentado, editor/plugin,
  SecureJoin/validação etc. rebaixam para NÃO ENVIAR com motivo (casos reais do Kubernetes).
- Escopo `scope.json` Kubernetes: IN/OUT/UNKNOWN sem inventar.
- Relatório Markdown com arquivo:linha, trecho real, CWE, CVSS proposto, próximos passos humanos.

## Prompts juntos (PatchRadar + pesquisador sênior K8s)
- Embutido no ZIP: `prompts/prompt-patchradar-pesquisador-k8s.md`, servido em `/api/prompt`.
- Motor por pacote: modo pacote, arquivo:linha, trecho, fluxo de chamada (chamadores reais no ZIP
  ou "não encontrado"), pré-condições, PoC mínimo sugerido, impacto, correção mínima sugerida,
  teste que prova, severidade, CVSS 3.1 com score calculado pela fórmula, CWE, confiança, esforço.
- Descartes explícitos com contagem: gerado, vendor/dependência externa, teste, fora do pacote,
  contexto mitigado; "já corrigido no HEAD" = NOT CHECKED sem upstream. Zero invenção.

## Limites honestos (declarados)
- **Verify/PoC: NOT RUN. Patch: NOT GENERATED. Prontos para PR: sempre 0 nesta versão.**
  Código enviado nunca é executado aqui. Sem PoC reproduzível, achado é backlog — regra de ouro.
- Sem Semgrep/Gosec/gitleaks/OSV/LLM reais nesta versão (detectores próprios determinísticos);
  sem Postgres/Redis/fila/OAuth — stack enxuta local de propósito, roda em PC fraco.
- ZIP até 50 MB (prompt pedia 500 MB: declarado, não fingido). Kubernetes inteiro: envie por componente.
- CVSS: score calculado pela fórmula 3.1, mas o vetor é proposto por regra — conferir contra impacto provado.
- Fluxo de chamada é busca de símbolo no ZIP, não grafo completo (sem LSP/tree-sitter nesta versão); alcançabilidade NÃO é confirmada automaticamente. Recompensa só com merge; sem promessa.

## Testes
```
python3 -m unittest discover -s tests -v
```
