# ATL4SVULN — Arquitetura e Análise Crítica

*Escrito sob a ótica de um arquiteto de segurança ofensiva / ASM revisando o
módulo como ele foi construído, não apenas como foi especificado.*

---

## 1. O design em uma página

O ATL4SVULN é um **pipeline de pequenos módulos Bash de responsabilidade
única**, coordenados por um orquestrador (`atl4svuln.sh`). O contrato de
integração são os **dados**, não o controle: cada engine emite **achados
brutos** em JSONL, e a camada de inteligência transforma esse fluxo.

```
intake → engines(emitem bruto) → dedup → classify → correlate → threat-intel
       → test-suggestions → screenshots → distribute(por app) → dashboard/export
```

Decisões-chave:

- **jq como plano de dados.** Os achados são JSON de ponta a ponta. Isso mantém
  as engines "burras" (só emitem) e a inteligência declarativa (transformações
  em jq), o que é muito mais sustentável do que manipular strings em Bash.
- **Escanear uma vez, atribuir por app.** A superfície é escaneada como um todo
  (o Nuclei é muito mais eficiente em lote) e depois os achados são
  *distribuídos* para `apps/<host>/…` pelo host do alvo de cada achado. Isso
  satisfaz o "nunca misturar aplicações" sem N× re-scans.
- **Dois eixos ortogonais.** Severidade e confiança são independentes. É a
  escolha de modelagem mais importante: permite ser alto sobre o *impacto* e
  honesto sobre a *prova*.
- **Staging vs. publicado.** A saída bruta e pesada das ferramentas vive em
  `.staging/<ts>/` e é descartada a menos que se use `--preserve`; só os
  resultados limpos por app são mantidos.

---

## 2. O que o design faz bem

- **A pressão contra falso-positivo é estrutural, não cosmética.** A política de
  não-promoção automática é aplicada em `classify.sh` como uma rede de segurança
  *independente* do que a engine alega, de modo que uma futura engine ruidosa
  não consiga inflar o Confirmed silenciosamente.
- **A deduplicação é baseada em identidade** (`app + target + template +
  title`), excluindo a categoria de propósito, de modo que detecções de várias
  ferramentas de um mesmo problema colapsam em um único achado com proveniência
  mesclada.
- **A priorização é acionável**: severidade + confiança + KEV + peso de
  categoria resulta em um único inteiro `priority` que sobrevive à exportação
  para CSV e alimenta a triagem diretamente.
- **Degradação graciosa**: toda ferramenta externa é opcional; as ausentes
  registram um aviso e são ignoradas. A ferramenta é útil mesmo apenas com
  `jq`+`curl`.
- **A segurança da própria ferramenta** é tratada como requisito de primeira
  classe (execução só por argv, sem `eval`, guardas de caminho, escritas
  atômicas).

---

## 3. Limitações e pontos cegos (lista honesta)

1. **Teto de concorrência do Bash.** As engines rodam sequencialmente. O Nuclei
   paraleliza internamente, mas os loops de secrets/API/GraphQL/cloud são
   seriais e limitados por curl. Em superfícies grandes, é a principal fonte de
   latência. → *Roadmap v1.1: fan-out limitado com `xargs -P` por engine.*
2. **Spawn de jq por linha.** *(resolvido na v1.1.0)* O `nuclei_parse` passou a
   usar uma única extração `jq` por match, em vez de ~8 chamadas por linha —
   bem mais rápido em 10k+ matches.
3. **Vínculo de evidência por host para screenshots.** As capturas são casadas
   a apps por substring de hostname; um alvo em CDN/host compartilhado pode cair
   no bucket errado. → *Roadmap v1.2: manifesto de evidências por achado,
   chaveado por hash do alvo.*
4. **Threat intel.** *(evoluído na v1.1.0)* Além da CISA KEV, agora há **EPSS**
   no score de prioridade. Ainda faltam vetor CVSS e recência de advisories de
   fornecedor. → *Roadmap: ingestão completa de CVSS.*
5. **Sem verificação ativa.** É por design, mas significa que achados Suspected
   permanecem Suspected para sempre sem um humano. Um verificador *seguro* e
   opt-in (ex.: Dalfox para XSS refletido, um canário SSRF limitado) poderia
   promover um subconjunto. → *Roadmap v1.2, atrás de uma flag explícita
   `--verify` e de um gate de escopo.*
6. **Regras de correlação são codificadas à mão.** Poderosas, porém finitas. Uma
   pequena DSL de regras (YAML) deixaria analistas adicionarem regras sem mexer
   no Bash. → *Roadmap v1.2.*
7. **O estado são arquivos, não um banco.** Ótimo para portabilidade e git, mais
   fraco para consultas entre projetos ("todo achado KEV em todos os
   engagements"). → *Roadmap v2.0: índice SQLite opcional construído a partir do
   JSONL.*
8. **O parsing de parâmetros das sugestões de teste é baseado em query de URL.**
   Parâmetros de body/JSON e de caminho (`/users/{id}`) são cobertos apenas
   parcialmente. → *Roadmap v1.1: extração de parâmetros via template de caminho
   + OpenAPI.*

---

## 4. Redução de falso-positivo — como, concretamente

- **Gate de confiança**: as engines precisam conquistar o *Confirmed* com
  evidência objetiva (um documento servido, um schema retornado, um bucket
  listável). Templates de fuzz/DAST do Nuclei são forçados a *Suspected*.
- **Vocabulário de não-promoção**: uma denylist trava as classes clássicas de
  autorização/lógica em Suspected, independentemente do que a engine alegue.
- **Deduplicação**: elimina a queixa de "FP" mais comum — o mesmo problema
  reportado cinco vezes por cinco ferramentas.
- **Correlação como corroboração**: um sinal Suspected mais um sinal
  corroborante e independente é o que *conquista* um achado correlacionado
  Confirmed, em vez da palavra de uma única ferramenta.

Entregue na v1.1.0: um arquivo de **baseline/accepted-risk**
(`.atl4s-baseline`) que suprime achados já triados, para que cada run mostre só
risco *novo* (o delta `new-findings.jsonl` já preparava o terreno).

---

## 5. UX e relatórios

- Logging consistente da suíte (humano + fluxo de eventos JSONL por run).
- O `summary.html` é autocontido, tema escuro, paleta de severidade acessível,
  sem assets externos — abre a partir de uma máquina isolada da rede.
- O symlink `latest/` + o histórico por run tornam "o que mudou?" uma visão de
  primeira classe.

Entregue na v1.1.0: um HTML de arquivo único que embute *todos* os achados (não
só os totais) com filtragem no cliente (`findings.html`). Oportunidade aberta:
um formato de hand-off para o ATL4SREPORT (o JSONL já está pronto para
relatório).

---

## 6. Visão em nível de suíte

O ATL4SVULN deliberadamente consome, nunca re-descobre. Ele assume:

- O ATL4SDNS é dono de hosts/DNS/liveness HTTP.
- O ATL4SAPP é dono de URLs/APIs/JS/tecnologias.
- O ATL4SVULN é dono da inteligência de risco.
- O ATL4SREPORT (futuro) é dono do relatório narrativo/executivo e deve consumir
  `export/findings.json` + os `summary.json` por app diretamente.

O descritor compartilhado `atl4s.project` é o contrato que permite aos módulos
se comporem sem código compartilhado. Manter esse contrato pequeno e estável é a
guarda arquitetural mais importante no longo prazo.
