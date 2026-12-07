# Registro de trabalho - 6 e 7 de dezembro de 2026

## Escopo

Correções da auditoria do Arapuca e preparação para uma futura implantação em outro sensor. Nenhum componente, exporter, plugin ou chamada à API do Azul foi criado.

## Alterações

- Corrigidos registros duplicados de HTTP 404, filtros de silêncio e contagem de heartbeat; adicionados limites para conexões HTTP, taxa por IP e memória do barramento.
- Endurecida a quarentena: removidas senhas dos metadados legados, migrados sidecars e comentários antigos, sincronizadas gravações e drenada a fila no encerramento.
- Corrigidos flush/reopen do log, falhas de captura, identificação de sessões HTTP, junção de reputação VirusTotal e simulação de processos/`/proc` do Telnet.
- Adicionados escopo por sensor aos exports/relatórios, nome canônico por implantação, alertas e painéis para Telnet, documentação da OCI/Sydney e espera da porta Telnet no Ansible.
- Corrigidos redaction de credenciais, endereços IPv6 encapsulados, verificação TLS do downloader, política de escrita do VFS e várias paridades de shell/find solicitadas.
- Ajustados workflow de imagem multi-arquitetura, SBOM e assinatura, validações de CI, Compose por digest, healthcheck, regras do firewall e documentação do schema/deploy.
- Atualizado o mapa público no commit remoto `e122c0c`; os 16 commits locais foram reaplicados sobre ele.
- Corrigidos avisos de GCC otimizado e ajustes de clang-tidy/formatação encontrados nos pipelines de publicação.

## Arquivos e áreas principais

`src/http/`, `src/core/`, `src/capture/`, `src/ssh/`, `src/telnet/`, `include/arapuca/core/`, `tools/`, `deploy/`, `.github/workflows/`, `docs/`, `README.md`, `README.pt-BR.md`, `CHANGELOG.md`, `SECURITY.md` e testes correspondentes.

## Commits

- `8806215`..`ec46de1` - 16 correções de auditoria, após integrar a atualização remota do mapa `e122c0c`: contagem de 404 (`8806215`), senhas da quarentena (`eb7ea48`), filtro de silêncio (`b7f73eb`), limites de filas (`e11c45a`), conexões e redaction HTTP (`14608ac`), drenagem da captura (`7308e34`), processos da câmera (`869c00c`), escopo por sensor (`e4d6ef8`), schema Telnet (`74edbf5`), manifestos assinados (`54d383c`), defaults do BusyBox (`48884ba`), teste de orçamento diário (`74a253a`), migração de sidecars (`fb0afcd`), verificação do manifesto (`c878b3a`), relatório por sensor (`34847b5`) e jobs/failglob do shell (`ec46de1`).
- `3f43669` - correções para warnings do compilador no build otimizado.
- `29a9aec` - ajustes de clang-tidy e formatação para os checks do CI.
- `c502561` - atualização automática do mapa.
- `8895f8e` - correção dos avisos finais de clang-tidy na migração da quarentena, após integrar outra atualização automática do mapa.
- `f827a26` - correções dos avisos restantes de clang-tidy no shell e utilitários de linha de comando.
- `fed595f` - extração do tratamento de sufixos na expansão de chaves do shell para cumprir clang-tidy.
- `5b58ca8` - avisos de clang-tidy em `main.cpp`, applets Telnet e redação de credenciais.
- `a8b2c3a` - avisos em testes do EventBus e da quarentena.
- `0d199be` - correção de const-correctness no teste HTTP de integração.
- `54a933d` - remoção idempotente do override antigo do Compose, que bloqueava o deploy no host.
- `9500d49` - correção do exemplo `dst_port` no plano e instruções para inicializar os backends S3 remotos.
- `27dc28f` - regressões para contagem/publicação de drops da fila de captura.
- `9f03838` - regressão determinística para a decisão de fallback TLS.

## Validação

- 46 testes Python passaram na execução local anterior.
- Build local `RelWithDebInfo` passou após os ajustes de GCC.
- 26 testes focados de IPv6 e EventBus passaram; 12 testes focados de quarentena também passaram.
- 124 testes unitários de shell, interpretação e arquivos passaram; após a última extração, mais 94 testes de shell/interpreter passaram.
- A suíte unitária completa passou no estado atual: 1.324/1.324 localmente (o CI, que inclui os testes de integração, executou 1.368/1.368). Os testes focados de drops da captura, lifecycle e fallback TLS passaram; o alvo de testes de integração compilou.
- `scripts/check_no_exec.sh` passou: 93 fontes verificadas e binário sem primitivas de execução de processos.
- O CTest Release completo foi interrompido porque este sandbox não permite abrir portas de integração SSH (`Operation not permitted`). O CI remoto executa fora dessa restrição.
- O primeiro Container workflow falhou por avisos GCC; a execução seguinte publicou e assinou uma imagem de `3f43669`, mas o CI encontrou formatação e clang-tidy. Esses pontos foram corrigidos em `29a9aec`.
- O CI de `29a9aec` apontou mais três avisos de clang-tidy na migração da quarentena, corrigidos em `8895f8e`.
- O CI completo de `0d199be` passou, incluindo clang-tidy, fuzz, sanitizers, builds x86/ARM, Python, cobertura, Terraform/Ansible e checks estáticos.
- A imagem final passou build multi-arquitetura, Trivy e assinatura/verify Cosign. Digest: `sha256:0d782ed6e3709233eca91d6a5d586a6a9e21c24b970f2d5cc82504b2666483c3`.
- O primeiro deploy parou no `docker compose pull` porque um `docker-compose.override.yml` antigo no host referenciava `ARAPUCA_IMAGE`; o container anterior permaneceu ativo. O playbook agora remove esse override legado (`54a933d`), cuja única outra configuração era `pids_limit` já presente no Compose principal.
- O deploy do playbook corrigido concluiu com `ok=49`, `failed=0`; foi repetido após o commit final `9f03838` e também concluiu com `ok=49`, `failed=0`. Assinatura validada, portas SSH/Telnet/HTTP aguardadas, quarentena `noexec` verificada no host e no container, healthcheck `healthy`, HTTP local `200` e digest em execução igual ao digest publicado.
- Não foram fornecidas credenciais novas. Por isso o playbook pulou configuração do New Relic Infrastructure Agent e usou a base GeoIP DB-IP já suportada pela configuração, sem inventar credenciais.
- CI, CodeQL e Container do commit final `9f03838` passaram; todos os jobs de clang-tidy, fuzz, sanitizers, builds x86/ARM, Python, cobertura e Terraform/Ansible estão verdes.
- Na revalidação, `auditoria-arapuca-2026-12-06.md` não foi encontrado sob `/home/carlos/pot`, `/home/carlos` ou `/tmp`; usei a lista do prompt como referência.

## Pendências

- A configuração do New Relic Infrastructure Agent não foi reaplicada porque nenhuma licença foi fornecida.
- As alterações de Terraform/New Relic foram validadas no CI, mas não houve `terraform apply` de infraestrutura nesta execução.
- A infraestrutura de Sydney não foi criada, conforme pedido. A tenancy precisa ter home region `ap-sydney-1` ou usar VPS.

## Azul

Preparação limitada a filtros por sensor, nome canônico, correção de dados e deploy reproduzível. Nenhum código de integração com o Azul foi implementado.

## Correções da revisão complementar de 7 de dezembro

- O sink agora verifica o intervalo de flush também quando o barramento está ocioso. Um evento pendente não depende de outro evento chegar para ser persistido.
- `flush_if_due()` só sincroniza o arquivo quando há eventos pendentes e o intervalo expirou.
- Um teste de regressão confirma que um único evento aparece no arquivo após o intervalo, sem uma segunda gravação. Os 10 testes do sink passaram.
- O painel continua consultando o sensor enquanto o snapshot está vazio, preserva a ordem dos eventos novos e usa mais campos na chave de deduplicação do feed.
- O refresh também reexibe as seções de feed e técnicas quando a primeira carga veio vazia.
- `renderEmpty()` deixou de acessar os IDs removidos `passwords` e `commands-rank`. O caminho de snapshot vazio agora chega ao início do polling contínuo.
- Os três workflows passam explicitamente o nome configurável do sensor. O workflow do mapa recusa substituir um snapshot populado por um export com zero eventos.
- O relatório semanal inclui classificações de sessões SSH e Telnet.

## Validação da revisão complementar

- O build recompilou após as correções. Uma execução completa do `ctest --preset dev` teve duas falhas intermitentes em testes de paridade/pipe. A repetição isolada do teste de pipe passou e a repetição dos 273 casos de paridade passou integralmente.
- `ctest --preset release` passou com 1.380 testes.
- Os testes Python dos exportadores passaram com 47 testes.
- Formatação, regras de segurança, Terraform, Compose e sintaxe do Ansible passaram na validação local.

## Revisão de 7 de dezembro

Uma revisão dos 29 commits de `e122c0c` a `9f03838` encontrou os pontos abaixo, corrigidos em seguida:

- `e61ed96` - o nome da amostra na quarentena vinha da URL sem redação e podia gravar `usuario:senha`; a redação passou a cobrir `pass`, `pwd`, ids de sessão, assinaturas, fragmentos, URLs aninhadas e várias URLs na mesma linha de comando; arquivos temporários deixados por um crash são removidos ao abrir a quarentena.
- `0bdff2e` - CONNECT, TRACE, métodos desconhecidos e erros do próprio httplib voltaram a gerar evento, sem contar o 404 duas vezes; logins Telnet e HTTP não são mais descartados pelo barramento; a espera do barramento tem limite; respostas 429 e conexões recusadas são contadas no evento de lifecycle; os limites foram para `limits.hpp`.
- `aa4806c` - a parada da captura tem orçamento de 20 s, aborta o download em andamento e o Compose espera 45 s.
- `d7053ab` - as consultas incluem o nome antigo `arapuca`, para o histórico e os alertas não recomeçarem do zero; `[redacted]` saiu das listas de senhas.
- `d8ff317` - pids da câmera não colidem com 409/418 nem passam de 32767; mensagem do `find -exec` igual à do BusyBox; mais faixas IPv6 bloqueadas.
- `1bf108f` - healthcheck real na imagem, permissões por job no workflow, firewall IPv6, checagem de CIDR IPv6, versões fixadas no CI.

Pendente: o fetch repetido após falha de TLS ainda pode ser notado pelo servidor do atacante; o push, o CI e o deploy destes commits dependem de aprovação.
