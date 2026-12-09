# Registro de trabalho - 8 e 9 de dezembro de 2026

## Escopo

Segunda auditoria do Arapuca: correção de todos os itens, sem nada adiado, e terreno preparado para um segundo sensor. Nenhum código de integração com o Azul foi escrito. Os commits estão em `main` local, de `cb509f1` em diante, e ainda não foram enviados ao GitHub.

## Alterações

### Bloco 1 - código do sensor (8 de dezembro)

- Exportações públicas vazias ou parciais são recusadas; o painel mostra estados vazios e falhas de fetch, e o feed tem chaves estáveis.
- A senha da quarentena é declarada pública por convenção, e uma senha privada pode ser configurada.
- O ritmo dos comandos é medido na chegada; um script que espera o prompt decide sozinho.
- Flushes que falham ficam pendentes; eventos de lifecycle nunca são descartados.
- Cada job da captura tem limite; cada amostra tem uma consulta VirusTotal; o sidecar diz de qual sessão veio.
- SSH: limite de conexões por IP, de tamanho de senha e de duração de sessão; Telnet: timeout por inatividade, parada com limite e uma contagem de força bruta.
- Controles C1 e bidirecionais em texto do atacante são escapados.
- HTTP: só caracteres de nome de host na página 404, iscas com limite, uma sessão por conexão, campos reais de login, 405 e 401.
- Configuração: chaves desconhecidas são relatadas, limites zero são recusados, timeouts absurdos são reduzidos.
- MITRE: regras validadas, Telnet com tipos próprios, mais técnicas, e requisições HTTP mapeadas também por query, corpo e user agent.
- Encaminhamentos recusados depois da abertura do canal de sessão agora geram evento.

### Bloco 2 - captura e VirusTotal

- As consultas de hash rodam num worker próprio; o downloader nunca espera por elas.

### Bloco 3 - CI, deploy e web

- Firewall nega tudo desde o primeiro boot; imagem base fixada; imagem sem shell, de uma lista única de pacotes; healthcheck sem shell.
- CI: smoke test da imagem com polling, scan arm64, binário testado anexado às releases, ferramentas travadas.
- Alertas: eventos perdidos, armadilha HTTP parada, disco enchendo e consultas VirusTotal falhando; escopo NRQL compartilhado.
- Site: fontes e código servidos pelo próprio site, sob CSP estrita; o terminal de demonstração segue o host falso do daemon.
- Ferramentas: IPv6 mascarado em /32, nome do sensor em toda saída, consultas de endereço divididas quando o NRQL corta, retries com jitter.
- Documentação: o que um segundo sensor precisa, o ponto de integração do sink, diagramas e schema alinhados com o código.

### Bloco 4 - fidelidade do BusyBox e do Telnet

- O Telnet negocia como o telnetd do BusyBox (ECHO, SGA, NAWS), termina linhas em CR sozinho e descarta o resto de uma linha cortada.
- Escuta em IPv6 também; um peer IPv4 aparece sem o prefixo `::ffff:`.
- `/proc/self` é um link; o loadavg conta os daemons da sessão; `df` mostra o tmpfs montado pela sessão; montagens somente leitura são respeitadas com o erro do kernel.
- `ifconfig` e `ip` guardam o que a sessão mudou; `date -d` lê as formas do BusyBox e root pode acertar o relógio.
- `find` com idades e links, `df -B` com sufixos, formatos longos de data.
- Pids únicos entre sessões Telnet (um `PidLease` compartilhado, limite `kMaxLeasedPids`).
- `which`, `type`, `command -v` e a busca no PATH concordam entre si, no SSH e no dispositivo.
- 16 textos de uso vêm do código-fonte do BusyBox 1.19.4; `--help` sai com status 1.
- 02-P06: uma saída cortada não ganha marcador visível (decisão de Carlos: "No marker"); o evento leva `error_truncated`.
- 02-P18: o `wget` do dispositivo tem tamanho e endereço estáveis por URL (decisão de Carlos: "Stable per URL").

### Bloco 5 - fidelidade do shell SSH

- `[[ =~ ]]` funciona, com `BASH_REMATCH`; expressões regulares com referências de volta, num matcher com backtracking limitado.
- O editor de linha engole sequências de escape inteiras; uma substituição de comando fica num só segmento do transcript.
- Descritores (`<&3`, `3<arquivo`), `noclobber`, `globstar`, globs UTF-8, `PS1`/`PS2` e `/etc/profile`.
- `head`, `tail`, `ls`, `sort`, `uniq` e `grep` com as opções do coreutils.
- `history` numera após o histórico salvo e aceita `-d`, `-w`, `-p` e `-s`.
- Os builtins raros respondem como bash 5.1, dash e ash: `shopt`, `kill -l`, `ulimit`, `jobs`, `wait -n -p`, `disown`, `cd` com CDPATH, `-L` e `-P`, `type -a -f`, `pushd`/`popd`/`dirs`, `help`, `enable`, `caller`, `select` e outros.
- `$!` é o pid em que o comando em segundo plano rodou; o peer real aparece em `who` e em `SSH_CLIENT`, IPv6 incluído.
- Arrays do bash 5.1, indexados e associativos: `declare -a/-A`, atribuição composta, `+=`, fatias, `${!a[@]}`, `unset 'a[i]'`, `read -a`, `mapfile`/`readarray`, `coproc`, `PIPESTATUS` e `BASH_REMATCH` como arrays. Chaves associativas saem na ordem de hash do bash. 47 casos comparados com o bash real.

### Bloco 6 - perguntas

- Política do corpo HTTP: mantida como está (8 KiB com redação e `body_truncated`).
- Identidade do dispositivo de Sydney e página com vários sensores: adiadas por decisão de Carlos, até o sensor atual estar pronto.

### clang-tidy e três pontos menores (9 de dezembro)

- Cerca de 40 avisos antigos do clang-tidy, que o CI ia acusar no push, foram resolvidos dividindo as funções longas, sem mudar o limite de 30 e sem novos `NOLINT`. Dois limites novos foram para `limits.hpp`: `kMaxDirStack` e `kMaxBackgroundJobs`.
- `9a8f6b7` - um login HTTP não espera espaço no barramento cheio: ele roda no worker do servidor HTTP. Continua sem ser descartado por outros eventos e ainda descarta requisições HTTP simples.
- `d654b47` - um download parado no desligamento tem o resultado `cancelled`, não `timeout`. `EVENT_SCHEMA.md` e `DEPLOYMENT.md` listam o valor novo.
- `17ba189` - uma URL codificada com porcento dentro de um parâmetro (`redirect_uri=https%3A%2F%2F...`) também passa pela redação.

## Validação

Gate completo (`scripts/verify.sh`) em `17ba189`, com as correções seguintes em `9808f9c` e `b4d8804`:

- Formatação, regras de segurança e de texto (travessão, endereço público, endereço do sensor): passaram.
- Build Debug: 1.574/1.574 testes. Release: 1.574/1.574. ASan e UBSan: 1.574/1.574. TSan: 1.574/1.574 (nesta máquina o TSan precisa de `setarch -R`).
- Ferramentas Python: ruff, formatação, mypy e pytest passaram.
- Clang: o build falhou por uma captura de lambda sem uso, deixada pela mudança dos arrays; corrigido em `9808f9c`. Depois, 1.574/1.574 testes.
- clang-tidy: o gate parou no primeiro aviso. Com `-k 0`, apareceram mais avisos em testes, corrigidos em `b4d8804`. O build completo do clang-tidy terminou sem nenhum aviso.
- Fuzz: não linka nesta máquina, porque falta o runtime ASan do LLVM 18 (`libclang_rt.asan*`). Não é falha do código; o CI tem o runtime.
- Suíte Debug final em `b4d8804`: 1.575 testes, todos passaram. O teste IPv6 do Telnet é pulado aqui porque esta máquina tem o IPv6 desligado no loopback.
- `scripts/check_no_exec.sh`: passou dentro do gate.

## Itens finais (9 de dezembro)

Quatro achados da auditoria ficaram para o fim e foram resolvidos assim:

- `a0d60d9` - `FUNCNAME` é a pilha de chamadas: a função atual primeiro, depois as que a chamaram; fora de qualquer função aparece declarada sem valor, como no bash. `GROUPS` e `DIRSTACK` ganham valor quando são lidos pelo nome, como no bash. `id` aceita `-u`, `-g`, `-G` e `-n`.
- `4e38e93` - cada sessão SSH tem seus próprios pids de sshd e bash, crescentes entre sessões e com início diferente a cada execução. `ps`, `ps aux`, `$$`, `$PPID`, `kill` e `/proc/loadavg` mostram os mesmos pids. Antes, toda sessão mostrava o bash 41124.
- Textos de uso do BusyBox: os 16 textos que faltavam vêm da versão 1.19.4; os outros 57 continuam com o texto da 1.36, por decisão de Carlos. Na 1.19.4 o texto depende das opções compiladas no binário, e o shell falso lê do texto as opções que cada applet aceita: trocar o texto mudaria o que funciona (por exemplo, `tar -czf`, comum em bots, passaria a falhar) e exigiria editar à mão 17 casos comparados com o BusyBox real.
- Esta máquina não tem o runtime ASan do LLVM 18 (`libclang_rt.asan`), então os alvos de fuzz não linkam aqui. O CI tem o runtime.

Validação depois destes itens: suíte Debug 1.579/1.579, suíte Clang 1.579/1.579 e build completo do clang-tidy sem nenhum aviso. Os sanitizers e o build Release não foram repetidos depois destes três commits; o CI os roda no push.

## Pendências de Carlos

- Fazer o push dos commits e acompanhar o CI.
- `terraform apply` de `deploy/terraform/newrelic` (alertas de disco e VirusTotal, gráfico por sensor; definir `TF_VAR_alert_email`).
- Fixar de novo `arapuca_image_digest` em `site.yml` com a nova imagem assinada.
- Rodar o playbook com os segredos exportados como `NEW_RELIC_LICENSE_KEY` e `MAXMIND_*`, não mais com `-e`.
- `enable_ipv6` da OCI está codificado e validado, mas nunca foi aplicado.
