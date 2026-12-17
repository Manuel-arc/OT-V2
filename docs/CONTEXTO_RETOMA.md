# OT-V2 — Contexto para retoma do desenvolvimento

## 1. Instruções para a nova conversa

Este documento descreve o estado do projeto no momento da passagem
de contexto.

Antes de propor alterações:

1. Ler este documento.
2. Inspecionar os ficheiros atuais fornecidos no ZIP.
3. Não assumir que o código corresponde integralmente aos exemplos
   antigos da conversa.
4. Confirmar a lógica de transações, bloqueios, tokens e leases antes
   de alterar a recuperação.
5. Continuar por passos pequenos, com validação entre alterações.
6. Não repetir migrações já aplicadas.
7. Não apagar dados, capturas ou volumes para resolver erros.
8. Não marcar etapas como concluídas sem confirmação dos testes.

O utilizador prefere:
- Português de Portugal.
- Backend primeiro, testes e só depois frontend.
- Uma funcionalidade/página de cada vez.
- Instruções claras sobre ficheiro e local de alteração.
- Ficheiros completos quando as alterações forem extensas.
- Atualização do documento MD ao fechar um checkpoint completo.

IMPORTANTE:
A integração da fila e recuperação dos módulos no worker está
implementada e aprovada no âmbito descrito em docs/checkpoint.md.
Ler esse checkpoint antes deste documento; as secções 10–12 abaixo
são históricas. O próximo passo está na secção 12.

---

## 2. Objetivo

Aplicação web para análise passiva de capturas OT/ICS.

Referência funcional inicial:
https://github.com/Manuel-arc/OT-Pcap-Analyzer

Foi revisto código fornecido pelo utilizador do projeto original.
Não assumir acesso ou revisão integral do repositório remoto.

Princípios:
- Dissecção TShark no backend.
- Resultados persistidos.
- Paginação e agregações no servidor.
- Evidências preservadas.
- Sem sondagens ou comandos para equipamentos OT.
- Capturas sintéticas geradas offline com Scapy.

---

## 3. Ambiente e diretórios

Sistema de desenvolvimento:
Linux/Kali, Docker disponível.

Projeto atual:
~/OT-V2

Projeto/protótipo anterior:
~/OT-tool

O PostgreSQL é gerido pelo Compose do próprio projeto:
~/OT-V2/docker-compose.yml

O Compose contém apenas o serviço postgres (MongoDB e Redis foram
removidos por não serem usados). Antes, o PostgreSQL era gerido pelo
Compose de ~/OT-tool; esse diretório não existe na instalação atual.
Um volume novo começa vazio: aplicar as migrações de backend/sql/
por ordem numérica.

Base:
ot_pcap

Utilizador local:
ot_app

Password:
apenas no .env local; não incluída neste pacote.

Arquitetura:
React/MUI → FastAPI → PostgreSQL
                         ↑
                    Worker Python
                         ↓
                       TShark
                         ↓
                      Ingestão
                         ↓
                    Módulo Modbus

Portas:
- API: 8001
- Frontend: 5174
- PostgreSQL local: 5432

MongoDB foi substituído por PostgreSQL.
Celery/Redis não estão integrados na pipeline OT-V2.
A fila atual usa PostgreSQL.

---

## 4. Arranque

### Automático (um só terminal)

```bash
cd ~/OT-V2
./start.sh
```

- Inicia o Docker e o PostgreSQL (pode pedir a palavra-passe sudo),
  espera que a base esteja pronta e, se faltar, corre `npm ci` no
  frontend.
- Arranca a API (8001, --reload), o worker (--continuous) e o
  frontend (5174); registos em logs/api.log, logs/worker.log e
  logs/frontend.log, mostrados também no terminal com prefixo.
- Recusa arrancar se as portas 8001/5174 estiverem ocupadas ou se
  já houver um worker ativo.
- Ctrl+C para a API, o worker e o frontend (SIGINT, como o Ctrl+C
  manual); o PostgreSQL continua ativo. Se um dos três terminar
  sozinho, os outros são parados.
- Não aplica migrações nem cria o .env ou o .venv.

### Manual (terminais separados)

#### PostgreSQL

```bash
sudo systemctl start docker
cd ~/OT-V2
sudo docker compose up -d postgres
```

#### API — terminal separado

```bash
cd ~/OT-V2
source .venv/bin/activate
python3 -m uvicorn backend.main:app \
  --reload --host 127.0.0.1 --port 8001
```

Documentação:
http://127.0.0.1:8001/docs

#### Worker — terminal separado

```bash
cd ~/OT-V2
source .venv/bin/activate
python3 -m backend.worker --continuous
```

#### Frontend — terminal separado

```bash
cd ~/OT-V2/frontend
npm run dev -- --port 5174
```

Reiniciar o worker após alterações no código.
Não deixar workers antigos ativos.

NÃO usar docker compose down -v para parar normalmente.

Durante testes isolados da recuperação, os workers devem estar parados,
porque existem testes que criam registos temporários queued/processing.

---

## 5. Funcionalidades implementadas

### Upload e gestão

- Upload de um ficheiro por pedido.
- Reconhecimento inicial de PCAP/PCAPNG.
- Nome interno UUID.
- Hash SHA256.
- Reutilização de conteúdo já existente.
- Proteção de uploads concorrentes pelo endpoint com advisory lock.
- Pedido de análise e acompanhamento.
- Worker contínuo.
- Eliminação de captura e resultados com confirmação.
- Tarefas persistentes de limpeza de ficheiros.

Limitações:
- Duplicados históricos ainda existem.
- Sem restrição única global do hash.
- Reutilização de análise não considera sempre cobertura/versão.
- Botão “Analisar novamente” foi adiado pelo utilizador.
- Limpezas pendentes repetidas automaticamente pelo worker
  (ver docs/checkpoint.md, secção 13).

### Pacotes

- Timestamp UTC com precisão preservada.
- Source, Destination, tamanho, protocolo.
- Coluna Captura em seleção múltipla.
- Paginação de 50.
- Total de pacotes.
- Ordenação temporal e por protocolo.
- Cursores associados à seleção/ordenação/filtros.
- Filtros (combinados com AND): protocolo (seleção múltipla, OR
  entre valores), tamanho mínimo/máximo, origem e destino (IP,
  rede CIDR ou MAC, detetado automaticamente). Filtros no endereço
  da página; total filtrado "N de M pacotes".
- Estatísticas da seleção (filtrada ou não): intervalo temporal,
  tamanhos (mínimo, mediana, média, máximo, total) e distribuição
  do protocolo principal.

### Agregações

- Tabela de origens.
- Tabela de destinos.
- Expansão por transporte/porta com contagens.
- Distribuição percentual de protocolo principal.

### Dispositivos

- Vista "Dispositivos" no menu (?view=devices), com o seletor de
  capturas; ver docs/checkpoint.md, secção 16.
- Um dispositivo por MAC unicast visto em cabeçalhos Ethernet;
  multicast e broadcast excluídos.
- Fabricante pela lista IEEE local (prefixo mais longo).
- Linha expansível com os IPs e a origem de cada associação
  (ARP / Origem IP).
- Redação neutra: contagens, sem "router" nem "ARP spoofing".
- Análises anteriores à extração ARP: aviso e "Sem dados ARP".

### Comunicações (fase 1, backend)

- Calculadas a pedido a partir de packet_summaries (funciona com as
  análises existentes); a tabela communications continua vazia e
  pode ser removida mais tarde.
- Uma conversa por par não ordenado de IPs (a < b), com pacotes e
  bytes nos dois sentidos; pacotes sem IP (ARP, Profinet DCP…)
  ficam de fora e são contados em packets_without_ip.
- Filtros: endereço (IP ou rede, em qualquer lado), protocolo,
  mínimo de pacotes. Detalhe por portas de cada lado e grafo com
  limite de nós/ligações. Ver docs/checkpoint.md, secção 19.

### Comunicações (fase 2, frontend)

- Página "Comunicações" (view=communications): tabela de conversas
  com ordenação, paginação e filtros (endereço, protocolo, mínimo de
  pacotes) guardados no endereço da página.
- Linha expansível com os fluxos por portas; links "A → B" e
  "B → A" abrem a tabela de pacotes filtrada por origem, destino e
  protocolos filtrados. Ver docs/checkpoint.md, secção 20.

### Comunicações (fase 3, grafo)

- Separador "Grafo" na página Comunicações (display=graph), com os
  mesmos filtros da tabela; Cytoscape.js 3.35.0 (versão fixa),
  carregado só quando o grafo é aberto.
- Nó = IP (tamanho pelos pacotes); ligação = conversa (espessura
  pelos pacotes; seta quando só há tráfego num sentido).
- Clique num IP ou numa ligação: realce e painel de detalhe (fluxos,
  links para pacotes, "Mostrar só as conversas deste IP").
- Limite de IPs escolhido no grafo (50/150/300/500), com aviso
  quando há IPs ou ligações omitidos. Ver docs/checkpoint.md,
  secção 21.

### Seleção múltipla

- Uma ou várias capturas.
- Todas as tabelas respeitam a seleção.
- Parâmetros analysis_ids repetidos na URL.
- Sem deduplicação de tráfego.
- Sem correção de relógios.
- Lista atualmente limitada a 100 conteúdos.
- Aplicar seleção recarrega a página.
- Capturas eliminadas (ou sem análise concluída) são retiradas
  automaticamente da seleção: o seletor recarrega uma vez sem elas e
  mostra um aviso (parâmetro temporário selecao_removida). Só com a
  lista completa (≤100); acima disso mantém-se o aviso anterior.
  Corrigido e confirmado pelo utilizador em 2026-11-30.

---

## 6. Modbus implementado

Funções:
1, 2, 3, 4, 5, 6, 15, 16, 22 e 23.

Versões atuais:

```text
EXTRACTOR_VERSION:
ot-v2-summary-modbus-arp-7
(desde a fase 1 da página Dispositivos; análises anteriores
foram extraídas com ot-v2-summary-modbus-6 e não têm ARP)

MODULE_VERSION e versão exigida pela API:
read-write-functions-1-6-15-16-22-23-v1
```

Página:
- Resumo.
- Operações paginadas e expansíveis.
- Filtros por função, Unit ID e resultado.
- Valores solicitados/devolvidos/ecoados separados.
- Referências aos frames.
- Tempos observados.
- Exceções e investigação.

Resultados:
normal_response
exception_response
no_response_observed
ambiguous

Métodos de correlação:
tshark_request_frame_validated
unique_exception_transaction_match

A alternativa de exceção exige um único pedido candidato compatível.
Não escolher automaticamente o mais próximo no tempo.

Limitações:
- Uma mensagem suportada por frame.
- Múltiplos PDUs e reassemblagem complexa não integralmente cobertos.
- Direção de certas operações dependente da porta TCP 502.
- Cálculo Modbus carrega frames em memória.
- Recálculo gera novos operation_id.
- Nunca correlacionar entre análises/capturas.

Não inferir:
- Escrita = ataque.
- Resposta normal = autorização.
- Eco = alteração física confirmada.

### FC23

Intervalos separados:
read_start_address
read_quantity
write_start_address
write_quantity

Valores:
requested_write_register_values
returned_read_register_values

Em FC23:
start_address = NULL
quantity = NULL
quantity_unit = NULL

Categoria:
read_write

Categorias exclusivas:
- read: FC1–4
- write: FC5/6/15/16/22
- read_write: FC23

supported_requests =
supported_read_requests +
supported_write_requests +
read_write_requests

---

## 7. Endpoints principais

Gestionários:
POST /captures
GET /captures
DELETE /captures/{capture_id}
POST /captures/{capture_id}/analyses
GET /analyses/{analysis_id}

Consultas combinadas:
GET /packets?analysis_ids=…&protocol=…&min_size=…&max_size=…
             &source=…&destination=…
GET /packets/statistics (mesmos parâmetros, sem sort/cursor)
GET /endpoints/source
GET /endpoints/destination
GET /endpoints/source/ports
GET /endpoints/destination/ports
GET /protocol-distribution

Modbus:
GET /modbus/summary
GET /modbus/operations
GET /modbus/unmatched

Dispositivos:
GET /devices?analysis_ids=…&sort=packets|mac|vendor|first_seen|last_seen
GET /devices/ips?analysis_ids=…&mac=…

Comunicações:
GET /communications?analysis_ids=…&sort=packets|bytes|first_seen|
    last_seen|address&address=…&protocol=…&min_packets=…
GET /communications/flows?analysis_ids=…&a=IP&b=IP&protocol=…
GET /communications/graph?analysis_ids=…&address=…&protocol=…
    &min_packets=…&max_nodes=150&max_edges=1000

Seleção múltipla:
analysis_ids=UUID_1&analysis_ids=UUID_2

Captura ID e Analysis ID são diferentes.
Variáveis de shell são locais ao terminal.

---

## 8. Recuperação de ingestão — implementada

Campos em analyses:
run_token
worker_id
attempt_count
heartbeat_at
lease_expires_at
next_attempt_at

Configuração inicial:
ANALYSIS_LEASE_SECONDS=60
ANALYSIS_HEARTBEAT_SECONDS=10
ANALYSIS_MAX_ATTEMPTS=3
ANALYSIS_RETRY_DELAY_SECONDS=5

Ficheiros:
backend/analysis_heartbeat.py
backend/ingestion_recovery.py
backend/worker.py

Validado:
- Token e worker por tentativa.
- Renovação da lease.
- Expiração sem heartbeat.
- Lease expirada não é reativada.
- Publicação protegida por token/estado/lease.
- COPY revertido se a publicação for rejeitada.
- Recuperação com atraso e limite.
- Preservação de trabalhos ativos.
- Troca de posse sequencial.
- Interrupção real do processo antes do TShark.
- Segunda tentativa terminou sem duplicar pacotes.

A recuperação de ingestões está ligada ao worker.

Registos antigos sem lease não são recuperados automaticamente.

Ainda não validado integralmente:
- Concorrência real entre dois workers.
- Interrupção real durante COPY.

---

## 9. Agendamento atómico dos módulos — implementado

Dentro da transação ingest():

1. COPY dos resumos.
2. COPY dos detalhes.
3. UPDATE protegido da análise para completed.
4. INSERT do módulo Modbus queued.
5. Commit conjunto.

Se a ingestão falhar, o agendamento também é revertido.

O agendamento atual cria:
status = queued
attempt_count = 0
execution_cycle_id = UUID novo
cycle_attempt_count = 0
next_attempt_at = clock_timestamp()

ON CONFLICT DO NOTHING.

Isto fecha a janela entre concluir a ingestão e registar o módulo.

---

## 10. Recuperação de módulos — histórico (ver docs/checkpoint.md)

### Esquema

Campos em analysis_modules:
run_token
worker_id
attempt_count
heartbeat_at
lease_expires_at
next_attempt_at
execution_cycle_id
cycle_attempt_count

attempt_count:
total histórico de execuções.

cycle_attempt_count:
tentativas do ciclo atual; usado no limite de recuperação.

execution_cycle_id:
preservado nas repetições automáticas.
Novo numa execução manual.

### Gestor atual

Ficheiro:
backend/module_runner.py

Contrato:
task(connection)

A tarefa deve utilizar a ligação fornecida.
Não deve executar commit/rollback nem fechá-la.

compute_modbus.compute() aceita:
compute(analysis_id, connection=None)

Quando recebe ligação externa, usa nullcontext e não a fecha.

Resultados e completed são confirmados na mesma transação.

run_module() tem os parâmetros adicionais:
from_queue=False
max_cycle_attempts=3

Modo manual:
- Novo ciclo.
- cycle_attempt_count = 1.
- Incrementa attempt_count histórico.

Modo fila:
- Só reserva queued elegível.
- Respeita next_attempt_at.
- Exige versão correspondente.
- Exige execution_cycle_id preenchido.
- Preserva o ciclo.
- Incrementa ambos os contadores.
- Não reserva se ciclo atingiu o limite.
- Retorna False se não obteve reserva.
- Retorna True se concluiu.
- Propaga exceção se falhou.

### Heartbeat

Ficheiro:
backend/module_heartbeat.py

Configuração:
MODULE_LEASE_SECONDS=60
MODULE_HEARTBEAT_SECONDS=10

Ligação independente.
Atualiza analysis_modules, não analyses.

A publicação exige:
- Token correspondente.
- Estado processing.
- Lease válida.

Lease expirada não é reativada.

### Bloqueios

run_module() mantém advisory lock de sessão:
hashtextextended(f"{analysis_id}:{module_name}", 0)

O bloqueio é detido pela mesma ligação da transação de resultados.

A recuperação usa a MESMA chave com
pg_try_advisory_xact_lock.

Não deve recuperar um módulo cujo advisory lock esteja ocupado,
mesmo que a lease tenha expirado.

Não inverter inadvertidamente a ordem destes bloqueios.

### Recuperação

Ficheiro:
backend/module_recovery.py

Função:
recover_expired_modules(...)

Comportamento atual testado:
- Só processing com lease expirada.
- Exige execution_cycle_id não NULL.
- Análise principal tem de estar completed.
- Respeita advisory lock.
- Revalida a linha com FOR UPDATE SKIP LOCKED.
- Usa cycle_attempt_count para o limite.
- Preserva attempt_count histórico.
- Preserva execution_cycle_id e cycle_attempt_count.
- Invalida run_token e worker_id antigos.
- Coloca queued com atraso ou failed no limite.
- Preserva módulos ativos e registos sem lease/ciclo.
- Pode restringir por analysis_ids e module_names.

Atualização: a recuperação de módulos já está ligada globalmente ao
worker (WorkerScheduler + ModuleQueueConsumer). Ver docs/checkpoint.md.

---

## 11. Teste da recuperação de módulos — aprovado (histórico)

Comando:

```bash
python3 -m tools.validate_module_recovery \
  ef2bf6ca-1fd8-4218-bd87-e658d5216597
```

Resultado:

```text
Lease expirada: OK — módulo novamente na fila
Limite de tentativas: OK — failed
Registo sem ciclo: OK — preservado
Lease válida e registo sem lease: OK — preservados
Advisory lock ocupado: OK — módulo preservado
Bloqueio libertado: OK — recuperação permitida
Repetição da recuperação: OK
Ingestão preservada: OK
Análise temporária removida.
Validação da recuperação dos módulos concluída.
```

Foi corrigido um erro SQL:
AND m.execution_cycle_id IS NOT NULL deve estar no WHERE,
antes de FOR UPDATE OF m SKIP LOCKED.

---

## 12. Próximo passo

O plano antigo desta secção (integrar a fila de módulos no worker)
foi concluído; ver docs/checkpoint.md, secções 3 e 7.

A validação de --continuous e de dois workers globais concorrentes
foi aprovada em 2026-11-30; ver docs/checkpoint.md, secção 12.

A limpeza automática dos ficheiros de capturas eliminadas foi
implementada e aprovada em 2026-11-30; ver docs/checkpoint.md,
secção 13.

A eliminação de capturas com módulos em execução (passo 1b) foi
implementada e aprovada em 2026-11-30; ver docs/checkpoint.md,
secção 14.

A fase 1 (backend) da página Dispositivos foi implementada e
aprovada em 2026-12-04 no ramo feature/devices-page; ver
docs/checkpoint.md, secção 15.

A fase 2 (frontend) da página Dispositivos foi implementada e
aprovada pelo utilizador em 2026-12-04; ver docs/checkpoint.md,
secção 16.

Os filtros da tabela de pacotes (backend e frontend) foram
implementados e aprovados em 2026-12-04; ver docs/checkpoint.md,
secção 17. A escolha de colunas visíveis foi retirada do plano
pelo utilizador.

As estatísticas da seleção filtrada foram implementadas em
2026-12-04 e aprovadas em 2026-12-15; ver docs/checkpoint.md,
secção 18.

Comunicações/topologia, decisões aprovadas em 2026-12-15:
cálculo a pedido a partir de packet_summaries; uma linha por par de
IPs com os dois sentidos; tráfego sem IP fora do grafo (contado à
parte); grafo com Cytoscape.js (fase 3). Fase 1 (backend)
implementada em 2026-12-15 e aprovada em 2026-12-17; ver
docs/checkpoint.md, secção 19. Fase 2 (frontend, página
"Comunicações") implementada em 2026-12-17; ver docs/checkpoint.md,
secção 20. Fase 3 (grafo com Cytoscape.js) implementada em
2026-12-17; fases 2 e 3 aprovadas e registadas em commits separados
em 2026-12-17 (sem push nem merge para main); ver
docs/checkpoint.md, secção 21.

Próximo passo: escolha da próxima funcionalidade com o utilizador. Pendente menor no frontend: mensagem própria para
file_cleanup_status = failed na gestão de capturas.

Outros candidatos (secção 17):
- Sobreposição real de dois COPY / ingestões simultâneas.
- Persistir e analisar diagnósticos TShark.
- Reduzir memória do cálculo Modbus.

---

## 13. Testes de recuperação já existentes

```text
tools/validate_analysis_heartbeat.py
tools/validate_analysis_publication.py
tools/validate_ingestion_recovery.py
tools/validate_analysis_takeover.py
tools/run_interruptible_worker.py

tools/validate_module_atomicity.py
tools/validate_module_ownership.py
tools/validate_module_heartbeat.py
tools/validate_module_expired_publication.py
tools/validate_module_recovery.py
tools/validate_module_queue.py
```

Não executar testes temporários queued/expired com workers ativos
sem analisar a interferência da recuperação global.

Análise de referência usada nos testes (instalação atual):
d0962fc8-8ab7-4497-be68-a8dca32df526

Criada a partir de tests/fixtures/modbus_fc23_validation.pcap
(python -m tools.create_modbus_fc23_validation). A referência antiga
ef2bf6ca-1fd8-4218-bd87-e658d5216597 pertencia à instalação anterior.

É uma análise sintética FC23:
- 15 pacotes.
- 3 operações.
- 1 normal.
- 1 exceção.
- 1 ambígua.
- Frame 11 para investigação.

Confirmar a existência do ID antes de usar.
Os IDs são específicos da instalação e podem ter sido eliminados.

Os testes criam análises temporárias e removem-nas no final.
Uma interrupção abrupta do próprio teste pode impedir a limpeza.

---

## 14. Regressão Modbus

```bash
cd ~/OT-V2
source .venv/bin/activate

python3 -m unittest discover \
  -s backend/tests \
  -p 'test_modbus*.py' \
  -v
```

Validadores da API:

```text
tools/validate_modbus_fc2.py
tools/validate_modbus_single_writes.py
tools/validate_modbus_multiple_writes.py
tools/validate_modbus_fc22.py
tools/validate_modbus_fc23.py
```

FC2 tem ID no código.
Os restantes recebem analysis_id como argumento.

Análises antigas podem devolver 409 por versão/campos.
Não alterar versões diretamente na base para contornar isso.

---

## 15. Migrações recentes

```text
012_capture_deletions.sql
013_modbus_read_bits.sql
014_modbus_single_writes.sql
015_modbus_multiple_writes.sql
016_modbus_mask_write.sql
017_modbus_read_write_registers.sql
018_execution_recovery.sql
019_module_execution_cycles.sql
020_capture_cleanup_retries.sql
021_device_mac_indexes.sql
022_packet_filter_indexes.sql
```

018 a 022 já foram aplicadas na instalação atual.

Lista de fabricantes: importada a partir de /usr/share/ieee-data
(pacote ieee-data 20240722) com
python -m tools.import_mac_vendors. Noutro computador: instalar
ieee-data ou descarregar os CSV do IEEE e usar --dir.

Não voltar a executá-las sem consultar o esquema.

Existem migrações e estruturas mais antigas no protótipo.
O histórico ainda precisa de consolidação.

---

## 16. Comandos úteis

### PostgreSQL

```bash
cd ~/OT-V2

sudo docker compose exec postgres \
  psql -U ot_app -d ot_pcap -c '\dt'
```

### Capturas

```bash
curl -sS http://127.0.0.1:8001/captures \
  | python3 -m json.tool
```

### Verificação de sintaxe

```bash
cd ~/OT-V2
source .venv/bin/activate

python3 -m py_compile \
  backend/worker.py \
  backend/module_runner.py \
  backend/module_recovery.py \
  backend/compute_modbus.py
```

### Workers ativos

```bash
pgrep -af 'backend.worker'
```

Confirmar o processo antes de o terminar.

### Git

```bash
git status
git diff --stat
git diff
```

Não incluir .env, passwords, PCAPs reais ou resultados sensíveis.

---

## 17. Pendências gerais

### Robustez/desempenho

- Duas ingestões completas e dois COPY simultâneos.
- Persistir diagnósticos TShark.
- Limites CPU/memória/disco.
- Capturas grandes e medições.
- Reduzir memória do cálculo Modbus.
- Pool PostgreSQL.
- Migrações organizadas.
- Classificação de protocolo principal.
- IDs estáveis das operações.

### Gestão/frontend

- Pesquisa/paginação acima de 100 capturas.
- Reutilização conforme cobertura e versão.
- Recuperar acompanhamento após refresh.
- Consolidar duplicados históricos.
- Carregar páginas React a pedido.
- Otimizar bundle com medições.
- Abrir pacotes de evidência diretamente.

### Outras páginas

- Visão geral.
- Dispositivos.
- Comunicações.
- Segurança.

Existem protótipos anteriores de inventário, ARP, OUI e comunicações,
ainda sem integração completa nas páginas OT-V2.

### Funcionalidades da V1 em falta na V2

Levantamento feito em 2026-11-30 a partir de
~/OT/OT-Pcap-Analyzer (V1, Streamlit, app.py) comparado com os
endpoints e páginas atuais da V2.

#### 1. Carregamento

- Upload de vários ficheiros numa só ação (V2: um por pedido).
- Upload de CSV (V2: só PCAP/PCAPNG). Contorna o TShark e a
  preservação de evidências; provavelmente não adequado à V2.

#### 2. Pacotes e filtros

- Filtros: protocolo (seleção múltipla), intervalo de tamanho,
  origem e destino. Implementados em 2026-12-04.
- Estatísticas da seleção filtrada: intervalo temporal, tamanhos e
  distribuição de protocolos. Implementadas em 2026-12-04.
- Escolha das colunas visíveis: retirada do plano pelo utilizador.

#### 3. Painel de análise

- Distribuição de tamanhos de pacote.
- Protocolos mais frequentes. A V1 identifica protocolos OT por
  porta/EtherType: DNP3, S7comm, BACnet, EtherNet/IP, IEC-104,
  OPC UA e Profinet.
- Estatísticas de acessos HTTP/HTTPS (hosts) e DNS (nomes
  consultados).
- Top-10 de hosts por volume, fluxo temporal e tráfego por IP.
- Tráfego interno/externo: o utilizador indica um IP ou rede
  interna; mostra entrada/saída interna vs externa e os IPs fora do
  filtro.

#### 4. Inventário de dispositivos

- MAC → fabricante (OUI IEEE), com os IPs associados a cada MAC.
  Implementado na página Dispositivos (2026-12-04).
- Estimativa do sistema operativo por TTL e classe de fabricante
  DHCP.
- Indícios de firmware/versões (HTTP, SNMP, Modbus, EtherNet/IP,
  FTP, Telnet, VNC, S7comm, BACnet, SSDP, SNI TLS).
- Correspondência com software conhecido e verificação de fim de
  vida (serviço online endoflife.date).
- Tráfego de fornecedores AV/EDR (DNS e SNI TLS).

#### 5. Segurança

- Alertas com severidade: ARP spoofing, escritas Modbus, comandos
  de controlo S7comm/FINS, acesso remoto, fieldbus sem
  autenticação, varrimento de portas, protocolos em texto claro,
  HTTP sem cifra.
- Credenciais expostas: FTP, Telnet, HTTP Basic Auth.
- Pesquisa de CVE na API NVD para as versões detetadas.
- Deteção de Active Directory: protocolos por IP, dialeto SMB
  (SMBv1 crítico), NTLMv1/NTLMv2, operações LDAP (simple bind).

#### 6. Topologia

- Grafo interativo de comunicações, com mínimo de pacotes, filtro
  por IP/rede e ligações de entrada/saída do nó selecionado.
  Fase 1 (API de conversas, fluxos e grafo) implementada em
  2026-12-15; frontend e grafo a seguir.

#### 7. Mapa (Geoplots)

- Geolocalização de IPs externos (GeoLite2 local) num mapa.
  Pouco útil em capturas OT, normalmente só com endereços privados.

#### 8. Relatórios e exportação — ADIADO

- Relatório PDF completo da análise.
- Exportação PDF por tabela (dispositivos, firmware, AV/EDR,
  alertas, credenciais, CVE, AD, LDAP, operações/exceções Modbus).
- Exportação CSV.

Mantido apenas como registo. O utilizador decidiu não implementar
exportação PDF/CSV por agora; não incluir no planeamento sem nova
indicação.

#### 9. Outros

- Página inicial explicativa sobre ficheiros PCAP.
- Persistência de sessão (desnecessária na V2: resultados na base).

#### Já cobertos pela V2 (com maior profundidade)

Upload e gestão de capturas, vista individual/combinada, tabelas de
origens/destinos, distribuição de protocolos e Modbus (a V1 só tem
contagem de funções, endereços e exceções; a V2 tem correlação,
resultados, valores e frames para investigação).

#### Divergências com os princípios da V2

Não copiar diretamente; redesenhar:

- Alertas de severidade: a V1 classifica escrita Modbus como
  "High" e comandos S7/FINS como alertas. Na V2 não se infere
  ataque a partir de escrita; apresentar como observações neutras.
- Chamadas externas (NVD, endoflife.date) enviam nomes/versões de
  software para serviços externos e quebram a análise passiva e
  offline. Só como opção explícita ou com dados locais.

#### Ordem sugerida

1. Página Dispositivos: MAC → fabricante + ARP (passivo e
   offline). Concluída em 2026-12-04 (fases 1 e 2).
2. Filtros na tabela de pacotes e estatísticas da seleção
   filtrada. Concluídos em 2026-12-04, aprovados em 2026-12-15.
3. Comunicações/topologia (tabela communications existente).
4. Observações de segurança, com redação neutra.
5. Protocolos OT além de Modbus.

### Produção

- Autenticação/autorização.
- Separação por projeto/utilizador.
- Conta PostgreSQL limitada.
- HTTPS/proxy.
- Quotas e limites.
- Backups e recuperação.
- Monitorização.
- Dependências fixadas.
- Licenças revistas.

### Ambiente

Aviso TShark pendente:

```text
Couldn't load plugin 'falco-events.so'
undefined symbol ... libgrpc++ ...
```

As extrações testadas terminaram, mas a incompatibilidade continua
por resolver.

---

## 18. Limite das conclusões

Implementação validada com amostras concretas e fixtures sintéticas.

Não equivale a:
- Suporte integral do protocolo Modbus.
- Cobertura de todos os cenários de rede.
- Benchmark de escala.
- Aprovação de segurança.
- Prontidão para produção.

## Mensagem sugerida para retomar

"Lê docs/checkpoint.md e depois CONTEXTO_RETOMA.md, e inspeciona o
código atual. A fila e recuperação dos módulos já estão integradas
no worker. Quero validar o modo --continuous e dois workers globais
concorrentes com tools/validate_worker_continuous.py e
tools/validate_worker_two_continuous.py. Antes de alterar
transações, bloqueios, tokens, leases ou ciclos, confirma o
comportamento atual do código."
