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
O próximo trabalho NÃO é uma função Modbus nova nem uma página nova.
É concluir a integração da fila e recuperação dos módulos no worker.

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

O PostgreSQL continua gerido pelo Compose em:
~/OT-tool/docker-compose.yml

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

### PostgreSQL

```bash
sudo systemctl start docker
cd ~/OT-tool
sudo docker compose up -d postgres
```

### API — terminal separado

```bash
cd ~/OT-V2
source .venv/bin/activate
python3 -m uvicorn backend.main:app \
  --reload --host 127.0.0.1 --port 8001
```

Documentação:
http://127.0.0.1:8001/docs

### Worker — terminal separado

```bash
cd ~/OT-V2
source .venv/bin/activate
python3 -m backend.worker --continuous
```

### Frontend — terminal separado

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
- Limpeza pendente ainda sem executor automático completo.

### Pacotes

- Timestamp UTC com precisão preservada.
- Source, Destination, tamanho, protocolo.
- Coluna Captura em seleção múltipla.
- Paginação de 50.
- Total de pacotes.
- Ordenação temporal e por protocolo.
- Cursores associados à seleção/ordenação.

### Agregações

- Tabela de origens.
- Tabela de destinos.
- Expansão por transporte/porta com contagens.
- Distribuição percentual de protocolo principal.

### Seleção múltipla

- Uma ou várias capturas.
- Todas as tabelas respeitam a seleção.
- Parâmetros analysis_ids repetidos na URL.
- Sem deduplicação de tráfego.
- Sem correção de relógios.
- Lista atualmente limitada a 100 conteúdos.
- Aplicar seleção recarrega a página.

---

## 6. Modbus implementado

Funções:
1, 2, 3, 4, 5, 6, 15, 16, 22 e 23.

Versões atuais:

```text
EXTRACTOR_VERSION:
ot-v2-summary-modbus-6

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
GET /packets
GET /endpoints/source
GET /endpoints/destination
GET /endpoints/source/ports
GET /endpoints/destination/ports
GET /protocol-distribution

Modbus:
GET /modbus/summary
GET /modbus/operations
GET /modbus/unmatched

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

## 10. Recuperação de módulos — trabalho atual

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

A recuperação de módulos AINDA NÃO está ligada globalmente ao worker.

---

## 11. Último teste executado — aprovado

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

## 12. Próximo passo EXATO

Integrar a fila de módulos no worker.

Antes de alterar, inspecionar a versão atual de:

- backend/worker.py
- backend/module_runner.py
- backend/module_recovery.py
- backend/compute_modbus.py

Principalmente:
- run_modbus_analysis()
- main()
- claim_job()
- ingest()
- ciclo contínuo do worker

### Objetivos

1. Recuperar módulos expirados apenas de tipos conhecidos:
   inicialmente modbus.
2. Procurar módulos queued elegíveis.
3. Executar com from_queue=True.
4. Respeitar versão, atraso e limite do ciclo.
5. Preservar execution_cycle_id.
6. Não executar TShark nem reimportar pacotes para repetir Modbus.
7. Evitar que a chamada imediata atual use o modo manual e crie
   um novo ciclo após a ingestão.
8. Definir uma ordem de processamento que não deixe módulos
   permanentemente à espera sob carga contínua de uploads.
9. Não executar módulos desconhecidos nem versões incompatíveis
   silenciosamente.
10. Testar antes de ativar globalmente.

### Atenção ao estado atual do worker

A última versão conhecida ainda chama run_modbus_analysis()
imediatamente depois da ingestão.

Essa chamada provavelmente continua no modo manual.

Deve ser revista e adaptada para consumir o ciclo queued,
ou substituída por um consumidor de módulos.

NÃO basta acrescentar recuperação sem adaptar a execução:
isso poderia reiniciar ciclos e contornar os limites.

### Testes seguintes

- Fila executa Modbus sem alterar os pacotes.
- Reserva concorrente não executa o mesmo módulo duas vezes.
- Interrupção real durante módulo.
- Lease expira após morte do processo.
- Worker recupera apenas o módulo.
- attempt_count da ingestão permanece igual.
- Quantidades de resumos/detalhes permanecem iguais.
- cycle_attempt_count aumenta.
- execution_cycle_id permanece igual.
- Resultados e completed confirmados atomicamente.
- Limite do ciclo respeitado.
- Versões incompatíveis não executadas.
- Registos antigos não recuperados sem política explícita.

Depois:
- Testar concorrência real e interrupção durante COPY.
- Regressão.
- Documento MD completo.
- Checkpoint Git.

A etapa global de recuperação ainda NÃO está concluída.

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

Análise de referência usada nos testes:
ef2bf6ca-1fd8-4218-bd87-e658d5216597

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
```

018 e 019 já foram aplicadas.

Não voltar a executá-las sem consultar o esquema.

Existem migrações e estruturas mais antigas no protótipo.
O histórico ainda precisa de consolidação.

---

## 16. Comandos úteis

### PostgreSQL

```bash
cd ~/OT-tool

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

- Finalizar integração da recuperação de módulos.
- Concorrência real entre workers.
- Interrupção durante COPY.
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
- Limpezas de ficheiros pendentes automáticas.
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

"Lê CONTEXTO_RETOMA.md e inspeciona o código fornecido.
O último teste aprovado foi validate_module_recovery com contagem
por ciclo. Quero continuar a integração da fila e recuperação
dos módulos no worker, sem repetir a ingestão.
Antes de propor alterações, confirma o comportamento atual
de worker.py, module_runner.py e module_recovery.py."
