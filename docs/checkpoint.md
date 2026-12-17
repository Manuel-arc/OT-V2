# OT-V2 — Checkpoint da fila e recuperação de módulos

## 1. Estado e fonte de confirmação

**Data da evidência fornecida:** 2026-11-23.

**Estado técnico:** integração da fila e recuperação Modbus no worker implementada e aprovada no âmbito da regressão abaixo.

**Estado do checkpoint Git:** código incluído no commit `08bcced`. Documentos de retoma atualizados posteriormente.

Este documento baseia-se no código exportado, nas alterações entregues nesta conversa e nos outputs de execução fornecidos pelo operador. A regressão foi executada na instalação do operador, não no ambiente isolado do assistente. O fuso horário dos logs de terminal não foi confirmado.

Resultado final fornecido:

```text
Ran 71 tests in 0.014s
OK
REGRESSÃO EXECUTADA SEM ERROS
```

Foram aprovados 71 testes unitários Modbus e 21 validadores, executados sequencialmente. Os validadores comunicaram a limpeza das análises temporárias; o teste global final confirmou filas sem trabalho antes da sua própria limpeza.

Não é uma declaração de prontidão para produção, de ausência de defeitos ou de recuperação em todos os cenários.

## 2. Objetivo concluído neste âmbito

Consumir e recuperar módulos Modbus independentemente de novas ingestões, sem voltar a executar TShark ou a importar pacotes para repetir apenas o módulo.

Não foi acrescentada uma função Modbus nem uma página frontend. Não foi necessária uma nova migração neste conjunto de alterações.

A antiga indicação de que a recuperação de módulos ainda não estava ligada ao worker fica ultrapassada por este checkpoint. Os limites de validação da secção 8 continuam aplicáveis.

## 3. Componentes e fluxo atual

### backend/worker.py

- `run_modbus_analysis()` usa `from_queue=True` e encaminha `MODULE_MAX_ATTEMPTS` ao runner.
- Propaga o resultado booleano do runner e regista/propaga exceções.
- `process_ingestion_job()` trata apenas extração e ingestão; deixou de executar Modbus imediatamente.
- `ingest()` continua a confirmar resumos, detalhes, análise completed e módulo queued na mesma transação.
- `process_module_queue()` delega no consumidor persistente.
- `process_modules_once()` usa uma ligação própria durante a passagem dos módulos.
- `main()` delega no coordenador para tentar as duas filas.
- O UPDATE de falha da ingestão exige token correspondente, estado processing e lease ainda válida. Uma tentativa expirada não pode tornar terminal a análise antes de esta ser recuperada.

### backend/worker_scheduler.py

- `WorkerScheduler` começa pelos módulos e alterna a prioridade nas passagens seguintes.
- Cada passagem chama cada processador no máximo uma vez, sequencialmente.
- Uma exceção normal numa fila não impede que a outra seja tentada nessa passagem.
- `WorkerPassFailed` agrega as falhas depois dessas tentativas e indica se houve progresso.
- KeyboardInterrupt e SystemExit não são intercetados pelo coordenador.
- Não limita a duração de uma tarefa; a alternância não é uma garantia de latência sob qualquer carga.

### backend/worker_module_queue.py

- `ModuleQueueConsumer` recupera apenas o tipo conhecido `modbus`.
- Executa apenas módulos queued com versão compatível, ciclo presente, atraso cumprido e tentativas de ciclo abaixo do limite.
- Seleciona sem adquirir row locks; a reserva continua a pertencer ao runner.
- Conclui no máximo uma execução por passagem, podendo examinar vários candidatos recusados dentro do lote.
- Mantém rotação por UUID na seleção de módulos queued. Não é FIFO.
- Mantém uma instância de `ModuleRecoveryCursor` para a recuperação entre lotes.
- Regista diagnósticos agregados de tipos desconhecidos, versões incompatíveis e outros estados não executáveis.
- Não atualiza automaticamente versões, não cria ciclos para registos antigos e não executa tipos desconhecidos.
- O retorno True significa recuperação de registos ou execução concluída; não implica sempre que um módulo terminou.

A recuperação filtra o nome do módulo, mas não a versão: um Modbus expirado com ciclo pode ser recuperado para queued/failed preservando a versão. A seleção de execução rejeita versões incompatíveis e emite diagnóstico; não faz atualização silenciosa.

### backend/module_recovery.py

- Contém `ModuleRecoveryCursor` e `recover_expired_modules(..., scan_cursor=None)`.
- Com cursor persistente, percorre `(analysis_id, module_name)` por lotes e avança também perante locks ocupados.
- Dá a volta ao conjunto, evitando que os mesmos primeiros candidatos bloqueados ocultem indefinidamente os seguintes numa execução contínua estável.
- O cursor é apenas memória local; muda/reinicia com o âmbito ou processo. Não é token, lease ou reserva.
- Sem cursor, mantém o percurso anterior pelos candidatos de lease mais antiga.
- Preserva a ordem: advisory lock transacional, revalidação com FOR UPDATE SKIP LOCKED e atualização.
- Não altera contadores ou UUIDs de ciclo durante a recuperação.

### backend/module_runner.py e cálculo Modbus

Os contratos foram preservados:

- `task(connection)` não confirma/reverte/fecha a ligação fornecida.
- Advisory lock de sessão na mesma ligação da transação dos resultados.
- Chave partilhada com a recuperação: `hashtextextended(f"{analysis_id}:{module_name}", 0)`.
- Reserva queued atómica e sujeita à versão, ciclo, atraso e limite.
- Publicação sujeita a run_token, processing e lease válida.
- Resultados e completed confirmados em conjunto.
- `compute_modbus.compute(..., connection=...)` usa a ligação externa sem a fechar.

### tools/run_interruptible_worker.py

Passou a chamar `worker.process_ingestion_job()`, não `worker.main()`, para continuar dedicado à ingestão e não consumir primeiro módulos globais.

## 4. Configuração observada

| Variável/versão | Valor confirmado |
|---|---|
| `MODULE_MAX_ATTEMPTS` | `3` |
| `MODULE_RETRY_DELAY_SECONDS` | `5` |
| `MODULE_VERSION` e versão Modbus exigida pela API | `read-write-functions-1-6-15-16-22-23-v1` |
| `EXTRACTOR_VERSION`, segundo o código fornecido | `ot-v2-summary-modbus-6` |

As leases curtas usadas pelos processos filhos dos testes são configuração exclusiva desses processos. Não representam mudança do `.env` ou dos valores normais da instalação.

As migrações 018_execution_recovery.sql e 019_module_execution_cycles.sql já estavam aplicadas. Não voltar a executá-las sem consultar o esquema e o histórico.

## 5. Política de tentativas e falhas

- `attempt_count` é o total histórico das execuções de um módulo.
- `cycle_attempt_count` limita o ciclo atual.
- `execution_cycle_id` mantém-se em repetições automáticas.
- Uma execução manual explícita pelo runner/CLI pode iniciar um novo ciclo; o wrapper do worker deixou de usar esse modo.
- Recuperar uma lease não incrementa tentativas. A nova reserva é que incrementa os contadores.
- Exceção normal com posse e lease válidas marca failed; não há repetição automática de todas as exceções.
- Morte abrupta ou perda de lease pode deixar processing expirado, sujeito à recuperação e ao limite.
- Resultados anteriores podem permanecer na base depois de uma falha. Isso não torna o módulo completed; a API continua a exigir estado e versão adequados.
- Registos sem lease/ciclo não são recuperados sem política explícita.

## 6. Matriz da regressão aprovada

### Unitários

```bash
python3 -m unittest discover -s backend/tests -p 'test_modbus*.py' -v
```

Resultado fornecido: 71 testes, todos aprovados. Isto não representa suporte integral do protocolo nem cobre todas as mensagens/reassemblagens possíveis.

### Validadores

| Comando/módulo | Âmbito demonstrado |
|---|---|
| `tools.validate_worker_cycle` | Coordenação com processadores/IO simulados; alternância e isolamento de falhas. |
| `tools.validate_analysis_heartbeat` | Renovação, expiração e não reativação da lease de ingestão. |
| `tools.validate_analysis_publication` | Publicação protegida e agendamento atómico do ciclo Modbus. |
| `tools.validate_analysis_takeover` | Troca de posse sequencial; token antigo rejeitado e rollback. |
| `tools.validate_ingestion_recovery` | Recuperação limitada, atraso, limite e preservação de registos excluídos. |
| `tools.validate_module_atomicity` | Resultados e conclusão; rollback e preservação do resultado anterior. |
| `tools.validate_module_ownership` | Rejeição de publicação com token substituído. |
| `tools.validate_module_heartbeat` | Renovação, expiração e não reativação da lease do módulo. |
| `tools.validate_module_expired_publication` | Lease expirada rejeita publicação sem alterar resultados anteriores. |
| `tools.validate_module_recovery` | Estados completos, ciclos originais, contadores e advisory locks. |
| `tools.validate_module_queue` | Elegibilidade, versão, atraso, ciclo, limite e ausência de repetição. |
| `tools.validate_worker_module_queue` | Wrapper from_queue=True; retornos, falhas e ingestão preservada. |
| `tools.validate_module_recovery_scan` | Progresso entre lotes apesar de candidatos com advisory locks ocupados. |
| `tools.validate_worker_module_consumer` | Consumo e recuperação restritos; exclusões e preservação dos dados. |
| `tools.validate_worker_modbus_real` | Cálculo FC23 real, recuperação com expiração injetada e limite do ciclo. |
| `tools.validate_ingestion_failure_ownership` | UPDATE real de falha; exceções, posse e expiração controladas. |
| `tools.validate_worker_module_interrupt` | SIGKILL após cálculo real, antes de publicação; rollback e expiração natural. |
| `tools.validate_worker_module_concurrency` | Dois processos disputam um candidato; apenas um executa o cálculo real. |
| `tools.validate_ingestion_concurrency` | Dois processos usam claim_job() real; SKIP LOCKED e reservas distintas. |
| `tools.validate_ingestion_copy_interrupt` | SIGKILL durante cada COPY; rollback, recuperação e nova ingestão real. |
| `tools.validate_worker_global` | main() global real, TShark, recuperação de módulo e consumo posterior. |

Os avisos ou frases de limite impressos por cada validador descrevem esse teste individual. Não anulam resultados demonstrados por outros validadores da mesma regressão. Também não devem ser removidos para aparentar cobertura superior à real.

## 7. Evidência dos principais cenários

### Módulo real FC23

Referência sintética usada: `ef2bf6ca-1fd8-4218-bd87-e658d5216597`.

- 15 pacotes, três operações: uma normal, uma exceção e uma ambígua.
- Frame 11 para investigação.
- Pedidos e respostas nunca correlacionados entre capturas/análises.
- Resultados reais equivalentes à referência, excluindo operation_id regenerados quando o teste compara semântica.

Este UUID é específico da instalação e deve ser confirmado antes de novos testes. Nenhum segredo ou PCAP real deve ser incluído no Git.

### Interrupção real do módulo

- Filho interrompido por SIGKILL após cálculo, antes da publicação/commit.
- Heartbeat e advisory lock observados ativos antes da morte.
- Alterações pendentes não ficaram visíveis; resultados anteriores preservados por rollback.
- Lease expirou naturalmente.
- Recuperação com o mesmo ciclo, novo token, histórico 22 e tentativa de ciclo 2 na fixture.

### Concorrência de reserva

- Módulos: dois processos selecionaram o mesmo candidato antes da disputa; só um executou e o outro devolveu False.
- Ingestão: dois processos ignoraram uma linha bloqueada, disputaram um candidato e reservaram candidatos distintos sem reutilizar tokens.
- As reservas processing não voltaram a ser reservadas.

Isto não equivale a dois workers globais completos nem a dois COPY simultâneos.

### Interrupção real durante COPY

Dois casos independentes, com 4096 linhas TSV sintéticas:

1. COPY dos resumos interrompido.
2. COPY dos detalhes interrompido, após o COPY dos resumos mas antes do commit conjunto.

O PostgreSQL confirmou COPY ativo e linhas processadas. Em ambos os casos:

- Heartbeat ativo antes do SIGKILL.
- Zero resumos, detalhes e módulos confirmados após o rollback.
- Lease expirada naturalmente, sem UPDATE para forçar o prazo.
- Segunda tentativa com novo token, 4096 resumos e 4096 detalhes corretos e sem duplicação.
- Um módulo queued agendado no commit, com ciclo novo e zero execuções.
- Referência preservada e cópia temporária removida.

O TSV substituiu apenas a extração TShark. Não houve execução de módulos nesses casos.

### Ciclo global real

O validador final executou `worker.main()` real, com filas exclusivas:

- A: módulo expirado recuperado sem alterar a ingestão já concluída.
- B: TShark e ingestão reais sobre a captura sintética existente.
- B ficou queued com zero execuções antes do consumo posterior.
- A respeitou next_attempt_at e preservou o UUID do ciclo.
- Módulos A/B terminaram com resultados equivalentes à referência.
- A manteve a tentativa 7 da ingestão; B manteve apenas uma tentativa.
- Referência e hash do ficheiro original preservados.
- Passagem final sem trabalho e duas análises temporárias removidas.

A expiração inicial de A foi injetada por SQL; a morte real foi validada noutro teste.

## 8. Limites e pendências após este checkpoint

Não marcar como aprovados sem novos testes:

- ~~Modo CLI `--continuous`~~ e ~~dois workers globais concorrentes~~: aprovados em 2026-11-30, no âmbito descrito na secção 12. Continuam por testar: soak test/polling prolongado, SIGTERM e paragem com trabalho ativo.
- Duas ingestões completas simultâneas e dois COPY simultâneos.
- Latência/equidade sob carga sustentada, reinícios frequentes e muitas capturas.
- Quedas/reinícios do PostgreSQL, partições de rede ou confirmação de commit ambígua.
- Benchmark de memória, CPU, disco ou capturas grandes.
- Aprovação de segurança ou prontidão para produção.

Pendências conhecidas mantidas:

- TShark continua a emitir diagnóstico no ensaio global. O output agregado não identifica a causa nem demonstra correção do aviso histórico falco-events.so/libgrpc++.
- Persistir e analisar os diagnósticos TShark.
- Limites de recursos, redução de memória do cálculo Modbus e medições de escala.
- ~~Executor automático de limpezas pendentes~~ (implementado, secção 13). ~~Política de eliminação perante módulos em execução~~ (implementada, secção 14).
- Reutilização por cobertura/versão, duplicados históricos e migrações consolidadas.
- Autenticação/autorização, isolamento por projeto/utilizador, permissões mínimas da base, backups, monitorização e quotas.
- Limitações Modbus já documentadas: uma mensagem suportada por frame, reassemblagem complexa parcial, direção de certas operações dependente da porta 502 e operation_id regenerados.

Não inferir ataque a partir de escrita, autorização a partir de resposta normal ou alteração física a partir de eco.

## 9. Operação e testes

Projeto local: `~/OT-V2`. PostgreSQL gerido pelo `docker-compose.yml` do próprio projeto (atualização posterior ao checkpoint; antes era o Compose de `~/OT-tool`).

- Reiniciar o worker depois de alterar código; não manter processos antigos ativos.
- `python3 -m backend.worker` já tenta as duas filas globalmente, mesmo sem `--continuous`.
- Não executar validadores temporários com workers ativos sem analisar interferências.
- Para validadores com `--confirm-exclusive`, parar também a API e não submeter análises por outros processos.
- Manter PostgreSQL ligado. Não usar `docker compose down -v` para parar normalmente.
- Os testes removem apenas os seus próprios dados temporários. Interromper o processo pai do teste pode impedir essa limpeza; não resolver apagando capturas ou volumes.
- O fim da regressão fornece um estado naquele instante; não garante que não apareceram trabalhos ou processos posteriormente.

## 10. Fecho documental e Git

Antes do commit:

1. Acrescentar este documento ao projeto e referenciá-lo nos documentos de estado/retoma.
2. Substituir as indicações antigas de que a recuperação de módulos não estava ligada ao worker por uma referência a este checkpoint e aos seus limites.
3. Inspecionar `git status --short`, `git diff --stat`, `git diff --check` e o diff completo dos ficheiros envolvidos.
4. Rever também os ficheiros novos: não aparecem no `git diff` normal enquanto não forem staged.
5. Selecionar explicitamente código, testes e documentação pertinentes. Não usar `git add .` sem revisão.
6. Não incluir `.env`, credenciais, PCAPs reais, dumps, volumes ou resultados sensíveis.
7. Confirmar o commit e registar o seu hash real; não inventar nem pressupor que foi criado.

Mensagem de commit sugerida, ainda não executada:

```text
Integrate PostgreSQL module queue and recovery into worker
```

## 11. Mensagem de retoma sugerida

> Lê o checkpoint da fila e recuperação de módulos, incluindo a secção 12 (validação de --continuous e dois workers em 2026-11-30). Não tratar ingestões completas simultâneas com sobreposição de COPY, soak test, SIGTERM ou escala como aprovados. Inspeciona o código atual antes de alterar transações, bloqueios, tokens, leases ou ciclos.

## 12. Validação adicional — `--continuous` e dois workers (2026-11-30)

Executada pelo assistente na instalação local do operador, após reinstalação do ambiente.

### Ambiente

- PostgreSQL 17 pelo `docker-compose.yml` do projeto, volume novo `ot-v2_postgres_data`.
- Migrações 001–019 aplicadas por ordem numérica numa base vazia, sem erros.
- `.env` novo com password gerada aleatoriamente (a password antiga do `.env.example` foi substituída por um marcador).
- Python 3.13, `.venv` com `requirements.txt`; TShark do sistema.

### Análise de referência desta instalação

`d0962fc8-8ab7-4497-be68-a8dca32df526` (captura `850160e5-1d99-41c5-a6e7-7f051c22f53f`).

Criada a partir de `tests/fixtures/modbus_fc23_validation.pcap`, gerado por `python -m tools.create_modbus_fc23_validation` (não confundir com `create_modbus_fc23_fixture`, que gera apenas 9 frames e uma operação). Upload pela API, pedido de análise e duas passagens de `python -m backend.worker`: 15 pacotes; 3 operações FC23 (normal, exceção, ambígua); 1 frame não associado.

A referência anterior `ef2bf6ca-…` pertence à instalação antiga e não existe nesta base.

### Resultados

- 71 testes unitários Modbus: OK.
- `python -m tools.validate_worker_continuous <referência> --confirm-exclusive`: OK. Chegada de trabalho em vazio, recuperação só do módulo no mesmo ciclo, falha deliberada (FileNotFoundError) com o worker vivo, backoff de ~5 s medido, SIGINT em vazio com exit 0, 4 análises temporárias removidas.
- `python -m tools.validate_worker_two_continuous <referência> --confirm-exclusive`: OK. Dois processos `--continuous` reais; 8 ingestões e 8 módulos sem repetição, tokens/ciclos distintos, ambos os PIDs participaram nas duas categorias (4+4 cada), 8 análises temporárias removidas.
- Referência e PCAP original preservados em ambos.

### Limites declarados pelos próprios validadores

- Expiração da lease do módulo injetada por SQL; SIGINT apenas em vazio.
- Não é soak test, benchmark, teste de SIGTERM nem de paragem com trabalho ativo.
- Não demonstra sobreposição temporal de dois COPY.
- TShark emitiu diagnósticos (2 e 8 ocorrências); causa não investigada.

## 13. Limpeza automática dos ficheiros de capturas eliminadas (2026-11-30)

### Problema

`DELETE /captures/{id}` confirmava a remoção SQL e uma tarefa em `capture_file_deletions`, e tentava apagar o ficheiro uma única vez. Uma falha deixava a tarefa `pending` para sempre.

### Alterações

- `backend/sql/020_capture_cleanup_retries.sql`: `attempt_count`, `next_attempt_at`, `last_attempt_at`; novo estado final `failed`; índice parcial sobre tarefas pendentes. Aplicada.
- `backend/capture_cleanup.py` (novo, partilhado pela API e pelo worker):
  - `managed_capture_path()` com as mesmas regras (pasta de uploads, sem ligações simbólicas, só ficheiros); lança `UnsafeCapturePath` em vez de `HTTPException`.
  - `attempt_cleanup()`: uma tentativa numa transação (bloqueio, validação, remoção, registo). Idempotente.
  - `sweep_pending()`: tarefas devidas com `FOR UPDATE SKIP LOCKED`, uma transação por tarefa, no máximo uma tentativa por tarefa em cada passagem; `deletion_ids` opcional apenas para validadores.
- Classificação: caminho inseguro ou ficheiro referenciado → `failed` de imediato, ficheiro intacto (revisão manual). `OSError` → nova tentativa com atraso `delay × 2^(n−1)`, máximo 1 h; `failed` ao atingir o limite.
- `backend/main.py`: usa o módulo partilhado; a primeira tentativa conta como tentativa 1; `file_cleanup_status` passa a poder ser `completed`, `pending` ou `failed`. Mensagens 409 inalteradas.
- `backend/worker_scheduler.py`: terceiro processador opcional `cleanup_files`, sempre depois das duas filas principais, com o mesmo isolamento de falhas. Chamadas com dois processadores continuam válidas.
- `backend/worker.py`: `process_cleanup_once()` com ligação própria.
- Configuração (`.env`): `CAPTURE_CLEANUP_MAX_ATTEMPTS=5`, `CAPTURE_CLEANUP_RETRY_DELAY_SECONDS=60`, `CAPTURE_CLEANUP_BATCH_SIZE=10`.

### Testes

- `backend/tests/test_capture_cleanup.py`: 15 testes (atraso, política, caminhos, ordem e isolamento do scheduler).
- `python -m tools.validate_capture_cleanup --confirm-exclusive` (novo), base real: ficheiro existente; ficheiro ausente; pasta só de leitura → pending com prazo futuro e completed após o atraso; limite → failed com ficheiro preservado; caminho fora da pasta e ligação simbólica → failed sem tocar no alvo; ficheiro referenciado → failed; tarefa bloqueada ignorada (SKIP LOCKED); atraso zero sem repetição na mesma passagem; `delete_capture()` real → 202 pending e worker conclui na tentativa 2. Prazos do cenário de limite injetados por SQL.
- `tools/validate_worker_cycle.py` atualizado: o `main()` real passa a abrir uma segunda ligação para a limpeza; o validador substitui `sweep_pending` por um executor fictício e verifica que a limpeza é a última fila, com três casos novos.

### Regressão completa — aprovada

86 testes unitários e 24 validadores, executados sequencialmente com API e workers parados, referência `d0962fc8-8ab7-4497-be68-a8dca32df526`:
os 21 validadores da secção 6, `validate_worker_continuous`, `validate_worker_two_continuous` e `validate_capture_cleanup`.

No fim: base apenas com a captura/análise/módulo de referência, sem tarefas de limpeza, e pasta de capturas apenas com o ficheiro de referência.

### Limites

- Sem interface para listar ou rever tarefas `failed`; a revisão é manual na base.
- A eliminação perante módulos em execução foi tratada na secção 14.
- Não testado: queda do PostgreSQL entre a remoção do ficheiro e o commit (coberto por idempotência, mas não exercitado).

## 14. Eliminação de capturas perante módulos em execução (2026-11-30)

### Problema

`DELETE /captures/{id}` recusava apenas análises queued/processing. Com o módulo Modbus em cálculo, a remoção em cascata apagava a análise e o módulo; a publicação do worker falhava (sem corrupção, por ser atómica), com erro registado e backoff de 5 s. Havia ainda uma corrida menor: um candidato selecionado cuja análise já não existia lançava ValueError.

### Alterações

- `backend/main.py`, `delete_capture()`: depois de bloquear a captura, tenta `pg_try_advisory_xact_lock(hashtextextended(analysis_id::text || ':' || module_name, 0))` para todos os módulos das análises da captura — a mesma chave do advisory lock de sessão do runner e da recuperação.
  - Algum lock ocupado → 409: "Não é possível eliminar uma captura com módulos em execução. Tenta novamente dentro de instantes." Nada é removido.
  - Todos livres → os locks transacionais ficam detidos até ao commit; um runner que tente começar nessa janela não obtém o seu lock e devolve False.
  - Módulos queued não bloqueiam: são removidos em cascata.
  - processing com lock livre (worker morto, lease ainda válida) não bloqueia.
- `backend/module_runner.py`, `run_module()`: com `from_queue=True` e análise inexistente, devolve False em vez de lançar ValueError. O modo manual mantém o erro.

### Testes

- `python -m tools.validate_capture_delete_modules <referência> --confirm-exclusive` (novo), base real com 5 capturas temporárias (cópias da referência com pacotes e detalhes):
  1. Lock detido por outra ligação → 409 sem alterações (captura, análise, módulo, 15 resumos/detalhes, ficheiro, nenhuma tarefa de limpeza); 200 depois de libertar.
  2. Módulo queued → eliminado em cascata.
  3. processing sem lock (worker morto) → eliminação permitida.
  4. Lock transacional detido (como o DELETE) → `run_module(from_queue=True)` real devolve False; módulo não reservado.
  5. Análise eliminada → `run_module(from_queue=True)` devolve False sem exceção; modo manual continua a lançar ValueError.
- Limites: o cenário 1 usa um lock detido por outra ligação em vez de um cálculo real; o cenário 4 simula o lock transacional do DELETE em vez de intercalar o endpoint real com o worker.

### Regressão completa — aprovada

86 testes unitários e 25 validadores (os 24 da secção 13 e `validate_capture_delete_modules`), executados sequencialmente com API e workers parados. Estado final: referência intacta e capturas temporárias removidas.

## 15. Página Dispositivos — fase 1, backend (2026-12-04)

Ramo `feature/devices-page`. Design aprovado com duas decisões: lista de fabricantes local a partir de `/usr/share/ieee-data` (offline; `--dir` para outra pasta) e MACs vistos apenas como destino incluídos, marcados `destination_only`.

### Alterações

- `backend/devices.py` (novo, funções puras): normalização e classificação de MACs (grupo, administração local), leitura validada dos CSV do IEEE (MA-L, MA-M, MA-S, IAB), procura pelo prefixo mais longo (referência dos testes) e conversão dos campos ARP em observações.
- `tools/import_mac_vendors.py` (novo): importa as quatro fontes (`ieee-ma-l`, `ieee-ma-m`, `ieee-ma-s`, `ieee-iab`) com SHA256 do ficheiro. Valida todos os ficheiros antes de escrever; uma única transação; ficheiro igual → inalterada; ficheiro diferente → substitui só essa fonte. Atribuições repetidas no `oui.csv` (`0001C8`, `080030`): mantida a primeira ocorrência, com aviso.
- `backend/worker.py`: campos `arp.opcode`, `arp.src.hw_mac`, `arp.src.proto_ipv4`, `arp.dst.proto_ipv4`; terceira leitura que preenche `arp_observations` na mesma transação dos resumos e detalhes; `EXTRACTOR_VERSION = "ot-v2-summary-modbus-arp-7"`; `analysis_config` passa a ter `arp_observations: true` e `arp_observation_count`.
  - `sender_claim`: o remetente afirma usar o IP. `probe`: remetente 0.0.0.0, sem associação. Opcode diferente de 1/2, hardware não Ethernet ou protocolo não IPv4: ignorados.
  - `ethernet_source_matches`: compara apenas a origem Ethernet com o remetente ARP do mesmo frame; nulo sem cabeçalho Ethernet.
- `backend/sql/021_device_mac_indexes.sql`: índices `(analysis_id, src_mac)` e `(analysis_id, dst_mac)` em `packet_summaries` e índice por `prefix` em `mac_vendor_prefixes` (a chave primária `(source_name, prefix)` não serve a procura). Aplicada.
- `backend/main.py`:
  - `GET /devices?analysis_ids=…&sort=packets|mac|vendor|first_seen|last_seen&limit&offset`: um dispositivo por MAC unicast visto em cabeçalhos Ethernet (multicast e broadcast excluídos). Campos: fabricante e prefixo, `locally_administered`, `destination_only`, primeiro/último, pacotes e bytes enviados/recebidos, `analysis_count`, `ip_count` e até 5 IPs, contagens ARP (`arp_claim_count`, `arp_probe_count`, `arp_ethernet_mismatch_count`, `arp_shared_ip_count`). Inclui `total`, `arp.available` / `arp.analyses_without_arp` e `vendor_sources`.
  - `GET /devices/ips?analysis_ids=…&mac=…`: IPs do MAC com `sources` (`arp`, `ip_source`), pacotes, afirmações ARP, divergências Ethernet e `macs_claiming_ip`. MAC inválido → 422; não observado → 404.
  - Redação neutra: contagens, sem "router" nem "ARP spoofing".
  - Um frame com origem Ethernet diferente do remetente ARP conta a divergência para os dois MACs: o remetente ARP pode não aparecer em cabeçalhos Ethernet e, por isso, não ser um dispositivo da lista (continua consultável em `/devices/ips`).

### Testes

- `backend/tests/test_devices.py`: 25 testes (formatos de MAC, bits de grupo/administração local, prefixo mais longo, CSV válidos/inválidos/repetidos/BOM/UTF-8, observações ARP e frames ignorados). Total: 111 testes unitários.
- `tools/create_arp_fixture.py` (novo): captura sintética de 14 frames (pedido/resposta, ARP gratuito, sonda 0.0.0.0, mesmo IP afirmado por dois MACs, divergência Ethernet/ARP, opcode 3, broadcast, multicast, MAC só destino, prefixos reais MA-L e MA-S, "gateway" com vários IPs de origem).
- `python -m tools.validate_devices <referência> --confirm-exclusive` (novo), base e TShark reais: ingestão e 7 observações ARP exatas; todos os campos de `/devices` para os 7 dispositivos; fabricante MA-S de 9 dígitos a vencer o bloco MA-L pai; 5 ordenações coerentes com paginação `limit=2`; `/devices/ips` para cada MAC; 422/404; seleção com a referência sem ARP → `arp.available` falso; lease expirada → resumos, detalhes e ARP revertidos. Verificado também que falha com um valor esperado errado e limpa na mesma.
- `tools/validate_worker_global.py`: `comparable_packets()` ignora campos ARP **vazios** ao comparar detalhes. A referência foi extraída com `ot-v2-summary-modbus-6`; verificado que a nova extração dos 15 pacotes difere apenas pelos quatro campos ARP vazios. Afeta também `validate_worker_continuous` e `validate_worker_two_continuous`, que importam a função.

### Regressão completa — aprovada

111 testes unitários e 26 validadores (os 25 da secção 14 e `validate_devices`), executados sequencialmente com API e workers parados, referência `d0962fc8-8ab7-4497-be68-a8dca32df526`. Uma primeira execução falhou em `validate_worker_global`, `validate_worker_continuous` e `validate_worker_two_continuous` (comparação com a referência anterior ao ARP); corrigida a comparação como descrito acima, a execução completa seguinte passou sem falhas.

Estado final: as mesmas 3 capturas, 2 análises e 2 módulos do início (referência, `modbus_fc23_test.pcap` sem análise e `MODBUS-TestDataPart2.pcap`), sem observações ARP nem tarefas de limpeza pendentes; capturas temporárias removidas.

### Limites

- Análises anteriores não têm ARP (`arp.available` falso); os dispositivos continuam a aparecer a partir dos resumos. "Analisar novamente" continua adiado.
- Lista de fabricantes de 2024-07-22 (pacote `ieee-data` instalado); equipamentos recentes podem aparecer sem fabricante.
- Sem frontend (fase 2). Sem deteção de sistema operativo/firmware.
- Desempenho de `/devices` não medido em capturas grandes: a agregação lê todos os resumos da seleção em cada pedido.

## 16. Página Dispositivos — fase 2, frontend (2026-12-04)

Ramo `feature/devices-page`. Redação e apresentação aprovadas pelo utilizador.

### Alterações

- `frontend/src/DevicesPage.jsx` (novo): vista "Dispositivos", no mesmo estilo da página Modbus (hook `useApi` local, paginação por offset, linhas expansíveis).
  - Tabela de 50 dispositivos por página: MAC com etiquetas "Só destino" e "Admin. local"; fabricante com prefixo e fonte ("Desconhecido", ou "Não aplicável" para MACs administrados localmente); até 5 IPs com "+N"; pacotes e bytes enviados (↑) e recebidos (↓); evidência ARP (afirmações, sondas 0.0.0.0, "N IP(s) também afirmado(s) por outro(s) MAC(s)", "origem Ethernet ≠ remetente ARP"); primeiro e último registo em UTC; coluna Capturas em seleção múltipla.
  - Ordenação pelos cabeçalhos MAC, Fabricante, Pacotes, Primeiro registo e Último registo, com a direção fixa de cada ordenação da API; mudar a ordenação volta à primeira página.
  - Linha expandida: `GET /devices/ips` paginado (20), com origem da associação (ARP / Origem IP, explicada ao passar o rato), pacotes IP enviados, afirmações ARP e divergências Ethernet, "IP reivindicado por N MACs" quando há mais de um.
  - Avisos: análises sem extração ARP (por nome); lista de fabricantes não importada (com o comando de importação); vista combinada. Quando nenhuma análise da seleção tem ARP, a coluna ARP mostra "Sem dados ARP" em vez de "0 afirmações".
- `frontend/src/App.jsx`: botão "Dispositivos" no menu e `?view=devices`.

### Verificação

- `oxlint` sem avisos; `vite build` concluído (o aviso de tamanho do bundle já existia).
- Contrato da API coberto por `tools/validate_devices.py` (secção 15).
- Teste manual no navegador pelo utilizador com `tests/fixtures/devices_arp_validation.pcap`.

### Limites

- Sem filtros (por fabricante, IP ou etiquetas) nem pesquisa por MAC.
- O remetente ARP que nunca aparece em cabeçalhos Ethernet não é uma linha da tabela; a divergência aparece no MAC de origem Ethernet.
- Navegação entre vistas continua a recarregar a página.

## 17. Filtros da tabela de pacotes (2026-12-04)

Ramo `feature/devices-page`. Aprovado pelo utilizador em 2026-12-04 ("tudo a funcionar como pretendido"). A escolha de colunas visíveis foi retirada do plano.

### Alterações

- `backend/packet_filters.py` (novo, funções puras): validação e normalização dos filtros e geração dos fragmentos SQL parametrizados.
  - Protocolo: até 20 valores, repetidos ignorados, comparados com `COALESCE(primary_protocol, 'unknown')` (OR entre valores).
  - Tamanho mínimo/máximo sobre `wire_length`; mínimo maior do que o máximo → 422.
  - Origem/destino: MAC (formatos `:`, `-`, `.` ou sem separador) → `src_mac`/`dst_mac`; caso contrário IP ou rede CIDR → `src_ip`/`dst_ip <<= rede`. Redes com bits de host são normalizadas (`198.51.100.77/24` → `198.51.100.0/24`); um IP isolado é devolvido sem prefixo. Valor inválido → 422 com mensagem em português.
  - Todos os filtros combinam-se com AND. Pacotes sem IP (ex.: ARP) não correspondem a filtros de origem/destino por IP.
- `GET /packets`: parâmetros `protocol` (repetível), `min_size`, `max_size`, `source`, `destination`. A resposta inclui `matched_packets` (contagem com filtros, sem o cursor; igual a `total_packets` sem filtros), `filters_active` e `filters` (valores normalizados e tipo de endereço).
- Cursor combinado: passa a incluir a assinatura dos filtros (SHA-256 dos filtros normalizados; `null` sem filtros, compatível com cursores anteriores). Cursor de outros filtros → 422.
- `backend/sql/022_packet_filter_indexes.sql` (aplicada): `(analysis_id, src_ip)`, `(analysis_id, dst_ip)` e `(analysis_id, COALESCE(primary_protocol, 'unknown'))`.
- Frontend:
  - `frontend/src/PacketFilters.jsx` (novo): barra de filtros acima da tabela — Protocolo (seleção múltipla com o número de pacotes de cada protocolo na seleção, a partir de `/protocol-distribution`), Origem, Destino, Tamanho mín./máx.; botões "Aplicar filtros" e "Limpar"; validação local dos tamanhos; indicação "Alterações por aplicar".
  - `frontend/src/packetFilterUrl.js` (novo): leitura/escrita dos filtros no endereço da página (mesmos nomes da API).
  - `frontend/src/App.jsx`: aplicar ou limpar filtros volta à primeira página; rodapé "N de M pacotes correspondem aos filtros"; tabela vazia → "Nenhum pacote corresponde aos filtros."; erros 422 da API apresentados no alerta existente.

### Testes

- `backend/tests/test_packet_filters.py` (novo): 13 testes (formatos de MAC, IPv4/IPv6, normalização CIDR, valores vazios/inválidos, protocolos, intervalo de tamanho, assinatura independente da forma de escrita, SQL gerado). Total: 124 testes unitários.
- `python -m tools.validate_packet_filters <referência> --confirm-exclusive` (novo), base e TShark reais com a captura de `tools/create_arp_fixture.py`: cada cenário comparado com frames fixos e com um oráculo independente em Python, nas três ordenações, percorrendo todas as páginas com `limit=2` (sem repetições, `matched_packets` constante e igual ao número devolvido). Cenários: sem filtros; protocolo (um, vários, inexistente); tamanhos; IP e CIDR (incluindo multicast e normalização); MAC em vários formatos; combinações; cursor de outros filtros → 422; filtros inválidos → 422; seleção combinada com a referência. Aprovado; captura temporária removida.
- `oxlint` sem avisos; `vite build` concluído. Verificação visual em Chromium headless (filtros vindos do endereço e mensagem de erro de endereço inválido).

### Limites

- `matched_packets` é recalculado em cada página (contagem completa da seleção filtrada); desempenho não medido em capturas grandes.
- Sem filtro por porta, por intervalo temporal ou "origem ou destino" (qualquer sentido).
- O filtro de protocolo usa apenas o protocolo principal (o mesmo da coluna Protocolo), não a pilha completa.
- O botão "Tentar novamente" do alerta também aparece em erros de validação dos filtros.

## 18. Estatísticas da seleção filtrada (2026-12-04)

Ramo `feature/devices-page`. Iniciado após a aprovação dos filtros (secção 17); aprovado pelo utilizador em 2026-12-15 (painel colocado a seguir à tabela, a pedido do utilizador).

### Alterações

- `backend/main.py`:
  - `parse_packet_filters()` e `load_packet_selection()` (novos): validação dos filtros e da seleção partilhada por `/packets` e `/packets/statistics` (mesmas respostas 404/409/422 de antes).
  - `GET /packets/statistics` (novo), com os mesmos parâmetros de seleção e filtros de `/packets`. Devolve `total_packets`, `matched_packets`, `filters_active`, `filters` e:
    - `time`: `first_seen`, `last_seen`, `duration_seconds` (texto com a precisão original);
    - `sizes`: `min`, `max`, `mean` (2 casas, texto), `median` (`PERCENTILE_DISC(0.5)`: valor real observado) e `total_bytes`, sobre `wire_length`;
    - `protocols`: por protocolo principal, `packet_count`, `byte_count`, `packet_percentage` e `byte_percentage` (2 casas), por número de pacotes decrescente e nome.
    - Sem pacotes correspondentes: `time` e `sizes` nulos, `protocols` vazio.
- `frontend/src/PacketStatistics.jsx` (novo): painel a seguir à tabela de pacotes (antes das tabelas de origens/destinos) — "Estatísticas da seleção" ou "Estatísticas da seleção filtrada"; intervalo temporal (primeiro, último, duração em d/h/min/s, "N de M" pacotes), tamanho do frame (mínimo, mediana, média, máximo, total) e protocolo principal (10 primeiros com barra de percentagem; bytes ao passar o rato). Aviso "relógios não corrigidos" em seleção múltipla. Durante novos pedidos mantém os valores anteriores atenuados.
- `frontend/src/App.jsx`: painel ligado aos filtros aplicados.

### Testes

- `tools/validate_packet_filters.py`, cenário 10: estatísticas comparadas com um oráculo em Python para 7 conjuntos de filtros (incluindo resultado vazio), na análise temporária e em seleção combinada com a referência; valores fixos da captura sintética (42/52/46,29/42/648 bytes, duração 0,013 s); coerência com `matched_packets` da tabela; filtros inválidos → 422. Os cenários 1–9 continuam aprovados.
- 124 testes unitários; `oxlint` sem avisos; `vite build` concluído; verificação visual em Chromium headless (seleção filtrada e seleção de 3 capturas).

### Limites

- A distribuição de protocolos usa apenas o protocolo principal.
- Duração e intervalo em seleção múltipla somam relógios de capturas diferentes, sem correção.
- Cada alteração de filtros faz três consultas completas à seleção filtrada (contagem da tabela, resumo e protocolos); desempenho não medido em capturas grandes.
- Sem histograma de tamanhos (previsto no "Painel de análise" da V1).

## 19. Comunicações entre IPs — fase 1, backend (2026-12-15)

Ramo `feature/devices-page`. Decisões aprovadas pelo utilizador: cálculo a pedido a partir de `packet_summaries` (sem nova análise; a tabela `communications` continua por usar); uma linha por par de IPs com os dois sentidos; tráfego sem IP fora das conversas e do grafo, contado à parte; grafo com Cytoscape.js na fase 3. Aprovada em 2026-12-17.

### Alterações

- `backend/communications.py` (novo, funções puras): filtros (endereço IP/CIDR em qualquer lado — MAC recusado; protocolo; mínimo de pacotes), ordenações e `normalize_pair()` (dois IPs individuais na ordem do INET do PostgreSQL: IPv4 antes de IPv6).
- `backend/main.py`:
  - CTE comum `conversations`: por par `LEAST/GREATEST(src_ip, dst_ip)`, pacotes e bytes totais e por sentido (a→b quando a origem é a), primeiro/último registo e número de análises. Pacotes sem IP de origem ou destino excluídos. Filtros aplicados a cada pacote; o mínimo de pacotes à conversa.
  - `GET /communications`: lista paginada (offset, até 200), ordenações `packets`, `bytes`, `first_seen`, `last_seen`, `address`, sempre desempatadas pelo par; protocolos principais de cada conversa da página; contexto com `total_packets`, `packets_without_ip` (respeita o filtro de protocolo) e filtros normalizados.
  - `GET /communications/flows?a=&b=`: detalhe de uma conversa (ordem de a e b indiferente) por transporte, porta do lado a, porta do lado b e protocolo, com os dois sentidos; 404 se o par não foi observado; 422 para redes ou valores inválidos.
  - `GET /communications/graph`: nós (pacotes/bytes enviados e recebidos, número de conversas) e ligações. Com mais nós do que `max_nodes` (150, até 500) mantém os IPs com mais pacotes; ligações só entre nós mantidos, até `max_edges` (1000, até 5000). Devolve `total_nodes`, `total_edges`, `nodes_truncated`, `edges_truncated` e `edges_dropped_by_edge_limit`.
  - `parse_communication_filters()`/`communication_context()`; reutiliza `load_packet_selection()` (mesmos 404/409/422).
- Sem migração: usa os índices de 022 (IP de origem/destino e protocolo).

### Testes

- `backend/tests/test_communications.py` (novo): 12 testes (filtros, normalização, MAC recusado, mínimo de pacotes, ordem dos pares IPv4/IPv6, ordenações determinísticas).
- `python -m tools.validate_communications <referência> --confirm-exclusive` (novo), base e TShark reais com uma captura gerada no próprio validador (TCP/UDP nos dois sentidos, ICMP sem portas, IP para si próprio, IPv6, ARP e EtherType 0x8892): cada cenário comparado com valores fixos e com um oráculo em Python; 5 ordenações com `limit=2`; filtros por IP, CIDR (incluindo rede só do lado b), IPv6, protocolo, mínimo e combinações; fluxos por portas (ordem a/b indiferente, paginação, 404/422); grafo completo, com `max_nodes=3` e `max_edges=2`; seleção combinada com a referência; 422 para filtros inválidos. Aprovado. Verificado também que falha com um oráculo errado (sentidos trocados). Captura temporária removida.

### Limites

- Conversas por IP, não por MAC: tráfego só de camada 2 aparece apenas como contagem.
- A conversa de um IP consigo próprio conta como a→b (enviado) e como uma conversa do nó.
- Fluxos com portas efémeras geram uma linha por ligação.
- Agregação completa da seleção em cada pedido; desempenho não medido em capturas grandes.
- O grafo usa duas consultas sobre a mesma CTE (nós e ligações) e uma contagem total.

## 20. Comunicações entre IPs — fase 2, frontend (2026-12-17)

Ramo `feature/devices-page`. Aprovada em 2026-12-17.

### Alterações

- `frontend/src/CommunicationsPage.jsx` (novo):
  - Tabela de conversas: par (A e B), pacotes e bytes totais e por sentido, até 3 protocolos principais (restantes em dica), primeiro/último registo, links para os pacotes e, em seleções múltiplas, número de capturas.
  - Ordenação pelos cabeçalhos (endereços, pacotes, bytes, primeiro e último registo), paginação de 50 e linha vazia distinta para "sem comunicações" e "nenhuma conversa corresponde aos filtros".
  - Barra de filtros: protocolo (lista da seleção com contagens), endereço (IP ou rede CIDR em qualquer lado) e mínimo de pacotes; aplicar/limpar como na tabela de pacotes. Filtros e ordenação guardados no endereço da página (`address`, `protocol`, `min_packets`, `sort`).
  - Avisos: pacotes sem IP excluídos (com o total da seleção) e vista combinada sem deduplicação.
  - Linha expansível com os fluxos da conversa (`/communications/flows`, paginação de 20), respeitando o filtro de protocolo.
  - Links "A → B" e "B → A" (na linha e no detalhe) abrem a tabela de pacotes com `source`, `destination` e os protocolos filtrados.
- `frontend/src/App.jsx`: botão "Comunicações" na navegação e `view=communications`.

### Testes

- `npm run lint` e `npm run build` sem erros.
- Chromium sem interface (via CDP): seleção combinada MODBUS + referência (2 conversas, totais e sentidos iguais à API); filtros vindos do endereço (`protocol=modbus&min_packets=10`) repostos na barra; linha expandida com o fluxo tcp 502 ↔ 2582 (140 / 141 pacotes); os links levam à tabela de pacotes com 140 e 141 pacotes, iguais aos do fluxo; captura com ARP mostra o aviso de 8 de 14 pacotes sem IP; MAC no filtro de endereço mostra o erro 422 da API.

### Limites

- Os links filtram por origem e destino (um sentido de cada vez); a tabela de pacotes não tem filtro "entre A e B".
- O filtro de endereço não passa para os links: o par já é fixo.
- Funções de formatação e pedidos repetidas de `DevicesPage.jsx` (padrão atual das páginas).

## 21. Comunicações entre IPs — fase 3, grafo (2026-12-17)

Ramo `feature/devices-page`. Aprovada em 2026-12-17.

### Alterações

- Dependência `cytoscape` 3.35.0 com versão fixa (`--save-exact`); a 3.35.1 tinha 8 dias e não foi usada. `npm audit --omit=dev`: 0 vulnerabilidades.
- Reorganização da página Comunicações:
  - `frontend/src/communicationsUtil.js` (novo): formatação, estado no endereço (agora também `display`), URLs da API e da tabela de pacotes, `useApi()`.
  - `frontend/src/CommunicationParts.jsx` (novo): barra de filtros, paginação, erro, links por sentido e fluxos de uma conversa (com modo compacto para o painel do grafo).
  - `frontend/src/CommunicationsPage.jsx`: separadores "Tabela" e "Grafo" com os mesmos filtros; a barra de filtros é reposta quando os filtros mudam fora dela.
- `frontend/src/CommunicationGraph.jsx` (novo, carregado à parte com `lazy()`; o Cytoscape fica num ficheiro próprio do build):
  - Dados de `/communications/graph` com os filtros aplicados; limite de IPs escolhido no grafo (50, 150, 300, 500).
  - Nó = IP, tamanho pelos pacotes enviados + recebidos; ligação = conversa, espessura pelos pacotes (escalas logarítmicas). Seta apenas quando só há tráfego num sentido, apontada para o destino desse sentido.
  - Organização `cose`, ajuste à janela com aproximação máxima de 1,3 (grafos pequenos); botões "Ajustar à janela" e "Reorganizar".
  - Clique num IP: realça o IP e os vizinhos; painel com pacotes e bytes enviados/recebidos, número de conversas (e quantas estão visíveis), links para pacotes enviados/recebidos e "Mostrar só as conversas deste IP" (aplica o filtro de endereço). Clique numa ligação: painel com os dois sentidos, tempos, links e fluxos. Clique no fundo: limpa.
  - Avisos de IPs omitidos pelo limite de nós e de ligações omitidas pelo limite de ligações.

### Testes

- `npm run lint` e `npm run build` sem erros.
- Chromium sem interface (via CDP, cliques reais do rato), seleção de 3 capturas: 9 IPs e 7 conversas iguais à API; setas só nas 4 conversas de sentido único e no sentido certo; clique em 192.0.2.10 mostra 13 / 8 pacotes e 6 conversas (soma da referência e da captura ARP); clique na ligação Modbus com `protocol=modbus` mostra 140 / 141 e o fluxo tcp 502 ↔ 2582; "Mostrar só as conversas deste IP" atualiza o endereço, a barra de filtros e o grafo (2 IPs).
- Separador "Tabela" verificado de novo após a reorganização (filtros do endereço, linha expandida e links).

### Limites

- O aviso de truncagem não foi visto no navegador (as capturas atuais têm no máximo 9 IPs); a truncagem da API está coberta pelo validador da fase 1.
- A organização `cose` é aleatória: a posição dos nós muda em cada carregamento e não tem significado.
- Sem medição de desempenho com 500 IPs / 5000 ligações.
- Sem exportação de imagem do grafo (exportação adiada).
