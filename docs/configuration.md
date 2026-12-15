# Referência de Configuração

O **MCP Wireshark Enterprise** carrega todas as configurações por meio da classe `Settings` (`src/mcp_wireshark_enterprise/config.py`) usando Pydantic v2 `BaseSettings`. Os valores são lidos das variáveis de ambiente do processo (como o bloco `"env"` do cliente MCP) e, se existir no diretório de trabalho atual, de um arquivo `.env` local (`case_sensitive=False`, `extra="ignore"`), sendo que variáveis de ambiente do processo sempre têm prioridade sobre o `.env`.

Caso execute o servidor manualmente pelo terminal, você pode copiar `.env.example` para `.env` antes de personalizar:

```bash
cp .env.example .env
```

> **Aviso de Segurança:** nunca envie `.env`, `.env.local` ou chaves privadas para o controle de versão. O job de higiene em `.github/workflows/security.yml` verifica explicitamente que nenhum `.env` esteja rastreado no Git e que `.env.example` mantenha `ENABLE_LIVE_CAPTURE=false`.

---

## 1. Execução de Binários e Subprocessos

| Variável de Ambiente | Campo (`Settings`) | Tipo e Limites | Padrão | Descrição |
| --- | --- | --- | --- | --- |
| `TSHARK_PATH` | `tshark_path` | `str \| None` | `None` | Caminho explícito opcional para o executável `tshark`. Valores vazios ou apenas com espaços são normalizados para `None`, ativando a detecção automática via `PATH` e diretórios padrão do sistema operacional. |
| `TSHARK_TIMEOUT_SECONDS` | `tshark_timeout_seconds` | `int` (`1..600`) | `30` | Timeout em segundos para chamadas offline ao `tshark` e `capinfos`. Árvores de processo que excederem o limite são encerradas à força e disparam `TSharkTimeoutError`. |
| `MAX_STDOUT_BYTES` | `max_stdout_bytes` | `int` (`1024..104857600`) | `10485760` (10 MiB) | Máximo de bytes armazenados em buffer do `stdout` por comando `tshark`. Ao ultrapassar esse limite, a resposta marca `truncated=True` e aciona recuperação segura de JSON/TSV. |
| `MAX_PACKET_RESULTS` | `max_packet_results` | `int` (`1..5000`) | `200` | Quantidade máxima padrão de pacotes retornados nas ferramentas de inspeção e busca por IOC quando `limit` é omitido. |

---

## 2. Sistema de Arquivos e Proteção de Caminhos

| Variável de Ambiente | Campo (`Settings`) | Tipo e Limites | Padrão | Descrição |
| --- | --- | --- | --- | --- |
| `PCAP_ALLOWED_DIRECTORIES` | `pcap_allowed_directories` | `list[str]` | `["./captures"]` | Diretórios autorizados para leitura de arquivos PCAP/PCAPNG. Aceita lista separada por vírgula ou array JSON. Caminhos relativos resolvem contra o `cwd` (`~` é expandido). |
| `OUTPUT_ALLOWED_DIRECTORY` | `output_allowed_directory` | `str` | `"./reports"` | Diretório único onde `export_analysis_json` grava relatórios e o `LiveCaptureManager` salva arquivos `capture_<id>.pcapng`. Não pode ser um symlink. |
| `MAX_PCAP_FILE_SIZE_MB` | `max_pcap_file_size_mb` | `int` (`1..10240`) | `500` | Tamanho máximo em MiB (`* 1024 * 1024` bytes) permitido na validação de arquivos PCAP/PCAPNG offline. |
| `RETENTION_DAYS` | `retention_days` | `int` (`1..365`) | `7` | Período de retenção em dias utilizado na limpeza de registros `CaptureSession` concluídos/falhos via `CaptureSessionManager.cleanup_expired`. |

### Formatação de Variáveis de Lista

`PCAP_ALLOWED_DIRECTORIES`, `ALLOWED_CAPTURE_INTERFACES` e `CONTINUOUS_MONITORING_INTERFACES` são interpretadas por `_parse_str_list`, aceitando:

- **String separada por vírgulas** (recomendada em `.env`):
  ```env
  PCAP_ALLOWED_DIRECTORIES=./captures,/var/forensics/pcaps
  ```
- **String em formato array JSON** (útil para caminhos que contenham espaços ou vírgulas):
  ```env
  PCAP_ALLOWED_DIRECTORIES=["C:\\Forensics\\Captures", "D:\\SOC\\Shared PCAPs"]
  ```

### Garantias de Validação de Caminhos

`validate_pcap_input_path` (`src/mcp_wireshark_enterprise/security/path_validation.py`) impõe:
1. Bloqueio de bytes nulos, caracteres de controle, strings vazias e segmentos de traversal `..`.
2. Proibição de symlinks que escapem de `PCAP_ALLOWED_DIRECTORIES` (ou de `OUTPUT_ALLOWED_DIRECTORY` quando `allow_output_dir=True` em `analyze_live_capture`, ou `BUFFER_DIRECTORY` quando `allow_buffer_dir=True`).
3. O alvo deve existir, ser um arquivo regular, não estar vazio (`> 0` bytes) e respeitar `MAX_PCAP_FILE_SIZE_MB`.
4. Os primeiros 4 bytes devem corresponder a um magic header válido de PCAP (`a1b2c3d4`, `d4c3b2a1`, `a1b23c4d`, `4d3cb2a1`) ou PCAPNG (`0a0d0d0a`).

---

## 3. Controles de Captura ao Vivo (Desabilitada por Padrão)

| Variável de Ambiente | Campo (`Settings`) | Tipo e Limites | Padrão | Descrição |
| --- | --- | --- | --- | --- |
| `ENABLE_LIVE_CAPTURE` | `enable_live_capture` | `bool` | `false` | Chave geral para `start_live_capture` e `start_continuous_monitoring`. Precisa estar `true` na configuração **e** acompanhada de autorização explícita (`authorized=True` na chamada ou `AUTO_START_CONTINUOUS_MONITORING=true` no boot). |
| `ALLOWED_CAPTURE_INTERFACES` | `allowed_capture_interfaces` | `list[str]` | `[]` | Lista de permissão explícita com nomes, descrições ou índices numéricos das interfaces permitidas (obtidos via `list_capture_interfaces`), ou `*` / `all` para liberar explicitamente todas as interfaces do host. Vazia por padrão: **todas** as capturas ao vivo e monitoramentos contínuos são negados. |
| `MAX_CAPTURE_DURATION_SECONDS` | `max_capture_duration_seconds` | `int` (`1..3600`) | `60` | Limite máximo rígido de duração para sessões pontuais (`-a duration:<n>`). Valores solicitados acima desse teto disparam `CaptureLimitError`. |
| `MAX_CAPTURE_FILE_SIZE_MB` | `max_capture_file_size_mb` | `int` (`1..1024`) | `50` | Limite máximo rígido de tamanho de arquivo para captura pontual (`-a filesize:<kb>`). |
| `MAX_CAPTURE_PACKETS` | `max_capture_packets` | `int` (`1..1000000`) | `10000` | Limite máximo rígido de pacotes capturados por sessão pontual (`-c <n>`). |
| `MAX_CONCURRENT_CAPTURES` | `max_concurrent_captures` | `int` (`1..10`) | `1` | Número máximo de sessões pontuais simultâneas nos estados `PENDING` ou `RUNNING`. |

---

## 4. Monitoramento Contínuo e Buffer Circular PCAP

| Variável de Ambiente | Campo (`Settings`) | Tipo e Limites | Padrão | Descrição |
| --- | --- | --- | --- | --- |
| `BUFFER_ENABLED` | `buffer_enabled` | `bool` | `true` | Habilita o gerenciamento do buffer circular em anel para monitoramento contínuo. Se `false`, `start_continuous_monitoring` retorna `CaptureDisabledError`. |
| `BUFFER_DIRECTORY` | `buffer_directory` | `str` | `"./buffer"` | Diretório onde os segmentos rotativos `continuous_*.pcapng` são gravados. Não pode ser vazio e passa por `validate_buffer_directory` (rejeita traversal `..`, alvos que não sejam diretório e symlinks). |
| `BUFFER_RETENTION_MINUTES` | `buffer_retention_minutes` | `int` (`1..10080`) | `60` | Idade máxima em minutos (até 7 dias) antes de segmentos fechados e não travados (`in_use=False`) serem removidos por `CircularBufferManager.enforce_limits`. |
| `BUFFER_ROTATION_SECONDS` | `buffer_rotation_seconds` | `int` (`5..3600`) | `60` | Intervalo de rotação de cada segmento passado ao `dumpcap`/`tshark` via `-b duration:<n>`. (`start_continuous_monitoring` aceita sobrescrita por sessão entre `1..3600`). |
| `BUFFER_MAX_SIZE_MB` | `buffer_max_size_mb` | `int` (`10..102400`) | `2048` | Orçamento máximo em disco em MiB (`* 1024 * 1024` bytes) para os segmentos do buffer; os arquivos mais antigos não travados são removidos primeiro ao exceder o limite. (`start_continuous_monitoring` aceita sobrescrita entre `1..102400`). |
| `BUFFER_MAX_FILES` | `buffer_max_files` | `int` (`2..10000`) | `120` | Quantidade máxima de arquivos em anel passada via `-b files:<n>` e fiscalizada pelo watchdog de limpeza. |
| `CONTINUOUS_MONITORING_MAX_RESTARTS` | `continuous_monitoring_max_restarts` | `int` (`0..20`) | `3` | Quantidade máxima de reinícios automáticos tentados por `ContinuousMonitorManager._watchdog_loop` em caso de queda inesperada antes de transicionar para `failed`. |
| `AUTO_START_CONTINUOUS_MONITORING` | `auto_start_continuous_monitoring` | `bool` | `false` | Quando `true` em conjunto com `ENABLE_LIVE_CAPTURE=true`, `BUFFER_ENABLED=true` e `ALLOWED_CAPTURE_INTERFACES` não vazia (suporta `*` / `all`), inicia automaticamente o monitoramento contínuo em anel ao inicializar o servidor MCP. |
| `CONTINUOUS_MONITORING_INTERFACES` | `continuous_monitoring_interfaces` | `list[str]` | `[]` | Lista separada por vírgula, array JSON ou `*` / `all` indicando as interfaces monitoradas automaticamente no boot (usa todas as interfaces da allowlist quando vazio). |

> **Importante:** definir `BUFFER_ENABLED=true` **não** inicia nenhuma captura automaticamente enquanto `ENABLE_LIVE_CAPTURE=false` e `AUTO_START_CONTINUOUS_MONITORING=false`. O monitoramento contínuo só entra em operação quando `ENABLE_LIVE_CAPTURE=true`, `ALLOWED_CAPTURE_INTERFACES` autoriza o(s) alvo(s) (nomes explícitos ou `*`/`all`) e `start_continuous_monitoring(..., authorized=True)` é chamado ou `AUTO_START_CONTINUOUS_MONITORING=true` está habilitado.

---

## 5. Configuração de Logs

| Variável de Ambiente | Campo (`Settings`) | Tipo e Limites | Padrão | Descrição |
| --- | --- | --- | --- | --- |
| `LOG_LEVEL` | `log_level` | `DEBUG \| INFO \| WARNING \| ERROR \| CRITICAL` | `INFO` | Controla a verbosidade dos logs JSON estruturados e eventos de auditoria emitidos estritamente para `STDERR` (entrada case-insensitive normalizada para maiúsculas). |

---

## 6. Limiares de Threat Hunting e Detecção de Anomalias

| Variável de Ambiente | Campo (`Settings`) | Tipo e Limites | Padrão | Onde é Aplicado |
| --- | --- | --- | --- | --- |
| `PORT_SCAN_PORT_THRESHOLD` | `port_scan_port_threshold` | `int` (`>= 2`) | `20` | `ThreatDetector.detect_port_scanning` e detecção de fan-out de portas em `AnomalyAnalyzer` (portas de destino distintas a partir de uma origem). |
| `DNS_ENTROPY_THRESHOLD` | `dns_entropy_threshold` | `float` (`0.0..8.0`) | `3.5` | `DnsAnalyzer.analyze_dns` e `ThreatDetector.detect_dns_tunneling` (entropia de Shannon mínima dos rótulos mais à esquerda do subdomínio). |
| `BEACON_JITTER_THRESHOLD` | `beacon_jitter_threshold` | `float` (`0.0..1.0`) | `0.20` | `ThreatDetector.detect_c2_beaconing` (coeficiente de variação máximo `desvio_padrão / média` entre intervalos de conexão). |
| `EXFIL_BYTES_THRESHOLD` | `exfil_bytes_threshold` | `int` (`>= 1024`) | `1048576` (1 MiB) | `ThreatDetector.detect_data_exfiltration` (volume de bytes de saída interno → externo a partir de uma única origem interna). |
| `DOS_PPS_THRESHOLD` | `dos_pps_threshold` | `int` (`>= 1`) | `100` | `ThreatDetector.detect_dos_patterns` e detecção de rajadas em `AnomalyAnalyzer` (pacotes por segundo em janela de 1s ou rajada efetiva). |
| `LATERAL_MOVEMENT_HOST_THRESHOLD` | `lateral_movement_host_threshold` | `int` (`>= 2`) | `5` | `ThreatDetector.detect_lateral_movement` (hosts internos distintos contatados em portas administrativas `22, 135, 139, 445, 3389, 5985, 5986`). |

### Recomendações de Ajuste

- **Segmentos de servidores de alto tráfego:** aumente `EXFIL_BYTES_THRESHOLD` (ex.: `52428800` para 50 MiB) e `DOS_PPS_THRESHOLD` (ex.: `1000`) para reduzir ruído de backups ou servidores legítimos.
- **Monitoramento DNS rigoroso:** reduza levemente `DNS_ENTROPY_THRESHOLD` (ex.: `3.2`) ao investigar tunelamento em sub-redes silenciosas, lembrando que CDNs, DKIM e registros PTR podem apresentar entropia alta naturalmente.
- **PCAPs forenses grandes offline:** aumente `TSHARK_TIMEOUT_SECONDS` (ex.: `120`) e `MAX_PCAP_FILE_SIZE_MB` (ex.: `2048`) ao analisar capturas com centenas de megabytes.
- **Dimensionamento do buffer circular contínuo:** mantenha `BUFFER_MAX_FILES * BUFFER_ROTATION_SECONDS >= BUFFER_RETENTION_MINUTES * 60` para que o anel `-b files` do Dumpcap não sobrescreva segmentos antes da janela de retenção desejada (por exemplo, `60` arquivos × `60` segundos = `60` minutos; o padrão de `120` arquivos × `60` segundos oferece folga de 2 horas para retenção de 60 minutos). Em links muito movimentados, aumente `BUFFER_MAX_SIZE_MB` ou restrinja o escopo com um `capture_filter` BPF.

---

## 7. Cache Programático de Configurações

`get_settings()` em [src/mcp_wireshark_enterprise/config.py](../src/mcp_wireshark_enterprise/config.py) é decorada com `@lru_cache(maxsize=1)`. Ao escrever testes ou alterar variáveis de ambiente em tempo de execução, chame `reset_settings_cache()` ou passe uma instância explícita `Settings(...)` para `create_server(settings=...)` ou `AnalysisService(settings=...)`.
