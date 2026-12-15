# MCP Wireshark Enterprise (`mcp-wireshark-enterprise`)

[![CI](https://github.com/nks1097/mcp-wireshark-enterprise/actions/workflows/ci.yml/badge.svg)](https://github.com/nks1097/mcp-wireshark-enterprise/actions/workflows/ci.yml)
[![Security](https://github.com/nks1097/mcp-wireshark-enterprise/actions/workflows/security.yml/badge.svg)](https://github.com/nks1097/mcp-wireshark-enterprise/actions/workflows/security.yml)
[![Python 3.11+](https://img.shields.io/badge/python-3.11%20%7C%203.12-blue.svg)](https://www.python.org/)
[![MCP STDIO](https://img.shields.io/badge/MCP-STDIO%20Enterprise-green.svg)](https://modelcontextprotocol.io/)
[![Capacidades](https://img.shields.io/badge/capacidades-39%20Tools%20%7C%204%20Resources%20%7C%205%20Prompts-informational.svg)](docs/architecture.md)
[![Licença MIT](https://img.shields.io/badge/licen%C3%A7a-MIT-blue.svg)](LICENSE)

Servidor **Model Context Protocol (MCP)** corporativo via **STDIO** integrado diretamente aos executáveis locais **Wireshark / TShark / Dumpcap / Capinfos** para **análise forense read-only de arquivos PCAP/PCAPNG**, **Threat Hunting**, **correlação multi-sinal**, **relatórios técnicos e executivos para SOC**, **captura ao vivo controlada por política** e **monitoramento contínuo com buffer circular e consultas por janela temporal**.

Projetado para **analistas SOC**, **MSSPs**, **equipes DFIR** e **Threat Hunters**, o `mcp-wireshark-enterprise` executa **100% localmente** sobre suas próprias capturas e instalação do Wireshark — **sem depender de API REST externa, conta na nuvem, API key ou telemetria de saída**.

---

## Principais Capacidades e Problemas Resolvidos

A investigação de tráfego com assistentes de IA frequentemente sofre com alucinações sem evidência, concatenação insegura de comandos shell, acesso irrestrito ao sistema de arquivos ou vazamento de credenciais em cabeçalhos HTTP/sessões. O `mcp-wireshark-enterprise` resolve esses pontos com:

- **Motor Local via TShark/Dumpcap:** executa subprocessos locais (`tshark`, `dumpcap`, `mergecap`, `capinfos`) com `shell=False`, validação estrita de argumentos/filtros, timeouts, limite de `stdout`/`stderr` e encerramento completo da árvore de processos.
- **Respostas Baseadas em Evidências (`ToolResponse`):** toda análise retorna JSON estruturado com `analysis_id`, `correlation_id`, `summary`, `findings`, `evidence`, `severity`, `confidence`, `limitations` explícitas e `recommendations`.
- **Análise Forense Read-Only:** arquivos `.pcap` e `.pcapng` são validados contra `PCAP_ALLOWED_DIRECTORIES`, verificados por assinatura mágica (magic header), limitados em tamanho e nunca modificados ou sobrescritos.
- **Redação e Privacidade em Profundidade:** remove automaticamente chaves de payload bruto e mascara `Authorization`, `Proxy-Authorization`, `Cookie`, `Set-Cookie`, `X-API-Key`, tokens `Bearer`/`Basic` e parâmetros `password`/`secret`/`token`/`api_key` nas respostas das ferramentas, exportações JSON e logs de auditoria em `STDERR`.
- **Captura ao Vivo e Monitoramento Contínuo Controlados por Política:** vêm **desabilitados por padrão** (`ENABLE_LIVE_CAPTURE=false`) e exigem habilitação explícita na configuração, lista de permissões em `ALLOWED_CAPTURE_INTERFACES` (interfaces específicas ou `*` quando intencionalmente autorizado pelo operador) e autorização explícita (`authorized=True` ou `AUTO_START_CONTINUOUS_MONITORING=true` no boot). O monitoramento contínuo suporta captura simultânea em uma ou várias interfaces usando rotação nativa em anel do Dumpcap/TShark (`-b duration` / `-b files`), limpeza por retenção/espaço/quantidade com proteção de arquivos ativos e em uso (`pin_files`), além de recuperação limitada após falha.
- **Consultas por Janela Temporal:** analisa tráfego recente (`analyze_recent_traffic`, `get_recent_network_connections`, `get_recent_network_alerts`) em janelas de `1` a `10080` minutos usando cópias snapshot compartilhadas, recorte por `frame.time_epoch` no TShark, junção via `mergecap` e aviso explícito de histórico parcial quando o buffer ainda não cobre toda a janela solicitada.
- **Zero Dependência de APIs Externas:** toda dissecção de pacotes, baseline estatístico e correlação heurística ocorrem localmente.

---

## Visão Geral da Arquitetura

```text
+-------------------------------------------------------------------------+
| Cliente MCP (Antigravity, Claude Desktop, Python mcp.client.stdio, etc.)|
+------------------------------------+------------------------------------+
                                     | JSON-RPC 2.0 via STDIO
                                     | (STDOUT = apenas JSON-RPC; STDERR = logs/auditoria JSON)
                                     v
+-------------------------------------------------------------------------+
| Servidor FastMCP STDIO (`server.py`, `tools/`, `resources/`)            |
|  - 39 Tools MCP (executadas fora do event loop via `anyio.to_thread`)   |
|  - 4 Resources MCP (`wireshark://*`)                                    |
|  - 5 Prompts MCP (fluxos guiados de DFIR / SOC)                         |
+------------------------------------+------------------------------------+
                                     v
+-------------------------------------------------------------------------+
| Camada de Serviços (`services/analysis_service.py`)                     |
|  - Orquestra validações, execução e histórico em memória (`AnalysisRecord`)|
|  - `EvidenceService` (redação, deduplicação, severidade e confiança)    |
|  - `CorrelationService` (agrupamento multi-sinal e cadeias de ataque)   |
|  - `ReportingService` (`TechnicalReport`, `ExecutiveReport`, export JSON)|
|  - `TemporalAnalysisService` (recorte temporal, pinning e alertas)      |
+------------------+---------------------------------+--------------------+
                   |                                 |
                   v                                 v
+-----------------------------------+  +----------------------------------+
| Segurança e Controles (`security/`)|  | Analisadores e Captura           |
|  - `AccessController`             |  |  - `CaptureAnalyzer`,            |
|  - `path_validation` (magic/dirs) |  |    `PacketAnalyzer`,             |
|  - `filter_validation` (-Y vs -f) |  |    `ProtocolAnalyzer`,           |
|  - `validation` (IP/domínio/campos)| |    `Dns/Tcp/Udp/Tls/HttpAnalyzer`|
|  - `process_security` (anti-flags)|  |    `AnomalyAnalyzer`,            |
|  - `AuditLogger` (JSON em STDERR) |  |    `ThreatDetector`              |
+------------------+----------------+  |  - `LiveCaptureManager` (pontual)|
                   |                   |  - `ContinuousMonitorManager` e    |
                   |                   |    `CircularBufferManager`         |
                   +-----------------+-------------------+
                                     v
+-------------------------------------------------------------------------+
| `TSharkRunner` e `subprocess_manager` (`utils/`)                        |
|  - `shell=False`, grupos de processo isolados, timeout e limites stdout |
+------------------------------------+------------------------------------+
                                     v
+-------------------------------------------------------------------------+
| Binários Locais e Dados: `tshark` / `dumpcap` / `mergecap` / `capinfos` |
|  - PCAPs autorizados | Buffer circular (`BUFFER_DIRECTORY`) | Relatórios|
+-------------------------------------------------------------------------+
```

Para detalhes por módulo, contratos do `ToolResponse`, regras de classificação e lógica de correlação, consulte [docs/architecture.md](docs/architecture.md).

---

## Requisitos

- **Python:** `>= 3.11` (validado em Python 3.11 e 3.12 no CI e Windows 11)
- **Wireshark CLI:** `tshark` (obrigatório), `dumpcap` (recomendado para captura com menor privilégio), `mergecap` (usado para unir segmentos em janelas temporais) e `capinfos` (opcional; fallback automático para `tshark` caso ausente)
- **Driver / Permissões de Captura no SO (apenas para captura ao vivo ou monitoramento contínuo):**
  - **Windows 10/11:** Npcap (instalado junto ao Wireshark ou separadamente)
  - **Linux:** `dumpcap` com capabilities `cap_net_raw,cap_net_admin=eip` e usuário no grupo `wireshark`
  - **macOS:** Wireshark via Homebrew + `ChmodBPF` (grupo `access_bpf`) — *suporte de compatibilidade experimental, não validado em CI local*

---

## Instalação

### 1. Clonar o repositório

```bash
git clone https://github.com/nks1097/mcp-wireshark-enterprise.git
cd mcp-wireshark-enterprise
```

### 2. Instalar com `uv` (recomendado) ou `pip`

Usando **`uv`**:

```bash
uv venv
# Windows (PowerShell):
.venv\Scripts\Activate.ps1
# Linux / macOS:
source .venv/bin/activate

# Instalação padrão em modo editável:
uv pip install -e .

# Ou incluindo ferramentas de desenvolvimento, testes, lint, tipagem e segurança:
uv pip install -e ".[dev]"
```

Usando **`pip`**:

```bash
python -m venv .venv
# Windows (PowerShell):
.venv\Scripts\Activate.ps1
# Linux / macOS:
source .venv/bin/activate

pip install --upgrade pip
pip install -e .
# Ou com extras de desenvolvimento:
pip install -e ".[dev]"
```

O extra `[dev]` instala `pytest`, `pytest-cov`, `ruff`, `mypy`, `bandit` e `pip-audit`, conforme definido em [pyproject.toml](pyproject.toml).

---

## Instalação do Wireshark / TShark por Sistema Operacional

O `TSharkRunner` localiza o `tshark` automaticamente na seguinte ordem:
1. Variável `TSHARK_PATH` definida no `.env` ou no ambiente
2. `shutil.which("tshark")` no `PATH`
3. Caminhos padrão por sistema operacional (`C:\Program Files\Wireshark\tshark.exe`, `C:\Program Files (x86)\Wireshark\tshark.exe`, `/usr/bin/tshark`, `/usr/local/bin/tshark`, `/opt/homebrew/bin/tshark`, `/Applications/Wireshark.app/Contents/MacOS/tshark`)

### Windows 10 / 11

1. Baixe e instale o **Wireshark** em [wireshark.org](https://www.wireshark.org/download.html), mantendo o componente **TShark** selecionado.
2. Caso `tshark.exe` não esteja no `PATH`, configure no `.env` ou no cliente MCP:
   ```env
   TSHARK_PATH=C:\Program Files\Wireshark\tshark.exe
   ```
3. **Análise PCAP offline vs. Captura ao vivo:**
   - **Análise offline** (`analyze_capture`, `filter_packets`, `correlate_network_threats`, etc.) **não exige privilégios de Administrador** e funciona mesmo sem Npcap.
   - **Captura ao vivo e monitoramento contínuo** exigem **Npcap**. Para capturar sem executar o cliente como Administrador, instale o Npcap **sem** marcar *"Restrict Npcap driver's access to Administrators only"*. Você pode diagnosticar o ambiente a qualquer momento com `get_wireshark_environment`.

### Linux (Debian / Ubuntu / RHEL / Fedora / Arch)

1. Instale `tshark` (e `wireshark-common` / `dumpcap`):
   - **Debian / Ubuntu:**
     ```bash
     sudo apt-get update
     sudo apt-get install -y tshark wireshark-common
     ```
   - **RHEL / Rocky / Fedora:**
     ```bash
     sudo dnf install -y wireshark-cli
     ```
   - **Arch Linux:**
     ```bash
     sudo pacman -S wireshark-cli
     ```
2. **Permissões de captura sem root** (necessário apenas se habilitar captura ao vivo):
   - No Debian/Ubuntu, configure o `dumpcap` para usuários não-root:
     ```bash
     sudo dpkg-reconfigure wireshark-common   # Selecione "Yes"
     sudo usermod -aG wireshark "$USER"
     # Faça logout e login novamente (ou inicie uma nova sessão)
     ```
   - Ou verifique/configure manualmente as capabilities do `dumpcap`:
     ```bash
     getcap "$(which dumpcap)"
     sudo setcap cap_net_raw,cap_net_admin=eip "$(which dumpcap)"
     ```
> **Nota de Segurança:** o `mcp-wireshark-enterprise` **nunca altera permissões do sistema, grupos ou capabilities automaticamente**. Nunca execute o servidor MCP diretamente como `root` ou Administrador.

### macOS *(Compatibilidade Experimental — Não Validado em CI Local)*

1. Instale o Wireshark CLI/App via Homebrew:
   ```bash
   brew install --cask wireshark
   # Ou apenas a fórmula CLI (inclui tshark/dumpcap):
   brew install wireshark
   ```
2. Para captura sem `root`, instale o pacote `ChmodBPF` do Wireshark (`brew install --cask wireshark-chmodbpf`) para adicionar o usuário ao grupo `access_bpf`.
3. **Limitação:** o CI automatizado executa em `ubuntu-latest` e a validação principal foi feita em Windows 11 e Ubuntu Linux; os caminhos do macOS (`/opt/homebrew/bin/tshark`, `/Applications/Wireshark.app/Contents/MacOS/tshark`) e orientações do `ChmodBPF` estão preparados por compatibilidade, mas não foram testados em hardware macOS neste projeto.

---

## Configuração

Copie `.env.example` para `.env` e ajuste para o seu ambiente:

```bash
cp .env.example .env
```

| Variável | Padrão | Descrição |
| --- | --- | --- |
| `TSHARK_PATH` | *(vazio / auto)* | Caminho explícito para o executável `tshark` (`C:\Program Files\Wireshark\tshark.exe`, `/usr/bin/tshark`, etc.). |
| `TSHARK_TIMEOUT_SECONDS` | `30` | Timeout em segundos (`1`–`600`) para comandos offline do `tshark`. |
| `MAX_STDOUT_BYTES` | `10485760` | Máximo de bytes em buffer do `stdout` por chamada (`1024`–`104857600`, padrão 10 MiB). |
| `MAX_PACKET_RESULTS` | `200` | Limite padrão de pacotes retornados em inspeções e buscas (`1`–`5000`). |
| `PCAP_ALLOWED_DIRECTORIES` | `./captures` | Lista separada por vírgula ou array JSON dos diretórios permitidos para leitura de PCAP/PCAPNG. |
| `OUTPUT_ALLOWED_DIRECTORY` | `./reports` | Diretório permitido para gravação de relatórios JSON e capturas pontuais. |
| `MAX_PCAP_FILE_SIZE_MB` | `500` | Tamanho máximo em MB (`1`–`10240`) permitido para leitura de PCAP/PCAPNG. |
| `RETENTION_DAYS` | `7` | Retenção em dias (`1`–`365`) para limpeza de sessões antigas. |
| `ENABLE_LIVE_CAPTURE` | `false` | Deve ser explicitamente `true` para habilitar captura ao vivo ou monitoramento contínuo. |
| `ALLOWED_CAPTURE_INTERFACES` | *(vazio)* | Lista separada por vírgula ou array JSON com nomes/IDs/índices permitidos, ou `*` / `all` para autorizar explicitamente todas as interfaces do host. |
| `MAX_CAPTURE_DURATION_SECONDS` | `60` | Limite máximo de duração (`1`–`3600` s) para sessões pontuais de `start_live_capture`. |
| `MAX_CAPTURE_FILE_SIZE_MB` | `50` | Limite máximo de tamanho em MB (`1`–`1024`) para sessões pontuais. |
| `MAX_CAPTURE_PACKETS` | `10000` | Limite máximo de pacotes (`1`–`1000000`) para sessões pontuais. |
| `MAX_CONCURRENT_CAPTURES` | `1` | Máximo de capturas pontuais simultâneas (`1`–`10`). |
| `BUFFER_ENABLED` | `true` | Habilita o gerenciador de buffer circular em anel para monitoramento contínuo. |
| `BUFFER_DIRECTORY` | `./buffer` | Diretório onde os segmentos rotativos `.pcapng` do buffer circular são gravados. |
| `BUFFER_RETENTION_MINUTES` | `60` | Janela de retenção em minutos (`1`–`10080`) para arquivos do buffer circular. |
| `BUFFER_ROTATION_SECONDS` | `60` | Intervalo de rotação em segundos (`5`–`3600` via config) de cada segmento em anel. |
| `BUFFER_MAX_SIZE_MB` | `2048` | Espaço máximo em MB (`10`–`102400`) reservado ao buffer circular. |
| `BUFFER_MAX_FILES` | `120` | Quantidade máxima de arquivos rotativos mantidos no disco (`2`–`10000`). |
| `CONTINUOUS_MONITORING_MAX_RESTARTS` | `3` | Máximo de reinícios automáticos (`0`–`20`) caso o processo de captura caia inesperadamente. |
| `AUTO_START_CONTINUOUS_MONITORING` | `false` | Inicia automaticamente o monitoramento contínuo ao subir o servidor MCP (exige `ENABLE_LIVE_CAPTURE=true`, `BUFFER_ENABLED=true` e `ALLOWED_CAPTURE_INTERFACES`). |
| `CONTINUOUS_MONITORING_INTERFACES` | *(vazio)* | Interfaces monitoradas automaticamente no boot (lista separada por vírgula, `*` / `all`, ou vazio para todas as interfaces da allowlist). |
| `LOG_LEVEL` | `INFO` | Nível de log (`DEBUG`, `INFO`, `WARNING`, `ERROR`, `CRITICAL`), emitido exclusivamente em `STDERR`. |
| `PORT_SCAN_PORT_THRESHOLD` | `20` | Portas distintas por origem para sinalizar varredura de portas (`>= 2`). |
| `DNS_ENTROPY_THRESHOLD` | `3.5` | Entropia de Shannon mínima em subdomínios para sinalizar possível tunelamento DNS (`0.0`–`8.0`). |
| `BEACON_JITTER_THRESHOLD` | `0.20` | Coeficiente de variação máximo (`std/média`) de intervalos para sinalizar beaconing (`0.0`–`1.0`). |
| `EXFIL_BYTES_THRESHOLD` | `1048576` | Limiar de bytes de saída (interno → externo) para sinalizar possível exfiltração (`>= 1024`). |
| `DOS_PPS_THRESHOLD` | `100` | Limiar de pacotes por segundo para sinalizar rajadas compatíveis com DoS (`>= 1`). |
| `LATERAL_MOVEMENT_HOST_THRESHOLD` | `5` | Destinos internos distintos em portas administrativas (`22, 135, 139, 445, 3389, 5985, 5986`) (`>= 2`). |

Veja todas as regras de validação e recomendações de ajuste em [docs/configuration.md](docs/configuration.md).

---

## Como Executar o Servidor (STDIO)

O servidor opera exclusivamente sobre transporte **STDIO** (`STDOUT` é reservado estritamente para mensagens JSON-RPC do MCP; todos os logs e eventos de auditoria vão para `STDERR`):

```bash
# Pelo script instalado:
mcp-wireshark-enterprise

# Ou diretamente como módulo Python:
python -m mcp_wireshark_enterprise
```

> **Dica:** executar `mcp-wireshark-enterprise` diretamente no terminal fará o processo aguardar mensagens JSON-RPC na `STDIN`. Em uso normal, configure seu cliente MCP para iniciá-lo automaticamente.

---

## Como Conectar a um Cliente MCP (STDIO)

### Antigravity (`mcp_config.json`) — Exemplo Windows (Apenas Análise Offline / Padrão Seguro)

```json
{
  "mcpServers": {
    "wireshark-enterprise": {
      "command": "C:\\caminho\\para\\mcp-wireshark-enterprise\\.venv\\Scripts\\python.exe",
      "args": ["-m", "mcp_wireshark_enterprise"],
      "env": {
        "TSHARK_PATH": "C:\\Program Files\\Wireshark\\tshark.exe",
        "PCAP_ALLOWED_DIRECTORIES": "C:\\forensics\\captures",
        "OUTPUT_ALLOWED_DIRECTORY": "C:\\forensics\\reports",
        "ENABLE_LIVE_CAPTURE": "false",
        "LOG_LEVEL": "INFO"
      }
    }
  }
}
```

### Antigravity (`mcp_config.json`) — Exemplo Windows 10/11 com Monitoramento Contínuo Automático

```json
{
  "mcpServers": {
    "wireshark-enterprise": {
      "command": "C:\\caminho\\para\\mcp-wireshark-enterprise\\.venv\\Scripts\\python.exe",
      "args": ["-m", "mcp_wireshark_enterprise"],
      "env": {
        "TSHARK_PATH": "C:\\Program Files\\Wireshark\\tshark.exe",
        "PCAP_ALLOWED_DIRECTORIES": "C:\\forensics\\captures",
        "OUTPUT_ALLOWED_DIRECTORY": "C:\\forensics\\reports",
        "BUFFER_ENABLED": "true",
        "BUFFER_DIRECTORY": "C:\\forensics\\buffer",
        "BUFFER_RETENTION_MINUTES": "60",
        "BUFFER_ROTATION_SECONDS": "60",
        "BUFFER_MAX_SIZE_MB": "2048",
        "BUFFER_MAX_FILES": "120",
        "CONTINUOUS_MONITORING_MAX_RESTARTS": "3",
        "ENABLE_LIVE_CAPTURE": "true",
        "ALLOWED_CAPTURE_INTERFACES": "*",
        "AUTO_START_CONTINUOUS_MONITORING": "true",
        "CONTINUOUS_MONITORING_INTERFACES": "*",
        "LOG_LEVEL": "INFO"
      }
    }
  }
}
```

> **Nota para Windows 10/11 + Npcap:** para capturar sem Administrador, instale o Npcap sem restringir o acesso apenas a Administradores, verifique se o serviço `npcap` está ativo e garanta que `dumpcap.exe` esteja ao lado do `tshark.exe`. Caso queira restringir a uma única interface, troque `"*"` pelo nome exato retornado por `list_capture_interfaces()` (por exemplo, `"Ethernet"`, `"Wi-Fi"` ou `"\\Device\\NPF_Loopback"`).

![Microsoft Entra ID App Registration](docs/w1.png)

IMAGEM EXEMPLO 1

![Microsoft Entra ID App Registration](docs/w2.png)

IMAGEM EXEMPLO 2

### Claude Desktop / Cliente MCP Genérico — Exemplo Linux / macOS

```json
{
  "mcpServers": {
    "wireshark-enterprise": {
      "command": "/opt/mcp-wireshark-enterprise/.venv/bin/python",
      "args": ["-m", "mcp_wireshark_enterprise"],
      "env": {
        "PCAP_ALLOWED_DIRECTORIES": "/var/forensics/captures",
        "OUTPUT_ALLOWED_DIRECTORY": "/var/forensics/reports",
        "ENABLE_LIVE_CAPTURE": "false",
        "LOG_LEVEL": "INFO"
      }
    }
  }
}
```

Consulte [docs/mcp-integration.md](docs/mcp-integration.md) para guias completos de Antigravity, Claude Desktop e clientes Python (`mcp.client.stdio`).

---

## Exemplos de Utilização

### 1. Fluxo de Análise Forense de PCAP Offline

1. Verifique o ambiente local:
   - `get_wireshark_environment()`
2. Registre integridade (SHA-256) e visão geral do arquivo:
   - `get_capture_file_info(file_path="./captures/incidente.pcapng")`
   - `analyze_capture(file_path="./captures/incidente.pcapng")`
3. Inspecione protocolos ou aplique display filters validados:
   - `analyze_dns(file_path="./captures/incidente.pcapng")`
   - `filter_packets(file_path="./captures/incidente.pcapng", display_filter="dns.flags.rcode == 3", limit=50)`
4. Gere relatório técnico e exporte JSON redigido:
   - `generate_network_report(file_path="./captures/incidente.pcapng")`
   - `export_analysis_json(output_filename="relatorio-incidente.json", file_path="./captures/incidente.pcapng")`

### 2. Fluxo de Threat Hunting Multi-Sinal

1. Execute a correlação completa sobre todos os analisadores e 6 detectores:
   - `correlate_network_threats(file_path="./captures/suspeito.pcap")`
2. Pivote em IPs ou domínios identificados:
   - `search_ip_in_capture(file_path="./captures/suspeito.pcap", ip_address="192.168.10.50")`
   - `search_domain_in_capture(file_path="./captures/suspeito.pcap", domain="tunnel.example.invalid")`
3. Gere um resumo executivo usando o `analysis_id` retornado:
   - `generate_executive_report(analysis_id="<analysis_id>")`

### 3. Fluxo de Captura ao Vivo Pontual (Gated)

1. Habilite `ENABLE_LIVE_CAPTURE=true` e liste a interface permitida em `ALLOWED_CAPTURE_INTERFACES`:
   ```env
   ENABLE_LIVE_CAPTURE=true
   ALLOWED_CAPTURE_INTERFACES=eth0
   MAX_CAPTURE_DURATION_SECONDS=60
   MAX_CAPTURE_PACKETS=10000
   ```
2. Liste as interfaces e confirme `allowlisted: true`:
   - `list_capture_interfaces()`
3. Inicie uma captura limitada com `authorized=True` e filtro BPF opcional:
   - `start_live_capture(interface_id="eth0", authorized=True, duration_seconds=30, max_packets=2000, capture_filter="tcp port 443")`
4. Acompanhe, encerre e analise o `.pcapng` gerado em `OUTPUT_ALLOWED_DIRECTORY`:
   - `get_live_capture_status(capture_id="<capture_id>")`
   - `stop_live_capture(capture_id="<capture_id>")`
   - `analyze_live_capture(capture_id="<capture_id>", analysis_type="full")`

### 4. Fluxo de Monitoramento Contínuo e Consulta dos Últimos Minutos

O monitoramento contínuo executa `dumpcap` (preferencial) ou `tshark` em segundo plano com rotação nativa em anel (`-b duration:<rotation_seconds>` e `-b files:<max_files>` gravando `continuous_*.pcapng` em `BUFFER_DIRECTORY`). Um watchdog verifica a cada 2 segundos a saúde do processo, aplica retenção (`BUFFER_RETENTION_MINUTES`), limite de espaço (`BUFFER_MAX_SIZE_MB`) e quantidade de arquivos (`BUFFER_MAX_FILES`) — protegendo o arquivo ativo em escrita e arquivos travados por análises concorrentes — e realiza recuperação limitada após falhas (`CONTINUOUS_MONITORING_MAX_RESTARTS`).

1. Garanta `ENABLE_LIVE_CAPTURE=true`, `BUFFER_ENABLED=true` e interface(s) liberada(s) em `ALLOWED_CAPTURE_INTERFACES`.
2. Inicie manualmente (ou habilite `AUTO_START_CONTINUOUS_MONITORING=true` para iniciar no boot):
   - `start_continuous_monitoring(interface_id="all", authorized=True)` *(ou informe uma interface específica, como `"Ethernet"` ou `"\\Device\\NPF_Loopback"`)*
3. Verifique estado, PID, tempo ativo e cobertura do buffer:
   - `get_monitoring_status()`
4. Consulte janelas recentes de 5 ou 15 minutos mesmo com a captura em andamento:
   - `analyze_recent_traffic(minutes=5, focus="all")`
   - `get_recent_network_connections(minutes=5, protocol="all", limit=50)`
   - `get_recent_network_alerts(minutes=15, min_severity="medium")`
5. Encerre o monitoramento de forma limpa quando desejar:
   - `stop_continuous_monitoring()`

> **Aviso de Histórico Parcial:** se o buffer circular ainda possuir menos tempo gravado que o solicitado (por exemplo, monitoramento iniciado há 2 minutos e consulta com `minutes=5`), a resposta retorna normalmente com `actual_available_minutes`, `has_sufficient_history=false` e explicação explícita em `partial_history_reason` e `limitations`.

---

## Catálogo Completo de Ferramentas MCP (39 Ferramentas)

### Grupo A: Diagnóstico e Ambiente (3)

| Ferramenta | Parâmetros | Finalidade |
| --- | --- | --- |
| `get_tshark_version` | *(nenhum)* | Retorna caminho do `tshark`, versão instalada e metadados de Npcap/libpcap. |
| `get_wireshark_environment` | *(nenhum)* | Verifica `tshark`, `dumpcap`, `capinfos`, permissões de captura do SO e limites da política ativa sem capturar pacotes. |
| `list_capture_interfaces` | *(nenhum)* | Lista interfaces disponíveis (`tshark -D`) com status de allowlist e disponibilidade de captura ao vivo. |

### Grupo B: Análise PCAP/PCAPNG e Hierarquia de Protocolos (5)

| Ferramenta | Parâmetros | Finalidade |
| --- | --- | --- |
| `get_capture_file_info` | `file_path: str` | Retorna hash SHA-256, tamanhos, encapsulamento, quantidade de pacotes e duração da captura. |
| `analyze_capture` | `file_path: str` | Executa triagem geral: metadados, hierarquia de protocolos, principais IPs/portas e indicadores iniciais de anomalia. |
| `get_packet_details` | `file_path: str`, `packet_numbers: list[int] \| None = None`, `fields: list[str] \| None = None`, `limit: int \| None = None` | Inspeciona pacotes com paginação, campos `-e` validados e redação automática de dados sensíveis. |
| `filter_packets` | `file_path: str`, `display_filter: str`, `limit: int \| None = None` | Aplica display filters (`-Y`) estritamente validados com limite de saída e redação. |
| `get_protocol_hierarchy` | `file_path: str` | Extrai distribuição de quadros e bytes por protocolo (`-z io,phs`). |

### Grupo C: Redes e Analisadores de Protocolo (6)

| Ferramenta | Parâmetros | Finalidade |
| --- | --- | --- |
| `get_conversations` | `file_path: str`, `protocol: str = "all"`, `limit: int \| None = None` | Lista conversações (`all`, `ip`, `ipv6`, `tcp`, `udp`, `eth`) ordenadas por volume. |
| `get_endpoints` | `file_path: str`, `endpoint_type: str = "all"`, `limit: int \| None = None` | Consolida estatísticas de endpoints (`all`, `ip`, `ipv6`, `tcp`, `udp`, `eth`) ordenadas por volume. |
| `analyze_dns` | `file_path: str` | Analisa consultas DNS, códigos de resposta (`NXDOMAIN`/`SERVFAIL`), tipos de registro, top domínios e padrões suspeitos. |
| `analyze_tcp` | `file_path: str` | Analisa conexões TCP, handshakes SYN/ACK, resets, retransmissões e janelas zero. |
| `analyze_tls` | `file_path: str` | Analisa metadados visíveis de handshake TLS (versões, cipher suites, SNI, ALPN, SANs de certificado) sem descriptografia. |
| `analyze_http` | `file_path: str` | Analisa métodos HTTP, hosts, URLs e códigos de resposta com mascaramento automático de credenciais, cookies e tokens. |

### Grupo D: Threat Hunting e Detecção de Anomalias (4)

| Ferramenta | Parâmetros | Finalidade |
| --- | --- | --- |
| `search_ip_in_capture` | `file_path: str`, `ip_address: str`, `limit: int \| None = None` | Pesquisa pacotes e conversações envolvendo um endereço IPv4 ou IPv6 validado. |
| `search_domain_in_capture` | `file_path: str`, `domain: str`, `limit: int \| None = None` | Pesquisa ocorrências em DNS, HTTP Host e TLS SNI para um domínio validado. |
| `search_indicator_in_capture` | `file_path: str`, `indicator: str`, `indicator_type: str \| None = None`, `limit: int \| None = None` | Pesquisa IOCs (`ip`, `domain`, `mac`, `port`, `uri` ou `protocol`; detecção automática se omitido). |
| `detect_network_anomalies` | `file_path: str` | Executa baseline estatístico e detecção de anomalias (outliers de volume, rajadas PPS, fan-out de portas e erros de protocolo). |

### Grupo E: Captura ao Vivo Controlada (4)

| Ferramenta | Parâmetros | Finalidade |
| --- | --- | --- |
| `start_live_capture` | `interface_id: str`, `authorized: bool = False`, `duration_seconds: int \| None = None`, `max_packets: int \| None = None`, `max_file_size_mb: int \| None = None`, `capture_filter: str \| None = None` | Inicia captura pontual limitada em interface permitida (exige `ENABLE_LIVE_CAPTURE=true` e `authorized=True`). |
| `get_live_capture_status` | `capture_id: str` | Consulta estado (`pending`, `running`, `stopped`, `completed`, `failed`, `timeout`), pacotes e tamanho do arquivo. |
| `stop_live_capture` | `capture_id: str` | Encerra a sessão ativa e coleta estatísticas finais do arquivo gravado. |
| `analyze_live_capture` | `capture_id: str`, `analysis_type: str = "full"` | Analisa a captura da sessão (durante ou após o encerramento) com `full`, `overview`, `capture`, `file_info`, `dns`, `tcp`, `udp`, `tls`, `http`, `anomalies`, `port_scanning`, `c2_beaconing`, `dns_tunneling`, `data_exfiltration`, `lateral_movement` ou `dos_patterns`. |

### Grupo F: Relatórios SOC / Executivos e Exportação (3)

| Ferramenta | Parâmetros | Finalidade |
| --- | --- | --- |
| `generate_network_report` | `file_path: str \| None = None`, `analysis_id: str \| None = None`, `title: str \| None = None` | Gera relatório técnico estruturado (`TechnicalReport`) + Markdown a partir de um PCAP ou `analysis_id`. |
| `generate_executive_report` | `file_path: str \| None = None`, `analysis_id: str \| None = None`, `title: str \| None = None` | Gera relatório executivo orientado a risco (`ExecutiveReport`) + resumo Markdown. |
| `export_analysis_json` | `output_filename: str`, `file_path: str \| None = None`, `analysis_id: str \| None = None`, `overwrite: bool = False` | Exporta resultado redigido em JSON estritamente dentro de `OUTPUT_ALLOWED_DIRECTORY`. |

### Grupo G: Detecção Avançada TCP/UDP e Correlação (8)

| Ferramenta | Parâmetros | Finalidade |
| --- | --- | --- |
| `detect_port_scanning` | `file_path: str` | Detecta varreduras TCP SYN, RST e UDP comparando contra `PORT_SCAN_PORT_THRESHOLD`. |
| `detect_c2_beaconing` | `file_path: str` | Identifica conexões periódicas e consistência de payload via `BEACON_JITTER_THRESHOLD` (explicitando que periodicidade isolada não prova C2). |
| `detect_dns_tunneling` | `file_path: str` | Detecta subdomínios de alta entropia (`DNS_ENTROPY_THRESHOLD`), rótulos longos e excesso de consultas TXT/NULL, explicando falsos positivos. |
| `detect_data_exfiltration` | `file_path: str` | Identifica transferências volumosas de saída (interno → externo) acima de `EXFIL_BYTES_THRESHOLD`. |
| `detect_lateral_movement` | `file_path: str` | Identifica comunicação interno → interno em múltiplas máquinas em portas administrativas (`22, 135, 139, 445, 3389, 5985, 5986`). |
| `detect_dos_patterns` | `file_path: str` | Detecta rajadas de alto PPS (`DOS_PPS_THRESHOLD`) e padrões compatíveis com SYN flood de forma estritamente defensiva. |
| `analyze_tcp_udp_behavior` | `file_path: str` | Combina métricas de TCP/UDP com análise estatística de comportamento de tráfego. |
| `correlate_network_threats` | `file_path: str` | Executa captura, protocolos, anomalias e os 6 detectores, consolidando achados em clusters de investigação sem duplicidade. |

### Grupo H: Monitoramento Contínuo e Análise Temporal (6)

| Ferramenta | Parâmetros | Finalidade |
| --- | --- | --- |
| `start_continuous_monitoring` | `interface_id: str = "all"`, `authorized: bool = False`, `capture_filter: str \| None = None`, `rotation_seconds: int \| None = None`, `retention_minutes: int \| None = None`, `max_size_mb: int \| None = None`, `max_files: int \| None = None` | Inicia captura contínua em anel sobre uma, várias ou todas as interfaces permitidas (`"all"` / `"*"`, lista separada por vírgula ou ID único). Exige `BUFFER_ENABLED=true`, `ENABLE_LIVE_CAPTURE=true` e `authorized=True`. |
| `stop_continuous_monitoring` | *(nenhum)* | Encerra o processo Dumpcap/TShark e o watchdog de monitoramento preservando os segmentos já gravados no buffer até o vencimento da retenção. |
| `get_monitoring_status` | *(nenhum)* | Retorna estado (`idle`, `running`, `recovering`, `stopping`, `stopped`, `failed`), interfaces monitoradas, tempo ativo, PID, reinícios e cobertura do buffer circular. |
| `analyze_recent_traffic` | `minutes: int = 5`, `focus: str = "all"` | Recorta e analisa os últimos `minutes` (`1`–`10080`) do buffer circular com `all` (correlação completa + resumo) ou foco específico (`overview`, `dns`, `tcp`, `udp`, `tls`, `http`, `anomalies`, `port_scanning`, `c2_beaconing`, `dns_tunneling`, `data_exfiltration`, `lateral_movement`, `dos_patterns`). |
| `get_recent_network_connections` | `minutes: int = 5`, `ip_address: str \| None = None`, `port: int \| None = None`, `protocol: str = "all"`, `limit: int \| None = None` | Lista conversações recentes nos últimos `minutes` (`1`–`10080`), filtráveis por IP, porta (`1`–`65535`) e protocolo (`all`, `tcp`, `udp`). |
| `get_recent_network_alerts` | `minutes: int = 15`, `min_severity: str \| None = None` | Retorna alertas deduplicados na janela de `minutes` (`1`–`10080`), filtráveis por severidade mínima (`informational`, `low`, `medium`, `high`, `critical`), analisando o buffer automaticamente se ainda não houver execução recente. |

---

## Catálogo de Resources MCP (4 Resources)

| URI do Resource | Nome | MIME Type | Descrição |
| --- | --- | --- | --- |
| `wireshark://environment` | `wireshark_environment` | `application/json` | Snapshot sanitizado da disponibilidade de TShark/Dumpcap/Capinfos, permissões e política ativa. |
| `wireshark://capabilities` | `wireshark_capabilities` | `application/json` | Capacidades do servidor, guardrails, formatos suportados (`pcap`, `pcapng`), thresholds e limitações. |
| `wireshark://sessions` | `wireshark_sessions` | `application/json` | Sessões de captura pontual, estado do monitoramento contínuo, status do buffer circular e resumo de análises recentes (sem payloads brutos). |
| `wireshark://analysis` | `wireshark_analysis` | `application/json` | Índice sanitizado dos `AnalysisRecord` armazenados em memória com severidades e contagens de achados. |

---

## Catálogo de Prompts MCP (5 Prompts)

| Nome do Prompt | Parâmetros | Finalidade |
| --- | --- | --- |
| `investigate_network_traffic` | `file_path`, `focus_ip`, `incident_context` | Triagem inicial guiada (`get_capture_file_info` → `analyze_capture` → `get_protocol_hierarchy` → `get_conversations`/`get_endpoints` → `correlate_network_threats`). |
| `analyze_pcap_forensics` | `file_path`, `focus_ip`, `domain`, `incident_context` | Investigação forense aprofundada com hashes SHA-256, correlação multi-sinal, DNS/TCP/TLS/HTTP, pivô por IOC e `generate_network_report`. |
| `investigate_dns_anomalies` | `file_path`, `domain`, `incident_context` | Investigação focada em DNS combinando `analyze_dns`, `detect_dns_tunneling`, `search_domain_in_capture`, `filter_packets` e `correlate_network_threats`. |
| `investigate_tcp_connections` | `file_path`, `focus_ip`, `incident_context` | Investigação de transporte combinando `analyze_tcp`, `analyze_tcp_udp_behavior`, `get_conversations` e detectores de varredura/beaconing/movimento lateral/DoS. |
| `generate_soc_network_report` | `file_path`, `analysis_id`, `report_type`, `output_filename`, `incident_context` | Consolidação de achados em relatório técnico (`network`) ou executivo (`executive`) com exportação JSON redigida opcional. |

---

## Limitações Técnicas e Analíticas

- **Heurísticas não são prova de comprometimento:** todas as detecções (port scan, C2 beaconing, tunelamento DNS, exfiltração, movimento lateral, DoS e anomalias estatísticas) são indicadores heurísticos baseados em metadados de pacotes e fluxos. Tráfego legítimo (monitoramento, backups, CDNs, rotinas administrativas) pode acionar limiares e exige validação em endpoint/logs.
- **Sem descriptografia TLS automática:** `analyze_tls` inspeciona apenas metadados em texto claro de handshake (versão TLS, cipher suite, SNI, ALPN, SANs de certificado). Payloads criptografados nunca são descriptografados e flags `-o` / `-X` do TShark são bloqueadas pelo `process_security`.
- **Sem Threat Intelligence ou reputação de IP externa:** o servidor não faz consultas externas e nunca inventa reputação de IP, geolocalização ou atribuição de atores.
- **Captura ao vivo desabilitada por padrão:** `ENABLE_LIVE_CAPTURE=false` e `ALLOWED_CAPTURE_INTERFACES` vazio por padrão evitam capturas acidentais até configuração explícita.
- **Execução limitada e janelas parciais:** leituras e `stdout` possuem limites (`MAX_PACKET_RESULTS`, `MAX_STDOUT_BYTES`, `TSHARK_TIMEOUT_SECONDS`, `MAX_PCAP_FILE_SIZE_MB`) sinalizados com `truncated=True`. Consultas temporais retornam `has_sufficient_history=false` e `partial_history_reason` quando há menos de `90%` da janela solicitada no buffer.

---

## Segurança e Privacidade

O `mcp-wireshark-enterprise` trata tanto arquivos PCAP quanto argumentos enviados por LLMs como **entradas não confiáveis**:
- Allowlist de diretórios, bloqueio de `..` (path traversal), checagem de symlinks e verificação de cabeçalho mágico PCAP/PCAPNG
- Separação e validação estrita de display filters (`-Y`) vs. capture filters BPF (`-f`)
- Execução segura de subprocessos (`shell=False`, bloqueio de `-X`/`-o`/`-C`/`--lua-script`/`--pref`, grupos de processo isolados e limpeza completa da árvore de processos)
- Logs JSON exclusivamente em `STDERR` com redação automática de credenciais, cookies e payloads brutos

Consulte o modelo de ameaças completo e a política de divulgação responsável em [SECURITY.md](SECURITY.md).

---

## Troubleshooting

| Sintoma / Erro | Causa Provável | Resolução |
| --- | --- | --- |
| `TSHARK_NOT_FOUND` | `tshark` não está no `PATH` nem nos diretórios padrão do SO. | Instale o Wireshark/TShark e defina `TSHARK_PATH` no `.env` ou no `mcp_config.json` (ex.: `C:\Program Files\Wireshark\tshark.exe` ou `/usr/bin/tshark`). |
| `PATH_SECURITY_ERROR` ("outside configured allowed directories") | O arquivo está fora de `PCAP_ALLOWED_DIRECTORIES` ou usa `..`/symlink escapando da pasta permitida. | Mova o arquivo para um diretório autorizado (padrão `./captures`) ou adicione o diretório em `PCAP_ALLOWED_DIRECTORIES`. |
| `CAPTURE_DISABLED` (`ENABLE_LIVE_CAPTURE=false` ou `BUFFER_ENABLED=false`) | Captura ao vivo ou buffer circular desativado na configuração. | Configure `ENABLE_LIVE_CAPTURE=true` (e `BUFFER_ENABLED=true`), libere a(s) interface(s) em `ALLOWED_CAPTURE_INTERFACES` e informe `authorized=True`. |
| `ACCESS_CONTROL_ERROR` ("not in ALLOWED_CAPTURE_INTERFACES") | Interface não liberada na allowlist ou `authorized` omitido/`False`. | Liste com `list_capture_interfaces()`, adicione o nome/ID (ou `*`) em `ALLOWED_CAPTURE_INTERFACES` e passe `authorized=True`. |
| Erro de Npcap / permissão na captura ao vivo | Npcap ausente/restrito a Administradores no Windows, ou `dumpcap` sem capabilities/grupo `wireshark` no Linux. | Execute `get_wireshark_environment()` e siga as instruções de permissão do seu SO acima. |
| `CAPTURE_SESSION_ERROR` ("Continuous monitoring is already active") | `start_continuous_monitoring` chamado com monitoramento já ativo (`running`, `recovering` ou `stopping`). | Consulte `get_monitoring_status()` e execute `stop_continuous_monitoring()` antes de reiniciar em outra interface. |
| `has_sufficient_history: false` em consultas temporais | O monitoramento iniciou há pouco tempo, atingiu retenção/limite ou estava parado. | Aguarde o acúmulo do histórico ou aumente `BUFFER_RETENTION_MINUTES` / `BUFFER_MAX_SIZE_MB` / `BUFFER_MAX_FILES`. |
| `VALIDATION_ERROR` ("valid PCAP or PCAPNG magic header") ou `TSHARK_EXECUTION_ERROR` | Arquivo vazio, corrompido, truncado ou maior que `MAX_PCAP_FILE_SIZE_MB`. | Valide a integridade localmente com `capinfos` / `tshark -r <arquivo>`, ou aumente `MAX_PCAP_FILE_SIZE_MB`. |
| `FILTER_VALIDATION_ERROR` em captura ao vivo | Sintaxe de display filter (ex.: `http.request`, `tcp.port == 443`) passada para `capture_filter` (BPF). | Use sintaxe libpcap BPF em `capture_filter` (ex.: `tcp port 443 and host 10.0.0.1`) e use sintaxe `-Y` apenas em `filter_packets`. |

---

▶️ **[Clique aqui para assistir ao vídeo completo no Google Drive Assiste em Full Hd (1080P)](https://drive.google.com/file/d/1k0oyx_w5ML8HQQ2pzY7KfkMfZUYGVLFI/view?usp=drive_link)**


## Índice de Documentação

- [Arquitetura e Fluxo de Dados](docs/architecture.md)
- [Referência de Configuração](docs/configuration.md)
- [Guia de Integração com Clientes MCP](docs/mcp-integration.md)
- [Testes, Fixtures e Verificações CI/Security](docs/testing.md)
- [Política de Segurança e Modelo de Ameaças](SECURITY.md)
- [Licença (MIT)](LICENSE)
