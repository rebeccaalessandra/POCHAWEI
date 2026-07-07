"""
Atarr.IA :: Solve  —  Servidor MCP da Northbound FusionSolar (Huawei)
=====================================================================
Expoe os dados ao vivo das 4 usinas Solve como FERRAMENTAS (tools) que o
Claude Desktop pode chamar durante a conversa. Reaproveita a logica de
login/token/rate-limit ja validada no fusionsolar_explorer.py.

Ferramentas expostas:
  - listar_usinas()              -> metadados das usinas (codigo, nome, capacidade, endereco)
  - snapshot_ao_vivo()           -> KPIs em tempo real das 4 usinas numa UNICA chamada
  - dispositivos(usina)          -> inversores/loggers de uma usina (contagem + modelos)
  - saude_inversores(usina)      -> inversores online/offline + potencia ativa agora
  - geracao_mensal_historico()   -> serie dia-a-dia do mes + PR (performance ratio)

Boas praticas:
  - Credenciais via .env (FS_API_USER / FS_API_PASS) -> nada hardcoded.
  - Caminhos resolvidos relativos a ESTE arquivo (Claude Desktop lanca de cwd
    imprevisivel) -> .env e cache de token sempre encontrados.
  - Cache de token em disco + cache de snapshot (60s) -> respeita o rate limit
    da Northbound mesmo se o Claude chamar varias vezes na mesma conversa.
  - 1 chamada getStationRealKpi para TODAS as usinas (economia de rate limit).

Setup (no venv do projeto):
  pip install "mcp[cli]" requests
Depois adicione este servidor ao claude_desktop_config.json (ver instrucoes
que acompanham o arquivo) e reinicie o Claude Desktop.
"""

import os
import json
import time
import threading
from pathlib import Path
from datetime import datetime

import requests
from mcp.server.fastmcp import FastMCP

# --------------------------------------------------------------------------- #
# Configuracao — tudo resolvido relativo a ESTE arquivo (cwd e imprevisivel
# quando o Claude Desktop lanca o processo).
# --------------------------------------------------------------------------- #

BASE_DIR = Path(__file__).resolve().parent


def _load_dotenv(path: Path) -> None:
    """Carrega um .env simples (KEY=VALUE por linha), sem dependencia externa."""
    if not path.exists():
        return
    for line in path.read_text(encoding="utf-8").splitlines():
        line = line.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        key, _, value = line.partition("=")
        # sobrescreve mesmo se ja existir no ambiente (evita surpresa de sessao)
        os.environ[key.strip()] = value.strip().strip('"').strip("'")


_load_dotenv(BASE_DIR / ".env")

BASE_URL = os.environ.get("FS_BASE_URL", "https://la5.fusionsolar.huawei.com").rstrip("/")
API_USER = os.environ.get("FS_API_USER")
API_PASS = os.environ.get("FS_API_PASS")

TOKEN_CACHE = BASE_DIR / ".fs_token.json"
TOKEN_TTL_S = 25 * 60          # token vale ~30min; renova com folga
SNAPSHOT_TTL_S = 300           # 5 min: casa com o ritmo de atualizacao da Huawei
DEVICE_TTL_S = 3600            # dispositivos/inversores mudam raro: cache 1h

# JSON de tempo real gravado pela task do Action.NET (a cada 5 min).
# A snapshot_ao_vivo le DESTE arquivo (local, instantaneo) em vez da API,
# evitando competir com a task pelo rate limit da Northbound.
DADOS_JSON = BASE_DIR / "dados_usinas.json"

# real_health_state: 1=desconectado, 2=falha, 3=normal
HEALTH = {1: "desconectado", 2: "falha", 3: "normal"}

# getDevRealKpi -> run_state do inversor: 0=desconectado, 1=online
RUN_STATE = {0: "offline", 1: "online"}

# nome amigavel -> usado para casar o plantName com um rotulo curto
def _rotulo(nome: str) -> str:
    n = (nome or "").upper()
    if "TAMBASINHA" in n or "TAMIG" in n:
        return "Tambasinha"
    if "GIMAT" in n:
        return "Gimat"
    if "G1" in n:
        return "Tambasa G1"
    if "G2" in n:
        return "Tambasa G2"
    return nome


# --------------------------------------------------------------------------- #
# Cliente da Northbound (login + cache de token + relogin/rate-limit)
# --------------------------------------------------------------------------- #

class FusionSolar:
    RELOGIN_CODE = 305
    RATE_CODES = {407, 429}

    def __init__(self, base_url, user, password):
        if not user or not password:
            raise RuntimeError("Credenciais ausentes: defina FS_API_USER e FS_API_PASS no .env.")
        self.base_url = base_url
        self.user = user
        self.password = password
        self.session = requests.Session()
        self.session.headers.update({"Content-Type": "application/json"})
        self.token = None
        self._lock = threading.Lock()

    def _load_cached_token(self) -> bool:
        if not TOKEN_CACHE.exists():
            return False
        try:
            cached = json.loads(TOKEN_CACHE.read_text())
            if time.time() - cached.get("ts", 0) < TOKEN_TTL_S and cached.get("token"):
                self.token = cached["token"]
                self.session.headers["XSRF-TOKEN"] = self.token
                return True
        except Exception:
            pass
        return False

    def login(self, force: bool = False) -> str:
        if not force and self._load_cached_token():
            return self.token
        r = self.session.post(
            f"{self.base_url}/thirdData/login",
            json={"userName": self.user, "systemCode": self.password},
            timeout=20,
        )
        token = r.headers.get("xsrf-token") or r.headers.get("XSRF-TOKEN")
        if not token:
            raise RuntimeError(f"Login sem token. status={r.status_code} body={r.text[:200]}")
        self.token = token
        self.session.headers["XSRF-TOKEN"] = token
        try:
            TOKEN_CACHE.write_text(json.dumps({"token": token, "ts": time.time()}))
        except Exception:
            pass
        return token

    def post(self, endpoint: str, payload: dict, _retries: int = 1) -> dict:
        with self._lock:
            if self.token is None:
                self.login()
            r = self.session.post(f"{self.base_url}/thirdData/{endpoint}", json=payload, timeout=30)
            try:
                data = r.json()
            except ValueError:
                raise RuntimeError(f"{endpoint}: resposta nao-JSON ({r.status_code})")

            fail = data.get("failCode", 0)
            if data.get("success") is False or fail not in (0, None):
                if fail == self.RELOGIN_CODE and _retries > 0:
                    self.login(force=True)
                    return self.post(endpoint, payload, _retries - 1)
                # RATE LIMIT: NAO espera minutos (isso trava o Claude e da timeout).
                # Espera curta 1x; se persistir, devolve mensagem clara na hora.
                if fail in self.RATE_CODES:
                    if _retries > 0:
                        time.sleep(5)
                        return self.post(endpoint, payload, _retries - 1)
                    raise RuntimeError(
                        "Rate limit da FusionSolar (407). A conta esta sendo usada "
                        "por outra fonte ao mesmo tempo (ex.: a task do Action.NET). "
                        "Aguarde ~1 min e tente de novo, ou pause a coleta do Action.NET."
                    )
                raise RuntimeError(f"{endpoint} falhou: failCode={fail} msg={data.get('message')}")
            return data


# --------------------------------------------------------------------------- #
# Caches em memoria (vida do processo)
# --------------------------------------------------------------------------- #

_fs = None
_plants_cache = None
_snapshot_cache = {"ts": 0, "data": None}


def _client() -> FusionSolar:
    global _fs
    if _fs is None:
        _fs = FusionSolar(BASE_URL, API_USER, API_PASS)
        _fs.login()
    return _fs


def _plants() -> list:
    """Lista de usinas (codigo, nome, capacidade, endereco). Cacheada: muda raro."""
    global _plants_cache
    if _plants_cache is not None:
        return _plants_cache
    fs = _client()
    # tenta /stations (novo, paginado); cai para getStationList (legado)
    try:
        data = fs.post("stations", {"pageNo": 1, "pageSize": 100})
        rows = (data.get("data") or {}).get("list") or []
        plants = [{"code": s.get("plantCode"), "name": s.get("plantName"),
                   "capacity_kwp": s.get("capacity"), "address": s.get("plantAddress")} for s in rows]
    except Exception:
        plants = []
    if not plants:
        data = fs.post("getStationList", {})
        rows = data.get("data") or []
        plants = [{"code": s.get("stationCode"), "name": s.get("stationName"),
                   "capacity_kwp": s.get("capacity"), "address": s.get("stationAddr")} for s in rows]
    for p in plants:
        p["rotulo"] = _rotulo(p["name"])
    _plants_cache = plants
    return plants


def _ler_json_local() -> dict:
    """Le o dados_usinas.json que a task do Action.NET grava a cada 5 min.
    Retorna dict com 'atualizado_em' e 'usinas'. Levanta erro amigavel se
    o arquivo nao existir ou estiver malformado."""
    try:
        raw = DADOS_JSON.read_text(encoding="utf-8")
    except FileNotFoundError:
        raise RuntimeError("Arquivo dados_usinas.json ainda nao existe. Confirme "
                           "que a task do Action.NET rodou pelo menos uma vez.")
    return json.loads(raw)


def _resolve_rotulo(usina: str, usinas_json: dict) -> str:
    """Casa o texto informado (nome, rotulo ou codigo) com uma chave do JSON."""
    chave = usina.strip().lower()
    for rot, u in usinas_json.items():
        if chave in rot.lower() or chave in str(u.get("codigo", "")).lower():
            return rot
    # tenta pelos apelidos conhecidos (G1/G2/tamig)
    apelido = _rotulo(usina)
    for rot in usinas_json:
        if apelido.lower() == rot.lower() or apelido.replace(" ", "").lower() == rot.replace(" ", "").lower():
            return rot
    return ""


# --------------------------------------------------------------------------- #
# Servidor MCP
# --------------------------------------------------------------------------- #

mcp = FastMCP("FusionSolar Atarr")


@mcp.tool()
def listar_usinas() -> list:
    """Lista as usinas solares da Solve com codigo, nome, capacidade instalada
    (kWp) e endereco. Use para saber quais usinas existem antes de pedir KPIs."""
    return _plants()


@mcp.tool()
def snapshot_ao_vivo() -> dict:
    """Retorna a geracao em tempo real de TODAS as usinas: geracao de hoje
    (kWh), do mes (kWh) e acumulada total (kWh), mais os totais somados.
    Le do arquivo local que a task do Action.NET atualiza a cada 5 min
    (instantaneo, sem tocar na API). Use para perguntas tipo 'como estao as
    usinas agora' ou 'quanto gerei hoje'.

    O campo 'atualizado_em' indica quando a task coletou por ultimo; se estiver
    muito antigo, a coleta do Action.NET pode estar parada."""
    try:
        raw = DADOS_JSON.read_text(encoding="utf-8")
    except FileNotFoundError:
        return {"erro": "Arquivo dados_usinas.json ainda nao existe. Confirme que a "
                        "task do Action.NET rodou pelo menos uma vez.",
                "caminho": str(DADOS_JSON)}
    except Exception as e:
        return {"erro": f"Falha ao ler dados_usinas.json: {e}", "caminho": str(DADOS_JSON)}

    try:
        dados = json.loads(raw)
    except json.JSONDecodeError as e:
        return {"erro": f"dados_usinas.json invalido (JSON malformado): {e}"}

    atualizado = dados.get("atualizado_em", "?")
    usinas_raw = dados.get("usinas", {})

    # alerta de frescor: se o dado for muito antigo, avisa (coleta pode ter parado)
    aviso = None
    try:
        ts = datetime.strptime(atualizado, "%Y-%m-%d %H:%M:%S")
        idade_min = (datetime.now() - ts).total_seconds() / 60
        if idade_min > 20:
            aviso = (f"Dado com {int(idade_min)} min (coleta a cada 5 min esperada). "
                     "A task do Action.NET pode estar parada.")
    except Exception:
        pass

    usinas = []
    tot_dia = tot_mes = tot_total = 0.0
    for rotulo, u in usinas_raw.items():
        dia = float(u.get("geracao_hoje") or 0)
        mes = float(u.get("geracao_mes") or 0)
        total = float(u.get("geracao_total") or 0)
        tot_dia += dia; tot_mes += mes; tot_total += total
        usinas.append({
            "usina": rotulo,
            "codigo": u.get("codigo"),
            "geracao_hoje_kwh": round(dia, 2),
            "geracao_mes_kwh": round(mes, 2),
            "geracao_total_kwh": round(total, 2),
        })

    result = {
        "atualizado_em": atualizado,
        "fonte": "Action.NET (arquivo local, atualizado a cada 5 min)",
        "totais": {
            "geracao_hoje_kwh": round(tot_dia, 2),
            "geracao_mes_kwh": round(tot_mes, 2),
            "geracao_total_kwh": round(tot_total, 2),
        },
        "usinas": usinas,
    }
    if aviso:
        result["aviso"] = aviso
    return result


@mcp.tool()
def dispositivos(usina: str = "") -> dict:
    """Lista os dispositivos (inversores e dataloggers) de uma usina: contagem
    de inversores, quantos online e os modelos. Le do arquivo local (rapido).
    Aceita nome ('Tambasinha', 'Gimat', 'Tambasa G1', 'Tambasa G2'), codigo
    ('NE=...') ou vazio para todas."""
    # modelos de inversor por usina (fixos - descobertos via getDevList, nao mudam)
    MODELOS = {
        "Tambasinha": {"SUN2000-215KTL-H0": 3, "SUN2000-40KTL-M3": 1},
        "Gimat": {"SUN2000-215KTL-H0": 4, "SUN2000-25KTL-M5": 1},
        "TambasaG1": {"SUN2000-100KTL-H1": 25},
        "TambasaG2": {"SUN2000-100KTL-H1": 16},
    }
    LOGGERS = {"Tambasinha": 1, "Gimat": 1, "TambasaG1": 1, "TambasaG2": 1}

    try:
        dados = _ler_json_local()
    except RuntimeError as e:
        return {"erro": str(e)}
    except json.JSONDecodeError as e:
        return {"erro": f"dados_usinas.json invalido: {e}"}

    usinas_json = dados.get("usinas", {})

    def _bloco(rot, u):
        return {
            "usina": rot,
            "codigo": u.get("codigo"),
            "inversores_total": u.get("inversores_total", 0),
            "inversores_online": u.get("inversores_online", 0),
            "modelos_inversor": MODELOS.get(rot, {}),
            "dataloggers": LOGGERS.get(rot, 0),
        }

    if usina.strip():
        rot = _resolve_rotulo(usina, usinas_json)
        if not rot:
            return {"erro": f"Usina '{usina}' nao encontrada. Opcoes: {list(usinas_json.keys())}"}
        return _bloco(rot, usinas_json[rot])

    return {"usinas": [_bloco(rot, u) for rot, u in usinas_json.items()]}


@mcp.tool()
def saude_inversores(usina: str = "") -> dict:
    """Verifica o estado dos inversores: quantos estao ONLINE vs OFFLINE, a
    potencia ativa total (kW) e a lista de inversores que cairam. Le do arquivo
    local que a task do Action.NET atualiza a cada 5 min (instantaneo, sem API).
    Aceita nome ('Tambasinha', 'Gimat', 'Tambasa G1', 'Tambasa G2'), codigo
    ('NE=...'), ou vazio para TODAS as usinas. Use para 'tem inversor caido?',
    'qual a potencia agora?' ou 'quantos inversores gerando na Tambasa G1?'."""
    try:
        dados = _ler_json_local()
    except RuntimeError as e:
        return {"erro": str(e)}
    except json.JSONDecodeError as e:
        return {"erro": f"dados_usinas.json invalido: {e}"}

    usinas_json = dados.get("usinas", {})
    atualizado = dados.get("atualizado_em", "?")

    def _bloco(rot, u):
        return {
            "usina": rot,
            "codigo": u.get("codigo"),
            "inversores_total": u.get("inversores_total", 0),
            "online": u.get("inversores_online", 0),
            "offline": u.get("inversores_offline", 0),
            "potencia_ativa_total_kw": round(float(u.get("potencia_ativa_kw") or 0), 3),
            "inversores_fora": u.get("inversores_fora", []),  # vazio = todos online
        }

    # usina especifica
    if usina.strip():
        rot = _resolve_rotulo(usina, usinas_json)
        if not rot:
            return {"erro": f"Usina '{usina}' nao encontrada. Opcoes: {list(usinas_json.keys())}"}
        r = _bloco(rot, usinas_json[rot])
        r["atualizado_em"] = atualizado
        return r

    # todas as usinas
    return {
        "atualizado_em": atualizado,
        "fonte": "Action.NET (arquivo local, atualizado a cada 5 min)",
        "usinas": [_bloco(rot, u) for rot, u in usinas_json.items()],
    }


@mcp.tool()
def geracao_mensal_historico(usina: str = "", mes: str = "") -> dict:
    """Retorna a serie DIA-A-DIA de geracao do mes (kWh) e o rendimento
    especifico (kWh/kWp) de uma ou de todas as usinas, usando getKpiStationDay.
    Serve para o relatorio mensal (aba Detalhe Diario) e para perguntas tipo
    'como foi a geracao dia a dia em junho' ou 'qual o rendimento da Tambasa G1'.
    Tambem traz o CO2 evitado por dia (toneladas).

    Parametros:
      usina: nome ('Tambasinha', 'Gimat', 'Tambasa G1', 'Tambasa G2') ou codigo
             ('NE=...'). Vazio = TODAS as usinas numa unica chamada.
      mes:   'AAAA-MM' (ex.: '2026-06'). Vazio = mes atual.

    Campos por dia: geracao (inverter_power / kWh), rendimento especifico
    (perpower_ratio = kWh/kWp), CO2 evitado (toneladas) e receita do dia."""
    plants = _plants()

    # resolve usina(s)-alvo
    if usina.strip():
        chave = usina.strip().lower()
        alvo = next((p for p in plants if chave in (p["code"] or "").lower()
                     or chave in (p["name"] or "").lower()
                     or chave in (p["rotulo"] or "").lower()), None)
        if not alvo:
            return {"erro": f"Usina '{usina}' nao encontrada. Use listar_usinas()."}
        codes = alvo["code"]
    else:
        codes = ",".join(p["code"] for p in plants if p["code"])

    # resolve o mes -> timestamp (ms) do 1o dia. getKpiStationDay usa
    # collectTime = qualquer instante do periodo; a API devolve o mes do dia.
    try:
        if mes.strip():
            ano, m = mes.split("-")
            base = datetime(int(ano), int(m), 1)
        else:
            hoje = datetime.now()
            base = datetime(hoje.year, hoje.month, 1)
    except Exception:
        return {"erro": "Parametro 'mes' invalido. Use o formato 'AAAA-MM', ex.: '2026-06'."}
    collect_ms = int(base.timestamp() * 1000)

    fs = _client()
    resp = fs.post("getKpiStationDay", {"stationCodes": codes, "collectTime": collect_ms})
    itens = resp.get("data") or []

    by_code = {p["code"]: p for p in plants}
    por_usina = {}
    for it in itens:
        code = it.get("stationCode")
        m = it.get("dataItemMap") or {}
        dia_ts = it.get("collectTime")
        try:
            dia_str = datetime.fromtimestamp((dia_ts or 0) / 1000).strftime("%Y-%m-%d")
        except Exception:
            dia_str = str(dia_ts)

        # campos REAIS do getKpiStationDay (confirmados no JSON bruto):
        # inverter_power=geracao, perpower_ratio=rendimento (kWh/kWp),
        # reduction_total_co2=CO2 evitado (t), power_profit=receita
        yld = m.get("perpower_ratio")
        registro = {
            "dia": dia_str,
            "geracao_kwh": round(float(m.get("inverter_power") or 0), 2),
            "rendimento_kwh_por_kwp": round(float(yld), 3) if yld is not None else None,
            "co2_evitado_t": round(float(m.get("reduction_total_co2") or 0), 3),
            "receita_rs": round(float(m.get("power_profit") or 0), 2),
        }
        rot = (by_code.get(code) or {}).get("rotulo") or code
        por_usina.setdefault(rot, {"codigo": code, "dias": []})
        por_usina[rot]["dias"].append(registro)

    # ordena os dias e calcula resumo por usina
    for rot, bloco in por_usina.items():
        bloco["dias"].sort(key=lambda d: d["dia"])
        total = round(sum(d["geracao_kwh"] for d in bloco["dias"]), 2)
        co2 = round(sum(d["co2_evitado_t"] for d in bloco["dias"]), 3)
        ylds = [d["rendimento_kwh_por_kwp"] for d in bloco["dias"] if d["rendimento_kwh_por_kwp"] is not None]
        bloco["geracao_mes_kwh"] = total
        bloco["co2_evitado_mes_t"] = co2
        bloco["rendimento_medio_kwh_por_kwp"] = round(sum(ylds) / len(ylds), 3) if ylds else None
        bloco["dias_com_dado"] = len(bloco["dias"])

    return {
        "consultado_em": datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
        "mes": base.strftime("%Y-%m"),
        "usinas": por_usina,
        "obs": "rendimento = perpower_ratio (kWh gerado por kWp instalado). A API nao "
               "expoe o PR classico (0-1) neste endpoint; este e o indicador de desempenho disponivel.",
    }


if __name__ == "__main__":
    mcp.run()  # transporte padrao = stdio (o que o Claude Desktop usa)