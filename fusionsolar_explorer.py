"""
Atarr.IA :: Solve  —  Explorador da Northbound API FusionSolar (Huawei)  [POC]
==============================================================================
Objetivo desta fase: AUTENTICAR e DESCOBRIR quais dados as usinas expoem,
para sabermos exatamente o que buscar para o relatorio (espelhando o painel
ActionSUN).

Usinas-alvo: Tambasa G1, Tambasa G2, Tambasinha, Gimat (conta spin_sun / la5).

Boas praticas aplicadas (refs FrameworX Security & DevOps):
  - Credenciais NUNCA hardcoded: lidas de variaveis de ambiente / .env
  - Token reaproveitado (cache em disco) -> respeita o limite de sessao unica
  - Tratamento de rate limit (407/429) e relogin (305) com backoff
  - Logging estruturado (auditoria leve) em vez de prints soltos

Uso:
  1) cp .env.example .env   e preencha FS_API_USER / FS_API_PASS
  2) pip install requests
  3) python fusionsolar_explorer.py
"""

import os
import sys
import json
import time
import logging
from pathlib import Path
from datetime import datetime, timezone

import requests

# --------------------------------------------------------------------------- #
# Configuracao (tudo via ambiente — nada de segredo no codigo)
# --------------------------------------------------------------------------- #

def _load_dotenv(path: str = ".env") -> None:
    """Carrega um .env simples sem dependencia externa (KEY=VALUE por linha)."""
    p = Path(path)
    if not p.exists():
        return
    for line in p.read_text(encoding="utf-8").splitlines():
        line = line.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        key, _, value = line.partition("=")
        os.environ.setdefault(key.strip(), value.strip().strip('"').strip("'"))


_load_dotenv()

# la5 = servidor America Latina (correto para o Brasil)
BASE_URL = os.environ.get("FS_BASE_URL", "https://la5.fusionsolar.huawei.com").rstrip("/")
API_USER = os.environ.get("FS_API_USER")      # userName da conta Northbound
API_PASS = os.environ.get("FS_API_PASS")      # systemCode (a "senha" da API)

TOKEN_CACHE = Path(os.environ.get("FS_TOKEN_CACHE", ".fs_token.json"))
TOKEN_TTL_S = 25 * 60                          # token vale ~30min; renova com folga
OUT_DIR = Path("out")

logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s | %(levelname)-7s | %(message)s",
    datefmt="%H:%M:%S",
)
log = logging.getLogger("fs-explorer")


# --------------------------------------------------------------------------- #
# Cliente
# --------------------------------------------------------------------------- #

class FusionSolarError(RuntimeError):
    pass


class FusionSolar:
    """Cliente minimo da Northbound API com cache de token e retry de rate limit."""

    # failCodes relevantes (ver doc SmartPVMS): 305 relogin, 407/429 frequencia alta
    RELOGIN_CODE = 305
    RATE_CODES = {407, 429}

    def __init__(self, base_url: str, user: str, password: str):
        if not user or not password:
            raise FusionSolarError(
                "Credenciais ausentes. Defina FS_API_USER e FS_API_PASS no .env."
            )
        self.base_url = base_url
        self.user = user
        self.password = password
        self.session = requests.Session()
        self.session.headers.update({"Content-Type": "application/json"})
        self.token = None

    # ---- autenticacao -------------------------------------------------------

    def _load_cached_token(self) -> bool:
        if not TOKEN_CACHE.exists():
            return False
        try:
            cached = json.loads(TOKEN_CACHE.read_text())
            if time.time() - cached.get("ts", 0) < TOKEN_TTL_S and cached.get("token"):
                self.token = cached["token"]
                self.session.headers["XSRF-TOKEN"] = self.token
                log.info("Token reaproveitado do cache (evita relogin desnecessario).")
                return True
        except Exception:
            pass
        return False

    def login(self, force: bool = False) -> str:
        if not force and self._load_cached_token():
            return self.token

        log.info("Fazendo login em %s/thirdData/login ...", self.base_url)
        r = self.session.post(
            f"{self.base_url}/thirdData/login",
            json={"userName": self.user, "systemCode": self.password},
            timeout=20,
        )
        # o token vem no HEADaER, nao no body
        token = r.headers.get("xsrf-token") or r.headers.get("XSRF-TOKEN")
        if not token:
            raise FusionSolarError(
                f"Login sem token. status={r.status_code} body={r.text[:300]}"
            )
        self.token = token
        self.session.headers["XSRF-TOKEN"] = token
        TOKEN_CACHE.write_text(json.dumps({"token": token, "ts": time.time()}))
        log.info("Login OK, token obtido e cacheado.")
        return token

    # ---- chamada generica com tratamento de rate limit / relogin -----------

    def post(self, endpoint: str, payload: dict, _retries: int = 3) -> dict:
        if self.token is None:
            self.login()

        url = f"{self.base_url}/thirdData/{endpoint}"
        r = self.session.post(url, json=payload, timeout=30)

        try:
            data = r.json()
        except ValueError:
            raise FusionSolarError(f"{endpoint}: resposta nao-JSON ({r.status_code})")

        fail = data.get("failCode", 0)

        if data.get("success") is False or fail not in (0, None):
            if fail == self.RELOGIN_CODE and _retries > 0:
                log.warning("failCode 305 (relogin). Renovando token...")
                self.login(force=True)
                return self.post(endpoint, payload, _retries - 1)
            if fail in self.RATE_CODES and _retries > 0:
                wait = 60  # limite por minuto: espera o balde reabastecer
                log.warning("Rate limit (failCode %s). Aguardando %ss...", fail, wait)
                time.sleep(wait)
                return self.post(endpoint, payload, _retries - 1)
            log.error("%s falhou: failCode=%s msg=%s", endpoint, fail, data.get("message"))

        return data


# --------------------------------------------------------------------------- #
# Descoberta
# --------------------------------------------------------------------------- #

def discover_stations(fs: FusionSolar) -> list[dict]:
    """Tenta /stations (novo, paginado); cai para getStationList (legado)."""
    log.info("Buscando lista de usinas (tenta /stations -> getStationList)...")

    data = fs.post("stations", {"pageNo": 1, "pageSize": 100})
    if data.get("success") and data.get("data", {}).get("list"):
        rows = data["data"]["list"]
        return [{"code": s.get("plantCode"), "name": s.get("plantName"), "raw": s} for s in rows]

    log.warning("/stations indisponivel; tentando getStationList (legado)...")
    data = fs.post("getStationList", {})
    rows = data.get("data") or []
    return [{"code": s.get("stationCode"), "name": s.get("stationName"), "raw": s} for s in rows]


def explore(fs: FusionSolar) -> dict:
    OUT_DIR.mkdir(exist_ok=True)
    result = {"base_url": fs.base_url, "explored_at": datetime.now(timezone.utc).isoformat(), "stations": []}

    stations = discover_stations(fs)
    log.info("Usinas encontradas: %d", len(stations))
    for st in stations:
        log.info("  - %s (%s)", st["name"], st["code"])

    for st in stations:
        code = st["code"]
        if not code:
            continue
        log.info("Explorando '%s' (%s)...", st["name"], code)

        # tempo real da usina
        real = fs.post("getStationRealKpi", {"stationCodes": code})
        time.sleep(2)  # gentileza com o rate limit por minuto

        # dispositivos (inversores etc.) -> devIds, devTypeId para getDevRealKpi
        devs = fs.post("getDevList", {"stationCodes": code})
        time.sleep(2)

        st["station_real_kpi"] = real
        st["dev_list"] = devs
        result["stations"].append(st)

    out_file = OUT_DIR / f"discovery_{datetime.now():%Y%m%d_%H%M%S}.json"
    out_file.write_text(json.dumps(result, ensure_ascii=False, indent=2))
    log.info("JSON de descoberta salvo em: %s", out_file)
    return result


def print_summary(result: dict) -> None:
    print("\n" + "=" * 70)
    print("RESUMO DA DESCOBERTA — campos disponiveis por usina")
    print("=" * 70)
    for st in result["stations"]:
        print(f"\n[{st.get('name')}]  code={st.get('code')}")
        real = (st.get("station_real_kpi") or {}).get("data")
        if isinstance(real, list) and real:
            keys = (real[0].get("dataItemMap") or {}).keys()
            print("  KPIs tempo real:", ", ".join(sorted(keys)) or "(vazio)")
        devs = (st.get("dev_list") or {}).get("data") or []
        print(f"  Dispositivos: {len(devs)}")
        for d in devs[:8]:
            print(f"    - {d.get('devName')} | devId={d.get('devId')} "
                  f"| devTypeId={d.get('devTypeId')} | esn={d.get('esnCode')}")
    print("\nUse esses campos para definir o que o relatorio vai consumir.")


def main() -> int:
    try:
        fs = FusionSolar(BASE_URL, API_USER, API_PASS)
        fs.login()
        result = explore(fs)
        print_summary(result)
        return 0
    except FusionSolarError as e:
        log.error("Erro: %s", e)
        return 1
    except requests.RequestException as e:
        log.error("Falha de rede: %s", e)
        return 2


if __name__ == "__main__":
    sys.exit(main())