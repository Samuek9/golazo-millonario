import hashlib
import hmac
import json
import time

import pytest
from flask import Flask

import pasarela_torneos as pt

SECRETO = "s" * 64
INTEGRITY = "integridad-falsa"
PUBLIC = "pub_test_falsa"
PRIVATE = "prv_test_falsa"
BASE = "https://sandbox.wompi.co/v1"
NONCE = "0123456789abcdef"
REF = "scouting-prueba-0001"
REDIR = "https://torneos.micantera.com/pago/resultado"
RUTA = "/api/pasarela/torneos/checkout"


class AlmacenMemoria:
    def __init__(self):
        self.nonces = set()
        self.checkouts = {}

    def registrar_nonce(self, nonce):
        if nonce in self.nonces:
            return False
        self.nonces.add(nonce)
        return True

    def registrar_checkout(self, reference, amount_cents, currency):
        return self.checkouts.setdefault(reference, (amount_cents, currency))


class Resp:
    def __init__(self, data=None, ok=True, status=200):
        self._data = data
        self.ok = ok
        self.status_code = status

    def json(self):
        return self._data


def firmar(metodo, ruta, cuerpo=b"", ts=None, nonce=NONCE, secreto=SECRETO):
    ts = str(int(time.time())) if ts is None else str(ts)
    h = hashlib.sha256(cuerpo).hexdigest()
    base = f"{ts}.{nonce}.{metodo}.{ruta}.{h}"
    firma = hmac.new(secreto.encode(), base.encode(), hashlib.sha256).hexdigest()
    return {
        "X-Torneos-Timestamp": ts,
        "X-Torneos-Nonce": nonce,
        "X-Torneos-Signature": firma,
    }


@pytest.fixture
def entorno(monkeypatch):
    monkeypatch.setenv("PASARELA_TORNEOS_SECRET", SECRETO)
    monkeypatch.delenv("PASARELA_TORNEOS_MONTOS", raising=False)
    monkeypatch.delenv("PASARELA_TORNEOS_MAX_CENTAVOS", raising=False)
    almacen = AlmacenMemoria()
    estado = {"transacciones": [], "paginas": None, "fallo": False, "llamadas": []}

    def fake_get(url, params=None, headers=None, timeout=None):
        estado["llamadas"].append((url, params))
        if estado["fallo"]:
            return Resp(ok=False, status=500)
        if url.endswith("/merchants/" + PUBLIC):
            return Resp({"data": {"id": "mer_123", "name": "Comercio Prueba", "email": "x@y.z"}})
        if url.endswith("/transactions"):
            if estado["paginas"] is not None:
                return Resp({"data": estado["paginas"]})
            tx = [
                t
                for t in estado["transacciones"]
                if t.get("reference") == params.get("reference")
            ]
            return Resp({"data": tx})
        return Resp(ok=False, status=404)

    monkeypatch.setattr(pt.requests, "get", fake_get)

    app = Flask(__name__)
    app.register_blueprint(
        pt.crear_blueprint(
            almacen=almacen,
            firma_integridad=lambda ref, monto: INTEGRITY,
            base_wompi=BASE,
            llave_publica=PUBLIC,
            llave_privada=PRIVATE,
        )
    )
    app.config["TESTING"] = True
    return {"client": app.test_client(), "almacen": almacen, "estado": estado, "mp": monkeypatch}


_CONTADOR = iter(range(1, 10**9))


def post_checkout(c, cuerpo_dict, nonce=None, ts=None, secreto=SECRETO, extra_headers=None):
    if nonce is None:
        nonce = f"{next(_CONTADOR):016x}"
    cuerpo = json.dumps(cuerpo_dict).encode()
    cab = firmar("POST", RUTA, cuerpo, ts=ts, nonce=nonce, secreto=secreto)
    if extra_headers:
        cab.update(extra_headers)
    return c.post(RUTA, data=cuerpo, headers={**cab, "Content-Type": "application/json"})


def cuerpo_valido(**cambios):
    datos = {
        "reference": REF,
        "amount_cents": 18000000,
        "currency": "COP",
        "redirect_url": REDIR,
    }
    datos.update(cambios)
    return datos


def test_checkout_valido_devuelve_url_wompi(entorno):
    r = post_checkout(entorno["client"], cuerpo_valido())
    assert r.status_code == 200
    url = r.get_json()["checkout_url"]
    assert url.startswith("https://checkout.wompi.co/p/?")
    for trozo in [
        f"public-key={PUBLIC}",
        "currency=COP",
        "amount-in-cents=18000000",
        f"reference={REF}",
        "signature%3Aintegrity=" + INTEGRITY,
    ]:
        assert trozo in url
    assert PRIVATE not in url and SECRETO not in url


def test_checkout_es_idempotente(entorno):
    c = entorno["client"]
    a = post_checkout(c, cuerpo_valido(), nonce="aaaaaaaaaaaaaaaa").get_json()
    b = post_checkout(c, cuerpo_valido(), nonce="bbbbbbbbbbbbbbbb").get_json()
    assert a == b


def test_reference_no_se_reutiliza_con_otro_importe(entorno):
    c = entorno["client"]
    assert post_checkout(c, cuerpo_valido(), nonce="aaaaaaaaaaaaaaaa").status_code == 200
    r = post_checkout(c, cuerpo_valido(amount_cents=22000000), nonce="bbbbbbbbbbbbbbbb")
    assert r.status_code == 409


def test_checkout_rechaza_si_wompi_tiene_cobro_activo(entorno):
    entorno["estado"]["transacciones"] = [{"reference": REF, "status": "PENDING"}]
    r = post_checkout(entorno["client"], cuerpo_valido())
    assert r.status_code == 409
    assert r.get_json()["codigo"] == "reference_con_cobro_activo"


def test_checkout_permite_si_cobro_previo_declinado(entorno):
    entorno["estado"]["transacciones"] = [{"reference": REF, "status": "DECLINED"}]
    assert post_checkout(entorno["client"], cuerpo_valido()).status_code == 200


def test_checkout_falla_cerrado_si_wompi_no_responde(entorno):
    entorno["estado"]["fallo"] = True
    assert post_checkout(entorno["client"], cuerpo_valido()).status_code == 502


def test_firma_invalida_401(entorno):
    r = post_checkout(entorno["client"], cuerpo_valido(), secreto="otro" * 16)
    assert r.status_code == 401


def test_firma_de_otra_ruta_o_cuerpo_401(entorno):
    cuerpo = json.dumps(cuerpo_valido()).encode()
    cab = firmar("POST", RUTA, cuerpo)
    otro_cuerpo = json.dumps(cuerpo_valido(amount_cents=22000000)).encode()
    r = entorno["client"].post(
        RUTA, data=otro_cuerpo, headers={**cab, "Content-Type": "application/json"}
    )
    assert r.status_code == 401


def test_timestamp_expirado_401(entorno):
    r = post_checkout(entorno["client"], cuerpo_valido(), ts=int(time.time()) - 301)
    assert r.status_code == 401


def test_timestamp_futuro_fuera_de_tolerancia_401(entorno):
    r = post_checkout(entorno["client"], cuerpo_valido(), ts=int(time.time()) + 301)
    assert r.status_code == 401


def test_nonce_repetido_401(entorno):
    c = entorno["client"]
    assert post_checkout(c, cuerpo_valido(), nonce="cccccccccccccccc").status_code == 200
    assert post_checkout(c, cuerpo_valido(), nonce="cccccccccccccccc").status_code == 401


def test_nonce_corto_o_ausente_401(entorno):
    c = entorno["client"]
    assert post_checkout(c, cuerpo_valido(), nonce="corto").status_code == 401
    cuerpo = json.dumps(cuerpo_valido()).encode()
    cab = firmar("POST", RUTA, cuerpo)
    del cab["X-Torneos-Nonce"]
    r = c.post(RUTA, data=cuerpo, headers={**cab, "Content-Type": "application/json"})
    assert r.status_code == 401


def test_secreto_ausente_503(entorno, monkeypatch):
    monkeypatch.delenv("PASARELA_TORNEOS_SECRET")
    r = post_checkout(entorno["client"], cuerpo_valido())
    assert r.status_code == 503
    assert entorno["estado"]["llamadas"] == []


def test_scouting_importe_no_permitido_400(entorno):
    assert post_checkout(entorno["client"], cuerpo_valido(amount_cents=1000)).status_code == 400
    assert post_checkout(entorno["client"], cuerpo_valido(amount_cents="18000000")).status_code == 400


def test_scouting_montos_sobreescribibles(entorno, monkeypatch):
    monkeypatch.setenv("PASARELA_TORNEOS_MONTOS", "5000000")
    c = entorno["client"]
    assert post_checkout(c, cuerpo_valido(amount_cents=5000000), nonce="dddddddddddddddd").status_code == 200
    assert post_checkout(c, cuerpo_valido(amount_cents=18000000), nonce="eeeeeeeeeeeeeeee").status_code == 400


def test_copa_importe_libre_dentro_de_topes(entorno):
    c = entorno["client"]
    r = post_checkout(c, cuerpo_valido(reference="copa-equipo-0001", amount_cents=123456789))
    assert r.status_code == 200
    assert "amount-in-cents=123456789" in r.get_json()["checkout_url"]


def test_copa_fuera_de_topes_400(entorno):
    c = entorno["client"]
    assert post_checkout(c, cuerpo_valido(reference="copa-equipo-0002", amount_cents=99999)).status_code == 400
    assert post_checkout(
        c, cuerpo_valido(reference="copa-equipo-0003", amount_cents=300000001), nonce="ffffffffffffffff"
    ).status_code == 400


def test_tope_copa_configurable(entorno, monkeypatch):
    monkeypatch.setenv("PASARELA_TORNEOS_MAX_CENTAVOS", "200000")
    assert post_checkout(
        entorno["client"], cuerpo_valido(reference="copa-equipo-0004", amount_cents=300000)
    ).status_code == 400


@pytest.mark.parametrize(
    "ref",
    ["pago-abcdefgh", "SCOUTING-abcdefgh", "scouting-corto", "copa_equipo_01", "copa-" + "a" * 65, "copa-abc\n"],
)
def test_prefijos_y_formato_de_referencia_rechazados(entorno, ref):
    assert post_checkout(entorno["client"], cuerpo_valido(reference=ref)).status_code == 400


def test_moneda_distinta_400(entorno):
    assert post_checkout(entorno["client"], cuerpo_valido(currency="USD")).status_code == 400


@pytest.mark.parametrize(
    "url",
    [
        "https://evil.example.com/x",
        "http://torneos.micantera.com/x",
        "https://torneos.micantera.com.evil.com/x",
        "https://user@torneos.micantera.com/x",
        "https://torneos.micantera.com:8443/x",
    ],
)
def test_redirect_ajeno_400(entorno, url):
    assert post_checkout(entorno["client"], cuerpo_valido(redirect_url=url)).status_code == 400


def test_campos_extra_o_faltantes_400(entorno):
    datos = cuerpo_valido(email="persona@ejemplo.com")
    assert post_checkout(entorno["client"], datos).status_code == 400
    datos = cuerpo_valido()
    del datos["redirect_url"]
    assert post_checkout(entorno["client"], datos).status_code == 400


def test_cuerpo_excesivo_413(entorno):
    cuerpo = b"{" + b" " * (pt.LIMITE_CUERPO + 10) + b"}"
    cab = firmar("POST", RUTA, cuerpo)
    r = entorno["client"].post(RUTA, data=cuerpo, headers={**cab, "Content-Type": "application/json"})
    assert r.status_code == 413


def test_transaccion_encontrada_sin_datos_personales(entorno):
    entorno["estado"]["transacciones"] = [
        {
            "id": "tx-1",
            "status": "APPROVED",
            "amount_in_cents": 18000000,
            "currency": "COP",
            "reference": REF,
            "finalized_at": "2026-12-01T10:00:00Z",
            "payment_link_id": None,
            "customer_email": "persona@ejemplo.com",
            "payment_method": {"extra": {"phone_number": "3000000000"}},
        }
    ]
    ruta = f"/api/pasarela/torneos/transaccion?reference={REF}"
    cab = firmar("GET", f"/api/pasarela/torneos/transaccion?reference={REF}")
    r = entorno["client"].get(ruta, headers=cab)
    assert r.status_code == 200
    cuerpo = r.get_json()
    assert cuerpo["encontrada"] is True
    assert cuerpo["comercio"] == "Comercio Prueba"
    assert cuerpo["comercio_id"] == "mer_123"
    tx = cuerpo["transacciones"][0]
    assert set(tx) == {"id", "status", "amount_in_cents", "currency", "reference", "finalized_at", "payment_link_id"}
    texto = r.get_data(as_text=True)
    assert "persona@ejemplo.com" not in texto and "3000000000" not in texto


def test_transaccion_no_encontrada_con_comercio(entorno):
    ruta = "/api/pasarela/torneos/transaccion?reference=copa-inexistente-01"
    r = entorno["client"].get(ruta, headers=firmar("GET", "/api/pasarela/torneos/transaccion?reference=copa-inexistente-01"))
    assert r.status_code == 200
    assert r.get_json()["encontrada"] is False
    assert r.get_json()["comercio"] == "Comercio Prueba"


def test_transaccion_filtra_por_referencia_exacta(entorno):
    entorno["estado"]["transacciones"] = [
        {"id": "otra", "status": "APPROVED", "reference": "scouting-otra-0001"},
    ]
    ruta = f"/api/pasarela/torneos/transaccion?reference={REF}"
    r = entorno["client"].get(ruta, headers=firmar("GET", f"/api/pasarela/torneos/transaccion?reference={REF}"))
    assert r.get_json()["encontrada"] is False


def test_transaccion_paginacion_truncada_502(entorno):
    entorno["estado"]["paginas"] = [{"id": str(i), "reference": "x"} for i in range(pt.PAGINA_TAMANO)]
    ruta = f"/api/pasarela/torneos/transaccion?reference={REF}"
    r = entorno["client"].get(ruta, headers=firmar("GET", f"/api/pasarela/torneos/transaccion?reference={REF}"))
    assert r.status_code == 502


def test_transaccion_referencia_ajena_400(entorno):
    ruta = "/api/pasarela/torneos/transaccion?reference=pago-abcdefgh"
    r = entorno["client"].get(ruta, headers=firmar("GET", "/api/pasarela/torneos/transaccion?reference=pago-abcdefgh"))
    assert r.status_code == 400


def test_transaccion_firma_con_query_alterada_401(entorno):
    ruta = f"/api/pasarela/torneos/transaccion?reference={REF}"
    cab = firmar("GET", "/api/pasarela/torneos/transaccion?reference=copa-otra-0001")
    r = entorno["client"].get(ruta, headers=cab)
    assert r.status_code == 401


def test_transaccion_sin_secreto_503(entorno, monkeypatch):
    monkeypatch.delenv("PASARELA_TORNEOS_SECRET")
    ruta = f"/api/pasarela/torneos/transaccion?reference={REF}"
    assert entorno["client"].get(ruta).status_code == 503
