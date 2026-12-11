"""Pasarela de cobro para MiCantera Torneos (Scouting), servidor a servidor.

Rutas bajo /api/pasarela/torneos/. Cada peticion va firmada con HMAC-SHA256 usando
PASARELA_TORNEOS_SECRET (ver CONTRATO). Solo se reciben reference, importe, moneda y
redirect_url: no se guarda ningun dato de deportistas ni de pagadores.
"""
import hashlib
import hmac
import json
import os
import re
import time
from datetime import datetime, timedelta, timezone
from functools import wraps
from urllib.parse import urlencode, urlparse

import requests
from flask import Blueprint, jsonify, request

PREFIJO = "/api/pasarela/torneos"
TOLERANCIA_SEGUNDOS = 300
VENTANA_NONCE = "10 minutes"
LIMITE_CUERPO = 8192
DESDE_CONSULTA = "2020-01-01T00:00:00.000Z"
MAX_CENTAVOS_POR_DEFECTO = 300000000
MIN_CENTAVOS_COPA = 100000
PAGINA_TAMANO = 200
PAGINAS_MAX = 20
MONEDA = "COP"
HOST_REDIRECCION = "torneos.micantera.com"
MONTOS_POR_DEFECTO = (18000000, 22000000)
ESTADOS_ACTIVOS = ("APPROVED", "PENDING")
CHECKOUT_BASE = "https://checkout.wompi.co/p/"
CAMPOS_CHECKOUT = {"reference", "amount_cents", "currency", "redirect_url"}

REFERENCIA_RE = re.compile(r"(scouting|copa)-[a-z0-9-]{8,64}")
NONCE_RE = re.compile(r"[0-9a-fA-F]{16,64}")
FIRMA_RE = re.compile(r"[0-9a-f]{64}")

SQL_TABLAS = """
    CREATE TABLE IF NOT EXISTS pasarela_torneos_nonces (
        nonce   TEXT PRIMARY KEY,
        creado  TIMESTAMPTZ NOT NULL DEFAULT now()
    );
    CREATE TABLE IF NOT EXISTS pasarela_torneos_checkouts (
        reference    TEXT PRIMARY KEY,
        amount_cents INTEGER NOT NULL,
        currency     TEXT NOT NULL,
        creado       TIMESTAMPTZ NOT NULL DEFAULT now()
    );
"""


class ErrorWompi(Exception):
    """Wompi no respondio o la consulta no se pudo completar de forma fiable."""


class AlmacenPostgres:
    """Nonces usados y checkouts emitidos, en la base de Golazo."""

    def __init__(self, ejecutar):
        self._ejecutar = ejecutar

    def registrar_nonce(self, nonce):
        self._ejecutar(
            "DELETE FROM pasarela_torneos_nonces WHERE creado < now() - interval '%s'" % VENTANA_NONCE
        )
        filas = self._ejecutar(
            "INSERT INTO pasarela_torneos_nonces (nonce) VALUES (%s) "
            "ON CONFLICT (nonce) DO NOTHING RETURNING nonce",
            (nonce,),
        )
        return bool(filas)

    def registrar_checkout(self, reference, amount_cents, currency):
        self._ejecutar(
            "INSERT INTO pasarela_torneos_checkouts (reference, amount_cents, currency) "
            "VALUES (%s, %s, %s) ON CONFLICT (reference) DO NOTHING",
            (reference, amount_cents, currency),
        )
        filas = self._ejecutar(
            "SELECT amount_cents, currency FROM pasarela_torneos_checkouts WHERE reference = %s",
            (reference,),
        )
        return (filas[0]["amount_cents"], filas[0]["currency"])


def _error(status, mensaje, **extra):
    return jsonify({"error": mensaje, **extra}), status


def _max_centavos():
    crudo = os.getenv("PASARELA_TORNEOS_MAX_CENTAVOS", "").strip()
    return int(crudo) if crudo else MAX_CENTAVOS_POR_DEFECTO


def _montos_permitidos():
    crudo = os.getenv("PASARELA_TORNEOS_MONTOS", "").strip()
    if not crudo:
        return set(MONTOS_POR_DEFECTO)
    return {int(parte) for parte in crudo.split(",") if parte.strip()}


def _firma(secreto, timestamp, nonce, metodo, path_con_query, cuerpo):
    hash_cuerpo = hashlib.sha256(cuerpo).hexdigest()
    base = f"{timestamp}.{nonce}.{metodo}.{path_con_query}.{hash_cuerpo}"
    return hmac.new(secreto.encode(), base.encode(), hashlib.sha256).hexdigest()


def _redireccion_valida(url):
    if not isinstance(url, str) or len(url) > 500:
        return False
    try:
        p = urlparse(url)
        puerto = p.port
    except ValueError:
        return False
    return (
        p.scheme == "https"
        and p.hostname == HOST_REDIRECCION
        and p.username is None
        and p.password is None
        and puerto in (None, 443)
    )


def _transacciones_referencia(base, llave_privada, reference):
    """Devuelve las transacciones cuya reference coincide exactamente.

    Wompi puede ignorar el filtro por reference (ver auditoria de Golazo), asi que se
    pagina todo el rango y se filtra en memoria. Si se llega al tope sin fin de
    paginas, se falla en vez de responder 'no encontrada' con datos incompletos.
    """
    hasta = (datetime.now(timezone.utc) + timedelta(days=1)).strftime("%Y-%m-%dT%H:%M:%S.000Z")
    coincidencias = []
    for pagina in range(1, PAGINAS_MAX + 1):
        try:
            resp = requests.get(
                f"{base}/transactions",
                params={
                    "reference": reference,
                    "from_date": DESDE_CONSULTA,
                    "until_date": hasta,
                    "page": pagina,
                    "page_size": PAGINA_TAMANO,
                },
                headers={"Authorization": f"Bearer {llave_privada}"},
                timeout=15,
            )
        except requests.RequestException as e:
            raise ErrorWompi() from e
        if not resp.ok:
            raise ErrorWompi()
        try:
            datos = resp.json().get("data", [])
        except (ValueError, AttributeError) as e:
            raise ErrorWompi() from e
        coincidencias += [t for t in datos if t.get("reference") == reference]
        if len(datos) < PAGINA_TAMANO:
            return coincidencias
    raise ErrorWompi()


def _comercio(base, llave_publica):
    """Devuelve (nombre publico, id) del comercio dueño de la llave publica."""
    try:
        resp = requests.get(f"{base}/merchants/{llave_publica}", timeout=10)
    except requests.RequestException as e:
        raise ErrorWompi() from e
    if not resp.ok:
        raise ErrorWompi()
    try:
        datos = resp.json().get("data", {})
        return datos.get("name", ""), datos.get("id", "")
    except (ValueError, AttributeError) as e:
        raise ErrorWompi() from e


def crear_blueprint(*, almacen, firma_integridad, base_wompi, llave_publica, llave_privada):
    """Construye el Blueprint. Las dependencias se inyectan desde app.py."""
    bp = Blueprint("pasarela_torneos", __name__, url_prefix=PREFIJO)

    def autenticada(vista):
        @wraps(vista)
        def envoltorio(*args, **kwargs):
            secreto = os.getenv("PASARELA_TORNEOS_SECRET", "")
            if not secreto:
                return _error(503, "servicio no disponible")

            if request.content_length is not None and request.content_length > LIMITE_CUERPO:
                return _error(413, "cuerpo demasiado grande")
            cuerpo = request.stream.read(LIMITE_CUERPO + 1)
            if len(cuerpo) > LIMITE_CUERPO:
                return _error(413, "cuerpo demasiado grande")

            timestamp = request.headers.get("X-Torneos-Timestamp", "")
            nonce = request.headers.get("X-Torneos-Nonce", "")
            firma = request.headers.get("X-Torneos-Signature", "").lower()
            if not (timestamp.isdigit() and NONCE_RE.fullmatch(nonce) and FIRMA_RE.fullmatch(firma)):
                return _error(401, "no autorizado")
            if abs(int(time.time()) - int(timestamp)) > TOLERANCIA_SEGUNDOS:
                return _error(401, "no autorizado")

            crudo = request.query_string.decode("latin-1")
            path_con_query = request.path + (f"?{crudo}" if crudo else "")
            nonce = nonce.lower()
            esperada = _firma(secreto, timestamp, nonce, request.method, path_con_query, cuerpo)
            if not hmac.compare_digest(esperada, firma):
                return _error(401, "no autorizado")

            try:
                nuevo = almacen.registrar_nonce(nonce)
            except Exception:
                return _error(503, "servicio no disponible")
            if not nuevo:
                return _error(401, "no autorizado")

            return vista(cuerpo, *args, **kwargs)

        return envoltorio

    @bp.post("/checkout")
    @autenticada
    def checkout(cuerpo):
        try:
            datos = json.loads(cuerpo.decode("utf-8"))
        except (UnicodeDecodeError, ValueError):
            return _error(400, "solicitud no valida")
        if not isinstance(datos, dict) or set(datos) != CAMPOS_CHECKOUT:
            return _error(400, "solicitud no valida")

        reference = datos["reference"]
        monto = datos["amount_cents"]
        moneda = datos["currency"]
        redirect_url = datos["redirect_url"]

        if not isinstance(reference, str) or not REFERENCIA_RE.fullmatch(reference):
            return _error(400, "solicitud no valida")
        try:
            permitidos = _montos_permitidos()
        except ValueError:
            return _error(503, "servicio no disponible")
        if type(monto) is not int:
            return _error(400, "solicitud no valida")
        if reference.startswith("scouting-"):
            if monto not in permitidos:
                return _error(400, "solicitud no valida")
        else:
            try:
                maximo = _max_centavos()
            except ValueError:
                return _error(503, "servicio no disponible")
            if not MIN_CENTAVOS_COPA <= monto <= maximo:
                return _error(400, "solicitud no valida")
        if moneda != MONEDA:
            return _error(400, "solicitud no valida")
        if not _redireccion_valida(redirect_url):
            return _error(400, "solicitud no valida")
        if not (llave_publica and firma_integridad):
            return _error(503, "servicio no disponible")

        try:
            transacciones = _transacciones_referencia(base_wompi, llave_privada, reference)
        except ErrorWompi:
            return _error(502, "fallo consultando Wompi")
        activa = next((t for t in transacciones if t.get("status") in ESTADOS_ACTIVOS), None)
        if activa:
            return _error(
                409,
                "reference con cobro activo o pendiente",
                codigo="reference_con_cobro_activo",
                estado=activa.get("status"),
            )

        try:
            monto_guardado, moneda_guardada = almacen.registrar_checkout(reference, monto, moneda)
        except Exception:
            return _error(503, "servicio no disponible")
        if (monto_guardado, moneda_guardada) != (monto, moneda):
            return _error(409, "reference ya usada con otro importe", codigo="reference_otro_importe")

        firma = firma_integridad(reference, monto)
        query = urlencode(
            [
                ("public-key", llave_publica),
                ("currency", MONEDA),
                ("amount-in-cents", str(monto)),
                ("reference", reference),
                ("signature:integrity", firma),
                ("redirect-url", redirect_url),
            ]
        )
        return jsonify({"checkout_url": f"{CHECKOUT_BASE}?{query}"})

    @bp.get("/transaccion")
    @autenticada
    def transaccion(cuerpo):
        reference = request.args.get("reference", "")
        if not REFERENCIA_RE.fullmatch(reference):
            return _error(400, "solicitud no valida")
        if not (llave_publica and llave_privada):
            return _error(503, "servicio no disponible")
        try:
            transacciones = _transacciones_referencia(base_wompi, llave_privada, reference)
            comercio, comercio_id = _comercio(base_wompi, llave_publica)
        except ErrorWompi:
            return _error(502, "fallo consultando Wompi")
        return jsonify(
            {
                "reference": reference,
                "encontrada": bool(transacciones),
                "transacciones": [
                    {
                        "id": t.get("id"),
                        "status": t.get("status"),
                        "amount_in_cents": t.get("amount_in_cents"),
                        "currency": t.get("currency"),
                        "reference": t.get("reference"),
                        "finalized_at": t.get("finalized_at"),
                        "payment_link_id": t.get("payment_link_id"),
                    }
                    for t in transacciones
                ],
                "comercio": comercio,
                "comercio_id": comercio_id,
            }
        )

    return bp
