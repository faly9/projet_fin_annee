
"""API REST du projet Smart Firewall.

L'API réutilise le moteur iptables existant.
À exécuter uniquement dans un laboratoire contrôlé.
"""

import io
from pydantic import AliasChoices
import os
from api.ai_approval import router as ai_approval_router
import secrets
from contextlib import asynccontextmanager, redirect_stdout
from ipaddress import IPv4Address
from pathlib import Path
from typing import Literal, Optional
from fastapi import Depends, FastAPI, HTTPException, Security
from fastapi.responses import FileResponse
from api.ai_monitoring import router as ai_monitoring_router
from fastapi.staticfiles import StaticFiles
from fastapi.security import APIKeyHeader
from pydantic import BaseModel, ConfigDict, Field

from firewall.firewall_engine_2 import (
    FirewallError,
    initialiser,
    arreter_gestionnaire_expiration,
    lister_interfaces,
    afficher_regles,
    afficher_expirations,
    bloquer_ip,
    debloquer_ip,
    autoriser_ip,
    retirer_autorisation_ip,
    bloquer_port,
    debloquer_port,
    autoriser_port,
    retirer_autorisation_port,
)


# =========================================================
# 1. CONFIGURATION ET AUTHENTIFICATION
# =========================================================

API_KEY = os.getenv("SMART_FW_API_KEY")

api_key_header = APIKeyHeader(
    name="X-API-Key",
    auto_error=False,
)


def verifier_cle_api(
    api_key: Optional[str] = Security(api_key_header)
):
    if not API_KEY:
        raise HTTPException(
            status_code=503,
            detail="La clé API n'est pas configurée sur le serveur.",
        )

    if not api_key or not secrets.compare_digest(api_key, API_KEY):
        raise HTTPException(
            status_code=401,
            detail="Clé API absente ou incorrecte.",
        )

    return True


# =========================================================
# 2. INITIALISATION DU FIREWALL
# =========================================================

@asynccontextmanager
async def lifespan(app: FastAPI):

    if not API_KEY:
        raise RuntimeError(
            "Définis SMART_FW_API_KEY avant de démarrer l'API."
        )

    initialiser()

    try:
        yield
    finally:
        arreter_gestionnaire_expiration()


app = FastAPI(
    title="Smart Firewall API",
    description="API REST de gestion du firewall iptables.",
    version="1.0.0",
    lifespan=lifespan,
)

app.include_router(
    ai_monitoring_router,
    prefix="/api/v1",
    dependencies=[Depends(verifier_cle_api)]
)

app.include_router(
    ai_approval_router,
    prefix="/api/v1"
)
# =========================================================
# 3. INTERFACE WEB
# =========================================================

WEB_DIR = Path(__file__).resolve().parent / "static"

app.mount(
    "/static",
    StaticFiles(directory=str(WEB_DIR)),
    name="static",
)


@app.get("/", include_in_schema=False)
def interface_web():
    return FileResponse(WEB_DIR / "index.html")


# =========================================================
# 4. MODELES DES REQUETES
# =========================================================

class IPRequest(BaseModel):

    model_config = ConfigDict(extra="forbid")

    address: IPv4Address

    interface_entree: Optional[str] = Field(
        default=None,
        max_length=15
    )

    interface_sortie: Optional[str] = Field(
        default=None,
        max_length=15
    )

    duration: Optional[int] = Field(
        default=None,
        ge=1,
        le=604800
    )

    scope: Literal["input", "forward", "both"] = "forward"


class PortRequest(BaseModel):
    model_config = ConfigDict(
        extra="forbid",
        populate_by_name=True
    )

    port: int = Field(ge=1, le=65535)
    protocol: Literal["tcp", "udp"] = "tcp"

    ip_source: Optional[IPv4Address] = Field(
        default=None,
        validation_alias=AliasChoices("ip_source", "address")
    )

    interface_entree: Optional[str] = Field(default=None, max_length=15)
    interface_sortie: Optional[str] = Field(default=None, max_length=15)
    duration: Optional[int] = Field(default=None, ge=1, le=604800)
    scope: Literal["input", "forward", "both"] = "forward"

# =========================================================
# 5. FONCTIONS UTILITAIRES
# =========================================================

def executer_action(fonction, *args, **kwargs):
    """Exécute une fonction du moteur et récupère ses messages."""

    sortie = io.StringIO()

    try:
        with redirect_stdout(sortie):
            fonction(*args, **kwargs)

        message = sortie.getvalue().strip()

        return {
            "success": True,
            "message": message or "Opération exécutée.",
        }

    except (FirewallError, ValueError) as erreur:
        raise HTTPException(
            status_code=400,
            detail=str(erreur)
        )


def recuperer_sortie(fonction):
    """Récupère les informations affichées par le moteur."""

    sortie = io.StringIO()

    try:
        with redirect_stdout(sortie):
            fonction()

        return {
            "success": True,
            "output": sortie.getvalue()
        }

    except (FirewallError, ValueError) as erreur:
        raise HTTPException(
            status_code=400,
            detail=str(erreur)
        )


# =========================================================
# 6. INFORMATIONS GENERALES
# =========================================================

@app.get("/api/v1/health")
def health(_auth=Depends(verifier_cle_api)):

    return {
        "success": True,
        "service": "Smart Firewall API",
        "status": "running",
    }


@app.get("/api/v1/interfaces")
def interfaces(_auth=Depends(verifier_cle_api)):

    try:
        return {
            "success": True,
            "interfaces": lister_interfaces(),
        }

    except (FirewallError, ValueError) as erreur:
        raise HTTPException(
            status_code=400,
            detail=str(erreur)
        )


@app.get("/api/v1/rules")
def rules(_auth=Depends(verifier_cle_api)):

    return recuperer_sortie(afficher_regles)


@app.get("/api/v1/rules/expirations")
def expirations(_auth=Depends(verifier_cle_api)):

    return recuperer_sortie(afficher_expirations)


# =========================================================
# 7. GESTION DES ADRESSES IP
# =========================================================

@app.post("/api/v1/ip/block")
def api_bloquer_ip(
    data: IPRequest,
    _auth=Depends(verifier_cle_api)
):

    return executer_action(
        bloquer_ip,
        str(data.address),
        interface_entree=data.interface_entree,
        interface_sortie=data.interface_sortie,
        duration=data.duration,
        scope=data.scope,
    )


@app.post("/api/v1/ip/unblock")
def api_debloquer_ip(
    data: IPRequest,
    _auth=Depends(verifier_cle_api)
):

    return executer_action(
        debloquer_ip,
        str(data.address),
        interface_entree=data.interface_entree,
        interface_sortie=data.interface_sortie,
        scope=data.scope,
    )


@app.post("/api/v1/ip/allow")
def api_autoriser_ip(
    data: IPRequest,
    _auth=Depends(verifier_cle_api)
):

    return executer_action(
        autoriser_ip,
        str(data.address),
        interface_entree=data.interface_entree,
        interface_sortie=data.interface_sortie,
        scope=data.scope,
    )


@app.post("/api/v1/ip/unallow")
def api_retirer_autorisation_ip(
    data: IPRequest,
    _auth=Depends(verifier_cle_api)
):

    return executer_action(
        retirer_autorisation_ip,
        str(data.address),
        interface_entree=data.interface_entree,
        interface_sortie=data.interface_sortie,
        scope=data.scope,
    )


# =========================================================
# 8. GESTION GENERALE DES PORTS TCP/UDP
# =========================================================

@app.post("/api/v1/port/block")
def api_bloquer_port(
    data: PortRequest,
    _auth=Depends(verifier_cle_api)
):

    return executer_action(
        bloquer_port,
        data.port,
        protocol=data.protocol,
        interface_entree=data.interface_entree,
        interface_sortie=data.interface_sortie,
        duration=data.duration,
        scope=data.scope,
    )


@app.post("/api/v1/port/unblock")
def api_debloquer_port(
    data: PortRequest,
    _auth=Depends(verifier_cle_api)
):

    return executer_action(
        debloquer_port,
        data.port,
        protocol=data.protocol,
        interface_entree=data.interface_entree,
        interface_sortie=data.interface_sortie,
        scope=data.scope,
    )


@app.post("/api/v1/port/allow")
def api_autoriser_port(
    data: PortRequest,
    _auth=Depends(verifier_cle_api)
):

    return executer_action(
        autoriser_port,
        data.port,
        protocol=data.protocol,
        interface_entree=data.interface_entree,
        interface_sortie=data.interface_sortie,
        scope=data.scope,
    )


@app.post("/api/v1/port/unallow")
def api_retirer_autorisation_port(
    data: PortRequest,
    _auth=Depends(verifier_cle_api)
):

    return executer_action(
        retirer_autorisation_port,
        data.port,
        protocol=data.protocol,
        interface_entree=data.interface_entree,
        interface_sortie=data.interface_sortie,
        scope=data.scope,
    )


# =========================================================
# 9. GESTION COMBINEE : ADRESSE IP SOURCE + PORT
# =========================================================

@app.post("/api/v1/ip-port/block")
def api_bloquer_port_ip(
    data: PortRequest,
    _auth=Depends(verifier_cle_api)
):

    return executer_action(
        bloquer_port,
        data.port,
        protocol=data.protocol,
        interface_entree=data.interface_entree,
        interface_sortie=data.interface_sortie,
        duration=data.duration,
        scope=data.scope,
        ip_source=(
            str(data.ip_source)
            if data.ip_source is not None
            else None
        ),
    )


@app.post("/api/v1/ip-port/allow")
def api_autoriser_port_ip(
    data: PortRequest,
    _auth=Depends(verifier_cle_api)
):

    return executer_action(
        autoriser_port,
        data.port,
        protocol=data.protocol,
        interface_entree=data.interface_entree,
        interface_sortie=data.interface_sortie,
        scope=data.scope,
        ip_source=(
            str(data.ip_source)
            if data.ip_source is not None
            else None
        ),
        duration=data.duration,
    )

@app.post("/api/v1/ip-port/unblock")
def api_debloquer_port_ip(
    data: PortRequest,
    _auth=Depends(verifier_cle_api)
):
    return executer_action(
        debloquer_port,
        data.port,
        protocol=data.protocol,
        interface_entree=data.interface_entree,
        interface_sortie=data.interface_sortie,
        scope=data.scope,
        ip_source=str(data.ip_source) if data.ip_source else None,
    )

@app.post("/api/v1/ip-port/unallow")
def api_retirer_autorisation_port_ip(
    data: PortRequest,
    _auth=Depends(verifier_cle_api)
):
    return executer_action(
        retirer_autorisation_port,
        data.port,
        protocol=data.protocol,
        interface_entree=data.interface_entree,
        interface_sortie=data.interface_sortie,
        scope=data.scope,
        ip_source=str(data.ip_source) if data.ip_source else None,
    )