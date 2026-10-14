import logging
import time
from contextlib import asynccontextmanager
from fastapi import FastAPI, HTTPException
from fastapi.middleware.cors import CORSMiddleware

from backend.network_config import configure_network_preferences
from backend.config import validate_config
from security_engine.scanner import run_security_scan

# Configure standard application logging
logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s [%(levelname)s] %(name)s: %(message)s",
)
logger = logging.getLogger("cloud_security.api")

# Ensure network preferences are initialized at startup
configure_network_preferences()


@asynccontextmanager
async def lifespan(app: FastAPI):
    logger.info("Initializing Cloud Security Risk Assessment API...")
    configure_network_preferences()
    try:
        cfg = validate_config()
        logger.info(
            "Configuration validated. Target Subscription: %s..., Resource Group: %s, Storage Account: %s, NSG: %s",
            cfg["AZURE_SUBSCRIPTION_ID"][:8] if cfg.get("AZURE_SUBSCRIPTION_ID") else "None",
            cfg.get("AZURE_RESOURCE_GROUP"),
            cfg.get("AZURE_STORAGE_ACCOUNT"),
            cfg.get("AZURE_NSG_NAME"),
        )
    except Exception as err:
        logger.warning("Configuration validation warning on startup: %s", err)
    yield
    logger.info("Shutting down Cloud Security Risk Assessment API...")


app = FastAPI(
    title="Cloud Security Risk Assessment Tool",
    version="1.0.0",
    lifespan=lifespan,
)

app.add_middleware(
    CORSMiddleware,
    allow_origins=[
        "http://localhost:5173",
        "http://127.0.0.1:5173",
    ],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)


@app.get("/health")
def health_check():
    return {
        "status": "ok",
        "service": "cloud-security-risk-assessment",
    }


@app.post("/scan")
def scan_environment():
    logger.info("Received request to POST /scan")
    t0 = time.time()

    try:
        # Pre-validate configuration to fail fast with clear errors if env is malformed
        validate_config()

        result = run_security_scan()

        response = {
            "status": "completed",
            "summary": {
                "risk_score": result["risk_score"],
                "risk_level": result["risk_level"],
                "total_findings": len(result["findings"]),
                "passed_checks": sum(
                    1
                    for finding in result["findings"]
                    if finding["severity"] == "PASS"
                ),
            },
            "findings": result["findings"],
        }
        elapsed = time.time() - t0
        logger.info("POST /scan completed successfully in %.2fs", elapsed)
        return response

    except PermissionError as error:
        elapsed = time.time() - t0
        logger.error("POST /scan authorization error after %.2fs: %s", elapsed, error)
        raise HTTPException(
            status_code=500,
            detail=f"Security scan failed (Authorization): {str(error)}",
        )
    except (TimeoutError, ConnectionError) as error:
        elapsed = time.time() - t0
        logger.error("POST /scan network/timeout error after %.2fs: %s", elapsed, error)
        raise HTTPException(
            status_code=500,
            detail=f"Security scan failed (Network/Timeout): {str(error)}",
        )
    except Exception as error:
        elapsed = time.time() - t0
        logger.error("POST /scan failed after %.2fs: %s", elapsed, error)
        raise HTTPException(
            status_code=500,
            detail=f"Security scan failed: {str(error)}",
        )