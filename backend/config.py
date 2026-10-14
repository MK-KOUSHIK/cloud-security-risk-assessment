import logging
import os
import uuid
from pathlib import Path
from dotenv import load_dotenv

logger = logging.getLogger("cloud_security.config")

BASE_DIR = Path(__file__).resolve().parent
ENV_FILE = BASE_DIR / ".env"

# Ensure environment variables are loaded from the backend/.env file via absolute path
load_dotenv(ENV_FILE)

AZURE_TENANT_ID = os.getenv("AZURE_TENANT_ID")
AZURE_CLIENT_ID = os.getenv("AZURE_CLIENT_ID")
AZURE_CLIENT_SECRET = os.getenv("AZURE_CLIENT_SECRET")
AZURE_SUBSCRIPTION_ID = os.getenv("AZURE_SUBSCRIPTION_ID")

AZURE_RESOURCE_GROUP = (
    os.getenv("AZURE_RESOURCE_GROUP")
    or os.getenv("AZURE_RESOURCE_GROUP_NAME")
)
AZURE_STORAGE_ACCOUNT = (
    os.getenv("AZURE_STORAGE_ACCOUNT")
    or os.getenv("AZURE_STORAGE_ACCOUNT_NAME")
)
AZURE_NSG_NAME = os.getenv("AZURE_NSG_NAME")


def get_config() -> dict:
    """
    Retrieve current Azure configuration dictionary.
    """
    return {
        "AZURE_TENANT_ID": os.getenv("AZURE_TENANT_ID") or AZURE_TENANT_ID,
        "AZURE_CLIENT_ID": os.getenv("AZURE_CLIENT_ID") or AZURE_CLIENT_ID,
        "AZURE_CLIENT_SECRET": os.getenv("AZURE_CLIENT_SECRET") or AZURE_CLIENT_SECRET,
        "AZURE_SUBSCRIPTION_ID": os.getenv("AZURE_SUBSCRIPTION_ID") or AZURE_SUBSCRIPTION_ID,
        "AZURE_RESOURCE_GROUP": (
            os.getenv("AZURE_RESOURCE_GROUP")
            or os.getenv("AZURE_RESOURCE_GROUP_NAME")
            or AZURE_RESOURCE_GROUP
        ),
        "AZURE_STORAGE_ACCOUNT": (
            os.getenv("AZURE_STORAGE_ACCOUNT")
            or os.getenv("AZURE_STORAGE_ACCOUNT_NAME")
            or AZURE_STORAGE_ACCOUNT
        ),
        "AZURE_NSG_NAME": os.getenv("AZURE_NSG_NAME") or AZURE_NSG_NAME,
    }


def _is_valid_guid(value: str | None) -> bool:
    if not value:
        return False
    try:
        uuid.UUID(str(value).strip())
        return True
    except (ValueError, AttributeError, TypeError):
        return False


def validate_config() -> dict:
    """
    Validate that all required Azure environment variables are populated and formatted.
    Ensures GUID formats for IDs and that credentials are non-empty.
    Never logs or exposes secret values.
    """
    cfg = get_config()

    required = {
        "AZURE_TENANT_ID": cfg["AZURE_TENANT_ID"],
        "AZURE_CLIENT_ID": cfg["AZURE_CLIENT_ID"],
        "AZURE_CLIENT_SECRET": cfg["AZURE_CLIENT_SECRET"],
        "AZURE_SUBSCRIPTION_ID": cfg["AZURE_SUBSCRIPTION_ID"],
        "AZURE_RESOURCE_GROUP": cfg["AZURE_RESOURCE_GROUP"],
        "AZURE_STORAGE_ACCOUNT": cfg["AZURE_STORAGE_ACCOUNT"],
        "AZURE_NSG_NAME": cfg["AZURE_NSG_NAME"],
    }

    missing = [key for key, value in required.items() if not value]
    if missing:
        raise RuntimeError(
            f"Missing required environment variables in {ENV_FILE}: {', '.join(missing)}"
        )

    # Validate GUID formats for Azure IDs
    guid_fields = {
        "AZURE_TENANT_ID": cfg["AZURE_TENANT_ID"],
        "AZURE_CLIENT_ID": cfg["AZURE_CLIENT_ID"],
        "AZURE_SUBSCRIPTION_ID": cfg["AZURE_SUBSCRIPTION_ID"],
    }
    for field_name, val in guid_fields.items():
        if not _is_valid_guid(val):
            raise ValueError(
                f"Invalid format for {field_name}: expected a valid GUID (UUID). Got value of length {len(val) if val else 0}."
            )

    return cfg