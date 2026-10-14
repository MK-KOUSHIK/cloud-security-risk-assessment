import logging
import time
from azure.core.exceptions import (
    ClientAuthenticationError,
    ServiceRequestTimeoutError,
    ServiceRequestError,
    AzureError,
)
from azure.identity import ClientSecretCredential

from backend.network_config import configure_network_preferences
from backend.config import get_config, validate_config

logger = logging.getLogger("cloud_security.azure_auth")

# Ensure network preferences are active before any Azure SDK calls
configure_network_preferences()

_cached_credential = None
_cached_credential_key = None


def get_azure_credential(reload: bool = False) -> ClientSecretCredential:
    """
    Returns a configured ClientSecretCredential instance.
    Reuses cached credential when credentials have not changed to benefit from in-memory token caching.
    Passes bounded connection and read timeouts.
    """
    global _cached_credential, _cached_credential_key

    # Validate configuration and get runtime values
    cfg = validate_config()
    tenant_id = cfg["AZURE_TENANT_ID"]
    client_id = cfg["AZURE_CLIENT_ID"]
    client_secret = cfg["AZURE_CLIENT_SECRET"]

    cache_key = (tenant_id, client_id, client_secret)
    if not reload and _cached_credential is not None and _cached_credential_key == cache_key:
        logger.debug("Reusing cached ClientSecretCredential for client %s...", client_id[:8])
        return _cached_credential

    logger.info("Initializing Azure ClientSecretCredential for client %s... (tenant %s...)", client_id[:8], tenant_id[:8])

    credential = ClientSecretCredential(
        tenant_id=tenant_id,
        client_id=client_id,
        client_secret=client_secret,
        connection_timeout=15,
        read_timeout=30,
    )

    _cached_credential = credential
    _cached_credential_key = cache_key
    return credential


def verify_azure_authentication(credential: ClientSecretCredential | None = None, timeout: float = 15.0) -> dict:
    """
    Explicitly tests token acquisition for Azure Resource Management scope.
    Returns token metadata on success or raises a sanitized descriptive error.
    Never exposes secrets, tokens, or authorization headers in exceptions or logs.
    """
    if credential is None:
        credential = get_azure_credential()

    logger.info("Verifying Azure authentication token acquisition (timeout: %ss)...", timeout)
    t0 = time.time()

    try:
        token = credential.get_token(
            "https://management.azure.com/.default"
        )
        elapsed = time.time() - t0
        logger.info("Azure authentication verified successfully in %.2fs (token expires: %s).", elapsed, token.expires_on)
        return {
            "status": "authenticated",
            "elapsed_seconds": round(elapsed, 2),
            "expires_on": token.expires_on,
        }
    except ClientAuthenticationError as err:
        elapsed = time.time() - t0
        logger.error("Azure ClientAuthenticationError after %.2fs: %s", elapsed, err.message)
        raise RuntimeError(
            f"Azure authentication failed: Invalid Client ID, Tenant ID, or Client Secret. "
            f"Details: {err.message}"
        ) from err
    except ServiceRequestTimeoutError as err:
        elapsed = time.time() - t0
        logger.error("Azure token request timed out after %.2fs", elapsed)
        raise TimeoutError(
            f"Azure authentication request timed out after {elapsed:.1f}s while contacting login.microsoftonline.com."
        ) from err
    except ServiceRequestError as err:
        elapsed = time.time() - t0
        logger.error("Network connection error during Azure authentication after %.2fs: %s", elapsed, err)
        raise ConnectionError(
            f"Network error while connecting to Azure authentication endpoint (login.microsoftonline.com): {err}"
        ) from err
    except AzureError as err:
        elapsed = time.time() - t0
        logger.error("Azure SDK error during token acquisition after %.2fs: %s", elapsed, err)
        raise RuntimeError(f"Azure authentication error: {err}") from err