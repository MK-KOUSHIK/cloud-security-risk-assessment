import logging
import time
from azure.core.exceptions import (
    HttpResponseError,
    ClientAuthenticationError,
    ServiceRequestTimeoutError,
    ServiceRequestError,
    AzureError,
)
from azure.mgmt.storage import StorageManagementClient

from backend.azure_auth import get_azure_credential
from backend.config import get_config

logger = logging.getLogger("cloud_security.storage_scanner")


def get_storage_security_config(
    resource_group_name: str | None = None,
    account_name: str | None = None,
    credential=None,
) -> dict:
    cfg = get_config()
    rg_name = resource_group_name or cfg["AZURE_RESOURCE_GROUP"]
    target_account = account_name or cfg["AZURE_STORAGE_ACCOUNT"]
    sub_id = cfg["AZURE_SUBSCRIPTION_ID"]

    if not rg_name:
        raise ValueError("Target resource group name for storage account is required.")
    if not target_account:
        raise ValueError("Target storage account name is required.")
    if not sub_id:
        raise ValueError("AZURE_SUBSCRIPTION_ID is required.")

    cred = credential or get_azure_credential()

    logger.info(
        "Connecting to Azure Storage Management for account '%s' in RG '%s'...",
        target_account,
        rg_name,
    )
    t0 = time.time()

    client = StorageManagementClient(
        cred,
        sub_id,
        connection_timeout=15,
        read_timeout=30,
        retry_total=2,
    )

    try:
        account = client.storage_accounts.get_properties(
            resource_group_name=rg_name,
            account_name=target_account,
        )
    except HttpResponseError as err:
        elapsed = time.time() - t0
        logger.error(
            "Azure Storage API HTTP error %s after %.2fs: %s",
            err.status_code,
            elapsed,
            err.message,
        )
        if err.status_code == 403:
            raise PermissionError(
                f"Access denied (403) accessing storage account '{target_account}'. "
                f"Ensure the Service Principal has Reader or Storage Contributor role on resource group '{rg_name}'."
            ) from err
        if err.status_code == 404:
            raise FileNotFoundError(
                f"Storage account '{target_account}' not found (404) in resource group '{rg_name}'. "
                f"Check AZURE_STORAGE_ACCOUNT and AZURE_RESOURCE_GROUP."
            ) from err
        if err.status_code == 429:
            raise RuntimeError(
                f"Azure Resource Manager rate limit reached (429) while scanning storage account '{target_account}'."
            ) from err
        raise RuntimeError(
            f"Azure Storage Management API error ({err.status_code}): {err.message}"
        ) from err
    except ClientAuthenticationError as err:
        elapsed = time.time() - t0
        logger.error("Authentication failed during storage scan after %.2fs: %s", elapsed, err.message)
        raise RuntimeError(f"Azure authentication failed: {err.message}") from err
    except (ServiceRequestTimeoutError, TimeoutError) as err:
        elapsed = time.time() - t0
        logger.error("Timeout during storage scan after %.2fs", elapsed)
        raise TimeoutError(
            f"Timeout ({elapsed:.1f}s) connecting to Azure Storage API for '{target_account}'."
        ) from err
    except ServiceRequestError as err:
        elapsed = time.time() - t0
        logger.error("Network error during storage scan after %.2fs: %s", elapsed, err)
        raise ConnectionError(
            f"Network error connecting to Azure Storage API: {err}"
        ) from err
    except AzureError as err:
        elapsed = time.time() - t0
        logger.error("Azure SDK error during storage scan after %.2fs: %s", elapsed, err)
        raise RuntimeError(f"Azure Storage scan failed: {err}") from err

    elapsed = time.time() - t0
    logger.info(
        "Successfully retrieved storage configuration for '%s' in %.2fs.",
        target_account,
        elapsed,
    )

    nrs = getattr(account, "network_rule_set", None)
    if nrs is not None:
        if hasattr(nrs, "default_action"):
            default_action = str(nrs.default_action)
        elif isinstance(nrs, dict):
            default_action = str(
                nrs.get("default_action") or nrs.get("defaultAction") or ""
            )
        else:
            default_action = str(nrs)
    else:
        default_action = None

    pna = getattr(account, "public_network_access", None)
    public_network_access = str(pna) if pna is not None else None

    allow_shared_key = getattr(account, "allow_shared_key_access", None)

    return {
        "name": account.name,
        "location": account.location,
        "https_only": account.enable_https_traffic_only,
        "public_blob_access": account.allow_blob_public_access,
        "minimum_tls_version": account.minimum_tls_version,
        "allow_shared_key_access": allow_shared_key,
        "default_network_action": default_action,
        "public_network_access": public_network_access,
    }