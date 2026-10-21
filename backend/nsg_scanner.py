import logging
import time
from azure.core.exceptions import (
    HttpResponseError,
    ClientAuthenticationError,
    ServiceRequestTimeoutError,
    ServiceRequestError,
    AzureError,
)
from azure.mgmt.network import NetworkManagementClient

from backend.azure_auth import get_azure_credential
from backend.config import get_config

logger = logging.getLogger("cloud_security.nsg_scanner")


def get_nsg_security_config(
    resource_group_name: str | None = None,
    nsg_name: str | None = None,
    credential=None,
) -> dict:
    cfg = get_config()
    rg_name = resource_group_name or cfg["AZURE_RESOURCE_GROUP"]
    target_nsg = nsg_name or cfg["AZURE_NSG_NAME"]
    sub_id = cfg["AZURE_SUBSCRIPTION_ID"]

    if not rg_name:
        raise ValueError("Target resource group name for NSG is required.")
    if not target_nsg:
        raise ValueError("Target NSG name is required.")
    if not sub_id:
        raise ValueError("AZURE_SUBSCRIPTION_ID is required.")

    cred = credential or get_azure_credential()

    logger.info(
        "Connecting to Azure Network Management for NSG '%s' in RG '%s'...",
        target_nsg,
        rg_name,
    )
    t0 = time.time()

    client = NetworkManagementClient(
        cred,
        sub_id,
        connection_timeout=15,
        read_timeout=30,
        retry_total=2,
    )

    try:
        nsg = client.network_security_groups.get(
            rg_name,
            target_nsg,
        )
    except HttpResponseError as err:
        elapsed = time.time() - t0
        logger.error(
            "Azure Network API HTTP error %s after %.2fs: %s",
            err.status_code,
            elapsed,
            err.message,
        )
        if err.status_code == 403:
            raise PermissionError(
                f"Access denied (403) accessing NSG '{target_nsg}'. "
                f"Ensure the Service Principal has Reader or Network Contributor role on resource group '{rg_name}'."
            ) from err
        if err.status_code == 404:
            raise FileNotFoundError(
                f"Network Security Group '{target_nsg}' not found (404) in resource group '{rg_name}'. "
                f"Check AZURE_NSG_NAME and AZURE_RESOURCE_GROUP."
            ) from err
        if err.status_code == 429:
            raise RuntimeError(
                f"Azure Resource Manager rate limit reached (429) while scanning NSG '{target_nsg}'."
            ) from err
        raise RuntimeError(
            f"Azure Network Management API error ({err.status_code}): {err.message}"
        ) from err
    except ClientAuthenticationError as err:
        elapsed = time.time() - t0
        logger.error("Authentication failed during NSG scan after %.2fs: %s", elapsed, err.message)
        raise RuntimeError(f"Azure authentication failed: {err.message}") from err
    except (ServiceRequestTimeoutError, TimeoutError) as err:
        elapsed = time.time() - t0
        logger.error("Timeout during NSG scan after %.2fs", elapsed)
        raise TimeoutError(
            f"Timeout ({elapsed:.1f}s) connecting to Azure Network API for '{target_nsg}'."
        ) from err
    except ServiceRequestError as err:
        elapsed = time.time() - t0
        logger.error("Network error during NSG scan after %.2fs: %s", elapsed, err)
        raise ConnectionError(
            f"Network error connecting to Azure Network API: {err}"
        ) from err
    except AzureError as err:
        elapsed = time.time() - t0
        logger.error("Azure SDK error during NSG scan after %.2fs: %s", elapsed, err)
        raise RuntimeError(f"Azure NSG scan failed: {err}") from err

    def _normalize_azure_enum(val):
        if val is None:
            return ""
        if hasattr(val, "value"):
            return str(val.value)
        s = str(val).strip()
        if "." in s:
            s = s.split(".")[-1]
        return s

    rules = []
    for rule in nsg.security_rules:
        rules.append({
            "name": rule.name,
            "direction": _normalize_azure_enum(rule.direction),
            "access": _normalize_azure_enum(rule.access),
            "protocol": _normalize_azure_enum(rule.protocol),
            "source": (
                rule.source_address_prefix
                or getattr(rule, "source_address_prefixes", None)
            ),
            "source_port": (
                rule.source_port_range
                or getattr(rule, "source_port_ranges", None)
            ),
            "destination": (
                rule.destination_address_prefix
                or getattr(rule, "destination_address_prefixes", None)
            ),
            "destination_port": (
                rule.destination_port_range
                or getattr(rule, "destination_port_ranges", None)
            ),
            "priority": rule.priority,
        })

    elapsed = time.time() - t0
    logger.info(
        "Successfully retrieved NSG configuration for '%s' (%d custom rules) in %.2fs.",
        target_nsg,
        len(rules),
        elapsed,
    )

    return {
        "name": nsg.name,
        "location": nsg.location,
        "rules": rules,
    }