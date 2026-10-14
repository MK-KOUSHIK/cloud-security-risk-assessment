import logging
import time
from azure.core.exceptions import (
    HttpResponseError,
    ClientAuthenticationError,
    ServiceRequestTimeoutError,
    ServiceRequestError,
    AzureError,
)
from azure.mgmt.resource.resources import ResourceManagementClient

from backend.azure_auth import get_azure_credential
from backend.config import get_config

logger = logging.getLogger("cloud_security.azure_scanner")


def get_resources(credential=None) -> list[dict]:
    cfg = get_config()
    sub_id = cfg["AZURE_SUBSCRIPTION_ID"]
    if not sub_id:
        raise ValueError("AZURE_SUBSCRIPTION_ID is required to enumerate resources.")

    cred = credential or get_azure_credential()

    logger.info("Connecting to Azure Resource Management for subscription %s...", sub_id[:8])
    t0 = time.time()

    client = ResourceManagementClient(
        cred,
        sub_id,
        connection_timeout=15,
        read_timeout=30,
        retry_total=2,
    )

    try:
        resources = client.resources.list()
        result = []
        for resource in resources:
            result.append({
                "name": resource.name,
                "type": resource.type,
                "location": resource.location,
                "id": resource.id,
            })
    except HttpResponseError as err:
        elapsed = time.time() - t0
        logger.error("Resource enumeration failed with HTTP %s after %.2fs: %s", err.status_code, elapsed, err.message)
        raise RuntimeError(f"Azure Resource Management error ({err.status_code}): {err.message}") from err
    except ClientAuthenticationError as err:
        elapsed = time.time() - t0
        logger.error("Authentication failed during resource enumeration after %.2fs: %s", elapsed, err.message)
        raise RuntimeError(f"Azure authentication failed: {err.message}") from err
    except (ServiceRequestTimeoutError, TimeoutError) as err:
        elapsed = time.time() - t0
        logger.error("Timeout during resource enumeration after %.2fs", elapsed)
        raise TimeoutError(f"Timeout ({elapsed:.1f}s) enumerating Azure resources.") from err
    except ServiceRequestError as err:
        elapsed = time.time() - t0
        logger.error("Network error during resource enumeration after %.2fs: %s", elapsed, err)
        raise ConnectionError(f"Network error connecting to Azure Resource API: {err}") from err
    except AzureError as err:
        elapsed = time.time() - t0
        logger.error("Azure SDK error during resource enumeration after %.2fs: %s", elapsed, err)
        raise RuntimeError(f"Azure resource enumeration failed: {err}") from err

    elapsed = time.time() - t0
    logger.info("Retrieved %d resources in %.2fs.", len(result), elapsed)
    return result