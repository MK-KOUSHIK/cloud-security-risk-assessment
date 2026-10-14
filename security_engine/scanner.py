import logging
import time

from backend.azure_auth import get_azure_credential
from backend.storage_scanner import get_storage_security_config
from backend.nsg_scanner import get_nsg_security_config

from security_engine.security_rules import (
    check_storage_security,
    check_nsg_security,
)
from security_engine.risk_score import calculate_risk_score

logger = logging.getLogger("cloud_security.scanner")


def run_security_scan(credential=None) -> dict:
    """
    Executes an end-to-end cloud security assessment across configured Azure resources.
    Shares an authenticated Azure credential between scan components to eliminate redundant token requests.
    Stages:
      1. Scan Azure Storage Account configuration against security rules.
      2. Scan Azure Network Security Group rules against security rules.
      3. Compute aggregate risk score and severity profile.
    """
    logger.info("===== STARTING CLOUD SECURITY RISK ASSESSMENT =====")
    scan_start_time = time.time()
    all_findings = []

    # Acquire or reuse authenticated credential
    cred = credential or get_azure_credential()

    # Stage 1: Storage Account Assessment
    logger.info("[1/3] Scanning Azure Storage Account configuration...")
    t0 = time.time()
    storage_config = get_storage_security_config(credential=cred)
    storage_findings = check_storage_security(storage_config)

    for finding in storage_findings:
        finding["resource_name"] = storage_config["name"]
        finding["resource_type"] = "Microsoft.Storage/storageAccounts"
        all_findings.append(finding)
    logger.info(
        "Stage 1 complete in %.2fs: %d storage security checks evaluated.",
        time.time() - t0,
        len(storage_findings),
    )

    # Stage 2: Network Security Group Assessment
    logger.info("[2/3] Scanning Azure Network Security Group configuration...")
    t0 = time.time()
    nsg_config = get_nsg_security_config(credential=cred)
    nsg_findings = check_nsg_security(nsg_config)

    for finding in nsg_findings:
        finding["resource_name"] = nsg_config["name"]
        finding["resource_type"] = "Microsoft.Network/networkSecurityGroups"
        all_findings.append(finding)
    logger.info(
        "Stage 2 complete in %.2fs: %d NSG security checks evaluated.",
        time.time() - t0,
        len(nsg_findings),
    )

    # Stage 3: Risk Score Calculation
    logger.info("[3/3] Calculating aggregate risk score across %d findings...", len(all_findings))
    risk = calculate_risk_score(all_findings)

    total_elapsed = time.time() - scan_start_time
    logger.info(
        "===== SCAN COMPLETED in %.2fs: Risk Score=%d/100, Level=%s, Total Findings=%d =====",
        total_elapsed,
        risk["score"],
        risk["level"],
        len(all_findings),
    )

    return {
        "findings": all_findings,
        "risk_score": risk["score"],
        "risk_level": risk["level"],
    }