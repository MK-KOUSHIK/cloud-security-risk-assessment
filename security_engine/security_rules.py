DATABASE_PORTS = {
    "1433": "MS SQL",
    "3306": "MySQL",
    "5432": "PostgreSQL",
    "27017": "MongoDB",
    "6379": "Redis",
}

UNRESTRICTED_SOURCES = {"*", "internet", "0.0.0.0/0", "any"}


def check_storage_security(storage_config):
    findings = []

    # 1. Check HTTPS-only traffic (STORAGE-001)
    if not storage_config.get("https_only"):
        findings.append({
            "rule_id": "STORAGE-001",
            "severity": "HIGH",
            "title": "HTTPS-only traffic is disabled",
            "description": "The storage account allows non-HTTPS traffic.",
            "recommendation": "Enable secure transfer required.",
        })
    else:
        findings.append({
            "rule_id": "STORAGE-001",
            "severity": "PASS",
            "title": "HTTPS-only traffic enabled",
            "description": "The storage account requires HTTPS traffic.",
            "recommendation": "No action required.",
        })

    # 2. Check public blob access (STORAGE-002)
    if storage_config.get("public_blob_access"):
        findings.append({
            "rule_id": "STORAGE-002",
            "severity": "HIGH",
            "title": "Public blob access is enabled",
            "description": "The storage account permits public blob access.",
            "recommendation": "Disable public blob access unless it is explicitly required.",
        })
    else:
        findings.append({
            "rule_id": "STORAGE-002",
            "severity": "PASS",
            "title": "Public blob access disabled",
            "description": "The storage account does not allow public blob access.",
            "recommendation": "No action required.",
        })

    # 3. Check TLS version (STORAGE-003)
    tls_version = str(storage_config.get("minimum_tls_version", ""))
    if "TLS1_2" not in tls_version and "TLS1_3" not in tls_version:
        findings.append({
            "rule_id": "STORAGE-003",
            "severity": "MEDIUM",
            "title": "Weak minimum TLS version",
            "description": f"The storage account uses {tls_version}.",
            "recommendation": "Require TLS 1.2 or newer.",
        })
    else:
        findings.append({
            "rule_id": "STORAGE-003",
            "severity": "PASS",
            "title": "TLS 1.2 is enforced",
            "description": "The storage account requires TLS 1.2.",
            "recommendation": "No action required.",
        })

    # 4. Check Shared Key authentication (STORAGE-004)
    allow_shared_key = storage_config.get("allow_shared_key_access")
    if allow_shared_key is None:
        findings.append({
            "rule_id": "STORAGE-004",
            "severity": "MEDIUM",
            "title": "Shared Key access status cannot be determined",
            "description": "The storage account configuration did not report the allow_shared_key_access property.",
            "recommendation": "Verify storage account configuration and enforce Microsoft Entra ID authentication.",
        })
    elif allow_shared_key is True:
        findings.append({
            "rule_id": "STORAGE-004",
            "severity": "MEDIUM",
            "title": "Shared Key access is enabled",
            "description": "The storage account permits authentication using account access keys rather than enforcing Microsoft Entra ID (Azure AD) RBAC.",
            "recommendation": "Disable shared key access and require Microsoft Entra ID authentication with RBAC roles.",
        })
    else:
        findings.append({
            "rule_id": "STORAGE-004",
            "severity": "PASS",
            "title": "Shared Key access is disabled",
            "description": "The storage account requires Microsoft Entra ID (Azure AD) authentication.",
            "recommendation": "No action required.",
        })

    # 5. Check storage firewall default action (STORAGE-005)
    default_network_action = storage_config.get("default_network_action")
    public_network_access = storage_config.get("public_network_access")
    pna_upper = str(public_network_access or "").upper()
    is_public_disabled = "DISABLED" in pna_upper

    if default_network_action is None:
        findings.append({
            "rule_id": "STORAGE-005",
            "severity": "HIGH",
            "title": "Storage firewall default action cannot be determined",
            "description": "Network rule set default action is not configured or unavailable.",
            "recommendation": "Configure network firewall rules for the storage account.",
        })
    elif "ALLOW" in str(default_network_action).upper():
        if is_public_disabled:
            findings.append({
                "rule_id": "STORAGE-005",
                "severity": "LOW",
                "title": "Storage firewall default action is Allow while public access is disabled",
                "description": (
                    f"The storage account firewall default action is set to {default_network_action}, "
                    f"while public network access is set to {public_network_access}. The account is not actively exposed "
                    "to the public Internet, but this setting is worth reviewing to maintain defense-in-depth "
                    "and avoid exposure if public network access is ever re-enabled."
                ),
                "recommendation": (
                    "Set the firewall default action to Deny to maintain defense-in-depth "
                    "and prevent accidental exposure if public network access is re-enabled."
                ),
            })
        else:
            findings.append({
                "rule_id": "STORAGE-005",
                "severity": "HIGH",
                "title": "Storage firewall default action allows all networks",
                "description": (
                    f"Public network access is configured as {public_network_access} and the firewall default action is set to {default_network_action}, "
                    "permitting traffic from all internet networks by default."
                ),
                "recommendation": (
                    "Configure the storage firewall default action to Deny and allow only "
                    "trusted virtual networks or IP ranges."
                ),
            })
    else:
        findings.append({
            "rule_id": "STORAGE-005",
            "severity": "PASS",
            "title": "Storage firewall default action is restricted",
            "description": "The storage account firewall denies traffic by default unless explicitly allowed.",
            "recommendation": "No action required.",
        })

    # 6. Check public network access (STORAGE-006)
    if public_network_access is None:
        findings.append({
            "rule_id": "STORAGE-006",
            "severity": "MEDIUM",
            "title": "Public network access status cannot be determined",
            "description": "Public network access configuration was not reported or is unavailable.",
            "recommendation": "Verify public network access settings on the storage account.",
        })
    elif "ENABLED" in pna_upper:
        findings.append({
            "rule_id": "STORAGE-006",
            "severity": "MEDIUM",
            "title": "Public network access is enabled",
            "description": (
                f"The storage account public network access is set to {public_network_access}, "
                "allowing endpoints to resolve publicly over the Internet rather than being restricted to Private Endpoints."
            ),
            "recommendation": "Disable public network access and connect using Azure Private Endpoints.",
        })
    elif is_public_disabled:
        findings.append({
            "rule_id": "STORAGE-006",
            "severity": "PASS",
            "title": "Public network access is disabled",
            "description": (
                f"Public network endpoints are disabled for the storage account ({public_network_access})."
            ),
            "recommendation": "No action required.",
        })
    else:
        findings.append({
            "rule_id": "STORAGE-006",
            "severity": "MEDIUM",
            "title": f"Public network access is set to {public_network_access}",
            "description": "Public network access is not set to Disabled.",
            "recommendation": "Disable public network access unless required.",
        })

    return findings


def _get_clean_enum_str(val) -> str:
    """Safely extracts lowercase string from an Azure Enum or string representation."""
    if val is None:
        return ""
    if hasattr(val, "value"):
        return str(val.value).strip().lower()
    s = str(val).strip().lower()
    if "." in s:
        s = s.split(".")[-1].strip().lower()
    return s


def _is_unrestricted_source(source) -> bool:
    """Checks whether a source prefix or list of prefixes allows unrestricted Internet traffic."""
    if not source:
        return False
    if isinstance(source, (list, tuple, set)):
        return any(_is_unrestricted_source(s) for s in source)
    s = str(source).strip().lower()
    if s in UNRESTRICTED_SOURCES:
        return True
    if s.endswith("/0"):
        return True
    return False


def _is_wildcard_port(dest_port) -> bool:
    """Checks whether destination port specification is a wildcard *."""
    if not dest_port:
        return False
    if dest_port == "*":
        return True
    if isinstance(dest_port, (list, tuple, set)):
        return any(_is_wildcard_port(p) for p in dest_port)
    p_str = str(dest_port).strip()
    if "," in p_str:
        return any(_is_wildcard_port(part.strip()) for part in p_str.split(",") if part.strip())
    return p_str == "*"


def _extract_ports(dest_port):
    """Legacy helper preserved for compatibility: flattens port lists / comma-separated strings."""
    if not dest_port:
        return []
    if isinstance(dest_port, (list, tuple, set)):
        ports = []
        for p in dest_port:
            ports.extend(_extract_ports(p))
        return list(dict.fromkeys(ports))

    p_str = str(dest_port).strip()
    if "," in p_str:
        return [part.strip() for part in p_str.split(",") if part.strip()]
    return [p_str]


def _port_in_spec(target_port: int, port_spec) -> bool:
    """Checks if target_port integer is matched by port_spec (single port, range, list, or *)."""
    if not port_spec:
        return False
    if isinstance(port_spec, (list, tuple, set)):
        return any(_port_in_spec(target_port, p) for p in port_spec)

    spec_str = str(port_spec).strip()
    if "," in spec_str:
        return any(
            _port_in_spec(target_port, part.strip())
            for part in spec_str.split(",")
            if part.strip()
        )

    if spec_str == "*":
        return True

    if "-" in spec_str:
        parts = spec_str.split("-")
        if len(parts) == 2 and parts[0].strip().isdigit() and parts[1].strip().isdigit():
            low = int(parts[0].strip())
            high = int(parts[1].strip())
            return low <= target_port <= high

    if spec_str.isdigit():
        return int(spec_str) == target_port

    return False


def _port_in_spec_specific(target_port: int, port_spec) -> bool:
    """Checks if target_port is covered by a specific rule or range, excluding pure wildcard *."""
    if not port_spec or _is_wildcard_port(port_spec):
        return False
    return _port_in_spec(target_port, port_spec)


def _protocol_matches(rule_protocol, target_protocol: str = "tcp") -> bool:
    clean = _get_clean_enum_str(rule_protocol)
    if clean in ("*", "any", ""):
        return True
    return clean == target_protocol.lower()


def _format_rule_details(rule) -> str:
    """Generates explanatory metadata describing the rule configuration."""
    if not rule:
        return ""
    name = rule.get("name")
    port = rule.get("destination_port") or rule.get("destination_port_range") or rule.get("destination_port_ranges")
    proto = _get_clean_enum_str(rule.get("protocol")).upper() or "TCP"
    prio = rule.get("priority")
    source = rule.get("source") or rule.get("source_address_prefix")

    details = []
    if name:
        details.append(f"rule '{name}'")
    if port:
        details.append(f"port {port}")
    if proto:
        details.append(proto)
    if source:
        details.append(f"source '{source}'")
    if prio is not None:
        details.append(f"priority {prio}")

    return " by security " + ", ".join(details) if details else ""


def check_nsg_security(nsg_config):
    findings = []

    # 1. Filter and sort inbound rules by priority ascending (lowest number = highest priority)
    inbound_rules = []
    for rule in nsg_config.get("rules", []):
        direction = _get_clean_enum_str(rule.get("direction"))
        if direction == "inbound":
            inbound_rules.append(rule)

    def _get_rule_priority(r):
        p = r.get("priority")
        if p is not None:
            try:
                return int(p)
            except (ValueError, TypeError):
                pass
        return 65000

    inbound_rules.sort(key=_get_rule_priority)

    # 2. Evaluate effective exposure for a specific target port and protocol
    def _evaluate_port_exposure(target_port: int, protocol: str = "tcp"):
        """
        Evaluates effective exposure for a specific target port in priority order.
        Returns: (is_exposed: bool, matching_rule: dict | None)
        """
        for r in inbound_rules:
            source = r.get("source") or r.get("source_address_prefix")
            if not _is_unrestricted_source(source):
                continue

            if not _protocol_matches(r.get("protocol"), protocol):
                continue

            dest_port = (
                r.get("destination_port")
                or r.get("destination_port_range")
                or r.get("destination_port_ranges")
            )
            access = _get_clean_enum_str(r.get("access"))

            # Deny rule matching target_port (including wildcard *) blocks unrestricted traffic
            if access == "deny" and _port_in_spec(target_port, dest_port):
                return False, r

            # Allow rule specifically covering target port (or port range) exposes it
            if access == "allow" and _port_in_spec_specific(target_port, dest_port):
                return True, r

        return False, None

    # 3. Evaluate Wildcard Destination Port Exposure (*)
    wildcard_rule = None
    for r in inbound_rules:
        source = r.get("source") or r.get("source_address_prefix")
        if not _is_unrestricted_source(source):
            continue

        dest_port = (
            r.get("destination_port")
            or r.get("destination_port_range")
            or r.get("destination_port_ranges")
        )
        access = _get_clean_enum_str(r.get("access"))

        if _is_wildcard_port(dest_port):
            if access == "deny":
                # Wildcard traffic explicitly denied
                break
            if access == "allow":
                wildcard_rule = r
                break

    wildcard_exposed = wildcard_rule is not None

    # 4. Evaluate Standard Target Services
    ssh_exposed, ssh_rule = _evaluate_port_exposure(22, "tcp")
    rdp_exposed, rdp_rule = _evaluate_port_exposure(3389, "tcp")
    http_exposed, http_rule = _evaluate_port_exposure(80, "tcp")

    db_exposed = {}
    for port_str, service in DATABASE_PORTS.items():
        is_exp, rule = _evaluate_port_exposure(int(port_str), "tcp")
        if is_exp:
            db_exposed[port_str] = (service, rule)

    # 5. Build Findings

    # 5a. Management Exposure (SSH & RDP)
    if ssh_exposed:
        details = _format_rule_details(ssh_rule)
        findings.append({
            "rule_id": "NSG-22-001",
            "severity": "HIGH",
            "title": "SSH exposed to the Internet",
            "description": f"Inbound SSH traffic is allowed from any source{details}.",
            "recommendation": "Restrict SSH access to trusted IP addresses or remove the rule if it is not required.",
        })
    if rdp_exposed:
        details = _format_rule_details(rdp_rule)
        findings.append({
            "rule_id": "NSG-3389-001",
            "severity": "HIGH",
            "title": "RDP exposed to the Internet",
            "description": f"Inbound RDP traffic is allowed from any source{details}.",
            "recommendation": "Restrict RDP access to trusted IP addresses or remove the rule if it is not required.",
        })
    if not ssh_exposed and not rdp_exposed:
        findings.append({
            "rule_id": "NSG-001",
            "severity": "PASS",
            "title": "No obvious SSH/RDP exposure detected",
            "description": "No custom inbound rule was found exposing SSH or RDP to all Internet sources.",
            "recommendation": "No action required.",
        })

    # 5b. Unencrypted HTTP Exposure (Port 80)
    if http_exposed:
        details = _format_rule_details(http_rule)
        findings.append({
            "rule_id": "NSG-80-001",
            "severity": "MEDIUM",
            "title": "Unencrypted HTTP (Port 80) exposed to the Internet",
            "description": f"Inbound cleartext HTTP traffic is allowed from unrestricted internet sources{details}.",
            "recommendation": "Restrict port 80 access and enforce HTTPS (port 443) with TLS encryption.",
        })
    else:
        findings.append({
            "rule_id": "NSG-80-001",
            "severity": "PASS",
            "title": "No unencrypted HTTP exposure detected",
            "description": "Inbound HTTP (port 80) is not exposed to unrestricted internet sources.",
            "recommendation": "No action required.",
        })

    # 5c. Database Services Exposure
    if db_exposed:
        for port_str, (service, rule) in db_exposed.items():
            details = _format_rule_details(rule)
            findings.append({
                "rule_id": f"NSG-{port_str}-001",
                "severity": "HIGH",
                "title": f"Database service ({service}) exposed to the Internet",
                "description": f"Inbound {service} (port {port_str}) database traffic is allowed from unrestricted internet sources{details}.",
                "recommendation": "Restrict database access to internal virtual networks or private endpoints; never expose database listeners directly to the Internet.",
            })
    else:
        findings.append({
            "rule_id": "NSG-DB-001",
            "severity": "PASS",
            "title": "No database exposure detected",
            "description": "Standard database ports (1433, 3306, 5432, 27017, 6379) are not exposed to unrestricted internet sources.",
            "recommendation": "No action required.",
        })

    # 5d. Wildcard Destination Port Exposure (*)
    if wildcard_exposed:
        details = _format_rule_details(wildcard_rule)
        findings.append({
            "rule_id": "NSG-ALL-001",
            "severity": "HIGH",
            "title": "All destination ports (*) exposed to the Internet",
            "description": f"An inbound rule permits unrestricted access to all destination ports (*){details}, completely bypassing perimeter port filtering.",
            "recommendation": "Replace the wildcard destination port rule with specific, least-privilege port rules restricted to trusted IP addresses.",
        })
    else:
        findings.append({
            "rule_id": "NSG-ALL-001",
            "severity": "PASS",
            "title": "No wildcard port exposure detected",
            "description": "No inbound rule exposes all destination ports (*) to unrestricted internet sources.",
            "recommendation": "No action required.",
        })

    # 5e. Other Inbound Allow Rules Exposed to the Internet
    covered_rules = [r for r in [ssh_rule, rdp_rule, http_rule, wildcard_rule] if r is not None]
    for _, rule in db_exposed.values():
        if rule is not None:
            covered_rules.append(rule)

    for r in inbound_rules:
        if any(r is c for c in covered_rules):
            continue
        access = _get_clean_enum_str(r.get("access"))
        if access != "allow":
            continue
        source = r.get("source") or r.get("source_address_prefix")
        if not _is_unrestricted_source(source):
            continue
        dest_port = (
            r.get("destination_port")
            or r.get("destination_port_range")
            or r.get("destination_port_ranges")
        )
        if _is_wildcard_port(dest_port):
            continue

        rule_name = r.get("name", "unnamed")
        proto = _get_clean_enum_str(r.get("protocol")).upper() or "ANY"
        details = _format_rule_details(r)
        findings.append({
            "rule_id": f"NSG-CUSTOM-{rule_name}",
            "severity": "HIGH",
            "title": f"Inbound service exposed to the Internet ({rule_name})",
            "description": f"Inbound rule allows unrestricted Internet traffic on port(s) {dest_port} ({proto}){details}.",
            "recommendation": f"Restrict rule '{rule_name}' to specific trusted IP addresses or virtual networks.",
        })

    return findings