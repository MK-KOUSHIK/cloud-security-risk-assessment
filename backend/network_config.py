import logging
import socket

logger = logging.getLogger("cloud_security.network")

_configured = False


def configure_network_preferences(force_ipv4: bool = True) -> None:
    """
    Configures network connection preferences for the application.

    On Windows dual-stack environments, network interfaces (such as Wi-Fi) frequently
    have link-local or SLAAC IPv6 addresses assigned while the upstream router or ISP
    does not route outbound IPv6 traffic to Azure/Entra endpoints (TCP port 443 packets are dropped).

    Because DNS returns IPv6 (AAAA) records before IPv4 (A) records, standard socket and urllib3
    connections attempt TCP handshakes to multiple unreachable IPv6 addresses (e.g. 8 for login.microsoftonline.com),
    each stalling for the full OS TCP SYN timeout (~21 seconds each on Windows), resulting in 160-200+
    second timeouts before falling back to IPv4.

    This function configures urllib3 and socket resolution to prefer IPv4 (AF_INET), allowing
    connections to complete in milliseconds.
    """
    global _configured
    if _configured:
        return

    if force_ipv4:
        # Configure urllib3 to resolve IPv4 addresses for HTTP/HTTPS calls
        try:
            import urllib3.util.connection as urllib3_cn

            def allowed_gai_family():
                return socket.AF_INET

            urllib3_cn.allowed_gai_family = allowed_gai_family
            logger.info("urllib3 configured with AF_INET (IPv4-first) family.")
        except Exception as err:
            logger.warning("Could not set urllib3 allowed_gai_family: %s", err)

    _configured = True

