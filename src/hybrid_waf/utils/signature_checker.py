import re
import ipaddress
from urllib.parse import urlsplit

# Each rule contains:
# (Rule ID, Pattern, Category, Severity, Explanation)

DETECTION_RULES = [
    # SQL Injection
    (
        "SQLI_001",
        r"\bunion\s+(?:all\s+)?select\b",
        "SQL Injection",
        "high",
        "Detected a UNION-based SQL query."
    ),
    (
        "SQLI_002",
        r"\bor\s+['\"]?1['\"]?\s*=\s*['\"]?1",
        "SQL Injection",
        "high",
        "Detected a common always-true SQL condition."
    ),
    (
        "SQLI_003",
        r";\s*drop\s+table\b",
        "SQL Injection",
        "critical",
        "Detected an attempt to delete a database table."
    ),
    (
        "SQLI_004",
        r"\b(?:sleep|benchmark)\s*\(",
        "SQL Injection",
        "high",
        "Detected a possible time-based SQL injection function."
    ),
    (
        "SQLI_005",
        r"\bwaitfor\s+delay\b",
        "SQL Injection",
        "high",
        "Detected a possible time-delay SQL injection."
    ),

    (
        "SQLI_006",
        r"""(?:'\s*(?:--|#)|"\s*--)""",
        "SQL Injection",
        "high",
        "Detected a possible SQL comment-based injection attempt."
    ),
    (
        "SQLI_007",
        r";\s*(?:delete\s+from|truncate\s+table)\b",
        "SQL Injection",
        "critical",
        "Detected an attempt to delete or truncate database records."
    ),


    # Cross-Site Scripting
    (
        "XSS_001",
        r"<\s*script\b",
        "Cross-Site Scripting (XSS)",
        "high",
        "Detected a script element in the request."
    ),
    (
        "XSS_002",
        r"\bon(?:error|load|mouseover|focus|click)\s*=",
        "Cross-Site Scripting (XSS)",
        "high",
        "Detected a potentially dangerous HTML event handler."
    ),
    (
        "XSS_003",
        r"javascript\s*:",
        "Cross-Site Scripting (XSS)",
        "high",
        "Detected a JavaScript URL scheme."
    ),
    (
        "XSS_004",
        r"document\.cookie",
        "Cross-Site Scripting (XSS)",
        "high",
        "Detected an attempt to access browser cookies."
    ),
    (
        "XSS_005",
        r"<\s*(?:iframe|svg)\b",
        "Cross-Site Scripting (XSS)",
        "medium",
        "Detected an embedded HTML element that requires inspection."
    ),

    # Unsafe URL protocols
    (
        "SSRF_003",
        r"\b(?:file|gopher)://",
        "Server-Side Request Forgery (SSRF)",
        "high",
        "Detected a potentially unsafe URL protocol."
    )
]


# Suspicious encoding or obfuscation indicators.
OBFUSCATION_PATTERNS = [
    r"(?:%[0-9a-f]{2})+",
    r"(?:\\x[0-9a-f]{2})+",
    r"(?:\\u[0-9a-f]{4})+",
    r"\bbase64_decode\b",
    r"\bfromCharCode\b",
    r"\bdecodeURIComponent\b"
]


def _convert_ip_address(host: str):
    """
    Converts standard and common alternative IP representations
    into an ipaddress object.

    Supports:
    - Standard IPv4 addresses
    - IPv6 addresses
    - Decimal integer IPv4 addresses
    - Hexadecimal integer IPv4 addresses
    """

    host = host.strip().lower().rstrip(".")

    try:
        return ipaddress.ip_address(host)
    except ValueError:
        pass

    # Decimal integer representation, e.g. 2130706433
    if re.fullmatch(r"\d+", host):
        number = int(host)

        if 0 <= number <= 0xFFFFFFFF:
            return ipaddress.IPv4Address(number)

    # Hexadecimal integer representation, e.g. 0x7f000001
    if re.fullmatch(r"0x[0-9a-f]+", host):
        number = int(host, 16)

        if 0 <= number <= 0xFFFFFFFF:
            return ipaddress.IPv4Address(number)

    return None



def _check_ssrf(user_input: str):
    """
    Inspects HTTP/HTTPS URLs for localhost and non-public IP targets.
    """

    url_pattern = re.compile(
        r"https?://[^\s\"'<>]+",
        re.IGNORECASE
    )

    urls = url_pattern.findall(user_input)

    for url in urls:
        url = url.rstrip(".,;!?)\u007d")

        try:
            parsed_url = urlsplit(url)
            host = parsed_url.hostname
        except ValueError:
            continue

        if not host:
            continue

        host = host.lower().rstrip(".")

        # Detect localhost names.
        if host == "localhost" or host.endswith(".localhost"):
            return {
                "status": "malicious",
                "category": "Server-Side Request Forgery (SSRF)",
                "severity": "high",
                "reason": "Detected a URL targeting localhost.",
                "rule_id": "SSRF_001"
            }

        ip_address = _convert_ip_address(host)

        if ip_address is None:
            continue

        # Handle IPv4-mapped IPv6 addresses.
        if isinstance(ip_address, ipaddress.IPv6Address):
            if ip_address.ipv4_mapped is not None:
                ip_address = ip_address.ipv4_mapped

        # Cloud metadata endpoint.
        if str(ip_address) == "169.254.169.254":
            return {
                "status": "malicious",
                "category": "Server-Side Request Forgery (SSRF)",
                "severity": "critical",
                "reason": "Detected a URL targeting a cloud metadata address.",
                "rule_id": "SSRF_002"
            }

        # Detect loopback addresses.
        if ip_address.is_loopback:
            return {
                "status": "malicious",
                "category": "Server-Side Request Forgery (SSRF)",
                "severity": "high",
                "reason": "Detected a URL targeting a loopback address.",
                "rule_id": "SSRF_001"
            }

        # Detect other non-public destinations.
        if (
            ip_address.is_private
            or ip_address.is_link_local
            or ip_address.is_unspecified
            or ip_address.is_reserved
        ):
            return {
                "status": "malicious",
                "category": "Server-Side Request Forgery (SSRF)",
                "severity": "high",
                "reason": (
                    "Detected a URL targeting a private, link-local, "
                    "or reserved IP address."
                ),
                "rule_id": "SSRF_004"
            }

    return None


def check_signature_detailed(user_input: str) -> dict:
    """
    Performs signature-based detection and returns an explanation.
    """

    if not isinstance(user_input, str):
        raise TypeError("Input must be a string.")

    normalized_input = " ".join(user_input.split())

    # Check URL destinations before general signature rules.
    ssrf_result = _check_ssrf(normalized_input)

    if ssrf_result:
        return ssrf_result

    for rule_id, pattern, category, severity, reason in DETECTION_RULES:
        if re.search(pattern, normalized_input, re.IGNORECASE):
            return {
                "status": "malicious",
                "category": category,
                "severity": severity,
                "reason": reason,
                "rule_id": rule_id
            }

    for pattern in OBFUSCATION_PATTERNS:
        if re.search(pattern, normalized_input, re.IGNORECASE):
            return {
                "status": "obfuscated",
                "category": "Obfuscation",
                "severity": "medium",
                "reason": "Suspicious encoding or obfuscation was detected.",
                "rule_id": "OBFUSCATION_001"
            }

    return {
        "status": "valid",
        "category": None,
        "severity": "none",
        "reason": "No known detection rule was matched.",
        "rule_id": None
    }


def check_signature(user_input: str) -> str:
    """
    Preserves compatibility with the existing proxy integration.
    """
    return check_signature_detailed(user_input)["status"]
