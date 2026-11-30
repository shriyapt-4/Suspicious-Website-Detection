"""
detector.py — Heuristic URL & Suspicious Website Detection Engine

This module analyzes a URL purely as text using defensive string-based checks.
It NEVER connects to, fetches, opens, or visits the submitted URL.
"""

from __future__ import annotations

import ipaddress
import json
import re
import sys
import unicodedata
from typing import Any
from urllib.parse import unquote, urlparse

MAX_URL_LENGTH = 2048

# Common multi-part public suffixes so we don't miscount normal domains as excessive subdomains.
MULTI_PART_TLDS = {
    "co.uk", "org.uk", "ac.uk", "gov.uk",
    "co.in", "org.in", "ac.in", "gov.in", "net.in", "edu.in",
    "com.au", "org.au", "edu.au", "gov.au",
    "co.jp", "ne.jp", "or.jp",
    "com.br", "com.mx", "co.za", "co.nz",
}

# Top-level domains frequently seen in disposable or phishing campaigns.
HIGH_RISK_TLDS = {
    "tk", "ml", "ga", "cf", "gq", "xyz", "top", "zip", "mov",
    "click", "work", "cfd", "sbs", "rest", "icu", "buzz", "cam",
}

# Well-known URL shortener domains that mask the final destination.
URL_SHORTENERS = {
    "bit.ly", "tinyurl.com", "t.co", "goo.gl", "ow.ly",
    "is.gd", "buff.ly", "rebrand.ly", "cutt.ly", "shorturl.at",
    "rb.gy", "tiny.cc",
}

# Lure and brand-impersonation terms often placed inside deceptive domains or query lures.
SUSPICIOUS_LURE_KEYWORDS = {
    "login", "signin", "verify", "verification", "update", "secure",
    "security", "account", "banking", "password", "confirm", "wallet",
    "suspend", "suspended", "urgent", "paypal", "apple", "microsoft",
    "amazon", "netflix", "billing", "unlock", "recover",
}

EXECUTABLE_OR_DOUBLE_EXT_RE = re.compile(
    r"\.(?:exe|apk|bat|cmd|scr|msi|ps1|vbs|jar|dmg)(?:$|[?#])"
    r"|\.(?:pdf|doc|docx|xls|xlsx|jpg|png|html)\.(?:exe|scr|apk|bat|zip|js)(?:$|[?#])",
    re.IGNORECASE,
)

PERCENT_ENCODING_RE = re.compile(r"%[0-9a-fA-F]{2}")
EMBEDDED_URL_RE = re.compile(r"https?://", re.IGNORECASE)
IPV4_LIKE_RE = re.compile(r"^\d{1,3}(?:\.\d{1,3}){3}$")
OBFUSCATED_IP_RE = re.compile(r"^(?:0x[0-9a-fA-F]+|\d{8,12})$")
HOSTNAME_LABEL_RE = re.compile(r"^[a-zA-Z0-9\u0080-\uffff-]+$")

BUILTIN_TEST_CASES = [
    {
        "label": "Legitimate Developer Docs",
        "category": "legitimate",
        "expected_risk": "LOW",
        "url": "https://docs.python.org/3/library/urllib.parse.html",
        "notes": "Clean HTTPS domain, standard depth, no deceptive tokens.",
    },
    {
        "label": "Legitimate Code Repository",
        "category": "legitimate",
        "expected_risk": "LOW",
        "url": "https://github.com/topics/cybersecurity",
        "notes": "Trusted HTTPS structure with clean path.",
    },
    {
        "label": "Unencrypted HTTP Site",
        "category": "legitimate",
        "expected_risk": "LOW",
        "url": "http://neverssl.com/",
        "notes": "Uses plain HTTP (+15), still stays in LOW risk tier.",
    },
    {
        "label": "Shortened HTTP Lure Link",
        "category": "suspicious",
        "expected_risk": "MEDIUM",
        "url": "http://bit.ly/3xVerifyAccount",
        "notes": "Combines unencrypted HTTP with a URL shortener hiding the destination.",
    },
    {
        "label": "Hyphenated Lure Domain",
        "category": "suspicious",
        "expected_risk": "MEDIUM",
        "url": "https://secure-account-update-portal.xyz/login/verify",
        "notes": "Excessive hyphens, high-risk .xyz TLD, and security lure keywords in host.",
    },
    {
        "label": "Excessive Subdomain Chain",
        "category": "suspicious",
        "expected_risk": "MEDIUM",
        "url": "https://login.verify.support.portal.example.com/auth",
        "notes": "Stacks 4 subdomains to push the real domain out of sight.",
    },
    {
        "label": "Raw IP Host with Open Redirect",
        "category": "high_risk",
        "expected_risk": "HIGH",
        "url": "http://192.168.1.45:8080/paypal-login/verify-account/secure-update/index.php?redirect=https://evil.test",
        "notes": "HTTP, IP address host, non-standard port, embedded redirect URL, and lure terms.",
    },
    {
        "label": "Credential @ Trick + Punycode",
        "category": "high_risk",
        "expected_risk": "HIGH",
        "url": "https://paypal.com@xn--pple-43d.xyz/signin/confirm",
        "notes": "Uses @ authority confusion and xn-- punycode look-alike domain.",
    },
    {
        "label": "Unicode Homograph Spoof",
        "category": "high_risk",
        "expected_risk": "HIGH",
        "url": "http://www.аpple-support-verify.com/account/login",
        "notes": "Contains Cyrillic 'а' (U+0430) mixed with Latin characters to mimic 'apple'.",
    },
    {
        "label": "Empty Input",
        "category": "invalid",
        "expected_risk": "INVALID",
        "url": "",
        "notes": "Should return a clear validation error without crashing.",
    },
    {
        "label": "Missing Scheme / Malformed",
        "category": "invalid",
        "expected_risk": "INVALID",
        "url": "not a valid url",
        "notes": "Missing http:// or https:// scheme and contains spaces.",
    },
    {
        "label": "Unsafe Script Scheme",
        "category": "invalid",
        "expected_risk": "INVALID",
        "url": "javascript:alert(1)",
        "notes": "Non-web script URI is rejected safely as an invalid web URL.",
    },
]


class URLValidationError(ValueError):
    """Raised when a submitted URL fails basic structural validation."""


def _detect_scripts(text: str) -> set[str]:
    scripts: set[str] = set()
    for ch in text:
        if ord(ch) <= 127:
            if ch.isalpha():
                scripts.add("LATIN")
            continue
        name = unicodedata.name(ch, "")
        if name:
            scripts.add(name.split(" ", 1)[0])
        else:
            scripts.add("NON_ASCII")
    return scripts


def _extract_tld_and_subdomains(hostname: str) -> tuple[str, int]:
    """Return (tld, subdomain_count) for a domain hostname."""
    labels = [lbl for lbl in hostname.lower().split(".") if lbl]
    if len(labels) < 2:
        return ("", 0)

    last_two = ".".join(labels[-2:])
    if last_two in MULTI_PART_TLDS and len(labels) >= 3:
        registrable_parts = 3
        tld = labels[-1]
    else:
        registrable_parts = 2
        tld = labels[-1]

    subdomains = labels[:-registrable_parts]
    # Ignore a lone 'www' when counting suspiciously deep subdomains.
    if subdomains == ["www"]:
        subdomain_count = 0
    else:
        subdomain_count = len(subdomains)

    return (tld, subdomain_count)


def _is_ip_host(hostname: str) -> tuple[bool, str]:
    cleaned = hostname.strip("[]")
    try:
        ip_obj = ipaddress.ip_address(cleaned)
        return True, f"IPv{ip_obj.version} address ({cleaned})"
    except ValueError:
        pass

    if IPV4_LIKE_RE.match(cleaned):
        return True, f"IP-like numeric host ({cleaned})"
    if OBFUSCATED_IP_RE.match(cleaned):
        return True, f"Obfuscated numeric/hex IP host ({cleaned})"
    return False, ""


def validate_url(raw_url: Any) -> tuple[str, Any]:
    """Validate URL format and return (normalized_url, parsed_result)."""
    if not isinstance(raw_url, str):
        raise URLValidationError("URL input must be a text string.")

    url = raw_url.strip()
    if not url:
        raise URLValidationError("Please enter a URL to analyse. Empty input cannot be checked.")

    if len(url) > MAX_URL_LENGTH:
        raise URLValidationError(
            f"URL exceeds the maximum supported length of {MAX_URL_LENGTH} characters."
        )

    if any(ch.isspace() for ch in url):
        raise URLValidationError(
            "Invalid URL: web addresses cannot contain spaces or line breaks."
        )

    parsed = urlparse(url)
    scheme = parsed.scheme.lower()
    if scheme not in ("http", "https"):
        if not scheme:
            raise URLValidationError(
                "Please enter a full URL starting with http:// or https:// (for example, https://example.com)."
            )
        raise URLValidationError(
            f"Unsupported URL scheme '{scheme}:'. Only http:// and https:// website links are analysed."
        )

    if not parsed.netloc:
        raise URLValidationError(
            "Invalid URL: missing website domain or host after the protocol."
        )

    try:
        hostname = parsed.hostname
        port = parsed.port
    except ValueError as exc:
        raise URLValidationError(f"Invalid URL host or port syntax: {exc}") from exc

    if not hostname:
        raise URLValidationError("Invalid URL: unable to identify a valid hostname.")

    is_ip, _ = _is_ip_host(hostname)
    if not is_ip and hostname.lower() != "localhost":
        if "." not in hostname or hostname.startswith(".") or hostname.endswith("."):
            raise URLValidationError(
                "Invalid domain format: hostname must include a valid domain extension (e.g. example.com)."
            )
        labels = hostname.split(".")
        if any(not lbl or not HOSTNAME_LABEL_RE.match(lbl) for lbl in labels):
            raise URLValidationError(
                "Invalid domain characters: host labels may only contain letters, numbers, and hyphens."
            )

    if port is not None and not (1 <= port <= 65535):
        raise URLValidationError("Invalid port number in URL.")

    return url, parsed


def analyze_url(raw_url: Any) -> dict[str, Any]:
    """
    Validate and inspect a URL using defensive string-based heuristics.
    Returns a transparent dictionary containing score, classification, checks, and anatomy.
    """
    url, parsed = validate_url(raw_url)
    scheme = parsed.scheme.lower()
    hostname = (parsed.hostname or "").lower()
    raw_hostname = parsed.hostname or ""
    port = parsed.port
    path = parsed.path or "/"
    query = parsed.query or ""

    is_ip, ip_detail = _is_ip_host(raw_hostname)
    tld, subdomain_count = ("", 0) if is_ip else _extract_tld_and_subdomains(hostname)

    checks: list[dict[str, Any]] = []

    def add_check(
        check_id: str,
        name: str,
        category: str,
        points_if_triggered: int,
        triggered: bool,
        severity: str,
        matched_value: str,
        explanation: str,
    ) -> None:
        checks.append({
            "id": check_id,
            "name": name,
            "category": category,
            "triggered": triggered,
            "points": points_if_triggered if triggered else 0,
            "max_points": points_if_triggered,
            "severity": severity if triggered else "pass",
            "matched_value": matched_value,
            "explanation": explanation,
        })

    # 1. Transport protocol check
    add_check(
        check_id="unencrypted_http",
        name="Unencrypted HTTP Protocol",
        category="Transport",
        points_if_triggered=15,
        triggered=(scheme == "http"),
        severity="medium",
        matched_value=f"{scheme}://",
        explanation=(
            "Plain HTTP does not encrypt traffic between your browser and the server, leaving logins and data exposed."
            if scheme == "http"
            else "Uses HTTPS encryption in the URL scheme."
        ),
    )

    # 2. IP address host check
    add_check(
        check_id="ip_address_host",
        name="IP Address Hostname",
        category="Domain & Identity",
        points_if_triggered=35,
        triggered=is_ip,
        severity="high",
        matched_value=ip_detail if is_ip else raw_hostname,
        explanation=(
            "Uses a numeric IP address instead of a domain name, a common tactic to avoid domain reputation checks."
            if is_ip
            else "Uses a standard domain name rather than a raw IP address."
        ),
    )

    # 3. Misleading '@' symbol in authority
    has_at_authority = "@" in parsed.netloc
    add_check(
        check_id="at_symbol_authority",
        name="Misleading '@' Credential Trick",
        category="Structure",
        points_if_triggered=30,
        triggered=has_at_authority,
        severity="high",
        matched_value=parsed.netloc if has_at_authority else "None",
        explanation=(
            "Contains '@' before the path. Browsers treat text before '@' as a username and actually visit the host after '@'."
            if has_at_authority
            else "No '@' credential obfuscation found in the URL authority."
        ),
    )

    # 4. Punycode domain check
    punycode_labels = [lbl for lbl in hostname.split(".") if lbl.startswith("xn--")]
    has_punycode = len(punycode_labels) > 0
    add_check(
        check_id="punycode_domain",
        name="Punycode (xn--) Domain",
        category="Encoding",
        points_if_triggered=30,
        triggered=has_punycode,
        severity="high",
        matched_value=", ".join(punycode_labels) if has_punycode else "None",
        explanation=(
            "Uses Punycode ('xn--') encoding for international characters, which attackers sometimes abuse for look-alike spoofing."
            if has_punycode
            else "No Punycode ('xn--') labels detected."
        ),
    )

    # 5. Unicode / mixed-script homograph check
    non_ascii_host_chars = [ch for ch in raw_hostname if ord(ch) > 127]
    non_ascii_url_chars = [ch for ch in url if ord(ch) > 127]
    host_scripts = _detect_scripts(raw_hostname)
    mixed_script_host = len(non_ascii_host_chars) > 0 and len(host_scripts) > 1

    if mixed_script_host:
        unicode_triggered = True
        unicode_points = 35
        unicode_severity = "high"
        unicode_match = f"{raw_hostname} (scripts: {', '.join(sorted(host_scripts))})"
        unicode_desc = (
            "Mixes different writing scripts (such as Cyrillic and Latin) inside the domain name — a classic homograph spoofing pattern."
        )
    elif non_ascii_host_chars:
        unicode_triggered = True
        unicode_points = 25
        unicode_severity = "medium"
        unicode_match = "".join(sorted(set(non_ascii_host_chars)))
        unicode_desc = (
            "Contains non-ASCII Unicode characters in the domain name, which can visually imitate familiar letters."
        )
    elif non_ascii_url_chars:
        unicode_triggered = True
        unicode_points = 15
        unicode_severity = "low"
        unicode_match = f"{len(non_ascii_url_chars)} non-ASCII char(s) in path/query"
        unicode_desc = (
            "Contains non-ASCII Unicode characters in the path or query string."
        )
    else:
        unicode_triggered = False
        unicode_points = 25
        unicode_severity = "pass"
        unicode_match = "ASCII only"
        unicode_desc = "Contains only standard ASCII characters."

    add_check(
        check_id="unicode_homograph",
        name="Unicode & Look-Alike Characters",
        category="Encoding",
        points_if_triggered=unicode_points,
        triggered=unicode_triggered,
        severity=unicode_severity,
        matched_value=unicode_match,
        explanation=unicode_desc,
    )

    # 6. Excessive subdomains check
    excessive_subdomains = (not is_ip) and subdomain_count >= 3
    add_check(
        check_id="excessive_subdomains",
        name="Excessive Subdomains",
        category="Domain & Identity",
        points_if_triggered=20,
        triggered=excessive_subdomains,
        severity="medium",
        matched_value=f"{subdomain_count} subdomain level(s)",
        explanation=(
            f"Contains {subdomain_count} subdomain levels before the main domain, which can disguise the true website owner."
            if excessive_subdomains
            else f"Subdomain depth is normal ({subdomain_count} level(s))."
        ),
    )

    # 7. Unusually long URL check
    url_len = len(url)
    if url_len > 120:
        len_triggered = True
        len_points = 25
        len_sev = "high"
        len_desc = f"URL is {url_len} characters long (>120). Attackers often pad URLs to hide the real domain in address bars."
    elif url_len > 75:
        len_triggered = True
        len_points = 15
        len_sev = "medium"
        len_desc = f"URL is {url_len} characters long (>75), longer than typical homepage or login links."
    else:
        len_triggered = False
        len_points = 15
        len_sev = "pass"
        len_desc = f"URL length ({url_len} characters) is within a normal range."

    add_check(
        check_id="unusual_length",
        name="Unusually Long URL",
        category="Structure",
        points_if_triggered=len_points,
        triggered=len_triggered,
        severity=len_sev,
        matched_value=f"{url_len} characters",
        explanation=len_desc,
    )

    # 8. Misleading symbols & obfuscation (excessive hyphens, // in path, heavy % encoding, embedded redirect URL)
    hyphen_count = raw_hostname.count("-")
    double_slash_path = "//" in path
    encoded_tokens = PERCENT_ENCODING_RE.findall(url)
    decoded_query = unquote(query)
    embedded_url_in_query = bool(EMBEDDED_URL_RE.search(decoded_query))

    symbol_reasons: list[str] = []
    if hyphen_count >= 3:
        symbol_reasons.append(f"{hyphen_count} hyphens in hostname")
    if double_slash_path:
        symbol_reasons.append("'//' redirect sequence in path")
    if len(encoded_tokens) >= 5:
        symbol_reasons.append(f"{len(encoded_tokens)} percent-encoded sequences")
    if embedded_url_in_query:
        symbol_reasons.append("embedded http/https URL inside query")

    symbols_triggered = len(symbol_reasons) > 0
    add_check(
        check_id="misleading_symbols",
        name="Misleading Symbols & Obfuscation",
        category="Structure",
        points_if_triggered=15,
        triggered=symbols_triggered,
        severity="medium",
        matched_value="; ".join(symbol_reasons) if symbols_triggered else "None",
        explanation=(
            "Detected structural obfuscation clues (" + ", ".join(symbol_reasons) + ") often used to disguise redirects or spoof brand names."
            if symbols_triggered
            else "No excessive hyphens, double-slash redirects, or heavy URL encoding found."
        ),
    )

    # 9. Non-standard port check
    non_standard_port = port is not None and port not in (80, 443)
    add_check(
        check_id="non_standard_port",
        name="Non-Standard Port Number",
        category="Transport",
        points_if_triggered=15,
        triggered=non_standard_port,
        severity="medium",
        matched_value=f"Port {port}" if port is not None else "Default port",
        explanation=(
            f"Specifies non-standard port :{port}. Legitimate public sites usually rely on standard ports 80 or 443."
            if non_standard_port
            else "Uses standard web port."
        ),
    )

    # 10. High-risk TLD check
    risky_tld = (not is_ip) and (tld in HIGH_RISK_TLDS)
    add_check(
        check_id="high_risk_tld",
        name="Frequently Abused Domain Extension",
        category="Domain & Identity",
        points_if_triggered=15,
        triggered=risky_tld,
        severity="medium",
        matched_value=f".{tld}" if tld else "N/A",
        explanation=(
            f"Uses the '.{tld}' extension, which has higher statistical abuse in disposable phishing campaigns."
            if risky_tld
            else (f"Domain extension '.{tld}' is not on the high-abuse TLD list." if tld else "No TLD (IP host).")
        ),
    )

    # 11. URL shortener check
    is_shortener = hostname in URL_SHORTENERS or any(
        hostname.endswith("." + s) for s in URL_SHORTENERS
    )
    add_check(
        check_id="url_shortener",
        name="URL Shortener Service",
        category="Domain & Identity",
        points_if_triggered=15,
        triggered=is_shortener,
        severity="medium",
        matched_value=hostname if is_shortener else "None",
        explanation=(
            "Shortened URLs conceal the true destination website until clicked."
            if is_shortener
            else "Not a known URL shortening domain."
        ),
    )

    # 12. Phishing lure keywords in suspicious domain/path context or executable double extension
    host_tokens = [tok for tok in re.split(r"[^a-zA-Z0-9]+", hostname) if tok]
    host_lure_hits = sorted({tok for tok in host_tokens if tok in SUSPICIOUS_LURE_KEYWORDS})
    path_tokens = [tok for tok in re.split(r"[^a-zA-Z0-9]+", (path + " " + query).lower()) if tok]
    path_lure_hits = sorted({tok for tok in path_tokens if tok in SUSPICIOUS_LURE_KEYWORDS})
    exec_ext_match = EXECUTABLE_OR_DOUBLE_EXT_RE.search(path)

    lure_reasons: list[str] = []
    if host_lure_hits:
        lure_reasons.append(f"in host: {', '.join(host_lure_hits)}")
    if len(path_lure_hits) >= 2:
        lure_reasons.append(f"multiple in path/query: {', '.join(path_lure_hits[:4])}")
    if exec_ext_match:
        lure_reasons.append(f"suspicious file extension: {exec_ext_match.group(0)}")

    lure_triggered = len(lure_reasons) > 0
    add_check(
        check_id="lure_keywords_or_extension",
        name="Phishing Lure Terms / Risky Extension",
        category="Keywords",
        points_if_triggered=15,
        triggered=lure_triggered,
        severity="medium",
        matched_value="; ".join(lure_reasons) if lure_triggered else "None",
        explanation=(
            "Detected security/brand lure terms in the domain or multiple sensitive keywords/risky file extensions ("
            + "; ".join(lure_reasons)
            + ")."
            if lure_triggered
            else "No deceptive brand/lure keywords in the domain or risky executable file extensions."
        ),
    )

    raw_score = sum(c["points"] for c in checks)
    risk_score = min(100, raw_score)

    if risk_score >= 55:
        risk_level = "HIGH"
        verdict = "Multiple strong suspicious indicators detected. Do not enter credentials or trust this link without independent verification."
    elif risk_score >= 25:
        risk_level = "MEDIUM"
        verdict = "Some caution signals were found. Verify the domain owner carefully before interacting with this website."
    else:
        risk_level = "LOW"
        verdict = "Few or no suspicious URL patterns were detected. Still verify the source independently before sharing sensitive data."

    triggered_checks = [c for c in checks if c["triggered"]]
    passed_checks = [c for c in checks if not c["triggered"]]

    return {
        "valid": True,
        "url": url,
        "risk_score": risk_score,
        "raw_score": raw_score,
        "risk_level": risk_level,
        "verdict": verdict,
        "triggered_count": len(triggered_checks),
        "total_checks": len(checks),
        "checks": checks,
        "triggered_checks": triggered_checks,
        "passed_checks": passed_checks,
        "anatomy": {
            "scheme": scheme,
            "hostname": raw_hostname,
            "port": port if port is not None else (443 if scheme == "https" else 80),
            "explicit_port": port,
            "is_ip_host": is_ip,
            "tld": tld if tld else ("IP" if is_ip else "none"),
            "subdomain_count": subdomain_count,
            "path": path,
            "query_length": len(query),
            "total_length": url_len,
        },
        "safety_notice": (
            "Passive heuristic check only: this tool inspects URL text and never connects to or opens the submitted website."
        ),
    }


def main() -> int:
    """CLI entrypoint reading JSON {'url': ...} from stdin for safe cross-process calls."""
    if "--cli" in sys.argv:
        try:
            payload = json.loads(sys.stdin.read() or "{}")
            result = analyze_url(payload.get("url", ""))
            print(json.dumps(result))
            return 0
        except URLValidationError as exc:
            print(json.dumps({"valid": False, "error": str(exc)}))
            return 2
        except Exception as exc:
            print(json.dumps({"valid": False, "error": f"Unexpected analysis error: {exc}"}))
            return 1

    if len(sys.argv) > 1:
        try:
            result = analyze_url(sys.argv[1])
            print(json.dumps(result, indent=2))
            return 0
        except URLValidationError as exc:
            print(json.dumps({"valid": False, "error": str(exc)}, indent=2))
            return 2

    print("Usage: python3 detector.py <url>  OR  echo '{\"url\":\"...\"}' | python3 detector.py --cli")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
