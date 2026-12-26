import ipaddress
from dataclasses import dataclass
from urllib.parse import quote, urlsplit, urlunsplit


class InvalidURL(ValueError):
    pass


@dataclass(frozen=True)
class NormalizedURL:
    value: str
    host: str


def normalize_url(raw_url: str) -> NormalizedURL:
    """Validate and normalize an HTTP(S) URL without connecting to its host."""
    value = raw_url.strip()
    if not value or any(ord(char) < 32 for char in value):
        raise InvalidURL("URL contains invalid characters")
    try:
        parsed = urlsplit(value)
        port = parsed.port
    except ValueError as exc:
        raise InvalidURL("URL is malformed") from exc
    scheme = parsed.scheme.lower()
    if scheme not in {"http", "https"}:
        raise InvalidURL("Only HTTP and HTTPS URLs are supported")
    if not parsed.hostname:
        raise InvalidURL("URL must include a hostname")
    if parsed.username is not None or parsed.password is not None:
        raise InvalidURL("URLs containing credentials are not supported")

    host = parsed.hostname.rstrip(".").lower()
    try:
        ip = ipaddress.ip_address(host)
        normalized_host = f"[{ip.compressed}]" if ip.version == 6 else ip.compressed
        display_host = ip.compressed
    except ValueError:
        try:
            display_host = host.encode("idna").decode("ascii")
        except UnicodeError as exc:
            raise InvalidURL("Hostname is invalid") from exc
        labels = display_host.split(".")
        if len(display_host) > 253 or any(not label or len(label) > 63 for label in labels):
            raise InvalidURL("Hostname is invalid")
        normalized_host = display_host

    default_port = (scheme == "http" and port == 80) or (scheme == "https" and port == 443)
    netloc = normalized_host if port is None or default_port else f"{normalized_host}:{port}"
    # Keep existing escapes: decoding %26 or %2F would turn this into a different URL.
    path = quote(parsed.path or "/", safe="/%:@!$&'()*+,;=-._~")
    query = quote(parsed.query, safe="=&?/:;+,%@!$'()*-._~")
    return NormalizedURL(urlunsplit((scheme, netloc, path, query, "")), display_host)


def classify_threat(stats: dict[str, int]) -> tuple[str, int, str]:
    malicious = max(0, int(stats.get("malicious", 0)))
    suspicious = max(0, int(stats.get("suspicious", 0)))
    harmless = max(0, int(stats.get("harmless", 0)))
    undetected = max(0, int(stats.get("undetected", 0)))
    total = malicious + suspicious + harmless + undetected
    if not total:
        return "Unknown", 0, "No vendor returned a verdict, so this URL could not be assessed."
    weighted = malicious + (suspicious * 0.5)
    score = round((weighted / total) * 100)
    if malicious >= 2:
        classification = "Malicious"
        rule = "two or more vendors classified the URL as malicious"
    elif malicious == 1 or suspicious >= 2:
        classification = "Suspicious"
        rule = "one malicious detection or two or more suspicious detections were reported"
    else:
        classification = "Safe"
        rule = "fewer than one malicious and fewer than two suspicious detections were reported"
    explanation = (
        f"Classified as {classification} because {rule}. Threat score {score}/100 is the "
        f"weighted share of {malicious} malicious and {suspicious} suspicious verdicts across {total} verdicts."
    )
    return classification, score, explanation

