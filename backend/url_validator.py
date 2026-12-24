import socket
import ipaddress
from urllib.parse import urlsplit


def resolve_safe_url(url):

    try:
        if any(c.isspace() or ord(c) < 32 for c in url):
            return None

        parsed = urlsplit(url)

        if parsed.scheme not in ("http", "https"):
            return None

        if not parsed.hostname:
            return None

        if parsed.username is not None:
            return None

        if parsed.password is not None:
            return None

        if parsed.query or parsed.fragment:
            return None

        host = parsed.hostname.encode("idna").decode("ascii")

        port = parsed.port or (
            443 if parsed.scheme == "https" else 80
        )

        expected_port = 443 if parsed.scheme == "https" else 80

        if port != expected_port:
            return None

        addresses = socket.getaddrinfo(
            host,
            port,
            socket.AF_INET,
            socket.SOCK_STREAM
        )

        if not addresses:
            return None

        safe_ips = []

        for address in addresses:

            ip = ipaddress.ip_address(address[4][0])

            if not ip.is_global or ip.is_multicast:
                return None

            safe_ips.append(str(ip))

        return {
            "host": host,
            "port": port,
            "ip": safe_ips[0],
            "scheme": parsed.scheme,
            "path": parsed.path or "/"
        }

    except (ValueError, OSError, UnicodeError):
        return None


def validate_url(url):
    return resolve_safe_url(url) is not None