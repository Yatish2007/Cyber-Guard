import http.client
import socket
import ssl
import time

from url_validator import resolve_safe_url


MAX_SIZE = 1000000
TIMEOUT = 5


class PinnedHTTPSConnection(http.client.HTTPSConnection):

    def __init__(self, host, ip, port):

        super().__init__(
            host,
            port=port,
            timeout=TIMEOUT,
            context=ssl.create_default_context()
        )

        self.ip = ip

    def connect(self):

        raw_socket = socket.create_connection(
            (self.ip, self.port),
            timeout=TIMEOUT
        )

        try:
            self.sock = self._context.wrap_socket(
                raw_socket,
                server_hostname=self.host
            )

        except Exception:
            raw_socket.close()
            raise


def fetch_webpage(url):

    target = resolve_safe_url(url)

    if target is None:
        return None

    connection = None
    deadline = time.monotonic() + 15

    try:

        if target["scheme"] == "https":

            connection = PinnedHTTPSConnection(
                target["host"],
                target["ip"],
                target["port"]
            )

        else:

            connection = http.client.HTTPConnection(
                target["ip"],
                port=target["port"],
                timeout=TIMEOUT
            )

        connection.request(
            "GET",
            target["path"],
            headers={
                "Host": target["host"],
                "User-Agent": "CyberGuard-AI/1.0",
                "Accept": "text/html",
                "Accept-Encoding": "identity",
                "Connection": "close"
            }
        )

        response = connection.getresponse()

        if response.status != 200:
            return None

        content_type = response.getheader(
            "Content-Type", ""
        ).lower()

        if not content_type.startswith("text/html"):
            return None

        encoding = response.getheader(
            "Content-Encoding", "identity"
        ).lower()

        if encoding != "identity":
            return None

        html = bytearray()

        while True:

            if time.monotonic() > deadline:
                return None

            chunk = response.read1(4096)

            if not chunk:
                break

            html.extend(chunk)

            if len(html) > MAX_SIZE:
                return None

        return html.decode("utf-8", errors="replace")

    except (OSError, http.client.HTTPException, ValueError):
        return None

    finally:

        if connection is not None:
            connection.close()
            