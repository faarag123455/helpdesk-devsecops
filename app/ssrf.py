import http.client
import ipaddress
import socket
import ssl
from urllib.parse import urljoin, urlparse


PRIVATE_DESTINATION_ERROR = (
    "Private, loopback, and link-local destinations are not allowed"
)


class PinnedHTTPSConnection(http.client.HTTPSConnection):
    """Connect to a pinned IP while verifying TLS against the original hostname."""

    def __init__(
        self,
        connect_host: str,
        port: int,
        *,
        server_hostname: str,
        timeout: float,
        context: ssl.SSLContext,
    ) -> None:
        super().__init__(
            connect_host,
            port=port,
            timeout=timeout,
            context=context,
        )
        self._server_hostname = server_hostname

    def connect(self) -> None:
        sock = self._create_connection(
            (self.host, self.port),
            self.timeout,
            self.source_address,
        )
        try:
            self.sock = self._context.wrap_socket(
                sock,
                server_hostname=self._server_hostname,
            )
        except Exception:
            sock.close()
            raise


def validate_attachment_url(raw_url: str) -> str:
    source_url = raw_url.strip()
    if not source_url:
        raise ValueError("URL is required")

    parsed = urlparse(source_url)
    if parsed.scheme.lower() not in {"http", "https"}:
        raise ValueError("Only HTTP and HTTPS URLs are allowed")
    if parsed.username or parsed.password:
        raise ValueError("URLs containing credentials are not allowed")
    if not parsed.hostname:
        raise ValueError("A valid host is required")

    try:
        port = parsed.port
    except ValueError as exc:
        raise ValueError("The URL port is invalid") from exc

    host = parsed.hostname
    try:
        addresses = [ipaddress.ip_address(host)]
    except ValueError:
        try:
            address_info = socket.getaddrinfo(
                host,
                port or (443 if parsed.scheme.lower() == "https" else 80),
            )
        except socket.gaierror as exc:
            raise ValueError("The URL host could not be resolved") from exc

        addresses = []
        for _family, _kind, _proto, _canonname, socket_address in address_info:
            addresses.append(ipaddress.ip_address(socket_address[0]))

    if not addresses or any(not address.is_global for address in addresses):
        raise ValueError(PRIVATE_DESTINATION_ERROR)

    return source_url


def fetch_attachment_url(raw_url: str) -> bytes:
    current_url = validate_attachment_url(raw_url)

    for _redirect_count in range(5):
        parsed = urlparse(current_url)
        host = parsed.hostname
        if host is None:
            raise ValueError("A valid host is required")

        port = parsed.port or (
            443 if parsed.scheme.lower() == "https" else 80
        )

        try:
            address = ipaddress.ip_address(host)
            addresses = [address]
        except ValueError:
            address_info = socket.getaddrinfo(host, port)
            addresses = [
                ipaddress.ip_address(socket_address[0])
                for _family, _kind, _proto, _canonname, socket_address
                in address_info
            ]

        global_addresses = [
            address for address in addresses if address.is_global
        ]
        if not global_addresses:
            raise ValueError(PRIVATE_DESTINATION_ERROR)

        pinned_address = str(global_addresses[0])

        connection: http.client.HTTPConnection
        if parsed.scheme.lower() == "https":
            context = ssl.create_default_context()
            connection = PinnedHTTPSConnection(
                pinned_address,
                port,
                timeout=5,
                context=context,
                server_hostname=host,
            )
        else:
            connection = http.client.HTTPConnection(
                pinned_address,
                port=port,
                timeout=5,
            )

        path = parsed.path or "/"
        if parsed.query:
            path = f"{path}?{parsed.query}"

        host_header = host if port in {80, 443} else f"{host}:{port}"

        try:
            connection.request(
                "GET",
                path,
                headers={
                    "Host": host_header,
                    "User-Agent": "HelpDesk/1.0",
                },
            )
            response = connection.getresponse()

            if response.status in {301, 302, 303, 307, 308}:
                location = response.getheader("Location")
                if not location:
                    raise ValueError("Redirect location is missing")

                current_url = validate_attachment_url(
                    urljoin(current_url, location)
                )
                continue

            if response.status < 200 or response.status >= 300:
                raise ValueError(
                    f"Remote server returned HTTP {response.status}"
                )

            return response.read(20000)

        except (
            http.client.HTTPException,
            OSError,
            ssl.SSLError,
        ) as exc:
            raise ValueError(
                "The attachment URL could not be fetched"
            ) from exc
        finally:
            connection.close()

    raise ValueError("Too many redirects")
