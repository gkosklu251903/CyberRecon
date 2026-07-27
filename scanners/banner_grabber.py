import socket
import ssl
from typing import Optional


class BannerGrabber:
    def __init__(self, timeout: float = 2.0) -> None:
        self.timeout = timeout

    def grab_banner(self, host: str, port: int) -> Optional[str]:
        try:
            with socket.create_connection((host, port), timeout=self.timeout) as sock:
                sock.settimeout(self.timeout)
                if port in {80, 8080, 8000, 8443}:
                    return self._grab_http_banner(host, port, sock)
                if port == 443:
                    return self._grab_https_banner(host, sock)
                return self._grab_text_banner(sock)
        except Exception:
            return None

    def _grab_text_banner(self, sock: socket.socket) -> Optional[str]:
        try:
            banner = sock.recv(2048)
            if banner:
                return banner.decode("utf-8", errors="ignore").strip()
        except Exception:
            pass
        return None

    def _grab_http_banner(self, host: str, port: int, sock: socket.socket) -> Optional[str]:
        try:
            request = f"HEAD / HTTP/1.0\r\nHost: {host}\r\nConnection: close\r\n\r\n"
            sock.sendall(request.encode("utf-8"))
            response = sock.recv(2048)
            return response.decode("utf-8", errors="ignore").split("\r\n", 1)[0]
        except Exception:
            return self._grab_text_banner(sock)

    def _grab_https_banner(self, host: str, sock: socket.socket) -> Optional[str]:
        try:
            context = ssl.create_default_context()
            context.check_hostname = False
            context.verify_mode = ssl.CERT_NONE
            with context.wrap_socket(sock, server_hostname=host) as ssock:
                request = f"HEAD / HTTP/1.0\r\nHost: {host}\r\nConnection: close\r\n\r\n"
                ssock.sendall(request.encode("utf-8"))
                response = ssock.recv(2048)
                return response.decode("utf-8", errors="ignore").split("\r\n", 1)[0]
        except Exception:
            return None
