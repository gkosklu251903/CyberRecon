import time
import requests

from core.constants import DEFAULT_TIMEOUT


class HTTPClient:
    """
    HTTP istemcisi.
    """

    def __init__(self):

        self.timeout = DEFAULT_TIMEOUT

    def get(self, url: str):

        start = time.perf_counter()

        response = requests.get(
            url,
            timeout=self.timeout,
            allow_redirects=True,
            verify=True
        )

        elapsed = time.perf_counter() - start

        return response, elapsed