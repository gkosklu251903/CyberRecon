import time

import requests
from requests.adapters import HTTPAdapter
from urllib3.util.retry import Retry

from core.config_loader import DEFAULT_RETRIES, DEFAULT_USER_AGENT
from core.constants import DEFAULT_TIMEOUT


class HTTPClient:
    """
    HTTP istemcisi.
    """

    def __init__(self, timeout=DEFAULT_TIMEOUT, user_agent=DEFAULT_USER_AGENT, retries=DEFAULT_RETRIES):

        self.timeout = timeout

        self.session = requests.Session()
        self.session.headers.update({"User-Agent": user_agent})

        retry = Retry(
            total=retries,
            backoff_factor=0.5,
            status_forcelist=[500, 502, 503, 504],
            allowed_methods=["GET"],
        )
        adapter = HTTPAdapter(max_retries=retry)
        self.session.mount("http://", adapter)
        self.session.mount("https://", adapter)

    def get(self, url: str, headers: dict | None = None):

        start = time.perf_counter()

        response = self.session.get(
            url, timeout=self.timeout, allow_redirects=True, verify=True, headers=headers
        )

        elapsed = time.perf_counter() - start

        return response, elapsed

    def post(self, url: str, json: dict | None = None, headers: dict | None = None):

        start = time.perf_counter()

        response = self.session.post(
            url, json=json, timeout=self.timeout, allow_redirects=True, verify=True, headers=headers
        )

        elapsed = time.perf_counter() - start

        return response, elapsed

    def options(self, url: str, headers: dict | None = None):

        start = time.perf_counter()

        response = self.session.options(
            url, timeout=self.timeout, allow_redirects=True, verify=True, headers=headers
        )

        elapsed = time.perf_counter() - start

        return response, elapsed
