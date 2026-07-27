from core.constants import (
    DEFAULT_THREADS,
    DEFAULT_TIMEOUT
)


class Config:

    def __init__(self):

        self.timeout = DEFAULT_TIMEOUT

        self.threads = DEFAULT_THREADS