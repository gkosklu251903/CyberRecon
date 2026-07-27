import os

APP_NAME = "CyberRecon"

VERSION = "3.0.0-alpha"

AUTHOR = "Göktuğ Köşklü"

DESCRIPTION = "AI Assisted Security Recon Framework"

DEFAULT_TIMEOUT = int(os.environ.get("TIMEOUT", "5"))

DEFAULT_THREADS = int(os.environ.get("THREADS", "50"))

LOG_LEVEL = os.environ.get("LOG_LEVEL", "INFO").upper()
