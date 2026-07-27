from scanners.http_client import HTTPClient
from scanners.parser import HTMLParser


class Scanner:

    def __init__(self):

        self.client = HTTPClient()

    def scan(self, target: str):

        response, elapsed = self.client.get(target)

        parser = HTMLParser(response.text)

        return {

            "url": response.url,

            "status": response.status_code,

            "time": round(elapsed, 3),

            "server": response.headers.get("Server", "Unknown"),

            "content_type": response.headers.get(
                "Content-Type",
                "Unknown"
            ),

            "title": parser.title(),

            "language": parser.language(),

            "page_size": len(response.content)

        }