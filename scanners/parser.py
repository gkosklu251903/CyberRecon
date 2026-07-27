from bs4 import BeautifulSoup


class HTMLParser:

    def __init__(self, html: str):

        self.soup = BeautifulSoup(html, "lxml")

    def title(self):

        if self.soup.title:

            return self.soup.title.text.strip()

        return "Unknown"

    def language(self):

        html = self.soup.find("html")

        if html:

            return html.get("lang", "Unknown")

        return "Unknown"
