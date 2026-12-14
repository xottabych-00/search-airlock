from html.parser import HTMLParser

from https_fetcher import FetchedPage, FetchRejected

MAX_TEXT_CHARS = 12_000


class _HTMLText(HTMLParser):
    _skip = {"script", "style", "template"}
    _blocks = {"br", "p", "div", "li", "section", "article", "tr",
               "h1", "h2", "h3", "h4", "h5", "h6"}

    def __init__(self):
        super().__init__(convert_charrefs=True)
        self.parts = []
        self.suppressed = []

    def handle_starttag(self, tag, attrs):
        if tag in self._skip:
            self.suppressed.append(tag)
        elif not self.suppressed and tag in self._blocks:
            self.parts.append("\n")

    def handle_endtag(self, tag):
        if self.suppressed:
            if tag == self.suppressed[-1]:
                self.suppressed.pop()
        elif tag in self._blocks:
            self.parts.append("\n")

    def handle_data(self, data):
        if not self.suppressed:
            self.parts.append(data)


def extract_text(page: FetchedPage) -> str:
    if page.content_type not in {"text/html", "text/plain"}:
        raise FetchRejected("unsupported MIME type")

    try:
        text = page.body.decode(page.charset or "utf-8", errors="strict")
    except (LookupError, UnicodeError) as exc:
        raise FetchRejected("could not decode page") from exc

    if page.content_type == "text/html":
        parser = _HTMLText()
        parser.feed(text)
        parser.close()
        text = "".join(parser.parts).strip()

    if len(text) > MAX_TEXT_CHARS:
        raise FetchRejected("extracted text exceeds 12000 characters")
    return text