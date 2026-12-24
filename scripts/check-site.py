#!/usr/bin/env python3
"""Validate the static rshc site in site/. Python 3.9+ standard library only."""

from __future__ import annotations

import json
import re
import sys
import xml.etree.ElementTree as ElementTree
from html.parser import HTMLParser
from pathlib import Path
from urllib.parse import unquote, urlsplit

SITE = Path(__file__).resolve().parent.parent / "site"
ORIGIN = "https://rshc.maxgfr.fr"
SOCIAL_IMAGE = ORIGIN + "/assets/og.png"

# Page file -> canonical path.
INDEXED_PAGES = {
    "index.html": "/",
    "files/index.html": "/files/",
    "compiler/index.html": "/compiler/",
    "security/index.html": "/security/",
}
PAGES = {**INDEXED_PAGES, "404.html": "/404.html"}

PQBOX_INSTALL = "cargo install pqbox-cli --version '=1.4.3' --locked"

# Copy that must stay visible on each page (compared case-insensitively).
REQUIRED_COPY = {
    "index.html": [
        "Two modes, no connecting door",
        "No shared pipeline between these software modes",
        "Synthetic demonstration",
        "Install rshc",
        "brew install maxgfr/tap/rshc",
        PQBOX_INSTALL,
        "The Homebrew formula does not install pqbox",
        "Obfuscation, not confidentiality",
        "the generated artifact includes its decryption key",
        "Neither mode is post-quantum",
        "Plain TAR archive, not encrypted",
        "never executes it",
        "Releases are unsigned unless",
    ],
    "files/index.html": [
        "Synthetic demonstration",
        PQBOX_INSTALL,
        "never executes decrypted file contents",
        "creates an unencrypted TAR archive",
        "ML-KEM-1024 + P-384",
        "ML-DSA-87 + ECDSA P-384",
        "rshc keygen kem --out recipient",
        "rshc seal --to recipient.pub --input report.txt --output report.pqb",
        "rshc open --key recipient.sec --input report.pqb --output restored.txt",
        "rshc keygen sign --out signer",
        "rshc sign --key signer.sec --input report.txt --output report.sig",
        "rshc verify --key signer.pub --input report.txt --sig report.sig",
        "rshc pack -o documents.tar report.txt appendix.txt",
    ],
    "compiler/index.html": [
        "Synthetic demonstration",
        "Obfuscation, not confidentiality or DRM",
        "the generated artifact includes the decryption key",
        "neither is post-quantum",
        "does not guarantee secrecy during execution",
        "rshc legacy -f script.sh",
        "rshc legacy -f script.sh -n",
    ],
    "security/index.html": [
        "separate security models",
        "obfuscation tool, not DRM",
        "the decryption key is part of the executable",
        "Neither classic nor native mode is post-quantum",
        "Releases are unsigned unless",
        "Report a vulnerability",
    ],
    "404.html": ["obfuscation, not confidentiality"],
}

# Claims the repository does not support. Rephrase rather than negate them.
BANNED_CLAIMS = [
    r"unbreakable",
    r"uncrackable",
    r"unhackable",
    r"tamper[- ]?proof",
    r"bullet[- ]?proof",
    r"quantum[- ]?proof",
    r"100\s*% secure",
    r"(?:maximum|max|perfect|total|absolute) security",
    r"(?:military|bank)[- ]grade",
    r"FIPS(?:[- ]140(?:-\d)?)?[- ](?:validated|certified|compliant|approved)",
    r"(?:independently|externally|professionally|security)[- ]audited",
    r"guaranteed (?:security|confidentiality|protection)",
    r"(?:all|current) releases are signed",
    r"trusted by",
]

VOID_ELEMENTS = {
    "area", "base", "br", "col", "embed", "hr", "img", "input", "link",
    "meta", "source", "track", "wbr",
}
# Inline elements do not introduce a word break in the extracted text.
INLINE_ELEMENTS = {"a", "b", "code", "em", "i", "span", "strong"}
HIDDEN_TEXT = {"script", "style", "title", "template"}

# (tag, attribute) pairs a browser fetches while rendering the page.
RUNTIME_ATTRIBUTES = {
    ("audio", "src"), ("embed", "src"), ("iframe", "src"), ("image", "href"),
    ("image", "xlink:href"), ("img", "src"), ("input", "src"),
    ("object", "data"), ("script", "src"), ("source", "src"),
    ("track", "src"), ("use", "href"), ("use", "xlink:href"),
    ("video", "poster"), ("video", "src"),
}
RUNTIME_LINK_RELS = {
    "stylesheet", "icon", "apple-touch-icon", "mask-icon", "manifest",
    "preload", "modulepreload", "prefetch", "preconnect", "dns-prefetch",
}

CSS_URL = re.compile(r"url\(\s*(?:\"([^\"]*)\"|'([^']*)'|([^)\"']*))\s*\)", re.I)
CSS_IMPORT = re.compile(r"@import\b", re.I)

errors: list[str] = []


def fail(where: str, message: str) -> None:
    errors.append(f"{where}: {message}")


def normalize(text: str) -> str:
    return re.sub(r"\s+", " ", text).strip()


class Page(HTMLParser):
    """Collect the facts the checks need from one HTML document."""

    def __init__(self) -> None:
        super().__init__(convert_charrefs=True)
        self.stack: list[str] = []
        self.text_parts: list[str] = []
        self.title_parts: list[str] = []
        self.json_ld: list[str] = []
        self.inline_css: list[str] = []
        self.ids: list[str] = []
        self.links: list[str] = []
        self.runtime: list[tuple[str, str]] = []
        self.meta: dict[str, list[str]] = {}
        self.canonicals: list[str] = []
        self.counts: dict[str, int] = {}
        self.lang: str | None = None
        self.images_without_alt = 0
        self.unlabelled_svgs = 0
        self.skip_target: str | None = None
        self._in_json_ld = False

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        attributes = {name: value or "" for name, value in attrs}
        self.counts[tag] = self.counts.get(tag, 0) + 1
        if tag not in INLINE_ELEMENTS:
            self.text_parts.append(" ")
        if tag not in VOID_ELEMENTS:
            self.stack.append(tag)

        if "id" in attributes:
            self.ids.append(attributes["id"])
        if "style" in attributes:
            self.inline_css.append(attributes["style"])
        if "srcset" in attributes:
            for candidate in attributes["srcset"].split(","):
                if candidate.strip():
                    self.runtime.append((f"{tag} srcset", candidate.split()[0]))
        for name, value in attributes.items():
            if (tag, name) in RUNTIME_ATTRIBUTES:
                self.runtime.append((f"{tag} {name}", value))

        if tag == "html":
            self.lang = attributes.get("lang")
        elif tag == "a" and "href" in attributes:
            self.links.append(attributes["href"])
            if "skip" in attributes.get("class", "").split():
                self.skip_target = attributes["href"]
        elif tag == "img" and "alt" not in attributes:
            self.images_without_alt += 1
        elif tag == "svg":
            labelled = attributes.get("role") == "img" and (
                attributes.get("aria-label") or attributes.get("aria-labelledby")
            )
            if attributes.get("aria-hidden") != "true" and not labelled:
                self.unlabelled_svgs += 1
        elif tag == "meta":
            key = attributes.get("name") or attributes.get("property")
            if key:
                self.meta.setdefault(key.lower(), []).append(attributes.get("content", ""))
        elif tag == "link":
            rels = set(attributes.get("rel", "").lower().split())
            if "canonical" in rels:
                self.canonicals.append(attributes.get("href", ""))
            if rels & RUNTIME_LINK_RELS:
                self.runtime.append(("link " + " ".join(sorted(rels)), attributes.get("href", "")))
        elif tag == "script" and attributes.get("type", "").lower() == "application/ld+json":
            self._in_json_ld = True
            self.json_ld.append("")

    def handle_startendtag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        # SVG shapes are self-closing; keep them off the element stack.
        self.handle_starttag(tag, attrs)
        if tag not in VOID_ELEMENTS:
            self.stack.pop()

    def handle_endtag(self, tag: str) -> None:
        if tag not in INLINE_ELEMENTS:
            self.text_parts.append(" ")
        if tag == "script":
            self._in_json_ld = False
        if tag in self.stack:
            while self.stack.pop() != tag:
                pass

    def handle_data(self, data: str) -> None:
        if self._in_json_ld:
            self.json_ld[-1] += data
        elif "style" in self.stack:
            self.inline_css.append(data)
        elif "title" in self.stack:
            self.title_parts.append(data)
        if "body" in self.stack and not HIDDEN_TEXT.intersection(self.stack):
            self.text_parts.append(data)

    @property
    def title(self) -> str:
        return normalize("".join(self.title_parts))

    @property
    def text(self) -> str:
        return normalize("".join(self.text_parts))

    def meta_value(self, key: str) -> str:
        return normalize((self.meta.get(key) or [""])[0])


def resolve(path: str) -> Path | None:
    """Map a root-relative URL path to a file inside site/, as Pages serves it."""
    target = (SITE / unquote(path).lstrip("/")).resolve()
    if target != SITE and SITE not in target.parents:
        return None
    if path.endswith("/"):
        target = target / "index.html"
    return target if target.is_file() else None


def is_external(url: str) -> bool:
    return url.startswith("//") or bool(urlsplit(url).scheme)


def check_runtime_asset(where: str, kind: str, url: str) -> None:
    if url.startswith("data:") or url.startswith("#"):
        return
    if is_external(url):
        fail(where, f"{kind} loads a non-local resource: {url}")
    elif not url.startswith("/"):
        fail(where, f"{kind} must use a root-relative URL: {url!r}")
    elif resolve(urlsplit(url).path) is None:
        fail(where, f"{kind} points to a missing file: {url}")


def check_css(where: str, css: str, base: Path | None = None) -> None:
    """Check url() references. `base` allows relative URLs in standalone SVG files."""
    if CSS_IMPORT.search(css):
        fail(where, "CSS @import is not allowed")
    for match in CSS_URL.finditer(css):
        url = next((group for group in match.groups() if group is not None), "").strip()
        if base is not None and url and not is_external(url) and url[0] not in "/#":
            if not (base / urlsplit(url).path).is_file():
                fail(where, f"url() points to a missing file: {url}")
            continue
        check_runtime_asset(where, "url()", url)


def check_link(where: str, url: str, pages: dict[Path, Page], current: Path) -> None:
    if url.startswith(ORIGIN):
        fail(where, f"use a root-relative URL for the internal link {url}")
        return
    parts = urlsplit(url)
    if is_external(url):
        if parts.scheme not in {"https", "mailto"}:
            fail(where, f"external link must use https: {url}")
        return
    if not url or not (url.startswith("/") or url.startswith("#")):
        fail(where, f"internal link must be root-relative: {url!r}")
        return
    target = resolve(parts.path) if parts.path else current
    if target is None:
        fail(where, f"broken internal link: {url}")
        return
    if parts.fragment:
        page = pages.get(target)
        if page is None or unquote(parts.fragment) not in page.ids:
            fail(where, f"link to a missing anchor: {url}")
    elif url == "#":
        fail(where, "link has an empty anchor")


def check_metadata(name: str, page: Page) -> None:
    canonical = ORIGIN + PAGES[name]
    if page.lang != "en":
        fail(name, 'html element needs lang="en"')
    if not page.title:
        fail(name, "missing title")
    if "width=device-width" not in page.meta_value("viewport"):
        fail(name, "missing responsive viewport metadata")
    if page.canonicals != [canonical]:
        fail(name, f"expected one canonical {canonical}, found {page.canonicals}")

    required = [
        "description", "og:type", "og:site_name", "og:title", "og:description",
        "og:url", "og:image", "og:image:alt", "twitter:card", "twitter:title",
        "twitter:description", "twitter:image",
    ]
    for key in required:
        if not page.meta_value(key):
            fail(name, f"missing {key} metadata")
        if len(page.meta.get(key, [])) > 1:
            fail(name, f"duplicate {key} metadata")
    if page.meta_value("og:url") != canonical:
        fail(name, f"og:url must be {canonical}")
    for key in ("og:image", "twitter:image"):
        if page.meta_value(key) != SOCIAL_IMAGE:
            fail(name, f"{key} must be {SOCIAL_IMAGE}")

    noindex = "noindex" in page.meta_value("robots").lower()
    if name == "404.html" and not noindex:
        fail(name, "must be noindex")
    if name != "404.html" and noindex:
        fail(name, "must not be noindex")


def check_structure(name: str, page: Page) -> None:
    if page.counts.get("h1", 0) != 1:
        fail(name, f"expected one h1, found {page.counts.get('h1', 0)}")
    if page.counts.get("main", 0) != 1:
        fail(name, f"expected one main element, found {page.counts.get('main', 0)}")
    for landmark in ("header", "nav", "footer"):
        if not page.counts.get(landmark):
            fail(name, f"missing {landmark} landmark")
    if not page.skip_target:
        fail(name, "missing skip link")
    if page.images_without_alt:
        fail(name, f"{page.images_without_alt} img element(s) without an alt attribute")
    if page.unlabelled_svgs:
        fail(name, f"{page.unlabelled_svgs} svg element(s) neither hidden nor labelled")
    for duplicate in sorted({value for value in page.ids if page.ids.count(value) > 1}):
        fail(name, f"duplicate id: {duplicate}")


def check_copy(name: str, page: Page) -> None:
    text = page.text.lower()
    for phrase in REQUIRED_COPY[name]:
        if phrase.lower() not in text:
            fail(name, f"missing required copy: {phrase!r}")


def check_banned(where: str, source: str) -> None:
    text = normalize(source)
    for pattern in BANNED_CLAIMS:
        match = re.search(rf"\b{pattern}", text, re.I)
        if match:
            fail(where, f"unsupported claim: {match.group(0)!r}")


def check_json_ld(name: str, page: Page) -> None:
    blocks = []
    for source in page.json_ld:
        try:
            blocks.append(json.loads(source))
        except json.JSONDecodeError as error:
            fail(name, f"invalid JSON-LD: {error}")
    if name != "index.html":
        return
    applications = [
        block for block in blocks
        if isinstance(block, dict) and block.get("@type") == "SoftwareApplication"
    ]
    if len(applications) != 1:
        fail(name, "expected one SoftwareApplication JSON-LD block")
        return
    application = applications[0]
    if application.get("name") != "rshc" or application.get("url") != ORIGIN + "/":
        fail(name, "SoftwareApplication needs the rshc name and site URL")
    for key in ("aggregateRating", "review", "offers", "publisher", "award"):
        if key in application:
            fail(name, f"SoftwareApplication must not declare {key}")


def check_sitemap() -> None:
    path = SITE / "sitemap.xml"
    if not path.is_file():
        fail("sitemap.xml", "missing file")
        return
    try:
        root = ElementTree.parse(path).getroot()
    except ElementTree.ParseError as error:
        fail("sitemap.xml", f"invalid XML: {error}")
        return
    namespace = "{http://www.sitemaps.org/schemas/sitemap/0.9}"
    found = [normalize(node.text or "") for node in root.iter(namespace + "loc")]
    expected = [ORIGIN + path for path in INDEXED_PAGES.values()]
    if sorted(found) != sorted(expected):
        fail("sitemap.xml", f"expected {expected}, found {found}")


def check_robots() -> None:
    path = SITE / "robots.txt"
    if not path.is_file():
        fail("robots.txt", "missing file")
        return
    lines = [line.strip() for line in path.read_text(encoding="utf-8").splitlines()]
    if f"Sitemap: {ORIGIN}/sitemap.xml" not in lines:
        fail("robots.txt", f"must reference {ORIGIN}/sitemap.xml")
    if "Disallow: /" in lines:
        fail("robots.txt", "must not block the whole site")


def check_assets() -> None:
    for path in sorted(SITE.rglob("*.css")):
        check_css(path.relative_to(SITE).as_posix(), path.read_text(encoding="utf-8"))

    for path in sorted(SITE.rglob("*.js")):
        name = path.relative_to(SITE).as_posix()
        source = path.read_text(encoding="utf-8")
        if re.search(r"https?://|[\"'`]//", source):
            fail(name, "scripts must not reference remote URLs")
        if re.search(r"document\.cookie|localStorage|sessionStorage|sendBeacon", source):
            fail(name, "scripts must not store or send visitor data")

    for path in sorted(SITE.rglob("*.svg")):
        name = path.relative_to(SITE).as_posix()
        source = path.read_text(encoding="utf-8")
        try:
            root = ElementTree.fromstring(source)
        except ElementTree.ParseError as error:
            fail(name, f"invalid XML: {error}")
            continue
        for node in root.iter():
            for key, value in node.attrib.items():
                if key.rsplit("}", 1)[-1] == "href" and is_external(value):
                    fail(name, f"loads a non-local resource: {value}")
        check_css(name, source, path.parent)
        check_banned(name, " ".join(root.itertext()))

    if not (SITE / "assets/og.png").is_file():
        fail("assets/og.png", "missing social image (render it from assets/og.svg)")
    for name in ("OFL-Barlow.txt", "OFL-BarlowCondensed.txt"):
        if not (SITE / "assets/fonts" / name).is_file():
            fail(f"assets/fonts/{name}", "missing font license")
    if (SITE / "CNAME").exists():
        fail("CNAME", "set the custom domain in the Pages settings instead")


def check_unique(pages: dict[str, Page], label: str, value_of) -> None:
    seen: dict[str, str] = {}
    for name, page in pages.items():
        value = value_of(page)
        if value and value in seen:
            fail(name, f"{label} is the same as in {seen[value]}")
        seen.setdefault(value, name)


def main() -> int:
    pages: dict[str, Page] = {}
    for name in PAGES:
        path = SITE / name
        if not path.is_file():
            fail(name, "missing page")
            continue
        page = Page()
        source = path.read_text(encoding="utf-8")
        page.feed(source)
        page.close()
        pages[name] = page
        check_banned(name, source)
        check_banned(name, page.text)

    for path in sorted(SITE.rglob("*.html")):
        name = path.relative_to(SITE).as_posix()
        if name not in PAGES:
            fail(name, "unexpected page: add it to PAGES in scripts/check-site.py")

    by_path = {(SITE / name).resolve(): page for name, page in pages.items()}
    for name, page in pages.items():
        check_metadata(name, page)
        check_structure(name, page)
        check_copy(name, page)
        check_json_ld(name, page)
        for url in page.links:
            check_link(name, url, by_path, (SITE / name).resolve())
        for kind, url in page.runtime:
            check_runtime_asset(name, kind, url)
        for css in page.inline_css:
            check_css(name, css)

    check_unique(pages, "title", lambda page: page.title)
    check_unique(pages, "description", lambda page: page.meta_value("description"))
    check_sitemap()
    check_robots()
    check_assets()

    if errors:
        print(f"Site check failed with {len(errors)} problem(s):", file=sys.stderr)
        for error in errors:
            print(f"  - {error}", file=sys.stderr)
        return 1
    print(f"Site check passed: {len(pages)} pages.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
