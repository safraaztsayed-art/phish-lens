#!/usr/bin/env python3
"""Offline triage of message text for common phishing warning signs."""

from __future__ import annotations

import argparse
import ipaddress
import re
from html.parser import HTMLParser
from pathlib import Path
from urllib.parse import urlsplit

URL_PATTERN = re.compile(r"https?://[^\s<>\"']+", re.IGNORECASE)
SHORTENERS = {
    "bit.ly", "t.co", "tinyurl.com", "ow.ly", "is.gd", "cutt.ly", "rb.gy",
}
VISIBLE_DOMAIN = re.compile(r"^(?:https?://)?([a-z0-9.-]+\.[a-z]{2,})(?:/.*)?$", re.IGNORECASE)
PRESSURE_PHRASES = (
    "act now", "immediate action", "urgent action", "within 24 hours",
    "account will be suspended", "account has been suspended", "verify your account",
    "confirm your password", "send your password", "confirm your one-time code",
    "send your verification code", "payment failed", "wire transfer", "gift card",
)


class AnchorParser(HTMLParser):
    """Read anchor labels and destinations without executing page content."""

    def __init__(self) -> None:
        super().__init__(convert_charrefs=True)
        self.anchors: list[tuple[str, str]] = []
        self._active: tuple[str, list[str]] | None = None
        self.visible_text: list[str] = []
        self.non_anchor_text: list[str] = []

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        if tag.lower() == "a":
            href = dict(attrs).get("href")
            if href:
                self._active = (href.strip(), [])

    def handle_data(self, data: str) -> None:
        self.visible_text.append(data)
        if self._active:
            self._active[1].append(data)
        else:
            self.non_anchor_text.append(data)

    def handle_endtag(self, tag: str) -> None:
        if tag.lower() == "a" and self._active:
            href, text_parts = self._active
            self.anchors.append((href, " ".join(" ".join(text_parts).split())))
            self._active = None


def extract_urls(text: str, anchors: list[tuple[str, str]]) -> list[str]:
    found = [match.rstrip(".,;:!?)]}") for match in URL_PATTERN.findall(text)]
    for href, _ in anchors:
        try:
            if urlsplit(href).scheme.lower() in {"http", "https", "javascript", "data", "file"}:
                found.append(href)
        except ValueError:
            found.append(href)
    return list(dict.fromkeys(found))


def inspect_url(url: str) -> tuple[str, list[str]]:
    flags: list[str] = []
    try:
        parsed = urlsplit(url)
        scheme = parsed.scheme.lower()
        if scheme not in {"http", "https"}:
            return f"{scheme or 'unknown'} link", ["Link uses a non-web scheme; review before opening"]
        host = (parsed.hostname or "").rstrip(".").lower()
        if not host:
            return "unreadable URL", ["Could not identify a host name"]
        try:
            ipaddress.ip_address(host)
            flags.append("URL uses a raw IP address")
        except ValueError:
            pass
        if parsed.username is not None or parsed.password is not None:
            flags.append("URL contains user information before the host name")
        if any(label.startswith("xn--") for label in host.split(".")):
            flags.append("Host name contains an encoded internationalized label")
        if host in SHORTENERS or any(host.endswith("." + domain) for domain in SHORTENERS):
            flags.append("URL uses a link-shortening service")
        if scheme != "https":
            flags.append("Link does not use HTTPS")
        try:
            port = parsed.port
        except ValueError:
            port = None
            flags.append("URL has an invalid port")
        if port is not None and port not in {80, 443}:
            flags.append(f"URL uses a nonstandard port ({port})")
        if len(host.split(".")) > 4:
            flags.append("Host name has many subdomain levels")
        shown = f"{scheme}://{host}" + (f":{port}" if port is not None else "")
        return shown, flags
    except ValueError:
        return "unreadable URL", ["Could not safely parse this URL"]


def analyze(text: str, anchors: list[tuple[str, str]], url_text: str | None = None) -> tuple[list[tuple[str, list[str]]], list[str]]:
    links: list[tuple[str, list[str]]] = []
    labels_by_url = {href: label for href, label in anchors}
    for url in extract_urls(url_text if url_text is not None else text, anchors):
        display, flags = inspect_url(url)
        label = labels_by_url.get(url, "")
        visible = VISIBLE_DOMAIN.fullmatch(label.strip().strip("<>[](){}.,;:!?"))
        if visible:
            visible_host = visible.group(1).lower().removeprefix("www.")
            try:
                destination_host = (urlsplit(url).hostname or "").lower().removeprefix("www.")
            except ValueError:
                destination_host = ""
            if destination_host and visible_host != destination_host:
                flags.append(f"Visible link text says {visible_host}, but the destination host is {destination_host}")
        links.append((display, flags))

    findings: list[str] = []
    lowered = text.casefold()
    for phrase in PRESSURE_PHRASES:
        if phrase in lowered:
            findings.append(f"Message uses pressure or credential/payment wording: “{phrase}”")
    return links, findings


def main() -> int:
    parser = argparse.ArgumentParser(
        description="Highlight common phishing warning signs in a local text file."
    )
    parser.add_argument("message_file", type=Path, help="plain-text copy of a message to review")
    args = parser.parse_args()
    if not args.message_file.is_file():
        parser.error(f"message file not found: {args.message_file}")
    text = args.message_file.read_text(encoding="utf-8", errors="replace")
    anchors: list[tuple[str, str]] = []
    if args.message_file.suffix.lower() in {".html", ".htm"}:
        parser = AnchorParser()
        parser.feed(text)
        anchors = parser.anchors
        visible_text = " ".join(parser.visible_text)
        outside_anchor_text = " ".join(parser.non_anchor_text)
        links, findings = analyze(visible_text, anchors, outside_anchor_text)
    else:
        links, findings = analyze(text, anchors)

    print(f"Message file: {args.message_file}")
    print(f"Links found: {len(links)}")
    for index, (destination, flags) in enumerate(links, start=1):
        print(f"\nLink {index}: {destination}")
        if flags:
            for flag in flags:
                print(f"  - {flag}")
        else:
            print("  - No configured URL warning signs found")
    if findings:
        print("\nMessage wording to review:")
        for finding in findings:
            print(f"  - {finding}")
    if not links and not findings:
        print("No configured warning signs found.")
    print("\nInspection is local and static: PhishLens does not visit links or verify site reputation.")
    print("Use the findings for review; a clean report does not prove a message is safe.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
