"""Hosted site builders, and what their customers can really change.

On Wix or Shopify the owner cannot edit server headers, so "add this header" is
advice nobody can follow. Builders are recognised by headers their own hosting
sends, not by the page's HTML: a site exported from Webflow keeps Webflow's HTML
but runs on a server the owner controls.
"""

from __future__ import annotations

from dataclasses import dataclass
from email.message import Message

from .rules import RULES, ScanResult

HEADER_RULES = {"no-csp", "weak-csp", "clickjacking", "no-nosniff", "extra-headers", "version-leak"}


@dataclass(frozen=True)
class Platform:
    name: str
    headers: str  # what the owner can do about a missing or weak header
    can_set_headers: bool = False  # True if ordinary customers can, so the usual fix still helps


PLATFORMS = {
    # https://support.wix.com/en/article/request-adding-and-customizing-security-headers
    "wix": Platform("Wix", "Wix controls this header. Only Wix Enterprise plans can add or change security headers. "
                           "On other plans there is nothing for you to change."),
    # https://help.webflow.com/hc/en-us/articles/33961369170963-Custom-security-headers
    "webflow": Platform("Webflow", "Webflow controls this header. Only Webflow Enterprise plans can change it, in Site settings "
                                   "under Publishing. On other plans there is nothing for you to change."),
    # https://www.framer.com/help/articles/how-to-use-custom-headers/
    "framer": Platform("Framer", "In Framer, open Site Settings, then Hosting, and add a custom header. "
                                 "This needs Framer's Advanced Hosting.", can_set_headers=True),
    # No official page says these two can be changed, so the wording stays careful.
    "shopify": Platform("Shopify", "Shopify sets this header, and we know of no store setting that changes it. "
                                   "Ask Shopify support if you need it."),
    "squarespace": Platform("Squarespace", "Squarespace sets this header, and we know of no site setting that changes it. "
                                           "Ask Squarespace support if you need it."),
}


def detect(headers: Message) -> Platform | None:
    server = headers.get("Server", "").lower()
    if headers.get("x-wix-request-id"):
        return PLATFORMS["wix"]
    # Custom Shopify front ends send "Shopify, Oxygen, Hydrogen", and their owners can set headers.
    if headers.get("Powered-By", "").strip().lower() == "shopify":
        return PLATFORMS["shopify"]
    if headers.get("x-wf-region"):
        return PLATFORMS["webflow"]
    if headers.get("Framer-Site-Id") or server.startswith("framer/"):
        return PLATFORMS["framer"]
    if server == "squarespace":
        return PLATFORMS["squarespace"]
    return None


def adapt(result: ScanResult, platform: Platform) -> None:
    """Replace advice that needs server access with what this builder's customers can do."""
    result.platform = platform.name
    for f in result.findings:
        if f.rule_id in HEADER_RULES:
            f.fix = platform.headers + (" " + RULES[f.rule_id].fix if platform.can_set_headers else "")
        elif f.rule_id == "no-hsts":
            f.fix = (f"Look for an SSL, HTTPS or HSTS option in your {platform.name} domain settings. "
                     f"If there is none, {platform.name} controls this.")
        elif f.rule_id == "cookie-flags":
            f.fix = (f"{platform.name} sets the cookies on its pages, so there is usually nothing for you to change. "
                     "If the cookie comes from an app or code you added, ask its maker to set the flags.")
        else:
            continue
        f.managed_by = platform.name
