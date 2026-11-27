
import re
import math
import ipaddress
import tldextract

from collections import Counter
from urllib.parse import urlsplit

# Use bundled suffix data without external network requests.
extract_domain = tldextract.TLDExtract(
    suffix_list_urls=()
)


def calculate_entropy(text):
    if not text:
        return 0.0

    counts = Counter(text)
    length = len(text)

    return -sum(
        (count / length) * math.log2(count / length)
        for count in counts.values()
    )


def extract_features(url):

    url = str(url).strip()

    if not url:
        raise ValueError("URL cannot be empty.")

    if not re.match(r"^[a-zA-Z][a-zA-Z0-9+.-]*://", url):
        url = "https://" + url

    parsed = urlsplit(url)

    if parsed.scheme.lower() not in ("http", "https"):
        raise ValueError("Only HTTP and HTTPS URLs are supported.")

    domain = parsed.hostname or ""

    if not domain:
        raise ValueError("Invalid website domain.")

    domain_parts = extract_domain(domain)

    try:
        ipaddress.ip_address(domain)
        is_ip = 1
    except ValueError:
        is_ip = 0

    url_length = max(len(url), 1)

    letters = sum(c.isalpha() for c in url)
    digits = sum(c.isdigit() for c in url)
    special_chars = sum(
        not c.isalnum() for c in url
    )

    subdomains = (
        len(domain_parts.subdomain.split("."))
        if domain_parts.subdomain and not is_ip
        else 0
    )

    suspicious_words = [
        "login", "verify", "secure", "account",
        "update", "password", "bank", "confirm",
        "signin", "wallet", "payment", "support"
    ]

    lower_url = url.lower()

    shorteners = {
        "bit.ly", "tinyurl.com", "t.co",
        "goo.gl", "ow.ly", "is.gd", "buff.ly"
    }

    registered_domain = ".".join(
        part for part in [
            domain_parts.domain,
            domain_parts.suffix
        ] if part
    )

    features = {
        "URLLength": len(url),
        "DomainLength": len(domain),
        "IsDomainIP": is_ip,
        "TLDLength": len(domain_parts.suffix),
        "NoOfSubDomain": subdomains,
        "NoOfLettersInURL": letters,
        "LetterRatioInURL": letters / url_length,
        "NoOfDigitsInURL": digits,
        "DigitRatioInURL": digits / url_length,
        "NoOfEqualsInURL": url.count("="),
        "NoOfQMarkInURL": url.count("?"),
        "NoOfAmpersandInURL": url.count("&"),
        "NoOfSpecialChars": special_chars,
        "SpecialCharRatio": special_chars / url_length,
        "IsHTTPS": int(parsed.scheme.lower() == "https"),
        "NoOfDots": url.count("."),
        "NoOfHyphens": url.count("-"),
        "NoOfUnderscores": url.count("_"),
        "NoOfSlashes": url.count("/"),
        "HasAtSymbol": int("@" in url),
        "NoOfPercentSigns": url.count("%"),
        "PathLength": len(parsed.path),
        "QueryLength": len(parsed.query),
        "HasQuery": int(bool(parsed.query)),
        "HasFragment": int(bool(parsed.fragment)),
        "HasUserInfo": int(parsed.username is not None),
        "URLShortener": int(registered_domain in shorteners),
        "SuspiciousWordCount": sum(
            word in lower_url
            for word in suspicious_words
        ),
        "URLEntropy": calculate_entropy(url),
        "DomainEntropy": calculate_entropy(domain),
        "DomainDigitCount": sum(
            c.isdigit() for c in domain
        ),
        "HasPunycode": int("xn--" in domain.lower())
    }

    return features
