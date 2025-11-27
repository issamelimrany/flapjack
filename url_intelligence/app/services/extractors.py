import math
import re
import ipaddress
from urllib.parse import urlparse
import tldextract
from typing import List, Dict, Any

def calculate_entropy(text: str) -> float:
    """Calculates the Shannon entropy of a string."""
    if not text:
        return 0.0
    entropy = 0
    for x in range(256):
        p_x = float(text.count(chr(x))) / len(text)
        if p_x > 0:
            entropy += - p_x * math.log(p_x, 2)
    return entropy

def is_ip_address(domain: str) -> bool:
    """Checks if the domain is an IP address."""
    try:
        ipaddress.ip_address(domain)
        return True
    except ValueError:
        return False

def get_url_structure(url: str) -> Dict[str, str]:
    """Parses the URL into its components."""
    parsed = urlparse(url)
    extracted = tldextract.extract(url)
    
    return {
        "scheme": parsed.scheme,
        "netloc": parsed.netloc,
        "path": parsed.path,
        "query": parsed.query,
        "fragment": parsed.fragment,
        "domain": extracted.domain,
        "subdomain": extracted.subdomain,
        "suffix": extracted.suffix,
        "fqdn": extracted.fqdn
    }

def extract_suspicious_keywords(url: str) -> List[str]:
    """Checks for suspicious keywords in the URL."""
    keywords = [
        "login", "secure", "account", "update", "verify", "banking", 
        "confirm", "wallet", "signin", "auth", "paypal", "apple", 
        "google", "microsoft", "support", "admin", "password"
    ]
    found = []
    # Convert to lower case for case-insensitive matching
    url_lower = url.lower()
    for keyword in keywords:
        if keyword in url_lower:
            found.append(keyword)
    return found

def analyze_length(url: str) -> Dict[str, int]:
    """Analyzes the length of the URL and its components."""
    return {
        "total_length": len(url),
        "path_length": len(urlparse(url).path),
        "query_length": len(urlparse(url).query)
    }
