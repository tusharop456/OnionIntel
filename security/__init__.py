"""
Security package – centralized network policy, URL validation, Tor guard,
and content-policy enforcement for the CTI dark-web pipeline.

All dark-web networking MUST pass through this package.
No individual module may create an HTTP session for .onion URLs outside
this layer.

Import surface
--------------
from security.url_validator import validate_onion_url, validate_redirect
from security.tor_guard     import TorGuard
from security.network_policy import DarkWebNetworkPolicy
from security.content_policy import is_safe_content_type, sanitize_terminal_str
"""
from security.url_validator import validate_onion_url, validate_redirect
from security.tor_guard import TorGuard
from security.network_policy import DarkWebNetworkPolicy
from security.content_policy import is_safe_content_type, sanitize_terminal_str

__all__ = [
    "validate_onion_url",
    "validate_redirect",
    "TorGuard",
    "DarkWebNetworkPolicy",
    "is_safe_content_type",
    "sanitize_terminal_str",
]
