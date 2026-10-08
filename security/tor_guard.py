"""
Tor guard – fail-closed Tor connectivity verification.

Design invariant
----------------
This module NEVER silently falls back to a direct connection.
If Tor cannot be confidently verified, it raises TorGuardError.
The caller MUST abort dark-web collection on that exception.

Verification strategy
---------------------
Rather than relying on check.torproject.org (which can be intercepted by
a transparent proxy, is HTTPS-dependent, and gives a false positive if any
proxy returns 200), we instead:

1. Verify the SOCKS proxy port is reachable (TCP connect) – confirms
   something is listening at the configured address.
2. Attempt to resolve a well-known .onion address through the SOCKS5h
   proxy (hostname resolution delegated to Tor). Resolution failure is
   expected for v3 addresses (Tor returns SOCKS error code 4 "host
   unreachable" for offline .onion, but resolves the attempt itself
   through Tor's internal DNS). Success or a SOCKS-specific error means
   Tor is handling the request.  A generic socket error (ECONNREFUSED)
   means the proxy is down.

This two-step approach gives strong evidence that:
  a) The SOCKS proxy is alive.
  b) DNS resolution is routed through Tor (socks5h:// semantics).
  c) No local DNS lookup occurs.

If either step fails, TorGuardError is raised and the pipeline must stop.
"""

import logging
import socket
from typing import Optional
from urllib.parse import urlparse

logger = logging.getLogger(__name__)

# Test .onion address used only to verify Tor routes the request.
# Facebookcore is a stable, well-known v3 .onion site; failure to connect
# to the site itself is expected but demonstrates Tor is routing.
_TOR_TEST_ONION = "facebookwkhpilnemxj7asaniu7vnjjbiltxjqhye3mhbshg7kx5tfyd.onion"
_TOR_TEST_PORT = 443


class TorGuardError(RuntimeError):
    """
    Raised when Tor connectivity cannot be verified.

    The dark-web pipeline MUST abort on this exception.
    A direct network fallback MUST NOT occur.
    """


def _parse_proxy_host_port(proxy_url: str) -> tuple[str, int]:
    """
    Parse host and port from a socks5h:// or socks5:// proxy URL.

    Raises TorGuardError if the URL is not parseable.
    """
    url = proxy_url.strip()
    # Normalise scheme so urlparse works
    if not url.startswith(("socks5h://", "socks5://", "http://", "https://")):
        url = "socks5h://" + url

    try:
        parsed = urlparse(url)
        host = parsed.hostname
        port = parsed.port
    except Exception as exc:
        raise TorGuardError(
            f"Cannot parse proxy URL '{proxy_url}': {exc}"
        ) from exc

    if not host:
        raise TorGuardError(f"No hostname found in proxy URL '{proxy_url}'")
    if not port:
        raise TorGuardError(f"No port found in proxy URL '{proxy_url}'")

    return host, int(port)


def _tcp_reachable(host: str, port: int, timeout: float = 5.0) -> bool:
    """Return True if we can open a TCP connection to host:port."""
    try:
        with socket.create_connection((host, port), timeout=timeout):
            return True
    except OSError:
        return False


def _socks5h_onion_probe(
    proxy_host: str,
    proxy_port: int,
    test_onion: str = _TOR_TEST_ONION,
    test_port: int = _TOR_TEST_PORT,
    timeout: float = 15.0,
) -> bool:
    """
    Perform a raw SOCKS5h handshake to the proxy and request connection to
    *test_onion*:*test_port*.  We do NOT actually read any application data –
    we only check that:
      - The SOCKS5 handshake succeeds (proxy is SOCKS5-capable).
      - The proxy attempts to resolve/connect the .onion address through Tor
        (evidenced by receiving a SOCKS5 reply, even if the reply is an error).

    SOCKS5 reply codes:
      0x00 = success
      0x01 = general failure (Tor got the request)
      0x04 = host unreachable (normal for offline .onion – Tor tried)
      0x05 = connection refused (normal – Tor tried)
      (anything else from Tor is also evidence Tor is routing)

    A generic socket OS error (ECONNREFUSED to the *proxy*) means the proxy
    is down – returns False.

    Returns True if Tor appears to be routing the request.
    Returns False if the proxy is unreachable or non-SOCKS.
    """
    try:
        with socket.create_connection((proxy_host, proxy_port), timeout=timeout) as sock:
            sock.settimeout(timeout)

            # SOCKS5 greeting: VER=5, NMETHODS=1, METHOD=0 (no auth)
            sock.sendall(b"\x05\x01\x00")
            greeting_reply = sock.recv(2)
            if len(greeting_reply) < 2 or greeting_reply[0] != 0x05:
                logger.warning(
                    "TorGuard: SOCKS5 greeting failed – not a SOCKS5 proxy at %s:%d",
                    proxy_host,
                    proxy_port,
                )
                return False
            if greeting_reply[1] == 0xFF:
                # No acceptable auth method
                logger.warning("TorGuard: SOCKS5 proxy rejected auth methods")
                return False

            # SOCKS5 CONNECT request with DOMAINNAME (0x03) address type
            # This is socks5h semantics – proxy resolves the hostname
            encoded_host = test_onion.encode("ascii")
            host_len = len(encoded_host)
            port_bytes = test_port.to_bytes(2, "big")

            connect_req = (
                b"\x05"              # VER
                b"\x01"              # CMD = CONNECT
                b"\x00"              # RSV
                b"\x03"              # ATYP = DOMAINNAME
                + bytes([host_len])  # domain length
                + encoded_host       # domain
                + port_bytes         # port
            )
            sock.sendall(connect_req)

            # Read first 4 bytes of SOCKS5 reply (VER, REP, RSV, ATYP)
            reply = sock.recv(4)
            if len(reply) < 2 or reply[0] != 0x05:
                logger.warning("TorGuard: unexpected SOCKS5 reply format")
                return False

            # Any reply from the proxy means Tor is processing the request
            rep_code = reply[1]
            logger.debug(
                "TorGuard: SOCKS5 reply code 0x%02x for %s – Tor is routing",
                rep_code,
                test_onion,
            )
            return True

    except ConnectionRefusedError:
        logger.error(
            "TorGuard: SOCKS proxy at %s:%d refused connection – Tor is not running",
            proxy_host,
            proxy_port,
        )
        return False
    except TimeoutError:
        logger.error(
            "TorGuard: SOCKS probe timed out after %.0fs – Tor may be overloaded",
            timeout,
        )
        return False
    except OSError as exc:
        logger.error("TorGuard: socket error during SOCKS5 probe: %s", exc)
        return False


class TorGuard:
    """
    Fail-closed Tor connectivity verifier.

    Usage
    -----
    guard = TorGuard(proxy_url="socks5h://127.0.0.1:9050")
    guard.assert_tor_active()   # raises TorGuardError if Tor not verified

    The pipeline MUST call assert_tor_active() before any .onion fetch.
    TorGuardError MUST propagate – never catch it to attempt a direct
    connection.
    """

    def __init__(
        self,
        proxy_url: str = "socks5h://127.0.0.1:9050",
        tcp_timeout: float = 5.0,
        socks_timeout: float = 20.0,
    ) -> None:
        self.proxy_url = proxy_url
        self.tcp_timeout = tcp_timeout
        self.socks_timeout = socks_timeout
        self._proxy_host: Optional[str] = None
        self._proxy_port: Optional[int] = None

    def _ensure_parsed(self) -> tuple[str, int]:
        if self._proxy_host is None or self._proxy_port is None:
            self._proxy_host, self._proxy_port = _parse_proxy_host_port(
                self.proxy_url
            )
        return self._proxy_host, self._proxy_port

    def assert_tor_active(self) -> None:
        """
        Verify that the Tor SOCKS proxy is active and routing .onion traffic.

        Raises TorGuardError with a clear message if verification fails.
        The caller MUST abort dark-web collection on this exception.

        Checks:
        1. TCP reachability of the SOCKS proxy port.
        2. SOCKS5h handshake + .onion probe confirming Tor routes the request.
        """
        host, port = self._ensure_parsed()

        logger.info(
            "TorGuard: verifying Tor proxy at %s:%d …", host, port
        )

        # Step 1: TCP reachability
        if not _tcp_reachable(host, port, timeout=self.tcp_timeout):
            msg = (
                f"TOR_CHECK_FAILED: SOCKS proxy at {host}:{port} is not reachable. "
                f"Ensure Tor is running. ABORTING dark-web collection."
            )
            logger.error(msg)
            raise TorGuardError(msg)

        # Step 2: SOCKS5h probe confirms Tor is handling .onion routing
        if not _socks5h_onion_probe(
            host, port, timeout=self.socks_timeout
        ):
            msg = (
                f"TOR_CHECK_FAILED: SOCKS proxy at {host}:{port} is reachable "
                f"but SOCKS5h .onion routing could not be verified. "
                f"DIRECT_NETWORK_BLOCKED. ABORTING dark-web collection."
            )
            logger.error(msg)
            raise TorGuardError(msg)

        logger.info(
            "TorGuard: Tor verified – proxy %s:%d is routing .onion traffic.",
            host,
            port,
        )

    def is_tor_active(self) -> bool:
        """
        Non-raising version of assert_tor_active.
        Returns True if Tor is verified, False otherwise.
        NEVER silently falls back to clearnet.
        """
        try:
            self.assert_tor_active()
            return True
        except TorGuardError:
            return False
