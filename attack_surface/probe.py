"""TCP-only bounded discovery; HTTP/TLS observations are evidence, not exploits."""
import errno
import ipaddress
import socket
import ssl
import time
from concurrent.futures import ThreadPoolExecutor, as_completed, TimeoutError as FuturesTimeout

from django.core.exceptions import ValidationError

from .validation import MAX_HOSTS, MAX_NMAP_HOSTS, permitted_address, ports, validate_config

CONNECT_TIMEOUT = 1.0
WEB_TIMEOUT = 2.0
HEADER_LIMIT = 16384
RUN_TIMEOUT = 900
SECURITY_HEADERS = ("content-security-policy", "x-frame-options", "x-content-type-options", "strict-transport-security")


def resolve_targets(scope):
    network, allowed = validate_config(scope)
    if network is not None:
        return [str(address) for address in network.hosts()]
    # Resolve once, then connect to pinned numeric addresses throughout this run.
    addresses = sorted({item[4][0] for item in socket.getaddrinfo(scope.target, None, type=socket.SOCK_STREAM)})
    limit = MAX_NMAP_HOSTS if scope.discovery_mode == "nmap" else MAX_HOSTS
    if not addresses or len(addresses) > limit:
        raise ValidationError("DNS returned no addresses or exceeded the address limit.")
    for value in addresses:
        address = permitted_address(value)
        if not any(address in net for net in allowed):
            raise ValidationError("DNS answer %s is outside this scope's allowed networks." % value)
    return addresses


def web_evidence(address, port, hostname, tls=False):
    evidence = {"protocol": "https" if tls else "http", "path": "/", "checked_from": "worker"}
    try:
        deadline = time.monotonic() + WEB_TIMEOUT
        with socket.create_connection((address, port), timeout=WEB_TIMEOUT) as raw:
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                raise TimeoutError("HTTP observation exceeded the total time limit.")
            raw.settimeout(remaining)
            if tls:
                context = ssl.create_default_context()
                connection = context.wrap_socket(raw, server_hostname=hostname)
                evidence["tls"] = {"verified": True, "version": connection.version(),
                                   "expires": connection.getpeercert().get("notAfter", "")}
            else:
                connection = raw
            with connection:
                remaining = deadline - time.monotonic()
                if remaining <= 0:
                    raise TimeoutError("HTTP observation exceeded the total time limit.")
                connection.settimeout(remaining)
                host = "[%s]" % hostname if ":" in hostname else hostname
                request = "GET / HTTP/1.1\r\nHost: %s:%s\r\nUser-Agent: ArcherySec-AssetMonitor/1\r\nConnection: close\r\n\r\n" % (host, port)
                connection.sendall(request.encode("ascii"))
                data = b""
                while b"\r\n\r\n" not in data and len(data) < HEADER_LIMIT:
                    remaining = deadline - time.monotonic()
                    if remaining <= 0:
                        raise TimeoutError("HTTP observation exceeded the total time limit.")
                    connection.settimeout(remaining)
                    part = connection.recv(min(2048, HEADER_LIMIT - len(data)))
                    if not part:
                        break
                    data += part
                if b"\r\n\r\n" not in data:
                    raise ValueError("No complete HTTP header within 16 KiB.")
                lines = data.split(b"\r\n\r\n", 1)[0].decode("iso-8859-1").split("\r\n")
                if not lines[0].startswith("HTTP/"):
                    raise ValueError("Response is not HTTP.")
                evidence["status"] = int(lines[0].split()[1])
                headers = {}
                for line in lines[1:]:
                    key, separator, value = line.partition(":")
                    if separator:
                        headers[key.strip().lower()] = value.strip()
                # No cookies, response bodies, authentication or arbitrary banners are stored.
                evidence["headers"] = {key: headers[key][:1500] for key in SECURITY_HEADERS if key in headers}
                evidence["missing_headers"] = [key for key in SECURITY_HEADERS if key not in headers and (tls or key != "strict-transport-security")]
    except ssl.SSLCertVerificationError as exc:
        evidence["tls"] = {"verified": False, "error": str(exc)[:300]}
    except (OSError, ValueError, UnicodeError) as exc:
        evidence["error"] = str(exc)[:300]
    return evidence


def probe_port(task):
    address, port, hostname, protocol = task
    try:
        with socket.create_connection((address, port), timeout=CONNECT_TIMEOUT):
            pass
        result = {"address": address, "port": port, "state": "open", "evidence": {"tcp_connected": True}}
        if protocol:
            result["evidence"].update(web_evidence(address, port, hostname, tls=protocol == "https"))
        return result
    except OSError as exc:
        refused = exc.errno in (errno.ECONNREFUSED, 10061)
        return {"address": address, "port": port, "state": "refused" if refused else "unknown",
                "evidence": {"error": "Connection refused" if refused else str(exc)[:300]}}


def collect(scope, check_enabled=None):
    if check_enabled:
        check_enabled()
    addresses = resolve_targets(scope)
    if check_enabled:
        check_enabled()  # The scope may have been deleted while DNS was resolving.
    http = set(ports(scope.http_ports)) if scope.http_ports else set()
    https = set(ports(scope.https_ports)) if scope.https_ports else set()
    try:
        ipaddress.ip_address(scope.target)
        hostname = None
    except ValueError:
        hostname = scope.target if "/" not in scope.target else None
    tasks = [(address, port, hostname or address, "https" if port in https else "http" if port in http else None)
             for address in addresses for port in ports(scope.ports)]
    with ThreadPoolExecutor(max_workers=16) as executor:
        futures = [executor.submit(probe_port, task) for task in tasks]
        try:
            observations = []
            for future in as_completed(futures, timeout=RUN_TIMEOUT):
                if check_enabled:
                    check_enabled()
                observations.append(future.result())
        except FuturesTimeout:
            for future in futures:
                future.cancel()
            raise ValueError("Discovery exceeded 15 minutes; inventory preserved. Reduce the scope/port list.")
        finally:
            for future in futures:
                future.cancel()
    observations.sort(key=lambda row: (row["address"], row["port"]))
    return addresses, observations
