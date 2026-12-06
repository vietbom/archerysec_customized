"""Bounded, explicit network scope. Resolving a name never expands its allowlist."""
import ipaddress
import re

from django.core.exceptions import ValidationError

MAX_HOSTS = 256
MAX_PORTS = 64
MAX_NMAP_HOSTS = 16


def discovery_ports(value):
    """Accept only TCP port numbers/ranges, never arbitrary Nmap arguments."""
    result = set()
    for item in value.split(","):
        item = item.strip()
        if not re.fullmatch(r"[0-9]+(?:-[0-9]+)?", item):
            raise ValidationError("Use TCP ports/ranges such as 1-65535 or 22,80,8000-9000.")
        ends = list(map(int, item.split("-")))
        first, last = ends[0], ends[-1]
        if first < 1 or last > 65535 or first > last:
            raise ValidationError("TCP discovery ranges must be between 1 and 65535.")
        result.update(range(first, last + 1))
    return result


def port_spec(selected):
    """Compact, deterministic port expression suitable for a single argv entry."""
    ranges = []
    first = previous = None
    for number in sorted(selected):
        if first is None:
            first = previous = number
        elif number == previous + 1:
            previous = number
        else:
            ranges.append(str(first) if first == previous else "%s-%s" % (first, previous))
            first = previous = number
    if first is not None:
        ranges.append(str(first) if first == previous else "%s-%s" % (first, previous))
    return ",".join(ranges)


def ports(value):
    try:
        result = sorted({int(item.strip()) for item in value.split(",") if item.strip()})
    except (ValueError, AttributeError):
        raise ValidationError("Enter comma-separated TCP port numbers.")
    if not result or len(result) > MAX_PORTS or any(p < 1 or p > 65535 for p in result):
        raise ValidationError("Choose 1–64 TCP ports between 1 and 65535.")
    return result


def networks(value):
    try:
        return [ipaddress.ip_network(item.strip(), strict=False)
                for item in value.replace(",", "\n").splitlines() if item.strip()]
    except (ValueError, AttributeError):
        raise ValidationError("Allowed networks must be IP addresses or CIDR ranges.")


def permitted_address(value):
    address = ipaddress.ip_address(value)
    if (address.is_unspecified or address.is_multicast or address.is_loopback
            or address.is_link_local or getattr(address, "ipv4_mapped", None)):
        raise ValidationError("Loopback, link-local, multicast and mapped addresses are not supported.")
    return address


def target(value):
    value = value.strip().lower().rstrip(".")
    try:
        network = ipaddress.ip_network(value, strict=True)
    except ValueError:
        if "/" in value or len(value) > 253 or not re.fullmatch(
                r"[a-z0-9](?:[a-z0-9.-]*[a-z0-9])?", value):
            raise ValidationError("Enter one IP, hostname or canonical CIDR range; URLs are not accepted.")
        for label in value.split("."):
            if not label or len(label) > 63 or label.startswith("-") or label.endswith("-"):
                raise ValidationError("Invalid hostname.")
        # Do not treat a malformed numeric IP address as a hostname.
        if re.fullmatch(r"[0-9.]+", value):
            raise ValidationError("Invalid IP address.")
        return value, None
    if network.num_addresses > MAX_HOSTS:
        raise ValidationError("A discovery scope is limited to 256 addresses.")
    for address in network:
        permitted_address(str(address))
    return str(network) if "/" in value else str(network.network_address), network


def validate_config(scope):
    normalized, network = target(scope.target)
    nmap = scope.discovery_mode == "nmap"
    selected = ports(scope.ports) if scope.ports.strip() else []
    if not selected and not nmap:
        raise ValidationError("Selected-port monitoring needs at least one TCP port.")
    discovery = discovery_ports(scope.discovery_ports or "1-65535") if nmap else set(selected)
    http = ports(scope.http_ports) if scope.http_ports.strip() else []
    https = ports(scope.https_ports) if scope.https_ports.strip() else []
    if not set(selected + http + https).issubset(discovery) or set(http) & set(https):
        raise ValidationError("Additional TCP and HTTP/HTTPS ports must be inside the discovery range; HTTP/HTTPS lists must not overlap.")
    if nmap and network is not None and len(list(network.hosts())) > MAX_NMAP_HOSTS:
        raise ValidationError("A Nmap scope supports at most 16 addresses. Create smaller scopes for full TCP discovery.")
    allowed = networks(scope.allowed_networks)
    if network is None and not allowed:
        raise ValidationError("A hostname requires an explicit allowed IP/CIDR list for its DNS answers.")
    scope.target = normalized
    scope.ports = ",".join(map(str, selected))
    scope.http_ports = ",".join(map(str, http))
    scope.https_ports = ",".join(map(str, https))
    scope.allowed_networks = "\n".join(map(str, allowed))
    if nmap:
        scope.discovery_ports = port_spec(discovery)
    elif not scope.discovery_ports:
        scope.discovery_ports = "1-65535"
    return network, allowed
