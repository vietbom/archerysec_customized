"""Full TCP discovery, followed by bounded observation of discovered services.

Nmap is executed without a shell, raw-socket privileges, NSE or OS detection.
Only explicitly resolved/allowed numeric addresses reach the subprocess.
"""
import hashlib
import ipaddress
import shutil
import subprocess
import tempfile
import time
from collections import Counter
from concurrent.futures import ThreadPoolExecutor, as_completed, TimeoutError as FuturesTimeout
from dataclasses import dataclass
from pathlib import Path

from defusedxml import ElementTree

from .probe import RUN_TIMEOUT, probe_port, resolve_targets
from .validation import discovery_ports, ports

MAX_XML_BYTES = 16 * 1024 * 1024
MAX_TRACKED_CHECKS = 4096
HOST_TIMEOUT = 260


@dataclass
class DiscoveryBatch:
    addresses: list
    observations: list
    summary: dict


def parse_report(data, address, expected_ports):
    if len(data) > MAX_XML_BYTES:
        raise ValueError("Nmap XML exceeds the 16 MiB report limit.")
    root = ElementTree.fromstring(data)
    if root.tag != "nmaprun" or root.get("scanner") != "nmap":
        raise ValueError("Expected Nmap XML output.")
    expected_ports = set(expected_ports)
    info = root.findall("scaninfo")
    valid_scan = (len(info) == 1 and info[0].get("protocol") == "tcp"
                  and info[0].get("type") == "connect"
                  and discovery_ports(info[0].get("services", "")) == expected_ports
                  and int(info[0].get("numservices", "0")) == len(expected_ports))
    warnings = []
    finished = root.find("runstats/finished")
    if not valid_scan:
        raise ValueError("Nmap report coverage does not match the requested TCP range.")
    if finished is None or finished.get("exit") != "success":
        warnings.append("Nmap did not report a successful completion.")
    hosts = root.findall("host")
    if len(hosts) > 1:
        raise ValueError("Expected exactly the requested host in this Nmap report.")
    result = {"address": address, "version": root.get("version", "")[:80],
              "ports_requested": len(expected_ports), "open_ports": [], "state_counts": {},
              "xml_sha256": hashlib.sha256(data).hexdigest()}
    if not hosts:
        warnings.append("Nmap returned no host result; the host may have timed out.")
    else:
        host = hosts[0]
        addresses = [item.get("addr") for item in host.findall("address")
                     if item.get("addrtype") in ("ipv4", "ipv6")]
        if len(addresses) != 1 or ipaddress.ip_address(addresses[0]) != ipaddress.ip_address(address):
            raise ValueError("Nmap returned an address outside the pinned target.")
        status = host.find("status")
        if host.get("timedout") == "true" or status is None or status.get("state") != "up":
            warnings.append("Nmap host checks did not complete; no service closure will be inferred.")
        counted = Counter()
        explicit = set()
        for item in host.findall("ports/port"):
            port = int(item.get("portid", "0"))
            if item.get("protocol") != "tcp" or port not in expected_ports or port in explicit:
                raise ValueError("Unexpected or duplicated port in Nmap XML.")
            explicit.add(port)
            state = item.find("state")
            state = state.get("state", "unknown") if state is not None else "unknown"
            counted[state] += 1
            if state == "open":
                result["open_ports"].append(port)
        for item in host.findall("ports/extraports"):
            count = int(item.get("count", "-1"))
            if count < 0:
                raise ValueError("Invalid aggregated port count in Nmap XML.")
            counted[item.get("state", "unknown")] += count
        if sum(counted.values()) != len(expected_ports):
            warnings.append("Nmap did not account for every requested TCP port.")
        result["state_counts"] = dict(counted)
    result["open_ports"].sort()
    result["warnings"] = warnings
    result["complete"] = not warnings
    return result


def discover_host(binary, address, selected, port_range, timeout, check_enabled=None):
    with tempfile.TemporaryDirectory(prefix="archery-nmap-") as directory:
        report = Path(directory) / "discovery.xml"
        command = [binary, "-sT", "-Pn", "-n", "--reason", "-T3",
                   "--max-rate", "500", "--max-retries", "2", "--host-timeout", "240s",
                   "-p", port_range, "-oX", str(report)]
        if ipaddress.ip_address(address).version == 6:
            command.append("-6")
        command.append(address)
        try:
            if check_enabled is None:
                process = subprocess.run(command, stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL,
                                         stderr=subprocess.PIPE, timeout=timeout, check=False)
            else:
                # Poll cancellation without a shell; a temporary stderr file avoids pipe deadlock.
                with tempfile.TemporaryFile() as errors:
                    with subprocess.Popen(command, stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=errors) as process:
                        deadline = time.monotonic() + timeout
                        try:
                            while True:
                                check_enabled()
                                remaining = deadline - time.monotonic()
                                if remaining <= 0:
                                    raise subprocess.TimeoutExpired(command, timeout)
                                try:
                                    process.wait(timeout=min(1, remaining))
                                    break
                                except subprocess.TimeoutExpired:
                                    continue
                        finally:
                            if process.poll() is None:
                                process.terminate()
                                try:
                                    process.wait(timeout=3)
                                except subprocess.TimeoutExpired:
                                    process.kill()
                                    process.wait()
        except subprocess.TimeoutExpired:
            return {"address": address, "complete": False, "open_ports": [],
                    "warnings": ["Nmap exceeded the host/run time limit; previous inventory is preserved."]}
        if not report.exists() or report.stat().st_size > MAX_XML_BYTES:
            raise ValueError("Nmap produced no usable XML report (or exceeded the size limit).")
        result = parse_report(report.read_bytes(), address, selected)
        if process.returncode != 0:
            result["complete"] = False
            result["warnings"].append("Nmap exited with code %s; discovery is incomplete." % process.returncode)
        return result


def collect_nmap(scope, known_services=(), check_enabled=None):
    if check_enabled:
        check_enabled()
    binary = shutil.which("nmap")
    if not binary:
        raise RuntimeError("Nmap is not installed in the asset worker. Rebuild the updated Docker image or install Nmap on the worker host.")
    addresses = resolve_targets(scope)
    selected = discovery_ports(scope.discovery_ports)
    extra = set(ports(scope.ports)) if scope.ports else set()
    http = set(ports(scope.http_ports)) if scope.http_ports else set()
    https = set(ports(scope.https_ports)) if scope.https_ports else set()
    known = {(address, port) for address, port in known_services if address in addresses and port in selected}
    deadline = time.monotonic() + RUN_TIMEOUT
    results, warnings = [], []
    for address in addresses:
        if check_enabled:
            check_enabled()
        remaining = deadline - time.monotonic()
        if remaining <= 5:
            result = {"address": address, "complete": False, "open_ports": [],
                      "warnings": ["Run time limit reached before discovering this host."]}
        else:
            try:
                kwargs = {"check_enabled": check_enabled} if check_enabled else {}
                result = discover_host(binary, address, selected, scope.discovery_ports,
                                       min(HOST_TIMEOUT, remaining - 5), **kwargs)
            except (OSError, ValueError, ElementTree.ParseError) as exc:
                result = {"address": address, "complete": False, "open_ports": [],
                          "warnings": ["Nmap discovery could not be read: %s" % str(exc)[:250]]}
        results.append(result)
        warnings.extend("%s: %s" % (address, item) for item in result["warnings"])
    discovered = {(item["address"], port) for item in results for port in item["open_ports"]}
    # Prioritize existing services, then genuinely discovered ports and optional checks.
    candidates = sorted(known) + sorted(discovered - known)
    candidates += sorted({(address, port) for address in addresses for port in extra} - set(candidates))
    if len(candidates) > MAX_TRACKED_CHECKS:
        warnings.append("Follow-up checks exceeded 4096 services; discovery is partial and service closure is skipped.")
        candidates = candidates[:MAX_TRACKED_CHECKS]
    try:
        ipaddress.ip_address(scope.target)
        hostname = None
    except ValueError:
        hostname = scope.target if "/" not in scope.target else None
    tasks = [(address, port, hostname or address,
              "https" if port in https else "http" if port in http else None)
             for address, port in candidates]
    observations = []
    if time.monotonic() >= deadline:
        warnings.append("Time limit reached before follow-up checks; positive Nmap observations were retained.")
        tasks = []
    with ThreadPoolExecutor(max_workers=16) as executor:
        futures = {executor.submit(probe_port, task): task for task in tasks}
        remaining = max(0.1, deadline - time.monotonic())
        try:
            for future in as_completed(futures, timeout=remaining):
                if check_enabled:
                    check_enabled()
                observations.append(future.result())
        except FuturesTimeout:
            for future in futures:
                future.cancel()
            warnings.append("Follow-up observation time limit reached; service closure is skipped.")
        finally:
            for future in futures:
                future.cancel()
    rows = {(row["address"], row["port"]): row for row in observations}
    for address, port in candidates:
        key = (address, port)
        row = rows.get(key)
        if key in discovered:
            if row is None or row["state"] != "open":
                followup = row["state"] if row else "not_checked"
                row = {"address": address, "port": port, "state": "open",
                       "evidence": {"tcp_connected": True, "source": "nmap-connect", "followup": followup}}
                warnings.append("%s:%s: Nmap observed open; follow-up was %s. The positive observation was retained." % (address, port, followup))
            else:
                row["evidence"]["nmap_state"] = "open"
        elif row is None:
            row = {"address": address, "port": port, "state": "unknown", "evidence": {"error": "Follow-up check not completed"}}
        rows[key] = row
    summary = {"engine": "nmap", "port_range": scope.discovery_ports,
               "ports_per_host": len(selected), "complete": not warnings,
               "hosts": results, "warnings": warnings,
               "checked_ports": {address: sorted(port for host, port in rows if host == address) for address in addresses},
               "method": "TCP connect (-sT), no NSE, no OS/version detection, 500 probes/s maximum"}
    return DiscoveryBatch(addresses, sorted(rows.values(), key=lambda row: (row["address"], row["port"])), summary)
