"""nmap wrapper — service/version discovery, light by default."""

from __future__ import annotations

from .base import ToolResult, binary_available, not_installed, run_cmd

BINARY = "nmap"
INSTALL = "brew install nmap"

# Only a constrained, non-aggressive menu is exposed to the agent.
# -Pn: skip host discovery (many hosts filter ICMP and would otherwise be
#      wrongly treated as "down" and never scanned).
SCAN_PROFILES = {
    "quick": ["-Pn", "-T4", "-F"],                       # top 100 ports
    "service": ["-Pn", "-T4", "-sV", "--top-ports", "100"],
    "full_tcp": ["-Pn", "-T4", "-p-"],                   # all TCP ports (slow)
}

# A curated, fast, read-only script set — not the "default"/"safe" NSE
# *categories*, which pull in slow OSINT scripts (targets-asn, hostmap-robtex)
# that don't even apply without API keys and were observed, in testing, to
# blow the per-host timeout and make the whole scan report nothing. Every
# script below is detection-only: banner/cert/algorithm enumeration, no
# brute-force, no exploit, no DoS.
_SAFE_SCRIPTS = ",".join([
    "banner", "http-title", "http-headers", "http-server-header", "http-methods",
    "ssl-cert", "ssl-enum-ciphers", "ssh2-enum-algos", "ssh-hostkey",
    "ftp-anon", "smb-os-discovery", "dns-nsid",
])
SCAN_PROFILES["service_scripts"] = [
    "-Pn", "-T4", "-sV", f"--script={_SAFE_SCRIPTS}", "--top-ports", "100",
]

# cap per-host runtime so firewalled/filtered hosts don't stall the pipeline
HOST_TIMEOUT = "120s"


def run(target: str, profile: str = "service", timeout: int = 300) -> ToolResult:
    if not binary_available(BINARY):
        return not_installed("nmap", target, BINARY, INSTALL)
    if profile not in SCAN_PROFILES:
        profile = "service"
    argv = [BINARY, *SCAN_PROFILES[profile], "--host-timeout", HOST_TIMEOUT, target]
    rc, out, err = run_cmd(argv, timeout=timeout)
    open_ports = [
        line.strip()
        for line in out.splitlines()
        if "/tcp" in line and "open" in line
    ]
    # NSE script output lines are indented under their port's line with
    # "|" / "|_" prefixes — pull them out so the model sees what the
    # scripts actually reported (banners, cert info, etc.), not just ports.
    script_output = [
        line.strip().lstrip("|_").strip()
        for line in out.splitlines()
        if line.lstrip().startswith("|")
    ]
    summary = (
        f"profile={profile}, {len(open_ports)} open TCP port(s): "
        + (", ".join(p.split()[0] for p in open_ports) if open_ports else "none found")
        + (f"; {len(script_output)} script line(s)" if script_output else "")
    )
    data = {"profile": profile, "open_ports": open_ports}
    if script_output:
        data["script_output"] = script_output[:200]
    return ToolResult(
        tool="nmap",
        target=target,
        ok=(rc == 0),
        summary=summary,
        data=data,
        raw=out or err,
    )


SCHEMA = {
    "type": "function",
    "function": {
        "name": "nmap",
        "description": (
            "Port and service/version scan of an authorized host. Use 'quick' "
            "for fast top-ports, 'service' for version detection, 'service_scripts' "
            "to also run a curated set of fast, read-only NSE scripts (banner "
            "grabs, HTTP/TLS/SSH/SMB/FTP enumeration — never vuln/exploit/brute-"
            "force/dos scripts), 'full_tcp' for all ports (slow)."
        ),
        "parameters": {
            "type": "object",
            "properties": {
                "target": {"type": "string", "description": "Host or IP to scan (must be in scope)."},
                "profile": {
                    "type": "string",
                    "enum": list(SCAN_PROFILES.keys()),
                    "description": "Scan profile.",
                },
            },
            "required": ["target"],
        },
    },
}
