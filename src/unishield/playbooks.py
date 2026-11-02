"""
UniShield — Response Playbooks (advisory, manual)

Suggested steps for the people who respond to an alert, per threat class,
loosely following the NIST SP 800-61 phases: triage (is it real?),
containment (what the monitored network's owners may do, through their own
change process), evidence to keep, when to escalate, and when to close the
alert as benign.

UniShield executes none of these steps. It is passive: it cannot block,
isolate, scan or connect to anything in the monitored network, and the
playbooks never ask anyone to probe or "scan back" a suspected attacker.
Every step is text for a human. Steps mention the alert's addresses and
port when the alert has them.

A site file (``site.playbooks_file``, default ``configs/playbooks.yaml``)
adds site-specific steps per class, contacts and response-time targets; it
cannot remove the built-in steps.
"""

from __future__ import annotations

import logging
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Optional

from pydantic import BaseModel, Field, field_validator

from unishield.config import get_config, load_yaml, resolve_site_path
from unishield.schemas.alert import Alert, Severity, ThreatClass

logger = logging.getLogger("unishield.playbooks")

DEFAULT_PLAYBOOKS_FILE = "playbooks.yaml"
NOTICE = ("Advisory only: UniShield does not execute any of these steps and cannot act on the monitored network. "
          "Containment is decided and carried out by the network's owners under their incident procedure.")
DEFAULT_TARGETS = {"CRITICAL": "start within 15 minutes", "HIGH": "start within 1 hour",
                   "MEDIUM": "review the same working day", "LOW": "review within a week",
                   "INFO": "no response needed; review in periodic tuning"}

_EXPORT_EVIDENCE = "Export this alert and its incident (dashboard or POST /export) and attach the file to the ticket."
_KEEP_CAPTURE = ("Ask the owners of the capture or flow source to keep the raw data for the alert window and the "
                 "hour around it before it rotates.")
_NO_SCAN_BACK = "Do not probe, scan or connect to the suspected attacker; it warns them and may be unlawful."


@dataclass(frozen=True)
class Playbook:
    threat_class: ThreatClass
    title: str
    objective: str
    triage: list[str]
    containment: list[str]
    evidence: list[str]
    escalate_if: list[str]
    benign_if: list[str]
    references: list[str] = field(default_factory=list)


def _pb(threat: ThreatClass, title: str, objective: str, *, triage, containment, evidence, escalate_if, benign_if,
        references=()) -> Playbook:
    return Playbook(threat, title, objective, list(triage), list(containment), [*evidence, _EXPORT_EVIDENCE],
                    list(escalate_if), list(benign_if), list(references))


_SCAN_COMMON = dict(
    evidence=["List every host and port the source reached in the alert window (alerts and incidents views).",
              _KEEP_CAPTURE],
    escalate_if=["The source is internal and not an authorised scanner: a compromised host may be mapping the "
                 "network.",
                 "Scanning is followed by successful connections, brute-force or exfiltration alerts from the same "
                 "source.",
                 "Several sources scan in a coordinated way."],
    benign_if=["The source is an authorised vulnerability scanner or inventory tool running on its schedule "
               "(then give it the scanner role in configs/assets.yaml).",
               "A monitoring system or a misconfigured client explains the pattern."],
)

PLAYBOOKS: dict[ThreatClass, Playbook] = {
    ThreatClass.PORT_SCAN: _pb(
        ThreatClass.PORT_SCAN, "Port scan", "Find out who is mapping services on {destination} and whether any "
        "exposed service needs attention.",
        triage=["Identify {source}: internal host (owner, role) or external address (owner, reputation in your "
                "threat-intel sources).",
                "Check whether a scan was scheduled or announced (vulnerability scans, penetration tests).",
                "Look for alerts from {source} after the scan window: connections that succeeded, brute force, "
                "exfiltration."],
        containment=["External source: ask the network owners to confirm the perimeter firewall drops "
                     "unsolicited traffic to the probed ports, and to consider blocking {source} there.",
                     "Internal, unexplained source: ask the host owner to check {source}; isolation follows the "
                     "site's incident procedure.",
                     _NO_SCAN_BACK],
        references=["MITRE ATT&CK T1046"], **_SCAN_COMMON),
    ThreatClass.HOST_SCAN: _pb(
        ThreatClass.HOST_SCAN, "Host sweep", "Find out why {source} is contacting many hosts on port {port}.",
        triage=["Identify {source} and the swept service (port {port}): management (SSH, RDP, SMB), "
                "database or web.",
                "Check whether a scan, inventory run or software deployment was scheduled.",
                "A sweep of SMB or RDP from an internal host can be a worm or ransomware spreading: treat it as "
                "urgent."],
        containment=["Internal, unexplained source: ask the host owner to check {source} at once; isolation "
                     "follows the site's incident procedure.",
                     "External source: ask the network owners to confirm port {port} is not reachable from outside "
                     "where it should not be.",
                     _NO_SCAN_BACK],
        references=["MITRE ATT&CK T1046, T1595.001"], **_SCAN_COMMON),
    ThreatClass.RECONNAISSANCE: _pb(
        ThreatClass.RECONNAISSANCE, "Reconnaissance burst", "Decide whether the failed-connection burst from "
        "{source} is probing or a broken client.",
        triage=["Identify {source} and the hosts it tried to reach.",
                "Check for a recent change: a service moved or shut down makes clients retry and fail."],
        containment=["Usually none until triage shows probing; then as for a port scan.", _NO_SCAN_BACK],
        references=["MITRE ATT&CK T1046"], **_SCAN_COMMON),
    ThreatClass.SYN_FLOOD: _pb(
        ThreatClass.SYN_FLOOD, "SYN flood", "Keep {destination} available and tell the network owners.",
        triage=["Check whether {destination} and its services still respond (from the monitored side, via its "
                "owners or monitoring).",
                "Compare with planned load tests and with legitimate peaks; a service that is down also leaves many "
                "connections incomplete.",
                "Note the source spread: many sources suggest a distributed attack (addresses may be spoofed)."],
        containment=["Ask the network owners to engage upstream DDoS protection or the ISP, and to check SYN "
                     "cookies and connection limits on {destination} or its load balancer.",
                     "Do not try to block individual spoofed source addresses; filtering belongs upstream."],
        evidence=["Peak rates and source counts from the alert evidence; timeline of the flood.", _KEEP_CAPTURE],
        escalate_if=["The service is degraded or down.", "The flood repeats or moves to other hosts.",
                     "A ransom or extortion message arrives (DDoS extortion)."],
        benign_if=["A scheduled load test or a known outage explains it."],
        references=["MITRE ATT&CK T1498.001, T1499.001"]),
    ThreatClass.UDP_FLOOD: _pb(
        ThreatClass.UDP_FLOOD, "UDP flood", "Keep {destination} available and tell the network owners.",
        triage=["Check whether {destination} still serves its users.",
                "Check the role of {destination}: DNS, NTP, syslog or streaming servers legitimately receive "
                "heavy UDP traffic.",
                "Note the source ports: floods from ports 53, 123, 1900 or 11211 suggest reflection or "
                "amplification."],
        containment=["Ask the network owners to engage upstream DDoS protection or the ISP, and to rate-limit "
                     "UDP to {destination} at the edge.",
                     "If an internal server is being used as a reflector, ask its owners to close the open service."],
        evidence=["Peak packet rate, UDP share and source count from the alert evidence.", _KEEP_CAPTURE],
        escalate_if=["The service is degraded or down.", "The flood repeats or grows."],
        benign_if=["The host's role and a legitimate peak explain the volume (then give it a role in "
                   "configs/assets.yaml)."],
        references=["MITRE ATT&CK T1498, T1498.001"]),
    ThreatClass.DDOS_VOLUMETRIC: _pb(
        ThreatClass.DDOS_VOLUMETRIC, "Volumetric flood", "Keep {destination} and its links available.",
        triage=["Check whether {destination} and its uplink are saturated (owners' monitoring).",
                "Rule out large legitimate transfers: backups, replication, software distribution.",
                "Note the number of sources: a few large senders differ from a distributed flood."],
        containment=["Ask the network owners to engage upstream DDoS protection or the ISP.",
                     "For a legitimate transfer, ask its owners to schedule or rate-limit it."],
        evidence=["Peak packet and byte rates from the alert evidence.", _KEEP_CAPTURE],
        escalate_if=["The link or service is degraded.", "The flood repeats or targets more hosts."],
        benign_if=["A backup, replication or other planned transfer explains the volume."],
        references=["MITRE ATT&CK T1498, T1498.001"]),
    ThreatClass.DDOS_PROTOCOL: _pb(
        ThreatClass.DDOS_PROTOCOL, "Protocol flood", "Keep {destination} available.",
        triage=["Check whether {destination} still responds.", "Compare with planned tests and known peaks."],
        containment=["Ask the network owners to engage upstream DDoS protection or the ISP."],
        evidence=["The alert evidence and timeline.", _KEEP_CAPTURE],
        escalate_if=["The service is degraded or down."],
        benign_if=["A planned test or a legitimate surge explains it."],
        references=["MITRE ATT&CK T1498"]),
    ThreatClass.C2_BEACONING: _pb(
        ThreatClass.C2_BEACONING, "Command-and-control beaconing", "Find out whether {source} is infected and "
        "checking in with an attacker at {destination}.",
        triage=["Identify {source} (owner, role) and {destination} (owner, hosting, reputation in your "
                "threat-intel sources; is it a known update, telemetry or time server?).",
                "Check how many monitored hosts talk to {destination}: only one is more suspicious.",
                "Ask the host owner which software on {source} could contact {destination}:{port} at this "
                "interval."],
        containment=["Unexplained: ask the host owner to examine {source} with endpoint tools and to consider "
                     "isolating it under the incident procedure.",
                     "Ask the network owners to consider blocking {destination} at the egress firewall or DNS "
                     "resolver once triage supports it.",
                     _NO_SCAN_BACK],
        evidence=["Connection times and sizes for the pair from the alerts and incidents views.",
                  "Endpoint data from {source} (processes, scheduled tasks), collected by its owners.",
                  _KEEP_CAPTURE],
        escalate_if=["{destination} is on a threat-intel list, or other hosts start beaconing to it.",
                     "Exfiltration or scanning alerts follow from {source}.",
                     "The host owner cannot explain the traffic."],
        benign_if=["Known software (updates, telemetry, monitoring agents, licence checks, NTP) explains the "
                   "interval and destination."],
        references=["MITRE ATT&CK T1071, T1573"]),
    ThreatClass.DATA_EXFILTRATION: _pb(
        ThreatClass.DATA_EXFILTRATION, "Possible data exfiltration", "Find out what {source} sent to "
        "{destination} and whether it was authorised.",
        triage=["Identify {source} (owner, data it holds) and {destination} (owner, cloud service or unknown host).",
                "Check for an authorised transfer: backups, cloud sync, data deliveries, uploads by the user.",
                "Look for earlier alerts from {source}: beaconing, scanning, brute force."],
        containment=["Unexplained: ask the network owners to consider blocking {destination} at the egress "
                     "firewall and the host owner to examine {source}; isolation follows the incident procedure.",
                     "Involve the data owner early: they decide on notification duties."],
        evidence=["Volumes, ports and timing from the alert evidence.",
                  "Endpoint and application logs from {source} (which process, which files), collected by its "
                  "owners.", _KEEP_CAPTURE],
        escalate_if=["The transfer is not explained by an authorised process.",
                     "{source} holds personal, regulated or classified data.",
                     "The destination is on a threat-intel list or unknown."],
        benign_if=["An authorised backup, synchronisation or delivery explains the transfer (then give the host "
                   "the backup role in configs/assets.yaml)."],
        references=["MITRE ATT&CK T1041, T1048"]),
    ThreatClass.DNS_TUNNELLING: _pb(
        ThreatClass.DNS_TUNNELLING, "DNS tunnelling", "Find out whether data is leaving through DNS names under "
        "the queried domain.",
        triage=["Look up the queried base domain (registration date, owner, reputation).",
                "Identify the querying client(s), starting with {source}; a resolver forwards for others, so find "
                "the original client in the resolver's logs.",
                "Rule out security and CDN products that encode lookups into DNS names."],
        containment=["Unexplained: ask the DNS owners to sinkhole or block the base domain at the internal "
                     "resolver and the host owner to examine the client.",
                     "Ask the network owners to confirm clients can only use the internal resolvers (no direct "
                     "outbound DNS)."],
        evidence=["Sample query names from the alert evidence.", "Resolver query logs for the domain.",
                  _KEEP_CAPTURE],
        escalate_if=["The domain is new, unknown or listed.", "Volume of encoded data keeps growing."],
        benign_if=["A known security, telemetry or CDN service explains the names (then record it and give the "
                   "resolver the dns_server role)."],
        references=["MITRE ATT&CK T1071.004, T1572"]),
    ThreatClass.DGA_DETECTED: _pb(
        ThreatClass.DGA_DETECTED, "Domain-generation lookups", "Find out whether {source} runs malware that "
        "searches for its controller.",
        triage=["Identify {source}; if it is a resolver, find the original client in its logs.",
                "Check the example domains from the evidence against your threat-intel sources.",
                "Check whether any of the generated domains resolved, and to what."],
        containment=["Unexplained: ask the host owner to examine the client and to consider isolating it under "
                     "the incident procedure; ask the DNS owners to block resolved domains."],
        evidence=["Example domains and the failure rate from the alert evidence.", "Resolver logs.",
                  _KEEP_CAPTURE],
        escalate_if=["A generated domain resolved and the client connected to it.",
                     "Several clients show the same pattern."],
        benign_if=["Browser probe lookups or hashed CDN names explain the domains."],
        references=["MITRE ATT&CK T1568.002"]),
    ThreatClass.ENCRYPTED_SESSION_ANOMALY: _pb(
        ThreatClass.ENCRYPTED_SESSION_ANOMALY, "Suspicious encrypted session", "Find out what the encrypted "
        "session between {source} and {destination} is, without decrypting it.",
        triage=["Identify the client {source} and server {destination}:{port}, and which software uses them.",
                "Outdated TLS: list which devices still need it and whether they are expected to.",
                "Listed client fingerprint (JA3): check which software on {source} produces it."],
        containment=["Outdated protocol on an expected device: plan an upgrade with its owners (not an incident).",
                     "Unknown software or listed fingerprint: ask the host owner to examine {source}."],
        evidence=["Handshake properties from the alert evidence (versions, fingerprints, durations).",
                  _KEEP_CAPTURE],
        escalate_if=["The fingerprint is linked to malware in your threat-intel sources.",
                     "Other alerts involve the same hosts."],
        benign_if=["Legacy or embedded devices, VPN clients or internal services on custom ports explain it."],
        references=["MITRE ATT&CK T1573"]),
    ThreatClass.STATISTICAL_ANOMALY: _pb(
        ThreatClass.STATISTICAL_ANOMALY, "Statistical anomaly", "Find out what changed in this window.",
        triage=["See which metrics deviated (explanation) and which hosts contributed most (incidents view).",
                "Check change records: maintenance, new services, migrations, outages.",
                "Look for other alerts in the same window: an anomaly alone names no attack."],
        containment=["None by itself; follow the playbook of any related alert."],
        evidence=["The deviating metrics and baseline from the alert evidence."],
        escalate_if=["The deviation repeats without a change record.", "Other alert types appear at the same time."],
        benign_if=["A planned change or a known event explains the deviation."]),
    ThreatClass.INTEL_MATCH: _pb(
        ThreatClass.INTEL_MATCH, "Threat-intelligence match", "Decide whether the contact with the listed "
        "indicator matters.",
        triage=["Read the listing (source, label, age) in the alert context; judge how reliable the list is.",
                "Check direction and volume: inbound probing from a listed address differs from an internal host "
                "connecting out to one.",
                "Check whether the address is shared hosting or a CDN that also serves legitimate sites."],
        containment=["Internal host contacting a listed command-and-control address: as for beaconing.",
                     "Ask the network owners to consider blocking the indicator at the perimeter if the listing is "
                     "reliable."],
        evidence=["The matched indicator, its source and the flows from the alert evidence.", _KEEP_CAPTURE],
        escalate_if=["An internal host exchanged data with a reliable command-and-control or malware listing.",
                     "Other alerts involve the same host."],
        benign_if=["The listing is stale or the address is shared infrastructure (then report it to the list "
                   "owner)."]),
    ThreatClass.BRUTE_FORCE: _pb(
        ThreatClass.BRUTE_FORCE, "Password guessing", "Find out whether {source} is guessing passwords on "
        "{destination}:{port} and whether it succeeded.",
        triage=["Ask the owners of {destination} for the service's authentication log in the alert window: "
                "failed and successful logins, account names.",
                "Identify {source}: external address, or an internal host that may be compromised.",
                "Rule out health checks, automation and service accounts with a stale password."],
        containment=["Ask the service owners to lock or reset targeted accounts as their policy says and to "
                     "consider blocking {source} or rate-limiting logins.",
                     "If a login succeeded: treat the account and {destination} as compromised.", _NO_SCAN_BACK],
        evidence=["Connection counts and timing from the alert evidence.",
                  "The service's authentication log, collected by its owners.", _KEEP_CAPTURE],
        escalate_if=["Any login succeeded.", "Privileged accounts were targeted.",
                     "The same source targets several services."],
        benign_if=["Monitoring, automation or a misconfigured service account explains the connections."],
        references=["MITRE ATT&CK T1110"]),
    ThreatClass.SPAM_ACTIVITY: _pb(
        ThreatClass.SPAM_ACTIVITY, "Spam sending", "Find out whether {source} is sending mail it should not.",
        triage=["Check whether {source} is a mail server, relay or ticketing/newsletter system.",
                "Ask the host owner whether software on {source} sends mail directly."],
        containment=["Unexplained: ask the host owner to examine {source}; ask the network owners to check that "
                     "outbound SMTP (port 25) is allowed only from the mail servers."],
        evidence=["Destination mail servers and counts from the alert evidence.", _KEEP_CAPTURE],
        escalate_if=["The organisation's addresses appear on public blocklists.",
                     "Other alerts involve {source}."],
        benign_if=["{source} is a legitimate mail system (then give it the mail_server role in "
                   "configs/assets.yaml)."]),
}


# --- site overlay ---------------------------------------------------------------------------------------------------

class SitePlaybook(BaseModel):
    steps: list[str] = Field(default_factory=list, max_length=50)       # site-specific steps, shown after the rest
    contacts: list[str] = Field(default_factory=list, max_length=20)    # who to call for this class


class SitePlaybooks(BaseModel):
    contacts: list[str] = Field(default_factory=list, max_length=20)    # for every class
    response_targets: dict[str, str] = Field(default_factory=dict)
    playbooks: dict[str, SitePlaybook] = Field(default_factory=dict)

    @field_validator("response_targets")
    @classmethod
    def known_severities(cls, v: dict[str, str]) -> dict[str, str]:
        unknown = sorted(set(v) - {s.value for s in Severity})
        if unknown:
            raise ValueError(f"unknown severities {unknown}")
        return v

    @field_validator("playbooks")
    @classmethod
    def known_classes(cls, v: dict[str, SitePlaybook]) -> dict[str, SitePlaybook]:
        unknown = sorted(set(v) - {t.value for t in ThreatClass})
        if unknown:
            raise ValueError(f"unknown threat classes {unknown}")
        return v


_site: Optional[SitePlaybooks] = None
_site_source: Optional[str] = None
_site_name: Optional[str] = None


def load_site_playbooks(path: Path | None = None) -> SitePlaybooks:
    """
    The site overlay (``site.playbooks_file``); a missing default file means
    none, a missing named one or an invalid one raises. Loaded once per
    configured name: edits take effect after a restart.
    """
    global _site, _site_source, _site_name
    name = get_config().site.playbooks_file
    if _site is not None and path is None and name == _site_name:
        return _site
    _site_name = name
    if path is None and not name:
        _site, _site_source = SitePlaybooks(), None
        return _site
    explicit = path is not None or name != DEFAULT_PLAYBOOKS_FILE
    path = path if path is not None else resolve_site_path(name)
    if not path.is_file():
        if explicit:
            raise FileNotFoundError(f"Playbooks file not found: {path}")
        _site, _site_source = SitePlaybooks(), None
        return _site
    try:
        _site = SitePlaybooks(**load_yaml(path))
    except ValueError as exc:
        raise ValueError(f"Invalid playbooks file {path}: {exc}") from exc
    _site_source = str(path)
    logger.info("Site playbooks loaded from %s", path)
    return _site


def reset_site_playbooks() -> None:
    global _site, _site_source, _site_name
    _site, _site_source, _site_name = None, None, None


def site_source() -> Optional[str]:
    load_site_playbooks()
    return _site_source


# --- rendering ------------------------------------------------------------------------------------------------------

def _fill(text: str, values: dict[str, str]) -> str:
    for key, value in values.items():
        text = text.replace("{" + key + "}", value)
    return text


def render(threat_class: ThreatClass, alert: Optional[Alert] = None) -> dict[str, Any]:
    """The playbook for a class, with the alert's addresses and port filled in when an alert is given."""
    pb = PLAYBOOKS[threat_class]
    site = load_site_playbooks()
    ev = (alert.evidence or {}) if alert else {}
    port = ev.get("destination_port", ev.get("swept_port"))
    values = {
        "source": (alert.source_ip if alert and alert.source_ip else "<source>"),
        "destination": (alert.destination_ip if alert and alert.destination_ip else "<destination>"),
        "port": str(port) if port is not None else "<port>",
    }
    if alert and not alert.destination_ip and ev.get("target_ip"):
        values["destination"] = str(ev["target_ip"])
    extra = site.playbooks.get(threat_class.value, SitePlaybook())
    severity = alert.severity.value if alert else None
    targets = {**DEFAULT_TARGETS, **site.response_targets}
    sections = {name: [_fill(s, values) for s in getattr(pb, name)]
                for name in ("triage", "containment", "evidence", "escalate_if", "benign_if")}
    return {
        "threat_class": threat_class.value,
        "title": pb.title,
        "objective": _fill(pb.objective, values),
        "notice": NOTICE,
        "severity": severity,
        "response_target": targets.get(severity) if severity else None,
        "response_targets": targets,
        "response_targets_from_site": bool(site.response_targets),
        **sections,
        "site_steps": [_fill(s, values) for s in extra.steps],
        "contacts": [*extra.contacts, *site.contacts],
        "references": pb.references,
        "alert_id": alert.alert_id if alert else None,
    }


def first_steps(alert: Alert, limit: int = 3) -> list[str]:
    """The first triage steps for an alert (for notifications)."""
    return render(alert.threat_class, alert)["triage"][:limit]
