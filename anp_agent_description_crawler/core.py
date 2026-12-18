"""Core ANP agent-description JSON-LD graph validator, SSRF filter, and indexer."""
import ipaddress
from dataclasses import dataclass
from typing import Any, Callable, Dict, List, Mapping, Optional, Set, Tuple
from urllib.parse import urlparse, urlunparse


BLOCKED_HOSTNAMES = {"localhost", "localhost.localdomain", "metadata.google.internal"}
BLOCKED_SUFFIXES = (".local", ".internal", ".localhost", ".arpa")


class AnpCrawlError(ValueError):
    """Raised when seed URL or fetcher output is invalid."""


@dataclass(frozen=True)
class CrawlPolicy:
    """Safety and traversal policy for ANP agent description crawling."""

    max_depth: int = 3
    max_nodes: int = 50
    require_https: bool = True
    allow_private_ips: bool = False
    allow_cross_origin: bool = True


@dataclass(frozen=True)
class CrawlFinding:
    """Validation or security finding encountered during graph crawl."""

    code: str
    severity: str
    url: str
    message: str

    def to_dict(self) -> Dict[str, Any]:
        return {"code": self.code, "severity": self.severity, "url": self.url, "message": self.message}


@dataclass(frozen=True)
class IndexedInterface:
    """Normalized protocol interface exposed by an ANP agent."""

    agent_name: str
    agent_did: str
    protocol: str
    url: str
    description: str

    def to_dict(self) -> Dict[str, Any]:
        return {
            "agent_name": self.agent_name,
            "agent_did": self.agent_did,
            "protocol": self.protocol,
            "url": self.url,
            "description": self.description,
        }


@dataclass(frozen=True)
class IndexedAgent:
    """Validated ANP AgentDescription record."""

    url: str
    name: str
    did: str
    description: str
    depth: int
    interfaces: Tuple[IndexedInterface, ...]

    def to_dict(self) -> Dict[str, Any]:
        return {
            "url": self.url,
            "name": self.name,
            "did": self.did,
            "description": self.description,
            "depth": self.depth,
            "interfaces": [i.to_dict() for i in self.interfaces],
        }


@dataclass(frozen=True)
class CrawlReport:
    """Complete ANP graph crawl, validation, and capability index result."""

    valid: bool
    seed_url: str
    indexed_agents: Tuple[IndexedAgent, ...]
    findings: Tuple[CrawlFinding, ...]

    def by_protocol(self, protocol: str) -> List[Dict[str, Any]]:
        target = protocol.strip().lower()
        out: List[Dict[str, Any]] = []
        for agent in self.indexed_agents:
            for iface in agent.interfaces:
                if iface.protocol.lower() == target:
                    out.append(iface.to_dict())
        return out

    def to_dict(self) -> Dict[str, Any]:
        return {
            "valid": self.valid,
            "seed_url": self.seed_url,
            "agent_count": len(self.indexed_agents),
            "indexed_agents": [a.to_dict() for a in self.indexed_agents],
            "findings": [f.to_dict() for f in self.findings],
        }


def _canonicalize_url(raw_url: str) -> str:
    parsed = urlparse(raw_url.strip())
    scheme = parsed.scheme.lower()
    netloc = parsed.netloc.lower()
    path = parsed.path or "/"
    return urlunparse((scheme, netloc, path, "", parsed.query, ""))


def validate_agent_url(raw_url: str, policy: Optional[CrawlPolicy] = None) -> Tuple[bool, str, Optional[str]]:
    """Validate URL against scheme and SSRF private/loopback/local host rules."""
    pol = policy or CrawlPolicy()
    if not isinstance(raw_url, str) or not raw_url.strip():
        return False, "", "Empty URL."
    parsed = urlparse(raw_url.strip())
    scheme = parsed.scheme.lower()
    if pol.require_https and scheme != "https":
        return False, "", f"HTTPS required, got scheme {scheme!r}."
    if scheme not in ("http", "https"):
        return False, "", f"Unsupported URL scheme {scheme!r}."
    if parsed.username or parsed.password:
        return False, "", "URL userinfo credentials are forbidden."

    host = (parsed.hostname or "").strip().lower()
    if not host:
        return False, "", "URL missing hostname."
    if not pol.allow_private_ips:
        if host in BLOCKED_HOSTNAMES or any(host.endswith(suf) for suf in BLOCKED_SUFFIXES):
            return False, "", f"Blocked local/internal hostname {host!r}."
        try:
            ip = ipaddress.ip_address(host)
            if ip.is_private or ip.is_loopback or ip.is_link_local or ip.is_multicast or ip.is_reserved or ip.is_unspecified:
                return False, "", f"Blocked non-public IP literal {host!r}."
        except ValueError:
            pass
    return True, _canonicalize_url(raw_url), None


def _extract_subagent_urls(doc: Mapping[str, Any]) -> List[str]:
    urls: List[str] = []
    for key in ("subAgents", "linkedDescriptions"):
        entries = doc.get(key)
        if isinstance(entries, list):
            for entry in entries:
                if isinstance(entry, str):
                    urls.append(entry)
                elif isinstance(entry, Mapping):
                    u = entry.get("url") or entry.get("@id") or entry.get("serviceEndpoint")
                    if isinstance(u, str):
                        urls.append(u)
    return urls


def crawl_agent_graph(
    seed_url: str,
    fetcher: Callable[[str], Optional[Mapping[str, Any]]],
    policy: Optional[CrawlPolicy] = None,
) -> CrawlReport:
    """Crawl and validate an ANP JSON-LD agent description graph from seed_url."""
    pol = policy or CrawlPolicy()
    ok, canon_seed, err = validate_agent_url(seed_url, pol)
    if not ok:
        raise AnpCrawlError(f"Invalid seed URL {seed_url!r}: {err}")

    seed_origin = urlparse(canon_seed).netloc
    visited: Set[str] = set()
    active_stack: Set[str] = set()
    agents: List[IndexedAgent] = []
    findings: List[CrawlFinding] = []

    def visit(url: str, depth: int) -> None:
        if depth > pol.max_depth:
            findings.append(CrawlFinding("MAX_DEPTH_EXCEEDED", "medium", url, f"Crawl depth {depth} exceeds max_depth={pol.max_depth}."))
            return
        if len(visited) >= pol.max_nodes:
            findings.append(CrawlFinding("MAX_NODES_REACHED", "medium", url, f"Reached max_nodes={pol.max_nodes} cap."))
            return

        valid_u, canon_u, u_err = validate_agent_url(url, pol)
        if not valid_u:
            findings.append(CrawlFinding("SSRF_OR_UNSAFE_URL", "critical", url, u_err or "Unsafe URL."))
            return
        if not pol.allow_cross_origin and urlparse(canon_u).netloc != seed_origin:
            findings.append(CrawlFinding("CROSS_ORIGIN_BLOCKED", "high", canon_u, f"Cross-origin crawl blocked from {seed_origin}."))
            return
        if canon_u in active_stack:
            findings.append(CrawlFinding("CYCLE_DETECTED", "medium", canon_u, f"Cyclic agent reference detected at {canon_u}."))
            return
        if canon_u in visited:
            return

        visited.add(canon_u)
        active_stack.add(canon_u)
        try:
            doc = fetcher(canon_u)
            if doc is None or not isinstance(doc, Mapping):
                findings.append(CrawlFinding("FETCH_FAILED_OR_INVALID", "high", canon_u, "Fetcher returned empty or non-object document."))
                return

            if "@context" not in doc:
                findings.append(CrawlFinding("MISSING_JSONLD_CONTEXT", "high", canon_u, "Document missing JSON-LD '@context'."))
            dtype = str(doc.get("@type", ""))
            if not dtype or "AgentDescription" not in dtype:
                findings.append(CrawlFinding("INVALID_AGENT_TYPE", "high", canon_u, f"Expected AgentDescription @type, got {dtype!r}."))

            name = str(doc.get("name", "")).strip()
            did = str(doc.get("did", "")).strip()
            desc = str(doc.get("description", "")).strip()
            if not name:
                findings.append(CrawlFinding("MISSING_AGENT_NAME", "high", canon_u, "Agent description missing 'name'."))
            if not did.startswith("did:"):
                findings.append(CrawlFinding("INVALID_OR_MISSING_DID", "medium", canon_u, f"Invalid DID {did!r}."))

            ifaces: List[IndexedInterface] = []
            raw_ifaces = doc.get("interfaces") or []
            if isinstance(raw_ifaces, list):
                for iface in raw_ifaces:
                    if not isinstance(iface, Mapping):
                        continue
                    iurl = str(iface.get("url", "")).strip()
                    proto = str(iface.get("protocol", "HTTP")).strip()
                    idesc = str(iface.get("description", "")).strip()
                    i_ok, i_canon, i_err = validate_agent_url(iurl, pol)
                    if not i_ok:
                        findings.append(CrawlFinding("UNSAFE_INTERFACE_URL", "critical", iurl, i_err or "Unsafe interface URL."))
                        continue
                    ifaces.append(IndexedInterface(name or canon_u, did, proto, i_canon, idesc))

            agents.append(IndexedAgent(
                url=canon_u,
                name=name or canon_u,
                did=did,
                description=desc,
                depth=depth,
                interfaces=tuple(ifaces),
            ))

            for sub_url in _extract_subagent_urls(doc):
                visit(sub_url, depth + 1)
        finally:
            active_stack.discard(canon_u)

    visit(canon_seed, 0)
    has_blocking = any(f.severity in ("critical", "high") for f in findings)
    return CrawlReport(
        valid=not has_blocking,
        seed_url=canon_seed,
        indexed_agents=tuple(agents),
        findings=tuple(findings),
    )
