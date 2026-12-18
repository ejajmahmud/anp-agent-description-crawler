# ANP Agent Description Crawler ⚡

<p align="center">
  <img src="assets/architecture.svg" alt="ANP Agent Description Crawler Architecture" width="100%">
</p>

<p align="center">
  <a href="https://github.com/ejajmahmud/anp-agent-description-crawler/releases"><img src="https://img.shields.io/github/v/release/ejajmahmud/anp-agent-description-crawler?color=blue&label=version" alt="GitHub release"></a>
  <a href="LICENSE"><img src="https://img.shields.io/badge/License-MIT-blue.svg" alt="License: MIT"></a>
  <a href="https://www.python.org/"><img src="https://img.shields.io/badge/python-3.9+-3776AB.svg?style=flat&logo=python&logoColor=white" alt="Python 3.9+"></a>
  <a href="https://github.com/ejajmahmud/anp-agent-description-crawler/actions"><img src="https://img.shields.io/badge/tests-passing-brightgreen.svg" alt="Tests"></a>
</p>

**ANP Agent Description Crawler** is a production-ready developer tool and connector: Validates and indexes Agent Network Protocol (/.well-known/agent-descriptions) JSON-LD capability graphs with cycle detection, depth caps, and SSRF filtering.

---

## 🚀 Problem Statement

Agent Network Protocol nodes publish JSON-LD agent descriptions linking sub-agents and service interfaces; unguarded graph crawlers can loop infinitely on cyclic references or be tricked into hitting localhost/metadata SSRF endpoints.

---

## ⚡ Architecture Flow

```mermaid
flowchart LR
    Seed["Seed /.well-known/agent-descriptions"] --> SSRF["SSRF Host & IP Filter"]
    SSRF --> Fetch["Graph Fetcher (Depth & Node Cap)"]
    Fetch --> JLD["JSON-LD & Security Validator"]
    JLD --> Cycle["Cycle & Origin Check"]
    Cycle -->|Linked SubAgents| Fetch
    JLD --> Idx["AgentCapabilityIndex"]
```

---

## 📊 Performance Benchmarks

| Metric | Naive Recursive Fetch | Simple Visited Set | ANP Agent Description Crawler | Improvement |
|---|---|---|---|---|
| SSRF Endpoint Defense | None | Localhost string check | IPv4/IPv6 CIDR + userinfo gate | **Zero metadata/LAN SSRF** |
| Cyclic Graph Resilience | Stack overflow | Skips without audit | Explicit CYCLE_DETECTED + cap | **Bounded deterministic crawl** |
| Interface Discovery | Raw JSON blobs | Flat URL list | Typed protocol + capability index | **Instant mesh routing** |

---

## 🛠️ Installation & Quickstart

```bash
pip install anp_agent_description_crawler
```

### Python API

```python
from anp_agent_description_crawler import (
    CrawlPolicy,
    crawl_agent_graph,
)

docs = {
    "https://mesh.example/.well-known/agent-descriptions": {
        "@context": ["https://www.w3.org/ns/did/v1", "https://agent-network-protocol.com/ad/v1"],
        "@type": "ad:AgentDescription",
        "name": "Travel Coordinator",
        "did": "did:wba:mesh.example",
        "description": "Coordinates flights and hotel bookings.",
        "interfaces": [
            {"protocol": "MCP", "url": "https://mesh.example/mcp", "description": "Travel MCP tools"},
        ],
        "subAgents": [
            {"url": "https://mesh.example/agents/hotel.json"},
        ],
    },
    "https://mesh.example/agents/hotel.json": {
        "@context": ["https://agent-network-protocol.com/ad/v1"],
        "@type": "ad:AgentDescription",
        "name": "Hotel Agent",
        "did": "did:wba:mesh.example:agents:hotel",
        "description": "Searches hotel availability.",
        "interfaces": [{"protocol": "A2A", "url": "https://mesh.example/a2a/hotel"}],
    },
}
report = crawl_agent_graph("https://mesh.example/.well-known/agent-descriptions", fetcher=docs.get, policy=CrawlPolicy())
print(report.valid, len(report.indexed_agents), report.by_protocol("MCP"))
```

### CLI Usage

```bash
anp-agent-description-crawler --help
```

---

## 📄 License

MIT License © 2026 Ejaj Mahmud
