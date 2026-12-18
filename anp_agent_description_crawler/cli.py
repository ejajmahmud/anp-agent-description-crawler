"""CLI entrypoint for anp-agent-description-crawler."""
import argparse
import json
import sys
from pathlib import Path
from typing import Any, Dict, List, Optional

from .core import AnpCrawlError, CrawlPolicy, crawl_agent_graph


def _demo_graph() -> Dict[str, Any]:
    return {
        "seed": "https://hub.agents.example/.well-known/agent-descriptions",
        "documents": {
            "https://hub.agents.example/.well-known/agent-descriptions": {
                "@context": ["https://agent-network-protocol.com/ad/v1"],
                "@type": "ad:AgentDescription",
                "name": "Mesh Router",
                "did": "did:wba:hub.agents.example",
                "description": "Routes tasks to specialist agents.",
                "interfaces": [{"protocol": "MCP", "url": "https://hub.agents.example/mcp", "description": "Router MCP"}],
                "subAgents": [
                    {"url": "https://hub.agents.example/agents/billing.json"},
                    {"url": "http://169.254.169.254/latest/meta-data"},
                ],
            },
            "https://hub.agents.example/agents/billing.json": {
                "@context": ["https://agent-network-protocol.com/ad/v1"],
                "@type": "ad:AgentDescription",
                "name": "Billing Specialist",
                "did": "did:wba:hub.agents.example:billing",
                "description": "Handles invoices.",
                "interfaces": [{"protocol": "A2A", "url": "https://hub.agents.example/a2a/billing", "description": "A2A endpoint"}],
                "subAgents": [{"url": "https://hub.agents.example/.well-known/agent-descriptions"}],
            },
        },
    }


def main(argv: Optional[List[str]] = None) -> int:
    parser = argparse.ArgumentParser(prog="anp-agent-description-crawler", description="Validate and index ANP agent description graphs.")
    parser.add_argument("--demo", action="store_true", help="Run built-in ANP graph crawl & SSRF/cycle guard demo")
    parser.add_argument("--input", type=str, help="Path to JSON bundle {seed, documents}")
    parser.add_argument("--max-depth", type=int, default=3, help="Maximum traversal depth")
    args = parser.parse_args(argv)

    policy = CrawlPolicy(max_depth=args.max_depth)

    if args.demo:
        bundle = _demo_graph()
        rep = crawl_agent_graph(bundle["seed"], fetcher=bundle["documents"].get, policy=policy)
        print(json.dumps({"demo": True, "report": rep.to_dict()}, indent=2))
        return 0

    if not args.input:
        parser.error("Provide --input <graph.json> or --demo")

    try:
        bundle = json.loads(Path(args.input).read_text(encoding="utf-8"))
        docs = bundle["documents"]
        rep = crawl_agent_graph(bundle["seed"], fetcher=docs.get, policy=policy)
    except (OSError, KeyError, json.JSONDecodeError, AnpCrawlError) as exc:
        print(json.dumps({"error": str(exc)}, indent=2), file=sys.stderr)
        return 1

    print(json.dumps(rep.to_dict(), indent=2))
    return 0 if rep.valid else 1


if __name__ == "__main__":
    raise SystemExit(main())
