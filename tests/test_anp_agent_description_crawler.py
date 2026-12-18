"""Unit tests for anp-agent-description-crawler."""
import io
import json
import tempfile
import unittest
from contextlib import redirect_stdout
from pathlib import Path

from anp_agent_description_crawler import (
    AnpCrawlError,
    CrawlPolicy,
    crawl_agent_graph,
    validate_agent_url,
)
from anp_agent_description_crawler.cli import main as cli_main


class TestAnpAgentDescriptionCrawler(unittest.TestCase):
    def test_crawls_and_indexes_valid_acyclic_graph(self) -> None:
        docs = {
            "https://agents.example/.well-known/agent-descriptions": {
                "@context": ["https://agent-network-protocol.com/ad/v1"],
                "@type": "ad:AgentDescription",
                "name": "Root Agent",
                "did": "did:wba:agents.example",
                "description": "Root planner",
                "interfaces": [{"protocol": "MCP", "url": "https://agents.example/mcp", "description": "Tools"}],
                "subAgents": [{"url": "https://agents.example/worker.json"}],
            },
            "https://agents.example/worker.json": {
                "@context": ["https://agent-network-protocol.com/ad/v1"],
                "@type": "ad:AgentDescription",
                "name": "Worker Agent",
                "did": "did:wba:agents.example:worker",
                "description": "Executes jobs",
                "interfaces": [{"protocol": "A2A", "url": "https://agents.example/a2a", "description": "Tasks"}],
            },
        }
        rep = crawl_agent_graph("https://agents.example/.well-known/agent-descriptions", fetcher=docs.get)
        self.assertTrue(rep.valid)
        self.assertEqual(len(rep.indexed_agents), 2)
        self.assertEqual(len(rep.by_protocol("mcp")), 1)
        self.assertEqual(len(rep.by_protocol("A2A")), 1)

    def test_detects_cycles_without_infinite_loop(self) -> None:
        docs = {
            "https://a.example/ad.json": {
                "@context": ["https://agent-network-protocol.com/ad/v1"],
                "@type": "ad:AgentDescription",
                "name": "A",
                "did": "did:wba:a.example",
                "description": "Node A",
                "subAgents": ["https://a.example/b.json"],
            },
            "https://a.example/b.json": {
                "@context": ["https://agent-network-protocol.com/ad/v1"],
                "@type": "ad:AgentDescription",
                "name": "B",
                "did": "did:wba:a.example:b",
                "description": "Node B",
                "subAgents": ["https://a.example/ad.json"],
            },
        }
        rep = crawl_agent_graph("https://a.example/ad.json", fetcher=docs.get)
        self.assertTrue(rep.valid)
        self.assertIn("CYCLE_DETECTED", {f.code for f in rep.findings})

    def test_blocks_ssrf_private_ips_localhost_and_userinfo(self) -> None:
        for bad in (
            "https://127.0.0.1/ad.json",
            "https://169.254.169.254/latest/meta-data",
            "https://[::1]/ad.json",
            "https://localhost/ad.json",
            "https://agent.local/ad.json",
            "https://user:pass@agents.example/ad.json",
            "http://agents.example/ad.json",
        ):
            ok, _, _ = validate_agent_url(bad)
            self.assertFalse(ok, f"Expected SSRF block for {bad}")

        with self.assertRaises(AnpCrawlError):
            crawl_agent_graph("https://10.0.0.5/ad.json", fetcher=lambda _: None)

    def test_enforces_depth_and_cross_origin_policy(self) -> None:
        docs = {
            "https://a.example/0.json": {
                "@context": ["x"], "@type": "AgentDescription", "name": "N0", "did": "did:wba:a.example",
                "subAgents": ["https://other.example/1.json"],
            },
            "https://other.example/1.json": {
                "@context": ["x"], "@type": "AgentDescription", "name": "N1", "did": "did:wba:other.example",
            },
        }
        rep = crawl_agent_graph("https://a.example/0.json", fetcher=docs.get, policy=CrawlPolicy(allow_cross_origin=False))
        self.assertFalse(rep.valid)
        self.assertIn("CROSS_ORIGIN_BLOCKED", {f.code for f in rep.findings})

    def test_flags_missing_jsonld_fields_and_unsafe_interface_url(self) -> None:
        docs = {
            "https://a.example/ad.json": {
                "name": "Bad",
                "interfaces": [{"protocol": "HTTP", "url": "http://192.168.1.10/api"}],
            }
        }
        rep = crawl_agent_graph("https://a.example/ad.json", fetcher=docs.get)
        self.assertFalse(rep.valid)
        codes = {f.code for f in rep.findings}
        self.assertIn("MISSING_JSONLD_CONTEXT", codes)
        self.assertIn("UNSAFE_INTERFACE_URL", codes)

    def test_cli_demo_and_input(self) -> None:
        buf = io.StringIO()
        with redirect_stdout(buf):
            rc = cli_main(["--demo"])
        self.assertEqual(rc, 0)
        parsed = json.loads(buf.getvalue())
        self.assertTrue(parsed["demo"])
        self.assertEqual(parsed["report"]["agent_count"], 2)

        with tempfile.TemporaryDirectory() as tmp:
            p = Path(tmp) / "mesh.json"
            p.write_text(json.dumps({
                "seed": "https://clean.example/ad.json",
                "documents": {
                    "https://clean.example/ad.json": {
                        "@context": ["https://agent-network-protocol.com/ad/v1"],
                        "@type": "AgentDescription",
                        "name": "Clean",
                        "did": "did:wba:clean.example",
                    }
                },
            }), encoding="utf-8")
            out = io.StringIO()
            with redirect_stdout(out):
                rc2 = cli_main(["--input", str(p)])
            self.assertEqual(rc2, 0)
            self.assertTrue(json.loads(out.getvalue())["valid"])
