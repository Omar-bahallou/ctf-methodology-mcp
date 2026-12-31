import os
import unittest
from unittest.mock import patch

import numpy as np

from htb_methodology_mcp import install, server


class AssessmentScopeTests(unittest.TestCase):
    def test_offline_query_embedding_matches_offline_index_backend(self):
        query = "SQL injection"
        expected = server._hash_embed(query)
        expected /= np.linalg.norm(expected) + 1e-12
        with patch.object(server, "_vector_backend", "hash-ngram-v1"):
            actual = server._embed_query(query)
        np.testing.assert_allclose(actual, expected)

    def test_repeated_query_embeddings_are_cached(self):
        server._embed_query_cached.cache_clear()
        with patch.object(server, "_vector_backend", "hash-ngram-v1"):
            server._embed_query("repeatable query")
            server._embed_query("repeatable query")
        self.assertEqual(server._embed_query_cached.cache_info().hits, 1)
        server._embed_query_cached.cache_clear()

    def test_launcher_adds_semantic_dependency_only_for_semantic_indexes(self):
        lexical = install._server_command("hash-ngram-v1")
        semantic = install._server_command("fastembed-bge-large-en-v1.5")
        self.assertNotIn("fastembed", lexical)
        self.assertEqual(semantic[1:3], ["--with", "fastembed"])

    def test_exact_hostname_and_wildcard_scope(self):
        with patch.dict(os.environ, {
            "CTF_METHODOLOGY_ASSESSMENT_SCOPE": "app.example.test,*.lab.example",
        }):
            self.assertTrue(server._assessment_target_allowed("app.example.test"))
            self.assertTrue(server._assessment_target_allowed("one.lab.example"))
            self.assertFalse(server._assessment_target_allowed("example.test"))
            self.assertFalse(server._assessment_target_allowed("notexample.test"))

    def test_cidr_scope_and_invalid_target(self):
        with patch.dict(os.environ, {
            "CTF_METHODOLOGY_ASSESSMENT_SCOPE": "192.0.2.0/24",
        }):
            self.assertTrue(server._assessment_target_allowed("192.0.2.15"))
            self.assertFalse(server._assessment_target_allowed("192.0.3.15"))
            self.assertFalse(server._assessment_target_allowed("https://192.0.2.15/path"))

    def test_assessment_requires_authorization_and_scope(self):
        with patch.dict(os.environ, {"CTF_METHODOLOGY_ASSESSMENT_SCOPE": "app.example.test"}):
            denied = server._search_methodology({
                "query": "application input",
                "mode": "authorized_assessment",
                "target": "app.example.test",
            })
            out_of_scope = server._search_methodology({
                "query": "application input",
                "mode": "authorized_assessment",
                "target": "other.example.test",
                "authorized": True,
            })
        self.assertIn("requires authorized=true", denied)
        self.assertIn("not in the local assessment allowlist", out_of_scope)

    def test_assessment_results_omit_ctf_exploit_steps(self):
        card = {
            "machine_name": "",
            "category": "web",
            "vuln_class": "Example issue",
            "phase": "recon",
            "signal": "A configuration may be unsafe.",
            "recon_cues": ["A visible configuration indicator"],
            "how_to_test": "CTF-ONLY-TEST-DETAIL",
            "exploit": "CTF-ONLY-EXPLOIT-DETAIL",
            "payoff": "CTF-ONLY-PAYOFF",
            "tools": ["CTF-ONLY-TOOL"],
        }
        with patch.dict(os.environ, {"CTF_METHODOLOGY_ASSESSMENT_SCOPE": "app.example.test"}):
            with patch.object(server, "_load_data", return_value=([card], np.ones((1, 1024)))):
                with patch.object(server, "_embed_query", return_value=np.ones(1024)):
                    result = server._search_methodology({
                        "query": "configuration",
                        "mode": "authorized_assessment",
                        "target": "app.example.test",
                        "authorized": True,
                    })
        self.assertIn("Safe validation:", result)
        self.assertIn("Detection ideas:", result)
        self.assertIn("Remediation:", result)
        self.assertIn("## Scope", result)
        self.assertIn("Matched local allowlist entry", result)
        self.assertIn("## Assessment Notes", result)
        self.assertNotIn("CTF-ONLY", result)

    def test_ctf_results_show_card_source_and_confidence(self):
        card = {
            "machine_name": "",
            "category": "web",
            "vuln_class": "Example issue",
            "phase": "recon",
            "signal": "A configuration may be unsafe.",
            "recon_cues": [],
            "exploit": "",
            "payoff": "",
            "tools": [],
            "source": "Example official guide",
            "source_url": "https://example.test/guide",
            "confidence": "high",
            "review_status": "source-reviewed",
        }
        with patch.object(server, "_load_data", return_value=([card], np.ones((1, 1024)))):
            with patch.object(server, "_embed_query", return_value=np.ones(1024)):
                result = server._search_methodology({"query": "configuration"})
        self.assertIn("source-reviewed", result)
        self.assertIn("https://example.test/guide", result)

    def test_bundled_cards_have_explicit_provenance_and_matching_vectors(self):
        cards, vectors = server._load_data()
        self.assertEqual(len(cards), vectors.shape[0])
        self.assertTrue(all("source" in card and "confidence" in card for card in cards))
        cited = [card for card in cards if card["review_status"] == "source-reviewed"]
        self.assertTrue(cited)
        self.assertTrue(all(card["source_url"].startswith("https://") for card in cited))

    def test_ctf_format_filter_limits_results(self):
        cards = [
            {"category": "network", "phase": "recon", "ctf_formats": ["jeopardy"],
             "vuln_class": "Jeopardy-only reference", "signal": "Challenge clue"},
            {"category": "network", "phase": "recon", "ctf_formats": ["attack-defense"],
             "vuln_class": "Defensive reference", "signal": "Service telemetry"},
        ]
        with patch.object(server, "_load_data", return_value=(cards, np.ones((2, 1024)))):
            with patch.object(server, "_embed_query", return_value=np.ones(1024)):
                result = server._search_methodology({
                    "query": "service",
                    "category": "network",
                    "ctf_format": "attack-defense",
                    "limit": 2,
                })
        self.assertIn("Defensive reference", result)
        self.assertNotIn("Jeopardy-only reference", result)

    def test_bundled_index_covers_additional_ctf_categories_and_formats(self):
        cards, _ = server._load_data()
        categories = {card["category"] for card in cards}
        formats = {item for card in cards for item in card["ctf_formats"]}
        self.assertTrue({"blockchain", "ai_ml", "wireless", "ics_ot", "programming"} <= categories)
        self.assertTrue({"jeopardy", "attack-defense", "mixed"} <= formats)


if __name__ == "__main__":
    unittest.main()
