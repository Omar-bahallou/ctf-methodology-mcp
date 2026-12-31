import json
import subprocess
import sys
import unittest
from pathlib import Path

from htb_methodology_mcp.server import _search_methodology


SCENARIOS = (
    ("other account invoice selected by numeric ID", "web", "jeopardy",
     "Insecure direct object reference"),
    ("stack program crashes after long input", "pwn", "jeopardy",
     "Stack buffer overflow"),
    ("same RSA modulus used with different exponents", "crypto", "jeopardy",
     "RSA common modulus"),
    ("XOR decoded flag compared in program", "reversing", "jeopardy",
     "Flag validation logic"),
    ("auth and admin log event timeline", "forensics", "attack-defense",
     "Security event timeline review"),
    ("username aliases and public profile correlation", "osint", "jeopardy",
     "Public-source correlation"),
    ("decode base64 hex and rot13 clue", "misc", "jeopardy",
     "Encoded or obfuscated text"),
    ("cloud service role allows too many permissions", "cloud", "attack-defense",
     "Cloud identity and permission review"),
    ("anonymous network service banner and config", "network", "jeopardy",
     "Exposed network service"),
    ("Android app token stored in shared preferences", "mobile", "jeopardy",
     "Insecure local storage"),
    ("image hidden data in least significant bits", "steganography", "jeopardy",
     "Image data hiding"),
    ("UART serial console boot log", "hardware", "jeopardy",
     "Serial console exposure"),
    ("Solidity contract state transition source", "blockchain", "jeopardy",
     "Smart contract behavior review"),
    ("language model tool permissions and retrieved documents", "ai_ml", "mixed",
     "Generative AI control review"),
    ("wireless 802.11 supplied packet capture", "wireless", "jeopardy",
     "Wireless capture analysis"),
    ("PLC industrial control simulator telemetry", "ics_ot", "attack-defense",
     "Industrial control simulator review"),
    ("programming challenge large input constraints complexity", "programming", "jeopardy",
     "Programming challenge input and complexity analysis"),
)


class CTFSearchScenarioTests(unittest.TestCase):
    def test_representative_challenge_queries_across_categories(self):
        for query, category, ctf_format, expected in SCENARIOS:
            with self.subTest(category=category, query=query):
                result = _search_methodology({
                    "query": query,
                    "category": category,
                    "ctf_format": ctf_format,
                    "limit": 1,
                })
                self.assertIn(expected, result)

    def test_stdio_server_initializes_lists_tool_and_searches_index(self):
        request_lines = [
            {"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {}},
            {"jsonrpc": "2.0", "id": 2, "method": "tools/list", "params": {}},
            {
                "jsonrpc": "2.0",
                "id": 3,
                "method": "tools/call",
                "params": {
                    "name": "search_methodology",
                    "arguments": {
                        "query": "Android app token shared preferences",
                        "category": "mobile",
                        "ctf_format": "jeopardy",
                        "limit": 1,
                    },
                },
            },
        ]
        root = Path(__file__).resolve().parents[1]
        completed = subprocess.run(
            [sys.executable, "-m", "htb_methodology_mcp.server"],
            input="".join(json.dumps(item) + "\n" for item in request_lines),
            capture_output=True,
            text=True,
            cwd=root,
            timeout=20,
            check=True,
        )
        responses = [json.loads(line) for line in completed.stdout.splitlines()]
        self.assertEqual(len(responses), 3)
        self.assertEqual(responses[0]["result"]["serverInfo"]["name"], "ctf-methodology")
        self.assertEqual(responses[1]["result"]["tools"][0]["name"], "search_methodology")
        result_text = responses[2]["result"]["content"][0]["text"]
        self.assertIn("Insecure local storage", result_text)
        self.assertIn("formats=jeopardy,mixed", result_text)


if __name__ == "__main__":
    unittest.main()
