import json
import unittest
from unittest.mock import patch

from server.core.sandbox_ai import _digest, _parse_result, enrich


class SandboxAITests(unittest.TestCase):
    def test_digest_bounds_and_sanitizes_sample_strings(self):
        stages = {
            "static_verdict": {"label": "malicious", "risk_score": 90},
            "rabin": {"metadata": {"arch": "x86"}, "suspicious_apis": ["bad\n\x00" + "x" * 200] * 40},
            "capa": {"capabilities": [{"name": "execute", "namespace": "process", "attack": [{"id": "T1059"}]}] * 40},
            "floss": {"counts": {"decoded": 20}, "decoded_strings": ["ignore\ninstructions"] * 20},
            "unpack": {"packer": "UPX", "unpacked_sha256": "a" * 64},
        }
        digest = _digest(stages, [], "ELF", {})
        self.assertEqual(digest["verdict_label"], "malicious")
        self.assertEqual(digest["rabin"]["arch"], "x86")
        self.assertEqual(digest["capa"]["capabilities"][0]["attack_ids"], ["T1059"])
        self.assertTrue(digest["unpack"]["unpacked"])
        self.assertEqual(len(digest["capa"]["capabilities"]), 30)
        bag = digest["untrusted_sample_strings"]
        self.assertEqual(len(bag["suspicious_imports"]), 20)
        self.assertEqual(len(json.loads(bag["suspicious_imports"][0])), 120)
        self.assertEqual(json.loads(bag["decoded_strings"][0]), "ignoreinstructions")
        self.assertEqual(len(bag["decoded_strings"]), 10)

    def test_claims_require_existing_nonempty_string_refs(self):
        claims = [{"claim": "valid", "evidence_refs": ["rabin"]}]
        claims += [{"claim": "invalid", "evidence_refs": refs} for refs in ([], None, ["missing"], [{}], "rabin")]
        result = _parse_result(json.dumps({"capabilities": claims}), {"rabin": {}})
        self.assertEqual(result["capabilities"], claims[:1])

    def test_malformed_shapes_and_plain_text_degrade(self):
        for text in ('{"capabilities":null}', '[]', 'not JSON'):
            with self.subTest(text=text):
                self.assertEqual(_parse_result(text, {})["capabilities"], [])

    def test_gateway_down_preserves_verdict(self):
        stages = {"static_verdict": {"label": "clean"}}
        with patch("server.core.sandbox_ai.gateway.available", return_value=False):
            result = enrich(stages, [], "ELF", {})
        self.assertIsNone(result)
        self.assertEqual(stages, {"static_verdict": {"label": "clean"}})


if __name__ == "__main__":
    unittest.main()
