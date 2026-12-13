"""Check the published examples in the draft. No network or clock required."""

import base64
import hashlib
import json
import re
import unittest
from pathlib import Path
from xml.etree import ElementTree

DRAFT = Path(__file__).resolve().parents[1] / "draft-mcguinness-tenant-pairing.md"
TEXT = DRAFT.read_text(encoding="utf-8")
EXAMPLES = TEXT.split("# Worked Examples {#examples}", 1)[1].split("# Security Considerations", 1)[0]
LINKS = re.findall(r"(Request|Answer) at `([^`]+)`\n\n~~~ json\n(.*?)\n~~~", EXAMPLES, re.S)


def digest(url, body):
    data = url.encode("ascii") + b"\n" + body.encode("utf-8")
    return base64.urlsafe_b64encode(hashlib.sha256(data).digest()).rstrip(b"=").decode("ascii")


def unique(pairs):
    result = dict(pairs)
    if len(result) != len(pairs):
        raise ValueError("duplicate JSON member")
    return result


class Examples(unittest.TestCase):
    def setUp(self):
        self.assertEqual([kind for kind, _, _ in LINKS], ["Request", "Answer"] * 4)
        self.pairs = []
        for (_, path, body), (_, _, reply) in zip(LINKS[::2], LINKS[1::2]):
            self.pairs.append(("https://payroll.example" + path, body,
                               json.loads(body, object_pairs_hook=unique),
                               json.loads(reply, object_pairs_hook=unique)))

    def test_links(self):
        self.assertEqual(len({path for _, path, _ in LINKS}), len(LINKS))
        for _, path, _ in LINKS:
            self.assertRegex(path, r"^/\.well-known/tenant-pairing/[A-Za-z0-9_-]{22}$")
            self.assertEqual(len(base64.urlsafe_b64decode(path.split("/")[-1] + "==")), 16)

    def test_request_binding(self):
        for url, body, req, ans in self.pairs:
            with self.subTest(service=req["service"]["type"]):
                self.assertEqual(ans["request_hash"], digest(url, body))
                self.assertNotEqual(ans["request_hash"], digest(url, body.replace("P42", "P99")))
                self.assertNotEqual(ans["request_hash"], digest(url + "x", body))
                for other_url, _, _, other in self.pairs:
                    if other_url != url:
                        self.assertNotEqual(ans["request_hash"], other["request_hash"])

    def test_tenants_and_expirations(self):
        for _, _, req, ans in self.pairs:
            self.assertEqual(req["tenant"], "P42")
            self.assertEqual(req["publisher"], "https://login.example")
            self.assertEqual(req["publisher_tenant"], "A17")
            self.assertEqual(ans["tenant"], req["publisher_tenant"])
            self.assertEqual(ans["service"]["type"], req["service"]["type"])
            self.assertLessEqual(ans["expires_at"], req["expires_at"])

    def test_sign_in_continuity(self):
        saml, oidc, _, jag = [(req["service"], ans["service"]) for _, _, req, ans in self.pairs]
        self.assertEqual(oidc[0]["saml"]["sp_entity_id"], saml[0]["entity_id"])
        self.assertEqual(oidc[0]["saml"]["idp_entity_id"], saml[1]["entity_id"])
        self.assertEqual(jag[0]["connection"], {"type": "oidc", "issuer": oidc[1]["issuer"],
                                                "client_id": oidc[0]["client_id"]})
        self.assertEqual(jag[1]["issuer"], oidc[1]["issuer"])
        metadata = ElementTree.fromstring(TEXT.split("~~~ xml\n", 1)[1].split("\n~~~", 1)[0])
        binding = metadata.find("{urn:ietf:params:xml:ns:tenant-pairing}Publisher")
        self.assertEqual(binding.attrib, {"origin": oidc[1]["issuer"], "tenant": "A17"})

    def test_introducer_is_distinct(self):
        _, _, req, ans = self.pairs[2]
        self.assertEqual(req["service"]["type"], "wag")
        self.assertEqual(ans["service"]["issuer"], "https://build.example")
        self.assertNotEqual(req["publisher"], ans["service"]["issuer"])
        self.assertEqual(ans["service"]["selector"], {"claim": "org", "value": "B9"})


if __name__ == "__main__":
    unittest.main()
