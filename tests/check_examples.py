"""Check the published examples in the draft. No network or clock required."""

import base64
import hashlib
import json
import re
import unittest
from pathlib import Path
from urllib.parse import parse_qsl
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
        self.assertEqual([kind for kind, _, _ in LINKS], ["Request", "Answer"] * 5)
        self.pairs = []
        for (_, path, body), (_, _, reply) in zip(LINKS[::2], LINKS[1::2]):
            self.pairs.append(("https://payroll.example" + path, body,
                               json.loads(body, object_pairs_hook=unique),
                               json.loads(reply, object_pairs_hook=unique)))

    def test_links(self):
        self.assertEqual(len({path for _, path, _ in LINKS}), len(LINKS))
        for _, path, _ in LINKS:
            self.assertRegex(path, r"^/\.well-known/tenant-pairing/[A-Za-z0-9_-]+$")
            secret = path.split("/")[-1]
            raw = base64.urlsafe_b64decode(secret + "=" * (-len(secret) % 4))
            self.assertGreaterEqual(len(raw), 16)
            self.assertEqual(base64.urlsafe_b64encode(raw).rstrip(b"=").decode("ascii"), secret)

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
        for index, (_, _, req, ans) in enumerate(self.pairs):
            self.assertEqual(req["tenant"], "P42")
            origin, tenant = (("https://build.example", "B9") if index == 3
                              else ("https://login.example", "A17"))
            self.assertEqual(req["publisher"], origin)
            self.assertEqual(req["publisher_tenant"], tenant)
            for document in (req, ans):
                self.assertIs(type(document["expires_at"]), int)
            self.assertEqual(ans["tenant"], req["publisher_tenant"])
            self.assertEqual(ans["service"]["type"], req["service"]["type"])
            self.assertLessEqual(ans["expires_at"], req["expires_at"])

    def test_browser_forms(self):
        posts = re.findall(r"~~~\n(POST .*?)\n~~~", EXAMPLES, re.S)
        self.assertEqual(len(posts), 3)
        url, body, req, ans = self.pairs[1]  # SAML to OpenID Connect
        app = "https://payroll.example"
        console = "https://admin.payroll.example"
        self.assertIn(f"`{console}`", EXAMPLES.split("POST /.well-known/", 2)[1])
        publisher = req["publisher"]
        expected = [
            (app, None, {"issuer_hint": ans["service"]["issuer"],
                         "tenant": req["publisher_tenant"], "service": req["service"]["type"]}),
            (publisher, console, {"request_uri": url}),
            (app, publisher, {"answer_uri": publisher + LINKS[3][1],
                              "request_hash": digest(url, body)}),
        ]
        for post, (destination, origin, fields) in zip(posts, expected):
            with self.subTest(fields=list(fields)):
                head, lines = post.split("\n\n")
                start, *headers = head.splitlines()
                self.assertEqual(start, "POST /.well-known/tenant-pairing HTTP/1.1")
                headers = unique([line.split(": ", 1) for line in headers])
                self.assertEqual("https://" + headers["Host"], destination)
                if origin:
                    self.assertEqual(headers["Origin"], origin)
                self.assertEqual(headers["Content-Type"], "application/x-www-form-urlencoded")
                encoded = "".join(lines.splitlines())
                self.assertEqual(int(headers["Content-Length"]), len(encoded.encode("ascii")))
                pairs = parse_qsl(encoded, keep_blank_values=True, strict_parsing=True)
                self.assertEqual(unique(pairs), fields)

    def test_oidc_launch(self):
        matches = re.findall(r"~~~\nGET (.*?) HTTP/1.1\nHost: (.*?)\n~~~", EXAMPLES, re.S)
        self.assertEqual(len(matches), 1)
        request, host = matches[0]
        path, query = request.replace("\n", "").split("?")
        self.assertEqual(host, "payroll.example")
        self.assertEqual(path, "/initiate-login")
        fields = unique(parse_qsl(query, keep_blank_values=True, strict_parsing=True))
        self.assertEqual(fields, {"iss": self.pairs[1][3]["service"]["issuer"],
                                  "target_link_uri": "https://payroll.example/admin/pairing"})

    def test_sign_in_continuity(self):
        saml, oidc, _, _, jag = [(req["service"], ans["service"]) for _, _, req, ans in self.pairs]
        self.assertEqual(oidc[0]["saml"]["sp_entity_id"], saml[0]["entity_id"])
        self.assertEqual(oidc[0]["saml"]["idp_entity_id"], saml[1]["entity_id"])
        self.assertEqual(jag[0]["connection"], {"type": "oidc", "issuer": oidc[1]["issuer"],
                                                "client_id": oidc[0]["client_id"]})
        self.assertEqual(jag[1]["issuer"], oidc[1]["issuer"])
        metadata = ElementTree.fromstring(TEXT.split("~~~ xml\n", 1)[1].split("\n~~~", 1)[0])
        binding = metadata.find("{urn:ietf:params:xml:ns:tenant-pairing}Publisher")
        self.assertEqual(binding.attrib, {"origin": oidc[1]["issuer"], "tenant": "A17"})

    def test_workload_confirmation(self):
        _, _, intro, proposal = self.pairs[2]
        url, body, direct, answer = self.pairs[3]
        self.assertEqual(intro["service"], {"type": "wag",
                                            "authorization_server": "https://as.payroll.example"})
        self.assertEqual(proposal["service"]["issuer"], "https://build.example")
        self.assertNotEqual(intro["publisher"], proposal["service"]["issuer"])
        self.assertEqual(proposal["service"]["selector"], {"claim": "org", "value": "B9"})
        self.assertEqual(direct["publisher"], proposal["service"]["issuer"])
        self.assertEqual(direct["service"], intro["service"])
        self.assertEqual(answer["service"], proposal["service"])
        self.assertNotEqual(proposal["request_hash"], digest(url, body))
        self.assertNotEqual(proposal["tenant"], direct["publisher_tenant"])

    def test_workload_confirmation_scope(self):
        url, body, req, answer = self.pairs[3]
        for before, after in (("P42", "P99"), ("B9", "B8"),
                              ("as.payroll.example", "other.payroll.example")):
            with self.subTest(change=before):
                changed = body.replace(before, after)
                self.assertNotEqual(json.loads(changed), req)
                self.assertNotEqual(answer["request_hash"], digest(url, changed))


if __name__ == "__main__":
    unittest.main()
