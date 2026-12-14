"""Check the draft examples and decoded OAuth trace. No network or clock required."""

import base64
import hashlib
import json
import re
import unittest
from pathlib import Path
from urllib.parse import urlsplit
from xml.etree import ElementTree

ROOT = Path(__file__).resolve().parents[1]
DRAFT = (ROOT / "draft-mcguinness-tenant-pairing.md").read_text(encoding="utf-8")
MIGRATION = (ROOT / "draft-mcguinness-tenant-pairing-migration.md").read_text(encoding="utf-8")
WORKLOAD = (ROOT / "draft-mcguinness-tenant-pairing-workload.md").read_text(encoding="utf-8")
README = (ROOT / "README.md").read_text(encoding="utf-8")
CLIENT = "https://payroll.example/clients/P42"
DIRECTORY = "https://login.example"
BUILD = "https://build.example"
PREFIX = "https://mcguinness.github.io/tenant-pairing/"


def unique(pairs):
    result = dict(pairs)
    if len(result) != len(pairs):
        raise ValueError("duplicate JSON member")
    return result


def examples(text):
    return [json.loads(block, object_pairs_hook=unique)
            for block in re.findall(r"~~~ json\n(.*?)\n~~~", text, re.S)]


class Examples(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.pair, cls.acceptance = examples(DRAFT)
        cls.oidc, cls.migration, cls.saml, cls.sign_in = examples(MIGRATION)
        cls.wag, cls.workload = examples(WORKLOAD)
        (cls.metadata, cls.registration, cls.par, cls.reference, cls.redirect,
         cls.callback, cls.redemption, cls.token) = examples(README)

    def test_pairing_is_a_separate_grant(self):
        self.assertEqual(self.pair, [{"type": PREFIX + "pair", "tenant": "A17", "aud_tenant": "P42"}])
        self.assertEqual(self.acceptance, {
            "application": "https://payroll.example", "issuer": DIRECTORY,
            "tenant": "A17", "aud_tenant": "P42",
        })
        self.assertEqual(self.acceptance["issuer"], self.metadata["issuer"])
        self.assertEqual(urlsplit(CLIENT).netloc, urlsplit(self.acceptance["application"]).netloc)

    def test_one_operation_per_approval(self):
        for details, result, operation, tenant, request_keys, result_keys in [
            (self.wag, self.workload, "workload", "B9",
             {"authorization_server"}, {"issuer", "issuer_tenancy", "selector"}),
            (self.saml, self.sign_in, "saml", "A17",
             {"sp_entity_id", "sp_metadata_uri"}, {"idp_entity_id", "idp_metadata_uri"}),
            (self.oidc, self.migration, "migrate", "A17", {"connection"}, {"issuer"}),
        ]:
            with self.subTest(operation=operation):
                self.assertIsInstance(details, list)
                detail, = details
                self.assertEqual(detail["type"], PREFIX + "pair/" + operation)
                self.assertEqual(detail["aud_tenant"], "P42")
                self.assertEqual(detail["tenant"], tenant)
                self.assertEqual(set(detail), {"type", "tenant", "aud_tenant"} | request_keys)
                self.assertEqual(set(result), result_keys)

    def test_discovery(self):
        m = self.metadata
        self.assertEqual(m["issuer"], DIRECTORY)
        self.assertIn(self.pair[0]["type"], m["authorization_details_types_supported"])
        self.assertIs(m["authorization_response_iss_parameter_supported"], True)
        self.assertIn("private_key_jwt", m["token_endpoint_auth_methods_supported"])
        self.assertIn("S256", m["code_challenge_methods_supported"])
        self.assertTrue(m["token_endpoint_auth_signing_alg_values_supported"])
        self.assertTrue(m["dpop_signing_alg_values_supported"])
        for name in ("pushed_authorization_request_endpoint", "authorization_endpoint",
                     "token_endpoint", "tenant_configuration_endpoint", "jwks_uri"):
            self.assertTrue(m[name].startswith(DIRECTORY + "/"), name)

    def test_registered_client(self):
        client = self.registration
        self.assertEqual(client["client_id"], self.par["client_id"])
        self.assertIn(self.par["redirect_uri"], client["redirect_uris"])
        for details in (self.pair, self.saml, self.oidc):
            self.assertIn(details[0]["type"], client["authorization_details_types"])
            self.assertIn(details[0]["type"], self.metadata["authorization_details_types_supported"])
        self.assertEqual(client["token_endpoint_auth_method"], "private_key_jwt")
        self.assertIn(client["token_endpoint_auth_method"],
                      self.metadata["token_endpoint_auth_methods_supported"])
        self.assertEqual(client["token_endpoint_auth_signing_alg"], "ES256")
        self.assertIn(client["token_endpoint_auth_signing_alg"],
                      self.metadata["token_endpoint_auth_signing_alg_values_supported"])

    def test_pushed_request_and_callback(self):
        self.assertEqual(self.par["response_type"], "code")
        self.assertEqual(self.par["authorization_details"], self.pair)
        self.assertEqual(self.par["client_id"], CLIENT)
        self.assertGreater(self.reference["expires_in"], 0)
        self.assertEqual(self.redirect, {"client_id": CLIENT,
                                         "request_uri": self.reference["request_uri"]})
        self.assertEqual(self.callback["state"], self.par["state"])
        self.assertEqual(self.callback["iss"], self.metadata["issuer"])
        self.assertEqual(self.redemption["grant_type"], "authorization_code")
        self.assertEqual(self.redemption["code"], self.callback["code"])
        self.assertEqual(self.redemption["client_id"], CLIENT)
        self.assertEqual(self.redemption["redirect_uri"], self.par["redirect_uri"])
        self.assertNotIn("authorization_details", self.redemption)

    def test_client_auth_and_pkce(self):
        for request in (self.par, self.redemption):
            self.assertEqual(request["client_assertion_type"],
                             "urn:ietf:params:oauth:client-assertion-type:jwt-bearer")
        self.assertNotEqual(self.par["client_assertion"], self.redemption["client_assertion"])
        self.assertEqual(self.par["code_challenge_method"], "S256")
        verifier = self.redemption["code_verifier"]
        self.assertRegex(verifier, r"^[A-Za-z0-9._~-]{43,128}$")
        digest = hashlib.sha256(verifier.encode("ascii")).digest()
        challenge = base64.urlsafe_b64encode(digest).rstrip(b"=").decode("ascii")
        self.assertEqual(self.par["code_challenge"], challenge)

    def test_token_and_configuration_get(self):
        self.assertEqual(self.token["authorization_details"], self.par["authorization_details"])
        self.assertNotIn("refresh_token", self.token)
        self.assertEqual(self.token["token_type"], "DPoP")
        self.assertIs(type(self.token["expires_in"]), int)
        self.assertTrue(0 < self.token["expires_in"] <= 300)
        endpoint = urlsplit(self.metadata["tenant_configuration_endpoint"])
        self.assertFalse(endpoint.query or endpoint.fragment)
        request, = re.findall(r"~~~\n(GET .*?)\n~~~", DRAFT, re.S)
        self.assertEqual(request.splitlines(), [
            f"GET {endpoint.path} HTTP/1.1", f"Host: {endpoint.netloc}",
            "Authorization: DPoP " + self.token["access_token"],
            "DPoP: EXAMPLE_DPOP_PROOF", "Accept: application/json"])
        self.assertIn("HTTP/1.1 200 OK\nContent-Type: application/json\nCache-Control: no-store", DRAFT)

    def test_workload_assignment(self):
        self.assertEqual(self.workload["issuer"], BUILD)
        self.assertEqual(self.workload["issuer_tenancy"], "shared")
        self.assertEqual(self.workload["selector"], {"claim": "org_id", "value": "84729361"})
        self.assertEqual(self.wag[0]["authorization_server"], "https://as.payroll.example")
        self.assertNotEqual(self.wag[0]["authorization_server"], self.metadata["issuer"])

    def test_saml_continuity(self):
        conn = self.oidc[0]["connection"]
        self.assertEqual(conn, {"type": "saml2",
                                "sp_entity_id": self.saml[0]["sp_entity_id"],
                                "idp_entity_id": self.sign_in["idp_entity_id"],
                                "acs_url": "https://payroll.example/acs/P42"})
        self.assertTrue(self.saml[0]["sp_metadata_uri"].startswith("https://payroll.example/"))
        self.assertTrue(self.sign_in["idp_metadata_uri"].startswith(DIRECTORY + "/"))
        self.assertEqual(self.migration["issuer"], DIRECTORY)
        xml, = re.findall(r"~~~ xml\n(.*?)\n~~~", MIGRATION, re.S)
        entity = ElementTree.fromstring(xml)
        md = "{urn:oasis:names:tc:SAML:2.0:metadata}"
        self.assertEqual(entity.tag, md + "EntityDescriptor")
        self.assertEqual(entity.attrib["entityID"], self.sign_in["idp_entity_id"])
        mig = "{urn:ietf:params:xml:ns:saml-connection-migration}"
        provider, = entity.findall(md + "Extensions/" + mig + "OpenIDProvider")
        self.assertEqual(provider.attrib, {"issuer": DIRECTORY})


if __name__ == "__main__":
    unittest.main()
