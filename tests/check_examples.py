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
README = (ROOT / "README.md").read_text(encoding="utf-8")
CLIENT = "https://payroll.example/clients/P42"
DIRECTORY = "https://login.example"
BUILD = "https://build.example"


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
        (cls.wag, cls.workload, cls.saml, cls.sign_in,
         cls.oidc, cls.migration) = examples(DRAFT)
        (cls.metadata, cls.registration, cls.par, cls.reference, cls.redirect,
         cls.callback, cls.redemption, cls.token) = examples(README)

    def test_one_service_per_approval(self):
        for details, config, service, tenant, extra in [
            (self.wag, self.workload, "wag", "B9", {"issuer", "issuer_tenancy", "selector"}),
            (self.saml, self.sign_in, "saml_sign_in", "A17", {"idp_entity_id", "idp_metadata_uri"}),
            (self.oidc, self.migration, "oidc_sign_in", "A17", {"issuer", "idp_metadata_uri"}),
        ]:
            with self.subTest(service=service):
                self.assertIsInstance(details, list)
                self.assertEqual(len(details), 1)
                detail = details[0]
                self.assertEqual(detail["type"], "tenant_pairing")
                self.assertEqual(detail["service"], service)
                self.assertEqual(detail["tenant"], "P42")
                self.assertEqual(detail["publisher_tenant"], tenant)
                self.assertEqual(set(config), set(detail) | extra | {"client_id"})
                self.assertEqual(config["client_id"], CLIENT)
                self.assertEqual({name: config[name] for name in detail}, detail)

    def test_discovery(self):
        m = self.metadata
        self.assertEqual(m["issuer"], BUILD)
        self.assertIn("tenant_pairing", m["authorization_details_types_supported"])
        self.assertIs(m["authorization_response_iss_parameter_supported"], True)
        self.assertIn("private_key_jwt", m["token_endpoint_auth_methods_supported"])
        self.assertIn("S256", m["code_challenge_methods_supported"])
        self.assertTrue(m["token_endpoint_auth_signing_alg_values_supported"])
        for name in ("pushed_authorization_request_endpoint", "authorization_endpoint",
                     "token_endpoint", "tenant_pairing_endpoint", "jwks_uri"):
            self.assertTrue(m[name].startswith(BUILD + "/"), name)

    def test_registered_client(self):
        client = self.registration
        self.assertEqual(client["client_id"], self.par["client_id"])
        self.assertIn(self.par["redirect_uri"], client["redirect_uris"])
        self.assertIn(self.wag[0]["type"], client["authorization_details_types"])
        self.assertEqual(client["token_endpoint_auth_method"], "private_key_jwt")
        self.assertIn(client["token_endpoint_auth_method"],
                      self.metadata["token_endpoint_auth_methods_supported"])
        self.assertEqual(client["token_endpoint_auth_signing_alg"], "ES256")
        self.assertIn(client["token_endpoint_auth_signing_alg"],
                      self.metadata["token_endpoint_auth_signing_alg_values_supported"])

    def test_pushed_request_and_callback(self):
        self.assertEqual(self.par["response_type"], "code")
        self.assertEqual(self.par["authorization_details"], self.wag)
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
        self.assertEqual(self.token["token_type"], "Bearer")
        self.assertIs(type(self.token["expires_in"]), int)
        self.assertTrue(0 < self.token["expires_in"] <= 300)
        endpoint = urlsplit(self.metadata["tenant_pairing_endpoint"])
        self.assertFalse(endpoint.query or endpoint.fragment)
        request, = re.findall(r"~~~\n(GET .*?)\n~~~", DRAFT, re.S)
        self.assertEqual(request.splitlines(), [
            f"GET {endpoint.path} HTTP/1.1", f"Host: {endpoint.netloc}",
            "Authorization: Bearer " + self.token["access_token"], "Accept: application/json"])
        self.assertIn("HTTP/1.1 200 OK\nContent-Type: application/json\nCache-Control: no-store", DRAFT)

    def test_workload_assignment(self):
        self.assertEqual(self.workload["issuer"], BUILD)
        self.assertEqual(self.workload["issuer_tenancy"], "shared")
        self.assertEqual(self.workload["selector"], {"claim": "org", "value": "acme"})
        self.assertEqual(self.workload["authorization_server"], "https://as.payroll.example")
        self.assertNotEqual(self.workload["authorization_server"], self.metadata["issuer"])

    def test_saml_continuity(self):
        conn = self.oidc[0]["connection"]
        self.assertEqual(conn, {"type": "saml2",
                                "sp_entity_id": self.sign_in["sp_entity_id"],
                                "idp_entity_id": self.sign_in["idp_entity_id"],
                                "acs_url": "https://payroll.example/acs/P42"})
        self.assertTrue(self.sign_in["sp_metadata_uri"].startswith("https://payroll.example/"))
        self.assertTrue(self.sign_in["idp_metadata_uri"].startswith(DIRECTORY + "/"))
        self.assertEqual(self.migration["issuer"], DIRECTORY)
        self.assertEqual(self.migration["idp_metadata_uri"], self.sign_in["idp_metadata_uri"])
        xml, = re.findall(r"~~~ xml\n(.*?)\n~~~", DRAFT, re.S)
        entity = ElementTree.fromstring(xml)
        md = "{urn:oasis:names:tc:SAML:2.0:metadata}"
        self.assertEqual(entity.tag, md + "EntityDescriptor")
        self.assertEqual(entity.attrib["entityID"], self.sign_in["idp_entity_id"])
        pointer, = entity.findall(md + "AdditionalMetadataLocation")
        self.assertEqual(pointer.attrib, {"namespace": "https://datatracker.ietf.org/doc/html/rfc8414"})
        self.assertEqual(pointer.text.strip(), DIRECTORY + "/.well-known/oauth-authorization-server")


if __name__ == "__main__":
    unittest.main()
