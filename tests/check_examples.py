"""Check the draft examples and HTTP exchange. No network or clock required."""

import base64
import hashlib
import json
import re
import unittest
from pathlib import Path
from urllib.parse import parse_qsl, urlsplit

ROOT = Path(__file__).resolve().parents[1]
DRAFT = (ROOT / "draft-mcguinness-tenant-pairing.md").read_text(encoding="utf-8")
WORKLOAD = (ROOT / "draft-mcguinness-tenant-pairing-workload.md").read_text(encoding="utf-8")
README = (ROOT / "README.md").read_text(encoding="utf-8")
CLIENT = "https://payroll.example/clients/P42"
DIRECTORY = "https://login.example"
BUILD = "https://build.example"
PAIR_TYPE = "urn:ietf:params:oauth:tenant-pairing"


def unique(pairs):
    result = dict(pairs)
    if len(result) != len(pairs):
        raise ValueError("duplicate member")
    return result


def section(anchor):
    """Select a draft section by its stable Markdown identifier."""
    heading = re.search(r"^(#+) .+ \{#" + re.escape(anchor) + r"\}$", DRAFT, re.M)
    if not heading:
        raise ValueError(f"missing section {anchor}")
    following = DRAFT[heading.end():]
    return re.split(r"^#{1,%d} " % len(heading[1]), following, maxsplit=1, flags=re.M)[0]


OVERVIEW = section("overview")
SAML = section("saml")
OIDC = section("oidc")


def examples(text):
    return [json.loads(block, object_pairs_hook=unique)
            for block in re.findall(r"~~~ json\n(.*?)\n~~~", text, re.S)]


def form(encoded):
    return unique(parse_qsl(encoded, strict_parsing=True, keep_blank_values=True))


def message(block):
    # Unfold only the line breaks inserted for display in the appendix.
    head, _, body = block.partition("\n\n")
    start, *headers = head.replace("\n  ", "").splitlines()
    fields = unique([line.split(": ", 1) for line in headers])
    if start.startswith("POST "):
        body = body.replace("\n  ", "")
        if len(body.encode("ascii")) != int(fields["Content-Length"]):
            raise ValueError("incorrect form length")
        body = form(body)
    elif body:
        body = json.loads(body, object_pairs_hook=unique)
    return start, fields, body


class Examples(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.combined, cls.combined_result = examples(OVERVIEW)
        cls.pair, cls.acceptance = cls.combined[:1], cls.combined_result[0]
        cls.saml, cls.sign_in = examples(SAML)
        cls.oidc, cls.oidc_result = examples(OIDC)
        cls.wag, cls.workload, _ = examples(WORKLOAD)
        cls.metadata, cls.registration = examples(README)
        blocks = re.findall(r"~~~\n(.*?)\n~~~", DRAFT.split("--- back")[1], re.S)
        (cls.push, cls.created, cls.authorize, cls.found, cls.redeem,
         cls.issued, cls.read, cls.result, cls.error) = map(message, blocks)
        cls.par, cls.reference = cls.push[2], cls.created[2]
        cls.par["authorization_details"] = json.loads(
            cls.par["authorization_details"], object_pairs_hook=unique)
        cls.redirect = form(urlsplit(cls.authorize[0].split()[1]).query)
        cls.location = urlsplit(cls.found[1]["Location"])
        cls.callback = form(cls.location.query)
        cls.redemption, cls.token = cls.redeem[2], cls.issued[2]

    def test_http_exchange(self):
        for request, endpoint, method in [
            (self.push, "pushed_authorization_request_endpoint", "POST"),
            (self.authorize, "authorization_endpoint", "GET"),
            (self.redeem, "token_endpoint", "POST"),
            (self.read, "tenant_configuration_endpoint", "GET"),
        ]:
            uri = urlsplit(self.metadata[endpoint])
            verb, target, version = request[0].split()
            self.assertEqual((verb, urlsplit(target).path, version),
                             (method, uri.path, "HTTP/1.1"))
            self.assertEqual(request[1]["Host"], uri.netloc)
            if method == "POST":
                self.assertEqual(request[1]["Content-Type"], "application/x-www-form-urlencoded")
        self.assertEqual(self.found[0], "HTTP/1.1 302 Found")
        self.assertEqual(self.location._replace(query="").geturl(), self.par["redirect_uri"])
        for response, status in [(self.created, 201), (self.issued, 200),
                                 (self.result, 200), (self.error, 400)]:
            self.assertEqual(response[0].split()[:2], ["HTTP/1.1", str(status)])
            self.assertEqual(response[1]["Content-Type"], "application/json")
            self.assertEqual(response[1]["Cache-Control"], "no-store")
        self.assertEqual(self.error[2], {"error": "invalid_authorization_details"})
        self.assertEqual(len({r[1]["DPoP"] for r in (self.push, self.redeem, self.read)}), 3)
        self.assertEqual(self.result[2], self.combined_result)

    def test_pairing_detail_and_result(self):
        self.assertEqual(self.pair, [{"type": PAIR_TYPE, "tenant": "A17", "aud_tenant": "P42"}])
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
            (self.oidc, self.oidc_result, "oidc", "A17", set(), {"issuer"}),
        ]:
            with self.subTest(operation=operation):
                self.assertIsInstance(details, list)
                detail, = details
                self.assertEqual(detail["type"], PAIR_TYPE + ":" + operation)
                self.assertEqual(detail["aud_tenant"], "P42")
                self.assertEqual(detail["tenant"], tenant)
                self.assertEqual(set(detail), {"type", "tenant", "aud_tenant"} | request_keys)
                self.assertEqual(set(result), result_keys)

    def test_combined_first_operation(self):
        self.assertEqual(self.combined, self.pair + self.saml)
        self.assertEqual(self.combined_result, [self.acceptance, self.sign_in])

    def test_oauth_uri_registrations(self):
        for spec, details in [(DRAFT, self.pair + self.saml + self.oidc),
                              (WORKLOAD, self.wag)]:
            with self.subTest(types=details):
                proposed = re.findall(r"^\* URN: `([^`]+)`$", spec, re.M)
                self.assertCountEqual(proposed, [item["type"] for item in details])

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
        self.assertEqual(self.par["authorization_details"], self.combined)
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
        self.assertFalse(self.read[2])
        self.assertNotIn("?", self.read[0])
        self.assertEqual(self.read[1]["Authorization"], "DPoP " + self.token["access_token"])
        self.assertEqual(self.read[1]["Accept"], "application/json")

    def test_workload_assignment(self):
        self.assertEqual(self.workload["issuer"], BUILD)
        self.assertEqual(self.workload["issuer_tenancy"], "shared")
        self.assertEqual(self.workload["selector"], {"claim": "org_id", "value": "84729361"})
        self.assertEqual(self.wag[0]["authorization_server"], "https://as.payroll.example")
        self.assertNotEqual(self.wag[0]["authorization_server"], self.metadata["issuer"])

    def test_initial_sign_in(self):
        for details in (self.saml, self.oidc):
            for key in ("tenant", "aud_tenant"):
                self.assertEqual(details[0][key], self.acceptance[key])
        app, issuer = self.acceptance["application"], self.acceptance["issuer"]
        self.assertEqual(self.saml[0]["sp_entity_id"], app + "/sp/P42")
        self.assertEqual(self.saml[0]["sp_metadata_uri"], app + "/md/P42")
        self.assertEqual(self.sign_in["idp_entity_id"], issuer + "/saml/A17")
        self.assertEqual(self.sign_in["idp_metadata_uri"], issuer + "/md/A17")
        self.assertEqual(self.oidc_result["issuer"], issuer)
        callback = app + "/signin/callback"
        self.assertIn(callback, self.registration["redirect_uris"])
        self.assertNotEqual(callback, self.par["redirect_uri"])


if __name__ == "__main__":
    unittest.main()
