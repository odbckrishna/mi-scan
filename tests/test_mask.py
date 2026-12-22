"""Secret masking: every secret value MI-Scan shows is reduced to abcd…[n chars]; identifiers and references stay."""

from __future__ import annotations

import pytest

from conftest import CID, SECRET, TID
from mi_scan.mask import ELLIPSIS, fingerprint, is_name_like, is_placeholder, is_reference, looks_secret, mask_text, redact


def test_redact_format():
    assert redact(SECRET) == f"{SECRET[:4]}{ELLIPSIS}[{len(SECRET)} chars]"
    assert redact("short12") == f"sh{ELLIPSIS}[7 chars]"  # 12 characters or fewer: only two are kept


def test_fingerprint_is_stable_and_one_way():
    assert fingerprint(SECRET) == fingerprint(SECRET)
    assert fingerprint(SECRET) != fingerprint(SECRET + "x")
    assert SECRET[:6] not in fingerprint(SECRET) and len(fingerprint(SECRET)) == 12


@pytest.mark.parametrize("line, secret", [
    (f"client_secret = '{SECRET}'", SECRET),  # Microsoft Entra client secret format, anywhere
    ("token: dapi0123456789abcdef0123456789abcdef", "dapi0123456789abcdef0123456789abcdef"),  # Databricks PAT
    ("Authorization: Bearer eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.abcdefghijklmnop",
     "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.abcdefghijklmnop"),  # JWT
    ("DefaultEndpointsProtocol=https;AccountName=raw;AccountKey=abcdEFGH1234ijklMNOP5678==;EndpointSuffix=core.windows.net",
     "abcdEFGH1234ijklMNOP5678=="),
    ("Server=tcp:srv;User Id=sa;Password=Winter2026;Encrypt=True", "Winter2026"),  # a word is still a password here
    ("https://admin:hunter2hunter@db.contoso.test/x", "hunter2hunter"),  # credentials in a URL
    ("az login --service-principal -u $ID -p Sup3rS3cretV4lue1x --tenant $T", "Sup3rS3cretV4lue1x"),
    ("Connect-AzAccount -ServicePrincipal -ClientSecret Xk29fLq8Zr4Tw1Nv", "Xk29fLq8Zr4Tw1Nv"),
    ('"servicePrincipalKey": "Xk29fLq8Zr4Tw1Nv7Hs"', "Xk29fLq8Zr4Tw1Nv7Hs"),
    ("SharedAccessSignature=sv=2022&sig=abcDEF123%2Bxyz%3D", "abcDEF123%2Bxyz%3D"),
])
def test_secrets_are_masked(line, secret):
    masked = mask_text(line)
    assert secret not in masked
    assert ELLIPSIS in masked


def test_private_key_block_is_masked():
    pem = "-----BEGIN RSA PRIVATE KEY-----\nMIIEowIBAAKCAQEA1234567890abcdef\n-----END RSA PRIVATE KEY-----"
    masked = mask_text(pem)
    assert "MIIEow" not in masked and "[masked]" in masked


@pytest.mark.parametrize("line", [
    f"client_id={CID} tenant={TID}",  # identifiers are shown in full
    "Server=tcp:srv;Password=$(sqlPassword);",  # pipeline variable
    "Server=tcp:srv;Password={0};",  # format placeholder
    "Server=tcp:srv;Password=%SQL_PWD%;",  # environment variable
    "Server=tcp:srv;Password=password;",  # placeholder word
    "https://user:${PASS}@host/x",
    "git clone https://build:$(System.AccessToken)@dev.azure.com/org/p/_git/r",
    "conn = connect(host=h, password=db_password)",  # a variable name, not a value
    "conn = connect(host=h, password=settings.DbPassword)",
    'password = dbutils.secrets.get("kv", "sp-client-secret")',  # reads the secret, does not hold it
    "client_secret = os.environ['AZURE_CLIENT_SECRET']",
    "mkdir -p supersecretvalue1",  # -p is masked on sign-in commands only
    "secret_name: storage-sp-secret",
])
def test_references_and_identifiers_are_kept(line):
    assert mask_text(line) == line


def test_masking_is_idempotent():
    line = f"Password=Winter2026; client_secret='{SECRET}' https://a:hunter2hunter@h/x"
    once = mask_text(line)
    assert mask_text(once) == once


def test_known_values_are_masked_first():
    masked = mask_text("value is plainword123 here", known={"plainword123"})
    assert "plainword123" not in masked and f"pl{ELLIPSIS}[12 chars]" in masked


def test_classifiers():
    assert is_reference("$(spSecret)") and is_reference("${{ secrets.X }}") and is_reference("var.client_secret")
    assert is_reference("@Microsoft.KeyVault(SecretUri=https://kv.vault.azure.net/secrets/x)")
    assert not is_reference("Xk29fLq8Zr4Tw1Nv7Hs")
    assert is_placeholder("<your-client-secret>") and is_placeholder("changeme") and is_placeholder("xxxx")
    assert is_name_like("storage-sp-secret") and is_name_like("/certs/sp.pfx")
    assert looks_secret("Xk29fLq8Zr4Tw1Nv") and looks_secret(SECRET)
    assert not looks_secret("storage-sp-secret") and not looks_secret("short") and not looks_secret("aaaaaaaaaaaa")
