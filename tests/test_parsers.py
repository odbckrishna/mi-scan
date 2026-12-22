"""Parsers with line numbers (JSON, YAML, HCL, Bicep), file kinds and decoding, repository URLs and local folders."""

from __future__ import annotations

import re
from pathlib import Path

import pytest

from mi_scan.config import Settings
from mi_scan.hcl import bicep_resources, parse_hcl
from mi_scan.jsonpos import JDict, JList, ParseError, parse_json, parse_yaml, truthy
from mi_scan.repo_url import (WORKING_FOLDER, RepoUrlError, parse_local_folder, parse_repo_url, split_target,
                              valid_branch, validate_host)
from mi_scan.rules.base import CONFIGFILE, DOCKERFILE, JSON, NOTEBOOK, POWERSHELL, PYTHON, TERRAFORM, TEXT, YAML
from mi_scan.scanner import decode, kind_of, skip_reason

# ---------------------------------------------------------------------------------------------- JSON and YAML


def test_json_keeps_line_numbers():
    doc = parse_json('{\n  "a": 1,\n  "b": {\n    "c": [10,\n      20]\n  }\n}\n')
    assert isinstance(doc, JDict) and isinstance(doc["b"]["c"], JList)
    assert doc.line_of("a") == 2 and doc.line_of("b") == 3
    assert doc["b"].line_of("c") == 4
    assert doc["b"]["c"].line_of(1) == 5
    assert (doc.line, doc.end_line) == (1, 7)


def test_json_allows_comments_and_reads_keys_without_case():
    doc = parse_json('// exported\n{ /* factory */ "Name": "x", "Type": "y" }')
    assert doc["Name"] == "x"
    assert doc.get_ci("name") == "x" and doc.ci("TYPE") == ("Type", "y")


@pytest.mark.parametrize("bad", ['{"a": 1', '{"a" 1}', "[1, 2", '{"a": "unterminated}'])
def test_json_errors_are_parse_errors(bad):
    with pytest.raises(ParseError):
        parse_json(bad)


def test_yaml_documents_with_line_numbers():
    docs = parse_yaml("a: 1\nb:\n  c: 2\n  d:\n    - x\n    - y\n---\nother: true\n")
    assert len(docs) == 2
    first = docs[0]
    assert first.line_of("b") == 2 and first["b"].line_of("c") == 3
    assert first["b"]["d"].line_of(1) == 6
    assert truthy(docs[1]["other"])  # scalars stay text, as written


def test_yaml_errors_are_parse_errors():
    with pytest.raises(ParseError):
        parse_yaml("a: [1, 2\nb: 3\n")


# ---------------------------------------------------------------------------------------------- HCL and Bicep

HCL = '''# a comment
provider "azurerm" {
  features {}
  client_id = var.client_id // trailing comment
}

resource "azurerm_key_vault_secret" "sp" {
  name  = "etl-sp-secret"
  value = azuread_application_password.etl.value
  tags  = { env = "prod" }
  lifecycle {
    ignore_changes = [value]
  }
}

locals {
  script = <<-EOT
    echo "resource \\"not\\" \\"a block\\" {"
  EOT
}
'''


def test_hcl_blocks_attributes_and_lines():
    blocks = parse_hcl(HCL)
    assert [(b.type, b.labels) for b in blocks] == [
        ("provider", ["azurerm"]), ("resource", ["azurerm_key_vault_secret", "sp"]), ("locals", [])]
    provider, secret, local = blocks
    assert (provider.line, provider.end_line) == (2, 5)
    assert provider.attr("client_id").refs() == ["var.client_id"]
    assert secret.attr("name").string() == "etl-sp-secret"
    assert secret.attr("value").line == 9
    assert secret.attr("value").refs() == ["azuread_application_password.etl.value"]
    assert [b.type for b in secret.find("lifecycle")] == ["lifecycle"]
    assert local.attr("script") is not None  # the heredoc is one value, not a block


def test_bicep_resources():
    text = ("param clientSecret string\n\n"
            "resource ls 'Microsoft.DataFactory/factories/linkedservices@2018-06-01' = {\n"
            "  name: 'adf/ls_sql'\n"
            "  properties: {\n"
            "    type: 'AzureSqlDatabase'\n"
            "  }\n"
            "}\n")
    res, = bicep_resources(text)
    assert res.resource_type == "Microsoft.DataFactory/factories/linkedservices"
    assert (res.line, res.end_line) == (3, 8)


# ---------------------------------------------------------------------------------------------- file kinds

@pytest.mark.parametrize("path, kind", [
    ("src/app.py", PYTHON), ("nb/explore.ipynb", NOTEBOOK), ("deploy/run.ps1", POWERSHELL),
    ("pipelines/ci.yml", YAML), ("factory/ls.json", JSON), ("src/appsettings.Development.json", JSON),
    ("infra/main.tf", TERRAFORM), ("Dockerfile", DOCKERFILE), ("build/api.dockerfile", DOCKERFILE),
    (".env", CONFIGFILE), ("config/.env.prod", CONFIGFILE), ("conf/app.properties", CONFIGFILE),
    ("notes/unknown.xyz", TEXT),
])
def test_kind_of(path, kind):
    assert kind_of(path) == kind


@pytest.mark.parametrize("path, reason", [
    ("assets/logo.png", "binary file"), ("lib/tool.jar", "binary file"), ("web/package-lock.json", "generated / lock file"),
    ("uv.lock", "generated / lock file"), ("static/app.min.js", "generated / lock file"), ("src/app.py", None),
])
def test_skip_reason(path, reason):
    assert skip_reason(path) == reason


def test_decode():
    assert decode("é".encode("utf-8")) == "é"
    assert decode(b"\xef\xbb\xbfkey=value") == "key=value"  # BOM removed
    assert decode("key=value".encode("utf-16")) == "key=value"
    assert decode(b"PK\x03\x04\x00\x00binary") is None
    assert decode("café".encode("cp1252")) == "café"  # not UTF-8: read as Windows-1252


# ---------------------------------------------------------------------------------------------- repository URLs

@pytest.fixture
def azure_settings() -> Settings:
    return Settings(allow_private_hosts=True)  # no DNS look-ups in the tests


@pytest.mark.parametrize("url, org, project, repo, clone", [
    ("https://dev.azure.com/contoso/Data/_git/lakehouse", "contoso", "Data", "lakehouse",
     "https://dev.azure.com/contoso/Data/_git/lakehouse"),
    ("https://contoso@dev.azure.com/contoso/Data%20Platform/_git/lake%20house", "contoso", "Data Platform", "lake house",
     "https://dev.azure.com/contoso/Data%20Platform/_git/lake%20house"),
    ("https://dev.azure.com/contoso/_git/Data", "contoso", "Data", "Data", "https://dev.azure.com/contoso/Data/_git/Data"),
    ("https://contoso.visualstudio.com/DefaultCollection/Data/_git/adf.git", "contoso", "Data", "adf",
     "https://contoso.visualstudio.com/DefaultCollection/Data/_git/adf"),
    ("https://tfs.contoso.local/tfs/Main/Data/_git/adf", "Main", "Data", "adf", "https://tfs.contoso.local/tfs/Main/Data/_git/adf"),
])
def test_parse_azure_urls(url, org, project, repo, clone, azure_settings):
    ref = parse_repo_url(url, azure_settings, check_host=False)
    assert (ref.provider, ref.organization, ref.project, ref.repository, ref.clone_url) == ("azure", org, project, repo, clone)
    assert ref.web_url == clone


def test_branch_from_the_browser_url(azure_settings):
    ref = parse_repo_url("https://dev.azure.com/contoso/Data/_git/lakehouse?version=GBfeature%2Fmi&path=/x",
                         azure_settings, check_host=False)
    assert ref.branch_hint == "feature/mi"


def test_credentials_in_the_url_are_dropped(azure_settings):
    ref = parse_repo_url("https://user:pat123@dev.azure.com/contoso/Data/_git/lakehouse", azure_settings, check_host=False)
    assert ref.credentials_stripped and "pat123" not in ref.clone_url


@pytest.mark.parametrize("url, message", [
    ("", "Enter a repository URL"),
    ("http://dev.azure.com/contoso/Data/_git/x", "Only https://"),
    ("git@ssh.dev.azure.com:v3/contoso/Data/x", "Only https://"),
    ("https://dev.azure.com/contoso/Data/x", "Not an Azure Repos URL"),
    ("https://dev.azure.com/contoso/Data/_git/", "missing the repository name"),
    ("https://dev.azure.com/contoso/../Data/_git/x", "'.' or '..'"),
    ("https://dev.azure.com/contoso/Da\tta/_git/x", "control characters"),
])
def test_bad_urls(url, message, azure_settings):
    with pytest.raises(RepoUrlError, match=re.escape(message)):
        parse_repo_url(url, azure_settings, check_host=False)


def test_host_allow_list():
    s = Settings()
    with pytest.raises(RepoUrlError, match="not allowed"):
        validate_host("evil.example.com", s)
    with pytest.raises(RepoUrlError, match="private address"):
        validate_host("localhost", Settings(allowed_hosts=["localhost"]))
    validate_host("localhost", Settings(allowed_hosts=["localhost"], allow_private_hosts=True))
    validate_host("contoso.visualstudio.com", Settings(allow_private_hosts=True))  # *.visualstudio.com


@pytest.mark.parametrize("name, ok", [
    ("main", True), ("feature/mi-linked-services", True), ("release/2026.12", True), (WORKING_FOLDER, True),
    ("", False), ("-x", False), ("a..b", False), ("a b", False), ("x.lock", False), ("a//b", False), ("end/", False),
    ("a~b", False), ("a:b", False), ("@{x}", False),
])
def test_valid_branch(name, ok):
    assert valid_branch(name) is ok


def test_split_target(tmp_path):
    s = Settings()
    assert split_target("https://dev.azure.com/c/D/_git/r@develop", s) == ("https://dev.azure.com/c/D/_git/r", "develop")
    assert split_target("https://c@dev.azure.com/c/D/_git/r", s) == ("https://c@dev.azure.com/c/D/_git/r", None)
    assert split_target(f"{tmp_path}@main", s) == (str(tmp_path), "main")
    assert split_target(str(tmp_path), s) == (str(tmp_path), None)


# ---------------------------------------------------------------------------------------------- local folders

def test_local_folders_are_off_by_default(tmp_path):
    with pytest.raises(RepoUrlError, match="turned off"):
        parse_local_folder(str(tmp_path), Settings())


def test_local_folder_and_git_repository(tmp_path):
    s = Settings(allow_local=True)
    plain = tmp_path / "plain"
    plain.mkdir()
    repo = tmp_path / "repo"
    (repo / ".git").mkdir(parents=True)
    assert parse_local_folder(str(plain), s).provider == "folder"
    ref = parse_local_folder(f'"{repo}"', s)  # quotes from Windows Explorer's "Copy as path"
    assert ref.provider == "local" and ref.repository == "repo" and Path(ref.path) == repo.resolve()


@pytest.mark.parametrize("raw, message", [
    ("relative/folder", "full path"), ("\\\\server\\share\\repo", "UNC"), ("//server/share", "UNC"),
])
def test_local_folder_errors(raw, message):
    with pytest.raises(RepoUrlError, match=message):
        parse_local_folder(raw, Settings(allow_local=True))


def test_local_folder_outside_the_allowed_roots(tmp_path):
    inside, outside = tmp_path / "allowed" / "repo", tmp_path / "other"
    inside.mkdir(parents=True)
    outside.mkdir()
    s = Settings(allow_local=True, local_roots=[tmp_path / "allowed"])
    assert parse_local_folder(str(inside), s).path
    with pytest.raises(RepoUrlError, match="outside the folders"):
        parse_local_folder(str(outside), s)
    with pytest.raises(RepoUrlError, match="not found"):
        parse_local_folder(str(tmp_path / "allowed" / "missing"), s)
