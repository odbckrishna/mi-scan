"""Detection rules: a positive example for every rule (with the status it must give), negative examples that must
stay quiet, and how findings are merged, categorised and marked partially migrated.

Adding a rule? Add its example to CASES (test_every_rule_has_an_example fails until you do)."""

from __future__ import annotations

import json
import re

import pytest

from conftest import CID, SECRET, TID, rule_ids, text
from mi_scan.model import (ADF, APPCODE, CATEGORIES, CICD, CONFIG, DATABRICKS, EFFORTS, INFRA, MIGRATED, NEEDS, NONE,
                           OTHER, PARTIAL)
from mi_scan.rules import RULES
from mi_scan.rules.base import AUTO, WELL_KNOWN_IDS
from mi_scan.scanner import scan_text

N, P, M = NEEDS, PARTIAL, MIGRATED

# (rule ID, path in the repository, file content, status of the change point)
CASES = [
    # ------------------------------------------------------------------------------------------------ Databricks
    ("DBX-001", "notebooks/ingest.py", f"""
        acct = "rawstore"
        spark.conf.set("fs.azure.account.auth.type.rawstore.dfs.core.windows.net", "OAuth")
        spark.conf.set("fs.azure.account.oauth.provider.type.rawstore.dfs.core.windows.net",
                       "org.apache.hadoop.fs.azurebfs.oauth2.ClientCredsTokenProvider")
        spark.conf.set("fs.azure.account.oauth2.client.id.rawstore.dfs.core.windows.net", "{CID}")
        spark.conf.set("fs.azure.account.oauth2.client.secret.rawstore.dfs.core.windows.net",
                       dbutils.secrets.get(scope="kv", key="sp-client-secret"))
        spark.conf.set("fs.azure.account.oauth2.client.endpoint.rawstore.dfs.core.windows.net",
                       "https://login.microsoftonline.com/{TID}/oauth2/token")
        """, N),
    ("DBX-002", "mounts/mount_raw.py", """
        configs = {"fs.azure.account.auth.type": "OAuth",
                   "fs.azure.account.oauth.provider.type": "org.apache.hadoop.fs.azurebfs.oauth2.ClientCredsTokenProvider",
                   "fs.azure.account.oauth2.client.id": client_id,
                   "fs.azure.account.oauth2.client.secret": dbutils.secrets.get(scope="kv", key="sp-client-secret")}
        dbutils.fs.mount(source="abfss://raw@rawstore.dfs.core.windows.net/", mount_point="/mnt/raw", extra_configs=configs)
        """, N),
    ("DBX-003", "notebooks/export.py", """
        password = dbutils.secrets.get(scope="kv-scope", key="sp-client-secret")
        """, N),
    ("DBX-004", "jobs/nightly.json", f"""
        {{
          "name": "nightly",
          "run_as": {{"service_principal_name": "{CID}"}},
          "tasks": [{{"task_key": "ingest", "notebook_task": {{"notebook_path": "/Repos/data/ingest"}}}}]
        }}
        """, N),
    ("DBX-005", "src/jobs/client.py", """
        w = WorkspaceClient(host=host, azure_client_id=cid, azure_client_secret=secret, azure_tenant_id=tid)
        """, N),
    ("DBX-006", "notebooks/to_synapse.py", """
        df.write.format("com.databricks.spark.sqldw").option("enableServicePrincipalAuth", "true").save()
        """, N),
    ("DBX-007", "terraform/uc.tf", f"""
        resource "databricks_storage_credential" "ext" {{
          name = "sp-credential"
          azure_service_principal {{
            directory_id   = "{TID}"
            application_id = "{CID}"
            client_secret  = var.uc_sp_secret
          }}
        }}
        """, N),
    ("DBX-008", "terraform/secrets.tf", """
        resource "databricks_secret" "sp" {
          key          = "sp-client-secret"
          string_value = azuread_application_password.etl.value
          scope        = databricks_secret_scope.kv.id
        }
        """, N),
    ("DBX-009", "terraform/workspace.tf", f"""
        resource "databricks_service_principal" "etl" {{
          application_id = "{CID}"
          display_name   = "etl-sp"
        }}
        """, N),
    ("DBX-M01", "terraform/uc_mi.tf", """
        resource "databricks_storage_credential" "ext" {
          name = "mi-credential"
          azure_managed_identity {
            access_connector_id = azurerm_databricks_access_connector.this.id
          }
        }
        """, M),
    ("DBX-M02", "src/jobs/client_mi.py", """
        cfg = Config(host=host, auth_type="azure-msi", azure_client_id=uami_client_id)
        """, M),
    ("DBX-M03", "notebooks/score.py", """
        provider = dbutils.credentials.getServiceCredentialsProvider("svc-cred")
        """, M),
    ("DBX-M04", "notebooks/read_msi.py", """
        spark.conf.set("fs.azure.account.oauth.provider.type.acct.dfs.core.windows.net",
                       "org.apache.hadoop.fs.azurebfs.oauth2.MsiTokenProvider")
        """, M),
    # ------------------------------------------------------------------------------------------------ Data Factory
    ("ADF-001", "linkedService/ls_sql.json", f"""
        {{
          "name": "ls_sql",
          "properties": {{
            "type": "AzureSqlDatabase",
            "typeProperties": {{
              "connectionString": "Data Source=tcp:srv.database.windows.net,1433;Initial Catalog=dw",
              "servicePrincipalId": "{CID}",
              "servicePrincipalKey": {{"type": "SecureString", "value": "**********"}},
              "tenant": "{TID}"
            }}
          }}
        }}
        """, N),
    ("ADF-002", "linkedService/ls_adls.json", f"""
        {{
          "name": "ls_adls",
          "properties": {{
            "type": "AzureBlobFS",
            "typeProperties": {{
              "url": "https://rawstore.dfs.core.windows.net/",
              "servicePrincipalId": "{CID}",
              "servicePrincipalKey": {{"type": "AzureKeyVaultSecret",
                                      "store": {{"referenceName": "ls_kv", "type": "LinkedServiceReference"}},
                                      "secretName": "adls-sp-secret"}},
              "tenant": "{TID}"
            }}
          }}
        }}
        """, N),
    ("ADF-003", "linkedService/ls_adls_cert.json", f"""
        {{
          "name": "ls_adls_cert",
          "properties": {{
            "type": "AzureBlobFS",
            "typeProperties": {{
              "url": "https://rawstore.dfs.core.windows.net/",
              "servicePrincipalId": "{CID}",
              "servicePrincipalCredentialType": "ServicePrincipalCert",
              "servicePrincipalEmbeddedCert": {{"type": "SecureString", "value": "**********"}},
              "tenant": "{TID}"
            }}
          }}
        }}
        """, N),
    ("ADF-004", "linkedService/ls_dbx.json", """
        {
          "name": "ls_dbx",
          "properties": {
            "type": "AzureDatabricks",
            "typeProperties": {
              "domain": "https://adb-1234.5.azuredatabricks.net",
              "accessToken": {"type": "SecureString", "value": "**********"},
              "existingClusterId": "0101-123456-abcd"
            }
          }
        }
        """, N),
    ("ADF-005", "pipeline/pl_call_api.json", f"""
        {{
          "name": "pl_call_api",
          "properties": {{
            "activities": [{{
              "name": "CallApi", "type": "WebActivity",
              "typeProperties": {{
                "url": "https://api.contoso.test/run", "method": "POST",
                "authentication": {{"type": "ServicePrincipal", "username": "{CID}", "tenant": "{TID}",
                                    "password": {{"type": "AzureKeyVaultSecret",
                                                 "store": {{"referenceName": "ls_kv", "type": "LinkedServiceReference"}},
                                                 "secretName": "api-sp-secret"}},
                                    "resource": "api://contoso"}}
              }}
            }}]
          }}
        }}
        """, N),
    ("ADF-006", "linkedService/ls_sharepoint.json", f"""
        {{
          "name": "ls_sharepoint",
          "properties": {{
            "type": "SharePointOnlineList",
            "typeProperties": {{
              "siteUrl": "https://contoso.sharepoint.com/sites/finance",
              "tenantId": "{TID}",
              "servicePrincipalId": "{CID}",
              "servicePrincipalKey": {{"type": "SecureString", "value": "**********"}}
            }}
          }}
        }}
        """, N),
    ("ADF-007", "deploy/ARMTemplateParametersForFactory.json", f"""
        {{
          "$schema": "https://schema.management.azure.com/schemas/2015-01-01/deploymentParameters.json#",
          "contentVersion": "1.0.0.0",
          "parameters": {{
            "factoryName": {{"value": "adf-prod"}},
            "ls_adls_properties_typeProperties_servicePrincipalId": {{"value": "{CID}"}},
            "ls_adls_servicePrincipalKey": {{"value": ""}}
          }}
        }}
        """, N),
    ("ADF-008", "linkedService/ls_adls_mixed.json", f"""
        {{
          "name": "ls_adls_mixed",
          "properties": {{
            "type": "AzureBlobFS",
            "typeProperties": {{
              "url": "https://rawstore.dfs.core.windows.net/",
              "credential": {{"referenceName": "uami-adf", "type": "CredentialReference"}},
              "servicePrincipalId": "{CID}"
            }}
          }}
        }}
        """, P),
    ("ADF-009", "credential/cred_sp.json", f"""
        {{
          "name": "cred_sp",
          "properties": {{
            "type": "ServicePrincipal",
            "typeProperties": {{
              "servicePrincipalId": "{CID}",
              "tenant": "{TID}",
              "servicePrincipalKey": {{"type": "AzureKeyVaultSecret",
                                      "store": {{"referenceName": "ls_kv", "type": "LinkedServiceReference"}},
                                      "secretName": "cred-sp-secret"}}
            }}
          }}
        }}
        """, N),
    ("ADF-M01", "linkedService/ls_sql_mi.json", """
        {
          "name": "ls_sql_mi",
          "properties": {
            "type": "AzureSqlDatabase",
            "typeProperties": {
              "server": "srv.database.windows.net", "database": "dw",
              "authenticationType": "SystemAssignedManagedIdentity"
            }
          }
        }
        """, M),
    ("ADF-M02", "pipeline/pl_call_api_mi.json", """
        {
          "name": "pl_call_api_mi",
          "properties": {
            "activities": [{
              "name": "CallApi", "type": "WebActivity",
              "typeProperties": {
                "url": "https://api.contoso.test/run", "method": "POST",
                "authentication": {"type": "MSI", "resource": "api://contoso"}
              }
            }]
          }
        }
        """, M),
    ("ADF-M03", "linkedService/ls_dbx_mi.json", """
        {
          "name": "ls_dbx_mi",
          "properties": {
            "type": "AzureDatabricks",
            "typeProperties": {
              "domain": "https://adb-1234.5.azuredatabricks.net",
              "authentication": "MSI",
              "workspaceResourceId": "/subscriptions/x/resourceGroups/rg/providers/Microsoft.Databricks/workspaces/dbw",
              "existingClusterId": "0101-123456-abcd"
            }
          }
        }
        """, M),
    # ------------------------------------------------------------------------------------------------ CI/CD
    ("CICD-001", "pipelines/deploy.yml", """
        trigger: [main]
        pool: {vmImage: ubuntu-latest}
        steps:
          - task: AzureCLI@2
            inputs:
              azureSubscription: sc-prod
              scriptType: bash
              scriptLocation: inlineScript
              inlineScript: az group list
        """, N),
    ("CICD-002", "scripts/deploy.ps1", """
        $secret = $env:servicePrincipalKey
        """, N),
    ("CICD-003", "scripts/login.sh", """
        az login --service-principal -u "$CLIENT_ID" -p "$CLIENT_SECRET" --tenant "$TENANT_ID"
        """, N),
    ("CICD-004", "scripts/login.ps1", """
        Connect-AzAccount -ServicePrincipal -Credential $cred -Tenant $tenantId
        """, N),
    ("CICD-005", "scripts/tf.sh", """
        export ARM_CLIENT_SECRET="$SP_SECRET"
        terraform apply -auto-approve
        """, N),
    ("CICD-006", ".github/workflows/deploy.yml", """
        name: deploy
        on: {push: {branches: [main]}}
        jobs:
          deploy:
            runs-on: ubuntu-latest
            steps:
              - uses: azure/login@v2
                with:
                  creds: ${{ secrets.AZURE_CREDENTIALS }}
        """, N),
    ("CICD-007", "pipelines/build.yml", """
        trigger: [main]
        pool: {vmImage: ubuntu-latest}
        steps:
          - script: ./run.sh
            env:
              TOKEN: $(sp-client-secret)
        """, N),
    ("CICD-M01", "scripts/login_mi.sh", """
        az login --identity --username "$UAMI_CLIENT_ID"
        """, M),
    ("CICD-M02", "scripts/login_oidc.sh", """
        az login --service-principal -u "$CLIENT_ID" --tenant "$TENANT_ID" --federated-token "$idToken"
        """, M),
    ("CICD-M03", "scripts/tf_oidc.sh", """
        export ARM_USE_OIDC=true
        terraform apply -auto-approve
        """, M),
    ("CICD-M04", ".github/workflows/deploy_oidc.yml", f"""
        name: deploy
        on: {{push: {{branches: [main]}}}}
        permissions:
          id-token: write
          contents: read
        jobs:
          deploy:
            runs-on: ubuntu-latest
            steps:
              - uses: azure/login@v2
                with:
                  client-id: {CID}
                  tenant-id: {TID}
                  subscription-id: ${{{{ vars.SUBSCRIPTION_ID }}}}
        """, M),
    # ------------------------------------------------------------------------------------------------ Infrastructure
    ("IAC-001", "infra/providers.tf", f"""
        provider "azurerm" {{
          features {{}}
          client_id     = "{CID}"
          client_secret = var.client_secret
          tenant_id     = "{TID}"
        }}
        """, N),
    ("IAC-002", "infra/app_secret.tf", """
        resource "azuread_application_password" "etl" {
          application_id = azuread_application.etl.id
        }
        """, N),
    ("IAC-003", "infra/app.tf", """
        resource "azuread_application" "etl" {
          display_name = "etl-app"
        }
        """, N),
    ("IAC-004", "infra/roles.tf", """
        resource "azurerm_role_assignment" "etl" {
          scope                = azurerm_storage_account.raw.id
          role_definition_name = "Storage Blob Data Contributor"
          principal_id         = azuread_service_principal.etl.object_id
        }
        """, N),
    ("IAC-005", "infra/kv.tf", """
        resource "azurerm_key_vault_secret" "sp" {
          name         = "etl-sp-secret"
          value        = azuread_application_password.etl.value
          key_vault_id = azurerm_key_vault.main.id
        }
        """, N),
    ("IAC-006", "infra/aks.tf", """
        resource "azurerm_kubernetes_cluster" "main" {
          name = "aks-main"
          service_principal {
            client_id     = var.aks_client_id
            client_secret = var.aks_client_secret
          }
        }
        """, N),
    ("IAC-007", "infra/variables.tf", """
        variable "client_secret" {
          type      = string
          sensitive = true
        }
        """, N),
    ("IAC-008", "scripts/bootstrap.sh", """
        az ad sp create-for-rbac --name etl-sp --role Contributor --scopes "/subscriptions/$SUB"
        """, N),
    ("IAC-M01", "infra/providers_oidc.tf", """
        provider "azurerm" {
          features {}
          use_oidc = true
        }
        """, M),
    ("IAC-M02", "infra/federated.tf", """
        resource "azuread_application_federated_identity_credential" "gh" {
          application_id = azuread_application.etl.id
          display_name   = "github-main"
          audiences      = ["api://AzureADTokenExchange"]
          issuer         = "https://token.actions.githubusercontent.com"
          subject        = "repo:contoso/app:ref:refs/heads/main"
        }
        """, M),
    ("IAC-M04", "scripts/identity.sh", """
        az identity create --name uami-etl --resource-group rg-data
        """, M),
    # ------------------------------------------------------------------------------------------------ Application code
    ("APP-001", "src/app/storage.py", """
        def client():
            cred = ClientSecretCredential(tenant_id, client_id, client_secret)
            return BlobServiceClient(account_url, credential=cred)
        """, N),
    ("APP-002", "src/app/cert.py", """
        cred = CertificateCredential(tenant_id, client_id, certificate_path="sp.pem")
        """, N),
    ("APP-003", "src/app/token.py", """
        app = msal.ConfidentialClientApplication(client_id, authority=authority, client_credential=client_secret)
        """, N),
    ("APP-004", "src/app/env.py", """
        secret = os.environ["AZURE_CLIENT_SECRET"]
        """, N),
    ("APP-005", "src/Orders/Db.cs", """
        var cs = "Server=tcp:srv.database.windows.net;Database=orders;Authentication=Active Directory Service Principal;User Id=" + clientId + ";Password=" + secret;
        """, N),
    ("APP-006", "src/app/oauth.py", """
        data = {"grant_type": "client_credentials", "client_id": client_id, "client_secret": client_secret}
        """, N),
    ("APP-007", "src/app/legacy.py", """
        credentials = ServicePrincipalCredentials(client_id=client_id, secret=secret, tenant=tenant_id)
        """, N),
    ("APP-008", "src/app/adal_auth.py", """
        token = context.acquire_token_with_client_credentials(resource, client_id, client_secret)
        """, N),
    ("APP-009", "src/app/envcred.py", """
        cred = EnvironmentCredential()
        """, N),
    ("APP-010", "src/app/kusto.py", """
        kcsb = KustoConnectionStringBuilder.with_aad_application_key_authentication(cluster, client_id, app_key, tenant_id)
        """, N),
    ("APP-M01", "src/app/mi.py", """
        cred = ManagedIdentityCredential(client_id=uami_client_id)
        """, M),
    ("APP-M02", "src/app/dac.py", """
        cred = DefaultAzureCredential()
        """, M),
    ("APP-M03", "src/Orders/DbMi.cs", """
        var cs = "Server=tcp:srv.database.windows.net;Database=orders;Authentication=Active Directory Managed Identity";
        """, M),
    ("APP-M04", "src/app/workload.py", """
        cred = WorkloadIdentityCredential()
        """, M),
    # ------------------------------------------------------------------------------------------------ Configuration
    ("CFG-001", "src/Orders/appsettings.json", f"""
        {{
          "AzureAd": {{
            "TenantId": "{TID}",
            "ClientId": "{CID}",
            "ClientSecret": "#{{OrdersApiClientSecret}}#"
          }}
        }}
        """, N),
    ("CFG-002", "config/app.properties", f"""
        servicePrincipalId={CID}
        tenantId={TID}
        """, N),
    ("CFG-003", "src/main/resources/application.properties", f"""
        azure.client-id={CID}
        azure.client-certificate-path=/certs/sp.pfx
        azure.tenant-id={TID}
        """, N),
    ("CFG-004", "config/app.env", """
        STORAGE_AUTH=@Microsoft.KeyVault(SecretUri=https://kv-prod.vault.azure.net/secrets/sp-client-secret/)
        """, N),
    ("CFG-M01", "src/Func/local.settings.json", """
        {
          "IsEncrypted": false,
          "Values": {
            "AzureWebJobsStorage__accountName": "funcstore",
            "AzureWebJobsStorage__credential": "managedidentity"
          }
        }
        """, M),
    # ------------------------------------------------------------------------------------------------ any file
    ("OTH-002", "docs/notes.txt", f"""
        Temporary secret for the test tenant: {SECRET}
        """, N),
]

# Files that must give no change point at all.
QUIET = [
    ("commented-out code", "src/a.py", "# cred = ClientSecretCredential(t, c, s)\n"),
    ("import line", "src/b.py", "from azure.identity import ClientSecretCredential, DefaultAzureCredential\n"),
    ("C# using line", "src/B.cs", "using Azure.Identity; // ClientSecretCredential is not used here\n"),
    ("secret scope key that is not a service principal secret", "notebooks/c.py",
     'name = dbutils.secrets.get(scope="kv", key="storage-account-name")\n'),
    ("account-key mount (not a service principal)", "mounts/f.py",
     'dbutils.fs.mount(source="wasbs://c@acct.blob.core.windows.net", mount_point="/mnt/c", '
     'extra_configs={"fs.azure.account.key.acct.blob.core.windows.net": dbutils.secrets.get("kv", "acct-key")})\n'),
    ("OIDC flag turned off", "scripts/d.sh", "export ARM_USE_OIDC=false\n"),
    ("markdown cell of a Databricks notebook", "notebooks/g.py",
     "# Databricks notebook source\n# MAGIC %md\n# MAGIC Do not use ClientSecretCredential here\n\n"
     "# COMMAND ----------\n\nx = 1\n"),
    ("client ID setting without a secret or a service principal name", "config/app.properties", f"clientId={CID}\n"),
    ("plain YAML configuration", "config/app.yml", "logging:\n  level: info\nstorage:\n  account: rawstore\n"),
    ("binary-looking but empty text", "data/empty.txt", ""),
]


def _case_id(case) -> str:
    return case[0]


@pytest.mark.parametrize("rule_id, path, content, status", CASES, ids=[c[0] for c in CASES])
def test_rule_finds_its_example(rule_id, path, content, status):
    result = scan_text(path, text(content))
    hits = [f for f in result.findings if rule_id in rule_ids(f)]
    assert hits, f"{rule_id} did not fire on {path}; found {[f.rule_id for f in result.findings]}"
    f = hits[0]
    assert f.status == status
    assert f.path == path
    assert 1 <= f.line <= f.end_line <= len(text(content).splitlines())
    assert f.recommendation and f.auth and f.code
    assert f.category in CATEGORIES


def test_every_rule_has_an_example():
    missing = sorted(set(RULES) - {c[0] for c in CASES})
    assert not missing, f"Add an example to CASES for: {', '.join(missing)}"


@pytest.mark.parametrize("why, path, content", QUIET, ids=[q[0] for q in QUIET])
def test_quiet_files(why, path, content):
    assert scan_text(path, content).findings == []


# ---------------------------------------------------------------------------------------------- the rule registry

def test_rule_registry_is_consistent():
    for rid, r in RULES.items():
        assert re.fullmatch(r"(?:DBX|ADF|CICD|IAC|APP|CFG|OTH)-(?:\d{3}|M\d{2})", rid), rid
        assert r.id == rid
        assert r.title and r.auth and r.recommendation, rid
        assert r.category == AUTO or r.category in CATEGORIES, rid
        if "-M" in rid:
            assert r.status == MIGRATED and r.effort == NONE, rid
        else:
            assert r.status in (NEEDS, PARTIAL) and r.effort in EFFORTS, rid
        if r.detector == "line":
            assert r.pattern is not None and r.kinds, rid
        else:
            assert r.pattern is None, rid


def test_rule_ids_in_cases_are_unique_per_rule():
    seen = [c[0] for c in CASES]
    assert len(seen) == len(set(seen))


# ---------------------------------------------------------------------------------------------- merging and details

def test_spark_oauth_settings_are_one_change_point():
    content = text(CASES[0][2])
    findings = scan_text("notebooks/ingest.py", content).findings
    assert len(findings) == 1
    f = findings[0]
    assert set(rule_ids(f)) == {"DBX-001", "DBX-003"}
    assert (f.line, f.end_line) == (2, 8)
    assert f.client_ids == [CID]
    assert f.tenant_ids == [TID]
    assert "secret scope 'kv', key 'sp-client-secret'" in f.secret_refs
    assert any("rawstore" in x for x in f.follow_ups), f.follow_ups
    assert any("Delete key 'sp-client-secret'" in x for x in f.follow_ups)
    assert f.category == DATABRICKS


def test_spark_settings_wrapped_over_two_lines_keep_their_ids():
    content = text(f"""
        spark.conf.set(
            "fs.azure.account.oauth2.client.id.rawstore.dfs.core.windows.net", "{CID}"
        )
        spark.conf.set("fs.azure.account.oauth2.client.id.rawstore.dfs.core.windows.net",
                       "{CID}")
        """)
    findings = scan_text("notebooks/wrapped.py", content).findings
    assert findings and all(f.client_ids == [CID] for f in findings)


def test_same_line_findings_merge_and_keep_every_rule_id():
    f, = scan_text("src/jobs/client.py", text(CASES[4][2])).findings
    assert rule_ids(f) == ["DBX-005", "APP-004"]


def test_managed_identity_in_the_same_file_makes_it_partially_migrated():
    findings = scan_text("src/h.py", "cred = ManagedIdentityCredential()\nold = ClientSecretCredential(t, c, s)\n").findings
    by_rule = {f.rule_id: f for f in findings}
    assert by_rule["APP-M01"].status == MIGRATED
    assert by_rule["APP-001"].status == PARTIAL
    assert any("already uses a managed identity (line 1" in n for n in by_rule["APP-001"].notes)


def test_oidc_flag_next_to_a_client_secret_is_partially_migrated():
    findings = scan_text("scripts/i.sh", "export ARM_USE_OIDC=true\nexport ARM_CLIENT_SECRET=$S\n").findings
    assert [(f.rule_id, f.status) for f in findings] == [("CICD-M03", MIGRATED), ("CICD-005", PARTIAL)]


def test_rules_without_dual_path_stay_needs_change():
    # IAC-008 (creating a secret) is real work even if the same script already creates a managed identity.
    content = "az identity create -n uami -g rg\naz ad sp create-for-rbac --name legacy-sp\n"
    statuses = {f.rule_id: f.status for f in scan_text("scripts/setup.sh", content).findings}
    assert statuses == {"IAC-M04": MIGRATED, "IAC-008": NEEDS}


def test_role_hint_for_the_sdk_client_in_the_file():
    f, = scan_text("src/app/storage.py", text(CASES[[c[0] for c in CASES].index("APP-001")][2])).findings
    assert "Storage Blob Data Contributor" in f.follow_ups[0]


def test_component_is_the_enclosing_function():
    f, = scan_text("src/app/storage.py", "def client():\n    return ClientSecretCredential(t, c, s)\n").findings
    assert f.component == "src/app/storage.py: client"


def test_az_login_certificate_is_recorded_as_a_certificate():
    f, = scan_text("scripts/login.sh", 'az login --service-principal -u "$ID" --certificate sp.pem --tenant "$T"\n').findings
    assert f.rule_id == "CICD-003" and f.credential == "certificate" and "certificate" in f.auth


def test_well_known_microsoft_app_ids_are_not_client_ids():
    databricks_app = next(k for k, v in WELL_KNOWN_IDS.items() if v == "Azure Databricks")
    f, = scan_text("src/w.py", f"cred = ClientSecretCredential(t, client_id='{databricks_app}', s)\n").findings
    assert f.client_ids == []


def test_placeholder_guids_are_not_client_ids():
    content = 'spark.conf.set("fs.azure.account.oauth2.client.id.acct.dfs.core.windows.net", "00000000-0000-0000-0000-000000000000")\n'
    f, = scan_text("notebooks/x.py", content).findings
    assert f.client_ids == []


# ---------------------------------------------------------------------------------------------- secrets in findings

def test_secret_written_in_config_is_masked_and_flagged():
    content = json.dumps({"AzureAd": {"TenantId": TID, "ClientId": CID, "ClientSecret": SECRET}}, indent=2)
    f, = scan_text("src/Orders/appsettings.json", content).findings
    assert set(rule_ids(f)) == {"CFG-001", "OTH-002"}
    assert SECRET not in json.dumps(f.to_dict())
    assert SECRET[:4] + "…[" in f.code
    assert any("rotate the secret" in n for n in f.notes)
    assert f.client_ids == [CID] and f.tenant_ids == [TID]


def test_secret_in_code_is_masked_everywhere():
    content = f's = "{SECRET}"\ncred = ClientSecretCredential("{TID}", "{CID}", s)\n'
    findings = scan_text("src/k.py", content).findings
    assert {f.rule_id for f in findings} == {"OTH-002", "APP-001"}
    assert SECRET not in json.dumps([f.to_dict() for f in findings])
    assert CID in findings[1].code  # identifiers are shown in full


def test_placeholder_secret_is_not_reported_as_written():
    content = 'client_secret = "<your-client-secret>"\ncred = ClientSecretCredential(t, c, client_secret)\n'
    f, = scan_text("src/x.py", content).findings
    assert not any("rotate" in n for n in f.notes)


# ---------------------------------------------------------------------------------------------- categories

@pytest.mark.parametrize("path, content, category", [
    ("src/app.py", "cred = ClientSecretCredential(t, c, s)\n", APPCODE),
    ("src/etl.py", "df = spark.read.table('x')\ncred = ClientSecretCredential(t, c, s)\n", DATABRICKS),
    ("lib/etl.py", "# Databricks notebook source\ncred = ClientSecretCredential(t, c, s)\n", DATABRICKS),
    ("scripts/login.ps1", "Connect-AzAccount -ServicePrincipal -Credential $c -Tenant $t\n", CICD),
    ("docs/howto.md", "Run `az login --service-principal -u $ID -p $SECRET --tenant $T` first.\n", OTHER),
    ("infra/vars.tf", 'variable "client_secret" {\n  sensitive = true\n}\n', INFRA),
    ("config/app.env", "AZURE_CLIENT_ID=x\nAZURE_CLIENT_SECRET=$(secret)\n", CONFIG),
    ("linkedService/ls.json", text(CASES[[c[0] for c in CASES].index("ADF-001")][2]), ADF),
])
def test_category_comes_from_the_file(path, content, category):
    findings = scan_text(path, content).findings
    assert findings and {f.category for f in findings} == {category}


def test_databricks_job_in_terraform_is_databricks():
    content = text(f"""
        resource "databricks_job" "nightly" {{
          name = "nightly"
          run_as {{
            service_principal_name = "{CID}"
          }}
          task {{
            task_key = "ingest"
            notebook_task {{
              notebook_path = "/Repos/data/ingest"
            }}
          }}
        }}
        """)
    result = scan_text("terraform/jobs.tf", content)
    f, = result.findings
    assert f.rule_id == "DBX-004" and f.category == DATABRICKS
    assert [w.label for w in result.workflows if w.is_workflow] == ["Databricks job: nightly"]


# ---------------------------------------------------------------------------------------------- notebooks

def _ipynb(cells: list[tuple[str, list[str]]], databricks: bool) -> str:
    meta = {"application/vnd.databricks.v1+notebook": {"language": "python"}} if databricks else {"kernelspec": {}}
    doc = {"cells": [{"cell_type": t, "metadata": {}, "source": src} for t, src in cells], "metadata": meta,
           "nbformat": 4, "nbformat_minor": 5}
    return json.dumps(doc, indent=1)


def test_ipynb_lines_are_the_lines_in_the_file():
    content = _ipynb([("markdown", ["# Title\n", "uses ClientSecretCredential\n"]),
                      ("code", ["x = 1\n", "cred = ClientSecretCredential(t, c, s)\n"])], databricks=True)
    f, = scan_text("notebooks/n.ipynb", content).findings
    assert "ClientSecretCredential(t, c, s)" in content.splitlines()[f.line - 1]
    assert f.category == DATABRICKS
    assert f.component == "Databricks notebook: notebooks/n"


def test_jupyter_notebook_outside_databricks_is_application_code():
    content = _ipynb([("code", ["cred = ClientSecretCredential(t, c, s)\n"])], databricks=False)
    f, = scan_text("analysis/explore.ipynb", content).findings
    assert f.category == APPCODE


def test_invalid_json_is_read_as_plain_text():
    content = '{\n  "ClientId": "' + CID + '",\n  "ClientSecret": "' + SECRET + '",\n'  # cut off
    result = scan_text("config/broken.json", content)
    assert any(n.startswith("Read as plain text only") for n in result.notes)
    assert any("CFG-001" in rule_ids(f) for f in result.findings)
    assert SECRET not in json.dumps([f.to_dict() for f in result.findings])
