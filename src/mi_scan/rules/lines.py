"""Line rules: regular expressions that find service-principal (and managed-identity) usage in any text file.

Each rule names the file kinds it runs on. Category "auto" means the finding goes to the category of the
file, or of the block the line is in (a Databricks job inside a Terraform file is Databricks).
"""

from __future__ import annotations

import re

from mi_scan.model import DATABRICKS, MIGRATED, NEEDS
from mi_scan.rules.base import (ALL, AUTO, CERTIFICATE, CODE, DOCS, FEDERATED, GUID_RE, JSON, MANAGED, NOT_DOCS,
                                SCRIPTS, SECRET, TEXT, YAML, is_placeholder_guid, rule, tenant_ids_in)

SMALL, MEDIUM, LARGE, NONE = "Small", "Medium", "Large", "None"

# Names of variables and settings that hold a service principal's secret.
SP_SECRET_NAME = (r"(?:client|service[_\-.]?principal|principal|aad|azure[_\-.]?ad|entra|app[_\-.]?reg(?:istration)?)"
                  r"[_\-.]?(?:secret|password|pwd|key|cert(?:ificate)?)|spn?[_\-.]?(?:secret|password|pwd)|spn[_\-.]?key")
SP_SECRET_NAME_RE = re.compile(SP_SECRET_NAME, re.I)

_IMPORT = re.compile(r"^\s*(?:from\s+\S+\s+import\b|import\b|using\b|#include\b|require\s*\(|const\s+\{[^}]*\}\s*=\s*require\b|export\s+\{)")
_STORAGE_ACCOUNT = re.compile(r"fs\.azure\.account\.[a-z0-9.]+?\.([a-z0-9]{3,24})\.dfs\.core\.windows\.net", re.I)


def _not_import(m, line, ctx, n):
    return None if _IMPORT.match(line) else {}


def _with_continuation(line: str, ctx, n: int, limit: int = 3) -> str:
    """The line plus the lines that finish a call it leaves open (a long call wrapped over several lines)."""
    out, depth, k = [line], line.count("(") - line.count(")"), n
    while depth > 0 and k < n + limit:
        k += 1
        nxt = ctx.line_text(k)
        out.append(nxt)
        depth += nxt.count("(") - nxt.count(")")
    return "\n".join(out)


def _spark_oauth(m, line, ctx, n):
    account = _STORAGE_ACCOUNT.search(line)
    name = account.group(1) if account else ""
    follow = []
    if name:
        follow.append(f"Give the access connector's managed identity 'Storage Blob Data Contributor' (or 'Storage Blob "
                      f"Data Reader' when it only reads) on storage account '{name}'.")
    follow.append("Delete the client secret from the secret scope and its Key Vault once nothing reads it.")
    extra = {"group": f"spark-oauth:{name}", "follow_ups": follow}
    call = _with_continuation(line, ctx, n)  # spark.conf.set("...client.id...",\n    "<client ID>")
    if "oauth2.client.id" in line.lower():
        ids = [g.lower() for g in GUID_RE.findall(call) if not is_placeholder_guid(g)]
        if ids:
            extra["client_ids"] = ids
    if "oauth2.client.endpoint" in line.lower():
        tenants = tenant_ids_in(call)  # https://login.microsoftonline.com/<tenant ID>/oauth2/token
        if tenants:
            extra["tenant_ids"] = tenants
    return extra


def _mount(m, line, ctx, n):
    if "oauth2.client" not in ctx.text and "ClientCredsTokenProvider" not in ctx.text:
        return None  # account-key or passthrough mounts: not a service principal
    return {"follow_ups": ["Find every /mnt/... path that uses this mount and switch it to the Unity Catalog location."]}


_SECRET_KEY_ARG = re.compile(r"""key\s*=\s*["']([^"']+)["']|\(\s*["'][^"']+["']\s*,\s*["']([^"']+)["']""")


def _sp_secret_lookup(m, line, ctx, n):
    km = _SECRET_KEY_ARG.search(line[m.start():])
    key = (km.group(1) or km.group(2)) if km else ""
    if not key or not SP_SECRET_NAME_RE.search(key.replace("-", "_")):
        return None
    scope = re.search(r"""scope\s*=\s*["']([^"']+)["']|\(\s*["']([^"']+)["']""", line[m.start():])
    scope_name = (scope.group(1) or scope.group(2)) if scope else "?"
    extra = {"secret_refs": [f"secret scope '{scope_name}', key '{key}'"],
             "follow_ups": [f"Delete key '{key}' from secret scope '{scope_name}' (and the Key Vault behind it) once nothing reads it."]}
    if "fs.azure.account" in ctx.text:  # feeds the Spark OAuth settings nearby: one change point with them
        extra["group"] = "spark-oauth:"
    elif _SQL_SP.search(ctx.text):  # the user / password of a service principal SQL or JDBC connection
        extra["group"] = "sql-sp:"
    return extra


_SQL_SP = re.compile(r"Active\s*Directory\s*Service\s*Principal|ActiveDirectoryServicePrincipal", re.I)


def _flag_true(m, line, ctx, n):
    value = line[m.end():m.end() + 40].lower()
    if re.match(r"""\s*["']?\s*[:=]?\s*["']?\s*(?:false|0|no)\b""", value):
        return None
    return {}


def _az_login_sp(m, line, ctx, n):
    low = line.lower()
    if "--federated-token" in low or "--identity" in low:
        return None
    if "--certificate" in low or ".pem" in low or ".pfx" in low:
        return {"credential": CERTIFICATE, "auth": "Service principal + certificate (az login)"}
    return {}


def _ps_login_sp(m, line, ctx, n):
    low = line.lower()
    if "-federatedtoken" in low or re.search(r"-identity\b", low):
        return None
    if "-certificatethumbprint" in low or "-certificate " in low or "-certificatepath" in low:
        return {"credential": CERTIFICATE, "auth": "Service principal + certificate (PowerShell sign-in)"}
    return {}


def _client_credentials(m, line, ctx, n):
    window = "\n".join(ctx.line_text(k) for k in range(max(1, n - 6), n + 7))
    if re.search(r"client_assertion", window, re.I) and not re.search(r"client_secret", window, re.I):
        return None
    return {}


def _msal(m, line, ctx, n):
    window = "\n".join(ctx.line_text(k) for k in range(max(1, n - 8), n + 9))
    if re.search(r"client_?assertion|WithClientAssertion", window, re.I) and re.search(r"ManagedIdentity", window):
        return None  # a managed identity used as a federated credential (APP-M04)
    if re.search(r"WithCertificate|createFromCertificate|thumbprint|private_key|\.pfx|\.pem", window, re.I):
        return {"credential": CERTIFICATE, "auth": "MSAL confidential client + certificate"}
    return {"group": "msal"}


def _mi_assertion(m, line, ctx, n):
    if _IMPORT.match(line):
        return None
    window = "\n".join(ctx.line_text(k) for k in range(max(1, n - 8), n + 9))
    if m.group(0).startswith("WorkloadIdentityCredential"):
        return {}
    return {} if "ManagedIdentity" in window else None


def _sp_secret_variable(m, line, ctx, n):
    return {"follow_ups": ["Delete the secret from the variable group / library (or Key Vault) once no pipeline uses it."]}


# ----------------------------------------------------------------------------------------------- Databricks

rule("DBX-001", DATABRICKS, "Spark reads ADLS with a service principal (OAuth client credentials)",
     "Service principal + client secret (Spark OAuth to ADLS Gen2)", NEEDS, MEDIUM,
     """Read the storage through Unity Catalog instead of a service principal: create a storage credential backed by
     the Azure Databricks access connector (managed identity) and an external location (or volume) for this container,
     grant the job's identity READ FILES / WRITE FILES on it, then remove the fs.azure.account.oauth2.* settings and
     the client secret they read.""",
     pattern=r"fs\.azure\.account\.oauth2\.client\.(?:id|secret|endpoint)|ClientCredsTokenProvider|fs\.azure\.account\.auth\.type[^\n]*OAuth",
     kinds=NOT_DOCS, credential=SECRET, extract=_spark_oauth, group="spark-oauth")
rule("DBX-002", DATABRICKS, "Storage mounted with service principal credentials",
     "Service principal + client secret (DBFS mount)", NEEDS, LARGE,
     """Replace the mount with a Unity Catalog external location or volume backed by the access connector's managed
     identity, and change /mnt/... paths in the code to abfss:// or /Volumes/... paths. Mounts that use service
     principal credentials are deprecated.""",
     pattern=r"\bdbutils\.fs\.mount\s*\(", kinds=CODE, credential=SECRET, extract=_mount)
rule("DBX-003", AUTO, "Service principal secret read from a Databricks secret scope",
     "Service principal secret (Databricks secret scope)", NEEDS, SMALL,
     """This reads a service principal secret from a secret scope. Once the code authenticates with the managed
     identity (access connector, Unity Catalog service credential or azure-msi), remove this read and delete the
     secret from the scope and its Key Vault.""",
     pattern=r"\bdbutils\.secrets\.get(?:Bytes)?\s*\(", kinds=CODE, credential=SECRET, extract=_sp_secret_lookup)
rule("DBX-004", DATABRICKS, "Databricks job or workspace identity is a service principal (run_as)",
     "Runs as a service principal (Databricks run_as)", NEEDS, SMALL,
     """The job runs as this service principal. Run it as a managed identity instead: add the managed identity to the
     workspace as a service principal (by its client ID) and set run_as to it, or keep this identity if it already is
     a managed identity. Check the ID in Entra ID (Enterprise applications, type Managed Identities): if it is one,
     mark the row Migrated.""",
     pattern=r"""\bservice_?principal_?name\b["']?\s*[:=]""", kinds=NOT_DOCS, dual_path=False)
rule("DBX-005", AUTO, "Databricks authentication with a service principal secret",
     "Service principal + client secret (Databricks SDK / CLI / provider)", NEEDS, MEDIUM,
     """Authenticate to Databricks with Azure managed identity (auth_type 'azure-msi' or ARM_USE_MSI=true with the
     identity's client ID) on Azure compute, or with workload identity federation from CI/CD (DATABRICKS_AUTH_TYPE
     'azure-devops-oidc' or 'github-oidc'); add that identity to the workspace and remove the client secret.""",
     pattern=(r"""\b(?:DATABRICKS_CLIENT_SECRET|(?-i:databricks_client_secret|azure_client_secret))\b|"""
              r"""(?:WorkspaceClient|AccountClient|Config)\s*\([^)\n]*\b(?:client_secret|azure_client_secret)\s*=|"""
              r"""\b(?:DATABRICKS_AUTH_TYPE|auth_type)\b["']?\s*[:=]\s*["']?(?:azure-client-secret|oauth-m2m)\b"""),
     kinds=NOT_DOCS | {DOCS}, credential=SECRET, group="databricks-sp")
rule("DBX-006", AUTO, "Spark / JDBC connection authenticates as a service principal",
     "Service principal + client secret (JDBC / Spark connector)", NEEDS, MEDIUM,
     """Connect with a managed identity instead of a client secret: use a Unity Catalog connection (Lakehouse
     Federation) or the access connector, or Authentication=ActiveDirectoryManagedIdentity where the driver runs on
     Azure compute; create the database user for the identity (CREATE USER [identity] FROM EXTERNAL PROVIDER) and
     grant it the same roles.""",
     pattern=(r"aadSecurePrincipal(?:Id|Secret)|enableServicePrincipalAuth|OAuth2Secret\s*=|Auth_Flow\s*=\s*1\b|"
              r"spark\.databricks\.sqldw\.jdbc\.service\.principal"),
     kinds=NOT_DOCS, credential=SECRET)
rule("DBX-M01", DATABRICKS, "Unity Catalog storage credential uses the access connector (managed identity)",
     "Managed identity (Azure Databricks access connector)", MIGRATED, NONE,
     "Already uses the Azure Databricks access connector (managed identity). Check that no service principal settings remain.",
     pattern=r"\b(?:azurerm_databricks_access_connector|Microsoft\.Databricks/accessConnectors|access_connector_id|accessConnectorId)\b",
     kinds=NOT_DOCS, credential=MANAGED, evidence=True)
rule("DBX-M02", AUTO, "Databricks authentication with a managed identity or workload identity federation",
     "Managed identity / workload identity federation (Databricks)", MIGRATED, NONE,
     "Already authenticates to Databricks with a managed identity or workload identity federation.",
     pattern=(r"""\b(?:DATABRICKS_AUTH_TYPE|auth_type)\b["']?\s*[:=]\s*["']?(?:azure-msi|github-oidc|azure-devops-oidc|env-oidc|file-oidc)\b|"""
              r"""\bazure_use_msi\b"""),
     kinds=NOT_DOCS, credential=MANAGED, evidence=True, extract=_flag_true)
rule("DBX-M03", AUTO, "Unity Catalog service credential (managed identity)",
     "Managed identity (Unity Catalog service credential)", MIGRATED, NONE,
     "Already uses a Unity Catalog service credential, which signs in with the access connector's managed identity.",
     pattern=r"\bgetServiceCredentialsProvider\s*\(|\bdatabricks_credential\b", kinds=NOT_DOCS, credential=MANAGED, evidence=True)
rule("DBX-M04", DATABRICKS, "Spark reads ADLS with a managed identity token provider",
     "Managed identity (Spark MsiTokenProvider)", MIGRATED, NONE,
     "Already reads storage with a managed identity token provider. Moving to Unity Catalog external locations is still recommended.",
     pattern=r"\bMsiTokenProvider\b", kinds=NOT_DOCS, credential=MANAGED, evidence=True)

# ----------------------------------------------------------------------------------------------- CI/CD and scripts

rule("CICD-002", AUTO, "Script reads the service connection's secret (addSpnToEnvironment)",
     "Service connection secret exposed to a script (servicePrincipalKey)", NEEDS, MEDIUM,
     """The script reads the service connection's client secret. After the service connection is converted to
     workload identity federation there is no secret: use $env:idToken (az login --federated-token /
     Connect-AzAccount -FederatedToken) or the task's own sign-in, and remove the servicePrincipalKey uses.""",
     pattern=r"[$%](?:\{|\(|env:)?servicePrincipalKey\b|\bprocess\.env\.servicePrincipalKey\b",
     kinds=SCRIPTS | {YAML}, credential=SECRET, group="spn-env")
rule("CICD-003", AUTO, "az login with a service principal secret or certificate",
     "Service principal + client secret (az login)", NEEDS, SMALL,
     """Sign in without a secret: run the commands in an AzureCLI@2 task with a workload identity federation service
     connection, or use az login --identity on a self-hosted agent that has a managed identity (az login
     --service-principal --federated-token with the pipeline's idToken also works). Remove the secret variable afterwards.""",
     pattern=r"\baz\s+login\b[^\n]*(?:--service-principal|\s-u\s|--username\b)",
     kinds=SCRIPTS | {YAML, DOCS, TEXT, JSON}, credential=SECRET, extract=_az_login_sp)
rule("CICD-004", AUTO, "PowerShell sign-in with a service principal secret or certificate",
     "Service principal + client secret (Connect-AzAccount / Connect-MgGraph)", NEEDS, SMALL,
     """Sign in without a secret: use the AzurePowerShell@5 task with a workload identity federation service
     connection, or Connect-AzAccount -Identity (Connect-MgGraph -Identity) on an agent with a managed identity, or
     -FederatedToken with the pipeline's idToken. Remove the credential object and the secret variable.""",
     pattern=(r"\b(?:Connect-AzAccount|Login-AzAccount|Add-AzAccount|Add-AzureRmAccount|Login-AzureRmAccount)\b[^\n]*-ServicePrincipal|"
              r"\bConnect-AzAccount\b[^\n]*-CertificateThumbprint|"
              r"\bConnect-AzureAD\b[^\n]*-(?:CertificateThumbprint|ApplicationId)|"
              r"\bConnect-MgGraph\b[^\n]*-(?:ClientSecretCredential|CertificateThumbprint|CertificateName|Certificate\b|ClientId)"),
     kinds=SCRIPTS | {YAML, DOCS, TEXT}, credential=SECRET, extract=_ps_login_sp)
rule("CICD-005", AUTO, "Terraform / azurerm signs in with a service principal secret (ARM_CLIENT_SECRET)",
     "Service principal + client secret (ARM_CLIENT_SECRET)", NEEDS, SMALL,
     """Let Terraform sign in without a secret: set ARM_USE_OIDC=true with ARM_OIDC_AZURE_SERVICE_CONNECTION_ID
     (Azure Pipelines workload identity federation) or ARM_USE_MSI=true on a managed-identity agent, keep
     ARM_CLIENT_ID and ARM_TENANT_ID, and remove ARM_CLIENT_SECRET (or the certificate) and its variable.""",
     pattern=r"\bARM_CLIENT_SECRET\b|\bARM_CLIENT_CERTIFICATE_(?:PATH|PASSWORD)\b", kinds=NOT_DOCS | {DOCS},
     credential=SECRET, group="arm-env")
rule("CICD-007", AUTO, "Pipeline passes a service principal secret variable",
     "Service principal secret in a pipeline variable", NEEDS, SMALL,
     """Pass no secret: once the step signs in with workload identity federation or a managed identity, remove this
     variable and delete the secret from the variable group / library (or Key Vault).""",
     pattern=(rf"\$\(\s*[\w.\-]*?(?:{SP_SECRET_NAME})[\w.\-]*\)|"
              rf"\$\{{\{{\s*secrets\.[\w\-]*?(?:AZURE_CREDENTIALS|{SP_SECRET_NAME})[\w\-]*\s*\}}\}}"),
     kinds=SCRIPTS | {YAML}, credential=SECRET, extract=_sp_secret_variable)
rule("CICD-M01", AUTO, "Signs in with a managed identity",
     "Managed identity (az login --identity / Connect-AzAccount -Identity)", MIGRATED, NONE,
     "Already signs in with a managed identity.",
     pattern=(r"\baz\s+login\b[^\n]*--identity\b|\b(?:Connect-AzAccount|Connect-MgGraph|Connect-AzureAD|Login-AzAccount)\b[^\n]*-Identity\b"),
     kinds=SCRIPTS | {YAML}, credential=MANAGED, evidence=True)
rule("CICD-M02", AUTO, "Signs in with workload identity federation (OIDC token, no secret)",
     "Workload identity federation (federated token)", MIGRATED, NONE,
     "Already signs in with workload identity federation: no secret is involved.",
     pattern=(r"--federated-token\b|-FederatedToken\b|[$%](?:\{|\()?(?:env:)?idToken\b|\bARM_OIDC_TOKEN\b|"
              r"\bARM_OIDC_AZURE_SERVICE_CONNECTION_ID\b|\bAZURE_FEDERATED_TOKEN(?:_FILE)?\b"),
     kinds=SCRIPTS | {YAML}, credential=FEDERATED, evidence=True)
rule("CICD-M03", AUTO, "Terraform / azurerm signs in with OIDC or a managed identity",
     "Workload identity federation / managed identity (ARM_USE_OIDC / ARM_USE_MSI)", MIGRATED, NONE,
     "Already lets Terraform sign in with workload identity federation or a managed identity.",
     pattern=r"\bARM_USE_(?:OIDC|MSI|AKS_WORKLOAD_IDENTITY)\b", kinds=NOT_DOCS, credential=FEDERATED, evidence=True,
     extract=_flag_true)

# ----------------------------------------------------------------------------------------------- Infrastructure (scripts)

rule("IAC-008", AUTO, "Script creates or resets a service principal secret",
     "Creates a service principal secret (script)", NEEDS, MEDIUM,
     """This creates or resets a client secret. For workloads on Azure create a user-assigned managed identity
     (az identity create / New-AzUserAssignedIdentity) instead; for pipelines and external callers add a federated
     identity credential instead of a secret.""",
     pattern=(r"\baz\s+ad\s+sp\s+create-for-rbac\b|\baz\s+ad\s+(?:app|sp)\s+credential\s+reset\b|"
              r"\bNew-AzADServicePrincipal\b|\bNew-AzADAppCredential\b|\bNew-AzADSpCredential\b|\bAdd-AzADAppSecret\b|"
              r"\b(?:Add|New)-MgApplicationPassword\b|\b(?:Add|New)-MgServicePrincipalPassword\b"),
     kinds=SCRIPTS | {YAML, DOCS}, credential=SECRET, dual_path=False)
rule("IAC-M04", AUTO, "Script creates a managed identity or a federated credential",
     "Managed identity / federated credential (created by a script)", MIGRATED, NONE,
     "Creates a managed identity or a federated identity credential: the migration's target is already in place here.",
     pattern=(r"\baz\s+identity\s+(?:create|federated-credential\s+create)\b|\bNew-AzUserAssignedIdentity\b|"
              r"\bNew-AzFederatedIdentityCredential\b|\baz\s+ad\s+app\s+federated-credential\s+create\b|"
              r"\bNew-MgApplicationFederatedIdentityCredential\b"),
     kinds=SCRIPTS | {YAML}, credential=MANAGED)

# ----------------------------------------------------------------------------------------------- Application code

rule("APP-001", AUTO, "ClientSecretCredential (service principal + client secret)",
     "Service principal + client secret (ClientSecretCredential)", NEEDS, MEDIUM,
     """Replace ClientSecretCredential with ManagedIdentityCredential (system-assigned, or user-assigned with the
     identity's client ID), or DefaultAzureCredential with no AZURE_CLIENT_SECRET set. Give the managed identity the
     role assignments the service principal has, then delete the client secret.""",
     pattern=r"\bClientSecretCredential(?:Builder)?\b", kinds=CODE | {DOCS, TEXT}, credential=SECRET, extract=_not_import)
rule("APP-002", AUTO, "Certificate credential (service principal + certificate)",
     "Service principal + certificate (ClientCertificateCredential)", NEEDS, MEDIUM,
     """Replace the certificate credential with ManagedIdentityCredential (or DefaultAzureCredential on Azure), give
     the managed identity the service principal's role assignments, then remove the certificate from Key Vault and the
     app registration.""",
     pattern=r"\b(?:ClientCertificateCredential(?:Builder)?|CertificateCredential)\b(?!s)", kinds=CODE | {DOCS, TEXT},
     credential=CERTIFICATE, extract=_not_import)
rule("APP-003", AUTO, "MSAL confidential client with a secret or certificate",
     "Service principal + client secret (MSAL confidential client)", NEEDS, MEDIUM,
     """Get tokens for Azure resources from the managed identity (ManagedIdentityCredential, or MSAL's
     ManagedIdentityApplication) instead of a confidential client with a secret. If the app signs users in and must
     keep its app registration, replace the secret with the managed identity as a federated identity credential
     (client assertion).""",
     pattern=(r"\bConfidentialClientApplication\s*\(|\bConfidentialClientApplicationBuilder\b|\.WithClientSecret\s*\(|"
              r"\.WithCertificate\s*\(|ClientCredentialFactory\.createFrom(?:Secret|Certificate)|"
              r"ConfidentialClientApplication\.builder\s*\("),
     kinds=CODE, credential=SECRET, extract=_msal, group="msal")
rule("APP-004", AUTO, "AZURE_CLIENT_SECRET / AZURE_CLIENT_CERTIFICATE_PATH (environment credential)",
     "Service principal + client secret (AZURE_CLIENT_SECRET)", NEEDS, SMALL,
     """AZURE_CLIENT_SECRET makes EnvironmentCredential and DefaultAzureCredential sign in as the service principal.
     Remove AZURE_CLIENT_SECRET (and AZURE_CLIENT_CERTIFICATE_PATH) so the managed identity is used; set
     AZURE_CLIENT_ID only to choose a user-assigned managed identity.""",
     pattern=r"\bAZURE_CLIENT_(?:SECRET|CERTIFICATE_PATH|CERTIFICATE_PASSWORD)\b", kinds=ALL, credential=SECRET,
     group="azure-env")
rule("APP-005", AUTO, "SQL connection authenticates as a service principal",
     "Service principal + client secret (SQL connection)", NEEDS, SMALL,
     """Change the connection to Authentication=Active Directory Managed Identity (User Id=<client ID> for a
     user-assigned identity), create a database user for the identity (CREATE USER [identity] FROM EXTERNAL PROVIDER)
     with the same roles, and remove the secret from the connection string.""",
     pattern=(r"""Authentication\s*=\s*["']?Active\s*Directory\s*Service\s*Principal|ActiveDirectoryServicePrincipal(?:Certificate)?\b"""),
     kinds=ALL, credential=SECRET, group="sql-sp:")
rule("APP-006", AUTO, "OAuth client-credentials token request with a client secret",
     "Service principal + client secret (OAuth client credentials request)", NEEDS, MEDIUM,
     """Get the access token from the managed identity (ManagedIdentityCredential, or the IMDS / IDENTITY_ENDPOINT
     endpoint) instead of posting a client secret to Microsoft Entra ID.""",
     pattern=r"""grant_type["']?\s*[:=]\s*["']?client_credentials|grant_type=client_credentials""", kinds=ALL,
     credential=SECRET, extract=_client_credentials)
rule("APP-007", AUTO, "Retired SDK signs in with a service principal",
     "Service principal + client secret (legacy SDK credentials)", NEEDS, LARGE,
     """This uses a retired Azure SDK sign-in with a service principal: move to the current SDK (azure-identity) and
     use ManagedIdentityCredential; give the managed identity the service principal's role assignments.""",
     pattern=(r"\bServicePrincipalCredentials\s*\(|\bAzureCredentialsFactory\(\)\.FromServicePrincipal\b|"
              r"\.FromServicePrincipal\s*\(|\bApplicationTokenCredentials\s*\(|\bloginWithServicePrincipal(?:Secret|Certificate)\w*\s*\("),
     kinds=CODE, credential=SECRET)
rule("APP-008", AUTO, "ADAL client credentials (retired library)",
     "Service principal + client secret (ADAL, retired)", NEEDS, LARGE,
     """ADAL is retired: move to azure-identity (ManagedIdentityCredential) or MSAL's ManagedIdentityApplication and
     drop the client secret.""",
     pattern=(r"\bacquire_token_with_client_credentials\s*\(|\bacquireTokenWithClientCredentials\s*\(|"
              r"\bnew\s+ClientCredential\s*\(|\bAcquireTokenAsync\s*\([^\n]*ClientCredential"),
     kinds=CODE, credential=SECRET)
rule("APP-009", AUTO, "EnvironmentCredential (service principal from AZURE_CLIENT_* settings)",
     "Service principal (EnvironmentCredential)", NEEDS, SMALL,
     """EnvironmentCredential signs in with the service principal in AZURE_CLIENT_ID / AZURE_CLIENT_SECRET: use
     ManagedIdentityCredential, or DefaultAzureCredential without AZURE_CLIENT_SECRET.""",
     pattern=r"\bEnvironmentCredential(?:Builder)?\b", kinds=CODE, credential=SECRET, extract=_not_import)
rule("APP-010", AUTO, "Azure Data Explorer (Kusto) connection with an application key or certificate",
     "Service principal + client secret (Kusto application key)", NEEDS, SMALL,
     """Use managed identity authentication (WithAadSystemManagedIdentity / WithAadUserManagedIdentity /
     with_aad_managed_service_identity_authentication) and give the identity the same database role.""",
     pattern=r"\b[Ww]ith_?[Aa]ad_?[Aa]pplication_?(?:[Kk]ey|[Cc]ertificate)_?[Aa]uthentication\b", kinds=CODE, credential=SECRET)
rule("APP-M01", AUTO, "ManagedIdentityCredential (managed identity)",
     "Managed identity (ManagedIdentityCredential)", MIGRATED, NONE,
     "Already uses a managed identity.",
     pattern=(r"\bManagedIdentityCredential(?:Builder)?\b|\bManagedIdentityApplication\b|\bManagedIdentityId\.(?:SystemAssigned|WithUserAssigned\w*)|"
              r"\bWithAad(?:System|User)ManagedIdentity\b|\bwith_aad_managed_service_identity_authentication\b|\bMSIAuthentication\s*\("),
     kinds=CODE, credential=MANAGED, evidence=True, extract=_not_import)
rule("APP-M02", AUTO, "DefaultAzureCredential (managed identity on Azure)",
     "Managed identity (DefaultAzureCredential)", MIGRATED, NONE,
     """Uses DefaultAzureCredential, which picks the managed identity on Azure. Make sure no AZURE_CLIENT_SECRET or
     AZURE_CLIENT_CERTIFICATE_PATH is set for this workload, or it signs in as the service principal instead.""",
     pattern=r"\bDefaultAzureCredential(?:Builder)?\b", kinds=CODE, credential=MANAGED, evidence=True, extract=_not_import)
rule("APP-M03", AUTO, "SQL connection with managed identity authentication",
     "Managed identity (SQL connection)", MIGRATED, NONE,
     "Already connects with Microsoft Entra managed identity authentication.",
     pattern=(r"""Authentication\s*=\s*["']?Active\s*Directory\s*(?:Managed\s*Identity|MSI|Default)\b|"""
              r"""\bActiveDirectory(?:ManagedIdentity|MSI|Default)\b"""),
     kinds=ALL, credential=MANAGED, evidence=True)
rule("APP-M04", AUTO, "Managed identity used as a federated credential / workload identity",
     "Managed identity as federated credential / workload identity", MIGRATED, NONE,
     "Already uses a managed identity (as a federated identity credential or through workload identity).",
     pattern=r"\bClientAssertionCredential\b|\bWithClientAssertion\s*\(|\bclient_assertion\s*=|\bWorkloadIdentityCredential\b",
     kinds=CODE, credential=FEDERATED, evidence=True, extract=_mi_assertion)

# ----------------------------------------------------------------------------------------------- anywhere

rule("OTH-002", AUTO, "Client secret value written in the repository",
     "Service principal client secret (literal value)", NEEDS, SMALL,
     """A client secret is written in this file: rotate it now (it stays in the repository's history), remove it from
     the file, and let the workload sign in with a managed identity.""",
     pattern=r"\b[a-zA-Z0-9_~.]{3}\dQ~[a-zA-Z0-9_~.\-]{31,34}\b", kinds=ALL, flags=0, credential=SECRET)

# Line rules that may also fire on lines a structural detector reported (their findings merge into it).
ALWAYS = {"OTH-002"}
# When two findings land on the same line, the one with the lower number is the primary one.
PRIORITY = {"OTH-002": 90, "CICD-007": 70, "DBX-003": 70, "APP-004": 60}
