"""Files of the demo repositories (organization "acme-demo"). Everything here is fictitious.

{{GUID:label}} and {{SECRET:label}} are replaced when the demo repositories are built: GUIDs are derived from the
label, and the "secrets" are random-looking strings made up at build time, so no secret-shaped text is stored here.
"""

from __future__ import annotations

LAKEHOUSE_MAIN: dict[str, str] = {
    "databricks.yml": """bundle:
  name: lakehouse

include:
  - resources/*.yml

targets:
  dev:
    mode: development
    default: true
    workspace:
      host: https://adb-1111111111111111.11.azuredatabricks.net
  prod:
    mode: production
    workspace:
      host: https://adb-2222222222222222.12.azuredatabricks.net
    run_as:
      service_principal_name: {{GUID:dbx-deploy-sp}}
""",
    "resources/sales_ingest.job.yml": """resources:
  jobs:
    sales_ingest:
      name: sales-ingest-daily
      run_as:
        service_principal_name: {{GUID:dbx-jobs-sp}}
      job_clusters:
        - job_cluster_key: etl
          new_cluster:
            spark_version: 15.4.x-scala2.12
            node_type_id: Standard_D4ds_v5
            num_workers: 2
            spark_conf:
              fs.azure.account.auth.type.acmelakeraw.dfs.core.windows.net: OAuth
              fs.azure.account.oauth.provider.type.acmelakeraw.dfs.core.windows.net: org.apache.hadoop.fs.azurebfs.oauth2.ClientCredsTokenProvider
              fs.azure.account.oauth2.client.id.acmelakeraw.dfs.core.windows.net: {{GUID:dbx-storage-sp}}
              fs.azure.account.oauth2.client.secret.acmelakeraw.dfs.core.windows.net: "{{secrets/lakehouse-kv/storage-sp-secret}}"
              fs.azure.account.oauth2.client.endpoint.acmelakeraw.dfs.core.windows.net: https://login.microsoftonline.com/{{GUID:tenant}}/oauth2/token
      tasks:
        - task_key: ingest
          job_cluster_key: etl
          notebook_task:
            notebook_path: ../notebooks/ingest_sales.py
        - task_key: transform
          depends_on:
            - task_key: ingest
          job_cluster_key: etl
          notebook_task:
            notebook_path: ../notebooks/transform_sales.py
        - task_key: export
          depends_on:
            - task_key: transform
          job_cluster_key: etl
          notebook_task:
            notebook_path: ../notebooks/export_to_sql.py
""",
    "resources/customer_scoring.job.yml": """resources:
  jobs:
    customer_scoring:
      name: customer-scoring
      tasks:
        - task_key: wait_for_sales
          run_job_task:
            job_id: ${resources.jobs.sales_ingest.id}
        - task_key: score
          depends_on:
            - task_key: wait_for_sales
          notebook_task:
            notebook_path: ../notebooks/score_customers.py
""",
    "notebooks/ingest_sales.py": """# Databricks notebook source
# MAGIC %md
# MAGIC # Ingest daily sales
# MAGIC Reads the raw sales files from ADLS Gen2 and appends them to the bronze table.

# COMMAND ----------

storage_account = "acmelakeraw"
client_id = dbutils.secrets.get(scope="lakehouse-kv", key="storage-sp-client-id")
client_secret = dbutils.secrets.get(scope="lakehouse-kv", key="storage-sp-secret")

spark.conf.set(f"fs.azure.account.auth.type.{storage_account}.dfs.core.windows.net", "OAuth")
spark.conf.set(f"fs.azure.account.oauth.provider.type.{storage_account}.dfs.core.windows.net",
               "org.apache.hadoop.fs.azurebfs.oauth2.ClientCredsTokenProvider")
spark.conf.set(f"fs.azure.account.oauth2.client.id.{storage_account}.dfs.core.windows.net", client_id)
spark.conf.set(f"fs.azure.account.oauth2.client.secret.{storage_account}.dfs.core.windows.net", client_secret)
spark.conf.set(f"fs.azure.account.oauth2.client.endpoint.{storage_account}.dfs.core.windows.net",
               "https://login.microsoftonline.com/{{GUID:tenant}}/oauth2/token")

# COMMAND ----------

raw = spark.read.format("parquet").load(f"abfss://raw@{storage_account}.dfs.core.windows.net/sales/")
raw.write.mode("append").saveAsTable("lakehouse.bronze.sales")
""",
    "notebooks/transform_sales.py": """# Databricks notebook source
from pyspark.sql import functions as F

bronze = spark.table("lakehouse.bronze.sales")
silver = (bronze.dropDuplicates(["order_id"])
          .withColumn("order_date", F.to_date("order_ts"))
          .filter(F.col("amount") > 0))
silver.write.mode("overwrite").saveAsTable("lakehouse.silver.sales")
""",
    "notebooks/export_to_sql.py": """# Databricks notebook source
# Copies the daily sales aggregate to the reporting database.
jdbc_url = ("jdbc:sqlserver://acme-reporting.database.windows.net:1433;database=reporting;encrypt=true;"
            "authentication=ActiveDirectoryServicePrincipal")

daily = spark.table("lakehouse.gold.daily_sales")
(daily.write.format("jdbc")
    .option("url", jdbc_url)
    .option("dbtable", "dbo.daily_sales")
    .option("user", dbutils.secrets.get("lakehouse-kv", "sql-sp-client-id"))
    .option("password", dbutils.secrets.get("lakehouse-kv", "sql-sp-secret"))
    .mode("overwrite")
    .save())
""",
    "notebooks/score_customers.py": """# Databricks notebook source
# Scores customers and stores the scores in Key Vault-protected settings through a Unity Catalog service credential.
from azure.keyvault.secrets import SecretClient

credential = dbutils.credentials.getServiceCredentialsProvider("svc-cred-platform-kv")
vault = SecretClient(vault_url="https://kv-acme-dataplatform.vault.azure.net/", credential=credential)

customers = spark.table("lakehouse.silver.customers")
scores = customers.selectExpr("customer_id", "rand() as score")
scores.write.mode("overwrite").saveAsTable("lakehouse.gold.customer_scores")
""",
    "notebooks/partner_export.py": """# Databricks notebook source
# Sends the partner file. DefaultAzureCredential picks up AZURE_CLIENT_ID / AZURE_CLIENT_SECRET from the cluster.
from azure.identity import DefaultAzureCredential
from azure.storage.blob import BlobServiceClient

blobs = BlobServiceClient("https://acmepartner.blob.core.windows.net", credential=DefaultAzureCredential())
data = spark.table("lakehouse.gold.partner_extract").toPandas().to_csv(index=False)
blobs.get_blob_client("outbound", "sales.csv").upload_blob(data, overwrite=True)
""",
    "jobs/legacy_partner_export.json": """{
  "job_id": 731045228810455,
  "settings": {
    "name": "legacy-partner-export",
    "run_as": {"service_principal_name": "{{GUID:dbx-jobs-sp}}"},
    "tasks": [
      {
        "task_key": "export_partner_files",
        "notebook_task": {"notebook_path": "/Repos/data/databricks-lakehouse/notebooks/partner_export"},
        "new_cluster": {
          "spark_version": "13.3.x-scala2.12",
          "node_type_id": "Standard_D4ds_v5",
          "num_workers": 1,
          "spark_env_vars": {
            "AZURE_CLIENT_ID": "{{GUID:partner-sp}}",
            "AZURE_TENANT_ID": "{{GUID:tenant}}",
            "AZURE_CLIENT_SECRET": "{{secrets/lakehouse-kv/partner-sp-secret}}"
          }
        }
      }
    ],
    "schedule": {"quartz_cron_expression": "0 0 5 * * ?", "timezone_id": "UTC"}
  }
}
""",
    "mounts/mount_raw.py": """# Databricks notebook source
# Legacy DBFS mount, still used by older notebooks.
configs = {
    "fs.azure.account.auth.type": "OAuth",
    "fs.azure.account.oauth.provider.type": "org.apache.hadoop.fs.azurebfs.oauth2.ClientCredsTokenProvider",
    "fs.azure.account.oauth2.client.id": dbutils.secrets.get("lakehouse-kv", "storage-sp-client-id"),
    "fs.azure.account.oauth2.client.secret": dbutils.secrets.get("lakehouse-kv", "storage-sp-secret"),
    "fs.azure.account.oauth2.client.endpoint": "https://login.microsoftonline.com/{{GUID:tenant}}/oauth2/token",
}
dbutils.fs.mount(source="abfss://raw@acmelakeraw.dfs.core.windows.net/", mount_point="/mnt/raw", extra_configs=configs)
""",
    "terraform/unity_catalog.tf": """resource "azurerm_databricks_access_connector" "lakehouse" {
  name                = "dbac-lakehouse"
  resource_group_name = var.resource_group
  location            = var.location
  identity {
    type = "SystemAssigned"
  }
}

resource "databricks_storage_credential" "curated" {
  name = "curated-mi"
  azure_managed_identity {
    access_connector_id = azurerm_databricks_access_connector.lakehouse.id
  }
}

resource "databricks_storage_credential" "raw_legacy" {
  name = "raw-legacy-sp"
  azure_service_principal {
    directory_id   = var.tenant_id
    application_id = "{{GUID:dbx-storage-sp}}"
    client_secret  = var.storage_sp_secret
  }
}

variable "storage_sp_secret" {
  description = "Client secret of the raw storage service principal"
  type        = string
  sensitive   = true
}
""",
    "azure-pipelines.yml": """trigger:
  branches:
    include:
      - main

variables:
  - group: lakehouse-deploy-sp
  - name: serviceConnection
    value: sc-databricks-prod

stages:
  - stage: deploy
    jobs:
      - job: bundle
        pool:
          vmImage: ubuntu-latest
        steps:
          - task: AzureCLI@2
            displayName: Deploy the bundle
            inputs:
              azureSubscription: $(serviceConnection)
              scriptType: bash
              scriptLocation: inlineScript
              inlineScript: databricks bundle deploy -t prod
            env:
              DATABRICKS_HOST: https://adb-2222222222222222.12.azuredatabricks.net
              DATABRICKS_CLIENT_ID: $(dbxDeployClientId)
              DATABRICKS_CLIENT_SECRET: $(dbxDeployClientSecret)
""",
    "README.md": """# Lakehouse

Databricks Asset Bundle for the sales lakehouse.

Storage access still uses the `storage-sp` service principal (client secret in the `lakehouse-kv` secret scope).
Migration to Unity Catalog external locations with the access connector is planned.
""",
}

LAKEHOUSE_DEVELOP = {
    "notebooks/ingest_sales.py": """# Databricks notebook source
# Reads through the Unity Catalog external location (access connector managed identity): no secrets needed.
raw = spark.read.format("parquet").load("abfss://raw@acmelakeraw.dfs.core.windows.net/sales/")
raw.write.mode("append").saveAsTable("lakehouse.bronze.sales")
""",
    "resources/sales_ingest.job.yml": """resources:
  jobs:
    sales_ingest:
      name: sales-ingest-daily
      tasks:
        - task_key: ingest
          notebook_task:
            notebook_path: ../notebooks/ingest_sales.py
        - task_key: transform
          depends_on:
            - task_key: ingest
          notebook_task:
            notebook_path: ../notebooks/transform_sales.py
        - task_key: export
          depends_on:
            - task_key: transform
          notebook_task:
            notebook_path: ../notebooks/export_to_sql.py
""",
    "mounts/mount_raw.py": None,
}

_KV_STORE = '{"referenceName": "ls_keyvault", "type": "LinkedServiceReference"}'

ADF_MAIN: dict[str, str] = {
    "factory/adf-acme-dataplatform.json": """{
  "name": "adf-acme-dataplatform",
  "location": "westeurope",
  "identity": {"type": "SystemAssigned"},
  "properties": {"globalParameters": {}}
}
""",
    "credential/cred_uami_dataplatform.json": """{
  "name": "cred_uami_dataplatform",
  "properties": {
    "type": "ManagedIdentity",
    "typeProperties": {
      "resourceId": "/subscriptions/{{GUID:sub-data}}/resourceGroups/rg-dataplatform/providers/Microsoft.ManagedIdentity/userAssignedIdentities/uami-adf-dataplatform"
    }
  }
}
""",
    "linkedService/ls_keyvault.json": """{
  "name": "ls_keyvault",
  "properties": {
    "type": "AzureKeyVault",
    "annotations": [],
    "typeProperties": {"baseUrl": "https://kv-acme-dataplatform.vault.azure.net/"}
  }
}
""",
    "linkedService/ls_adls_raw.json": """{
  "name": "ls_adls_raw",
  "type": "Microsoft.DataFactory/factories/linkedservices",
  "properties": {
    "type": "AzureBlobFS",
    "annotations": [],
    "typeProperties": {
      "url": "https://acmelakeraw.dfs.core.windows.net/",
      "servicePrincipalId": "{{GUID:adf-storage-sp}}",
      "servicePrincipalCredentialType": "ServicePrincipalKey",
      "servicePrincipalCredential": {
        "type": "AzureKeyVaultSecret",
        "store": KVSTORE,
        "secretName": "adf-storage-sp-secret"
      },
      "tenant": "{{GUID:tenant}}",
      "azureCloudType": "AzurePublic"
    }
  }
}
""".replace("KVSTORE", _KV_STORE),
    "linkedService/ls_adls_curated.json": """{
  "name": "ls_adls_curated",
  "properties": {
    "type": "AzureBlobFS",
    "annotations": [],
    "typeProperties": {
      "url": "https://acmelakecurated.dfs.core.windows.net/",
      "credential": {"referenceName": "cred_uami_dataplatform", "type": "CredentialReference"}
    }
  }
}
""",
    "linkedService/ls_blob_archive.json": """{
  "name": "ls_blob_archive",
  "properties": {
    "type": "AzureBlobStorage",
    "annotations": [],
    "typeProperties": {
      "serviceEndpoint": "https://acmearchive.blob.core.windows.net/",
      "accountKind": "StorageV2",
      "authenticationType": "SystemAssignedManagedIdentity"
    }
  }
}
""",
    "linkedService/ls_sql_dw.json": """{
  "name": "ls_sql_dw",
  "properties": {
    "type": "AzureSqlDW",
    "annotations": [],
    "typeProperties": {
      "connectionString": "Integrated Security=False;Encrypt=True;Connection Timeout=30;Data Source=acme-dw.database.windows.net;Initial Catalog=salesdw",
      "servicePrincipalId": "{{GUID:adf-sql-sp}}",
      "servicePrincipalKey": {"type": "SecureString", "value": "**********"},
      "tenant": "{{GUID:tenant}}",
      "azureCloudType": "AzurePublic"
    },
    "connectVia": {"referenceName": "AutoResolveIntegrationRuntime", "type": "IntegrationRuntimeReference"}
  }
}
""",
    "linkedService/ls_databricks.json": """{
  "name": "ls_databricks",
  "properties": {
    "type": "AzureDatabricks",
    "annotations": [],
    "typeProperties": {
      "domain": "https://adb-2222222222222222.12.azuredatabricks.net",
      "accessToken": {"type": "AzureKeyVaultSecret", "store": KVSTORE, "secretName": "dbx-adf-token"},
      "existingClusterId": "0101-123456-abcdefgh"
    }
  }
}
""".replace("KVSTORE", _KV_STORE),
    "linkedService/ls_sharepoint_finance.json": """{
  "name": "ls_sharepoint_finance",
  "properties": {
    "type": "SharePointOnlineList",
    "annotations": [],
    "typeProperties": {
      "siteUrl": "https://acme.sharepoint.com/sites/finance",
      "tenantId": "{{GUID:tenant}}",
      "servicePrincipalId": "{{GUID:adf-sharepoint-sp}}",
      "servicePrincipalKey": {"type": "AzureKeyVaultSecret", "store": KVSTORE, "secretName": "sharepoint-sp-secret"}
    }
  }
}
""".replace("KVSTORE", _KV_STORE),
    "dataset/ds_raw_sales.json": """{
  "name": "ds_raw_sales",
  "properties": {
    "linkedServiceName": {"referenceName": "ls_adls_raw", "type": "LinkedServiceReference"},
    "type": "Parquet",
    "typeProperties": {"location": {"type": "AzureBlobFSLocation", "fileSystem": "raw", "folderPath": "sales"}}
  }
}
""",
    "dataset/ds_dw_sales.json": """{
  "name": "ds_dw_sales",
  "properties": {
    "linkedServiceName": {"referenceName": "ls_sql_dw", "type": "LinkedServiceReference"},
    "type": "AzureSqlDWTable",
    "typeProperties": {"schema": "dbo", "table": "sales"}
  }
}
""",
    "dataset/ds_curated_sales.json": """{
  "name": "ds_curated_sales",
  "properties": {
    "linkedServiceName": {"referenceName": "ls_adls_curated", "type": "LinkedServiceReference"},
    "type": "Parquet",
    "typeProperties": {"location": {"type": "AzureBlobFSLocation", "fileSystem": "curated", "folderPath": "sales"}}
  }
}
""",
    "dataset/ds_archive.json": """{
  "name": "ds_archive",
  "properties": {
    "linkedServiceName": {"referenceName": "ls_blob_archive", "type": "LinkedServiceReference"},
    "type": "Parquet",
    "typeProperties": {"location": {"type": "AzureBlobStorageLocation", "container": "archive"}}
  }
}
""",
    "dataset/ds_finance_budget.json": """{
  "name": "ds_finance_budget",
  "properties": {
    "linkedServiceName": {"referenceName": "ls_sharepoint_finance", "type": "LinkedServiceReference"},
    "type": "SharePointOnlineListResource",
    "typeProperties": {"listName": "Budget"}
  }
}
""",
    "pipeline/pl_ingest_sales.json": """{
  "name": "pl_ingest_sales",
  "properties": {
    "activities": [
      {
        "name": "CopyRawToDw",
        "type": "Copy",
        "inputs": [{"referenceName": "ds_raw_sales", "type": "DatasetReference"}],
        "outputs": [{"referenceName": "ds_dw_sales", "type": "DatasetReference"}],
        "typeProperties": {"source": {"type": "ParquetSource"}, "sink": {"type": "SqlDWSink"}}
      },
      {
        "name": "TransformSales",
        "type": "DatabricksNotebook",
        "dependsOn": [{"activity": "CopyRawToDw", "dependencyConditions": ["Succeeded"]}],
        "linkedServiceName": {"referenceName": "ls_databricks", "type": "LinkedServiceReference"},
        "typeProperties": {"notebookPath": "/Repos/data/databricks-lakehouse/notebooks/transform_sales"}
      },
      {
        "name": "NotifyCatalogApi",
        "type": "WebActivity",
        "dependsOn": [{"activity": "TransformSales", "dependencyConditions": ["Succeeded"]}],
        "typeProperties": {
          "url": "https://api.acme.test/catalog/refresh",
          "method": "POST",
          "body": {"source": "adf"},
          "authentication": {
            "type": "ServicePrincipal",
            "userTenant": "{{GUID:tenant}}",
            "username": "{{GUID:adf-api-sp}}",
            "resource": "api://catalog-api",
            "password": {"type": "AzureKeyVaultSecret", "store": KVSTORE, "secretName": "catalog-api-sp-secret"}
          }
        }
      },
      {
        "name": "RefreshPowerBi",
        "type": "WebActivity",
        "dependsOn": [{"activity": "NotifyCatalogApi", "dependencyConditions": ["Succeeded"]}],
        "typeProperties": {
          "url": "https://api.powerbi.com/v1.0/myorg/groups/sales/datasets/daily/refreshes",
          "method": "POST",
          "authentication": {"type": "MSI", "resource": "https://analysis.windows.net/powerbi/api"}
        }
      }
    ]
  }
}
""".replace("KVSTORE", _KV_STORE),
    "pipeline/pl_archive_sales.json": """{
  "name": "pl_archive_sales",
  "properties": {
    "activities": [
      {
        "name": "CopyCuratedToArchive",
        "type": "Copy",
        "inputs": [{"referenceName": "ds_curated_sales", "type": "DatasetReference"}],
        "outputs": [{"referenceName": "ds_archive", "type": "DatasetReference"}],
        "typeProperties": {"source": {"type": "ParquetSource"}, "sink": {"type": "ParquetSink"}}
      }
    ]
  }
}
""",
    "pipeline/pl_finance_budget.json": """{
  "name": "pl_finance_budget",
  "properties": {
    "activities": [
      {
        "name": "CopyBudgetList",
        "type": "Copy",
        "inputs": [{"referenceName": "ds_finance_budget", "type": "DatasetReference"}],
        "outputs": [{"referenceName": "ds_curated_sales", "type": "DatasetReference"}],
        "typeProperties": {"source": {"type": "SharePointOnlineListSource"}, "sink": {"type": "ParquetSink"}}
      }
    ]
  }
}
""",
    "pipeline/pl_master_daily.json": """{
  "name": "pl_master_daily",
  "properties": {
    "activities": [
      {
        "name": "RunIngest",
        "type": "ExecutePipeline",
        "typeProperties": {"pipeline": {"referenceName": "pl_ingest_sales", "type": "PipelineReference"}, "waitOnCompletion": true}
      },
      {
        "name": "RunArchive",
        "type": "ExecutePipeline",
        "dependsOn": [{"activity": "RunIngest", "dependencyConditions": ["Succeeded"]}],
        "typeProperties": {"pipeline": {"referenceName": "pl_archive_sales", "type": "PipelineReference"}, "waitOnCompletion": true}
      }
    ]
  }
}
""",
    "trigger/tr_daily_0500.json": """{
  "name": "tr_daily_0500",
  "properties": {
    "type": "ScheduleTrigger",
    "runtimeState": "Started",
    "typeProperties": {"recurrence": {"frequency": "Day", "interval": 1, "startTime": "2026-01-01T05:00:00Z", "timeZone": "UTC"}},
    "pipelines": [{"pipelineReference": {"referenceName": "pl_master_daily", "type": "PipelineReference"}}]
  }
}
""",
    "deploy/ARMTemplateParametersForFactory.json": """{
  "$schema": "https://schema.management.azure.com/schemas/2015-01-01/deploymentParameters.json#",
  "contentVersion": "1.0.0.0",
  "parameters": {
    "factoryName": {"value": "adf-acme-dataplatform"},
    "ls_sql_dw_servicePrincipalKey": {"value": ""},
    "ls_sql_dw_properties_typeProperties_servicePrincipalId": {"value": "{{GUID:adf-sql-sp}}"},
    "ls_adls_raw_properties_typeProperties_servicePrincipalId": {"value": "{{GUID:adf-storage-sp}}"}
  }
}
""",
    "azure-pipelines/adf-deploy.yml": """trigger: none

pool:
  vmImage: windows-latest

steps:
  - task: AzurePowerShell@5
    displayName: Stop the triggers
    inputs:
      azureSubscription: sc-adf-deploy
      ScriptType: InlineScript
      Inline: |
        Get-AzDataFactoryV2Trigger -ResourceGroupName rg-dataplatform -DataFactoryName adf-acme-dataplatform |
          Stop-AzDataFactoryV2Trigger -Force
      azurePowerShellVersion: LatestVersion
  - task: AzureResourceManagerTemplateDeployment@3
    displayName: Deploy the factory
    inputs:
      deploymentScope: Resource Group
      azureResourceManagerConnection: sc-adf-deploy
      subscriptionId: {{GUID:sub-data}}
      resourceGroupName: rg-dataplatform
      location: West Europe
      csmFile: deploy/ARMTemplateForFactory.json
      csmParametersFile: deploy/ARMTemplateParametersForFactory.json
""",
}

ADF_FEATURE = {
    "linkedService/ls_adls_raw.json": """{
  "name": "ls_adls_raw",
  "properties": {
    "type": "AzureBlobFS",
    "annotations": [],
    "typeProperties": {
      "url": "https://acmelakeraw.dfs.core.windows.net/",
      "credential": {"referenceName": "cred_uami_dataplatform", "type": "CredentialReference"}
    }
  }
}
""",
    "linkedService/ls_sql_dw.json": """{
  "name": "ls_sql_dw",
  "properties": {
    "type": "AzureSqlDW",
    "annotations": [],
    "typeProperties": {
      "connectionString": "Integrated Security=False;Encrypt=True;Connection Timeout=30;Data Source=acme-dw.database.windows.net;Initial Catalog=salesdw",
      "authenticationType": "SystemAssignedManagedIdentity",
      "servicePrincipalId": "{{GUID:adf-sql-sp}}"
    }
  }
}
""",
}

PLATFORM_MAIN: dict[str, str] = {
    "infra/terraform/providers.tf": """terraform {
  required_providers {
    azurerm = {
      source  = "hashicorp/azurerm"
      version = "~> 4.0"
    }
    azuread = {
      source  = "hashicorp/azuread"
      version = "~> 3.0"
    }
  }

  backend "azurerm" {
    resource_group_name  = "rg-tfstate"
    storage_account_name = "acmetfstate"
    container_name       = "platform"
    key                  = "platform.tfstate"
    use_oidc             = true
    use_azuread_auth     = true
  }
}

provider "azurerm" {
  features {}
  subscription_id = var.subscription_id
  tenant_id       = var.tenant_id
  client_id       = var.deploy_client_id
  client_secret   = var.deploy_client_secret
}

provider "azuread" {
  tenant_id     = var.tenant_id
  client_id     = var.deploy_client_id
  client_secret = var.deploy_client_secret
}
""",
    "infra/terraform/variables.tf": """variable "subscription_id" {
  type = string
}

variable "tenant_id" {
  type = string
}

variable "deploy_client_id" {
  description = "Client ID of the platform deployment service principal"
  type        = string
}

variable "deploy_client_secret" {
  description = "Client secret of the platform deployment service principal"
  type        = string
  sensitive   = true
}

variable "resource_group" {
  type    = string
  default = "rg-platform"
}

variable "location" {
  type    = string
  default = "westeurope"
}
""",
    "infra/terraform/identity.tf": """resource "azuread_application" "orders_api" {
  display_name = "orders-api"
}

resource "azuread_service_principal" "orders_api" {
  client_id = azuread_application.orders_api.client_id
}

resource "azuread_application_password" "orders_api" {
  application_id = azuread_application.orders_api.id
  display_name   = "orders-api-secret"
  end_date       = "2027-06-30T00:00:00Z"
}

resource "azurerm_key_vault_secret" "orders_api_secret" {
  name         = "orders-api-sp-secret"
  value        = azuread_application_password.orders_api.value
  key_vault_id = azurerm_key_vault.platform.id
}

resource "azurerm_role_assignment" "orders_api_servicebus" {
  scope                = azurerm_servicebus_namespace.platform.id
  role_definition_name = "Azure Service Bus Data Receiver"
  principal_id         = azuread_service_principal.orders_api.object_id
}

resource "azurerm_user_assigned_identity" "orders_api" {
  name                = "uami-orders-api"
  resource_group_name = var.resource_group
  location            = var.location
}

resource "azurerm_role_assignment" "orders_api_mi_storage" {
  scope                = azurerm_storage_account.archive.id
  role_definition_name = "Storage Blob Data Contributor"
  principal_id         = azurerm_user_assigned_identity.orders_api.principal_id
}

resource "azurerm_federated_identity_credential" "orders_api_aks" {
  name                = "orders-api-aks"
  resource_group_name = var.resource_group
  parent_id           = azurerm_user_assigned_identity.orders_api.id
  audience            = ["api://AzureADTokenExchange"]
  issuer              = azurerm_kubernetes_cluster.platform.oidc_issuer_url
  subject             = "system:serviceaccount:orders:orders-api"
}
""",
    "infra/bicep/reporting.bicep": """@secure()
param sqlSpClientSecret string
param sqlSpClientId string = '{{GUID:reporting-sp}}'

resource factory 'Microsoft.DataFactory/factories@2018-06-01' existing = {
  name: 'adf-acme-platform'
}

resource lsReportingSql 'Microsoft.DataFactory/factories/linkedservices@2018-06-01' = {
  parent: factory
  name: 'ls_reporting_sql'
  properties: {
    type: 'AzureSqlDatabase'
    typeProperties: {
      connectionString: 'Data Source=acme-reporting.database.windows.net;Initial Catalog=reporting'
      servicePrincipalId: sqlSpClientId
      servicePrincipalKey: {
        type: 'SecureString'
        value: sqlSpClientSecret
      }
      tenant: tenant().tenantId
    }
  }
}

resource reportingIdentity 'Microsoft.ManagedIdentity/userAssignedIdentities@2023-01-31' = {
  name: 'uami-reporting'
  location: resourceGroup().location
}
""",
    "infra/arm/aks-legacy.json": """{
  "$schema": "https://schema.management.azure.com/schemas/2019-04-01/deploymentTemplate.json#",
  "contentVersion": "1.0.0.0",
  "parameters": {
    "aksSpClientId": {"type": "string"},
    "aksSpSecret": {"type": "securestring"}
  },
  "resources": [
    {
      "type": "Microsoft.ContainerService/managedClusters",
      "apiVersion": "2024-02-01",
      "name": "aks-legacy-batch",
      "location": "[resourceGroup().location]",
      "properties": {
        "dnsPrefix": "legacybatch",
        "servicePrincipalProfile": {
          "clientId": "[parameters('aksSpClientId')]",
          "secret": "[parameters('aksSpSecret')]"
        },
        "agentPoolProfiles": [{"name": "system", "count": 2, "vmSize": "Standard_D4ds_v5", "mode": "System"}]
      }
    }
  ]
}
""",
    "pipelines/infra-deploy.yml": """trigger:
  branches:
    include:
      - main
  paths:
    include:
      - infra/*

variables:
  - group: platform-sp-secrets

stages:
  - stage: plan
    jobs:
      - job: terraform
        pool:
          vmImage: ubuntu-latest
        steps:
          - script: |
              terraform init
              terraform plan -out tfplan
            workingDirectory: infra/terraform
            displayName: Terraform plan
            env:
              ARM_CLIENT_ID: $(platformDeployClientId)
              ARM_CLIENT_SECRET: $(platformDeployClientSecret)
              ARM_TENANT_ID: {{GUID:tenant}}
              ARM_SUBSCRIPTION_ID: {{GUID:sub-platform}}
          - template: templates/arm-deploy.yml
            parameters:
              serviceConnection: sc-platform-cert
  - stage: apply
    dependsOn: plan
    jobs:
      - deployment: apply
        environment: platform-prod
        pool:
          vmImage: ubuntu-latest
        strategy:
          runOnce:
            deploy:
              steps:
                - task: AzureCLI@2
                  displayName: Smoke test
                  inputs:
                    azureSubscription: sc-platform-prod
                    scriptType: pscore
                    scriptLocation: scriptPath
                    scriptPath: scripts/smoke-test.ps1
                    addSpnToEnvironment: true
                - task: AzureCLI@2
                  displayName: Purge the CDN
                  inputs:
                    azureSubscription: sc-platform-mi
                    scriptType: bash
                    scriptLocation: inlineScript
                    inlineScript: az cdn endpoint purge --resource-group rg-platform --profile-name cdn-acme --name web --content-paths "/*"
""",
    "pipelines/templates/arm-deploy.yml": """parameters:
  - name: serviceConnection
    type: string

steps:
  - task: AzureResourceManagerTemplateDeployment@3
    displayName: Deploy the legacy AKS cluster
    inputs:
      deploymentScope: Resource Group
      azureResourceManagerConnection: ${{ parameters.serviceConnection }}
      resourceGroupName: rg-legacy-batch
      location: West Europe
      csmFile: infra/arm/aks-legacy.json
      overrideParameters: -aksSpClientId $(aksSpClientId) -aksSpSecret $(aksSpSecret)
""",
    "scripts/smoke-test.ps1": """# Runs in the AzureCLI@2 task with addSpnToEnvironment: signs in again with the connection's secret.
$secure = ConvertTo-SecureString $env:servicePrincipalKey -AsPlainText -Force
$cred = New-Object System.Management.Automation.PSCredential($env:servicePrincipalId, $secure)
Connect-AzAccount -ServicePrincipal -Credential $cred -Tenant $env:tenantId
Get-AzResourceGroup -Name rg-platform
""",
    "scripts/bootstrap.sh": """#!/usr/bin/env bash
set -euo pipefail
# One-off environment bootstrap, run by the platform team.
az login --service-principal -u "$ARM_CLIENT_ID" -p "$ARM_CLIENT_SECRET" --tenant "$ARM_TENANT_ID"
az ad sp credential reset --id "$ORDERS_API_APP_ID" --years 1 --query password -o tsv > /dev/null
""",
    ".github/workflows/web-deploy.yml": """name: web-deploy

on:
  push:
    branches: [main]

permissions:
  id-token: write
  contents: read

jobs:
  deploy-legacy:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - uses: azure/login@v2
        with:
          creds: ${{ secrets.AZURE_CREDENTIALS }}
      - run: az webapp deploy --resource-group rg-platform --name app-acme-legacy --src-path dist.zip

  deploy:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - uses: azure/login@v2
        with:
          client-id: {{GUID:gh-deploy-mi}}
          tenant-id: {{GUID:tenant}}
          subscription-id: {{GUID:sub-platform}}
      - run: az webapp deploy --resource-group rg-platform --name app-acme-web --src-path dist.zip
""",
    "src/OrdersApi/Program.cs": """using Azure.Identity;
using Azure.Messaging.ServiceBus;
using Azure.Security.KeyVault.Secrets;

var builder = WebApplication.CreateBuilder(args);
var cfg = builder.Configuration;

// Service Bus: still signs in as the orders-api service principal
var sbCredential = new ClientSecretCredential(cfg["AzureAd:TenantId"], cfg["AzureAd:ClientId"], cfg["AzureAd:ClientSecret"]);
builder.Services.AddSingleton(new ServiceBusClient("acme-platform.servicebus.windows.net", sbCredential));

// Key Vault: already on the user-assigned managed identity
var kvCredential = new ManagedIdentityCredential(cfg["ManagedIdentityClientId"]);
builder.Services.AddSingleton(new SecretClient(new Uri("https://kv-acme-platform.vault.azure.net/"), kvCredential));

var app = builder.Build();
app.MapGet("/health", () => "ok");
app.Run();
""",
    "src/OrdersApi/appsettings.json": """{
  "AzureAd": {
    "Instance": "https://login.microsoftonline.com/",
    "TenantId": "{{GUID:tenant}}",
    "ClientId": "{{GUID:orders-api-sp}}",
    "ClientSecret": "{{SECRET:orders-api}}"
  },
  "ConnectionStrings": {
    "Orders": "Server=tcp:acme-orders.database.windows.net,1433;Database=orders;Authentication=Active Directory Service Principal;User Id={{GUID:orders-api-sp}};Password={{SECRET:orders-sql}};Encrypt=True"
  },
  "Logging": {"LogLevel": {"Default": "Information"}}
}
""",
    "src/OrdersApi/appsettings.Production.json": """{
  "ManagedIdentityClientId": "{{GUID:orders-api-mi}}",
  "ConnectionStrings": {
    "Orders": "Server=tcp:acme-orders.database.windows.net,1433;Database=orders;Authentication=Active Directory Managed Identity;User Id={{GUID:orders-api-mi}};Encrypt=True"
  }
}
""",
    "src/worker/servicebus_consumer.py": """import os

from azure.identity import ClientSecretCredential
from azure.servicebus import ServiceBusClient

credential = ClientSecretCredential(
    tenant_id=os.environ["AZURE_TENANT_ID"],
    client_id=os.environ["AZURE_CLIENT_ID"],
    client_secret=os.environ["AZURE_CLIENT_SECRET"],
)
client = ServiceBusClient("acme-platform.servicebus.windows.net", credential)


def receive(queue: str) -> list[str]:
    with client.get_queue_receiver(queue) as receiver:
        return [str(m) for m in receiver.receive_messages(max_message_count=10)]
""",
    "src/worker/blob_archiver.py": """from azure.identity import ManagedIdentityCredential
from azure.storage.blob import BlobServiceClient


def archive(container: str, name: str, data: bytes) -> None:
    client = BlobServiceClient("https://acmearchive.blob.core.windows.net", credential=ManagedIdentityCredential())
    client.get_blob_client(container, name).upload_blob(data, overwrite=True)
""",
    "src/web/src/storage.ts": """import { ClientSecretCredential } from "@azure/identity";
import { BlobServiceClient } from "@azure/storage-blob";

const credential = new ClientSecretCredential(
  process.env.AZURE_TENANT_ID!,
  process.env.AZURE_CLIENT_ID!,
  process.env.AZURE_CLIENT_SECRET!
);

export const blobs = new BlobServiceClient("https://acmeweb.blob.core.windows.net", credential);
""",
    "src/reporting/src/main/java/com/acme/reporting/KeyVaultConfig.java": """package com.acme.reporting;

import com.azure.identity.ClientCertificateCredential;
import com.azure.identity.ClientCertificateCredentialBuilder;
import com.azure.security.keyvault.secrets.SecretClient;
import com.azure.security.keyvault.secrets.SecretClientBuilder;

public class KeyVaultConfig {
    public SecretClient secretClient() {
        ClientCertificateCredential credential = new ClientCertificateCredentialBuilder()
            .tenantId(System.getenv("AZURE_TENANT_ID"))
            .clientId(System.getenv("REPORTING_CLIENT_ID"))
            .pemCertificate("/etc/certs/reporting-sp.pem")
            .build();
        return new SecretClientBuilder()
            .vaultUrl("https://kv-acme-platform.vault.azure.net/")
            .credential(credential)
            .buildClient();
    }
}
""",
    "src/reporting/src/main/resources/application.properties": """spring.application.name=reporting
spring.cloud.azure.credential.client-id={{GUID:reporting-sp}}
spring.cloud.azure.credential.client-certificate-path=/etc/certs/reporting-sp.pem
spring.cloud.azure.profile.tenant-id={{GUID:tenant}}
""",
    "vendor/azure-helpers/auth.py": """# Third-party helper (vendored): skipped by the scan.
from azure.identity import ClientSecretCredential
""",
    "docs/runbook.md": """# Platform runbook

To deploy by hand, sign in with the deployment service principal:

    az login --service-principal -u <client-id> -p <client-secret> --tenant <tenant-id>
""",
}

PLATFORM_DEVELOP = {
    "infra/terraform/providers.tf": """terraform {
  required_providers {
    azurerm = {
      source  = "hashicorp/azurerm"
      version = "~> 4.0"
    }
  }

  backend "azurerm" {
    resource_group_name  = "rg-tfstate"
    storage_account_name = "acmetfstate"
    container_name       = "platform"
    key                  = "platform.tfstate"
    use_oidc             = true
    use_azuread_auth     = true
  }
}

provider "azurerm" {
  features {}
  use_oidc        = true
  subscription_id = var.subscription_id
  tenant_id       = var.tenant_id
  client_id       = var.deploy_client_id
}
""",
    "src/worker/servicebus_consumer.py": """from azure.identity import ManagedIdentityCredential
from azure.servicebus import ServiceBusClient

client = ServiceBusClient("acme-platform.servicebus.windows.net", ManagedIdentityCredential())


def receive(queue: str) -> list[str]:
    with client.get_queue_receiver(queue) as receiver:
        return [str(m) for m in receiver.receive_messages(max_message_count=10)]
""",
}

# A small PNG (a 1x1 transparent pixel) so the demo shows a skipped binary file.
PNG_PIXEL = bytes.fromhex(
    "89504e470d0a1a0a0000000d4948445200000001000000010806000000"
    "1f15c4890000000d49444154789c63000100000500010d0a2db40000000049454e44ae426082")

# project -> repositories; branches map to (base files, changes); a change of None deletes the file.
CATALOG = [
    {"project": "DataPlatform", "description": "Lakehouse, Data Factory orchestration and data products.",
     "repos": [
         {"name": "databricks-lakehouse", "default": "main",
          "branches": {"main": (LAKEHOUSE_MAIN, {}), "develop": (LAKEHOUSE_MAIN, LAKEHOUSE_DEVELOP),
                       "release/2026.12": (LAKEHOUSE_MAIN, {})}},
         {"name": "adf-orchestration", "default": "main",
          "branches": {"main": (ADF_MAIN, {}), "feature/mi-linked-services": (ADF_MAIN, ADF_FEATURE)}},
         {"name": "ml-experiments", "default": "main", "disabled": True, "branches": {}},
     ]},
    {"project": "Platform", "description": "Shared infrastructure, deployment pipelines and platform services.",
     "repos": [
         {"name": "platform-services", "default": "main",
          "branches": {"main": (PLATFORM_MAIN, {}), "develop": (PLATFORM_MAIN, PLATFORM_DEVELOP)},
          "binary": {"assets/architecture.png": PNG_PIXEL}},
         {"name": "legacy-sftp", "default": None, "branches": {}},
     ]},
]

# Service connections per project, in the shape the Azure DevOps API returns (no secrets: the API never returns them).
SERVICE_CONNECTIONS = {
    "DataPlatform": [
        {"id": "{{GUID:sc-databricks-prod}}", "name": "sc-databricks-prod", "type": "azurerm",
         "authorization": {"scheme": "ServicePrincipal",
                           "parameters": {"serviceprincipalid": "{{GUID:dbx-deploy-sp}}", "tenantid": "{{GUID:tenant}}",
                                          "authenticationType": "spnKey"}},
         "data": {"creationMode": "Manual"}},
        {"id": "{{GUID:sc-adf-deploy}}", "name": "sc-adf-deploy", "type": "azurerm",
         "authorization": {"scheme": "WorkloadIdentityFederation",
                           "parameters": {"serviceprincipalid": "{{GUID:adf-deploy-mi}}", "tenantid": "{{GUID:tenant}}"}},
         "data": {"creationMode": "Manual", "identityType": "ManagedIdentity"}},
    ],
    "Platform": [
        {"id": "{{GUID:sc-platform-prod}}", "name": "sc-platform-prod", "type": "azurerm",
         "authorization": {"scheme": "ServicePrincipal",
                           "parameters": {"serviceprincipalid": "{{GUID:platform-deploy-sp}}",
                                          "tenantid": "{{GUID:tenant}}", "authenticationType": "spnKey"}},
         "data": {"creationMode": "Automatic"}},
        {"id": "{{GUID:sc-platform-cert}}", "name": "sc-platform-cert", "type": "azurerm",
         "authorization": {"scheme": "ServicePrincipal",
                           "parameters": {"serviceprincipalid": "{{GUID:platform-cert-sp}}",
                                          "tenantid": "{{GUID:tenant}}", "authenticationType": "spnCertificate"}},
         "data": {"creationMode": "Manual"}},
        {"id": "{{GUID:sc-platform-mi}}", "name": "sc-platform-mi", "type": "azurerm",
         "authorization": {"scheme": "ManagedServiceIdentity", "parameters": {"tenantid": "{{GUID:tenant}}"}},
         "data": {}},
    ],
}
