# infra/main.tf — PayFlow GCP Infrastructure (durcie, C5)

terraform {
  required_version = ">= 1.5.0"
  required_providers {
    google = {
      source  = "hashicorp/google"
      version = "~> 5.0"
    }
  }
}

provider "google" {
  project = "payflow-fintech-prod"
  region  = "europe-west1"
}

# 1. Bucket des factures : prive, versionne, journalise
resource "google_storage_bucket" "payflow_invoices" {
  name                        = "payflow-fintech-invoices-prod"
  location                    = "EU"
  force_destroy               = false
  uniform_bucket_level_access = true
  public_access_prevention    = "enforced"

  versioning {
    enabled = true
  }

  logging {
    log_bucket = google_storage_bucket.payflow_access_logs.name
  }
}

# Bucket qui recoit les journaux d'acces du bucket des factures
resource "google_storage_bucket" "payflow_access_logs" {
  # checkov:skip=CKV_GCP_62:Bucket de journaux : il ne peut pas se journaliser lui-meme (boucle). Valide par Dayen et Youssouf le 13/12/2026, revue le 13/06/2027.
  name                        = "payflow-fintech-access-logs-prod"
  location                    = "EU"
  force_destroy               = false
  uniform_bucket_level_access = true
  public_access_prevention    = "enforced"

  versioning {
    enabled = true
  }
}

# 2. Pare-feu : SSH seulement depuis Google IAP, plus de PostgreSQL ouvert
resource "google_compute_firewall" "allow_ssh_from_iap" {
  name    = "payflow-allow-ssh-iap"
  network = "default"

  allow {
    protocol = "tcp"
    ports    = ["22"]
  }

  source_ranges = ["35.235.240.0/20"]
}

# 3. Cloud SQL : IP privee, TLS obligatoire, sauvegardes, journaux d'audit
resource "google_sql_database_instance" "payflow_db" {
  name                = "payflow-postgres-prod"
  database_version    = "POSTGRES_18"
  region              = "europe-west1"
  deletion_protection = true

  settings {
    tier    = "db-f1-micro"
    edition = "ENTERPRISE"
    
    ip_configuration {
      ipv4_enabled    = false
      private_network = "projects/payflow-fintech-prod/global/networks/default"
      ssl_mode        = "TRUSTED_CLIENT_CERTIFICATE_REQUIRED"
    }

    backup_configuration {
      enabled                        = true
      point_in_time_recovery_enabled = true
    }

    database_flags {
      name  = "log_checkpoints"
      value = "on"
    }
    database_flags {
      name  = "log_connections"
      value = "on"
    }
    database_flags {
      name  = "log_disconnections"
      value = "on"
    }
    database_flags {
      name  = "log_lock_waits"
      value = "on"
    }
    database_flags {
      name  = "log_duration"
      value = "on"
    }
    database_flags {
      name  = "log_hostname"
      value = "on"
    }
    database_flags {
      name  = "log_min_error_statement"
      value = "error"
    }
    database_flags {
      name  = "log_error_verbosity"
      value = "default"
    }
    database_flags {
      name  = "log_statement"
      value = "ddl"
    }
    database_flags {
      name  = "log_min_duration_statement"
      value = "-1"
    }
    database_flags {
      name  = "cloudsql.enable_pgaudit"
      value = "on"
    }
  }
}