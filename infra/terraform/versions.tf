# Local-only Terraform configuration (ADR-018 / ADR-032 / NFR-4).
# Strictly uses kreuzwerker/docker against the local Docker daemon; zero cloud providers.

terraform {
  required_version = ">= 1.6.0"

  required_providers {
    docker = {
      source  = "kreuzwerker/docker"
      version = "~> 3.0"
    }
  }
}

provider "docker" {
  host = var.docker_host
}
