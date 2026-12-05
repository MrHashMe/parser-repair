# Declarative local sandbox infrastructure variables (MAAI-7102-002).

variable "docker_host" {
  description = "Optional local Docker daemon socket or named pipe (null uses platform default)."
  type        = string
  default     = null
}

# Required for plan/apply. Obtain the local image's immutable RepoDigest with docker inspect.
variable "es_image_ref" {
  description = "Verified Elasticsearch 9.5.5 RepoDigest for the intended host platform."
  type        = string
  nullable    = false

  validation {
    condition     = can(regex("^docker\\.elastic\\.co/elasticsearch/elasticsearch(:9\\.5\\.5)?@sha256:[0-9a-f]{64}$", var.es_image_ref)) && !can(regex("000000000000", var.es_image_ref))
    error_message = "es_image_ref MUST be pinned by immutable @sha256:<64hex> digest (and replaced with a real pulled digest without `000000000000` placeholder substrings before `terraform apply`)."
  }
}

variable "es_memory_mb" {
  description = "Hard memory limit in MiB for each local Elasticsearch container (--memory 3g = 3072)."
  type        = number
  default     = 3072

  validation {
    condition     = var.es_memory_mb >= 1024 && var.es_memory_mb <= 8192
    error_message = "es_memory_mb must be between 1024 and 8192 MiB."
  }
}

variable "es_java_opts" {
  description = "JVM heap flags for single-node local Elasticsearch containers."
  type        = string
  default     = "-Xms1536m -Xmx1536m"
}

variable "tmpfs_mode" {
  description = "Decimal permissions for /run/cm4 tmpfs mount (448 = octal 0700)."
  type        = number
  default     = 448

  validation {
    condition     = var.tmpfs_mode == 448
    error_message = "tmpfs_mode MUST be 448 (octal 0700) to protect ephemeral role curlrc files."
  }
}

variable "tmpfs_size_bytes" {
  description = "Maximum size in bytes of the /run/cm4 ephemeral tmpfs mount (16 MiB)."
  type        = number
  default     = 16777216
}

variable "eval_es_name" {
  description = "Container name for Service 3 (eval-es, read + G5 simulation only)."
  type        = string
  default     = "eval-es"
}

variable "sandbox_es_name" {
  description = "Container name for Service 4 (sandbox-es, sole C9 activation target)."
  type        = string
  default     = "sandbox-es"
}

variable "enable_mock_llm" {
  description = "Optionally provision a loopback-only Tier-1 mock-llm container on 127.0.0.1:8080."
  type        = bool
  default     = false
}

variable "mock_llm_image_ref" {
  description = "Base Python 3.11-slim image used when enable_mock_llm is true (Tier-2 note: floating tag pending @sha256 digest pin on live Mac pull)."
  type        = string
  default     = "python:3.11-slim"
}

variable "mock_llm_port" {
  description = "Loopback host port for optional Tier-1 mock-llm container."
  type        = number
  default     = 8080
}
