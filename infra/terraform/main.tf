# Declarative local-only Elasticsearch sandbox topology (ADR-011 / ADR-018 / ADR-032).
# Enforces network_mode = "none", memory = 3072 MiB, tmpfs /run/cm4 (mode 0700 = 448),
# zero published host ports, and zero persistent volumes on both ES nodes.

locals {
  es_common_env = [
    "discovery.type=single-node",
    "xpack.security.enabled=true",
    "ingest.geoip.downloader.enabled=false",
    "xpack.ml.enabled=false",
    "ES_JAVA_OPTS=${var.es_java_opts}",
  ]
}

resource "docker_image" "es_pinned" {
  name         = var.es_image_ref
  keep_locally = true
}

resource "docker_container" "eval_es" {
  name         = var.eval_es_name
  image        = docker_image.es_pinned.image_id
  network_mode = "none"
  memory       = var.es_memory_mb
  restart      = "unless-stopped"

  env = local.es_common_env

  mounts {
    type   = "tmpfs"
    target = "/run/cm4"
    tmpfs_options {
      mode       = 448
      size_bytes = var.tmpfs_size_bytes
    }
  }

  labels {
    label = "maai.project"
    value = "parser-repair"
  }

  labels {
    label = "maai.service"
    value = "eval-es"
  }

  labels {
    label = "maai.zone"
    value = "Z3-eval"
  }
}

resource "docker_container" "sandbox_es" {
  name         = var.sandbox_es_name
  image        = docker_image.es_pinned.image_id
  network_mode = "none"
  memory       = var.es_memory_mb
  restart      = "unless-stopped"

  env = local.es_common_env

  mounts {
    type   = "tmpfs"
    target = "/run/cm4"
    tmpfs_options {
      mode       = 448
      size_bytes = var.tmpfs_size_bytes
    }
  }

  labels {
    label = "maai.project"
    value = "parser-repair"
  }

  labels {
    label = "maai.service"
    value = "sandbox-es"
  }

  labels {
    label = "maai.zone"
    value = "Z3-Z5-sandbox"
  }
}

resource "docker_image" "mock_llm" {
  count        = var.enable_mock_llm ? 1 : 0
  name         = var.mock_llm_image_ref
  keep_locally = true
}

resource "docker_container" "mock_llm" {
  count   = var.enable_mock_llm ? 1 : 0
  name    = "mock-llm"
  image   = docker_image.mock_llm[0].image_id
  memory  = 512
  restart = "unless-stopped"

  ports {
    ip       = "127.0.0.1"
    internal = 8080
    external = var.mock_llm_port
  }

  command = [
    "python",
    "-c",
    "import http.server, json; H=type('H',(http.server.BaseHTTPRequestHandler,),{'do_GET':lambda s:(s.send_response(200),s.send_header('Content-Type','application/json'),s.end_headers(),s.wfile.write(b'{\"status\":\"ok\",\"mode\":\"mock\"}'))}); http.server.HTTPServer(('0.0.0.0',8080),H).serve_forever()",
  ]

  labels {
    label = "maai.project"
    value = "parser-repair"
  }

  labels {
    label = "maai.service"
    value = "mock-llm"
  }
}
