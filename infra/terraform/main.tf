# Declarative local-only Elasticsearch sandbox topology (ADR-011 / ADR-018 / ADR-032).
# Enforces network_mode = "none", memory = 3072 MiB, tmpfs /run/cm4 (mode 0700 = 448),
# zero published host ports, and zero persistent volumes on both ES nodes.
# Note: with xpack.security.enabled=true, readiness probes accept HTTP 200 or 401 over
# container-local HTTPS/HTTP (never embedding cleartext ES passwords in IaC).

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
      mode       = var.tmpfs_mode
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
      mode       = var.tmpfs_mode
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
  user    = "1000:1000"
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
    <<-PY
import http.server, json
class H(http.server.BaseHTTPRequestHandler):
    def _send(self, code, obj):
        raw = json.dumps(obj).encode("utf-8")
        self.send_response(code)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(raw)))
        self.end_headers()
        self.wfile.write(raw)
    def do_GET(self):
        self._send(200, {"status": "ok", "mode": "mock"})
    def do_POST(self):
        n = min(int(self.headers.get("Content-Length", "0") or "0"), 262144)
        body = self.rfile.read(n) if n > 0 else b"{}"
        try:
            req = json.loads(body.decode("utf-8"))
        except Exception:
            req = {}
        path = self.path.rstrip("/")
        if path == "/tokenize":
            txt = str(req.get("content", "")) if isinstance(req, dict) else ""
            self._send(200, {"count": max(1, len(txt.split()))})
        elif path == "/v1/chat/completions":
            msg = json.dumps({"schema_version": "1.0.0", "kind": "abstain", "abstention_reason": {"code": "out_of_scope_processor", "text": "mock compose llm"}})
            self._send(200, {"choices": [{"message": {"role": "assistant", "content": msg}, "finish_reason": "stop"}], "usage": {"prompt_tokens": 16, "completion_tokens": 12, "total_tokens": 28}, "timings": {"prompt_ms": 5.0, "predicted_ms": 5.0, "predicted_per_second": 2400.0}})
        else:
            self._send(404, {"error": "not_found"})
http.server.ThreadingHTTPServer(("0.0.0.0", 8080), H).serve_forever()
PY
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
