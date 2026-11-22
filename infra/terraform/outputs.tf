# Outputs and explicit local isolation assertions for parser-repair Terraform stack.

output "es_image_ref" {
  description = "Digest-pinned Elasticsearch image provisioned locally."
  value       = var.es_image_ref
}

output "eval_es_container_id" {
  description = "Local Docker container ID for eval-es."
  value       = docker_container.eval_es.id
}

output "sandbox_es_container_id" {
  description = "Local Docker container ID for sandbox-es."
  value       = docker_container.sandbox_es.id
}

output "eval_es_network_mode" {
  description = "Verified network isolation mode for eval-es (MUST be 'none')."
  value       = docker_container.eval_es.network_mode
}

output "sandbox_es_network_mode" {
  description = "Verified network isolation mode for sandbox-es (MUST be 'none')."
  value       = docker_container.sandbox_es.network_mode
}

output "es_memory_mb" {
  description = "Configured hard memory limit in MiB for both ES nodes."
  value       = var.es_memory_mb
}

output "mock_llm_endpoint" {
  description = "Loopback endpoint for optional mock-llm container (null when disabled)."
  value       = var.enable_mock_llm ? "http://127.0.0.1:${var.mock_llm_port}" : null
}
