# public_ip and instance_id stay plain. They are not secrets: the address is
# what attackers connect to, and the OCID is useless without credentials.
# Marking them sensitive would only hide them from the operator who needs
# them after an apply. operator_ssh_command is different: it names the
# operator's SSH port, which is the one thing the honeypot ports are there to
# draw attention away from.
output "public_ip" {
  description = "Public address of the sensor. Never commit this value."
  value       = oci_core_public_ip.arapuca.ip_address
}

output "public_ipv6" {
  description = "IPv6 address of the sensor, empty unless enable_ipv6. Never commit this value."
  value       = var.enable_ipv6 ? oci_core_ipv6.arapuca[0].ip_address : ""
}

output "instance_id" {
  description = "OCID of the instance, for the OCI CLI and the console."
  value       = oci_core_instance.arapuca.id
}

output "operator_ssh_command" {
  description = "How to reach the operator account once cloud-init has finished."
  sensitive   = true
  value       = "ssh -p ${var.operator_ssh_port} ubuntu@${oci_core_public_ip.arapuca.ip_address}"
}

output "honeypot_ports_open" {
  description = "Whether 22 and 80 are exposed. False until the container is running."
  value       = var.expose_honeypot_ports
}

output "ansible_inventory" {
  description = "Inventory fragment for the Ansible playbook. Write it to a file that is git ignored."
  sensitive   = true
  value       = <<-EOT
    all:
      hosts:
        arapuca:
          ansible_host: ${oci_core_public_ip.arapuca.ip_address}
          ansible_port: ${var.operator_ssh_port}
          ansible_user: ubuntu
  EOT
}
