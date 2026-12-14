# SPDX-License-Identifier: EPL-2.0

output "aws_region" {
  description = "AWS region hosting the private MicroK8s lab."
  value       = var.aws_region
}

output "vpc_id" {
  description = "ID of the isolated AWS VPC."
  value       = aws_vpc.this.id
}

output "private_subnet_id" {
  description = "ID of the private subnet hosting the MicroK8s instance."
  value       = aws_subnet.private.id
}

output "microk8s_instance_id" {
  description = "EC2 instance ID of the private Ubuntu 24.04 MicroK8s node."
  value       = aws_instance.microk8s.id
}

output "microk8s_private_ip" {
  description = "Private VPC IPv4 address of the MicroK8s control-plane node (reachable over AWS Client VPN)."
  value       = aws_instance.microk8s.private_ip
}

output "microk8s_worker_instance_ids" {
  description = "EC2 instance IDs of the private MicroK8s worker nodes."
  value       = aws_instance.microk8s_worker[*].id
}

output "microk8s_worker_private_ips" {
  description = "Private VPC IPv4 addresses of the MicroK8s worker nodes (reachable over AWS Client VPN)."
  value       = aws_instance.microk8s_worker[*].private_ip
}

output "efs_file_system_id" {
  description = "ID of the encrypted AWS EFS shared storage filesystem (null when enable_shared_efs = false)."
  value       = var.enable_shared_efs ? aws_efs_file_system.shared[0].id : null
}

output "efs_dns_name" {
  description = "NFSv4.1 DNS endpoint of the shared AWS EFS filesystem (null when enable_shared_efs = false)."
  value       = var.enable_shared_efs ? aws_efs_file_system.shared[0].dns_name : null
}

output "shared_nfs_ebs_volume_id" {
  description = "Encrypted gp3 EBS volume ID backing the private NFSv4 shared StorageClass (null when enable_shared_efs = true)."
  value       = var.enable_shared_efs ? null : aws_ebs_volume.shared_nfs[0].id
}

output "shared_storage_class" {
  description = "Default Kubernetes StorageClass shared across all MicroK8s nodes for cross-node workspace mobility."
  value       = "che-nfs-ext4"
}

output "bastion_public_ip" {
  description = "Public IPv4 address of the optional SSH bastion host (null when enable_bastion = false)."
  value       = var.enable_bastion ? aws_instance.bastion[0].public_ip : null
}

output "client_vpn_endpoint_id" {
  description = "ID of the Mutual-TLS AWS Client VPN endpoint (null when vpn_allowed_cidrs enables the /32 SG-locked OpenVPN gateway)."
  value       = local.use_ip_locked_vpn_gateway ? null : aws_ec2_client_vpn_endpoint.this[0].id
}

output "vpn_gateway_public_ip" {
  description = "Public IPv4 address of the /32 Security-Group-locked Mutual-TLS OpenVPN gateway (null when vpn_allowed_cidrs is empty)."
  value       = local.use_ip_locked_vpn_gateway ? aws_instance.vpn_gateway[0].public_ip : null
}

output "vpn_allowed_cidrs" {
  description = "Operator IPv4 CIDRs permitted to connect to the /32 Security-Group-locked OpenVPN gateway."
  value       = var.vpn_allowed_cidrs
}

output "ovpn_config_path" {
  description = "Absolute local path to the generated 0600 OpenVPN mutual-TLS client configuration (.ovpn)."
  value       = abspath(local_sensitive_file.ovpn_config.filename)
}

output "ssh_private_key_path" {
  description = "Absolute local path to the generated 0600 ED25519 SSH private key for host administration."
  value       = abspath(local_sensitive_file.ssh_private_key.filename)
}

output "console_url" {
  description = "Private URL of the Che Enterprise Cloud Console (:18088) over AWS Client VPN."
  value       = "http://${aws_instance.microk8s.private_ip}:18088"
}

output "ssh_relay_url" {
  description = "Private URL of the stateless HTTP-101 Upgrade SSH Relay gateway (:18092)."
  value       = "http://${aws_instance.microk8s.private_ip}:18092"
}

output "ssh_ca_url" {
  description = "Private URL of the Ed25519 SSH Certificate Authority (:18080)."
  value       = "http://${aws_instance.microk8s.private_ip}:18080"
}

output "bootstrap_admin_email" {
  description = "Initial platform administrator email seeded into Che Console."
  value       = var.bootstrap_admin_email
}

output "bootstrap_admin_password" {
  description = "Cryptographically generated bootstrap administrator password (inspect via: terraform output -raw bootstrap_admin_password)."
  value       = random_password.admin_password.result
  sensitive   = true
}

output "bootstrap_dev_email" {
  description = "Initial local developer email seeded into Che Console (non-admin)."
  value       = var.bootstrap_dev_email
}

output "bootstrap_dev_password" {
  description = "Cryptographically generated bootstrap developer password (inspect via: terraform output -raw bootstrap_dev_password)."
  value       = random_password.dev_password.result
  sensitive   = true
}

output "ssh_relay_token" {
  description = "Bearer token authenticating workstation che-ssh-proxy tunnels at the :18092 SSH Relay edge."
  value       = random_password.ssh_relay_token.result
  sensitive   = true
}

output "scim_bearer_token" {
  description = "Bearer token authenticating enterprise IdP SCIM 2.0 provisioning requests."
  value       = random_password.scim_bearer_token.result
  sensitive   = true
}

output "internal_api_token" {
  description = "Loopback service-to-service X-Che-Internal-Token shared between che-console, che-ssh-relay, and che-lifecycle-controller."
  value       = random_password.internal_api_token.result
  sensitive   = true
}
