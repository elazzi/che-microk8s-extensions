# SPDX-License-Identifier: EPL-2.0

data "aws_ami" "ubuntu_2404" {
  most_recent = true
  owners      = ["099720109477"] # Canonical official AWS account ID

  filter {
    name   = "name"
    values = ["ubuntu/images/hvm-ssd-gp3/ubuntu-noble-24.04-amd64-server-*"]
  }

  filter {
    name   = "virtualization-type"
    values = ["hvm"]
  }

  filter {
    name   = "architecture"
    values = ["x86_64"]
  }

  filter {
    name   = "root-device-type"
    values = ["ebs"]
  }
}

# ---------------------------------------------------------------------------
# Per-Deployment Cryptographic Secrets (Zero Hardcoded Credentials)
# ---------------------------------------------------------------------------

resource "random_password" "admin_password" {
  length  = 32
  special = false
}

resource "random_password" "dev_password" {
  length  = 32
  special = false
}

resource "random_password" "postgres_password" {
  length  = 32
  special = false
}

resource "random_password" "internal_api_token" {
  length  = 48
  special = false
}

resource "random_password" "ssh_relay_token" {
  length  = 48
  special = false
}

resource "random_password" "scim_bearer_token" {
  length  = 48
  special = false
}

resource "random_password" "policy_stamp_secret" {
  length  = 48
  special = false
}

# ---------------------------------------------------------------------------
# Private Ubuntu 24.04 LTS MicroK8s Enterprise Workload Node (PublicIP: None)
# ---------------------------------------------------------------------------

resource "aws_instance" "microk8s" {
  ami                         = data.aws_ami.ubuntu_2404.id
  instance_type               = var.microk8s_instance_type
  subnet_id                   = aws_subnet.private.id
  vpc_security_group_ids      = [aws_security_group.microk8s_private.id]
  key_name                    = aws_key_pair.lab.key_name
  associate_public_ip_address = false
  user_data_replace_on_change = true

  # IMDSv2 strictly required with hop limit 1 so pods inside MicroK8s cannot reach EC2 metadata.
  metadata_options {
    http_endpoint               = "enabled"
    http_tokens                 = "required"
    http_put_response_hop_limit = 1
    instance_metadata_tags      = "disabled"
  }

  root_block_device {
    volume_type           = "gp3"
    volume_size           = var.microk8s_root_volume_gib
    iops                  = 3000
    throughput            = 125
    encrypted             = true
    delete_on_termination = true
  }

  user_data_base64 = base64gzip(templatefile("${path.module}/templates/cloud-init.sh.tftpl", {
    che_release_version       = var.che_release_version
    microk8s_channel          = var.microk8s_channel
    openvscode_version        = var.openvscode_version
    copilot_enterprise_domain = var.copilot_enterprise_domain
    bootstrap_admin_email     = var.bootstrap_admin_email
    bootstrap_admin_password  = random_password.admin_password.result
    bootstrap_dev_email       = var.bootstrap_dev_email
    bootstrap_dev_password    = random_password.dev_password.result
    efs_dns_name              = var.enable_shared_efs ? aws_efs_file_system.shared[0].dns_name : ""
    private_subnet_cidr       = var.private_subnet_cidr
    postgres_password         = random_password.postgres_password.result
    internal_api_token        = random_password.internal_api_token.result
    ssh_relay_token           = random_password.ssh_relay_token.result
    scim_bearer_token         = random_password.scim_bearer_token.result
    policy_stamp_secret       = random_password.policy_stamp_secret.result
  }))

  depends_on = [
    aws_nat_gateway.this,
    aws_route_table_association.private,
    aws_efs_mount_target.private,
  ]

  tags = {
    Name = "${var.project_name}-microk8s-1"
    Role = "microk8s-control-and-workspace-node"
  }
}

# ---------------------------------------------------------------------------
# Private Ubuntu 24.04 LTS MicroK8s Worker Nodes (PublicIP: None, EFS Shared Storage)
# ---------------------------------------------------------------------------

resource "aws_instance" "microk8s_worker" {
  count = var.microk8s_worker_count

  ami                         = data.aws_ami.ubuntu_2404.id
  instance_type               = var.microk8s_worker_instance_type
  subnet_id                   = aws_subnet.private.id
  vpc_security_group_ids      = [aws_security_group.microk8s_private.id]
  key_name                    = aws_key_pair.lab.key_name
  associate_public_ip_address = false
  user_data_replace_on_change = false

  metadata_options {
    http_endpoint               = "enabled"
    http_tokens                 = "required"
    http_put_response_hop_limit = 1
    instance_metadata_tags      = "disabled"
  }

  root_block_device {
    volume_type           = "gp3"
    volume_size           = var.microk8s_root_volume_gib
    iops                  = 3000
    throughput            = 125
    encrypted             = true
    delete_on_termination = true
  }

  user_data_base64 = base64gzip(templatefile("${path.module}/templates/worker-cloud-init.sh.tftpl", {
    che_release_version = var.che_release_version
    microk8s_channel    = var.microk8s_channel
    efs_dns_name        = var.enable_shared_efs ? aws_efs_file_system.shared[0].dns_name : ""
    nfs_server_ip       = aws_instance.microk8s.private_ip
  }))

  depends_on = [
    aws_nat_gateway.this,
    aws_route_table_association.private,
    aws_efs_mount_target.private,
  ]

  tags = {
    Name = "${var.project_name}-microk8s-worker-${count.index + 1}"
    Role = "microk8s-worker-node"
  }
}

# ---------------------------------------------------------------------------
# Optional /32-Locked SSH Bastion Jump Host (disabled by default)
# ---------------------------------------------------------------------------

resource "aws_instance" "bastion" {
  count = var.enable_bastion ? 1 : 0

  ami                         = data.aws_ami.ubuntu_2404.id
  instance_type               = var.bastion_instance_type
  subnet_id                   = aws_subnet.public.id
  vpc_security_group_ids      = [aws_security_group.bastion[0].id]
  key_name                    = aws_key_pair.lab.key_name
  associate_public_ip_address = true

  metadata_options {
    http_endpoint               = "enabled"
    http_tokens                 = "required"
    http_put_response_hop_limit = 1
    instance_metadata_tags      = "disabled"
  }

  root_block_device {
    volume_type           = "gp3"
    volume_size           = 20
    encrypted             = true
    delete_on_termination = true
  }

  depends_on = [
    aws_internet_gateway.this,
    aws_route_table_association.public,
  ]

  tags = {
    Name = "${var.project_name}-bastion"
    Role = "ssh-bastion"
  }

  lifecycle {
    precondition {
      condition     = length(var.bastion_allowed_cidrs) > 0 && !contains(var.bastion_allowed_cidrs, "0.0.0.0/0")
      error_message = "When enable_bastion = true, bastion_allowed_cidrs must specify at least one explicit operator CIDR (e.g. x.x.x.x/32) and must never include 0.0.0.0/0."
    }
  }
}
