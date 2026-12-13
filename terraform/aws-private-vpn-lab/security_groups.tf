# SPDX-License-Identifier: EPL-2.0

locals {
  allowed_gateway_ports = {
    ssh = {
      port        = 22
      description = "Host OpenSSH administration"
    }
    ssh_ca = {
      port        = 18080
      description = "Che Ed25519 SSH Certificate Authority"
    }
    console = {
      port        = 18088
      description = "Che Enterprise Cloud Console and Web IDE proxy"
    }
    ssh_relay = {
      port        = 18092
      description = "Che Stateless HTTP-101 Upgrade SSH Relay"
    }
  }

  microk8s_allowed_source_sgs = concat(
    [aws_security_group.client_vpn.id],
    var.enable_bastion ? [aws_security_group.bastion[0].id] : []
  )
}

# AWS Client VPN ENI security group: zero-trust egress restricted strictly to VPC gateway ports.
resource "aws_security_group" "client_vpn" {
  name_prefix            = "${var.project_name}-client-vpn-"
  description            = "Zero-trust AWS Client VPN ENI SG allowing egress to VPC only on TCP 22, 18080, 18088, 18092"
  vpc_id                 = aws_vpc.this.id
  revoke_rules_on_delete = true

  dynamic "egress" {
    for_each = local.allowed_gateway_ports
    content {
      description = "${egress.value.description} to VPC"
      from_port   = egress.value.port
      to_port     = egress.value.port
      protocol    = "tcp"
      cidr_blocks = [var.vpc_cidr]
    }
  }

  tags = {
    Name = "${var.project_name}-client-vpn-sg"
  }

  lifecycle {
    create_before_destroy = true
  }
}

# Optional /32-locked SSH bastion security group (never permits 0.0.0.0/0).
resource "aws_security_group" "bastion" {
  count = var.enable_bastion ? 1 : 0

  name_prefix            = "${var.project_name}-bastion-"
  description            = "Optional /32-locked SSH jump host SG (0.0.0.0/0 strictly prohibited)"
  vpc_id                 = aws_vpc.this.id
  revoke_rules_on_delete = true

  ingress {
    description = "Operator SSH strictly from bastion_allowed_cidrs"
    from_port   = 22
    to_port     = 22
    protocol    = "tcp"
    cidr_blocks = var.bastion_allowed_cidrs
  }

  dynamic "egress" {
    for_each = local.allowed_gateway_ports
    content {
      description = "${egress.value.description} to private MicroK8s subnet"
      from_port   = egress.value.port
      to_port     = egress.value.port
      protocol    = "tcp"
      cidr_blocks = [var.private_subnet_cidr]
    }
  }

  tags = {
    Name = "${var.project_name}-bastion-sg"
  }

  lifecycle {
    create_before_destroy = true

    precondition {
      condition     = length(var.bastion_allowed_cidrs) > 0 && !contains(var.bastion_allowed_cidrs, "0.0.0.0/0")
      error_message = "When enable_bastion = true, bastion_allowed_cidrs must specify at least one explicit operator CIDR (e.g. x.x.x.x/32) and must never include 0.0.0.0/0."
    }
  }
}

# Private MicroK8s node security group (v2.0.1 zero-trust posture):
# - ZERO 0.0.0.0/0 inbound rules
# - Inbound open ONLY on TCP 22, 18080, 18088, 18092 from Client VPN and optional Bastion
# - Internal control/data-plane ports (18090, 18443, 13333, 13100, 13128, 15432, 16443) remain completely closed
resource "aws_security_group" "microk8s_private" {
  name_prefix            = "${var.project_name}-microk8s-private-"
  description            = "Zero-trust MicroK8s v2.0.1 node SG: only TCP 22, 18080, 18088, 18092 from Client VPN and optional Bastion"
  vpc_id                 = aws_vpc.this.id
  revoke_rules_on_delete = true

  dynamic "ingress" {
    for_each = local.allowed_gateway_ports
    content {
      description     = "${ingress.value.description} from Client VPN and optional Bastion"
      from_port       = ingress.value.port
      to_port         = ingress.value.port
      protocol        = "tcp"
      cidr_blocks     = [var.client_vpn_cidr]
      security_groups = local.microk8s_allowed_source_sgs
    }
  }

  ingress {
    description = "Intra-cluster MicroK8s control plane, dqlite, kubelet, and Calico pod networking between private nodes"
    from_port   = 0
    to_port     = 0
    protocol    = "-1"
    self        = true
  }

  egress {
    description = "Outbound package, container image, EFS NFSv4.1, and Copilot Enterprise HTTPS egress"
    from_port   = 0
    to_port     = 0
    protocol    = "-1"
    cidr_blocks = ["0.0.0.0/0"]
  }

  tags = {
    Name = "${var.project_name}-microk8s-private-sg"
  }

  lifecycle {
    create_before_destroy = true
  }
}

# Encrypted AWS EFS security group: NFSv4.1 (TCP 2049) strictly from private MicroK8s nodes.
resource "aws_security_group" "efs" {
  count = var.enable_shared_efs ? 1 : 0

  name_prefix            = "${var.project_name}-efs-"
  description            = "Allow NFSv4.1 (TCP 2049) strictly from private MicroK8s cluster nodes"
  vpc_id                 = aws_vpc.this.id
  revoke_rules_on_delete = true

  ingress {
    description     = "NFSv4.1 from private MicroK8s cluster nodes"
    from_port       = 2049
    to_port         = 2049
    protocol        = "tcp"
    security_groups = [aws_security_group.microk8s_private.id]
  }

  egress {
    description = "Allow EFS return traffic within VPC"
    from_port   = 0
    to_port     = 0
    protocol    = "-1"
    cidr_blocks = [var.vpc_cidr]
  }

  tags = {
    Name = "${var.project_name}-efs-sg"
  }

  lifecycle {
    create_before_destroy = true
  }
}
