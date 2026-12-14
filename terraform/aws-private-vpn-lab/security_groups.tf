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

  use_direct_edge_gateway   = !var.enable_vpn
  use_ip_locked_vpn_gateway = var.enable_vpn && length(var.vpn_allowed_cidrs) > 0
  use_aws_client_vpn        = var.enable_vpn && length(var.vpn_allowed_cidrs) == 0

  microk8s_allowed_source_sgs = concat(
    local.use_direct_edge_gateway ? [aws_security_group.direct_edge[0].id] : (
      local.use_ip_locked_vpn_gateway ? [aws_security_group.vpn_gateway[0].id] : [aws_security_group.client_vpn[0].id]
    ),
    var.enable_bastion ? [aws_security_group.bastion[0].id] : []
  )
}

# AWS Client VPN ENI security group: zero-trust egress restricted strictly to VPC gateway ports.
resource "aws_security_group" "client_vpn" {
  count = local.use_aws_client_vpn ? 1 : 0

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

# /32 Security-Group-locked Mutual-TLS OpenVPN gateway security group (never permits 0.0.0.0/0).
resource "aws_security_group" "vpn_gateway" {
  count = local.use_ip_locked_vpn_gateway ? 1 : 0

  name_prefix            = "${var.project_name}-vpn-gateway-"
  description            = "IP-locked Mutual-TLS OpenVPN gateway SG permitting UDP 443 and TCP 22 strictly from vpn_allowed_cidrs"
  vpc_id                 = aws_vpc.this.id
  revoke_rules_on_delete = true

  ingress {
    description = "Mutual-TLS OpenVPN UDP 443 strictly from vpn_allowed_cidrs"
    from_port   = 443
    to_port     = 443
    protocol    = "udp"
    cidr_blocks = var.vpn_allowed_cidrs
  }

  ingress {
    description = "Operator OpenSSH TCP 22 strictly from vpn_allowed_cidrs"
    from_port   = 22
    to_port     = 22
    protocol    = "tcp"
    cidr_blocks = var.vpn_allowed_cidrs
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

  egress {
    description = "Outbound HTTP for Ubuntu apt package installation during cloud-init"
    from_port   = 80
    to_port     = 80
    protocol    = "tcp"
    cidr_blocks = ["0.0.0.0/0"]
  }

  egress {
    description = "Outbound HTTPS for Ubuntu security updates during cloud-init"
    from_port   = 443
    to_port     = 443
    protocol    = "tcp"
    cidr_blocks = ["0.0.0.0/0"]
  }

  egress {
    description = "VPC DNS UDP resolution"
    from_port   = 53
    to_port     = 53
    protocol    = "udp"
    cidr_blocks = ["${cidrhost(var.vpc_cidr, 2)}/32"]
  }

  egress {
    description = "VPC DNS TCP resolution"
    from_port   = 53
    to_port     = 53
    protocol    = "tcp"
    cidr_blocks = ["${cidrhost(var.vpc_cidr, 2)}/32"]
  }

  egress {
    description = "NTP time sync"
    from_port   = 123
    to_port     = 123
    protocol    = "udp"
    cidr_blocks = ["0.0.0.0/0"]
  }

  tags = {
    Name = "${var.project_name}-vpn-gateway-sg"
  }

  lifecycle {
    create_before_destroy = true

    precondition {
      condition     = length(var.vpn_allowed_cidrs) > 0 && !contains(var.vpn_allowed_cidrs, "0.0.0.0/0")
      error_message = "vpn_allowed_cidrs must specify at least one explicit operator CIDR (e.g. x.x.x.x/32) and must never include 0.0.0.0/0."
    }
  }
}

# VPN-less /32 Security-Group-locked Edge Gateway (never permits 0.0.0.0/0).
resource "aws_security_group" "direct_edge" {
  count = local.use_direct_edge_gateway ? 1 : 0

  name_prefix            = "${var.project_name}-direct-edge-"
  description            = "VPN-less /32-locked Edge Gateway SG permitting TCP 22, 18080, 18088, 18092 strictly from direct_allowed_cidrs"
  vpc_id                 = aws_vpc.this.id
  revoke_rules_on_delete = true

  dynamic "ingress" {
    for_each = local.allowed_gateway_ports
    content {
      description = "${ingress.value.description} strictly from direct_allowed_cidrs"
      from_port   = ingress.value.port
      to_port     = ingress.value.port
      protocol    = "tcp"
      cidr_blocks = var.direct_allowed_cidrs
    }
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

  egress {
    description = "Outbound HTTP for Ubuntu apt package installation during cloud-init"
    from_port   = 80
    to_port     = 80
    protocol    = "tcp"
    cidr_blocks = ["0.0.0.0/0"]
  }

  egress {
    description = "Outbound HTTPS for Ubuntu security updates during cloud-init"
    from_port   = 443
    to_port     = 443
    protocol    = "tcp"
    cidr_blocks = ["0.0.0.0/0"]
  }

  egress {
    description = "VPC DNS UDP resolution"
    from_port   = 53
    to_port     = 53
    protocol    = "udp"
    cidr_blocks = ["${cidrhost(var.vpc_cidr, 2)}/32"]
  }

  egress {
    description = "VPC DNS TCP resolution"
    from_port   = 53
    to_port     = 53
    protocol    = "tcp"
    cidr_blocks = ["${cidrhost(var.vpc_cidr, 2)}/32"]
  }

  egress {
    description = "NTP time sync"
    from_port   = 123
    to_port     = 123
    protocol    = "udp"
    cidr_blocks = ["0.0.0.0/0"]
  }

  tags = {
    Name = "${var.project_name}-direct-edge-sg"
  }

  lifecycle {
    create_before_destroy = true

    precondition {
      condition     = length(var.direct_allowed_cidrs) > 0 && !contains(var.direct_allowed_cidrs, "0.0.0.0/0")
      error_message = "When enable_vpn = false, direct_allowed_cidrs must specify at least one explicit IPv4 CIDR (e.g. x.x.x.x/32) and never 0.0.0.0/0."
    }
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
      description     = "${ingress.value.description} from VPN, Direct Edge, and optional Bastion"
      from_port       = ingress.value.port
      to_port         = ingress.value.port
      protocol        = "tcp"
      cidr_blocks     = local.use_aws_client_vpn ? [var.client_vpn_cidr] : null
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
