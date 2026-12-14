# SPDX-License-Identifier: EPL-2.0

# ---------------------------------------------------------------------------
# 1. Pure-Terraform Mutual-TLS PKI (Root CA, Server Cert, Client Cert) -> ACM
# ---------------------------------------------------------------------------

resource "tls_private_key" "vpn_ca" {
  count = var.enable_vpn ? 1 : 0

  algorithm = "RSA"
  rsa_bits  = 2048
}

resource "tls_self_signed_cert" "vpn_ca" {
  count = var.enable_vpn ? 1 : 0

  private_key_pem = tls_private_key.vpn_ca[0].private_key_pem

  subject {
    common_name  = "${var.project_name}.vpn.ca.internal"
    organization = var.project_name
  }

  validity_period_hours = 87600
  is_ca_certificate     = true

  allowed_uses = [
    "cert_signing",
    "crl_signing",
    "digital_signature",
    "key_encipherment",
  ]
}

resource "tls_private_key" "vpn_server" {
  count = var.enable_vpn ? 1 : 0

  algorithm = "RSA"
  rsa_bits  = 2048
}

resource "tls_cert_request" "vpn_server" {
  count = var.enable_vpn ? 1 : 0

  private_key_pem = tls_private_key.vpn_server[0].private_key_pem

  subject {
    common_name  = "server.che.internal"
    organization = var.project_name
  }

  dns_names = ["server.che.internal"]
}

resource "tls_locally_signed_cert" "vpn_server" {
  count = var.enable_vpn ? 1 : 0

  cert_request_pem   = tls_cert_request.vpn_server[0].cert_request_pem
  ca_private_key_pem = tls_private_key.vpn_ca[0].private_key_pem
  ca_cert_pem        = tls_self_signed_cert.vpn_ca[0].cert_pem

  validity_period_hours = 19800

  allowed_uses = [
    "digital_signature",
    "key_encipherment",
    "server_auth",
  ]
}

resource "tls_private_key" "vpn_client" {
  count = var.enable_vpn ? 1 : 0

  algorithm = "RSA"
  rsa_bits  = 2048
}

resource "tls_cert_request" "vpn_client" {
  count = var.enable_vpn ? 1 : 0

  private_key_pem = tls_private_key.vpn_client[0].private_key_pem

  subject {
    common_name  = "client1.che.internal"
    organization = var.project_name
  }

  dns_names = ["client1.che.internal"]
}

resource "tls_locally_signed_cert" "vpn_client" {
  count = var.enable_vpn ? 1 : 0

  cert_request_pem   = tls_cert_request.vpn_client[0].cert_request_pem
  ca_private_key_pem = tls_private_key.vpn_ca[0].private_key_pem
  ca_cert_pem        = tls_self_signed_cert.vpn_ca[0].cert_pem

  validity_period_hours = 19800

  allowed_uses = [
    "digital_signature",
    "key_encipherment",
    "client_auth",
  ]
}

resource "aws_acm_certificate" "vpn_server" {
  count = local.use_aws_client_vpn ? 1 : 0

  private_key       = tls_private_key.vpn_server[0].private_key_pem
  certificate_body  = tls_locally_signed_cert.vpn_server[0].cert_pem
  certificate_chain = tls_self_signed_cert.vpn_ca[0].cert_pem

  tags = {
    Name = "${var.project_name}-vpn-server-cert"
  }

  lifecycle {
    create_before_destroy = true
  }
}

resource "aws_acm_certificate" "vpn_client" {
  count = local.use_aws_client_vpn ? 1 : 0

  private_key       = tls_private_key.vpn_client[0].private_key_pem
  certificate_body  = tls_locally_signed_cert.vpn_client[0].cert_pem
  certificate_chain = tls_self_signed_cert.vpn_ca[0].cert_pem

  tags = {
    Name = "${var.project_name}-vpn-client-cert"
  }

  lifecycle {
    create_before_destroy = true
  }
}

# ---------------------------------------------------------------------------
# 2. AWS Client VPN Endpoint, /32 OpenVPN Gateway, OR VPN-Less /32 Direct Edge
# ---------------------------------------------------------------------------

resource "aws_cloudwatch_log_group" "client_vpn" {
  count = local.use_aws_client_vpn && var.enable_vpn_cloudwatch_logs ? 1 : 0

  name              = "/aws/clientvpn/${var.project_name}"
  retention_in_days = 14

  tags = {
    Name = "${var.project_name}-clientvpn-logs"
  }
}

resource "aws_cloudwatch_log_stream" "client_vpn" {
  count = local.use_aws_client_vpn && var.enable_vpn_cloudwatch_logs ? 1 : 0

  name           = "connections"
  log_group_name = aws_cloudwatch_log_group.client_vpn[0].name
}

resource "aws_ec2_client_vpn_endpoint" "this" {
  count = local.use_aws_client_vpn ? 1 : 0

  description            = "${var.project_name} Mutual-TLS Client VPN Endpoint"
  server_certificate_arn = aws_acm_certificate.vpn_server[0].arn
  client_cidr_block      = var.client_vpn_cidr
  transport_protocol     = "udp"
  vpn_port               = 443
  split_tunnel           = var.enable_split_tunnel
  vpc_id                 = aws_vpc.this.id
  security_group_ids     = [aws_security_group.client_vpn[0].id]
  dns_servers            = [cidrhost(var.vpc_cidr, 2)]

  authentication_options {
    type                       = "certificate-authentication"
    root_certificate_chain_arn = aws_acm_certificate.vpn_client[0].arn
  }

  connection_log_options {
    enabled               = var.enable_vpn_cloudwatch_logs
    cloudwatch_log_group  = var.enable_vpn_cloudwatch_logs ? aws_cloudwatch_log_group.client_vpn[0].name : null
    cloudwatch_log_stream = var.enable_vpn_cloudwatch_logs ? aws_cloudwatch_log_stream.client_vpn[0].name : null
  }

  tags = {
    Name = "${var.project_name}-client-vpn"
  }
}

resource "aws_ec2_client_vpn_network_association" "private" {
  count = local.use_aws_client_vpn ? 1 : 0

  client_vpn_endpoint_id = aws_ec2_client_vpn_endpoint.this[0].id
  subnet_id              = aws_subnet.private.id
}

resource "aws_ec2_client_vpn_authorization_rule" "vpc" {
  count = local.use_aws_client_vpn ? 1 : 0

  client_vpn_endpoint_id = aws_ec2_client_vpn_endpoint.this[0].id
  target_network_cidr    = var.vpc_cidr
  authorize_all_groups   = true
  description            = "Authorize Mutual-TLS VPN clients to access isolated VPC ${var.vpc_cidr}"
}

resource "aws_instance" "vpn_gateway" {
  count = local.use_ip_locked_vpn_gateway ? 1 : 0

  ami                         = data.aws_ami.ubuntu_2404.id
  instance_type               = var.vpn_gateway_instance_type
  subnet_id                   = aws_subnet.public.id
  vpc_security_group_ids      = [aws_security_group.vpn_gateway[0].id]
  key_name                    = aws_key_pair.lab.key_name
  associate_public_ip_address = true
  user_data_replace_on_change = true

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

  user_data_base64 = base64gzip(templatefile("${path.module}/templates/vpn-gateway-cloud-init.sh.tftpl", {
    ca_cert_pem         = trimspace(tls_self_signed_cert.vpn_ca[0].cert_pem)
    server_cert_pem     = trimspace(tls_locally_signed_cert.vpn_server[0].cert_pem)
    server_key_pem      = trimspace(tls_private_key.vpn_server[0].private_key_pem)
    vpn_network         = cidrhost(var.client_vpn_cidr, 0)
    vpn_netmask         = cidrnetmask(var.client_vpn_cidr)
    vpc_network         = cidrhost(var.vpc_cidr, 0)
    vpc_netmask         = cidrnetmask(var.vpc_cidr)
    client_vpn_cidr     = var.client_vpn_cidr
    vpc_cidr            = var.vpc_cidr
    private_subnet_cidr = var.private_subnet_cidr
  }))

  depends_on = [
    aws_internet_gateway.this,
    aws_route_table_association.public,
  ]

  tags = {
    Name = "${var.project_name}-vpn-gateway"
    Role = "ip-locked-mtls-openvpn-gateway"
  }
}

resource "aws_instance" "direct_edge" {
  count = local.use_direct_edge_gateway ? 1 : 0

  ami                         = data.aws_ami.ubuntu_2404.id
  instance_type               = var.vpn_gateway_instance_type
  subnet_id                   = aws_subnet.public.id
  vpc_security_group_ids      = [aws_security_group.direct_edge[0].id]
  key_name                    = aws_key_pair.lab.key_name
  associate_public_ip_address = true
  user_data_replace_on_change = true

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

  user_data_base64 = base64gzip(templatefile("${path.module}/templates/direct-edge-cloud-init.sh.tftpl", {
    microk8s_private_ip = aws_instance.microk8s.private_ip
  }))

  depends_on = [
    aws_internet_gateway.this,
    aws_route_table_association.public,
  ]

  tags = {
    Name = "${var.project_name}-direct-edge"
    Role = "vpn-less-ip-locked-edge-gateway"
  }

  lifecycle {
    precondition {
      condition     = length(var.direct_allowed_cidrs) > 0 && !contains(var.direct_allowed_cidrs, "0.0.0.0/0")
      error_message = "When enable_vpn = false, direct_allowed_cidrs must specify at least one explicit operator CIDR (e.g. x.x.x.x/32) and never 0.0.0.0/0."
    }
  }
}

# ---------------------------------------------------------------------------
# 3. Host SSH Key Pair (ED25519) & Ready-to-Connect Local 0600 Artifacts
# ---------------------------------------------------------------------------

resource "tls_private_key" "ssh" {
  algorithm = "ED25519"
}

resource "aws_key_pair" "lab" {
  key_name_prefix = "${var.project_name}-"
  public_key      = tls_private_key.ssh.public_key_openssh

  tags = {
    Name = "${var.project_name}-ssh-key"
  }
}

locals {
  ovpn_gateway_header = local.use_ip_locked_vpn_gateway ? join("\n", [
    "client",
    "dev tun",
    "proto udp",
    "remote ${aws_instance.vpn_gateway[0].public_ip} 443",
    "resolv-retry infinite",
    "nobind",
    "remote-cert-tls server",
    "data-ciphers AES-256-GCM:CHACHA20-POLY1305",
    "auth SHA256",
    "tls-version-min 1.2",
    "verb 3",
    "reneg-sec 0",
  ]) : ""

  ovpn_client_vpn_header = local.use_aws_client_vpn ? join("\n", [
    "client",
    "dev tun",
    "proto udp",
    "remote ${trimprefix(aws_ec2_client_vpn_endpoint.this[0].dns_name, "*.")} 443",
    "remote-random-hostname",
    "resolv-retry infinite",
    "nobind",
    "remote-cert-tls server",
    "cipher AES-256-GCM",
    "verb 3",
    "reneg-sec 0",
  ]) : ""
}

resource "local_sensitive_file" "ovpn_config" {
  count = var.enable_vpn ? 1 : 0

  filename             = "${path.module}/generated/${var.project_name}-${var.aws_region}.ovpn"
  file_permission      = "0600"
  directory_permission = "0700"

  content = <<-EOT
    ${local.use_ip_locked_vpn_gateway ? local.ovpn_gateway_header : local.ovpn_client_vpn_header}

    <ca>
    ${trimspace(tls_self_signed_cert.vpn_ca[0].cert_pem)}
    </ca>

    <cert>
    ${trimspace(tls_locally_signed_cert.vpn_client[0].cert_pem)}
    </cert>

    <key>
    ${trimspace(tls_private_key.vpn_client[0].private_key_pem)}
    </key>
  EOT
}

resource "local_sensitive_file" "ssh_private_key" {
  filename             = "${path.module}/generated/${var.project_name}-ssh-ed25519.pem"
  file_permission      = "0600"
  directory_permission = "0700"
  content              = tls_private_key.ssh.private_key_openssh
}
