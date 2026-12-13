# SPDX-License-Identifier: EPL-2.0

# ---------------------------------------------------------------------------
# 1. Pure-Terraform Mutual-TLS PKI (Root CA, Server Cert, Client Cert) -> ACM
# ---------------------------------------------------------------------------

resource "tls_private_key" "vpn_ca" {
  algorithm = "RSA"
  rsa_bits  = 2048
}

resource "tls_self_signed_cert" "vpn_ca" {
  private_key_pem = tls_private_key.vpn_ca.private_key_pem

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
  algorithm = "RSA"
  rsa_bits  = 2048
}

resource "tls_cert_request" "vpn_server" {
  private_key_pem = tls_private_key.vpn_server.private_key_pem

  subject {
    common_name  = "server.che.internal"
    organization = var.project_name
  }

  dns_names = ["server.che.internal"]
}

resource "tls_locally_signed_cert" "vpn_server" {
  cert_request_pem   = tls_cert_request.vpn_server.cert_request_pem
  ca_private_key_pem = tls_private_key.vpn_ca.private_key_pem
  ca_cert_pem        = tls_self_signed_cert.vpn_ca.cert_pem

  validity_period_hours = 19800

  allowed_uses = [
    "digital_signature",
    "key_encipherment",
    "server_auth",
  ]
}

resource "tls_private_key" "vpn_client" {
  algorithm = "RSA"
  rsa_bits  = 2048
}

resource "tls_cert_request" "vpn_client" {
  private_key_pem = tls_private_key.vpn_client.private_key_pem

  subject {
    common_name  = "client1.che.internal"
    organization = var.project_name
  }

  dns_names = ["client1.che.internal"]
}

resource "tls_locally_signed_cert" "vpn_client" {
  cert_request_pem   = tls_cert_request.vpn_client.cert_request_pem
  ca_private_key_pem = tls_private_key.vpn_ca.private_key_pem
  ca_cert_pem        = tls_self_signed_cert.vpn_ca.cert_pem

  validity_period_hours = 19800

  allowed_uses = [
    "digital_signature",
    "key_encipherment",
    "client_auth",
  ]
}

resource "aws_acm_certificate" "vpn_server" {
  private_key       = tls_private_key.vpn_server.private_key_pem
  certificate_body  = tls_locally_signed_cert.vpn_server.cert_pem
  certificate_chain = tls_self_signed_cert.vpn_ca.cert_pem

  tags = {
    Name = "${var.project_name}-vpn-server-cert"
  }

  lifecycle {
    create_before_destroy = true
  }
}

resource "aws_acm_certificate" "vpn_client" {
  private_key       = tls_private_key.vpn_client.private_key_pem
  certificate_body  = tls_locally_signed_cert.vpn_client.cert_pem
  certificate_chain = tls_self_signed_cert.vpn_ca.cert_pem

  tags = {
    Name = "${var.project_name}-vpn-client-cert"
  }

  lifecycle {
    create_before_destroy = true
  }
}

# ---------------------------------------------------------------------------
# 2. AWS Client VPN Endpoint (UDP 443, Mutual-TLS, Split Tunnel, Audit Logs)
# ---------------------------------------------------------------------------

resource "aws_cloudwatch_log_group" "client_vpn" {
  count = var.enable_vpn_cloudwatch_logs ? 1 : 0

  name              = "/aws/clientvpn/${var.project_name}"
  retention_in_days = 14

  tags = {
    Name = "${var.project_name}-clientvpn-logs"
  }
}

resource "aws_cloudwatch_log_stream" "client_vpn" {
  count = var.enable_vpn_cloudwatch_logs ? 1 : 0

  name           = "connections"
  log_group_name = aws_cloudwatch_log_group.client_vpn[0].name
}

resource "aws_ec2_client_vpn_endpoint" "this" {
  description            = "${var.project_name} Mutual-TLS Client VPN Endpoint"
  server_certificate_arn = aws_acm_certificate.vpn_server.arn
  client_cidr_block      = var.client_vpn_cidr
  transport_protocol     = "udp"
  vpn_port               = 443
  split_tunnel           = var.enable_split_tunnel
  vpc_id                 = aws_vpc.this.id
  security_group_ids     = [aws_security_group.client_vpn.id]
  dns_servers            = [cidrhost(var.vpc_cidr, 2)]

  authentication_options {
    type                       = "certificate-authentication"
    root_certificate_chain_arn = aws_acm_certificate.vpn_client.arn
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
  client_vpn_endpoint_id = aws_ec2_client_vpn_endpoint.this.id
  subnet_id              = aws_subnet.private.id
}

resource "aws_ec2_client_vpn_authorization_rule" "vpc" {
  client_vpn_endpoint_id = aws_ec2_client_vpn_endpoint.this.id
  target_network_cidr    = var.vpc_cidr
  authorize_all_groups   = true
  description            = "Authorize Mutual-TLS VPN clients to access isolated VPC ${var.vpc_cidr}"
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

resource "local_sensitive_file" "ovpn_config" {
  filename             = "${path.module}/generated/${var.project_name}-${var.aws_region}.ovpn"
  file_permission      = "0600"
  directory_permission = "0700"

  content = <<-EOT
    client
    dev tun
    proto udp
    remote ${trimprefix(aws_ec2_client_vpn_endpoint.this.dns_name, "*.")} 443
    remote-random-hostname
    resolv-retry infinite
    nobind
    remote-cert-tls server
    cipher AES-256-GCM
    verb 3
    reneg-sec 0

    <ca>
    ${trimspace(tls_self_signed_cert.vpn_ca.cert_pem)}
    </ca>

    <cert>
    ${trimspace(tls_locally_signed_cert.vpn_client.cert_pem)}
    </cert>

    <key>
    ${trimspace(tls_private_key.vpn_client.private_key_pem)}
    </key>
  EOT
}

resource "local_sensitive_file" "ssh_private_key" {
  filename             = "${path.module}/generated/${var.project_name}-ssh-ed25519.pem"
  file_permission      = "0600"
  directory_permission = "0700"
  content              = tls_private_key.ssh.private_key_openssh
}
