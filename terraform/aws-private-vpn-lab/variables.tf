# SPDX-License-Identifier: EPL-2.0

variable "aws_region" {
  description = "AWS region where the isolated VPC, Mutual-TLS Client VPN, and private MicroK8s lab are deployed."
  type        = string
  default     = "eu-west-1"

  validation {
    condition     = can(regex("^[a-z]{2}(-[a-z]+)+-[0-9]+$", var.aws_region))
    error_message = "aws_region must be a valid AWS region identifier (e.g. eu-west-1)."
  }
}

variable "project_name" {
  description = "Project name prefix applied to AWS resource tags, security groups, and generated client credentials."
  type        = string
  default     = "che-microk8s-lab"

  validation {
    condition     = can(regex("^[a-z0-9][a-z0-9-]{1,30}[a-z0-9]$", var.project_name))
    error_message = "project_name must be 3-32 lowercase alphanumeric characters or hyphens."
  }
}

variable "vpc_cidr" {
  description = "IPv4 CIDR block for the isolated AWS VPC."
  type        = string
  default     = "10.50.0.0/16"

  validation {
    condition     = can(cidrnetmask(var.vpc_cidr))
    error_message = "vpc_cidr must be a valid IPv4 CIDR block."
  }
}

variable "public_subnet_cidr" {
  description = "IPv4 CIDR block for the public subnet hosting the NAT Gateway (and optional /32-locked Bastion)."
  type        = string
  default     = "10.50.1.0/24"

  validation {
    condition     = can(cidrnetmask(var.public_subnet_cidr))
    error_message = "public_subnet_cidr must be a valid IPv4 CIDR block."
  }
}

variable "private_subnet_cidr" {
  description = "IPv4 CIDR block for the isolated private subnet hosting the Ubuntu 24.04 MicroK8s node (no public IP)."
  type        = string
  default     = "10.50.10.0/24"

  validation {
    condition     = can(cidrnetmask(var.private_subnet_cidr))
    error_message = "private_subnet_cidr must be a valid IPv4 CIDR block."
  }
}

variable "client_vpn_cidr" {
  description = "Non-overlapping IPv4 CIDR block (/12 to /22) assigned to Mutual-TLS AWS Client VPN sessions."
  type        = string
  default     = "10.60.0.0/22"

  validation {
    condition     = can(cidrnetmask(var.client_vpn_cidr)) && tonumber(split("/", var.client_vpn_cidr)[1]) >= 12 && tonumber(split("/", var.client_vpn_cidr)[1]) <= 22
    error_message = "client_vpn_cidr must be a valid IPv4 CIDR block with a prefix length between /12 and /22."
  }
}

variable "enable_split_tunnel" {
  description = "Enable split-tunnel routing on AWS Client VPN so only VPC CIDR traffic traverses the VPN tunnel."
  type        = bool
  default     = true
}

variable "enable_vpn_cloudwatch_logs" {
  description = "Enable AWS Client VPN CloudWatch connection logging (requires logs:CreateLogGroup IAM permission)."
  type        = bool
  default     = false
}

variable "enable_vpn" {
  description = "When true (default), provisions Mutual-TLS OpenVPN access. When false, disables all VPN resources and exposes gateway ports strictly to direct_allowed_cidrs via a /32 SG-locked edge gateway."
  type        = bool
  default     = true
}

variable "direct_allowed_cidrs" {
  description = "Required when enable_vpn = false. Explicit operator IPv4 CIDRs (e.g. [\"203.0.113.10/32\"]) allowed to reach TCP 22, 18080, 18088, 18092 on the direct edge gateway (0.0.0.0/0 is forbidden)."
  type        = list(string)
  default     = []

  validation {
    condition = (
      alltrue([for cidr in var.direct_allowed_cidrs : can(cidrnetmask(cidr))]) &&
      !contains(var.direct_allowed_cidrs, "0.0.0.0/0") &&
      !contains(var.direct_allowed_cidrs, "::/0")
    )
    error_message = "direct_allowed_cidrs must contain valid IPv4 CIDRs and must never contain 0.0.0.0/0 or ::/0."
  }
}

variable "vpn_allowed_cidrs" {
  description = "When non-empty and enable_vpn = true, replaces AWS Client VPN with a /32 Security-Group-locked Mutual-TLS OpenVPN gateway permitting UDP 443 and TCP 22 strictly from these IPv4 CIDRs (0.0.0.0/0 is forbidden)."
  type        = list(string)
  default     = []

  validation {
    condition = (
      alltrue([for cidr in var.vpn_allowed_cidrs : can(cidrnetmask(cidr))]) &&
      !contains(var.vpn_allowed_cidrs, "0.0.0.0/0") &&
      !contains(var.vpn_allowed_cidrs, "::/0")
    )
    error_message = "vpn_allowed_cidrs must contain valid IPv4 CIDRs and must never contain 0.0.0.0/0 or ::/0."
  }
}

variable "vpn_gateway_instance_type" {
  description = "EC2 instance type for the /32 Security-Group-locked edge gateway (VPN or direct mode)."
  type        = string
  default     = "t3.micro"
}

variable "microk8s_instance_type" {
  description = "EC2 instance type for the private Ubuntu 24.04 LTS MicroK8s control-plane node."
  type        = string
  default     = "t3.large"
}

variable "microk8s_worker_count" {
  description = "Number of additional private Ubuntu 24.04 LTS MicroK8s worker nodes joined to the cluster (0 for single-node, >=1 for multi-node)."
  type        = number
  default     = 1

  validation {
    condition     = var.microk8s_worker_count >= 0 && var.microk8s_worker_count <= 5 && floor(var.microk8s_worker_count) == var.microk8s_worker_count
    error_message = "microk8s_worker_count must be an integer between 0 and 5."
  }
}

variable "microk8s_worker_instance_type" {
  description = "EC2 instance type for private Ubuntu 24.04 LTS MicroK8s worker nodes."
  type        = string
  default     = "t3.large"
}

variable "enable_shared_efs" {
  description = "Optionally provision an encrypted AWS EFS filesystem (requires elasticfilesystem:* IAM). When false, a dedicated encrypted gp3 EBS volume is exported via private NFSv4 (che-shared-nfs) across all MicroK8s nodes."
  type        = bool
  default     = false
}

variable "shared_nfs_volume_gib" {
  description = "Size (GiB) of the dedicated encrypted gp3 EBS volume exported over private NFSv4 across all MicroK8s nodes when enable_shared_efs = false."
  type        = number
  default     = 100

  validation {
    condition     = var.shared_nfs_volume_gib >= 20 && floor(var.shared_nfs_volume_gib) == var.shared_nfs_volume_gib
    error_message = "shared_nfs_volume_gib must be an integer >= 20 GiB."
  }
}

variable "microk8s_root_volume_gib" {
  description = "Encrypted gp3 root EBS volume size (GiB) for the MicroK8s node and RWO workspace PVCs."
  type        = number
  default     = 80

  validation {
    condition     = var.microk8s_root_volume_gib >= 40 && floor(var.microk8s_root_volume_gib) == var.microk8s_root_volume_gib
    error_message = "microk8s_root_volume_gib must be an integer >= 40 GiB."
  }
}

variable "enable_bastion" {
  description = "Optionally provision a hardened SSH jump host in the public subnet restricted strictly to bastion_allowed_cidrs."
  type        = bool
  default     = false
}

variable "bastion_instance_type" {
  description = "EC2 instance type for the optional SSH bastion jump host."
  type        = string
  default     = "t3.micro"
}

variable "bastion_allowed_cidrs" {
  description = "Explicit operator IPv4 CIDRs (e.g. [\"203.0.113.10/32\"]) permitted to reach TCP 22 on the optional bastion. 0.0.0.0/0 is strictly forbidden."
  type        = list(string)
  default     = []

  validation {
    condition = (
      alltrue([for cidr in var.bastion_allowed_cidrs : can(cidrnetmask(cidr))]) &&
      !contains(var.bastion_allowed_cidrs, "0.0.0.0/0") &&
      !contains(var.bastion_allowed_cidrs, "::/0")
    )
    error_message = "bastion_allowed_cidrs must contain valid IPv4 CIDRs and must never contain 0.0.0.0/0 or ::/0."
  }
}

variable "che_release_version" {
  description = "Release tag of elazzi/che-microk8s-extensions to download and SHA256-verify during cloud-init bootstrap."
  type        = string
  default     = "v2.0.2"

  validation {
    condition     = can(regex("^v[0-9]+\\.[0-9]+\\.[0-9]+(-[A-Za-z0-9._-]+)?$", var.che_release_version))
    error_message = "che_release_version must be a semantic version tag starting with 'v' (e.g. v2.0.2)."
  }
}

variable "microk8s_channel" {
  description = "Snap channel used to install MicroK8s on the private Ubuntu 24.04 node."
  type        = string
  default     = "1.31/stable"
}

variable "openvscode_version" {
  description = "OpenVSCode Server release version installed for browser-based /ide/<ws>/ sessions."
  type        = string
  default     = "1.96.4"
}

variable "copilot_enterprise_domain" {
  description = "GitHub Enterprise Cloud / Server domain permitted by the L7 Copilot Enterprise egress proxy."
  type        = string
  default     = "corp.ghe.com"
}

variable "bootstrap_admin_email" {
  description = "Initial platform administrator email seeded into CHE_CONSOLE_AUTH_USERS with a cryptographically random password."
  type        = string
  default     = "admin@corp.internal"

  validation {
    condition     = can(regex("^[^:@\\s]+@[^:@\\s]+\\.[^:@\\s]+$", var.bootstrap_admin_email))
    error_message = "bootstrap_admin_email must be a valid email address without colons or whitespace."
  }
}

variable "bootstrap_dev_email" {
  description = "Initial local developer email seeded into CHE_CONSOLE_AUTH_USERS (non-admin, local-devs + local-copilot groups) with a cryptographically random password."
  type        = string
  default     = "dev@corp.internal"

  validation {
    condition     = can(regex("^[^:@\\s]+@[^:@\\s]+\\.[^:@\\s]+$", var.bootstrap_dev_email))
    error_message = "bootstrap_dev_email must be a valid email address without colons or whitespace."
  }
}

variable "additional_tags" {
  description = "Optional extra AWS resource tags merged into provider default_tags."
  type        = map(string)
  default     = {}
}
