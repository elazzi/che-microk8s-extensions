# SPDX-License-Identifier: EPL-2.0

# ---------------------------------------------------------------------------
# Shared Encrypted Storage for Cross-Node Workspace Mobility
# Mode A (default, zero extra IAM): Dedicated encrypted gp3 EBS volume exported over private NFSv4
# Mode B (optional, enable_shared_efs = true): Encrypted AWS EFS filesystem
# ---------------------------------------------------------------------------

resource "aws_ebs_volume" "shared_nfs" {
  count = var.enable_shared_efs ? 0 : 1

  availability_zone = aws_subnet.private.availability_zone
  size              = var.shared_nfs_volume_gib
  type              = "gp3"
  iops              = 3000
  throughput        = 125
  encrypted         = true

  tags = {
    Name = "${var.project_name}-shared-nfs-ebs"
    Role = "che-shared-workspace-storage"
  }
}

resource "aws_volume_attachment" "shared_nfs" {
  count = var.enable_shared_efs ? 0 : 1

  device_name = "/dev/sdf"
  volume_id   = aws_ebs_volume.shared_nfs[0].id
  instance_id = aws_instance.microk8s.id
}

resource "aws_efs_file_system" "shared" {
  count = var.enable_shared_efs ? 1 : 0

  creation_token   = "${var.project_name}-shared-workspaces"
  encrypted        = true
  performance_mode = "generalPurpose"
  throughput_mode  = "bursting"

  tags = {
    Name = "${var.project_name}-shared-efs"
    Role = "che-shared-workspace-storage"
  }
}

resource "aws_efs_mount_target" "private" {
  count = var.enable_shared_efs ? 1 : 0

  file_system_id  = aws_efs_file_system.shared[0].id
  subnet_id       = aws_subnet.private.id
  security_groups = [aws_security_group.efs[0].id]
}
