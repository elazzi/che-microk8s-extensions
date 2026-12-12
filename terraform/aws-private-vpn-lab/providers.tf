# SPDX-License-Identifier: EPL-2.0

provider "aws" {
  region = var.aws_region

  default_tags {
    tags = merge(
      {
        Project   = var.project_name
        ManagedBy = "terraform"
        Release   = var.che_release_version
      },
      var.additional_tags
    )
  }
}
