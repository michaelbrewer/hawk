terraform {
  required_version = ">= 1.7.0"
}

variable "vpc_cidr" {
  type        = string
  description = "Primary CIDR block for the application VPC"
  default     = "10.0.0.0/16"
}

# Intentional unused variable to exercise KEEN006.
variable "stale_cidr" {
  type        = string
  description = "Deprecated CIDR block left over from a previous migration"
  default     = "172.16.0.0/16"
}

resource "aws_vpc" "main" {
  cidr_block = var.vpc_cidr
}

output "vpc_cidr" {
  value = aws_vpc.main.cidr_block
}
