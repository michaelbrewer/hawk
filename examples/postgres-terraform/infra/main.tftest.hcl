run "valid_vpc_cidr" {
  command = plan

  variables {
    vpc_cidr = "10.20.0.0/16"
  }

  assert {
    condition     = aws_vpc.main.cidr_block == "10.20.0.0/16"
    error_message = "VPC CIDR block must match the configured vpc_cidr variable."
  }
}
