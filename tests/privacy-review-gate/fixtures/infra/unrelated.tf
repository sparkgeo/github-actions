resource "aws_rds_cluster" "reports" {
  tags = { app = "reports" }
}
resource "aws_instance" "app" {}
