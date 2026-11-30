# EXPECT/SAFE labels refer to the line directly below them (or to the block they sit in).
resource "aws_security_group_rule" "rdp" {
  type        = "ingress"
  from_port   = 3389
  to_port     = 3389
  protocol    = "tcp"
  # EXPECT[INFRA-TF-SG-OPEN-INGRESS]
  cidr_blocks = ["0.0.0.0/0"]
}

resource "aws_security_group_rule" "https" {
  type        = "ingress"
  from_port   = 443
  to_port     = 443
  protocol    = "tcp"
  # SAFE[INFRA-TF-SG-OPEN-INGRESS]
  cidr_blocks = ["0.0.0.0/0"]
}

resource "aws_security_group_rule" "ssh_office" {
  type        = "ingress"
  from_port   = 22
  to_port     = 22
  protocol    = "tcp"
  # SAFE[INFRA-TF-SG-OPEN-INGRESS]
  cidr_blocks = ["203.0.113.0/24"]
}

resource "aws_s3_bucket_acl" "site" {
  bucket = "corpus-bucket"
  # EXPECT[INFRA-TF-S3-PUBLIC]
  acl    = "public-read-write"
}

resource "aws_db_instance" "db" {
  engine              = "mysql"
  # EXPECT[INFRA-TF-RDS-PUBLIC]
  publicly_accessible = true
  storage_encrypted   = true
  # EXPECT[INFRA-TF-HARDCODED-SECRET]
  password            = "corpus-tf-password-456def"
}

resource "aws_db_instance" "db2" {
  engine              = "mysql"
  publicly_accessible = false
  storage_encrypted   = true
  # SAFE[INFRA-TF-HARDCODED-SECRET]
  password            = var.db_password
}

resource "aws_iam_policy" "admin" {
  name   = "admin"
  # EXPECT[INFRA-TF-IAM-WILDCARD]
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{ Effect = "Allow", Action = "*", Resource = "*" }]
  })
}
