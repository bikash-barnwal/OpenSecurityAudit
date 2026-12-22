resource "aws_security_group" "db" {
  ingress {
    from_port   = 5432
    to_port     = 5432
    protocol    = "tcp"
    cidr_blocks = ["0.0.0.0/0"] # expect: infra.open-port
  }
}

resource "aws_s3_bucket_acl" "files" {
  bucket = "files"
  acl    = "public-read" # expect: infra.public-bucket
}

resource "aws_db_instance" "main" {
  publicly_accessible = true  # expect: infra.public-db
  storage_encrypted   = false # expect: infra.no-encryption
  password            = "{{PASSWORD}}" # expect: infra.secret-literal
}

resource "aws_instance" "web" {
  metadata_options {
    http_tokens = "optional" # expect: infra.metadata-v1
  }
}

resource "aws_iam_policy" "all" { # expect: infra.wide-iam
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{ Effect = "Allow", Action = "*", Resource = "*" }]
  })
}

data "aws_iam_policy_document" "github" { # expect: infra.oidc-trust
  statement {
    actions = ["sts:AssumeRoleWithWebIdentity"]
    principals {
      type        = "Federated"
      identifiers = ["arn:aws:iam::111122223333:oidc-provider/token.actions.githubusercontent.com"]
    }
    condition {
      test     = "StringEquals"
      variable = "token.actions.githubusercontent.com:aud"
      values   = ["sts.amazonaws.com"]
    }
  }
}
