variable "db_password" {
  default = "Winter-Garden-42" # expect: infra.secret-literal
}

variable "open_to" {
  default = ["0.0.0.0/0"]
}

resource "aws_security_group" "admin" {
  ingress {
    from_port   = 20
    to_port     = 25
    protocol    = "tcp"
    cidr_blocks = var.open_to # expect: infra.open-port
  }
}

resource "aws_lambda_function_url" "hook" {
  function_name      = aws_lambda_function.hook.function_name
  authorization_type = "NONE" # expect: infra.open-function
}

resource "aws_lambda_function" "hook" {
  function_name = "hook"
  runtime       = "nodejs12.x" # expect: dep.end-of-life
  environment {
    variables = {
      API_TOKEN = "Sommer-Regen-77" # expect: infra.secret-literal
    }
  }
}

resource "aws_lambda_permission" "bucket" {
  action        = "lambda:InvokeFunction"
  function_name = aws_lambda_function.hook.function_name
  principal     = "s3.amazonaws.com" # expect: infra.confused-deputy
}

resource "aws_iam_role" "deploy" { # expect: infra.open-trust
  assume_role_policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Effect    = "Allow"
      Action    = "sts:AssumeRole"
      Principal = { AWS = "*" }
    }]
  })
}

data "aws_iam_policy_document" "builder" { # expect: infra.iam-escalation
  statement {
    actions   = ["lambda:CreateFunction", "lambda:InvokeFunction", "logs:*"]
    resources = ["*"]
  }
  statement {
    actions   = ["iam:PassRole"]
    resources = ["*"]
  }
}

resource "aws_sqs_queue_policy" "orders" {
  queue_url = aws_sqs_queue.orders.id
  policy = <<EOF
{
  "Statement": [{ "Effect": "Allow", "Principal": "*", "Action": "sqs:SendMessage", "Resource": "*" }]
}
EOF
}

resource "aws_eks_cluster" "main" {
  name    = "main"
  version = "1.24" # expect: dep.end-of-life
  vpc_config { # expect: infra.open-cluster
    subnet_ids = var.subnets
  }
}

resource "aws_db_instance" "main" { # expect: infra.no-encryption
  engine                  = "postgres"
  backup_retention_period = 0 # expect: infra.no-backup
}

resource "aws_cloudtrail" "main" {
  s3_bucket_name        = "logs"
  is_multi_region_trail = false # expect: infra.weak-trail
}

resource "aws_lb_listener" "web" {
  protocol = "HTTP" # expect: infra.plain-http
  default_action {
    type = "forward"
  }
}

resource "aws_lb_listener" "tls" {
  protocol   = "HTTPS"
  ssl_policy = "ELBSecurityPolicy-2016-08" # expect: infra.weak-tls
  default_action {
    type = "forward"
  }
}

resource "aws_api_gateway_method" "orders" { # expect: infra.open-api
  http_method   = "POST"
  authorization = "NONE"
}
