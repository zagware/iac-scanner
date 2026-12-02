# Phase 4 zagware:iac fixture: AWS crypto choices in Terraform.
# customer_master_key_spec = "RSA_1024"   (a comment: never reported)

resource "aws_kms_key" "signing" {
  description              = "document signing"
  customer_master_key_spec = "RSA_2048"
  key_usage                = "SIGN_VERIFY"
}

resource "aws_kms_key" "data" {
  description = "default symmetric key"
}

resource "aws_kms_key" "templated" {
  key_spec = "${var.kms_spec}"
}

resource "aws_lb_listener" "legacy" {
  load_balancer_arn = aws_lb.main.arn
  port              = 443
  protocol          = "HTTPS"
  ssl_policy        = "ELBSecurityPolicy-2016-08"
}

resource "aws_lb_listener" "pq" {
  load_balancer_arn = aws_lb.main.arn
  protocol          = "HTTPS"
  ssl_policy        = "ELBSecurityPolicy-TLS13-1-2-Res-PQ-2025-09"
}

resource "aws_cloudfront_distribution" "cdn" {
  enabled = true
  origin {
    domain_name = "origin.example.com"
    origin_id   = "app"
    custom_origin_config {
      http_port              = 80
      https_port             = 443
      origin_protocol_policy = "https-only"
      origin_ssl_protocols   = ["TLSv1", "TLSv1.2"]
    }
  }
  viewer_certificate {
    acm_certificate_arn      = aws_acm_certificate.site.arn
    ssl_support_method       = "sni-only"
    minimum_protocol_version = "TLSv1.2_2021"
  }
}

resource "aws_acm_certificate" "site" {
  domain_name   = "www.example.com"
  key_algorithm = "EC_prime256v1"
}

# The same attribute name on a resource type no rule covers.
resource "aws_lb_target_group" "tg" {
  ssl_policy = "ELBSecurityPolicy-2016-08"
}
