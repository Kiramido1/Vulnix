"""Terraform INFRA-TF-* rules (AWS, GCP, Azure, generic). Expected values are hand-written."""

import json
from pathlib import Path

import pytest

from vulnix.models import Category, FindingStatus, Severity
from vulnix.scanners.infrastructure.hcl import parse_hcl
from vulnix.scanners.infrastructure.terraform import (
    analyze_terraform,
    analyze_tfstate,
    analyze_tfvars,
    blocks_from_json,
)

FIX = Path(__file__).parent.parent / "fixtures" / "infra" / "terraform"
C, P = FindingStatus.CONFIRMED, FindingStatus.POTENTIAL
REL = "infra/main.tf"


def run(text):
    return analyze_terraform(parse_hcl(text), text, REL)


def ids(text):
    return [f.rule_id for f in run(text)]


def one(text, rule):
    hits = [f for f in run(text) if f.rule_id == rule]
    assert len(hits) == 1, ids(text)
    return hits[0]


def res(rtype, *lines, kind="resource"):
    """One block named x; body lines start on line 2."""
    return f'{kind} "{rtype}" "x" {{\n' + "".join(f"  {line}\n" for line in lines) + "}\n"


def sg(port_from, port_to, cidr, proto='"tcp"'):
    return res("aws_security_group", "ingress {", f"  from_port   = {port_from}", f"  to_port     = {port_to}",
               f"  protocol    = {proto}", f"  cidr_blocks = {cidr}", "}")


WILDCARD_JSON = '{"Version": "2012-10-17", "Statement": [{"Effect": "Allow", "Action": "*", "Resource": "*"}]}'
SCOPED_JSON = '{"Statement": [{"Effect": "Allow", "Action": "s3:*", "Resource": "*"}]}'
DENY_JSON = '{"Statement": {"Effect": "Deny", "Action": "*", "Resource": "*"}}'
ENCRYPTED_DB = ("storage_encrypted = true",)
IMDS = ("metadata_options {", '  http_tokens = "required"', "}")

FIRING = [
    ("INFRA-TF-SG-OPEN-INGRESS", sg(22, 22, '["0.0.0.0/0"]'), 6, Severity.HIGH, C),
    ("INFRA-TF-SG-OPEN-INGRESS", sg(5432, 5432, '["10.0.0.0/8", "0.0.0.0/0"]'), 6, Severity.MEDIUM, C),
    ("INFRA-TF-SG-OPEN-INGRESS", sg(0, 65535, '["0.0.0.0/0"]'), 6, Severity.HIGH, C),
    ("INFRA-TF-SG-OPEN-INGRESS", sg(0, 0, '["0.0.0.0/0"]', '"-1"'), 6, Severity.HIGH, C),
    ("INFRA-TF-SG-OPEN-INGRESS", sg(20, 30, '["0.0.0.0/0"]'), 6, Severity.HIGH, C),
    ("INFRA-TF-SG-OPEN-INGRESS",
     res("aws_security_group", "ingress {", "  from_port = 3389", "  to_port = 3389", '  protocol = "tcp"',
         '  ipv6_cidr_blocks = ["::/0"]', "}"), 6, Severity.HIGH, C),
    ("INFRA-TF-SG-OPEN-INGRESS",
     res("aws_security_group_rule", 'type = "ingress"', "from_port = 22", "to_port = 22", 'protocol = "tcp"',
         'cidr_blocks = ["0.0.0.0/0"]'), 6, Severity.HIGH, C),
    ("INFRA-TF-SG-OPEN-INGRESS",
     res("aws_vpc_security_group_ingress_rule", 'cidr_ipv4 = "0.0.0.0/0"', "from_port = 6379", "to_port = 6379",
         'ip_protocol = "tcp"'), 2, Severity.MEDIUM, C),
    ("INFRA-TF-S3-PUBLIC", res("aws_s3_bucket", 'bucket = "b"', 'acl = "public-read"'), 3, Severity.MEDIUM, C),
    ("INFRA-TF-S3-PUBLIC", res("aws_s3_bucket_acl", 'acl = "public-read-write"'), 2, Severity.HIGH, C),
    ("INFRA-TF-S3-PUBLIC",
     res("aws_s3_bucket_public_access_block", "bucket = aws_s3_bucket.b.id", "block_public_acls = true",
         "block_public_policy = false", "ignore_public_acls = true", "restrict_public_buckets = true"),
     4, Severity.MEDIUM, C),
    ("INFRA-TF-RDS-PUBLIC", res("aws_db_instance", *ENCRYPTED_DB, "publicly_accessible = true"), 3, Severity.HIGH, C),
    ("INFRA-TF-UNENCRYPTED-STORAGE", res("aws_db_instance", 'engine = "postgres"', "storage_encrypted = false"),
     3, Severity.MEDIUM, C),
    ("INFRA-TF-UNENCRYPTED-STORAGE", "\n" + res("aws_db_instance", 'engine = "postgres"'), 2, Severity.MEDIUM, P),
    ("INFRA-TF-UNENCRYPTED-STORAGE", res("aws_ebs_volume", "size = 10", "encrypted = false"), 3, Severity.MEDIUM, C),
    ("INFRA-TF-UNENCRYPTED-STORAGE", res("aws_ebs_volume", "size = 10"), 1, Severity.MEDIUM, P),
    ("INFRA-TF-IAM-WILDCARD", res("aws_iam_policy", 'name = "a"', "policy = <<EOF", WILDCARD_JSON, "EOF"),
     3, Severity.HIGH, C),
    ("INFRA-TF-IAM-WILDCARD",
     res("aws_iam_role_policy", "policy = jsonencode({", "  Statement = [{", '    Effect = "Allow"',
         '    Action = ["*"]', '    Resource = "*"', "  }]", "})"), 2, Severity.HIGH, C),
    ("INFRA-TF-IAM-WILDCARD",
     res("aws_iam_policy_document", "statement {", '  actions   = ["*"]', '  resources = ["*"]', "}", kind="data"),
     3, Severity.HIGH, C),
    ("INFRA-TF-PUBLIC-IP-INSTANCE", res("aws_instance", *IMDS, "associate_public_ip_address = true"),
     5, Severity.INFO, C),
    ("INFRA-TF-IMDSV1", res("aws_instance", 'ami = "ami-1"'), 1, Severity.LOW, P),
    ("INFRA-TF-IMDSV1", res("aws_instance", 'ami = "ami-1"', "metadata_options {", '  http_tokens = "optional"', "}"),
     4, Severity.LOW, P),
    ("INFRA-TF-HARDCODED-SECRET", res("aws_db_instance", *ENCRYPTED_DB, 'password = "fixture-tf-password"'),
     3, Severity.HIGH, P),
    ("INFRA-TF-HARDCODED-SECRET", 'provider "aws" {\n  region = "x"\n  secret_key = "fixture-aws-secret"\n}\n',
     3, Severity.HIGH, P),
    ("INFRA-TF-HARDCODED-SECRET", 'variable "db_password" {\n  type = string\n  default = "fixture-default"\n}\n',
     3, Severity.HIGH, P),
    ("INFRA-TF-HARDCODED-SECRET",
     res("kubernetes_secret", "connection {", '  private_key = "fixture-nested-key"', "}"), 3, Severity.HIGH, P),
    ("INFRA-TF-HTTP-BACKEND", 'terraform {\n  backend "http" {\n    address = "http://state.example.com/s"\n  }\n}\n',
     3, Severity.MEDIUM, C),
    ("INFRA-TF-GCP-PUBLIC-BUCKET",
     res("google_storage_bucket_iam_member", 'bucket = "b"', 'member = "allUsers"'), 3, Severity.HIGH, C),
    ("INFRA-TF-GCP-PUBLIC-BUCKET",
     res("google_storage_bucket_iam_binding", 'members = ["user:a@example.com", "allAuthenticatedUsers"]'),
     2, Severity.HIGH, C),
    ("INFRA-TF-GCP-FIREWALL-OPEN",
     res("google_compute_firewall", 'source_ranges = ["0.0.0.0/0"]', "allow {", '  protocol = "tcp"',
         '  ports = ["80", "22"]', "}"), 2, Severity.HIGH, C),
    ("INFRA-TF-GCP-FIREWALL-OPEN",
     res("google_compute_firewall", 'name = "db"', 'source_ranges = ["0.0.0.0/0"]', "allow {", '  protocol = "tcp"',
         '  ports = ["5400-5500"]', "}"), 3, Severity.MEDIUM, C),
    ("INFRA-TF-AZURE-NSG-OPEN",
     res("azurerm_network_security_rule", 'direction = "Inbound"', 'access = "Allow"',
         'source_address_prefix = "*"', 'destination_port_range = "3389"'), 4, Severity.HIGH, C),
    ("INFRA-TF-AZURE-NSG-OPEN",
     res("azurerm_network_security_group", "security_rule {", '  direction = "Inbound"', '  access = "Allow"',
         '  source_address_prefix = "Internet"', '  destination_port_ranges = ["1433", "8080"]', "}"),
     5, Severity.MEDIUM, C),
]

SAFE = [
    ("INFRA-TF-SG-OPEN-INGRESS", sg(443, 443, '["0.0.0.0/0"]')),
    ("INFRA-TF-SG-OPEN-INGRESS", sg(80, 80, '["0.0.0.0/0"]')),
    ("INFRA-TF-SG-OPEN-INGRESS", sg(22, 22, '["10.0.0.0/8"]')),
    ("INFRA-TF-SG-OPEN-INGRESS", sg(22, 22, "var.admin_cidrs")),
    ("INFRA-TF-SG-OPEN-INGRESS", sg("var.port", "var.port", '["0.0.0.0/0"]')),
    ("INFRA-TF-SG-OPEN-INGRESS", sg(22, 22, '["0.0.0.0/0"]').replace("ingress {", "egress {")),
    ("INFRA-TF-SG-OPEN-INGRESS",
     res("aws_security_group_rule", 'type = "egress"', "from_port = 22", "to_port = 22", 'protocol = "tcp"',
         'cidr_blocks = ["0.0.0.0/0"]')),
    ("INFRA-TF-S3-PUBLIC", res("aws_s3_bucket", 'bucket = "public-read"', 'acl = "private"')),
    ("INFRA-TF-S3-PUBLIC",
     res("aws_s3_bucket_public_access_block", "block_public_acls = true", "block_public_policy = true",
         "ignore_public_acls = true", "restrict_public_buckets = true")),
    ("INFRA-TF-RDS-PUBLIC", res("aws_db_instance", "publicly_accessible = false")),
    ("INFRA-TF-RDS-PUBLIC", res("aws_db_instance", "publicly_accessible = var.public")),
    ("INFRA-TF-UNENCRYPTED-STORAGE", res("aws_db_instance", "storage_encrypted = true")),
    ("INFRA-TF-UNENCRYPTED-STORAGE", res("aws_db_instance", "storage_encrypted = var.encrypt")),
    ("INFRA-TF-UNENCRYPTED-STORAGE", res("aws_db_instance", "replicate_source_db = aws_db_instance.main.id")),
    ("INFRA-TF-UNENCRYPTED-STORAGE", res("aws_ebs_volume", "encrypted = true")),
    ("INFRA-TF-UNENCRYPTED-STORAGE", res("aws_ebs_volume", 'snapshot_id = "snap-1"')),
    ("INFRA-TF-IAM-WILDCARD", res("aws_iam_policy", "policy = <<EOF", SCOPED_JSON, "EOF")),
    ("INFRA-TF-IAM-WILDCARD", res("aws_iam_policy", "policy = <<EOF", DENY_JSON, "EOF")),
    ("INFRA-TF-IAM-WILDCARD", res("aws_iam_policy", "policy = <<EOF", "this is not json *", "EOF")),
    ("INFRA-TF-IAM-WILDCARD", res("aws_iam_policy", "policy = data.aws_iam_policy_document.x.json")),
    ("INFRA-TF-IAM-WILDCARD",
     res("aws_iam_policy_document", "statement {", '  actions   = ["s3:GetObject"]', '  resources = ["*"]', "}",
         "statement {", '  effect    = "Deny"', '  actions   = ["*"]', '  resources = ["*"]', "}", kind="data")),
    ("INFRA-TF-IAM-WILDCARD", res("aws_s3_bucket", "policy = <<EOF", WILDCARD_JSON, "EOF")),
    ("INFRA-TF-PUBLIC-IP-INSTANCE", res("aws_instance", "associate_public_ip_address = false")),
    ("INFRA-TF-IMDSV1", res("aws_instance", *IMDS)),
    ("INFRA-TF-IMDSV1", res("aws_instance", "metadata_options {", '  http_endpoint = "disabled"', "}")),
    ("INFRA-TF-IMDSV1", res("aws_db_instance", "storage_encrypted = true")),
    ("INFRA-TF-HARDCODED-SECRET", res("aws_db_instance", "password = var.db_password")),
    ("INFRA-TF-HARDCODED-SECRET", res("aws_db_instance", 'password = "${var.db_password}"')),
    ("INFRA-TF-HARDCODED-SECRET", res("aws_db_instance", "password = random_password.db.result",
                                      'username = "fixture-user"', 'password_policy_name = "strict"',
                                      "manage_master_user_password = true", 'kms_key_id = "arn:aws:kms:x"')),
    ("INFRA-TF-HARDCODED-SECRET", 'variable "db_password" {\n  type = string\n  sensitive = true\n}\n'),
    ("INFRA-TF-HARDCODED-SECRET", 'variable "region" {\n  default = "eu-west-1"\n}\n'),
    ("INFRA-TF-HARDCODED-SECRET", 'output "password" {\n  value = "fixture-not-checked-here"\n}\n'),
    ("INFRA-TF-HARDCODED-SECRET", res("aws_db_instance", 'password = ""', 'token = "changeme"')),
    ("INFRA-TF-HTTP-BACKEND", 'terraform {\n  backend "http" {\n    address = "https://state.example.com/s"\n  }\n}\n'),
    ("INFRA-TF-HTTP-BACKEND", 'terraform {\n  backend "http" {\n    address = "http://localhost:8080/s"\n  }\n}\n'),
    ("INFRA-TF-HTTP-BACKEND", 'terraform {\n  backend "s3" {\n    endpoint = "http://minio.example.com"\n  }\n}\n'),
    ("INFRA-TF-GCP-PUBLIC-BUCKET", res("google_storage_bucket_iam_member", 'member = "user:allUsers@example.com"')),
    ("INFRA-TF-GCP-PUBLIC-BUCKET", res("google_project_iam_member", 'member = "group:devs@example.com"')),
    ("INFRA-TF-GCP-FIREWALL-OPEN",
     res("google_compute_firewall", 'source_ranges = ["0.0.0.0/0"]', "allow {", '  protocol = "tcp"',
         '  ports = ["80", "443"]', "}")),
    ("INFRA-TF-GCP-FIREWALL-OPEN",
     res("google_compute_firewall", 'source_ranges = ["10.0.0.0/8"]', "allow {", '  protocol = "tcp"',
         '  ports = ["22"]', "}")),
    ("INFRA-TF-GCP-FIREWALL-OPEN",
     res("google_compute_firewall", 'direction = "EGRESS"', 'source_ranges = ["0.0.0.0/0"]', "allow {",
         '  protocol = "tcp"', '  ports = ["22"]', "}")),
    ("INFRA-TF-GCP-FIREWALL-OPEN",
     res("google_compute_firewall", 'source_ranges = ["0.0.0.0/0"]', "deny {", '  protocol = "tcp"',
         '  ports = ["22"]', "}")),
    ("INFRA-TF-AZURE-NSG-OPEN",
     res("azurerm_network_security_rule", 'direction = "Inbound"', 'access = "Deny"', 'source_address_prefix = "*"',
         'destination_port_range = "3389"')),
    ("INFRA-TF-AZURE-NSG-OPEN",
     res("azurerm_network_security_rule", 'direction = "Outbound"', 'access = "Allow"',
         'source_address_prefix = "*"', 'destination_port_range = "22"')),
    ("INFRA-TF-AZURE-NSG-OPEN",
     res("azurerm_network_security_rule", 'direction = "Inbound"', 'access = "Allow"',
         'source_address_prefix = "10.1.0.0/16"', 'destination_port_range = "22"')),
    ("INFRA-TF-AZURE-NSG-OPEN",
     res("azurerm_network_security_rule", 'direction = "Inbound"', 'access = "Allow"', 'source_address_prefix = "*"',
         'destination_port_range = "443"')),
]


@pytest.mark.parametrize(("rule", "text", "line", "severity", "status"), FIRING)
def test_rule_fires(rule, text, line, severity, status):
    f = one(text, rule)
    assert (f.evidence[0].line, f.severity, f.status) == (line, severity, status)
    assert f.evidence[0].file == REL


@pytest.mark.parametrize(("rule", "text"), SAFE)
def test_similar_safe_input_does_not_fire(rule, text):
    assert rule not in ids(text)


def test_every_rule_has_a_firing_and_a_safe_case():
    expected = {"INFRA-TF-" + r for r in (
        "SG-OPEN-INGRESS", "S3-PUBLIC", "RDS-PUBLIC", "UNENCRYPTED-STORAGE", "IAM-WILDCARD", "PUBLIC-IP-INSTANCE",
        "IMDSV1", "HARDCODED-SECRET", "HTTP-BACKEND", "GCP-PUBLIC-BUCKET", "GCP-FIREWALL-OPEN", "AZURE-NSG-OPEN")}
    assert {r[0] for r in FIRING} == expected == {r[0] for r in SAFE}


def test_world_open_ssh_flagged_but_https_not():
    text = (FIX / "insecure.tf").read_text()
    hits = [f for f in run(text) if f.rule_id == "INFRA-TF-SG-OPEN-INGRESS"]
    assert [(f.evidence[0].line, f.severity) for f in hits] == [(23, Severity.HIGH)]  # the 443 rule (line 30) is absent
    assert "SSH port 22" in hits[0].title and hits[0].evidence[0].snippet == 'cidr_blocks = ["0.0.0.0/0"]'


def test_variable_reference_is_not_a_hardcoded_secret_and_literal_is_redacted():
    assert ids(res("aws_db_instance", "storage_encrypted = true", "password = var.db_password")) == []
    f = one(res("aws_db_instance", "storage_encrypted = true", 'password = "fixture-terraform-password"'),
            "INFRA-TF-HARDCODED-SECRET")
    dumped = f.model_dump_json()
    assert "fixture-terraform-password" not in dumped and "fixture-terraform" not in dumped
    assert f.evidence[0].snippet == "password=[REDACTED]" and f.evidence[0].redacted is True


def test_heredoc_json_policy_with_wildcards():
    text = (FIX / "insecure.tf").read_text()
    f = one(text, "INFRA-TF-IAM-WILDCARD")
    assert (f.evidence[0].line, f.severity, f.status) == (52, Severity.HIGH, C)
    assert f.title.startswith("aws_iam_policy.admin")


def test_tf_json_syntax():
    doc = {"resource": {"aws_db_instance": {"main": {"publicly_accessible": True, "storage_encrypted": True,
                                                    "password": "fixture-json-password"}},
                        "aws_security_group": {"web": {"ingress": [{"from_port": 22, "to_port": 22, "protocol": "tcp",
                                                                    "cidr_blocks": ["0.0.0.0/0"]}]}}},
           "terraform": {"backend": {"http": {"address": "http://state.example.com"}}}}
    text = json.dumps(doc)
    found = analyze_terraform(blocks_from_json(doc), text, "main.tf.json")
    assert sorted(f.rule_id for f in found) == ["INFRA-TF-HARDCODED-SECRET", "INFRA-TF-HTTP-BACKEND",
                                                "INFRA-TF-RDS-PUBLIC", "INFRA-TF-SG-OPEN-INGRESS"]
    for f in found:
        assert f.evidence[0].line == 1 and "fixture-json-password" not in f.model_dump_json()
    assert blocks_from_json([1]) == [] and blocks_from_json({"resource": "x", "variable": [3]}) == []


# -- tfvars / tfstate ----------------------------------------------------------------------------
def test_tfvars_with_literal_secret():
    text = 'region = "eu-west-1"\n# secrets\ndb_password = "fixture-tfvars-password"\napi_token = "fixture-tfvars-token"\n'
    (f,) = analyze_tfvars(text, "prod.tfvars")
    assert (f.rule_id, f.evidence[0].line, f.severity, f.status) == ("INFRA-TF-STATE-LOCAL-SECRETS", 3, Severity.HIGH, P)
    assert "fixture-tfvars" not in f.model_dump_json()
    assert f.evidence[0].snippet == "api_token=[REDACTED]" and "db_password" in f.description


def test_tfvars_without_secrets_and_json_form():
    assert analyze_tfvars('region = "eu-west-1"\ndb_password = ""\npassword_length = 20\n', "x.tfvars") == []
    (f,) = analyze_tfvars('{"db_password": "fixture-tfvars-json"}', "x.auto.tfvars.json")
    assert f.rule_id == "INFRA-TF-STATE-LOCAL-SECRETS" and "fixture-tfvars-json" not in f.model_dump_json()
    assert analyze_tfvars("{not json", "x.tfvars.json") == []
    assert analyze_tfvars("[1]", "x.tfvars.json") == []


def test_tfstate_with_secret_attribute():
    state = {"version": 4, "terraform_version": "1.9.0", "resources": [
        {"type": "aws_db_instance", "instances": [{"attributes": {"password": "fixture-state-password", "port": 5432}}]}],
        "outputs": {"x": {"value": "ok"}}}
    (f,) = analyze_tfstate(json.dumps(state), "terraform.tfstate")
    assert (f.rule_id, f.evidence[0].line, f.severity, f.status) == ("INFRA-TF-STATE-LOCAL-SECRETS", 1, Severity.HIGH, P)
    assert "fixture-state-password" not in f.model_dump_json() and f.evidence[0].snippet == "password=[REDACTED]"


def test_tfstate_without_secrets_or_not_a_state_file():
    clean = {"version": 4, "terraform_version": "1.9.0", "resources": [{"instances": [{"attributes": {"password": ""}}]}]}
    assert analyze_tfstate(json.dumps(clean), "terraform.tfstate") == []
    assert analyze_tfstate('{"password": "fixture-not-state"}', "x.tfstate") == []
    assert analyze_tfstate("garbage", "x.tfstate") == []


# -- fixtures and contract -----------------------------------------------------------------------
def test_insecure_fixture_exact_findings():
    text = (FIX / "insecure.tf").read_text()
    got = sorted((f.evidence[0].line, f.rule_id.removeprefix("INFRA-TF-"), f.severity.value, f.status.value[0])
                 for f in run(text))
    assert got == [
        (3, "HTTP-BACKEND", "MEDIUM", "C"),
        (9, "HARDCODED-SECRET", "HIGH", "P"),
        (13, "HARDCODED-SECRET", "HIGH", "P"),
        (23, "SG-OPEN-INGRESS", "HIGH", "C"),
        (36, "S3-PUBLIC", "MEDIUM", "C"),
        (41, "RDS-PUBLIC", "HIGH", "C"),
        (42, "UNENCRYPTED-STORAGE", "MEDIUM", "C"),
        (43, "HARDCODED-SECRET", "HIGH", "P"),
        (46, "UNENCRYPTED-STORAGE", "MEDIUM", "P"),
        (52, "IAM-WILDCARD", "HIGH", "C"),
        (60, "IMDSV1", "LOW", "P"),
        (62, "PUBLIC-IP-INSTANCE", "INFO", "C"),
        (68, "GCP-PUBLIC-BUCKET", "HIGH", "C"),
        (74, "GCP-FIREWALL-OPEN", "HIGH", "C"),
        (87, "AZURE-NSG-OPEN", "HIGH", "C"),
    ]


def test_insecure_fixture_finding_contract_and_redaction():
    text = (FIX / "insecure.tf").read_text()
    for f in run(text):
        assert f.rule_id.startswith("INFRA-TF-") and f.category is Category.INFRASTRUCTURE
        assert f.description and f.impact and f.remediation, f.rule_id
        assert len(f.evidence) == 1 and f.evidence[0].file == REL and f.evidence[0].line >= 1
        dumped = f.model_dump_json()
        for secret in ("fixture-aws-secret-key-000", "fixture-default-password", "fixture-terraform-password"):
            assert secret not in dumped


def test_hardened_fixture_has_no_findings():
    assert run((FIX / "hardened.tf").read_text()) == []
