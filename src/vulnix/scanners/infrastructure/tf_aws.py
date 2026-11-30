"""AWS Terraform checks (security groups, S3, RDS, EBS, IAM, EC2). See ``terraform`` for limits."""

from __future__ import annotations

import json

from vulnix.models import Severity
from vulnix.scanners.infrastructure.hcl import Block, Expr
from vulnix.scanners.infrastructure.terraform import (
    TF,
    address,
    attr_line,
    children,
    exposure_severity,
    strings,
)

_WORLD = {"0.0.0.0/0", "::/0"}
_REF_SG = "https://docs.aws.amazon.com/vpc/latest/userguide/security-group-rules.html"
_REF_S3 = "https://docs.aws.amazon.com/AmazonS3/latest/userguide/access-control-block-public-access.html"
_REF_IAM = "https://docs.aws.amazon.com/IAM/latest/UserGuide/best-practices.html#grant-least-privilege"
_REF_IMDS = "https://docs.aws.amazon.com/AWSEC2/latest/UserGuide/configuring-instance-metadata-service.html"
_REF_RDS = "https://docs.aws.amazon.com/AmazonRDS/latest/UserGuide/Overview.Encryption.html"
_PAB_FLAGS = ("block_public_acls", "block_public_policy", "ignore_public_acls", "restrict_public_buckets")
_POLICY_TYPES = {"aws_iam_policy", "aws_iam_role_policy", "aws_iam_user_policy", "aws_iam_group_policy"}


def _sg_rule(tf: TF, owner: str, rule: Block, cidr_attrs: tuple[str, ...], proto_attr: str) -> None:
    hit = next((a for a in cidr_attrs if _WORLD & set(strings(rule.attrs.get(a)))), None)
    if hit is None:
        return
    proto = str(rule.attrs.get(proto_attr, "tcp")).lower()
    lo, hi = rule.attrs.get("from_port"), rule.attrs.get("to_port")
    if proto in ("-1", "all"):
        lo, hi = 0, 65535
    elif proto == "icmp" or not isinstance(lo, int) or not isinstance(hi, int):
        return
    verdict = exposure_severity(lo, hi)
    if verdict:
        tf.add("SG-OPEN-INGRESS", f"{owner}: ingress from the internet to {verdict[1]}", verdict[0],
               attr_line(rule, hit), f"The rule allows {verdict[1]} from 0.0.0.0/0 or ::/0.",
               "Restrict the source to known CIDR ranges or a security group; use a bastion/SSM/VPN for admin "
               "access and keep data stores private.",
               impact="The service is exposed to internet-wide scanning and brute-force attempts.",
               cwe=("CWE-284",), refs=(_REF_SG,))


def _wildcard_statement(effect: object, actions: object, resources: object) -> bool:
    return (str(effect or "Allow") == "Allow" and bool({"*", "*:*"} & set(strings(actions)))
            and "*" in strings(resources))


def _policy_wildcard(policy: object) -> bool:
    if isinstance(policy, Expr):
        policy = policy.args[0] if policy.func == "jsonencode" and policy.args else None
    elif isinstance(policy, str):
        try:
            policy = json.loads(policy)
        except ValueError:
            return False
    if not isinstance(policy, dict):
        return False
    statements = policy.get("Statement")
    return any(
        isinstance(s, dict) and "NotAction" not in s
        and _wildcard_statement(s.get("Effect"), s.get("Action"), s.get("Resource"))
        for s in (statements if isinstance(statements, list) else [statements])
    )


def _iam_finding(tf: TF, owner: str, line: int) -> None:
    tf.add("IAM-WILDCARD", f"{owner}: IAM policy allows every action on every resource", Severity.HIGH, line,
           "A statement has Effect Allow with Action '*' and Resource '*'.",
           "Grant only the specific actions and resource ARNs the principal needs.",
           impact="Any principal with this policy has full administrative access to the account.",
           cwe=("CWE-269",), refs=(_REF_IAM,))


def check_aws(tf: TF, block: Block) -> None:
    rtype, attrs, owner = block.labels[0], block.attrs, address(block)
    if block.type == "data":
        if rtype == "aws_iam_policy_document":
            for st in children(block, "statement"):
                if not st.attrs.get("not_actions") and _wildcard_statement(
                    st.attrs.get("effect"), st.attrs.get("actions"), st.attrs.get("resources")
                ):
                    _iam_finding(tf, f"data {owner}", attr_line(st, "actions"))
        return
    if rtype == "aws_security_group":
        for rule in children(block, "ingress"):
            _sg_rule(tf, owner, rule, ("cidr_blocks", "ipv6_cidr_blocks"), "protocol")
    elif rtype == "aws_security_group_rule" and attrs.get("type") == "ingress":
        _sg_rule(tf, owner, block, ("cidr_blocks", "ipv6_cidr_blocks"), "protocol")
    elif rtype == "aws_vpc_security_group_ingress_rule":
        _sg_rule(tf, owner, block, ("cidr_ipv4", "cidr_ipv6"), "ip_protocol")
    elif rtype in ("aws_s3_bucket", "aws_s3_bucket_acl") and attrs.get("acl") in (
        "public-read", "public-read-write"
    ):
        tf.add("S3-PUBLIC", f"{owner}: bucket ACL is {attrs['acl']}",
               Severity.HIGH if attrs["acl"] == "public-read-write" else Severity.MEDIUM, attr_line(block, "acl"),
               f"The canned ACL {attrs['acl']} grants access to everyone on the internet.",
               "Use a private ACL with S3 Block Public Access; serve public content through CloudFront.",
               impact="Bucket objects are publicly readable" + (
                   " and writable." if attrs["acl"].endswith("write") else "."),
               cwe=("CWE-732",), refs=(_REF_S3,))
    elif rtype == "aws_s3_bucket_public_access_block":
        off = [f for f in _PAB_FLAGS if attrs.get(f, False) is False]
        if off:
            tf.add("S3-PUBLIC", f"{owner}: S3 Block Public Access is not fully enabled", Severity.MEDIUM,
                   next((attr_line(block, f) for f in off if f in attrs), block.line),
                   f"These settings are false or omitted (the provider default is false): {', '.join(off)}.",
                   "Set all four Block Public Access settings to true.",
                   impact="Public ACLs or bucket policies can expose the bucket's objects.",
                   cwe=("CWE-732",), refs=(_REF_S3,))
    elif rtype in ("aws_db_instance", "aws_rds_cluster_instance", "aws_redshift_cluster"):
        if attrs.get("publicly_accessible") is True:
            tf.add("RDS-PUBLIC", f"{owner}: database is publicly accessible", Severity.HIGH,
                   attr_line(block, "publicly_accessible"), "publicly_accessible = true gives the instance a "
                   "public address (reachability still depends on its security groups).",
                   "Set publicly_accessible = false and reach the database through private networking.",
                   impact="The database endpoint is exposed to the internet.", cwe=("CWE-284",),
                   refs=("https://docs.aws.amazon.com/AmazonRDS/latest/UserGuide/USER_VPC.WorkingWithRDSInstanceinaVPC.html",))
        if rtype == "aws_db_instance":
            _unencrypted(tf, block, owner, "storage_encrypted", ("replicate_source_db", "snapshot_identifier"))
    elif rtype == "aws_ebs_volume":
        _unencrypted(tf, block, owner, "encrypted", ("snapshot_id",))
    elif rtype in _POLICY_TYPES and _policy_wildcard(attrs.get("policy")):
        _iam_finding(tf, owner, attr_line(block, "policy"))
    elif rtype in ("aws_instance", "aws_launch_template"):
        _instance(tf, block, owner)


def _unencrypted(tf: TF, block: Block, owner: str, flag: str, inherits: tuple[str, ...]) -> None:
    value = block.attrs.get(flag)
    if value is False or (flag not in block.attrs and not any(k in block.attrs for k in inherits)):
        explicit = value is False
        tf.add("UNENCRYPTED-STORAGE", f"{owner}: storage encryption is " + ("disabled" if explicit else "not set"),
               Severity.MEDIUM, attr_line(block, flag),
               f"{flag} is " + ("false." if explicit else "omitted (provider default: false; an account-level "
                                "default-encryption setting is not visible here)."),
               f"Set {flag} = true (with a KMS key where required).",
               impact="Data at rest, snapshots and backups are stored unencrypted.", cwe=("CWE-311",),
               refs=(_REF_RDS,), potential=not explicit)


def _instance(tf: TF, block: Block, owner: str) -> None:
    holders = [block, *children(block, "network_interfaces")]
    for holder in holders:
        if holder.attrs.get("associate_public_ip_address") is True:
            tf.add("PUBLIC-IP-INSTANCE", f"{owner}: instance gets a public IP address", Severity.INFO,
                   attr_line(holder, "associate_public_ip_address"), "associate_public_ip_address = true.",
                   "Place instances in private subnets behind a load balancer or NAT unless a public address is "
                   "required.", impact="The instance is directly addressable from the internet (subject to its "
                   "security groups).", cwe=("CWE-668",), refs=(_REF_SG,))
    options = children(block, "metadata_options")
    if not any(o.attrs.get("http_tokens") == "required" or o.attrs.get("http_endpoint") == "disabled"
               for o in options):
        line = attr_line(options[0], "http_tokens") if options else block.line
        tf.add("IMDSV1", f"{owner}: instance metadata service v1 is allowed", Severity.LOW, line,
               "metadata_options.http_tokens is not 'required', so IMDSv1 (no session token) stays usable unless "
               "an account-level default enforces IMDSv2.",
               "Add metadata_options { http_tokens = \"required\" }.",
               impact="An SSRF flaw in an application on the instance can read its IAM role credentials.",
               cwe=("CWE-918",), refs=(_REF_IMDS,), potential=True)
