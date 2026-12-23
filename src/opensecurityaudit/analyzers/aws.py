"""AWS settings that expose data or give an attacker a foothold.

Terraform, CloudFormation, SAM and Serverless files are read into the same `Resource` first, so each fact about AWS is
written once, with the names that the two languages use for it.
"""

from __future__ import annotations

import re
from collections.abc import Callable
from dataclasses import dataclass, field
from typing import Any

from ..core.models import Confidence, Raw
from ..discover.walk import File
from .common import hit, items, no, yes
from .policy import policy_hits
from .ports import EVERYONE, port_hits

LOW, MEDIUM, HIGH = Confidence.LOW, Confidence.MEDIUM, Confidence.HIGH
SECRET_KEY = re.compile(r"(passw(or)?d|secret|api_?key|access_?key|private_?key|token|credential)s?$", re.I)
NOT_A_VALUE = re.compile(r"^\s*$|\$|^!|\{\{|<|^arn:|^(changeme|example|xxx+|\*+|true|false|none|null|\d{1,4})$|_FILE$|^(?:~|\.{1,2})?/|\.(?:pem|key|pub)$", re.I)
OLD_TLS = re.compile(r"TLS-1-[01]\b|2015-05|2016-08|FS-2018-06|TLSv1(\.1)?(_2016)?$|SSLv3|TLS_1_0|Policy-Min-TLS-1-0", re.I)


@dataclass(slots=True)
class Resource:
    kind: str
    name: str
    props: dict[str, Any]
    file: File
    line: int
    lines: Callable[[str], int] = field(default=lambda _: 0)

    def get(self, path: str) -> list[Any]:
        """Every value at `a.b.c`. Lists on the way are opened, because a block can be there more than once."""
        found: list[Any] = [self.props]
        for part in path.split("."):
            found = [v[part] for f in found for v in items(f) if isinstance(v, dict) and part in v]
        return [x for f in found for x in items(f)]

    def one(self, *paths: str) -> Any:
        return next((v for p in paths for v in self.get(p)), None)

    def where(self, path: str) -> int:
        return self.lines(path) or self.line


def unknown(value: Any) -> bool:
    return isinstance(value, dict) or type(value).__name__ == "Unknown" or isinstance(value, str) and value.startswith(("!", "${"))


# rule, resources, setting, unsafe when, words, changes. `{}` holds the name.
Row = tuple[str, tuple[str, ...], str, Callable[[Any], bool], str, dict[str, Any]]
OFF = {"conf": HIGH}
RDS, RDS_TF = ("AWS::RDS::DBInstance", "AWS::RDS::DBCluster", "AWS::DocDB::DBCluster", "AWS::Neptune::DBCluster"), ("aws_db_instance", "aws_rds_cluster", "aws_docdb_cluster", "aws_neptune_cluster")
NO_LOGIN = "Function '{}' has an address on the internet that asks for no login. Anyone who has the address can start it."
GUEST = "'{}' hands AWS credentials to visitors who never logged in."
PLAIN = "'{}' accepts plain HTTP, so logins and data can be read on the way."
STREAM = "'{}' doesn't encrypt the traffic to its clients."
SETTINGS: list[Row] = [
    ("infra.open-function", ("AWS::Lambda::Url",), "AuthType", lambda v: v == "NONE", NO_LOGIN, {"conf": MEDIUM}),
    ("infra.open-function", ("aws_lambda_function_url",), "authorization_type", lambda v: v == "NONE", NO_LOGIN, {"conf": MEDIUM}),
    ("infra.open-function", ("AWS::Serverless::Function",), "FunctionUrlConfig.AuthType", lambda v: v == "NONE", NO_LOGIN, {"conf": MEDIUM}),
    ("infra.guest-identity", ("AWS::Cognito::IdentityPool",), "AllowUnauthenticatedIdentities", yes, GUEST, {"conf": MEDIUM}),
    ("infra.guest-identity", ("aws_cognito_identity_pool",), "allow_unauthenticated_identities", yes, GUEST, {"conf": MEDIUM}),
    *[("infra.public-db", (cfn, tf), key, yes, "Database '{}' gets a public address.", OFF) for cfn, tf, keys in (
        ("AWS::RDS::DBInstance", "aws_db_instance", ("PubliclyAccessible", "publicly_accessible")), ("AWS::RDS::DBCluster", "aws_rds_cluster_instance", ("PubliclyAccessible", "publicly_accessible")),
        ("AWS::Redshift::Cluster", "aws_redshift_cluster", ("PubliclyAccessible", "publicly_accessible")), ("AWS::RedshiftServerless::Workgroup", "aws_redshiftserverless_workgroup", ("PubliclyAccessible", "publicly_accessible")),
        ("AWS::DMS::ReplicationInstance", "aws_dms_replication_instance", ("PubliclyAccessible", "publicly_accessible")), ("AWS::DocDB::DBInstance", "aws_neptune_cluster_instance", ("PubliclyAccessible", "publicly_accessible"))) for key in keys],
    *[("infra.no-encryption", kinds, key, no, "'{}' switches encryption of the stored data off.", OFF) for kinds, key in (
        (RDS, "StorageEncrypted"), (RDS_TF, "storage_encrypted"), (("AWS::EFS::FileSystem", "AWS::EC2::Volume", "AWS::Redshift::Cluster"), "Encrypted"), (("aws_efs_file_system", "aws_ebs_volume", "aws_redshift_cluster"), "encrypted"),
        (("aws_instance", "aws_launch_configuration"), "root_block_device.encrypted"), (("aws_instance", "aws_launch_configuration"), "ebs_block_device.encrypted"), (("AWS::ElastiCache::ReplicationGroup",), "AtRestEncryptionEnabled"),
        (("aws_elasticache_replication_group",), "at_rest_encryption_enabled"), (("AWS::OpenSearchService::Domain", "AWS::Elasticsearch::Domain"), "EncryptionAtRestOptions.Enabled"), (("aws_opensearch_domain", "aws_elasticsearch_domain"), "encrypt_at_rest.enabled"))],
    *[("infra.plain-http", kinds, key, no, STREAM, OFF) for kinds, key in ((("AWS::ElastiCache::ReplicationGroup",), "TransitEncryptionEnabled"), (("aws_elasticache_replication_group",), "transit_encryption_enabled"),
        (("AWS::OpenSearchService::Domain", "AWS::Elasticsearch::Domain"), "DomainEndpointOptions.EnforceHTTPS"), (("aws_opensearch_domain", "aws_elasticsearch_domain"), "domain_endpoint_options.enforce_https"))],
    *[("infra.plain-http", ("AWS::CloudFront::Distribution",), f"DistributionConfig.{key}.ViewerProtocolPolicy", lambda v: v == "allow-all", PLAIN, OFF) for key in ("DefaultCacheBehavior", "CacheBehaviors")],
    *[("infra.plain-http", ("aws_cloudfront_distribution",), f"{key}.viewer_protocol_policy", lambda v: v == "allow-all", PLAIN, OFF) for key in ("default_cache_behavior", "ordered_cache_behavior")],
    *[("infra.weak-tls", kinds, key, lambda v: bool(OLD_TLS.search(str(v))), "'{}' still accepts TLS 1.0 or 1.1.", OFF) for kinds, key in (
        (("AWS::ElasticLoadBalancingV2::Listener",), "SslPolicy"), (("aws_lb_listener", "aws_alb_listener"), "ssl_policy"), (("AWS::CloudFront::Distribution",), "DistributionConfig.ViewerCertificate.MinimumProtocolVersion"),
        (("aws_cloudfront_distribution",), "viewer_certificate.minimum_protocol_version"), (("AWS::ApiGateway::DomainName",), "SecurityPolicy"), (("aws_api_gateway_domain_name",), "security_policy"))],
    *[("infra.no-backup", kinds, key, lambda v: str(v) == "0", "Database '{}' keeps no automatic backups.", OFF) for kinds, key in ((("AWS::RDS::DBInstance",), "BackupRetentionPeriod"), (("aws_db_instance",), "backup_retention_period"))],
    *[("infra.weak-trail", kinds, key, no, words, OFF) for kinds, key, words in (
        (("AWS::CloudTrail::Trail",), "IsLogging", "The audit log '{}' is switched off."), (("aws_cloudtrail",), "enable_logging", "The audit log '{}' is switched off."),
        (("AWS::CloudTrail::Trail",), "EnableLogFileValidation", "Nobody can tell whether the audit log '{}' was changed later."), (("aws_cloudtrail",), "enable_log_file_validation", "Nobody can tell whether the audit log '{}' was changed later."),
        (("AWS::CloudTrail::Trail",), "IsMultiRegionTrail", "The audit log '{}' sees one region only, and an attacker can work in another."), (("aws_cloudtrail",), "is_multi_region_trail", "The audit log '{}' sees one region only, and an attacker can work in another."))],
    *[("infra.public-bucket", ("AWS::S3::Bucket",), f"PublicAccessBlockConfiguration.{key}", no, "Bucket '{}' switches the block on public access off.", {"conf": MEDIUM, "severity": "medium"}) for key in ("BlockPublicAcls", "BlockPublicPolicy", "RestrictPublicBuckets")],
    *[("infra.metadata-v1", kinds, key, lambda v: v == "optional", "'{}' still answers the old metadata protocol.", OFF) for kinds, key in (
        (("AWS::EC2::LaunchTemplate",), "LaunchTemplateData.MetadataOptions.HttpTokens"), (("AWS::EC2::Instance",), "MetadataOptions.HttpTokens"), (("aws_instance", "aws_launch_template", "aws_launch_configuration"), "metadata_options.http_tokens"))],
    *[("k8s.privileged", kinds, key, yes, "The container in '{}' is privileged.", OFF) for kinds, key in ((("AWS::ECS::TaskDefinition",), "ContainerDefinitions.Privileged"), (("aws_ecs_task_definition",), "container_definitions.privileged"))],
]
POLICY_KEYS = ("PolicyDocument", "AssumeRolePolicyDocument", "KeyPolicy", "ResourcePolicy", "RepositoryPolicyText", "AccessPolicies", "FileSystemPolicy", "policy", "assume_role_policy", "access_policies", "resource_policy", "Policy")
ADMIN = re.compile(r"(?:^|/)(AdministratorAccess|IAMFullAccess|PowerUserAccess)$")


def check(resources: list[Resource]) -> list[Raw]:
    out: list[Raw] = []
    balancers = [r for r in resources if r.kind in ("AWS::ElasticLoadBalancingV2::LoadBalancer", "aws_lb", "aws_alb")]
    inside = {r.file.path for r in balancers if yes(r.one("internal")) or r.one("Scheme") == "internal"} - {r.file.path for r in balancers if not yes(r.one("internal")) and r.one("Scheme") != "internal"}
    for res in resources:
        for rule, kinds, path, unsafe, words, more in SETTINGS:
            if res.kind in kinds and any(not unknown(v) and v is not None and unsafe(v) for v in res.get(path)):
                out.append(hit(rule, res.file, res.where(path), words.format(res.name), key=res.name, **more))
        for special in (_policies, _network, _cluster, _database, _caller, _secrets):
            out += special(res)
        if res.file.path not in inside:
            out += _listener(res)
    return _once(out + _open_api(resources))


def _once(found: list[Raw]) -> list[Raw]:
    """One place in a file is one finding for each rule, also when two settings lead to it."""
    seen: dict[tuple, Raw] = {}
    for raw in found:
        seen.setdefault((raw.rule, raw.file, raw.key or raw.line, raw.what if raw.rule in ("infra.weak-trail", "infra.secret-literal", "infra.open-port") else ""), raw)
    return list(seen.values())


def _policies(res: Resource) -> list[Raw]:
    if res.kind in ("AWS::EC2::VPCEndpoint", "aws_vpc_endpoint", "aws_vpc_endpoint_policy"):
        return []  # it only applies inside the private network, and "everyone" is the usual value
    out = [r for key in POLICY_KEYS if res.kind != "aws_iam_policy_document" for p in res.get(key) for r in policy_hits(res.file, p, res.where(key), res.name)]
    if res.kind == "aws_iam_policy_document":
        out += policy_hits(res.file, res.props, res.line, res.name)
    for key in ("Policies", "inline_policy"):
        out += [r for p in res.get(key) if isinstance(p, dict) for r in policy_hits(res.file, p.get("PolicyDocument") or p.get("policy") or p, res.where(key), res.name)]
    for key in ("ManagedPolicyArns", "Policies", "managed_policy_arns", "policy_arn"):
        for arn in res.get(key):
            m = ADMIN.search(arn) if isinstance(arn, str) else None
            if m:
                out.append(hit("infra.wide-iam", res.file, res.where(key), f"{res.name} attaches {m.group(1)}.", key=res.name))
    return out


def _network(res: Resource) -> list[Raw]:
    out: list[Raw] = []
    if res.kind in ("AWS::EC2::SecurityGroup", "AWS::EC2::SecurityGroupIngress"):
        for rule in res.get("SecurityGroupIngress") if res.kind.endswith("Group") else [res.props]:
            if isinstance(rule, dict) and (rule.get("CidrIp") in EVERYONE or rule.get("CidrIpv6") in EVERYONE):
                out += port_hits(res.file, getattr(rule, "line", 0) or res.line, res.name, rule.get("FromPort"), rule.get("ToPort"), rule.get("IpProtocol"))
    elif res.kind in ("aws_security_group", "aws_default_security_group", "aws_security_group_rule", "aws_vpc_security_group_ingress_rule"):
        for rule in res.get("ingress") if res.kind.endswith("group") else [res.props]:
            if not isinstance(rule, dict) or rule.get("type") == "egress":
                continue
            reach = [x for k in ("cidr_blocks", "ipv6_cidr_blocks", "cidr_ipv4", "cidr_ipv6") for x in items(rule.get(k))]
            if any(x in EVERYONE for x in reach):
                key = next((k for k in ("cidr_blocks", "cidr_ipv4", "ipv6_cidr_blocks", "cidr_ipv6") if k in getattr(rule, "lines", {})), "")
                out += port_hits(res.file, getattr(rule, "lines", {}).get(key) or res.line, res.name, rule.get("from_port"), rule.get("to_port"), rule.get("protocol", rule.get("ip_protocol")))
    return out


def _cluster(res: Resource) -> list[Raw]:
    """The API of a cluster faces the whole internet unless someone limits it."""
    if res.kind not in ("AWS::EKS::Cluster", "aws_eks_cluster"):
        return []
    base, access, cidrs = ("ResourcesVpcConfig", "EndpointPublicAccess", "PublicAccessCidrs") if res.kind.startswith("AWS") else ("vpc_config", "endpoint_public_access", "public_access_cidrs")
    public, reach = res.one(f"{base}.{access}"), res.get(f"{base}.{cidrs}")
    if no(public) or unknown(public) or any(unknown(r) for r in reach) or reach and not any(r in EVERYONE for r in reach):
        return []
    return [hit("infra.open-cluster", res.file, res.where(base), f"The control address of cluster '{res.name}' can be reached from everywhere{'' if reach else ', which is the default'}.", key=res.name, conf=HIGH if reach else MEDIUM)]


def _database(res: Resource) -> list[Raw]:
    """RDS leaves a new database unencrypted unless it is asked to. Aurora encrypts new clusters by itself since February 2026."""
    key, skip = {"AWS::RDS::DBInstance": ("StorageEncrypted", ("SourceDBInstanceIdentifier", "DBClusterIdentifier", "DBSnapshotIdentifier", "KmsKeyId")), "aws_db_instance": ("storage_encrypted", ("replicate_source_db", "snapshot_identifier", "kms_key_id"))}.get(res.kind, ("", ()))
    engine = str(res.one("Engine", "engine") or "")
    if not key or key in res.props or any(s in res.props for s in skip) or "aurora" in engine:
        return []
    return [hit("infra.no-encryption", res.file, res.line, f"Database '{res.name}' doesn't ask for encryption, and RDS leaves it off by default.", conf=MEDIUM, key=res.name)]


def _caller(res: Resource) -> list[Raw]:
    """Who may start a function. A service such as S3 acts for every customer, so the source has to be named."""
    if res.kind not in ("AWS::Lambda::Permission", "aws_lambda_permission"):
        return []
    who = res.one("Principal", "principal")
    limits = [k for k in ("SourceArn", "SourceAccount", "PrincipalOrgID", "EventSourceToken", "source_arn", "source_account", "principal_org_id", "event_source_token") if k in res.props]
    if who == "*" and not limits:
        by_url = res.one("FunctionUrlAuthType", "function_url_auth_type") == "NONE"
        return [] if by_url else [hit("infra.public-policy", res.file, res.where("principal"), f"{res.name} lets every AWS account start this function.", key=res.name)]
    if isinstance(who, str) and who.endswith(".amazonaws.com") and not limits:
        return [hit("infra.confused-deputy", res.file, res.where("principal"), f"{res.name} lets {who} start the function and doesn't say for which source, so the same service can be used from a stranger's account.", conf=MEDIUM, key=res.name)]
    return []


def _secrets(res: Resource) -> list[Raw]:
    out: list[Raw] = []
    places = [(key, value) for holder in ("Environment.Variables", "environment.variables", "ContainerDefinitions.Environment", "container_definitions.environment") for block in res.get(holder) if isinstance(block, dict) for key, value in ([(block.get("Name", block.get("name")), block.get("Value", block.get("value")))] if {"Name", "name"} & set(block) and {"Value", "value"} & set(block) else block.items())]
    if res.kind.startswith("AWS::"):
        places += [(k, res.props.get(k)) for k in ("MasterUserPassword", "AuthToken", "SecretString") if k in res.props]
    for key, value in places:
        if isinstance(value, str) and SECRET_KEY.search(str(key)) and len(value) > 3 and not unknown(value) and not NOT_A_VALUE.search(value):
            line = next((n for n in range(res.line, min(res.line + 400, len(res.file.lines)) + 1) if str(key) in res.file.lines[n - 1]), res.line)
            out.append(hit("infra.secret-literal", res.file, line, f"'{key}' of {res.name} has its value in the file.", conf=MEDIUM, key=f"{res.name}/{key}", code=f"{key} = ***"))
    return out


def _listener(res: Resource) -> list[Raw]:
    if res.kind not in ("AWS::ElasticLoadBalancingV2::Listener", "aws_lb_listener", "aws_alb_listener") or res.one("Protocol", "protocol") != "HTTP":
        return []
    if "forward" not in (res.one("DefaultActions.Type", "default_action.type"),):
        return []
    return [hit("infra.plain-http", res.file, res.where("protocol") or res.line, f"Listener '{res.name}' passes plain HTTP on instead of redirecting to HTTPS.", conf=MEDIUM, key=res.name)]


def _open_api(resources: list[Resource]) -> list[Raw]:
    """Many methods are public on purpose, so a file gets one finding with the list, not one for each method."""
    open_ones: dict[str, list[Resource]] = {}
    for res in resources:
        if res.kind in ("AWS::ApiGateway::Method", "aws_api_gateway_method"):
            bare = res.one("AuthorizationType", "authorization") == "NONE" and not yes(res.one("ApiKeyRequired", "api_key_required")) and res.one("HttpMethod", "http_method") != "OPTIONS"
        elif res.kind in ("AWS::ApiGatewayV2::Route", "aws_apigatewayv2_route"):
            how = res.one("AuthorizationType", "authorization_type")
            bare = how in (None, "NONE") and not str(res.one("RouteKey", "route_key")).startswith(("OPTIONS", "$"))
        else:
            bare = res.kind == "serverless::http"
        if bare:
            open_ones.setdefault(res.file.path, []).append(res)
    return [hit("infra.open-api", group[0].file, group[0].line, f"{len(group)} API {'route has' if len(group) == 1 else 'routes have'} no authorizer: {', '.join(r.name for r in group[:5])}{' and more' if len(group) > 5 else ''}. The function behind has to check the login itself.", conf=LOW, key="open-api") for group in open_ones.values()]
