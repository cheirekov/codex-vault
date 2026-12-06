"""Verify an explicit AWS principal before running a supported read."""

import json
import os
import re
from itertools import islice

from botocore.config import Config
from botocore.exceptions import BotoCoreError, ClientError
from botocore.loaders import Loader
from botocore.session import Session

from . import scope

ACCOUNT = re.compile(r"[0-9]{12}\Z")
PRINCIPAL = re.compile(r"arn:(aws(?:-[a-z]+)*):iam::([0-9]{12}):(role|user)/([\w+=,.@/-]+)\Z")
OPERATIONS = {
    "s3": {"list_buckets", "head_bucket", "get_bucket_lifecycle_configuration",
           "get_bucket_versioning", "get_bucket_encryption", "get_public_access_block",
           "get_bucket_replication", "get_object_lock_configuration",
           "list_bucket_inventory_configurations", "list_object_versions"},
    "rds": {"describe_db_instances", "describe_db_clusters", "describe_db_snapshots",
            "describe_db_cluster_snapshots", "describe_db_instance_automated_backups"},
    "ecs": {"list_clusters", "describe_clusters", "list_services", "list_tasks"},
}


def load_registry(path):
    if not path.exists():
        return []
    try:
        rows = json.loads(path.read_text(encoding="utf-8"))
        if not isinstance(rows, list) or not all(isinstance(row, dict) for row in rows):
            raise ValueError
        seen = set()
        for row in rows:
            name, account = row["name"], row["account_id"]
            principal = PRINCIPAL.fullmatch(row["principal_arn"])
            aliases = row.get("aliases", [])
            if (not scope.SAFE_NAME.fullmatch(name) or name in seen or name == "default"
                    or not scope.SAFE_NAME.fullmatch(row.get("profile", name))
                    or not ACCOUNT.fullmatch(account) or not principal or principal[2] != account
                    or not scope.AWS_REGION.fullmatch(row["region"])
                    or not isinstance(aliases, list) or not all(
                        isinstance(alias, str) and 0 < len(alias) <= 88 for alias in aliases)):
                raise ValueError
            seen.add(name)
    except (OSError, KeyError, TypeError, ValueError):
        raise scope.Rejected("Check the AWS environments in aws.json.") from None
    return rows


def client(service, region, credentials):
    # Do not execute local credential helpers or use configured endpoint overrides.
    session = Session(session_vars={"profile": (None, None, None, None)})
    session.set_config_variable("config_file", os.devnull)
    session.set_config_variable("credentials_file", os.devnull)
    session.set_config_variable("sts_regional_endpoints", "regional")
    session.register_component("data_loader", Loader(
        extra_search_paths=[Loader.BUILTIN_DATA_PATH], include_default_search_paths=False,
    ))
    return session.create_client(
        service, region_name=region,
        aws_access_key_id=credentials["AccessKeyId"],
        aws_secret_access_key=credentials["SecretAccessKey"],
        aws_session_token=credentials.get("SessionToken"),
        config=Config(ignore_configured_endpoint_urls=True, connect_timeout=3,
                      read_timeout=5, retries={"total_max_attempts": 1}),
    )


def verify_identity(route, credentials):
    expected = PRINCIPAL.fullmatch(route["principal_arn"])
    try:
        result = client("sts", route["region"], credentials).get_caller_identity()
    except (BotoCoreError, ClientError):
        raise scope.Rejected("AWS could not verify the selected principal.") from None
    arn = result["Arn"]
    if expected[3] == "role":
        name = expected[4].rsplit("/", 1)[-1]
        prefix = f"arn:{expected[1]}:sts::{expected[2]}:assumed-role/{name}/"
        matches = arn.startswith(prefix) and bool(re.fullmatch(r"[\w+=,.@-]{2,64}", arn[len(prefix):]))
    else:
        matches = arn == expected[0]
    if result["Account"] != route["account_id"] or not matches:
        raise scope.Rejected("AWS account or principal differs from the selected environment.")
    return {"account_id": result["Account"], "principal_arn": arn}


def validate_request(request):
    service, operation = request["service"], request["operation"]
    region = request.get("region")
    limit, max_pages = request["limit"], request["max_pages"]
    if operation not in OPERATIONS.get(service, ()):
        raise scope.Rejected("This AWS operation is not enabled in the Vault read policy.")
    if ((region is not None and not scope.AWS_REGION.fullmatch(region))
            or type(limit) is not int or not 1 <= limit <= 100
            or type(max_pages) is not int or not 1 <= max_pages <= 10
            or not isinstance(request["parameters"], dict)
            or "PaginationConfig" in request["parameters"]):
        raise scope.Rejected("Choose a supported AWS read and valid query limits.")


def s3_version_pages(sdk, parameters, budget, remaining):
    # S3 counts versions, delete markers, and common prefixes against MaxKeys.
    # Keep both native cursors so the caller can resume at the exact boundary.
    page_size = parameters.pop("MaxKeys", budget)
    if type(page_size) is not int or not 1 <= page_size <= 1000:
        raise scope.Rejected("MaxKeys must be an integer from 1 to 1000.")
    while budget > 0 and remaining():
        page = sdk.list_object_versions(**parameters, MaxKeys=min(page_size, budget))
        yield page
        if not page.get("IsTruncated"):
            return
        budget -= sum(len(page.get(field, ())) for field in ("Versions", "DeleteMarkers", "CommonPrefixes"))
        parameters["KeyMarker"] = page["NextKeyMarker"]
        if version := page.get("NextVersionIdMarker"):
            parameters["VersionIdMarker"] = version
        else:
            parameters.pop("VersionIdMarker", None)


def read(route, credentials, request, identity, remaining):
    service, operation = request["service"], request["operation"]
    region = request.get("region") or route["region"]
    parameters = dict(request["parameters"])
    if service == "s3" and operation != "list_buckets":
        parameters["ExpectedBucketOwner"] = route["account_id"]
    try:
        sdk = client(service, region, credentials)
        if operation == "list_object_versions":
            pages = s3_version_pages(sdk, parameters, request["limit"], remaining)
        elif sdk.can_paginate(operation):
            pages = sdk.get_paginator(operation).paginate(
                **parameters, PaginationConfig={"MaxItems": request["limit"]},
            )
        else:
            pages = iter([getattr(sdk, operation)(**parameters)])
        rows = []
        size = 0
        truncated = False
        for page in islice(pages, request["max_pages"]):
            if not remaining():
                raise scope.Rejected("Vault window expired.")
            filtered = {key: value for key, value in page.items() if key != "ResponseMetadata"}
            wire = json.dumps(filtered, default=str)
            size += len(wire)
            if size > 80_000:
                # Fail explicitly instead of presenting a partial oversized result as complete.
                raise scope.Rejected("AWS response is too large. Narrow the query.")
            rows.append(json.loads(wire))
            truncated = any(filtered.get(key) for key in ("NextToken", "nextToken", "Marker",
                                                            "ContinuationToken", "IsTruncated"))
        truncated = bool(truncated or getattr(pages, "resume_token", None))
    except ClientError as error:
        code = error.response.get("Error", {}).get("Code", "")
        code = code if re.fullmatch(r"[\w.-]{1,60}", code) else "AWS error"
        raise scope.Rejected(f"AWS {operation} failed ({code}).") from None
    except BotoCoreError:
        raise scope.Rejected(f"AWS {operation} could not complete.") from None
    return {"identity": identity, "pages": rows, "truncated": truncated}
