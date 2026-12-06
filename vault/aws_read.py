"""Execute SDK operations with the credentials of a verified AWS principal."""

import base64
import json
import os
import re
from itertools import islice

from botocore.config import Config
from botocore.exceptions import BotoCoreError, ClientError, ParamValidationError, UnknownServiceError
from botocore.loaders import Loader
from botocore.response import StreamingBody
from botocore.session import Session

from . import scope

ACCOUNT = re.compile(r"[0-9]{12}\Z")
PRINCIPAL = re.compile(r"arn:(aws(?:-[a-z]+)*):iam::([0-9]{12}):(role|user)/([\w+=,.@/-]+)\Z")
SERVICE = re.compile(r"[a-z0-9][a-z0-9-]*\Z")
OPERATION = re.compile(r"[A-Za-z][A-Za-z0-9_-]*\Z")
SECRET_FIELDS = {"secretaccesskey", "sessiontoken", "securitytoken", "accesskeyid",
                 "secretstring", "secretbinary", "password", "privatekey", "authorizationtoken",
                 "accesstoken", "refreshtoken", "clientsecret", "plaintext", "decryptedprivatekey"}
STREAM_BYTES = 64 * 1024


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


def validate_request(request, *, paginated=False):
    service, operation = request["service"], request["operation"]
    region = request.get("region")
    if (not SERVICE.fullmatch(service) or not OPERATION.fullmatch(operation)
            or (region is not None and not scope.AWS_REGION.fullmatch(region))
            or not isinstance(request["parameters"], dict)
            or "PaginationConfig" in request["parameters"]):
        raise scope.Rejected("Provide an AWS SDK service, operation, region, and parameter object.")
    if paginated:
        limit, max_pages = request["limit"], request["max_pages"]
        if type(limit) is not int or limit < 1 or type(max_pages) is not int or max_pages < 1:
            raise scope.Rejected("Pagination counts must be positive integers.")


def sdk_operation(sdk, operation):
    snake = operation.replace("-", "_")
    methods = sdk.meta.method_to_api_mapping
    method = snake if snake in methods else next(
        (name for name, api in methods.items() if api == operation), None,
    )
    if method is None:
        raise scope.Rejected("The installed AWS SDK does not recognize this operation for the selected service.")
    return method, sdk.meta.service_model.operation_model(methods[method])


def response_value(value, shape=None):
    if shape is not None and getattr(shape, "metadata", {}).get("sensitive"):
        return "[REDACTED]"
    if isinstance(value, dict):
        children = getattr(shape, "members", {})
        map_value = getattr(shape, "value", None)
        secure_parameter = value.get("Type") == "SecureString"
        return {
            key: (
                "[REDACTED]" if (re.sub(r"[^a-z0-9]", "", key.lower()) in SECRET_FIELDS
                                 or (secure_parameter and key == "Value"))
                else response_value(item, children.get(key, map_value))
            )
            for key, item in value.items() if key != "ResponseMetadata"
        }
    if isinstance(value, list):
        return [response_value(item, getattr(shape, "member", None)) for item in value]
    if isinstance(value, StreamingBody):
        try:
            chunk = value.read(STREAM_BYTES + 1)
            if len(chunk) > STREAM_BYTES:
                return {"omitted": True, "reason": "Stream exceeds the inline response size.",
                        "suggestion": "Use a byte range if supported by this AWS operation."}
            return response_value(chunk)
        finally:
            value.close()
    if isinstance(value, bytes):
        return {"encoding": "base64", "data": base64.b64encode(value).decode()}
    return value


def execute(route, credentials, request, identity, remaining, *, paginated=False):
    service, operation = request["service"], request["operation"]
    region = request.get("region") or route["region"]
    parameters = dict(request["parameters"])
    try:
        sdk = client(service, region, credentials)
        method, model = sdk_operation(sdk, operation)
        if service == "s3" and model.input_shape and "ExpectedBucketOwner" in model.input_shape.members:
            parameters.setdefault("ExpectedBucketOwner", route["account_id"])
        if not remaining():
            raise scope.Rejected("Vault window expired before the AWS request.")
        if paginated:
            return read_pages(sdk, method, model.output_shape, parameters, request, identity, remaining)
        result = getattr(sdk, method)(**parameters)
        return {"identity": identity, "result": response_value(result, model.output_shape)}
    except UnknownServiceError:
        raise scope.Rejected("The installed AWS SDK does not recognize this service.") from None
    except ParamValidationError:
        raise scope.Rejected(f"AWS {operation} received invalid SDK parameters.") from None
    except ClientError as error:
        code = error.response.get("Error", {}).get("Code", "")
        code = code if re.fullmatch(r"[\w.-]{1,60}", code) else "AWS error"
        raise scope.Rejected(f"AWS {operation} failed ({code}).") from None
    except BotoCoreError:
        raise scope.Rejected(f"AWS {operation} could not complete. Check the resource state before retrying a change.") from None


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


def read_pages(sdk, method, output_shape, parameters, request, identity, remaining):
    if request["service"] == "s3" and method == "list_object_versions":
        pages = s3_version_pages(sdk, parameters, request["limit"], remaining)
    elif sdk.can_paginate(method):
        pages = sdk.get_paginator(method).paginate(
            **parameters, PaginationConfig={"MaxItems": request["limit"]},
        )
    else:
        pages = iter([getattr(sdk, method)(**parameters)])
    rows = []
    truncated = False
    for page in islice(pages, request["max_pages"]):
        rows.append(response_value(page, output_shape))
        truncated = any(page.get(key) for key in ("NextToken", "nextToken", "NextMarker",
                                                 "NextContinuationToken", "IsTruncated"))
        if not remaining():
            break
    truncated = bool(truncated or getattr(pages, "resume_token", None))
    return {"identity": identity, "pages": rows, "truncated": truncated}
