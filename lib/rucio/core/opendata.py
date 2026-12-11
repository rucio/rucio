# Copyright European Organization for Nuclear Research (CERN) since 2012
#
# Licensed under the Apache License, Version 2.0 (the "License");
# you may not use this file except in compliance with the License.
# You may obtain a copy of the License at
#
#    http://www.apache.org/licenses/LICENSE-2.0
#
# Unless required by applicable law or agreed to in writing, software
# distributed under the License is distributed on an "AS IS" BASIS,
# WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
# See the License for the specific language governing permissions and
# limitations under the License.

import json
import logging
import time
from re import fullmatch, match, search
from typing import TYPE_CHECKING, Any, Optional, Union, cast
from urllib.parse import urlparse
from uuid import UUID

import requests
from dogpile.cache.api import NoValue
from sqlalchemy import and_, case, delete, exists, func, insert, update
from sqlalchemy.exc import DataError, IntegrityError
from sqlalchemy.sql.expression import bindparam, select

from rucio.common import exception
from rucio.common.cache import MemcacheRegion
from rucio.common.config import config_get, config_get_bool, config_get_int
from rucio.common.constants import DEFAULT_VO
from rucio.common.exception import OpenDataError, OpenDataInvalidStateUpdate
from rucio.common.types import InternalAccount
from rucio.core.did import list_files
from rucio.core.monitor import MetricManager
from rucio.core.replica import list_replicas
from rucio.core.rule import add_rule
from rucio.db.sqla import models
from rucio.db.sqla.constants import DIDType, OpenDataDIDState

if TYPE_CHECKING:
    from collections.abc import Sequence

    from sqlalchemy.orm import Session

    from rucio.common.constants import OPENDATA_DID_STATE_LITERAL
    from rucio.common.types import InternalScope

logger = logging.getLogger(__name__)

METRICS = MetricManager(module=__name__)
REGION = MemcacheRegion(expiration_time=7200)
EOS_PROBE_REGION = MemcacheRegion(expiration_time=86400)
EOS_PROBE_NEGATIVE_REGION = MemcacheRegion(expiration_time=300)

# Default lifetime of the EOS download tokens. It must be longer than the
# expiration time of the file listing cache (REGION above) so that download
# URLs served from the cache always carry a still-valid token.
DEFAULT_EOS_TOKEN_LIFETIME_SECONDS = 4 * 3600

# Sentinel to distinguish omitted fields from explicit None values during updates.
_PORTAL_RECORD_UNSET = object()

# Maximum value supported by the 32-bit INTEGER record_id database column.
_MAX_PORTAL_RECORD_ID = 2_147_483_647


def is_valid_opendata_did_state(state: str) -> bool:
    """
    Checks if the provided state string corresponds to a valid Opendata DID state.

    Parameters:
        state: The state string to validate (e.g., 'draft', 'public', 'suspended').

    Returns:
        True if the state is valid, False otherwise.
    """

    try:
        _ = OpenDataDIDState[state.upper()]
        return True
    except KeyError:
        return False


def validate_opendata_did_state(state: str) -> "OPENDATA_DID_STATE_LITERAL":
    """
    Validate the provided Opendata DID state string and return it in a consistent format.
    If the state is invalid, raise an OpenDataError with a message listing valid states.

    Parameters:
        state: The state string to validate (e.g., 'draft', 'public', 'suspended').

    Returns:
        The validated state string in lowercase.
    """

    state = state.lower()
    if not is_valid_opendata_did_state(state):
        raise OpenDataError(
            f"Invalid state '{state}'. Valid opendata states are: {', '.join([s.name.lower() for s in OpenDataDIDState])}")

    return cast("OPENDATA_DID_STATE_LITERAL", state)


def opendata_state_str_to_enum(state: "OPENDATA_DID_STATE_LITERAL") -> OpenDataDIDState:
    """
    Convert a string representation of an Opendata DID state to the corresponding OpenDataDIDState enum.
    If the state is invalid, raise an OpenDataError with a message listing valid states.

    Parameters:
        state: The state string to convert (e.g., 'draft', 'public', 'suspended').

    Returns:
        The corresponding OpenDataDIDState enum value.
    """

    return OpenDataDIDState[validate_opendata_did_state(state).upper()]


def _check_opendata_did_exists(
        *,
        scope: "InternalScope",
        name: str,
        session: "Session",
) -> bool:
    """
    Check if an Opendata DID does exist in the database.
    """

    query = select(models.OpenDataDid).where(
        and_(
            models.OpenDataDid.scope == scope,
            models.OpenDataDid.name == name
        )
    )
    result = session.execute(query).scalar()
    return result is not None


def list_opendata_dids(
        *,
        limit: Optional[int] = None,
        offset: Optional[int] = None,
        state: Optional[OpenDataDIDState] = None,
        session: "Session",
) -> dict[str, Any]:
    """
    List Opendata DIDs with optional filtering by state, limit, and offset.

    Parameters:
        limit: Maximum number of DIDs to return.
        offset: Offset for pagination.
        state: Filter by Opendata DID state.
        session: SQLAlchemy session to use for the query.

    Returns:
        A dictionary containing the total count, offset, and a list of DIDs.
    """

    count_query = select(func.count()).select_from(models.OpenDataDid)
    query = select(
        models.OpenDataDid.scope,
        models.OpenDataDid.name,
        models.OpenDataDid.state,
        models.OpenDataDid.created_at,
        models.OpenDataDid.updated_at,
    ).order_by(
        models.OpenDataDid.updated_at
    )

    if state is not None:
        count_query = count_query.where(models.OpenDataDid.state == state)
        query = query.where(models.OpenDataDid.state == state)

    total = session.execute(count_query).scalar_one()

    if limit is not None:
        query = query.limit(limit)

    if offset is not None:
        query = query.offset(offset)

    dids = [{"scope": scope, "name": name, "state": state, "created_at": created_at, "updated_at": updated_at} for
            scope, name, state, created_at, updated_at in session.execute(query)]

    response = {
        "total": total,
        "offset": offset if offset is not None else 0,
        "dids": dids,
    }

    return response


def get_opendata_meta(
        *,
        scope: "InternalScope",
        name: str,
        session: "Session",
) -> dict:
    """
    Retrieve the metadata associated with an Opendata DID.

    Parameters:
        scope: The scope of the Opendata DID.
        name: The name of the Opendata DID.
        session: SQLAlchemy session to use for the query.

    Returns:
        A dictionary containing the metadata for the specified Opendata DID.
    """

    query = select(
        models.OpenDataMeta.meta,
    ).where(
        and_(
            models.OpenDataMeta.name == name,
            models.OpenDataMeta.scope == scope,
        )
    )

    result = session.execute(query).mappings().fetchone()

    if not result:
        return {}
    else:
        return result["meta"]


def get_opendata_doi(
        *,
        scope: "InternalScope",
        name: str,
        session: "Session",
) -> Optional[str]:
    """
    Retrieve the DOI (Digital Object Identifier) associated with an Opendata DID.

    Parameters:
        scope: The scope of the Opendata DID.
        name: The name of the Opendata DID.
        session: SQLAlchemy session to use for the query.

    Returns:
        The DOI associated with the Opendata DID, or None if not found.
    """

    query = select(
        models.OpenDataDOI.doi,
    ).where(
        and_(
            models.OpenDataDOI.name == name,
            models.OpenDataDOI.scope == scope,
        )
    )

    result = session.execute(query).mappings().fetchone()

    if not result:
        return None
    else:
        return result["doi"]


def get_opendata_record_id(
        *,
        scope: "InternalScope",
        name: str,
        session: "Session",
) -> Optional[int]:
    """
    Retrieve the record ID associated with an Opendata DID.

    Parameters:
        scope: The scope of the Opendata DID.
        name: The name of the Opendata DID.
        session: SQLAlchemy session to use for the query.

    Returns:
        The Record ID associated with the Opendata DID, or None if not found.
    """

    query = select(
        models.OpenDataRecord.record_id,
    ).where(
        and_(
            models.OpenDataRecord.name == name,
            models.OpenDataRecord.scope == scope,
        )
    )

    result = session.execute(query).mappings().fetchone()

    if not result:
        return None
    else:
        return int(result["record_id"])


def _is_eos_host(host: str) -> bool:
    """
    Probe ``host`` to determine whether it exposes the EOS REST gateway.

    Calls the documented ``version_cmd`` endpoint of the EOS REST gateway
    (defined in ``proto/eos_rest_gateway/eos_rest_gateway_service.proto`` in
    the cern-eos/eos repository). A genuine EOS instance returns its
    standard command envelope ``{"retc": "0", "stdOut": "...", "stdErr": ""}``
    where ``stdOut`` carries an ``EOS_SERVER_VERSION=`` line. The probe is
    read-only and does not require client-cert auth.

    Positive results are cached for a long time; negative results for a short
    window so transient probe failures (network blips, gateway restarts) do
    not lock a host out indefinitely.
    """
    cached = EOS_PROBE_REGION.get(host)
    if not isinstance(cached, NoValue):
        return bool(cached)
    cached_neg = EOS_PROBE_NEGATIVE_REGION.get(host)
    if not isinstance(cached_neg, NoValue):
        return bool(cached_neg)

    ca_bundle = config_get("opendata", "eos_ca_bundle", raise_exception=False, default="/etc/grid-security/ca.pem")
    timeout = config_get_int("opendata", "eos_probe_timeout", raise_exception=False, default=3)
    url = f"https://{host}/v1/eos/rest/gateway/version_cmd"

    is_eos = False
    try:
        response = requests.post(
            url,
            json={},
            headers={"Content-Type": "application/json", "Accept": "application/json"},
            verify=ca_bundle,
            timeout=timeout,
            allow_redirects=False,
        )
        if response.status_code == 200:
            try:
                payload = response.json()
            except ValueError:
                payload = None
            if (
                isinstance(payload, dict)
                and str(payload.get("retc")) == "0"
                and "EOS_SERVER_VERSION=" in payload.get("stdOut", "")
            ):
                is_eos = True
        if not is_eos:
            logger.info(
                "Host %s did not respond as an EOS REST gateway (status=%s).",
                host, response.status_code,
            )
    except Exception as e:
        logger.warning("EOS probe failed for %s: %s", host, e)

    if is_eos:
        EOS_PROBE_REGION.set(host, True)
    else:
        EOS_PROBE_NEGATIVE_REGION.set(host, False)
    return is_eos


def _eos_grpc_gateway_token_command(
        eos_host: str,
        filename: str,
        lifetime_seconds: int,
) -> Optional[str]:
    """
    Sends a POST request to the EOS GRPC REST Gateway to generate an access token.
    The following environment configuration may need to be set on the target EOS instance: `EOS_MGM_ENABLE_REST_API=1`

    Args:
        eos_host: The hostname/URL of the EOS instance (e.g., 'https://eospilot.cern.ch' or just 'eospilot.cern.ch').
        filename: The path the token should grant access to.
        lifetime_seconds: How many seconds the token should be valid for.

    Returns:
        Optional[str]: The raw token string if successful, or None if the token could not be fetched.
    """
    # Calculate the exact expiration Unix timestamp
    expires_at = int(time.time()) + lifetime_seconds

    # Ensure the host has a valid HTTP scheme before we construct the URL
    if not eos_host.startswith("http://") and not eos_host.startswith("https://"):
        eos_host = f"https://{eos_host}"

    # Construct the endpoint URL
    eos_host = eos_host.rstrip('/')
    url = f"{eos_host}/v1/eos/rest/gateway/token_cmd"

    payload = {
        "path": filename,
        "expires": str(expires_at),
        "permission": "r",
    }

    headers = {
        "Content-Type": "application/json",
        "Accept": "application/json"
    }

    # This is the default location the FTS renewal daemon uses to store the proxy.
    cert = key = config_get("opendata", "eos_proxy_path", raise_exception=False, default="/opt/proxy/x509up")

    # Grid CA bundle for SSL verification
    ca_bundle = config_get("opendata", "eos_ca_bundle", raise_exception=False, default="/etc/grid-security/ca.pem")

    timeout = config_get_int("opendata", "eos_token_request_timeout", raise_exception=False, default=5)

    try:
        response = requests.post(
            url,
            json=payload,
            headers=headers,
            cert=(cert, key),
            verify=ca_bundle,
            timeout=timeout,
        )
        response.raise_for_status()
        response_data = response.json()

        token = response_data.get("stdOut", "").strip()

        if not token:
            logger.warning("EOS GRPC Gateway returned an empty token for '%s' on %s.", filename, eos_host)
            return None

        return token
    except Exception as e:
        logger.warning("Error fetching EOS GRPC token for '%s' on %s: %s", filename, eos_host, e)
        return None


def _generate_download_urls(uris: list[str]) -> list[str]:
    """
    Build tokenized download URLs for the given replica URIs.

    Only URIs whose host answers the EOS REST gateway probe are considered;
    for those, a read-only EOS token scoped to the file path is requested and
    appended to the URI as a ``token`` query parameter. URIs on non-EOS hosts
    or for which no token could be obtained are skipped.

    Args:
        uris: The replica URIs (e.g. 'root://eos.example:1094//eos/path/file.root').

    Returns:
        The list of download URLs, possibly empty.
    """
    lifetime = config_get_int("opendata", "eos_token_lifetime", raise_exception=False,
                              default=DEFAULT_EOS_TOKEN_LIFETIME_SECONDS)

    download_urls = []
    for uri in uris:
        try:
            parsed = urlparse(uri)
        except ValueError:
            logger.debug("Skipping malformed replica URI '%s'.", uri)
            continue

        host = parsed.hostname
        if not host or not _is_eos_host(host):
            continue

        path = parsed.path
        # PFNs such as 'root://host:1094//eos/path' carry a double slash before the path
        if path.startswith("//"):
            path = path[1:]

        token = _eos_grpc_gateway_token_command(
            eos_host=host,
            filename=path,
            lifetime_seconds=lifetime,
        )

        if token:
            separator = "&" if "?" in uri else "?"
            download_urls.append(f"{uri}{separator}token={token}")

    return download_urls


def get_opendata_did_files(
        *,
        scope: "InternalScope",
        name: str,
        use_cache: bool = False,
        include_download_urls: bool = False,
        session: "Session",
) -> dict[str, Any]:
    """
    Retrieve the files and replicas associated with an Opendata DID.

    Parameters:
        scope: The scope of the Opendata DID.
        name: The name of the Opendata DID.
        use_cache: If True, use caching to store/retrieve the result. Defaults to False.
        include_download_urls: If True, include download URLs for the files. Defaults to False.
        session: SQLAlchemy session to use for the query.

    Returns:
        A dictionary containing the list of files including replicas, cache hit status, and time elapsed in milliseconds.
    """

    time_start = time.perf_counter()

    # Append the include_download_urls flag to the cache key so we don't mix up responses
    cache_key = f"opendata_did_files_{scope}_{name}_dl_{include_download_urls}"

    if use_cache:
        file_list = REGION.get(cache_key)

        if not isinstance(file_list, NoValue):
            result = {
                "files": file_list,
                "cache_hit": True,
                "time_elapsed_millis": (time.perf_counter() - time_start) * 1000,
            }
            return result

    query = select(
        models.OpenDataDid.scope,
        models.OpenDataDid.name,
    ).where(
        and_(
            models.OpenDataDid.scope == scope,
            models.OpenDataDid.name == name,
        )
    )

    query_result = session.execute(query).mappings().fetchone()

    if not query_result:
        raise exception.OpenDataDataIdentifierNotFound(f"OpenData DID {scope}:{name} not found.")

    files = list_files(scope=scope, name=name)
    file_list = [
        {
            "scope": file["scope"],
            "name": file["name"],
            "bytes": file["bytes"],
            "adler32": file["adler32"],
        }
        for file in files
    ]

    rse_expression = config_get("opendata", "rse_expression", raise_exception=True)

    for i, file in enumerate(file_list):
        replicas = list_replicas(
            dids=[{"scope": file["scope"], "name": file["name"]}],
            rse_expression=rse_expression, session=session
        )
        uris = []
        for replica in replicas:
            pfns = replica["pfns"]
            for uri, data in pfns.items():
                if data["type"] != "DISK":
                    continue
                uris.append(uri)

        file_list[i]["uris"] = uris

    # Process download URLs before we cache the result
    if include_download_urls:
        for file in file_list:
            file["download_urls"] = _generate_download_urls(file.get("uris", []))

    # Now that the file_list is fully built (with or without download URLs), cache it
    if use_cache:
        REGION.set(cache_key, file_list)

    result = {
        "files": file_list,
        "cache_hit": False,
        "time_elapsed_millis": (time.perf_counter() - time_start) * 1000,
    }

    return result


def get_opendata_did(
        *,
        scope: "InternalScope",
        name: str,
        state: Optional[OpenDataDIDState] = None,
        include_files: bool = True,
        include_metadata: bool = False,
        include_doi: bool = True,
        include_rule: bool = True,
        include_record_id: bool = True,
        include_download_urls: bool = False,
        session: "Session",
) -> dict[str, Any]:
    """
    Retrieve information about an Opendata DID (Data Identifier).

    Parameters:
        scope: The scope under which the DID is registered.
        name: The name of the DID.
        state: Filter by Opendata DID state.
        include_files: If True, include a list of associated files. Defaults to True.
        include_metadata: If True, include extended metadata. Defaults to False.
        include_doi: If True, include DOI (Digital Object Identifier) information. Defaults to True.
        include_rule: If True, include the Opendata replication rule. Defaults to True.
        include_record_id: If True, include the record ID of the DID. Defaults to True.
        include_download_urls: If True, include download URLs for the files. Defaults to False.
        session: SQLAlchemy session to use for the query.

    Returns:
        A dictionary containing info about the specified DID which include "scope", "name", "state", "meta" (if requested), etc.
    """

    query = select(
        models.OpenDataDid.scope,
        models.OpenDataDid.name,
        models.OpenDataDid.state,
        models.OpenDataDid.created_at,
        models.OpenDataDid.updated_at,
    ).where(
        and_(
            models.OpenDataDid.scope == scope,
            models.OpenDataDid.name == name,
        )
    )

    if state is not None:
        query = query.where(models.OpenDataDid.state == state)

    result = session.execute(query).mappings().fetchone()

    if not result:
        raise exception.OpenDataDataIdentifierNotFound(f"OpenData DID {scope}:{name} not found.")

    result = dict(result)

    if include_doi:
        result["doi"] = get_opendata_doi(scope=scope, name=name, session=session)
    if include_record_id:
        result["record_id"] = get_opendata_record_id(scope=scope, name=name, session=session)
    if include_metadata:
        result["meta"] = get_opendata_meta(scope=scope, name=name, session=session)
    if include_rule:
        result["rule"] = _fetch_opendata_rule(scope=scope, name=name, session=session)
    if include_files:
        opendata_files = get_opendata_did_files(scope=scope, name=name, use_cache=True,
                                                include_download_urls=include_download_urls, session=session)
        result["files"] = opendata_files["files"]

        bytes_sum = sum(file["bytes"] for file in result["files"])
        extensions = set()
        replicas_missing = 0
        for file in result["files"]:
            if "uris" not in file or not file["uris"]:
                replicas_missing += 1
                continue
            for replica in file["uris"]:
                filename = replica.split("/")[-1]
                if "." in filename:
                    extensions.add(filename.split(".")[-1])

        result["files_summary"] = {
            "length": len(result["files"]),
            "bytes": bytes_sum,
            "extensions": list(extensions),
            "replicas_missing": replicas_missing,
            "request_cache_hit": opendata_files["cache_hit"],
            "request_time_elapsed_millis": opendata_files["time_elapsed_millis"],
        }

    return result


def add_opendata_did(
        *,
        scope: "InternalScope",
        name: str,
        session: "Session",
) -> None:
    """
    Add an existing DID to the Opendata catalog.

    Parameters:
        scope: The scope under which the DID is registered.
        name: The name of the DID.
        session: SQLAlchemy session to use for the operation.

    Raises:
        DataIdentifierNotFound: If the DID does not exist.
        OpenDataDataIdentifierAlreadyExists: If the Opendata DID already exists in the catalog.
    """

    try:
        return add_opendata_dids([{"scope": scope, "name": name}], session=session)
    except exception.DataIdentifierNotFound:
        raise exception.DataIdentifierNotFound(f"OpenData DID {scope}:{name} not found.")
    except exception.OpenDataDataIdentifierAlreadyExists:
        raise exception.OpenDataDataIdentifierAlreadyExists(f"OpenData DID {scope}:{name} already exists.")


def add_opendata_dids(
        dids: "Sequence[dict[str, Any]]",
        *,
        session: "Session",
) -> None:
    """
    Add multiple Opendata DIDs to the catalog.

    Parameters:
        dids: A sequence of dictionaries, each containing 'scope' and 'name' keys for the DIDs to be added.
        session: SQLAlchemy session to use for the operation.

    Raises:
        InputValidationError: If any DID does not have 'scope' or 'name' keys.
        OpenDataDataIdentifierAlreadyExists: If any of the DIDs already exist in the catalog.
        DataIdentifierNotFound: If any of the DIDs do not exist in the database.
    """

    for did in dids:
        if "scope" not in did or "name" not in did:
            raise exception.InputValidationError("DID must have 'scope' and 'name' keys.")

        did_type = session.execute(
            select(models.DataIdentifier.did_type).where(
                models.DataIdentifier.scope == did["scope"],
                models.DataIdentifier.name == did["name"],
            )
        ).scalar_one_or_none()

        if did_type is None:
            raise exception.DataIdentifierNotFound(
                f"Data identifier '{did['scope']}:{did['name']}' not found."
            )

        if did_type != DIDType.DATASET:
            raise exception.UnsupportedOperation(
                f"Only datasets can be registered as OpenData: "
                f"'{did['scope']}:{did['name']}' is a {did_type.name.lower()}."
            )

    try:
        # The default state is DRAFT, set in the model
        session.execute(
            insert(models.OpenDataDid),
            [
                {
                    "scope": did["scope"],
                    "name": did["name"],
                }
                for did in dids]
        )
    except IntegrityError as error:
        msg = str(error)

        if (
                search(r'ORA-00001: unique constraint \([^)]+DIDS_OPENDATA_PK\) violated', msg)
                or search(r'UNIQUE constraint failed: dids_opendata\.scope, dids_opendata\.name', msg)
                or search(r'1062.*Duplicate entry.*for key', msg)
                or search(r'duplicate key value violates unique constraint', msg)
                or search(r'UniqueViolation.*duplicate key value violates unique constraint', msg)
                or search(r'columns?.*not unique', msg)
        ):
            raise exception.OpenDataDataIdentifierAlreadyExists()

        raise exception.DataIdentifierNotFound()

    for did in dids:
        session.execute(
            update(models.DataIdentifier).where(
                models.DataIdentifier.scope == did["scope"],
                models.DataIdentifier.name == did["name"],
            ).values(is_opendata=True)
        )

        session.execute(
            update(models.DataIdentifier).where(
                models.DataIdentifier.did_type == DIDType.FILE,
                exists(select(1).where(
                    models.DataIdentifierAssociation.scope == did["scope"],
                    models.DataIdentifierAssociation.name == did["name"],
                    models.DataIdentifierAssociation.child_scope == models.DataIdentifier.scope,
                    models.DataIdentifierAssociation.child_name == models.DataIdentifier.name,
                )),
            ).values(is_opendata=True).execution_options(synchronize_session=False)
        )


def delete_opendata_did(
        *,
        scope: "InternalScope",
        name: str,
        session: "Session",
) -> None:
    """
    Delete an Opendata DID from the catalog.

    Parameters:
        scope: The scope under which the DID is registered.
        name: The name of the DID to be deleted.
        session: SQLAlchemy session to use for the operation.

    Raises:
        OpenDataDataIdentifierNotFound: If the Opendata DID does not exist.
        OpenDataInvalidState: If the Opendata DID is not in a valid state for deletion (must be DRAFT).
        ValueError: If there is an error during the deletion process.
    """

    query = select(
        models.OpenDataDid.scope,
        models.OpenDataDid.name,
        models.OpenDataDid.state,
    ).where(
        and_(
            models.OpenDataDid.scope == scope,
            models.OpenDataDid.name == name
        )
    )

    result = session.execute(query).mappings().fetchone()
    if not result:
        raise exception.OpenDataDataIdentifierNotFound(f"OpenData DID '{scope}:{name}' not found.")

    # state needs to be draft to be deleted
    if result["state"] != OpenDataDIDState.DRAFT:
        raise exception.OpenDataInvalidState(
            f"OpenData entry '{scope}:{name}' not in a valid state for deletion. State: {result['state']}, expected: {OpenDataDIDState.DRAFT}")

    # Explicitly remove dependent records before deleting the OpenData DID.
    for model in (
        models.OpenDataPortalRecord,
        models.OpenDataDOI,
        models.OpenDataRecord,
        models.OpenDataMeta,
    ):
        stmt = delete(
            model
        ).where(
            and_(
                model.scope == scope,
                model.name == name,
            )
        )
        session.execute(stmt)

    delete_stmt = delete(models.OpenDataDid).where(
        and_(
            models.OpenDataDid.scope == bindparam("scope"),
            models.OpenDataDid.name == bindparam("name")
        )
    )

    result = session.execute(delete_stmt, {"scope": scope, "name": name})

    if result.rowcount == 0:
        raise ValueError(f"Error deleting Opendata entry '{scope}:{name}'.")

    # Clear the flag on the dataset.
    stmt = update(
        models.DataIdentifier
    ).where(
        models.DataIdentifier.scope == scope,
        models.DataIdentifier.name == name,
        models.DataIdentifier.did_type == DIDType.DATASET,
    ).values(
        is_opendata=False
    )
    session.execute(stmt)

    # Select files belonging to the dataset being unregistered.
    affected_file = exists(
        select(1)
        .select_from(models.DataIdentifierAssociation)
        .where(
            models.DataIdentifierAssociation.scope == scope,
            models.DataIdentifierAssociation.name == name,
            models.DataIdentifierAssociation.child_scope == models.DataIdentifier.scope,
            models.DataIdentifierAssociation.child_name == models.DataIdentifier.name,
        )
        .correlate(models.DataIdentifier)
    )

    # Check whether each file still belongs to another OpenData dataset.
    remaining_opendata_parent = exists(
        select(1)
        .select_from(models.DataIdentifierAssociation)
        .join(
            models.OpenDataDid,
            and_(
                models.OpenDataDid.scope == models.DataIdentifierAssociation.scope,
                models.OpenDataDid.name == models.DataIdentifierAssociation.name,
            ),
        )
        .where(
            models.DataIdentifierAssociation.child_scope == models.DataIdentifier.scope,
            models.DataIdentifierAssociation.child_name == models.DataIdentifier.name,
        )
        .correlate(models.DataIdentifier)
    )

    stmt = update(
        models.DataIdentifier
    ).where(
        models.DataIdentifier.did_type == DIDType.FILE,
        affected_file,
    ).values(
        is_opendata=case((remaining_opendata_parent, True), else_=False)
    ).execution_options(
        synchronize_session=False
    )
    session.execute(stmt)


def update_opendata_did(
        *,
        scope: "InternalScope",
        name: str,
        state: Optional[OpenDataDIDState] = None,
        meta: Optional[Union[dict, str]] = None,
        doi: Optional[str] = None,
        record_id: Optional[int] = None,
        session: "Session",
) -> dict[str, Any]:
    """
    Update an existing Opendata DID in the catalog.

    Parameters:
        scope: The scope under which the DID is registered.
        name: The name of the DID to be updated.
        state: The new state to set for the DID.
        meta: Metadata to update for the DID. Must be a valid JSON object or string.
        doi: DOI to associate with the DID. Must be a valid DOI string (e.g., "10.1234/foo.bar").
        record_id: The record ID of the DID to update. This can be used to cross-reference with external systems.
        session: SQLAlchemy session to use for the operation.

    Returns:
        A dictionary containing the scope and name of the DID and details of the updates performed. (e.g., new/old state, new/old DOI, etc.)

    Raises:
        InputValidationError: If none of 'state', 'meta', or 'doi' are provided, or if the provided data is invalid.
        OpenDataDataIdentifierNotFound: If the Opendata DID does not exist.
        OpenDataInvalidStateUpdate: If the state update is not valid (e.g., trying to set DRAFT after PUBLIC).
        ValueError: If there is an error during the update process.
    """

    if not any(x is not None for x in [state, meta, doi, record_id]):
        raise exception.InputValidationError(
            "Either 'state', 'meta', 'doi', or 'record_id' must be provided to update the Opendata DID.")
    if not _check_opendata_did_exists(scope=scope, name=name, session=session):
        raise exception.OpenDataDataIdentifierNotFound(f"OpenData DID '{scope}:{name}' not found.")

    result = {}

    if state is not None:
        result |= update_opendata_state(scope=scope, name=name, state=state, session=session)

    if meta is not None:
        result |= update_opendata_meta(scope=scope, name=name, meta=meta, session=session)

    if doi is not None:
        result |= update_opendata_doi(scope=scope, name=name, doi=doi, session=session)

    if record_id is not None:
        result |= update_opendata_record_id(scope=scope, name=name, record_id=record_id, session=session)

    return result


def update_opendata_meta(
        *,
        scope: "InternalScope",
        name: str,
        meta: Union[dict, str],
        session: "Session",
) -> dict[str, Any]:
    """
    Update the metadata associated with an Opendata DID.

    Parameters:
        scope: The scope under which the Opendata DID is registered.
        name: The name of the Opendata DID.
        meta: Metadata to update for the DID. Must be a valid JSON object or string.
        session: SQLAlchemy session to use for the operation.

    Returns:
        A dictionary containing the scope, name, and updated metadata of the Opendata DID.

    Raises:
        InputValidationError: If 'meta' is not a dictionary or a valid JSON string.
        OpenDataDataIdentifierNotFound: If the Opendata DID does not exist.
        ValueError: If there is an error during the update or insert process.
    """

    if isinstance(meta, str):
        try:
            meta = json.loads(meta)
        except ValueError as error:
            raise exception.InputValidationError(f"Invalid JSON data: {error}")

    if not isinstance(meta, dict):
        raise exception.InputValidationError("'meta' must be a dictionary.")

    try:
        stmt = update(models.OpenDataMeta).where(
            and_(
                models.OpenDataMeta.scope == scope,
                models.OpenDataMeta.name == name
            )
        ).values(meta=meta).execution_options(synchronize_session="fetch")
        result = session.execute(stmt)

        if result.rowcount == 0:
            # If no rows were updated, insert a new row
            insert_stmt = insert(models.OpenDataMeta).values(
                scope=scope,
                name=name,
                meta=meta
            )
            result = session.execute(insert_stmt)

        if result.rowcount == 0:
            raise ValueError(f"Error inserting Opendata meta for DID '{scope}:{name}'.")

    except DataError as error:
        raise exception.InputValidationError(f"Invalid data: {error}")

    return {"scope": scope, "name": name, "meta_new": meta}


def _fetch_opendata_rule(scope: "InternalScope",
                         name: str,
                         session: "Session"
                         ) -> Optional[str]:
    """
    Retrieves the replication rule ID associated with an Opendata DID, if it exists.
    The rule is searched for in the rules table by matching the scope, name, account (root), rse_expression,
    and copies (1) based on the configuration used for creating the rule.

    Parameters:
        scope: The scope under which the Opendata DID is registered.
        name: The name of the Opendata DID.
        session: SQLAlchemy session to use for the query.
    Returns:
        The replication rule ID if it exists, otherwise None.
    """

    rule_rse_expression = config_get("opendata", "rule_rse_expression", raise_exception=False, default=None)
    if not rule_rse_expression:
        return None

    rule_account = config_get("opendata", "rule_account", raise_exception=False, default="root")
    rule_vo = config_get("opendata", "rule_vo", raise_exception=False, default=DEFAULT_VO)
    rule_copies = config_get_int("opendata", "rule_copies", raise_exception=False, default=1)

    return session.execute(
        select(models.ReplicationRule.id).where(
            and_(
                models.ReplicationRule.scope == scope,
                models.ReplicationRule.name == name,
                models.ReplicationRule.account == InternalAccount(account=rule_account, vo=rule_vo),
                models.ReplicationRule.rse_expression == rule_rse_expression,
                models.ReplicationRule.copies == rule_copies,
            )
        )
    ).scalar()


def _add_opendata_rule(
        scope: "InternalScope",
        name: str,
        session: "Session"
) -> str:
    """
    Create a replication rule for an Opendata DID.
    The rule is created with parameters defined in the configuration file under the [opendata] section.

    Parameters:
        scope: The scope under which the Opendata DID is registered.
        name: The name of the Opendata DID.
        session: SQLAlchemy session to use for the operation.
    Returns:
        The ID of the created replication rule.
    Raises:
        ValueError: If there is an error during the rule creation process.
    """

    rule_asynchronous = config_get_bool("opendata", "rule_asynchronous", raise_exception=False, default=False)
    rule_activity = config_get("opendata", "rule_activity", raise_exception=False, default=None)
    rule_account = config_get("opendata", "rule_account", raise_exception=False, default="root")
    rule_vo = config_get("opendata", "rule_vo", raise_exception=False, default=DEFAULT_VO)
    rule_copies = config_get_int("opendata", "rule_copies", raise_exception=False, default=1)

    # The `rse_expression` can be defined either in the more specific `rule_rse_expression` (first choice, override)
    # or in the more general `rse_expression` (second choice) in the [opendata] section of the config file.
    rule_rse_expression = config_get("opendata", "rule_rse_expression", raise_exception=False, default=None)
    if not rule_rse_expression:
        rule_rse_expression = config_get("opendata", "rse_expression", raise_exception=True)

    add_rule_result = add_rule(
        dids=[{"scope": scope, "name": name}],
        # We need an account, perhaps we should pass the issuer argument around like in other methods with account
        account=InternalAccount(account=rule_account, vo=rule_vo),
        copies=rule_copies,
        rse_expression=rule_rse_expression,
        grouping="DATASET",
        weight=None,
        lifetime=None,
        locked=False,
        subscription_id=None,
        activity=rule_activity,
        asynchronous=rule_asynchronous,
        session=session,
    )
    if len(add_rule_result) != 1:
        raise ValueError(f"Error adding Open Data rule: {add_rule_result}")

    return add_rule_result[0]


def update_opendata_state(
        *,
        scope: "InternalScope",
        name: str,
        state: OpenDataDIDState,
        session: "Session",
) -> dict[str, Any]:
    """
    Update the state of an Opendata DID.
    If the new state is PUBLIC, a replication rule may be created based on configuration.

    Parameters:
        scope: The scope under which the Opendata DID is registered.
        name: The name of the Opendata DID.
        state: The new state to set for the Opendata DID.
        session: SQLAlchemy session to use for the operation.

    Returns:
        A dictionary with the scope and name of the DID and the rule id if a rule was created and the old and new state.

    Raises:
        InputValidationError: If the provided state is not a valid OpenDataDIDState.
        OpenDataDataIdentifierNotFound: If the Opendata DID does not exist.
        OpenDataInvalidStateUpdate: If the state update is not valid (e.g., trying to set DRAFT after PUBLIC).
        ValueError: If there is an error during the update process.
    """

    if not isinstance(state, OpenDataDIDState):
        raise exception.InputValidationError(
            f"Invalid state '{state}'. Valid opendata states are: {', '.join([s.name for s in OpenDataDIDState])}")

    state_before = session.execute(
        select(models.OpenDataDid.state).where(
            and_(
                models.OpenDataDid.scope == scope,
                models.OpenDataDid.name == name
            )
        )
    ).scalar()

    update_query = update(models.OpenDataDid).where(
        and_(
            models.OpenDataDid.scope == scope,
            models.OpenDataDid.name == name
        )
    ).values({"state": state})

    if state == OpenDataDIDState.DRAFT:
        if state_before != OpenDataDIDState.DRAFT:
            raise OpenDataInvalidStateUpdate(
                "Cannot set state to DRAFT. Once a DID is made public, it cannot be reverted to DRAFT.")
    elif state == OpenDataDIDState.PUBLIC:
        # All states can be set to PUBLIC
        # DID needs to be closed before going public

        did_is_file = session.execute(
            select(models.DataIdentifier.did_type).where(
                and_(
                    models.DataIdentifier.scope == scope,
                    models.DataIdentifier.name == name
                )
            )
        ).scalar() == DIDType.FILE

        if not did_is_file:
            did_is_open = session.execute(
                select(models.DataIdentifier.is_open).where(
                    and_(
                        models.DataIdentifier.scope == scope,
                        models.DataIdentifier.name == name
                    )
                )
            ).scalar()

            if did_is_open:
                raise OpenDataInvalidStateUpdate(
                    "Cannot set state to PUBLIC. The DID must be closed first.")
    elif state == OpenDataDIDState.SUSPENDED:
        if state_before == OpenDataDIDState.DRAFT:
            raise OpenDataInvalidStateUpdate("Cannot set state to SUSPENDED from DRAFT. First set it to PUBLIC.")

    output = {"scope": scope, "name": name, "state_old": state_before, "state_new": state}

    try:
        result = session.execute(update_query)

        if result.rowcount == 0:
            raise ValueError(f"Error updating Opendata state for DID '{scope}:{name}'.")

        if state == OpenDataDIDState.PUBLIC:
            rule_enable = config_get_bool("opendata", "rule_enable", raise_exception=False, default=False)
            if rule_enable:
                rule_id = _fetch_opendata_rule(scope=scope, name=name, session=session)
                if rule_id:
                    output["rule"] = rule_id
                    output["comments"] = "Replication rule already exists"
                else:
                    output["rule"] = _add_opendata_rule(scope=scope, name=name, session=session)
                    output["comments"] = "Replication rule created"

    except DataError as error:
        raise exception.InputValidationError(f"Invalid data: {error}")

    return output


def update_opendata_doi(
        *,
        scope: "InternalScope",
        name: str,
        doi: str,
        session: "Session",
) -> dict[str, Any]:
    """
    Update the DOI (Digital Object Identifier) associated with an Opendata DID.

    Parameters:
        scope: The scope under which the Opendata DID is registered.
        name: The name of the Opendata DID.
        doi: The new DOI to associate with the Opendata DID. Must be a valid DOI string.
        session: SQLAlchemy session to use for the operation.

    Returns:
        A dictionary containing the scope, name, new DOI, and previous DOI of the Opendata DID.

    Raises:
        InputValidationError: If the provided DOI is not a valid string or does not match the expected format.
        OpenDataDataIdentifierNotFound: If the Opendata DID does not exist.
        ValueError: If there is an error during the update process.
    """

    if not _check_opendata_did_exists(scope=scope, name=name, session=session):
        raise exception.OpenDataDataIdentifierNotFound(f"OpenData DID '{scope}:{name}' not found.")

    if not isinstance(doi, str):
        raise exception.InputValidationError("DOI must be a string.")
    if not match(r'^10\.\d{4,9}/[-._;()/:A-Za-z0-9]+$', doi):
        raise exception.InputValidationError("Invalid DOI format.")

    # insert on the DOI table if it does not exist, otherwise update it
    doi_before = session.execute(select(models.OpenDataDOI.doi).where(
        and_(
            models.OpenDataDOI.scope == scope,
            models.OpenDataDOI.name == name
        )
    )).scalar()
    if doi_before is None:
        update_query = insert(models.OpenDataDOI).values(scope=scope, name=name, doi=doi)
    else:
        # TODO: do not freely prevent DOI updates? To be discussed
        update_query = update(models.OpenDataDOI).where(
            and_(
                models.OpenDataDOI.scope == scope,
                models.OpenDataDOI.name == name
            )
        ).values(doi=doi)

    try:
        result = session.execute(update_query)

        if result.rowcount == 0:
            raise ValueError(f"Error updating Opendata DOI for DID '{scope}:{name}'.")

    except IntegrityError as error:
        msg = str(error)

        if (
                search(r'ORA-00001: unique constraint \([^)]+\) violated', msg)
                or search(r'UNIQUE constraint failed: dids_opendata_doi\.doi', msg)
                or search(r'1062.*Duplicate entry.*for key', msg)
                or search(r'duplicate key value violates unique constraint', msg)
                or search(r'columns?.*not unique', msg)
        ):
            raise exception.OpenDataDuplicateDOI(doi=doi)

        raise exception.OpenDataError()
    except DataError as error:
        raise exception.InputValidationError(f"Invalid data: {error}")

    return {"scope": scope, "name": name, "doi_new": doi, "doi_old": doi_before}


def update_opendata_record_id(
        *,
        scope: "InternalScope",
        name: str,
        record_id: int,
        session: "Session",
) -> dict[str, Any]:
    """
    Update the Record ID associated with an Opendata DID.

    Parameters:
        scope: The scope under which the Opendata DID is registered.
        name: The name of the Opendata DID.
        record_id: The new Record ID to associate with the Opendata DID. Must be a valid integer.
        session: SQLAlchemy session to use for the operation.

    Returns:
        A dictionary containing the scope, name, new Record ID, and previous Record ID of the Opendata DID.

    Raises:
        InputValidationError: If the provided DOI is not a valid string or does not match the expected format.
        OpenDataDataIdentifierNotFound: If the Opendata DID does not exist.
        ValueError: If there is an error during the update process.
    """

    if not _check_opendata_did_exists(scope=scope, name=name, session=session):
        raise exception.OpenDataDataIdentifierNotFound(f"OpenData DID '{scope}:{name}' not found.")

    if not isinstance(record_id, int) or record_id < 0:
        raise exception.InputValidationError("Record ID must be a non-negative integer.")

    # insert on the table if it does not exist, otherwise update it
    record_id_before = session.execute(select(models.OpenDataRecord.record_id).where(
        and_(
            models.OpenDataRecord.scope == scope,
            models.OpenDataRecord.name == name
        )
    )).scalar()
    if record_id_before is None:
        update_query = insert(models.OpenDataRecord).values(scope=scope, name=name, record_id=record_id)
    else:
        update_query = update(models.OpenDataRecord).where(
            and_(
                models.OpenDataRecord.scope == scope,
                models.OpenDataRecord.name == name
            )
        ).values(record_id=record_id)

    try:
        result = session.execute(update_query)

        if result.rowcount == 0:
            raise ValueError(f"Error updating Opendata Record ID for DID '{scope}:{name}'.")

    except IntegrityError as error:
        msg = str(error)

        if (
                search(r'ORA-00001: unique constraint \([^)]+\) violated', msg)
                or search(r'UNIQUE constraint failed: dids_opendata_record\.record_id', msg)
                or search(r'1062.*Duplicate entry.*for key', msg)
                or search(r'duplicate key value violates unique constraint', msg)
                or search(r'columns?.*not unique', msg)
        ):
            raise exception.OpenDataDuplicateRecordID(record_id=record_id)

        raise exception.OpenDataError()

    except DataError as error:
        raise exception.InputValidationError(f"Invalid data: {error}")

    return {"scope": scope, "name": name, "record_id_new": record_id, "record_id_old": record_id_before}


def _validate_opendata_portal_record(
        *,
        url: str,
        doi: Optional[str],
        record_id: Optional[int],
        meta: Optional[dict],
) -> dict[str, Any]:
    """
    Validate and normalize the fields of an external OpenData portal record.

    Parameters:
        url: URL of the external OpenData portal.
        doi: DOI associated with the external record, if available.
        record_id: Numeric identifier of the record within the external portal.
        meta: Optional JSON metadata associated with the external record.

    Returns:
        A dictionary containing the validated and normalized record fields.

    Raises:
        InputValidationError: If the URL, DOI, RecordID or metadata is invalid,
            or if both DOI and RecordID are missing.
    """
    if not isinstance(url, str) or not url or len(url) > 255:
        raise exception.InputValidationError(
            'Portal URL must be a non-empty string of at most 255 characters.'
        )

    if any(character.isspace() for character in url):
        raise exception.InputValidationError(
            'Portal URL must not contain whitespace.'
        )

    try:
        parsed = urlparse(url)
        hostname = parsed.hostname
        _ = parsed.port
    except ValueError as error:
        raise exception.InputValidationError(
            f'Invalid portal URL: {error}'
        ) from error

    if parsed.scheme not in ('http', 'https') or not parsed.netloc or not hostname:
        raise exception.InputValidationError(
            'Portal URL must be an absolute HTTP(S) URL.'
        )

    if (
            parsed.username is not None
            or parsed.password is not None
            or parsed.query
            or parsed.fragment
    ):
        raise exception.InputValidationError(
            'Portal URL must not contain credentials, a query, or a fragment.'
        )

    url = url.rstrip('/')

    if doi is not None:
        if (
                not isinstance(doi, str)
                or len(doi) > 255
                or not fullmatch(r'10\.\d{4,9}/[-._;()/:A-Za-z0-9]+', doi)
        ):
            raise exception.InputValidationError('Invalid DOI format.')

    if record_id is not None:
        if (
                type(record_id) is not int
                or not 0 <= record_id <= _MAX_PORTAL_RECORD_ID
        ):
            raise exception.InputValidationError(
                'Record ID must be a non-negative 32-bit integer.'
            )

    if doi is None and record_id is None:
        raise exception.InputValidationError(
            'At least one of DOI or Record ID is required.'
        )

    if meta is not None:
        if not isinstance(meta, dict):
            raise exception.InputValidationError(
                'Record metadata must be a JSON object.'
            )

        try:
            json.dumps(meta, allow_nan=False)
        except (TypeError, ValueError, OverflowError) as error:
            raise exception.InputValidationError(
                f'Invalid record metadata: {error}'
            ) from error

    return {
        'url': url,
        'doi': doi,
        'record_id': record_id,
        'meta': meta,
    }


def _opendata_portal_record_as_dict(
        record: models.OpenDataPortalRecord,
) -> dict[str, Any]:
    """
    Convert an OpenData portal record database object into a dictionary.

    Parameters:
        record: SQLAlchemy OpenDataPortalRecord instance to convert.

    Returns:
        A dictionary containing the record UUID, portal URL, DOI,
        RecordID and metadata.
    """
    return {
        'id': str(record.id),
        'url': record.url,
        'doi': record.doi,
        'record_id': record.record_id,
        'meta': record.meta,
    }


def _check_opendata_portal_record_uniqueness(
        *,
        url: str,
        doi: Optional[str],
        record_id: Optional[int],
        session: 'Session',
        exclude_id: Optional[str] = None,
) -> None:
    """
    Check whether a DOI or a portal-specific RecordID already exists.

    The check is performed before inserting or updating a record.
    Database uniqueness constraints remain responsible for handling
    concurrent operations.

    Parameters:
        url: URL identifying the external OpenData portal.
        doi: DOI to check for global uniqueness.
        record_id: RecordID to check for uniqueness within the portal.
        session: SQLAlchemy session to use for the operation.
        exclude_id: Optional UUID of the record to exclude when updating.

    Returns:
        None.

    Raises:
        OpenDataDuplicateDOI: If the DOI is already associated with another record.
        OpenDataDuplicateRecordID: If the RecordID already exists for the portal.
    """
    if doi is not None:
        stmt = select(models.OpenDataPortalRecord.id).where(
            models.OpenDataPortalRecord.doi == doi
        )

        if exclude_id is not None:
            stmt = stmt.where(
                models.OpenDataPortalRecord.id != exclude_id
            )

        if session.execute(stmt).first() is not None:
            raise exception.OpenDataDuplicateDOI(doi=doi)

    if record_id is not None:
        stmt = select(models.OpenDataPortalRecord.id).where(
            models.OpenDataPortalRecord.url == url,
            models.OpenDataPortalRecord.record_id == record_id,
        )

        if exclude_id is not None:
            stmt = stmt.where(
                models.OpenDataPortalRecord.id != exclude_id
            )

        if session.execute(stmt).first() is not None:
            raise exception.OpenDataDuplicateRecordID(
                record_id=record_id
            )


def _raise_opendata_portal_record_integrity_error(
        error: IntegrityError,
        *,
        doi: Optional[str],
        record_id: Optional[int],
) -> None:
    """
    Translate known portal record uniqueness violations into Rucio exceptions.

    Parameters:
        error: SQLAlchemy integrity error raised by the database.
        doi: DOI involved in the failed database operation.
        record_id: RecordID involved in the failed database operation.

    Returns:
        None. This function always raises an exception.

    Raises:
        OpenDataDuplicateDOI: If the DOI uniqueness constraint was violated.
        OpenDataDuplicateRecordID: If the portal RecordID uniqueness constraint
            was violated.
        IntegrityError: If the database error does not match a known
            portal record uniqueness constraint.
    """
    message = str(error).upper()

    if (
            'OPENDATA_RECORDS_DOI_UQ' in message
            or 'DIDS_OPENDATA_RECORDS.DOI' in message
    ):
        raise exception.OpenDataDuplicateDOI(doi=doi) from error

    if (
            'OPENDATA_RECORDS_URL_REC_UQ' in message
            or (
                'DIDS_OPENDATA_RECORDS.URL' in message
                and 'DIDS_OPENDATA_RECORDS.RECORD_ID' in message
            )
    ):
        raise exception.OpenDataDuplicateRecordID(
            record_id=record_id
        ) from error

    raise error


def _get_opendata_portal_record(
        *,
        scope: 'InternalScope',
        name: str,
        record_uuid: str,
        session: 'Session',
        for_update: bool = False,
) -> models.OpenDataPortalRecord:
    """
    Retrieve an external portal record belonging to a specific OpenData DID.

    Parameters:
        scope: Scope of the OpenData DID.
        name: Name of the OpenData DID.
        record_uuid: UUID identifying the external portal record.
        session: SQLAlchemy session to use for the operation.
        for_update: Whether to lock the selected record for updating.

    Returns:
        The SQLAlchemy OpenDataPortalRecord instance.

    Raises:
        InputValidationError: If the provided record UUID is invalid.
        OpenDataDataIdentifierNotFound: If the record does not exist or does
            not belong to the specified OpenData DID.
    """
    try:
        record_uuid = str(UUID(str(record_uuid)))
    except (ValueError, TypeError, AttributeError) as error:
        raise exception.InputValidationError(
            'Invalid portal record UUID.'
        ) from error

    stmt = select(models.OpenDataPortalRecord).where(
        models.OpenDataPortalRecord.id == record_uuid,
        models.OpenDataPortalRecord.scope == scope,
        models.OpenDataPortalRecord.name == name,
    )

    if for_update:
        stmt = stmt.with_for_update()

    record = session.execute(stmt).scalar_one_or_none()

    if record is None:
        raise exception.OpenDataDataIdentifierNotFound(
            f'Portal record {record_uuid} not found '
            f'for OpenData DID {scope}:{name}.'
        )

    return record


def add_opendata_portal_record(
        *,
        scope: 'InternalScope',
        name: str,
        url: str,
        doi: Optional[str] = None,
        record_id: Optional[int] = None,
        meta: Optional[dict] = None,
        session: 'Session',
) -> dict[str, Any]:
    """
    Create an external portal record associated with an OpenData dataset.

    An OpenData dataset may have multiple external records, including
    records from different portals. At least one of DOI or RecordID must
    be provided. Records can be associated with DRAFT or PUBLIC datasets.

    Parameters:
        scope: Scope of the OpenData dataset.
        name: Name of the OpenData dataset.
        url: URL of the external OpenData portal.
        doi: Optional DOI associated with the external record.
        record_id: Optional numeric identifier within the external portal.
        meta: Optional JSON metadata associated with the record.
        session: SQLAlchemy session to use for the operation.

    Returns:
        A dictionary containing the UUID and fields of the created record.

    Raises:
        InputValidationError: If the record fields are invalid or the
            OpenData DID is not a dataset.
        OpenDataDataIdentifierNotFound: If the OpenData DID does not exist.
        OpenDataDuplicateDOI: If the DOI is already registered.
        OpenDataDuplicateRecordID: If the RecordID already exists for
            the specified portal.
        IntegrityError: If another database integrity constraint is violated.
    """
    values = _validate_opendata_portal_record(
        url=url,
        doi=doi,
        record_id=record_id,
        meta=meta,
    )

    if not _check_opendata_did_exists(
            scope=scope, name=name, session=session
    ):
        raise exception.OpenDataDataIdentifierNotFound(
            f'OpenData DID {scope}:{name} not found.'
        )

    did_type = session.execute(
        select(models.DataIdentifier.did_type).where(
            models.DataIdentifier.scope == scope,
            models.DataIdentifier.name == name,
        )
    ).scalar_one_or_none()

    if did_type != DIDType.DATASET:
        raise exception.InputValidationError(
            'Portal records can only be associated with datasets.'
        )

    _check_opendata_portal_record_uniqueness(
        url=values['url'],
        doi=values['doi'],
        record_id=values['record_id'],
        session=session,
    )

    record = models.OpenDataPortalRecord(
        scope=scope,
        name=name,
        **values,
    )

    try:
        with session.begin_nested():
            session.add(record)
            session.flush()
    except IntegrityError as error:
        _raise_opendata_portal_record_integrity_error(
            error,
            doi=values['doi'],
            record_id=values['record_id'],
        )

    return _opendata_portal_record_as_dict(record)


def get_opendata_portal_records(
        *,
        scope: 'InternalScope',
        name: str,
        session: 'Session',
) -> list[dict[str, Any]]:
    """
    Retrieve all external portal records associated with an OpenData DID.

    Records are ordered by portal URL, creation timestamp and UUID.

    Parameters:
        scope: Scope of the OpenData DID.
        name: Name of the OpenData DID.
        session: SQLAlchemy session to use for the operation.

    Returns:
        A list of dictionaries containing the external portal records.
        Returns an empty list if the OpenData DID has no associated records.

    Raises:
        OpenDataDataIdentifierNotFound: If the OpenData DID does not exist.
    """
    if not _check_opendata_did_exists(
            scope=scope, name=name, session=session
    ):
        raise exception.OpenDataDataIdentifierNotFound(
            f'OpenData DID {scope}:{name} not found.'
        )

    stmt = select(models.OpenDataPortalRecord).where(
        models.OpenDataPortalRecord.scope == scope,
        models.OpenDataPortalRecord.name == name,
    ).order_by(
        models.OpenDataPortalRecord.url,
        models.OpenDataPortalRecord.created_at,
        models.OpenDataPortalRecord.id,
    )

    records = session.execute(stmt).scalars()

    return [
        _opendata_portal_record_as_dict(record)
        for record in records
    ]


def get_opendata_identifiers(
        *,
        scope: 'InternalScope',
        name: str,
        session: 'Session',
) -> list[dict[str, Any]]:
    """
    Retrieve OpenData identifiers grouped by external portal.

    Each portal is represented by its URL and a list of associated
    external records. This structure is intended for the OpenData
    identifiers field returned by the API.

    Parameters:
        scope: Scope of the OpenData DID.
        name: Name of the OpenData DID.
        session: SQLAlchemy session to use for the operation.

    Returns:
        A list of dictionaries, each containing a portal URL and its
        associated records. Returns an empty list if no records exist.

    Raises:
        OpenDataDataIdentifierNotFound: If the OpenData DID does not exist.
    """
    grouped: dict[str, list[dict[str, Any]]] = {}

    for record in get_opendata_portal_records(
            scope=scope, name=name, session=session
    ):
        url = record.pop('url')
        grouped.setdefault(url, []).append(record)

    return [
        {'url': url, 'records': records}
        for url, records in grouped.items()
    ]


def update_opendata_portal_record(
        *,
        scope: 'InternalScope',
        name: str,
        record_uuid: str,
        url: Any = _PORTAL_RECORD_UNSET,
        doi: Any = _PORTAL_RECORD_UNSET,
        record_id: Any = _PORTAL_RECORD_UNSET,
        meta: Any = _PORTAL_RECORD_UNSET,
        session: 'Session',
) -> dict[str, Any]:
    """
    Update an external portal record associated with an OpenData DID.

    The record is identified by its UUID, which remains unchanged when
    its DOI, RecordID, URL or metadata are updated.

    Omitted fields retain their existing values. Explicit None values
    remove optional fields, provided that at least one of DOI or
    RecordID remains defined.

    Records can be updated for both DRAFT and PUBLIC OpenData datasets.

    Parameters:
        scope: Scope of the OpenData DID.
        name: Name of the OpenData DID.
        record_uuid: UUID identifying the external portal record.
        url: Optional new URL of the external portal.
        doi: Optional new DOI. None explicitly removes the existing DOI.
        record_id: Optional new RecordID. None removes the existing RecordID.
        meta: Optional new metadata. None removes the existing metadata.
        session: SQLAlchemy session to use for the operation.

    Returns:
        A dictionary containing the UUID and updated record fields.

    Raises:
        InputValidationError: If no fields are provided, the UUID is invalid,
            or the updated record fields do not satisfy validation rules.
        OpenDataDataIdentifierNotFound: If the record does not exist or
            does not belong to the specified OpenData DID.
        OpenDataDuplicateDOI: If the updated DOI is already registered.
        OpenDataDuplicateRecordID: If the updated RecordID already exists
            for the specified portal.
        IntegrityError: If another database integrity constraint is violated.
    """
    if all(
            value is _PORTAL_RECORD_UNSET
            for value in (url, doi, record_id, meta)
    ):
        raise exception.InputValidationError(
            'At least one portal record field must be provided.'
        )

    record = _get_opendata_portal_record(
        scope=scope,
        name=name,
        record_uuid=record_uuid,
        session=session,
        for_update=True,
    )

    values = _validate_opendata_portal_record(
        url=record.url if url is _PORTAL_RECORD_UNSET else url,
        doi=record.doi if doi is _PORTAL_RECORD_UNSET else doi,
        record_id=(
            record.record_id
            if record_id is _PORTAL_RECORD_UNSET
            else record_id
        ),
        meta=record.meta if meta is _PORTAL_RECORD_UNSET else meta,
    )

    _check_opendata_portal_record_uniqueness(
        url=values['url'],
        doi=values['doi'],
        record_id=values['record_id'],
        exclude_id=str(record.id),
        session=session,
    )

    try:
        with session.begin_nested():
            for key, value in values.items():
                setattr(record, key, value)
            session.flush()
    except IntegrityError as error:
        _raise_opendata_portal_record_integrity_error(
            error,
            doi=values['doi'],
            record_id=values['record_id'],
        )

    return _opendata_portal_record_as_dict(record)


def delete_opendata_portal_record(
        *,
        scope: 'InternalScope',
        name: str,
        record_uuid: str,
        session: 'Session',
) -> None:
    """
    Delete an external portal record associated with an OpenData DID.

    Only the specified external record is removed. The OpenData DID
    and its other external records remain unchanged.

    Records can be deleted from both DRAFT and PUBLIC OpenData datasets.

    Parameters:
        scope: Scope of the OpenData DID.
        name: Name of the OpenData DID.
        record_uuid: UUID identifying the external portal record to delete.
        session: SQLAlchemy session to use for the operation.

    Returns:
        None.

    Raises:
        InputValidationError: If the provided record UUID is invalid.
        OpenDataDataIdentifierNotFound: If the record does not exist or
            does not belong to the specified OpenData DID.
    """
    record = _get_opendata_portal_record(
        scope=scope,
        name=name,
        record_uuid=record_uuid,
        session=session,
        for_update=True,
    )

    session.delete(record)
    session.flush()
