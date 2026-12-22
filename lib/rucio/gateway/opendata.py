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

from typing import TYPE_CHECKING, Any, Optional

import rucio.gateway.permission
from rucio.common.constants import DEFAULT_VO
from rucio.common.exception import AccessDenied, InputValidationError
from rucio.common.types import InternalScope
from rucio.common.utils import gateway_update_return_dict
from rucio.core import opendata
from rucio.core.opendata import opendata_state_str_to_enum, validate_opendata_did_state
from rucio.db.sqla.constants import DatabaseOperationType
from rucio.db.sqla.session import db_session

if TYPE_CHECKING:
    from sqlalchemy.orm import Session

    from rucio.common.constants import OPENDATA_DID_STATE_LITERAL


# A missing update argument is different from explicitly clearing it with None.
_PORTAL_RECORD_UNSET = object()


def list_opendata_dids(
        *,
        limit: Optional[int] = None,
        offset: Optional[int] = None,
        state: Optional["OPENDATA_DID_STATE_LITERAL"] = None,
) -> dict[str, list[dict[str, Any]]]:
    """
    List Opendata DIDs from the Opendata catalog.
    Parameters:
        limit: Maximum number of DIDs to return.
        offset: Number of DIDs to skip before starting to collect the result set.
        state: Filter DIDs by their state.

    Returns:
        A dictionary with a list of DIDs matching the criteria.
    """
    state_enum = None
    if state is not None:
        state = validate_opendata_did_state(state)
        state_enum = opendata_state_str_to_enum(state)
    with db_session(DatabaseOperationType.READ) as session:
        result = opendata.list_opendata_dids(limit=limit, offset=offset, state=state_enum, session=session)
    return result


def get_opendata_did(
        *,
        scope: str,
        name: str,
        state: Optional["OPENDATA_DID_STATE_LITERAL"] = None,
        include_files: bool = True,
        include_download_urls: bool = False,
        vo: str = DEFAULT_VO,
) -> dict[str, Any]:
    """
    Retrieve a specific OpenData DID from the catalog.

    Parameters:
        scope: The scope of the DID.
        name: The name of the DID.
        state: Optional state to filter the DID.
        include_files: Whether to include files in the result.
        include_download_urls: Whether to include download URLs in the result.
        vo: The virtual organization.

    Returns:
        Details of the DID, including publication records grouped by portal
        URL in the "identifiers" field.
    """
    internal_scope = InternalScope(scope, vo=vo)
    state_enum = None
    if state is not None:
        state = validate_opendata_did_state(state)
        state_enum = opendata_state_str_to_enum(state)
    with db_session(DatabaseOperationType.READ) as session:
        result = opendata.get_opendata_did(
            scope=internal_scope,
            name=name,
            state=state_enum,
            include_files=include_files,
            include_download_urls=include_download_urls,
            session=session,
        )
        return gateway_update_return_dict(result, session=session)


def add_opendata_did(
        *,
        scope: str,
        name: str,
        issuer: str,
        vo: str = DEFAULT_VO,
) -> None:
    """
    Add a new Opendata DID to the Opendata catalog.

    Parameters:
        scope: The scope of the DID.
        name: The name of the DID.
        issuer: The issuer account.
        vo: The virtual organization.

    Returns:
        None
    """
    internal_scope = InternalScope(scope, vo=vo)
    with db_session(DatabaseOperationType.WRITE) as session:
        kwargs = {
            'scope': scope,
            'name': name,
        }

        auth_result = rucio.gateway.permission.has_permission(
            issuer=issuer,
            vo=vo,
            action='add_opendata_did',
            kwargs=kwargs,
            session=session,
        )
        if not auth_result.allowed:
            raise AccessDenied(
                f'Account {issuer} can not add Opendata DID '
                f'{scope}:{name}. {auth_result.message}'
            )

        return opendata.add_opendata_did(
            scope=internal_scope,
            name=name,
            session=session,
        )


def delete_opendata_did(
        *,
        scope: str,
        name: str,
        issuer: str,
        vo: str = DEFAULT_VO,
) -> None:
    """
    Delete an Opendata DID from the Opendata catalog.

    Parameters:
        scope: The scope of the DID.
        name: The name of the DID.
        issuer: The issuer account.
        vo: The virtual organization.

    Returns:
        None
    """
    internal_scope = InternalScope(scope, vo=vo)
    with db_session(DatabaseOperationType.WRITE) as session:
        kwargs = {
            'scope': scope,
            'name': name,
        }

        auth_result = rucio.gateway.permission.has_permission(
            issuer=issuer,
            vo=vo,
            action='delete_opendata_did',
            kwargs=kwargs,
            session=session,
        )
        if not auth_result.allowed:
            raise AccessDenied(
                f'Account {issuer} can not delete Opendata DID '
                f'{scope}:{name}. {auth_result.message}'
            )

        return opendata.delete_opendata_did(
            scope=internal_scope,
            name=name,
            session=session,
        )


def update_opendata_did(
        *,
        scope: str,
        name: str,
        state: "OPENDATA_DID_STATE_LITERAL",
        issuer: str,
        vo: str = DEFAULT_VO,
) -> dict[str, Any]:
    """
    Update the state of an existing OpenData DID.

    Publication identifiers and metadata are managed separately through
    the portal record operations.

    Parameters:
        scope: The scope of the DID.
        name: The name of the DID.
        state: The new OpenData DID state.
        issuer: The issuer account.
        vo: The virtual organization.

    Returns:
        A dictionary describing the state update and any replication rule.
    """
    internal_scope = InternalScope(scope, vo=vo)
    state = validate_opendata_did_state(state)
    state_enum = opendata_state_str_to_enum(state)

    with db_session(DatabaseOperationType.WRITE) as session:
        kwargs = {
            'scope': scope,
            'name': name,
            'state': state,
        }

        auth_result = rucio.gateway.permission.has_permission(
            issuer=issuer,
            vo=vo,
            action='update_opendata_did',
            kwargs=kwargs,
            session=session,
        )
        if not auth_result.allowed:
            raise AccessDenied(
                f'Account {issuer} can not update Opendata DID '
                f'{scope}:{name}. {auth_result.message}'
            )
        return opendata.update_opendata_did(
            scope=internal_scope,
            name=name,
            state=state_enum,
            session=session,
        )


def _check_portal_record_write_permission(
        *,
        scope: str,
        name: str,
        issuer: str,
        vo: str,
        session: "Session",
) -> None:
    """Use the existing OpenData update permission for publication records."""
    auth_result = rucio.gateway.permission.has_permission(
        issuer=issuer,
        vo=vo,
        action='update_opendata_did',
        kwargs={'scope': scope, 'name': name},
        session=session,
    )
    if not auth_result.allowed:
        raise AccessDenied(
            f'Account {issuer} can not update OpenData portal records '
            f'for {scope}:{name}. {auth_result.message}'
        )


def get_opendata_portal_records(
        *,
        scope: str,
        name: str,
        vo: str = DEFAULT_VO,
) -> list[dict[str, Any]]:
    """Get the portal publication records associated with an OpenData DID."""
    internal_scope = InternalScope(scope, vo=vo)
    with db_session(DatabaseOperationType.READ) as session:
        return opendata.get_opendata_portal_records(
            scope=internal_scope,
            name=name,
            session=session,
        )


def add_opendata_portal_record(
        *,
        scope: str,
        name: str,
        url: str,
        issuer: str,
        doi: Optional[str] = None,
        record_id: Optional[int] = None,
        meta: Optional[dict] = None,
        vo: str = DEFAULT_VO,
) -> dict[str, Any]:
    """Add a publication record to an OpenData dataset."""
    internal_scope = InternalScope(scope, vo=vo)
    with db_session(DatabaseOperationType.WRITE) as session:
        _check_portal_record_write_permission(
            scope=scope, name=name, issuer=issuer, vo=vo, session=session,
        )
        return opendata.add_opendata_portal_record(
            scope=internal_scope,
            name=name,
            url=url,
            doi=doi,
            record_id=record_id,
            meta=meta,
            session=session,
        )


def update_opendata_portal_record(
        *,
        scope: str,
        name: str,
        record_uuid: str,
        issuer: str,
        url: object = _PORTAL_RECORD_UNSET,
        doi: object = _PORTAL_RECORD_UNSET,
        record_id: object = _PORTAL_RECORD_UNSET,
        meta: object = _PORTAL_RECORD_UNSET,
        vo: str = DEFAULT_VO,
) -> dict[str, Any]:
    """Update selected publication fields; omitted fields remain unchanged."""
    updates = {
        key: value
        for key, value in (
            ('url', url),
            ('doi', doi),
            ('record_id', record_id),
            ('meta', meta),
        )
        if value is not _PORTAL_RECORD_UNSET
    }
    if not updates:
        raise InputValidationError('At least one portal record field must be provided.')

    internal_scope = InternalScope(scope, vo=vo)
    with db_session(DatabaseOperationType.WRITE) as session:
        _check_portal_record_write_permission(
            scope=scope, name=name, issuer=issuer, vo=vo, session=session,
        )
        return opendata.update_opendata_portal_record(
            scope=internal_scope,
            name=name,
            record_uuid=record_uuid,
            **updates,
            session=session,
        )


def delete_opendata_portal_record(
        *,
        scope: str,
        name: str,
        record_uuid: str,
        issuer: str,
        vo: str = DEFAULT_VO,
) -> None:
    """Delete one publication record without deleting the OpenData DID."""
    internal_scope = InternalScope(scope, vo=vo)
    with db_session(DatabaseOperationType.WRITE) as session:
        _check_portal_record_write_permission(
            scope=scope, name=name, issuer=issuer, vo=vo, session=session,
        )
        return opendata.delete_opendata_portal_record(
            scope=internal_scope,
            name=name,
            record_uuid=record_uuid,
            session=session,
        )
