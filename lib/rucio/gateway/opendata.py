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
from typing import TYPE_CHECKING, Any, Optional

import rucio.core.permission
import rucio.core.role
import rucio.gateway.permission
from rucio.common.constants import DEFAULT_VO
from rucio.common.exception import AccessDenied, OpenDataDataIdentifierNotFound
from rucio.common.types import InternalAccount, InternalScope
from rucio.common.utils import gateway_update_return_dict
from rucio.core import opendata
from rucio.core.opendata import opendata_state_str_to_enum, validate_opendata_did_state
from rucio.db.sqla.constants import DatabaseOperationType, OpenDataDIDState
from rucio.db.sqla.session import db_session

if TYPE_CHECKING:
    from rucio.common.constants import OPENDATA_DID_STATE_LITERAL


def list_opendata_dids(
        *,
        limit: Optional[int] = None,
        offset: Optional[int] = None,
        state: Optional["OPENDATA_DID_STATE_LITERAL"] = None,
        issuer: Optional[str] = None,
        vo: str = DEFAULT_VO,
) -> dict[str, Any]:
    """
    List Opendata DIDs from the Opendata catalog.

    The public DIDs are listed to everyone. With RBAC, the other DIDs are listed only if the issuer may read them, and
    the DIDs are paginated (`offset`, `limit`) and counted (`total`) once filtered.

    Parameters:
        limit: Maximum number of DIDs to return.
        offset: Number of DIDs to skip before starting to collect the result set.
        state: Filter DIDs by their state.
        issuer: The account listing the DIDs, None for the public endpoint, which only lists the public DIDs.
        vo: The VO of the issuer.

    Returns:
        A dictionary with a list of DIDs matching the criteria.
    """

    state_enum = None
    if state is not None:
        state = validate_opendata_did_state(state)
        state_enum = opendata_state_str_to_enum(state)
    with db_session(DatabaseOperationType.READ) as session:
        internal_issuer = InternalAccount(issuer, vo=vo) if issuer is not None else None
        if internal_issuer is None or state_enum == OpenDataDIDState.PUBLIC \
                or not rucio.core.role.is_rbac_enabled():
            return opendata.list_opendata_dids(limit=limit, offset=offset, state=state_enum, session=session)
        can_access = rucio.core.permission.did_filter(internal_issuer, session=session)
        dids = [did for did in opendata.list_opendata_dids(state=state_enum, session=session)['dids']
                if did['state'] == OpenDataDIDState.PUBLIC or can_access(did['scope'], did['name'])]
    start = offset or 0
    return {
        'total': len(dids),
        'offset': start,
        'dids': dids[start:None if limit is None else start + limit],
    }


def get_opendata_did(
        *,
        scope: str,
        name: str,
        state: Optional["OPENDATA_DID_STATE_LITERAL"] = None,
        include_files: bool = True,
        include_metadata: bool = False,
        include_doi: bool = True,
        include_record_id: bool = True,
        include_download_urls: bool = False,
        issuer: Optional[str] = None,
        vo: str = DEFAULT_VO,
) -> dict[str, Any]:
    """
    Retrieve a specific Opendata DID from the Opendata catalog.

    A public DID is served to everyone, with all its files. Another DID is served to an issuer only if it may read it
    (the 'get_did' action), with only the files it may read, as `list_files` lists them; the summary of its files still
    covers them all, as the length and bytes of a collection do. Otherwise it is refused, in the same way whether it is
    in the catalog or not, so that its presence there is not revealed.

    Parameters:
        scope: The scope of the DID.
        name: The name of the DID.
        state: Optional state to filter the DID.
        include_files: Whether to include files in the result.
        include_metadata: Whether to include metadata in the result.
        include_doi: Whether to include DOI information in the result.
        include_record_id: Whether to include the record ID in the result.
        include_download_urls: Whether to include download URLs in the result.
        issuer: The account asking for the DID, None for the public endpoint, which only serves the public DIDs.
        vo: The virtual organization.

    Returns:
        A dictionary containing the details of the requested DID.
    """

    internal_scope = InternalScope(scope, vo=vo)
    state_enum = None
    if state is not None:
        state = validate_opendata_did_state(state)
        state_enum = opendata_state_str_to_enum(state)

    with db_session(DatabaseOperationType.READ) as session:
        readable = True
        if issuer is not None:
            auth_result = rucio.gateway.permission.has_permission(issuer=issuer, vo=vo, action='get_did',
                                                                  kwargs={'scope': scope, 'name': name}, session=session)
            readable = auth_result.allowed
            # an issuer which may not read the DID is only served it if it is public
            if not readable and state_enum not in (None, OpenDataDIDState.PUBLIC):
                raise AccessDenied(f'Account {issuer} can not read Opendata DID {scope}:{name}. {auth_result.message}')
        try:
            result = opendata.get_opendata_did(scope=internal_scope,
                                               name=name,
                                               state=state_enum if readable else OpenDataDIDState.PUBLIC,
                                               include_files=include_files,
                                               include_metadata=include_metadata,
                                               include_doi=include_doi,
                                               include_record_id=include_record_id,
                                               include_download_urls=include_download_urls,
                                               session=session)
        except OpenDataDataIdentifierNotFound:
            if readable:
                raise
            raise AccessDenied(f'Account {issuer} can not read Opendata DID {scope}:{name}.')
        if issuer is not None and include_files and result['state'] != OpenDataDIDState.PUBLIC:
            result['files'] = list(rucio.core.permission.filter_dids(result['files'], InternalAccount(issuer, vo=vo), session=session))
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
        state: Optional["OPENDATA_DID_STATE_LITERAL"] = None,
        meta: Optional[dict] = None,
        doi: Optional[str] = None,
        record_id: Optional[int] = None,
        issuer: str,
        vo: str = DEFAULT_VO,
) -> dict[str, Any]:
    """
    Update an existing Opendata DID in the Opendata catalog.

    Parameters:
        scope: The scope of the DID.
        name: The name of the DID.
        state: Optional new state for the DID.
        meta: Optional metadata dictionary or JSON string.
        doi: Optional DOI string.
        record_id: Optional record ID
        issuer: The issuer account.
        vo: The virtual organization.

    Returns:
        A dictionary containing the scope and name of the DID and details of the updates performed. (e.g., new/old state, new/old DOI, etc.)

    Raises:
        ValueError: If meta is a string and cannot be parsed as valid JSON.
    """

    internal_scope = InternalScope(scope, vo=vo)
    state_enum = None
    if state is not None:
        state = validate_opendata_did_state(state)
        state_enum = opendata_state_str_to_enum(state)
    if isinstance(meta, str):
        try:
            meta = json.loads(meta)
        except ValueError as error:
            raise ValueError(f"Invalid JSON: {error}")

    with db_session(DatabaseOperationType.WRITE) as session:
        kwargs = {
            'scope': scope,
            'name': name,
            'state': state,
            'meta': meta,
            'doi': doi,
            'record_id': record_id,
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
        return opendata.update_opendata_did(scope=internal_scope,
                                            name=name,
                                            state=state_enum,
                                            meta=meta,
                                            doi=doi,
                                            record_id=record_id,
                                            session=session)
