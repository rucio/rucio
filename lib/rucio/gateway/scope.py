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

import rucio.core.permission
import rucio.gateway.permission
from rucio.common.constants import DEFAULT_VO
from rucio.common.exception import AccessDenied
from rucio.common.schema import validate_schema
from rucio.common.types import InternalAccount, InternalScope
from rucio.common.utils import gateway_update_return_dict
from rucio.core import scope as core_scope
from rucio.db.sqla.constants import DatabaseOperationType
from rucio.db.sqla.session import db_session

if TYPE_CHECKING:
    from collections.abc import Generator


def list_scopes(issuer: str, filter_: Optional[dict[str, Any]] = None, vo: str = DEFAULT_VO) -> list[Optional[str]]:
    """
    Lists all scopes the issuer can read.

    The scopes the issuer cannot read are left out, so that their existence is not disclosed.

    :param issuer: The issuer account.
    :param filter_: Dictionary of attributes by which the input data should be filtered
    :param vo: The VO to act on.

    :returns: A list containing all scopes.
    """
    # If filter is empty, create a new dict to avoid overwriting the function's default
    filter_ = filter_ or {}

    if 'scope' in filter_:
        filter_['scope'] = InternalScope(scope=filter_['scope'], vo=vo)
    else:
        filter_['scope'] = InternalScope(scope='*', vo=vo)

    with db_session(DatabaseOperationType.READ) as session:
        internal_issuer = InternalAccount(issuer, vo=vo)
        can_access = rucio.core.permission.scope_filter(internal_issuer, 'list_scopes', session=session)
        return [scope.external for scope in core_scope.list_scopes(filter_=filter_, session=session) if can_access(scope)]


def list_scopes_with_account(account: str, filter_: Optional[dict[str, Any]] = None, vo: str = DEFAULT_VO) -> 'Generator[dict[str, Any]]':
    """
    Lists all scopes.

    :param filter_: Dictionary of attributes by which the input data should be filtered
    :param vo: The VO to act on.

    :returns: A list containing all scopes with their owner.
    """
    filter_ = filter_ or {}

    if 'scope' in filter_:
        filter_['scope'] = InternalScope(scope=filter_['scope'], vo=vo)
    else:
        filter_['scope'] = InternalScope(scope='*', vo=vo)

    with db_session(DatabaseOperationType.READ) as session:
        internal_account = InternalAccount(account, vo=vo)
        scopes = core_scope.list_scopes_with_account(filter_=filter_, session=session)
        for scope in rucio.core.permission.filter_scopes(scopes, internal_account, 'list_scopes_with_account', session=session):
            yield gateway_update_return_dict(scope, session=session)


def add_scope(
    scope: str,
    account: str,
    issuer: str,
    vo: str = DEFAULT_VO,
) -> None:
    """
    Creates a scope for an account.

    :param account: The account name.
    :param scope: The scope identifier.
    :param issuer: The issuer account.
    :param vo: The VO to act on.
    """

    validate_schema(name='scope', obj=scope, vo=vo)

    kwargs = {'scope': scope, 'account': account}

    with db_session(DatabaseOperationType.WRITE) as session:
        auth_result = rucio.gateway.permission.has_permission(issuer=issuer, vo=vo, action='add_scope', kwargs=kwargs, session=session)
        if not auth_result.allowed:
            raise AccessDenied('Account %s can not add scope. %s' % (issuer, auth_result.message))

        internal_scope = InternalScope(scope, vo=vo)
        internal_account = InternalAccount(account, vo=vo)

        core_scope.add_scope(internal_scope, internal_account, session=session)


def get_scopes(
    account: str,
    issuer: str,
    vo: str = DEFAULT_VO,
) -> list[Optional[str]]:
    """
    Gets a list of all scopes for an account, restricted to the scopes the issuer can read.

    :param account: The account name.
    :param issuer: The issuer account.
    :param vo: The VO to act on.

    :returns: A list containing the names of all scopes for this account.
    """

    internal_account = InternalAccount(account, vo=vo)

    with db_session(DatabaseOperationType.READ) as session:
        internal_issuer = InternalAccount(issuer, vo=vo)
        can_access = rucio.core.permission.scope_filter(internal_issuer, 'get_scopes', session=session)
        return [scope.external for scope in core_scope.get_scopes(internal_account, session=session) if can_access(scope)]


def update_scope(
        scope: str,
        account: str,
        issuer: str,
        vo: str = DEFAULT_VO
) -> None:
    """
    Change ownership of a scope

    :param account: New owner for the scope
    :param scope: Scope to change
    param issuer: User making the request
    :param vo: VO to act on

    """
    kwargs = {'scope': scope, 'account': account}
    with db_session(DatabaseOperationType.WRITE) as session:
        auth_result = rucio.gateway.permission.has_permission(issuer=issuer, vo=vo, action='update_scope', kwargs=kwargs, session=session)
        if not auth_result.allowed:
            raise AccessDenied('Account %s can not add scope. %s' % (issuer, auth_result.message))

        internal_account = InternalAccount(account, vo=vo)
        internal_scope = InternalScope(scope, vo=vo)
        core_scope.update_scope(internal_scope, internal_account, session=session)
