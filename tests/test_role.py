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

import logging
from datetime import datetime, timedelta, timezone

import pytest
from sqlalchemy import delete

from rucio.common.constants import ADMIN_ROLE, RBAC_WARNING_HEADER
from rucio.common.exception import (
    AccessDenied,
    AccountNotFound,
    Duplicate,
    InputValidationError,
    RoleAssignmentDisabled,
    RoleAssignmentNotFound,
    RoleInUse,
    RoleLocked,
    RoleNotFound,
    RoleReserved,
)
from rucio.common.types import InternalAccount
from rucio.common.utils import generate_uuid
from rucio.core import permission
from rucio.core import role as core_role
from rucio.core.identity import add_account_identity, del_account_identity, del_identity
from rucio.core.permission import generic
from rucio.db.sqla import models
from rucio.db.sqla.constants import DidOperationType, IdentityType, RolePermissionType
from rucio.gateway import role as gw_role
from rucio.tests.common import auth, headers, loginhdr, vohdr

pytestmark = pytest.mark.noparallel(reason='alters the roles shared by the whole instance')

RESERVED_ROLE_DESCRIPTION = 'Reserved for testing.'


# the function reading the RBAC flag, kept before the `rbac` fixture replaces it in every test
IS_RBAC_ENABLED = core_role.is_rbac_enabled


@pytest.fixture(autouse=True)
def rbac(request, monkeypatch):
    """
    Switch RBAC on for the test, whatever the configuration of the instance, or off for a test parametrised
    with `@pytest.mark.parametrize('rbac', [False], indirect=True)`. The flag is restored once the test is over.
    """
    enabled = getattr(request, 'param', True)
    monkeypatch.setattr(core_role, 'is_rbac_enabled', lambda: enabled)
    # the policy cannot be switched to RBAC through the configuration yet, see `generic._use_roles`
    monkeypatch.setattr(generic, '_use_roles', lambda: enabled)
    return enabled


@pytest.fixture
def reserved_role(monkeypatch, db_session):
    """Reserve a new role for the test, create it as the migration would, and remove it again afterwards together with its account assignments."""
    role = 'reserved-%s' % generate_uuid()
    monkeypatch.setattr(core_role, 'RESERVED_ROLES', [role])
    db_session.add(models.Roles(role=role, description=RESERVED_ROLE_DESCRIPTION, assignable=False, locked=True))
    db_session.commit()
    yield role
    # a failing test may leave the transaction aborted, which would make the cleaning fail too
    db_session.rollback()
    db_session.execute(delete(models.AccountRoleAssociation).where(models.AccountRoleAssociation.role == role))
    db_session.execute(delete(models.Roles).where(models.Roles.role == role))
    db_session.commit()


def _get_role(role, session):
    return next(entry for entry in core_role.list_roles(session=session) if entry['role'] == role)


def test_admin_is_reserved():
    """ROLE (CORE): The admin role is reserved."""
    assert core_role.is_role_reserved('admin')


def test_admin_role_exists(db_session):
    """ROLE (CORE): The admin role comes with the schema, locked, not assignable, and with the description the migration gives it."""
    admin = _get_role('admin', db_session)
    assert (admin['description'], admin['assignable'], admin['locked'], admin['reserved']) == ('Rucio administrator.', False, True, True)


def test_add_reserved_role(db_session):
    """ROLE (CORE): A reserved role cannot be added."""
    with pytest.raises(RoleReserved):
        core_role.add_role('admin', session=db_session)


def test_add_duplicate_role(policy_role, db_session):
    """ROLE (CORE): A role which already exists cannot be added again."""
    with pytest.raises(Duplicate):
        core_role.add_role(policy_role, session=db_session)


def test_update_locked_role(policy_role, db_session):
    """ROLE (CORE): A locked role can only have its description or assignable state changed when forced, but can always be unlocked."""
    core_role.update_role(policy_role, locked=True, session=db_session)
    for changes in ({'description': 'changed'}, {'assignable': False}):
        with pytest.raises(RoleLocked):
            core_role.update_role(policy_role, session=db_session, **changes)
    assert _get_role(policy_role, db_session)['description'] is None

    assert core_role.update_role(policy_role, description='changed', force=True, session=db_session)['description'] == 'changed'
    assert core_role.update_role(policy_role, locked=False, session=db_session)['locked'] is False
    assert core_role.update_role(policy_role, assignable=False, session=db_session)['assignable'] is False


def test_delete_locked_role(policy_role, db_session):
    """ROLE (CORE): A locked role can only be deleted when forced."""
    core_role.update_role(policy_role, locked=True, session=db_session)
    with pytest.raises(RoleLocked):
        core_role.delete_role(policy_role, session=db_session)
    assert _get_role(policy_role, db_session)

    core_role.delete_role(policy_role, force=True, session=db_session)
    assert all(entry['role'] != policy_role for entry in core_role.list_roles(session=db_session))


def test_delete_role_in_use(policy_role, random_account, db_session):
    """ROLE (CORE): A role still assigned to an account can only be deleted when forced, which also removes its assignments."""
    core_role.add_account_role(random_account, policy_role, session=db_session)
    with pytest.raises(RoleInUse):
        core_role.delete_role(policy_role, session=db_session)
    assert _held_roles(random_account, db_session) == {policy_role}

    core_role.delete_role(policy_role, force=True, session=db_session)
    assert _held_roles(random_account, db_session) == set()
    assert all(entry['role'] != policy_role for entry in core_role.list_roles(session=db_session))


def test_account_role_not_assignable(policy_role, random_account, db_session):
    """ROLE (CORE): A role which is not assignable can only be assigned to, or removed from, an account when forced."""
    core_role.update_role(policy_role, assignable=False, session=db_session)
    with pytest.raises(RoleAssignmentDisabled):
        core_role.add_account_role(random_account, policy_role, session=db_session)
    assert _held_roles(random_account, db_session) == set()

    core_role.add_account_role(random_account, policy_role, force=True, session=db_session)
    with pytest.raises(RoleAssignmentDisabled):
        core_role.delete_account_role(random_account, policy_role, session=db_session)
    assert _held_roles(random_account, db_session) == {policy_role}

    core_role.delete_account_role(random_account, policy_role, force=True, session=db_session)
    assert _held_roles(random_account, db_session) == set()


def test_account_role_not_found(policy_role, random_account, db_session):
    """ROLE (CORE): A role which is not assigned to an account can neither be removed from it nor have its dates set."""
    with pytest.raises(RoleAssignmentNotFound):
        core_role.delete_account_role(random_account, policy_role, session=db_session)
    with pytest.raises(RoleAssignmentNotFound):
        core_role.set_account_role_dates(random_account, policy_role, expires_at=None, session=db_session)


@pytest.mark.parametrize('dates', [
    {'activates_at': 'not a date'},
    {'expires_at': 'not a date'},
    {'expires_at': 42},
])
def test_account_role_invalid_date(policy_role, random_account, db_session, dates):
    """ROLE (CORE): A date of a role assignment which is not a date Rucio understands is refused, when assigning the role and when setting its dates."""
    with pytest.raises(InputValidationError):
        core_role.add_account_role(random_account, policy_role, session=db_session, **dates)
    assert _held_roles(random_account, db_session) == set()

    core_role.add_account_role(random_account, policy_role, session=db_session)
    with pytest.raises(InputValidationError):
        core_role.set_account_role_dates(random_account, policy_role, session=db_session, **dates)


def test_account_role_expires_before_activation(policy_role, random_account, db_session):
    """ROLE (CORE): A role assignment must activate before it expires, when assigning the role and when setting its dates one at a time, but its whole period can be moved at once."""
    now = datetime.now(timezone.utc).replace(tzinfo=None, microsecond=0)
    for expires_at in (now - timedelta(days=1), now):
        with pytest.raises(InputValidationError):
            core_role.add_account_role(random_account, policy_role, activates_at=now, expires_at=expires_at, session=db_session)
    assert _held_roles(random_account, db_session) == set()

    core_role.add_account_role(random_account, policy_role, activates_at=now, expires_at=now + timedelta(days=1), session=db_session)
    with pytest.raises(InputValidationError):
        core_role.set_account_role_expires_at(random_account, policy_role, now - timedelta(days=1), session=db_session)
    with pytest.raises(InputValidationError):
        core_role.set_account_role_activates_at(random_account, policy_role, now + timedelta(days=2), session=db_session)

    later = {'activates_at': now + timedelta(days=2), 'expires_at': now + timedelta(days=3)}
    assert core_role.set_account_role_dates(random_account, policy_role, session=db_session, **later) == later


@pytest.mark.parametrize('with_timezone', [
    lambda utc: utc.replace(tzinfo=timezone.utc).astimezone(timezone(timedelta(hours=2))),
    lambda utc: utc.replace(tzinfo=timezone.utc).astimezone(timezone(timedelta(hours=-5))).isoformat(),
], ids=['datetime', 'ISO 8601 string'])
def test_account_role_date_with_timezone(policy_role, random_account, db_session, with_timezone):
    """ROLE (CORE): A date with a timezone is stored as the UTC time it stands for, and can be checked against a date without one, when assigning the role and when setting its dates."""
    def stored_dates():
        [entry] = core_role.list_account_roles(random_account, session=db_session)
        return {'activates_at': entry['activates_at'], 'expires_at': entry['expires_at']}

    now = datetime.now(timezone.utc).replace(tzinfo=None, microsecond=0)
    # only expires_at has a timezone: it is checked against the default activates_at, which has none
    core_role.add_account_role(random_account, policy_role, expires_at=with_timezone(now + timedelta(days=1)), session=db_session)
    assert stored_dates()['expires_at'] == now + timedelta(days=1)

    assert core_role.set_account_role_expires_at(random_account, policy_role, with_timezone(now + timedelta(days=2)), session=db_session) == now + timedelta(days=2)
    assert stored_dates()['expires_at'] == now + timedelta(days=2)

    later = {'activates_at': now + timedelta(days=3), 'expires_at': now + timedelta(days=4)}
    assert core_role.set_account_role_dates(random_account, policy_role, session=db_session, **{date: with_timezone(value) for date, value in later.items()}) == later
    assert stored_dates() == later


@pytest.fixture
def admin_role_holder(random_account, db_session):
    """An account holding the admin role, but not the 'admin' account attribute, which loses the role again afterwards."""
    core_role.add_account_role(random_account, ADMIN_ROLE, force=True, session=db_session)
    yield random_account
    # a failing test may leave the transaction aborted, which would make the cleaning fail too
    db_session.rollback()
    core_role.delete_account_role(random_account, ADMIN_ROLE, force=True, session=db_session)


@pytest.mark.parametrize('rbac', [True, False], indirect=True)
def test_admin_role_holder_is_admin(admin_role_holder, random_account_factory, db_session, rbac):
    """ROLE (CORE): An account holding the admin role is an admin of the generic policy with RBAC, but not without it; an account holding no role never is."""
    assert generic._is_admin(admin_role_holder, db_session) is rbac
    assert not generic._is_admin(random_account_factory(), db_session)


def test_perm_list_account_roles(random_account_factory, db_session):
    """ROLE (CORE): In the generic policy, an account can list its own roles, but not those of another account."""
    account, other = random_account_factory(), random_account_factory()
    assert generic.perm_list_account_roles(account, {'account': account}, db_session)
    assert not generic.perm_list_account_roles(account, {'account': other}, db_session)


def test_perm_list_role_permissions(policy_role, random_account, db_session):
    """ROLE (CORE): In the generic policy, an account can list the permissions of a role only while it holds it."""
    now = datetime.now(timezone.utc).replace(tzinfo=None)
    assert not generic.perm_list_role_permissions(random_account, {'role': policy_role}, db_session)

    core_role.add_account_role(random_account, policy_role, activates_at=now - timedelta(days=2), expires_at=now - timedelta(days=1), session=db_session)
    assert not generic.perm_list_role_permissions(random_account, {'role': policy_role}, db_session)

    core_role.set_account_role_expires_at(random_account, policy_role, None, session=db_session)
    assert generic.perm_list_role_permissions(random_account, {'role': policy_role}, db_session)


@pytest.mark.parametrize('file_config_mock', [{'removes': [('rbac', 'enabled')], 'overrides': [('common', 'multi_vo', 'False')]}], indirect=True)
@pytest.mark.parametrize('caches_mock', [{'caches_to_mock': ['rucio.core.config.REGION']}], indirect=True)
@pytest.mark.parametrize('core_config_mock, enabled', [
    ({'table_content': []}, False),
    ({'table_content': [('rbac', 'enabled', 'True')]}, True),
    ({'table_content': [('rbac', 'enabled', 'False')]}, False),
], indirect=['core_config_mock'])
def test_is_rbac_enabled_from_config_table(file_config_mock, core_config_mock, caches_mock, enabled):
    """ROLE (CORE): Without an 'enabled' option in the configuration file, RBAC is enabled by the config table only, and off by default."""
    assert IS_RBAC_ENABLED() is enabled


@pytest.mark.parametrize('file_config_mock', [{'overrides': [('rbac', 'enabled', 'True'), ('common', 'multi_vo', 'False')]}], indirect=True)
@pytest.mark.parametrize('caches_mock', [{'caches_to_mock': ['rucio.core.config.REGION']}], indirect=True)
@pytest.mark.parametrize('core_config_mock', [{'table_content': []}], indirect=True)
def test_is_rbac_enabled_from_config_file(file_config_mock, core_config_mock, caches_mock):
    """ROLE (CORE): RBAC can be enabled in the configuration file, without any config table entry."""
    assert IS_RBAC_ENABLED() is True


@pytest.mark.parametrize('file_config_mock', [{'overrides': [('rbac', 'enabled', 'True'), ('common', 'multi_vo', 'True')]}], indirect=True)
@pytest.mark.parametrize('caches_mock', [{'caches_to_mock': ['rucio.core.config.REGION']}], indirect=True)
@pytest.mark.parametrize('core_config_mock', [{'table_content': []}], indirect=True)
def test_is_rbac_enabled_multi_vo(file_config_mock, core_config_mock, caches_mock, caplog):
    """ROLE (CORE): RBAC is never enabled in a multi-VO instance, even if configured so, and a warning tells it."""
    core_role._warn_rbac_multi_vo.cache_clear()
    with caplog.at_level(logging.WARNING, logger=core_role.LOGGER.name):
        assert IS_RBAC_ENABLED() is False
    assert 'does not support multi-VO' in caplog.text


def test_unknown_role(db_session):
    """ROLE (CORE): A role which does not exist can neither be updated nor deleted, and has no accounts to list."""
    role = 'missing-%s' % generate_uuid()
    with pytest.raises(RoleNotFound):
        core_role.update_role(role, description='changed', session=db_session)
    with pytest.raises(RoleNotFound):
        core_role.delete_role(role, session=db_session)
    with pytest.raises(RoleNotFound):
        core_role.list_role_accounts(role, session=db_session)


def test_list_role_accounts(policy_role, random_account_factory, db_session):
    """ROLE (CORE): The accounts of a role are listed with the dates of their assignment."""
    assert core_role.list_role_accounts(policy_role, session=db_session) == []
    first, second = random_account_factory(), random_account_factory()
    expires_at = datetime.now(timezone.utc).replace(tzinfo=None, microsecond=0) + timedelta(days=1)
    core_role.add_account_role(first, policy_role, session=db_session)
    core_role.add_account_role(second, policy_role, expires_at=expires_at, session=db_session)

    entries = {entry['account']: entry for entry in core_role.list_role_accounts(policy_role, session=db_session)}
    assert set(entries) == {first, second}
    assert entries[first]['expires_at'] is None
    assert entries[second]['expires_at'] == expires_at


@pytest.mark.parametrize('missing_role', [False, True])
def test_add_account_role_unknown_account(policy_role, vo, db_session, missing_role):
    """ROLE (CORE): A role cannot be assigned to an account which does not exist, whether or not the role exists."""
    account = InternalAccount('missing%s' % generate_uuid()[:8], vo=vo)
    role = 'missing-%s' % generate_uuid() if missing_role else policy_role
    with pytest.raises(AccountNotFound):
        core_role.add_account_role(account, role, session=db_session)


def test_add_account_role_unknown_role(random_account, db_session):
    """ROLE (CORE): A role which does not exist cannot be assigned to an account."""
    with pytest.raises(RoleNotFound):
        core_role.add_account_role(random_account, 'missing-%s' % generate_uuid(), session=db_session)
    assert _held_roles(random_account, db_session) == set()


def test_add_account_role_twice(policy_role, random_account, db_session):
    """ROLE (CORE): The same role cannot be assigned twice to an account, and the first assignment is kept."""
    core_role.add_account_role(random_account, policy_role, session=db_session)
    with pytest.raises(Duplicate):
        core_role.add_account_role(random_account, policy_role, session=db_session)
    assert _held_roles(random_account, db_session) == {policy_role}


@pytest.mark.parametrize('description', [42, ['description'], {'text': 'description'}])
def test_add_role_invalid_description(db_session, description):
    """ROLE (CORE): A role description which is not a string is refused, and the role is not added."""
    role = 'invalid-%s' % generate_uuid()
    with pytest.raises(InputValidationError):
        core_role.add_role(role, description=description, session=db_session)
    assert all(entry['role'] != role for entry in core_role.list_roles(session=db_session))


def test_empty_date_clears_it(policy_role, random_account, db_session):
    """ROLE (CORE): An empty date string means no date: the assignment does not expire, or it is active from now on."""
    now = datetime.now(timezone.utc).replace(tzinfo=None, microsecond=0)
    core_role.add_account_role(random_account, policy_role, activates_at=now - timedelta(days=2), expires_at=now + timedelta(days=1), session=db_session)

    assert core_role.set_account_role_expires_at(random_account, policy_role, '', session=db_session) is None
    assert core_role.set_account_role_expires_at(random_account, policy_role, '  ', session=db_session) is None
    before = datetime.now(timezone.utc).replace(tzinfo=None, microsecond=0)
    activates_at = core_role.set_account_role_activates_at(random_account, policy_role, '', session=db_session)
    assert before <= activates_at <= datetime.now(timezone.utc).replace(tzinfo=None)


@pytest.mark.parametrize('force', [False, True])
def test_delete_reserved_role(reserved_role, db_session, force):
    """ROLE (CORE): A reserved role cannot be deleted, even forced."""
    with pytest.raises(RoleReserved):
        core_role.delete_role(reserved_role, force=force, session=db_session)
    assert _get_role(reserved_role, db_session)


@pytest.mark.parametrize('changes', [{'description': 'changed'}, {'locked': False}, {'locked': True}, {'description': 'changed', 'assignable': True}])
@pytest.mark.parametrize('force', [False, True])
def test_update_reserved_role(reserved_role, db_session, changes, force):
    """ROLE (CORE): A reserved role cannot have anything but its assignable state changed, even forced."""
    before = _get_role(reserved_role, db_session)
    with pytest.raises(RoleReserved):
        core_role.update_role(reserved_role, force=force, session=db_session, **changes)
    assert _get_role(reserved_role, db_session) == before


def test_update_reserved_role_assignable(reserved_role, db_session):
    """ROLE (CORE): A reserved role can have its assignable state changed, and stays locked."""
    updated = core_role.update_role(reserved_role, assignable=True, session=db_session)
    assert updated['assignable'] is True
    assert updated['locked'] is True


@pytest.mark.parametrize('force', [False, True])
def test_add_reserved_role_permission(reserved_role, db_session, force):
    """ROLE (CORE): A reserved role cannot be granted a permission, even forced."""
    with pytest.raises(RoleReserved):
        core_role.add_role_permission(reserved_role, RolePermissionType.DID, {'did_pattern': 'user.*', 'operations': [DidOperationType.READ]}, force=force, session=db_session)
    assert core_role.list_role_permissions(reserved_role, session=db_session) == []


@pytest.mark.parametrize('force', [False, True])
def test_delete_reserved_role_permission(reserved_role, db_session, force):
    """ROLE (CORE): A reserved role cannot have a permission removed, even forced."""
    with pytest.raises(RoleReserved):
        core_role.delete_role_permission(reserved_role, RolePermissionType.DID, {'did_pattern': 'user.*'}, force=force, session=db_session)


def test_list_account_roles_reserved_role(reserved_role, db_session, root_account):
    """ROLE (CORE): A reserved role is flagged as such among the roles of an account."""
    core_role.add_account_role(root_account, reserved_role, force=True, session=db_session)
    try:
        entries = [entry for entry in core_role.list_account_roles(root_account, session=db_session) if entry['role'] == reserved_role]
        assert [entry['reserved'] for entry in entries] == [True]
    finally:
        core_role.delete_account_role(root_account, reserved_role, force=True, session=db_session)


@pytest.mark.parametrize('activates_in, expires_in, active', [
    (None, None, True),
    (timedelta(days=-1), timedelta(days=1), True),
    (timedelta(days=-2), timedelta(days=-1), False),
    (timedelta(days=1), None, False),
])
def test_has_account_active_role(reserved_role, db_session, root_account, activates_in, expires_in, active):
    """ROLE (CORE): An account only holds a role through an assignment which is active: activated already and not expired yet."""
    now = datetime.now(timezone.utc).replace(tzinfo=None)
    assert not core_role.has_account_active_role(root_account, reserved_role, session=db_session)
    core_role.add_account_role(root_account, reserved_role, activates_at=None if activates_in is None else now + activates_in,
                               expires_at=None if expires_in is None else now + expires_in, force=True, session=db_session)
    try:
        assert core_role.has_account_active_role(root_account, reserved_role, session=db_session) is active
    finally:
        core_role.delete_account_role(root_account, reserved_role, force=True, session=db_session)


def test_add_reserved_role_rest(rest_client, auth_token):
    """ROLE (REST): Adding a reserved role is refused with 403."""
    response = rest_client.post('/roles/admin', headers=headers(auth(auth_token)), json={})
    assert response.status_code == 403


@pytest.fixture
def policy_role(db_session):
    """Add a new role for the test, and remove it again afterwards together with its account assignments."""
    role = 'policy-%s' % generate_uuid()
    core_role.add_role(role, locked=False, session=db_session)
    yield role
    # a failing test may leave the transaction aborted, which would make the cleaning fail too
    db_session.rollback()
    db_session.execute(delete(models.AccountRoleAssociation).where(models.AccountRoleAssociation.role == role))
    db_session.execute(delete(models.Roles).where(models.Roles.role == role))
    db_session.commit()


@pytest.mark.parametrize('rbac, expected', [(True, []), (False, [{'scope': None}])], indirect=['rbac'])
def test_unfiltered_listing_yields_every_item(db_session, root_account, rbac, expected):
    """ROLE (CORE): Without RBAC, a listing is not filtered: every item is yielded, even one whose scope would be refused."""
    items = [{'scope': None}]
    assert list(permission.filter_scopes(items, root_account, 'list_scopes', session=db_session)) == expected
    assert permission.scope_filter(root_account, 'list_scopes', session=db_session)(None) is bool(expected)


@pytest.fixture
def new_role(db_session):
    """The name of a role the test adds through the REST API: it is removed afterwards, with its permissions and assignments."""
    role = 'rest-%s' % generate_uuid()
    yield role
    db_session.rollback()
    try:
        core_role.delete_role(role, force=True, session=db_session)
    except RoleNotFound:
        pass
    db_session.commit()


@pytest.fixture
def user_token(rest_client, random_account, long_vo, db_session):
    """A token of a new account, which holds no role and is no admin."""
    identity, password = 'rest-%s' % generate_uuid(), 'secret'
    add_account_identity(identity, IdentityType.USERPASS, random_account, 'rest@email.com', password=password, session=db_session)
    db_session.commit()
    response = rest_client.get('/auth/userpass', headers=headers(loginhdr(random_account.external, identity, password), vohdr(long_vo)))
    assert response.status_code == 200
    yield response.headers['X-Rucio-Auth-Token']
    db_session.rollback()
    del_account_identity(identity, IdentityType.USERPASS, random_account, session=db_session)
    del_identity(identity, IdentityType.USERPASS, session=db_session)
    db_session.commit()


def _role_names(rest_client, token):
    response = rest_client.get('/roles/', headers=headers(auth(token)))
    assert response.status_code == 200
    return {role['role'] for role in response.get_json()}


def test_roles_rest(rest_client, auth_token, new_role):
    """ROLE (REST): Roles are added, listed, updated and deleted through /roles/<role>."""
    response = rest_client.post(f'/roles/{new_role}', headers=headers(auth(auth_token)), json={'description': 'REST role', 'locked': False})
    assert response.status_code == 201
    assert new_role in _role_names(rest_client, auth_token)

    response = rest_client.put(f'/roles/{new_role}', headers=headers(auth(auth_token)), json={'description': 'changed', 'assignable': False})
    assert response.status_code == 200
    role = next(role for role in rest_client.get('/roles/', headers=headers(auth(auth_token))).get_json() if role['role'] == new_role)
    assert (role['description'], role['assignable'], role['locked']) == ('changed', False, False)

    response = rest_client.delete(f'/roles/{new_role}', headers=headers(auth(auth_token)), json={})
    assert response.status_code == 200
    assert new_role not in _role_names(rest_client, auth_token)


def test_role_errors_rest(rest_client, auth_token, new_role, random_account):
    """ROLE (REST): Adding, updating and deleting a role report invalid input (400), a locked role (403), an unknown role (404) and conflicts (409)."""
    def call(method, path, body):
        return getattr(rest_client, method)(path, headers=headers(auth(auth_token)), json=body).status_code

    assert call('post', f'/roles/{new_role}', {'description': 42}) == 400
    # a role is locked unless told otherwise
    assert call('post', f'/roles/{new_role}', {}) == 201
    assert call('post', f'/roles/{new_role}', {}) == 409
    assert call('put', f'/roles/{new_role}', {'description': 'changed'}) == 403
    assert call('delete', f'/roles/{new_role}', {}) == 403
    assert call('put', f'/roles/{new_role}', {'description': 'changed', 'force': True}) == 200

    assert call('put', '/roles/unknown-%s' % generate_uuid(), {'description': 'changed'}) == 404
    assert call('delete', '/roles/unknown-%s' % generate_uuid(), {}) == 404

    assert call('put', f'/roles/{new_role}', {'locked': False}) == 200
    assert call('post', f'/roles/{new_role}/accounts/{random_account.external}', {}) == 201
    assert call('delete', f'/roles/{new_role}', {}) == 409
    assert call('delete', f'/roles/{new_role}', {'force': True}) == 200


@pytest.mark.parametrize('rbac', [True, False], indirect=True)
def test_rbac_status_rest(rest_client, auth_token, rbac):
    """ROLE (REST): /roles/status tells whether RBAC is enabled, and while it is not, every role endpoint warns that roles grant nothing."""
    for path in ('/roles/status', '/roles/'):
        response = rest_client.get(path, headers=headers(auth(auth_token)))
        assert response.status_code == 200
        assert (RBAC_WARNING_HEADER in response.headers) is not rbac
    assert rest_client.get('/roles/status', headers=headers(auth(auth_token))).get_json() == {'enabled': rbac}


def test_role_permissions_rest(rest_client, auth_token, policy_role, db_session):
    """ROLE (REST): Permissions are granted, listed and revoked through /roles/<role>/permissions, with 400, 404 and 409 errors."""
    db_session.commit()
    path = f'/roles/{policy_role}/permissions'

    response = rest_client.post(f'{path}/did', headers=headers(auth(auth_token)), json={'did_pattern': 'mock:rest*', 'operations': ['write']})
    assert response.status_code == 201
    response = rest_client.get(path, headers=headers(auth(auth_token)))
    assert response.status_code == 200
    assert response.get_json() == [{'type': 'did', 'did_pattern': 'mock:rest*', 'operations': ['read', 'write']}]

    response = rest_client.delete(f'{path}/did', headers=headers(auth(auth_token)), json={'did_pattern': 'mock:rest*'})
    assert response.status_code == 200
    assert response.get_json()['removed'] == 1
    assert rest_client.get(path, headers=headers(auth(auth_token))).get_json() == []

    def status(method, permission_path, body):
        return getattr(rest_client, method)(permission_path, headers=headers(auth(auth_token)), json=body).status_code

    assert status('delete', f'{path}/did', {'did_pattern': 'mock:rest*'}) == 404
    assert status('post', f'{path}/did', {'did_pattern': 'mock:re*st', 'operations': ['read']}) == 400
    assert status('post', f'{path}/unknown', {'did_pattern': 'mock:rest*', 'operations': ['read']}) == 400
    assert status('post', '/roles/unknown-%s/permissions/did' % generate_uuid(), {'did_pattern': 'mock:rest*', 'operations': ['read']}) == 404
    assert rest_client.get('/roles/unknown-%s/permissions' % generate_uuid(), headers=headers(auth(auth_token))).status_code == 404


def test_role_accounts_rest(rest_client, auth_token, policy_role, random_account, db_session):
    """ROLE (REST): Roles are assigned to accounts, listed, given new dates and removed through /roles/<role>/accounts/<account>."""
    db_session.commit()
    account = random_account.external
    path = f'/roles/{policy_role}/accounts'

    def status(method, account_path, body):
        return getattr(rest_client, method)(account_path, headers=headers(auth(auth_token)), json=body).status_code

    assert status('post', f'{path}/{account}', {'expires_at': 'not a date'}) == 400
    assert status('post', f'{path}/unknown{generate_uuid()[:8]}', {}) == 404
    assert status('post', f'{path}/{account}', {}) == 201
    assert status('post', f'{path}/{account}', {}) == 409

    response = rest_client.get(path, headers=headers(auth(auth_token)))
    assert response.status_code == 200
    assignment, = response.get_json()
    assert assignment['account'] == account and assignment['expires_at'] is None

    assert status('put', f'{path}/{account}', {}) == 400
    assert status('put', f'{path}/{account}', {'expires_at': '2099-01-01T00:00:00'}) == 200
    assignment, = rest_client.get(path, headers=headers(auth(auth_token))).get_json()
    assert assignment['expires_at'] is not None

    assert status('delete', f'{path}/{account}', {}) == 200
    assert status('delete', f'{path}/{account}', {}) == 404
    assert status('put', f'{path}/{account}', {'expires_at': None}) == 404
    assert rest_client.get('/roles/unknown-%s/accounts' % generate_uuid(), headers=headers(auth(auth_token))).status_code == 404

    # a role which is not assignable is only assigned or removed with force
    assert status('put', f'/roles/{policy_role}', {'assignable': False}) == 200
    assert status('post', f'{path}/{account}', {}) == 403
    assert status('post', f'{path}/{account}', {'force': True}) == 201
    assert status('delete', f'{path}/{account}', {}) == 403


@pytest.mark.usefixtures('generic_permission_policy')
def test_account_roles_rest(rest_client, auth_token, user_token, policy_role, random_account, random_account_factory, db_session):
    """ROLE (REST): /roles/accounts/<account> lists the roles of an account, '@me' standing for the issuer, which may not list those of another account."""
    core_role.add_account_role(random_account, policy_role, session=db_session)
    core_role.add_role_permission(policy_role, RolePermissionType.DID, {'did_pattern': 'mock:rest*', 'operations': ['read']}, session=db_session)
    db_session.commit()

    response = rest_client.get('/roles/accounts/@me', headers=headers(auth(user_token)))
    assert response.status_code == 200
    listed = response.get_json()
    assert listed['account'] == random_account.external
    assert [role['role'] for role in listed['roles']] == [policy_role]
    assert 'permissions' not in listed

    response = rest_client.get('/roles/accounts/@me?detail=true', headers=headers(auth(user_token)))
    assert response.get_json()['permissions'] == [{'role': policy_role, 'type': 'did', 'did_pattern': 'mock:rest*', 'operations': ['read']}]

    response = rest_client.get(f'/roles/accounts/{random_account.external}', headers=headers(auth(auth_token)))
    assert response.status_code == 200
    assert response.get_json()['account'] == random_account.external

    other = random_account_factory()
    assert rest_client.get(f'/roles/accounts/{other.external}', headers=headers(auth(user_token))).status_code == 403


@pytest.mark.usefixtures('generic_permission_policy')
def test_role_management_refused_rest(rest_client, user_token, policy_role, random_account, db_session):
    """ROLE (REST): An account which is neither root nor an admin may not manage the roles (403)."""
    db_session.commit()
    account = random_account.external
    calls = [
        ('get', '/roles/', None),
        ('post', '/roles/rest-%s' % generate_uuid(), {}),
        ('put', f'/roles/{policy_role}', {'description': 'changed'}),
        ('delete', f'/roles/{policy_role}', {}),
        ('get', f'/roles/{policy_role}/permissions', None),
        ('post', f'/roles/{policy_role}/permissions/did', {'did_pattern': 'mock:rest*', 'operations': ['read']}),
        ('delete', f'/roles/{policy_role}/permissions/did', {'did_pattern': 'mock:rest*'}),
        ('get', f'/roles/{policy_role}/accounts', None),
        ('post', f'/roles/{policy_role}/accounts/{account}', {}),
        ('put', f'/roles/{policy_role}/accounts/{account}', {'expires_at': None}),
        ('delete', f'/roles/{policy_role}/accounts/{account}', {}),
        ('delete', '/roles/accounts/expired', {'dry_run': True}),
    ]
    for method, path, body in calls:
        response = getattr(rest_client, method)(path, headers=headers(auth(user_token)), json=body)
        assert response.status_code == 403, (method, path)


@pytest.mark.usefixtures('generic_permission_policy')
@pytest.mark.parametrize('call', [
    lambda account, role, vo: gw_role.list_roles(issuer=account, vo=vo),
    lambda account, role, vo: gw_role.add_role('gateway-%s' % generate_uuid(), issuer=account, vo=vo),
    lambda account, role, vo: gw_role.update_role(role, issuer=account, description='changed', vo=vo),
    lambda account, role, vo: gw_role.delete_role(role, issuer=account, vo=vo),
    lambda account, role, vo: gw_role.list_role_accounts(role, issuer=account, vo=vo),
    lambda account, role, vo: gw_role.add_account_role(account, role, issuer=account, vo=vo),
    lambda account, role, vo: gw_role.delete_account_role(account, role, issuer=account, vo=vo),
    lambda account, role, vo: gw_role.set_account_role_activates_at(account, role, None, issuer=account, vo=vo),
    lambda account, role, vo: gw_role.set_account_role_expires_at(account, role, None, issuer=account, vo=vo),
    lambda account, role, vo: gw_role.set_account_role_dates(account, role, issuer=account, expires_at=None, vo=vo),
    lambda account, role, vo: gw_role.clean_expired_account_roles(issuer=account, dry_run=True, vo=vo),
    lambda account, role, vo: gw_role.list_role_permissions(role, issuer=account, vo=vo),
    lambda account, role, vo: gw_role.add_role_permission(role, RolePermissionType.DID, {'did_pattern': 'mock:gw*', 'operations': ['read']}, issuer=account, vo=vo),
    lambda account, role, vo: gw_role.delete_role_permission(role, RolePermissionType.DID, {'did_pattern': 'mock:gw*'}, issuer=account, vo=vo),
], ids=['list_roles', 'add_role', 'update_role', 'delete_role', 'list_role_accounts', 'add_account_role', 'delete_account_role',
        'set_account_role_activates_at', 'set_account_role_expires_at', 'set_account_role_dates', 'clean_expired_account_roles',
        'list_role_permissions', 'add_role_permission', 'delete_role_permission'])
@pytest.mark.parametrize('rbac', [True, False], indirect=True)
def test_role_management_refused_gateway(policy_role, random_account, db_session, vo, rbac, call):
    """ROLE (GATEWAY): Each role management function refuses an account which is neither root nor an admin, with RBAC enabled or not."""
    db_session.commit()
    with pytest.raises(AccessDenied):
        call(random_account.external, policy_role, vo)


def _assign_expired(account, role, session):
    """Assign a role to an account through an assignment which expired yesterday."""
    now = datetime.now(timezone.utc).replace(tzinfo=None)
    core_role.add_account_role(account, role, activates_at=now - timedelta(days=2), expires_at=now - timedelta(days=1), force=True, session=session)


def _held_roles(account, session):
    return {entry['role'] for entry in core_role.list_account_roles(account, session=session)}


@pytest.mark.parametrize('dry_run', [False, True])
def test_clean_expired_account_roles(policy_role, reserved_role, random_account_factory, db_session, dry_run):
    """ROLE (CORE): Cleaning removes the expired assignments of every account, whatever the role, but keeps the valid ones; a dry run only reports them."""
    first, second = random_account_factory(), random_account_factory()
    valid_role = 'valid-%s' % generate_uuid()
    core_role.add_role(valid_role, session=db_session)
    try:
        _assign_expired(first, policy_role, db_session)
        _assign_expired(second, reserved_role, db_session)
        core_role.add_account_role(second, valid_role, session=db_session)

        report = core_role.clean_expired_account_roles(dry_run=dry_run, session=db_session)

        assert report['dry_run'] is dry_run
        removed = {(entry['account'], entry['role']) for entry in report['removed']}
        assert {(first.external, policy_role), (second.external, reserved_role)} <= removed
        assert all(role != valid_role for _, role in removed)
        if dry_run:
            assert _held_roles(first, db_session) == {policy_role}
            assert _held_roles(second, db_session) == {reserved_role, valid_role}
        else:
            assert _held_roles(first, db_session) == set()
            assert _held_roles(second, db_session) == {valid_role}
    finally:
        db_session.execute(delete(models.AccountRoleAssociation).where(models.AccountRoleAssociation.role.in_([valid_role, reserved_role])))
        db_session.execute(delete(models.Roles).where(models.Roles.role == valid_role))
        db_session.commit()


def test_clean_expired_account_roles_route():
    """ROLE (REST): DELETE /roles/accounts/expired cleans, while a GET there still reaches an account named 'expired'."""
    from rucio.web.rest.flaskapi.v1.roles import make_doc
    adapter = make_doc().url_map.bind('localhost')
    assert adapter.match('/roles/accounts/expired', method='DELETE')[0] == 'roles.expired_account_roles'
    assert adapter.match('/roles/accounts/expired', method='GET') == ('roles.account_roles', {'account': 'expired'})
