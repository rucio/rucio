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
from datetime import datetime

import pytest

from rucio.client import Client
from rucio.common.constants import RBAC_DISABLED_WARNING
from rucio.common.exception import (
    Duplicate,
    RoleAssignmentDisabled,
    RoleAssignmentNotFound,
    RoleLocked,
    RoleNotFound,
    RolePermissionNotFound,
)
from rucio.common.utils import generate_uuid


@pytest.fixture
def new_role(rucio_client):
    """The name of a role the test adds: it is removed afterwards, with its permissions and assignments."""
    role = 'client-%s' % generate_uuid()
    yield role
    try:
        rucio_client.delete_role(role, force=True)
    except RoleNotFound:
        pass


def _get_role(rucio_client, role):
    return next(entry for entry in rucio_client.list_roles() if entry['role'] == role)


def test_roles(rucio_client, new_role):
    """ROLE (CLIENT): Roles are added, listed, updated and deleted, a locked role only being changed with force."""
    rucio_client.add_role(new_role, description='client role')
    with pytest.raises(Duplicate):
        rucio_client.add_role(new_role)
    role = _get_role(rucio_client, new_role)
    assert (role['description'], role['assignable'], role['locked'], role['reserved']) == ('client role', True, True, False)

    with pytest.raises(RoleLocked):
        rucio_client.update_role(new_role, description='changed')
    rucio_client.update_role(new_role, description='changed', assignable=False, force=True)
    role = _get_role(rucio_client, new_role)
    assert (role['description'], role['assignable'], role['locked']) == ('changed', False, True)

    with pytest.raises(RoleLocked):
        rucio_client.delete_role(new_role)
    rucio_client.update_role(new_role, locked=False)
    rucio_client.delete_role(new_role)
    assert all(entry['role'] != new_role for entry in rucio_client.list_roles())
    with pytest.raises(RoleNotFound):
        rucio_client.delete_role(new_role)


def test_role_permissions(rucio_client, new_role):
    """ROLE (CLIENT): DID permissions are granted, listed as stored and removed."""
    rucio_client.add_role(new_role, locked=False)
    rucio_client.add_role_permission(new_role, 'did', {'did_pattern': 'mock:client*', 'operations': ['write']})
    assert rucio_client.list_role_permissions(new_role) == [{'type': 'did', 'did_pattern': 'mock:client*', 'operations': ['read', 'write']}]

    assert rucio_client.delete_role_permission(new_role, 'did', {'did_pattern': 'mock:client*'}) == 1
    assert rucio_client.list_role_permissions(new_role) == []
    with pytest.raises(RolePermissionNotFound):
        rucio_client.delete_role_permission(new_role, 'did', {'did_pattern': 'mock:client*'})


def test_role_accounts(rucio_client, new_role, random_account):
    """ROLE (CLIENT): Roles are assigned to accounts, listed both ways, given new dates and removed."""
    account = random_account.external
    rucio_client.add_role(new_role, locked=False)
    rucio_client.add_account_role(account, new_role, expires_at=datetime(2099, 1, 1))

    assignment, = rucio_client.list_role_accounts(new_role)
    assert assignment['account'] == account and assignment['expires_at'] is not None
    held = rucio_client.list_account_roles(account)
    assert held['account'] == account and [entry['role'] for entry in held['roles']] == [new_role]

    rucio_client.set_account_role_expires_at(account, new_role, None)
    assert rucio_client.list_role_accounts(new_role)[0]['expires_at'] is None
    rucio_client.set_account_role_activates_at(account, new_role, datetime(2098, 1, 1))
    rucio_client.set_account_role_dates(account, new_role, activates_at=datetime(2099, 1, 1), expires_at=datetime(2099, 1, 2))
    assignment, = rucio_client.list_role_accounts(new_role)
    assert assignment['activates_at'].startswith(('2099-01-01', 'Thu, 01 Jan 2099'))
    assert assignment['expires_at'].startswith(('2099-01-02', 'Fri, 02 Jan 2099'))

    rucio_client.delete_account_role(account, new_role)
    assert rucio_client.list_role_accounts(new_role) == []
    with pytest.raises(RoleAssignmentNotFound):
        rucio_client.delete_account_role(account, new_role)

    # a role which is not assignable is only assigned or removed with force
    rucio_client.update_role(new_role, assignable=False)
    with pytest.raises(RoleAssignmentDisabled):
        rucio_client.add_account_role(account, new_role)
    rucio_client.add_account_role(account, new_role, force=True)
    with pytest.raises(RoleAssignmentDisabled):
        rucio_client.delete_account_role(account, new_role)
    rucio_client.delete_account_role(account, new_role, force=True)


def test_list_account_roles(rucio_client, new_role, random_account):
    """ROLE (CLIENT): The roles of an account are listed by name or for the issuer, with their permissions on demand."""
    rucio_client.add_role(new_role, locked=False)
    rucio_client.add_role_permission(new_role, 'did', {'did_pattern': 'mock:client*', 'operations': ['read']})
    rucio_client.add_account_role(random_account.external, new_role)

    assert 'permissions' not in rucio_client.list_account_roles(random_account.external)
    detailed = rucio_client.list_account_roles(random_account.external, detail=True)
    assert detailed['permissions'] == [{'role': new_role, 'type': 'did', 'did_pattern': 'mock:client*', 'operations': ['read']}]

    assert rucio_client.list_account_roles(use_issuer_account=True)['account'] == rucio_client.account
    with pytest.raises(ValueError):
        rucio_client.list_account_roles()


@pytest.mark.noparallel(reason='removes the expired role assignments of every account')
def test_clean_expired_account_roles(rucio_client, new_role, random_account):
    """ROLE (CLIENT): The expired role assignments are reported by a dry run, and removed otherwise."""
    rucio_client.add_role(new_role, locked=False)
    rucio_client.add_account_role(random_account.external, new_role, activates_at=datetime(2000, 1, 1), expires_at=datetime(2000, 1, 2))

    def cleaned(report):
        return [entry for entry in report['removed'] if entry['role'] == new_role]

    report = rucio_client.clean_expired_account_roles(dry_run=True)
    assert [entry['account'] for entry in cleaned(report)] == [random_account.external] and report['summary']
    assert rucio_client.list_role_accounts(new_role) != []

    assert [entry['account'] for entry in cleaned(rucio_client.clean_expired_account_roles())] == [random_account.external]
    assert rucio_client.list_role_accounts(new_role) == []


def test_rbac_disabled_warning(caplog):
    """ROLE (CLIENT): While RBAC is disabled on the server, the role requests log its warning, once per client."""
    # a client of its own: another test may already have logged the warning with the shared one
    client = Client()
    caplog.set_level(logging.WARNING)
    enabled = client.get_rbac_status()
    client.list_roles()
    logged = [record for record in caplog.records if record.getMessage() == RBAC_DISABLED_WARNING]
    assert len(logged) == (0 if enabled else 1)
