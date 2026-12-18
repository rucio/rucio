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
import os

import pytest

from rucio.common.config import config_get
from rucio.common.types import InternalScope
from rucio.common.utils import generate_uuid
from rucio.core.account import add_account_attribute
from rucio.core.identity import add_account_identity, add_identity
from rucio.core.scope import add_scope
from rucio.db.sqla.constants import DatabaseOperationType, IdentityType
from rucio.db.sqla.session import db_session
from rucio.gateway.permission import has_permission
from rucio.tests.common import auth, headers, loginhdr, scope_name_generator, skip_non_belleii, vohdr


class TestPermissionCoreGateway:
    """
    Test the Permission Core and Gateway
    """

    usr = 'jdoe'

    def test_permission_add_did(self, vo, root_account):
        """ PERMISSION(CORE): Check permission to add a DID"""
        scope = scope_name_generator()
        with db_session(DatabaseOperationType.WRITE) as session:
            add_scope(scope=InternalScope(scope, vo=vo), account=root_account, session=session)
        assert has_permission(issuer='panda', action='add_did', kwargs={'scope': scope}, vo=vo)
        assert not has_permission(issuer='spock', action='add_did', kwargs={'scope': scope}, vo=vo)

    def test_permission_add_account(self, vo):
        """ PERMISSION(CORE): Check permission to add account """
        assert has_permission(issuer='root', action='add_account', kwargs={'account': 'account1'}, vo=vo)
        assert not has_permission(issuer='self.usr', action='add_account', kwargs={'account': 'account1'}, vo=vo)

    def test_permission_add_scope(self, vo, random_account):
        """ PERMISSION(CORE): Check permission to add scope """
        assert has_permission(issuer='root', action='add_scope', kwargs={'account': 'root'}, vo=vo)
        assert not has_permission(issuer=random_account.external, action='add_scope', kwargs={'account': random_account.external}, vo=vo)
        with db_session(DatabaseOperationType.WRITE) as session:
            add_account_attribute(random_account, 'admin', True, session=session)
        assert has_permission(issuer=random_account.external, action='add_scope', kwargs={'account': random_account.external}, vo=vo)

    @skip_non_belleii
    def test_permission_add_scope_admin(self, vo, random_account):
        """ PERMISSION(CORE): Check permission to add scope with scope_admin attribute (Belle II)"""
        assert not has_permission(issuer=random_account.external, action='add_scope', kwargs={'account': random_account.external}, vo=vo)
        with db_session(DatabaseOperationType.WRITE) as session:
            add_account_attribute(random_account, 'scope_admin', True, session=session)
        assert has_permission(issuer=random_account.external, action='add_scope', kwargs={'account': random_account.external}, vo=vo)

    def test_permission_get_auth_token_user_pass(self, vo):
        """ PERMISSION(CORE): Check permission to get_auth_token_user_pass """
        assert has_permission(issuer='root', action='get_auth_token_user_pass', kwargs={'account': 'root', 'username': 'ddmlab', 'password': 'secret'}, vo=vo)
        assert not has_permission(issuer='root', action='get_auth_token_user_pass', kwargs={'account': self.usr, 'username': 'ddmlab', 'password': 'secret'}, vo=vo)

    def test_permission_get_auth_token_x509(self, vo):
        """ PERMISSION(CORE): Check permission to get_auth_token_x509 """
        dn = config_get('bootstrap', 'x509_identity')
        assert has_permission(issuer='root', action='get_auth_token_x509', kwargs={'account': 'root', 'dn': dn}, vo=vo)
        assert not has_permission(issuer='root', action='get_auth_token_x509', kwargs={'account': self.usr, 'dn': dn}, vo=vo)

    def test_permission_get_auth_token_gss(self, vo):
        """ PERMISSION(CORE): Check permission to get_auth_token_gss """
        gsscred = 'rucio-dev@CERN.CH'
        assert has_permission(issuer='root', action='get_auth_token_gss', kwargs={'account': 'root', 'gsscred': gsscred}, vo=vo)
        assert not has_permission(issuer='root', action='get_auth_token_gss', kwargs={'account': self.usr, 'gsscred': gsscred}, vo=vo)

    def test_permission_update_rule_boost(self, vo):
        kwargs = {'options': {'boost_rule': True}}
        assert has_permission(issuer='root', action='update_rule', kwargs=kwargs, vo=vo)
        assert not has_permission(issuer='jdoe', action='update_rule', kwargs=kwargs, vo=vo)


@pytest.mark.skipif('POLICY' in os.environ, reason="Uses the generic policy package")
class TestPermissionRest:
    @pytest.mark.parametrize('action,kwargs', [
        ('add_account', {'account': 'newaccount', 'type': 'USER'}),
        ('update_account', {}),
        ('del_account', {'account': 'newaccount'}),
        ('add_attribute', {'account': 'jdoe', 'key': 'foo', 'value': 'bar'}),
        ('del_attribute', {'account': 'jdoe', 'key': 'foo'}),
        ('add_account_identity', {'identity': 'jdoe', 'type': 'userpass', 'account': 'jdoe'}),
        ('del_account_identity', {'account': 'jdoe'}),
        ('set_local_account_limit', {'account': 'jdoe', 'rse': 'MOCK', 'bytes': 1}),
        ('delete_local_account_limit', {'account': 'jdoe', 'rse': 'MOCK'}),
        ('set_global_account_limit', {'account': 'jdoe', 'rse_expression': 'MOCK', 'bytes': 1}),
        ('delete_global_account_limit', {'account': 'jdoe', 'rse_expression': 'MOCK'}),
        ('add_rse', {'rse': 'XRD1'}),
        ('update_rse', {'rse': 'XRD1'}),
        ('del_rse', {'rse': 'XRD1'}),
        ('add_rse_attribute', {'rse': 'MOCK', 'key': 'foo'}),
        ('del_rse_attribute', {'rse': 'MOCK', 'key': 'foo'}),
        ('add_protocol', {'rse': 'MOCK'}),
        ('del_protocol', {'rse': 'MOCK'}),
        ('add_subscription', {'account': 'jdoe'}),
        ('update_subscription', {'account': 'jdoe'}),
        ('declare_bad_file_replicas', {'rse': 'MOCK'}),
        ('set_status', {'scope': 'mock', 'name': 'file1', 'open': True}),
        ('set_metadata', {'scope': 'mock', 'name': 'file1', 'key': 'foo', 'value': 'bar'})])
    def test_allowed(self, action, kwargs, rest_client, root_account, auth_token):
        """ PERMISSION(REST): Rooot account gets everything """
        response = rest_client.post(
            f'/accounts/{root_account}/permission/check',
            headers=headers(auth(auth_token)),
            json={"action": action, "kwargs": kwargs}
        )
        assert response.status_code == 200
        result = json.loads(response.data)
        assert len(result) == 1
        assert result[0]['allowed']

    @pytest.mark.parametrize('action,kwargs', [
        ('add_account', {'account': 'newaccount', 'type': 'USER'}),
        ('update_account', {}),
        ('del_account', {'account': 'newaccount'}),
        ('add_attribute', {'account': 'jdoe', 'key': 'foo', 'value': 'bar'}),
        ('del_attribute', {'account': 'jdoe', 'key': 'foo'}),
        ('add_account_identity', {'identity': 'jdoe', 'type': 'userpass', 'account': 'jdoe'}),
        ('del_account_identity', {'account': 'jdoe'}),
        ('add_rse', {'rse': 'XRD1'}),
        ('update_rse', {'rse': 'XRD1'}),
        ('del_rse', {'rse': 'XRD1'}),
        ('add_rse_attribute', {'rse': 'MOCK', 'key': 'foo'}),
        ('del_rse_attribute', {'rse': 'MOCK', 'key': 'foo'}),
        ('add_protocol', {'rse': 'MOCK'}),
        ('del_protocol', {'rse': 'MOCK'}),
        ('add_subscription', {'account': 'jdoe'}),
        ('update_subscription', {'account': 'jdoe'}),
        ('declare_bad_file_replicas', {'rse': 'MOCK'}),
        ('set_status', {'scope': 'mock', 'name': 'file1', 'open': True}),
        ('set_metadata', {'scope': 'mock', 'name': 'file1', 'key': 'foo', 'value': 'bar'}),
    ])
    def test_forbidden(self, action, kwargs, rest_client, random_account, long_vo):
        """ PERMISSION(REST): Account without premissions get a failure """

        id = generate_uuid()
        pwd = 'secret'
        add_identity(id, IdentityType.USERPASS, "un@email.com", pwd)
        add_account_identity(id, IdentityType.USERPASS, random_account, "un@email.com")

        auth_response = rest_client.get('/auth/userpass', headers=headers(loginhdr(random_account.external, id, pwd), vohdr(long_vo)))
        assert auth_response.status_code == 200
        rand_token = auth_response.headers.get('X-Rucio-Auth-Token')
        assert rand_token

        response = rest_client.post(
            f'/accounts/{random_account}/permission/check',
            headers=headers(auth(rand_token)),
            json={"action": action, "kwargs": kwargs}
        )
        assert response.status_code == 200
        result = json.loads(response.data)
        assert len(result) == 1
        assert not result[0]['allowed']

    def test_batch_calls(self, rest_client, root_account, auth_token):
        """ PERMISSION(REST): Get mutliple results at once """

        # Two valid
        response = rest_client.post(
            f'/accounts/{root_account}/permission/check',
            headers=headers(auth(auth_token)),
            json=[{"action": "add_rse", "kwargs": {}},
                  {"action": "add_rse"}
            ]
        )
        assert response.status_code == 200
        result = json.loads(response.data)
        assert len(result) == 2
        for r in result:
            assert r['allowed']
            assert not r['unknown']

        # Valid and invalid
        response = rest_client.post(
            f'/accounts/{root_account}/permission/check',
            headers=headers(auth(auth_token)),
            json=[
                  {},
                  {"action": "add_rse", "kwargs": {}}
            ]
        )
        assert response.status_code == 200
        result = json.loads(response.data)
        assert len(result) == 2
        assert not result[0]['allowed']
        assert result[0]['unknown']

        assert result[1]['allowed']
        assert not result[1]['unknown']

        # Two invalid calls
        response = rest_client.post(
            f'/accounts/{root_account}/permission/check',
            headers=headers(auth(auth_token)),
            json=[
                  {},
                  {"kwargs": {}}
            ]
        )
        result = json.loads(response.data)
        assert len(result) == 2
        for r in result:
            assert r['unknown']
            assert not r['allowed']

    def test_missing_kwargs(self, root_account, rest_client, auth_token):
        """ PERMISSION(REST): Verify failure when missing arguments for the permissions """

        response = rest_client.post(
            f'/accounts/{root_account}/permission/check',
            headers=headers(auth(auth_token)),
            json={"action": "add_rule", "kwargs": {}}
        )
        assert response.status_code == 200
        assert json.loads(response.data)[0]['unknown']

        response = rest_client.post(
            f'/accounts/{root_account}/permission/check',
            headers=headers(auth(auth_token)),
            json={"action": "add_rule"}
        )
        assert response.status_code == 200
        assert json.loads(response.data)[0]['unknown']

        response = rest_client.post(
            f'/accounts/{root_account}/permission/check',
            headers=headers(auth(auth_token)),
            json={"kwargs": {"account": "jdoe"}}
        )
        assert response.status_code == 400  # Action is always required

    def test_missing_account(self, rest_client, auth_token):
        fake_account = f"account_{generate_uuid()}"
        response = rest_client.post(
            f'/accounts/{fake_account}/permission/check',
            headers=headers(auth(auth_token)),
            json={"action": "add_rse", "kwargs": {"account": "jdoe"}}
        )
        assert response.status_code == 404  # Account not found

    def test_protect_other_accounts(self, random_account, rest_client, root_account, long_vo, auth_token, jdoe_account):
        """"PERMISSION(REST): An issuer that is not an admin cannot check other accounts"""

        id = generate_uuid()
        pwd = 'secret'
        add_identity(id, IdentityType.USERPASS, "un@email.com", pwd)
        add_account_identity(id, IdentityType.USERPASS, random_account, "un@email.com")

        auth_response = rest_client.get('/auth/userpass', headers=headers(loginhdr(random_account.external, id, pwd), vohdr(long_vo)))
        assert auth_response.status_code == 200
        rand_token = auth_response.headers.get('X-Rucio-Auth-Token')
        assert rand_token

        # random account is not allowed to check the root account perms
        d = {"action": "add_rse", "kwargs": {"account": random_account.external}}
        response = rest_client.post(f"/accounts/{root_account}/permission/check", headers=headers(auth(rand_token)), json=d)
        assert response.status_code == 401

        # random account is not allowed to check another non-admin account
        d = {"action": "add_rse", "kwargs": {"account": jdoe_account.external}}
        response = rest_client.post(f"/accounts/{jdoe_account}/permission/check", headers=headers(auth(rand_token)), json=d)
        assert response.status_code == 401

        # root also can't check anything
        response = rest_client.post(f"/accounts/{jdoe_account}/permission/check", headers=headers(auth(auth_token)), json=d)
        assert response.status_code == 401

        # random account can check its own perms
        response = rest_client.post(f"/accounts/{random_account}/permission/check", headers=headers(auth(rand_token)), json=d)
        assert response.status_code == 200
