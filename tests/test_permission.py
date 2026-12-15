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

import pytest

from rucio.common.config import config_get
from rucio.common.types import InternalAccount, InternalScope
from rucio.core.account import add_account_attribute
from rucio.core.permission import generic, generic_multi_vo
from rucio.core.scope import add_scope
from rucio.db.sqla.constants import DatabaseOperationType
from rucio.db.sqla.session import db_session
from rucio.gateway.permission import has_permission
from rucio.tests.common import scope_name_generator, skip_non_belleii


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

    @pytest.mark.parametrize('permission_module', [generic, generic_multi_vo])
    def test_permission_set_status_generic(self, vo, permission_module, random_account_factory, scope_factory):
        """ PERMISSION(CORE): Check the generic set_status rules: only root and admin accounts can re-open a DID """
        owner = random_account_factory()
        other = random_account_factory()
        admin = random_account_factory()
        root = InternalAccount('root', vo=vo)
        _, [scope] = scope_factory(vos=[vo], account_name=owner.external)

        with db_session(DatabaseOperationType.WRITE) as session:
            add_account_attribute(admin, 'admin', True, session=session)

            def allowed(issuer, open_):
                return permission_module.perm_set_status(issuer=issuer, kwargs={'scope': scope, 'name': 'any', 'open': open_}, session=session)

            assert allowed(owner, False)
            assert not allowed(owner, True)
            assert not allowed(other, False)
            assert not allowed(other, True)
            assert allowed(admin, False)
            assert allowed(admin, True)
            assert allowed(root, False)
            assert allowed(root, True)
