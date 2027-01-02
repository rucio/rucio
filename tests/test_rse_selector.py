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

from rucio.common.exception import InsufficientAccountLimit, InsufficientTargetRSEs
from rucio.core.account_counter import increase, update_account_counter
from rucio.core.account_limit import set_global_account_limit, set_local_account_limit
from rucio.core.rse_selector import RSESelector
from rucio.db.sqla.constants import DatabaseOperationType
from rucio.db.sqla.session import db_session


@pytest.fixture
def test_rses(rse_factory):
    rse1_name, rse1_id = rse_factory.make_mock_rse()
    rse2_name, rse2_id = rse_factory.make_mock_rse()

    rse1 = {'id': rse1_id, 'staging_area': False}
    rse2 = {'id': rse2_id, 'staging_area': False}

    return rse1_name, rse1_id, rse1, rse2_name, rse2_id, rse2


class TestRSESelectorInit:

    def test_1(self, random_account, test_rses):
        # more copies than RSEs -> error
        rse1_name, rse1_id, rse1, rse2_name, rse2_id, rse2 = test_rses
        rses = [rse1]
        copies = 2
        with pytest.raises(InsufficientTargetRSEs):
            RSESelector(random_account, rses, None, copies)

    def test_2(self, random_account, test_rses):
        # local quota not enough -> error
        rse1_name, rse1_id, rse1, rse2_name, rse2_id, rse2 = test_rses
        copies = 2
        rses = [rse1, rse2]
        with db_session(DatabaseOperationType.WRITE) as session:
            set_local_account_limit(account=random_account, rse_id=rse1_id, bytes_=10, session=session)
            increase(rse1_id, random_account, 10, 10, session=session)
            update_account_counter(account=random_account, rse_id=rse1_id, session=session)
        with pytest.raises(InsufficientAccountLimit):
            RSESelector(random_account, rses, None, copies)

    def test_3(self, random_account, test_rses):
        # global quota not enough -> error
        rse1_name, rse1_id, rse1, rse2_name, rse2_id, rse2 = test_rses
        copies = 2
        rses = [rse1, rse2]
        with db_session(DatabaseOperationType.WRITE) as session:
            set_local_account_limit(account=random_account, rse_id=rse1_id, bytes_=20, session=session)
            set_global_account_limit(account=random_account, rse_expression=rse1_name, bytes_=10, session=session)
            increase(rse1_id, random_account, 10, 10, session=session)
            update_account_counter(account=random_account, rse_id=rse1_id, session=session)
        with pytest.raises(InsufficientAccountLimit):
            RSESelector(random_account, rses, None, copies)

    def test_4(self, random_account, test_rses):
        # enough RSEs, local and global quota -> 2 RSEs
        rse1_name, rse1_id, rse1, rse2_name, rse2_id, rse2 = test_rses
        with db_session(DatabaseOperationType.WRITE) as session:
            set_global_account_limit(account=random_account, rse_expression=rse1_name, bytes_=20, session=session)
            set_global_account_limit(account=random_account, rse_expression=rse2_name, bytes_=20, session=session)
            set_local_account_limit(account=random_account, rse_id=rse1_id, bytes_=20, session=session)
            set_local_account_limit(account=random_account, rse_id=rse2_id, bytes_=20, session=session)
        copies = 2
        rses = [rse1, rse2]
        rse_selector = RSESelector(random_account, rses, None, copies)
        assert len(rse_selector.rses) == 2

    def test_5(self, random_account, test_rses):
        # enough RSEs and local quota, but global quota missing -> 1 RSE
        rse1_name, rse1_id, rse1, rse2_name, rse2_id, rse2 = test_rses
        copies = 1
        rses = [rse1, rse2]
        with db_session(DatabaseOperationType.WRITE) as session:
            set_global_account_limit(account=random_account, rse_expression=rse1_name, bytes_=10, session=session)
            increase(rse1_id, random_account, 10, 10, session=session)
            update_account_counter(account=random_account, rse_id=rse1_id, session=session)
            set_local_account_limit(account=random_account, rse_id=rse2_id, bytes_=20, session=session)
            set_local_account_limit(account=random_account, rse_id=rse1_id, bytes_=20, session=session)
        rse_selector = RSESelector(random_account, rses, None, copies)
        assert len(rse_selector.rses) == 1

    def test_6(self, random_account, test_rses):
        # enough RSEs and global quota, but local quota missing -> 1 RSE
        rse1_name, rse1_id, rse1, rse2_name, rse2_id, rse2 = test_rses
        rses = [rse1, rse2]
        copies = 1
        with db_session(DatabaseOperationType.WRITE) as session:
            set_global_account_limit(account=random_account, rse_expression=rse1_name, bytes_=10, session=session)
            set_local_account_limit(account=random_account, rse_id=rse1_id, bytes_=10, session=session)
            increase(rse1_id, random_account, 10, 10, session=session)
            update_account_counter(account=random_account, rse_id=rse1_id, session=session)
            set_local_account_limit(account=random_account, rse_id=rse2_id, bytes_=10, session=session)
            set_global_account_limit(account=random_account, rse_expression=rse2_name, bytes_=10, session=session)
        rse_selector = RSESelector(random_account, rses, None, copies)
        assert len(rse_selector.rses) == 1


class TestRSESelectorDynamic:

    def test_1(self, random_account, test_rses):
        # enough RSEs and global quota, but not enough local quota after change -> 1 RSE
        rse1_name, rse1_id, rse1, rse2_name, rse2_id, rse2 = test_rses
        with db_session(DatabaseOperationType.WRITE) as session:
            set_global_account_limit(account=random_account, rse_expression=rse1_name, bytes_=20, session=session)
            set_global_account_limit(account=random_account, rse_expression=rse2_name, bytes_=20, session=session)
            set_local_account_limit(account=random_account, rse_id=rse1_id, bytes_=10, session=session)
            set_local_account_limit(account=random_account, rse_id=rse2_id, bytes_=10, session=session)
        copies = 2
        rses = [rse1, rse2]
        rse_selector = RSESelector(random_account, rses, None, copies)
        assert len(rse_selector.rses) == 2
        rse_selector.select_rse(9, [rse1_id], copies=1)
        rses = rse_selector.select_rse(5, [], copies=1)
        assert len(rses) == 1
        assert rses[0][0] == rse2_id

    def test_2(self, random_account, test_rses):
        # enough RSEs and global quota, but not enough global quota after change -> 1 RSE
        rse1_name, rse1_id, rse1, rse2_name, rse2_id, rse2 = test_rses
        with db_session(DatabaseOperationType.WRITE) as session:
            set_global_account_limit(account=random_account, rse_expression=rse1_name, bytes_=10, session=session)
            set_global_account_limit(account=random_account, rse_expression=rse2_name, bytes_=10, session=session)
            set_local_account_limit(account=random_account, rse_id=rse1_id, bytes_=20, session=session)
            set_local_account_limit(account=random_account, rse_id=rse2_id, bytes_=20, session=session)
        copies = 2
        rses = [rse1, rse2]
        rse_selector = RSESelector(random_account, rses, None, copies)
        assert len(rse_selector.rses) == 2
        rse_selector.select_rse(10, [rse1_id], copies=1)
        rses = rse_selector.select_rse(5, [], copies=1)
        assert len(rses) == 1
        assert rses[0][0] == rse2_id

    def test_3(self, random_account, test_rses):
        # enough RSEs and global quota, also after after change -> 2 RSE
        rse1_name, rse1_id, rse1, rse2_name, rse2_id, rse2 = test_rses
        with db_session(DatabaseOperationType.WRITE) as session:
            set_global_account_limit(account=random_account, rse_expression=rse1_name, bytes_=20, session=session)
            set_global_account_limit(account=random_account, rse_expression=rse2_name, bytes_=20, session=session)
            set_local_account_limit(account=random_account, rse_id=rse1_id, bytes_=20, session=session)
            set_local_account_limit(account=random_account, rse_id=rse2_id, bytes_=20, session=session)
        copies = 2
        rses = [rse1, rse2]
        rse_selector = RSESelector(random_account, rses, None, copies)
        assert len(rse_selector.rses) == 2
        rse_selector.select_rse(10, [rse1_id], copies=1)
        rse_selector.select_rse(10, [rse2_id], copies=1)
        rses = rse_selector.select_rse(5, [], copies=2)
        assert len(rses) == 2

    def test_4(self, random_account, test_rses):
        # a global quota shared by both RSEs is used up by the first selection -> error
        rse1_name, rse1_id, rse1, rse2_name, rse2_id, rse2 = test_rses
        with db_session(DatabaseOperationType.WRITE) as session:
            set_global_account_limit(account=random_account, rse_expression=f'{rse1_name}|{rse2_name}', bytes_=15, session=session)
            set_local_account_limit(account=random_account, rse_id=rse1_id, bytes_=100, session=session)
            set_local_account_limit(account=random_account, rse_id=rse2_id, bytes_=100, session=session)
        rse_selector = RSESelector(random_account, [rse1, rse2], None, 1)
        rse_selector.select_rse(10, [rse1_id])
        with pytest.raises(InsufficientAccountLimit):
            rse_selector.select_rse(6, [rse2_id])
        # exactly the remaining global quota still fits
        assert rse_selector.select_rse(5, [rse2_id])[0][0] == rse2_id

    def test_5(self, random_account, test_rses):
        # a global quota shared by both RSEs has to hold all copies of one selection
        rse1_name, rse1_id, rse1, rse2_name, rse2_id, rse2 = test_rses
        with db_session(DatabaseOperationType.WRITE) as session:
            set_global_account_limit(account=random_account, rse_expression=f'{rse1_name}|{rse2_name}', bytes_=20, session=session)
            set_local_account_limit(account=random_account, rse_id=rse1_id, bytes_=100, session=session)
            set_local_account_limit(account=random_account, rse_id=rse2_id, bytes_=100, session=session)
        with pytest.raises(InsufficientAccountLimit):
            RSESelector(random_account, [rse1, rse2], None, 2).select_rse(11, [])
        assert len(RSESelector(random_account, [rse1, rse2], None, 2).select_rse(10, [])) == 2

    def test_6(self, random_account, test_rses, rse_factory):
        # the shared global quota only holds one copy -> the second copy goes to the RSE outside of it
        rse1_name, rse1_id, rse1, rse2_name, rse2_id, rse2 = test_rses
        _, rse3_id = rse_factory.make_mock_rse()
        rse3 = {'id': rse3_id, 'staging_area': False}
        with db_session(DatabaseOperationType.WRITE) as session:
            set_global_account_limit(account=random_account, rse_expression=f'{rse1_name}|{rse2_name}', bytes_=10, session=session)
            for rse_id in (rse1_id, rse2_id, rse3_id):
                set_local_account_limit(account=random_account, rse_id=rse_id, bytes_=100, session=session)
        rse_selector = RSESelector(random_account, [rse1, rse2, rse3], None, 2)
        rses = rse_selector.select_rse(10, [rse1_id, rse2_id], prioritize_order_over_weight=True)
        assert [rse[0] for rse in rses] == [rse1_id, rse3_id]

    def test_7(self, random_account, test_rses, rse_factory):
        # moving a lock only needs global quota if it comes from an RSE outside of it, even if this RSE can not be selected
        rse1_name, rse1_id, rse1, rse2_name, rse2_id, rse2 = test_rses
        _, rse3_id = rse_factory.make_mock_rse()
        with db_session(DatabaseOperationType.WRITE) as session:
            set_global_account_limit(account=random_account, rse_expression=f'{rse1_name}|{rse2_name}', bytes_=10, session=session)
            set_local_account_limit(account=random_account, rse_id=rse2_id, bytes_=100, session=session)
        rse_selector = RSESelector(random_account, [rse2], None, 1)
        with pytest.raises(InsufficientAccountLimit):
            rse_selector.select_rse(11, [], moved_from_rse_id=rse3_id)
        for _ in range(2):
            assert rse_selector.select_rse(11, [], moved_from_rse_id=rse1_id)[0][0] == rse2_id
        # the moves did not use up the global quota
        assert rse_selector.select_rse(10, [])[0][0] == rse2_id

    def test_8(self, random_account, test_rses):
        # files which the rule already has locked at an RSE do not need global quota again
        rse1_name, rse1_id, rse1, rse2_name, rse2_id, rse2 = test_rses
        with db_session(DatabaseOperationType.WRITE) as session:
            set_global_account_limit(account=random_account, rse_expression=f'{rse1_name}|{rse2_name}', bytes_=15, session=session)
            set_local_account_limit(account=random_account, rse_id=rse1_id, bytes_=100, session=session)
            set_local_account_limit(account=random_account, rse_id=rse2_id, bytes_=100, session=session)
        rse_selector = RSESelector(random_account, [rse1, rse2], None, 2)
        # 4 more bytes on the first RSE and 10 bytes on the second RSE
        assert len(rse_selector.select_rse(10, [], locked_rse_size={rse1_id: 6})) == 2
        with pytest.raises(InsufficientAccountLimit):
            rse_selector.select_rse(2, [], copies=1)
        assert len(rse_selector.select_rse(1, [], copies=1)) == 1
