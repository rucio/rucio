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

import itertools
from hashlib import sha256

import pytest
from dogpile.cache import make_region
from sqlalchemy import and_, delete, select

from rucio.common.config import config_get, config_get_bool
from rucio.common.types import InternalAccount, InternalScope
from rucio.core import rse_expression_parser
from rucio.core.account_counter import update_account_counter
from rucio.core.account_limit import set_global_account_limit, set_local_account_limit
from rucio.core.did import add_did, attach_dids
from rucio.core.lock import failed_transfer, get_replica_locks, successful_transfer
from rucio.core.replica import get_replica
from rucio.core.request import cancel_request_did
from rucio.core.rse import add_rse, add_rse_attribute, del_rse_attribute, update_rse
from rucio.core.rule import add_rule, get_rule, repair_rule
from rucio.core.transfer import cancel_transfers
from rucio.daemons.judge.evaluator import re_evaluator
from rucio.daemons.judge.repairer import rule_repairer
from rucio.db.sqla import models
from rucio.db.sqla.constants import DatabaseOperationType, DIDType, LockState, ReplicaState, RuleState
from rucio.db.sqla.session import db_session, get_session
from rucio.tests.common import did_name_generator, rse_name_generator
from rucio.tests.common_server import get_vo

from .test_rule import create_files, tag_generator


@pytest.fixture(scope="class")
def setup_class(request, rse_factory_unittest):
    request.cls.setUpClass()


def delete_rse_expression_from_cache(rse_expression):
    # Delete through the parser's own region, so the correct backend and keys
    # are used even when caching is disabled and the region falls back to null
    rse_expression_parser.REGION.delete(sha256(rse_expression.encode()).hexdigest())


@pytest.mark.dirty
@pytest.mark.noparallel(reason='uses pre-defined rses, sets rse attributes, sets account limits')
@pytest.mark.usefixtures("setup_class")
class TestJudgeRepairer:

    @classmethod
    def setUpClass(cls):
        if config_get_bool('common', 'multi_vo', raise_exception=False, default=False):
            cls.vo = {'vo': get_vo()}
        else:
            cls.vo = {}

        # Add test RSE
        cls.rse1, cls.rse1_id = cls.rse_factory.make_mock_rse()
        cls.rse3, cls.rse3_id = cls.rse_factory.make_mock_rse()
        cls.rse4, cls.rse4_id = cls.rse_factory.make_mock_rse()
        cls.rse5, cls.rse5_id = cls.rse_factory.make_mock_rse()

        # Add Tags
        cls.T1 = tag_generator()
        cls.T2 = tag_generator()
        add_rse_attribute(cls.rse1_id, cls.T1, True)
        add_rse_attribute(cls.rse3_id, cls.T1, True)
        add_rse_attribute(cls.rse4_id, cls.T2, True)
        add_rse_attribute(cls.rse5_id, cls.T1, True)

        # Add fake weights
        add_rse_attribute(cls.rse1_id, "fakeweight", 10)
        add_rse_attribute(cls.rse3_id, "fakeweight", 0)
        add_rse_attribute(cls.rse4_id, "fakeweight", 0)
        add_rse_attribute(cls.rse5_id, "fakeweight", 0)

        # Add quota
        cls.jdoe = InternalAccount('jdoe', **cls.vo)
        cls.root = InternalAccount('root', **cls.vo)

        with db_session(DatabaseOperationType.WRITE) as session:
            set_local_account_limit(cls.jdoe, cls.rse1_id, -1, session=session)
            set_local_account_limit(cls.jdoe, cls.rse3_id, -1, session=session)
            set_local_account_limit(cls.jdoe, cls.rse4_id, -1, session=session)
            set_local_account_limit(cls.jdoe, cls.rse5_id, -1, session=session)

            set_local_account_limit(cls.root, cls.rse1_id, -1, session=session)
            set_local_account_limit(cls.root, cls.rse3_id, -1, session=session)
            set_local_account_limit(cls.root, cls.rse4_id, -1, session=session)
            set_local_account_limit(cls.root, cls.rse5_id, -1, session=session)

    def test_to_repair_a_rule_with_none_grouping_whose_transfer_failed(self):
        """ JUDGE REPAIRER: Test to repair a rule with 1 failed transfer (lock)"""

        rule_repairer(once=True)  # Clean out the repairer
        scope = InternalScope('mock', **self.vo)
        files = create_files(3, scope, self.rse4_id, bytes_=100)
        dataset = did_name_generator('dataset')
        add_did(scope, dataset, DIDType.DATASET, self.jdoe)
        attach_dids(scope, dataset, files, self.jdoe)

        rule_id = add_rule(dids=[{'scope': scope, 'name': dataset}], account=self.jdoe, copies=1, rse_expression=self.T1, grouping='NONE', weight=None, lifetime=None, locked=False, subscription_id=None)[0]

        failed_rse_id = get_replica_locks(scope=files[2]['scope'], name=files[2]['name'])[0].rse_id
        assert (get_replica(scope=files[2]['scope'], name=files[2]['name'], rse_id=failed_rse_id)['state'] == ReplicaState.COPYING)
        assert (get_replica(scope=files[2]['scope'], name=files[2]['name'], rse_id=failed_rse_id)['lock_cnt'] == 1)

        successful_transfer(scope=scope, name=files[0]['name'], rse_id=get_replica_locks(scope=files[0]['scope'], name=files[2]['name'])[0].rse_id, nowait=False)
        successful_transfer(scope=scope, name=files[1]['name'], rse_id=get_replica_locks(scope=files[1]['scope'], name=files[2]['name'])[0].rse_id, nowait=False)
        failed_transfer(scope=scope, name=files[2]['name'], rse_id=get_replica_locks(scope=files[2]['scope'], name=files[2]['name'])[0].rse_id)

        assert (rule_id == get_rule(rule_id)['id'].replace('-', '').lower())
        assert (RuleState.STUCK == get_rule(rule_id)['state'])
        rule_repairer(once=True)
        assert (RuleState.REPLICATING == get_rule(rule_id)['state'])
        assert (get_replica(scope=files[2]['scope'], name=files[2]['name'], rse_id=failed_rse_id)['state'] == ReplicaState.UNAVAILABLE)
        assert (get_replica(scope=files[2]['scope'], name=files[2]['name'], rse_id=failed_rse_id)['lock_cnt'] == 0)

    def test_to_repair_a_rule_with_all_grouping_whose_transfer_failed(self):
        """ JUDGE REPAIRER: Test to repair a rule with 1 failed transfer (lock)"""

        rule_repairer(once=True)  # Clean out the repairer
        scope = InternalScope('mock', **self.vo)
        files = create_files(4, scope, self.rse4_id, bytes_=100)
        dataset = did_name_generator('dataset')
        add_did(scope, dataset, DIDType.DATASET, self.jdoe)
        attach_dids(scope, dataset, files, self.jdoe)

        rule_id = add_rule(dids=[{'scope': scope, 'name': dataset}], account=self.jdoe, copies=1, rse_expression=self.T1, grouping='ALL', weight=None, lifetime=None, locked=False, subscription_id=None, activity='DebugJudge')[0]

        successful_transfer(scope=scope, name=files[0]['name'], rse_id=get_replica_locks(scope=files[0]['scope'], name=files[2]['name'])[0].rse_id, nowait=False)
        successful_transfer(scope=scope, name=files[1]['name'], rse_id=get_replica_locks(scope=files[1]['scope'], name=files[2]['name'])[0].rse_id, nowait=False)
        failed_transfer(scope=scope, name=files[2]['name'], rse_id=get_replica_locks(scope=files[2]['scope'], name=files[2]['name'])[0].rse_id)
        failed_transfer(scope=scope, name=files[3]['name'], rse_id=get_replica_locks(scope=files[3]['scope'], name=files[3]['name'])[0].rse_id)

        assert (rule_id == get_rule(rule_id)['id'].replace('-', '').lower())
        assert (RuleState.STUCK == get_rule(rule_id)['state'])
        rule_repairer(once=True)
        assert (RuleState.REPLICATING == get_rule(rule_id)['state'])
        assert (get_replica_locks(scope=files[2]['scope'], name=files[2]['name'])[0].rse_id == get_replica_locks(scope=files[3]['scope'], name=files[3]['name'])[0].rse_id)
        assert (get_replica_locks(scope=files[1]['scope'], name=files[1]['name'])[0].rse_id == get_replica_locks(scope=files[3]['scope'], name=files[3]['name'])[0].rse_id)

    def test_to_repair_a_rule_with_dataset_grouping_whose_transfer_failed(self):
        """ JUDGE REPAIRER: Test to repair a rule with 1 failed transfer (lock)"""

        rule_repairer(once=True)  # Clean out the repairer
        scope = InternalScope('mock', **self.vo)
        files = create_files(4, scope, self.rse4_id, bytes_=100)
        dataset = did_name_generator('dataset')
        add_did(scope, dataset, DIDType.DATASET, self.jdoe)
        attach_dids(scope, dataset, files, self.jdoe)

        rule_id = add_rule(dids=[{'scope': scope, 'name': dataset}], account=self.jdoe, copies=1, rse_expression=self.T1, grouping='DATASET', weight=None, lifetime=None, locked=False, subscription_id=None, activity='DebugJudge')[0]

        successful_transfer(scope=scope, name=files[0]['name'], rse_id=get_replica_locks(scope=files[0]['scope'], name=files[2]['name'])[0].rse_id, nowait=False)
        successful_transfer(scope=scope, name=files[1]['name'], rse_id=get_replica_locks(scope=files[1]['scope'], name=files[2]['name'])[0].rse_id, nowait=False)
        failed_transfer(scope=scope, name=files[2]['name'], rse_id=get_replica_locks(scope=files[2]['scope'], name=files[2]['name'])[0].rse_id)
        failed_transfer(scope=scope, name=files[3]['name'], rse_id=get_replica_locks(scope=files[3]['scope'], name=files[3]['name'])[0].rse_id)

        assert (rule_id == get_rule(rule_id)['id'].replace('-', '').lower())
        assert (RuleState.STUCK == get_rule(rule_id)['state'])
        rule_repairer(once=True)
        assert (RuleState.REPLICATING == get_rule(rule_id)['state'])
        assert (get_replica_locks(scope=files[2]['scope'], name=files[2]['name'])[0].rse_id == get_replica_locks(scope=files[3]['scope'], name=files[3]['name'])[0].rse_id)
        assert (get_replica_locks(scope=files[1]['scope'], name=files[1]['name'])[0].rse_id == get_replica_locks(scope=files[3]['scope'], name=files[3]['name'])[0].rse_id)

    def test_repair_a_rule_with_missing_locks(self):
        """ JUDGE EVALUATOR: Test the judge when a rule gets STUCK from re_evaluating and there are missing locks"""
        scope = InternalScope('mock', **self.vo)
        files = create_files(3, scope, self.rse4_id)
        dataset = did_name_generator('dataset')
        add_did(scope, dataset, DIDType.DATASET, self.jdoe)

        # Add a first rule to the DS
        rule_id = add_rule(dids=[{'scope': scope, 'name': dataset}], account=self.jdoe, copies=2, rse_expression=self.T1, grouping='DATASET', weight=None, lifetime=None, locked=False, subscription_id=None)[0]

        attach_dids(scope, dataset, files, self.jdoe)

        # Fake judge
        re_evaluator(once=True, did_limit=None)

        # Check if the Locks are created properly
        for file in files:
            assert (len(get_replica_locks(scope=file['scope'], name=file['name'])) == 2)

        # Add more files to the DID
        files2 = create_files(3, scope, self.rse4_id)
        attach_dids(scope, dataset, files2, self.jdoe)

        # Mark the rule STUCK to fake that the re-evaluation failed
        session = get_session()
        stmt = select(
            models.ReplicationRule
        ).where(
            models.ReplicationRule.id == rule_id
        )
        rule = session.execute(stmt).scalar_one()
        rule.state = RuleState.STUCK
        session.commit()

        rule_repairer(once=True)

        for file in files:
            assert (len(get_replica_locks(scope=file['scope'], name=file['name'])) == 2)
        for file in files2:
            assert (len(get_replica_locks(scope=file['scope'], name=file['name'])) == 2)
            assert (len(set([lock.rse_id for lock in get_replica_locks(scope=files[0]['scope'], name=files[0]['name'])]).intersection(set([lock.rse_id for lock in get_replica_locks(scope=file['scope'], name=file['name'])]))) == 2)
        assert (12 == get_rule(rule_id)['locks_replicating_cnt'])

    def test_repair_a_rule_with_source_replica_expression(self):
        """ JUDGE EVALUATOR: Test the judge when a with two rules with source_replica_expression"""
        scope = InternalScope('mock', **self.vo)
        files = create_files(3, scope, self.rse4_id)
        dataset = did_name_generator('dataset')
        add_did(scope, dataset, DIDType.DATASET, self.jdoe)
        attach_dids(scope, dataset, files, self.jdoe)

        # Add a first rule to the DS
        rule_id1 = add_rule(dids=[{'scope': scope, 'name': dataset}], account=self.jdoe, copies=1, rse_expression=self.rse1, grouping='DATASET', weight=None, lifetime=None, locked=False, subscription_id=None)[0]
        rule_id2 = add_rule(dids=[{'scope': scope, 'name': dataset}], account=self.jdoe, copies=1, rse_expression=self.rse3, grouping='DATASET', weight=None, lifetime=None, locked=False, subscription_id=None, source_replica_expression=self.rse1)[0]

        assert (RuleState.REPLICATING == get_rule(rule_id1)['state'])
        assert (RuleState.STUCK == get_rule(rule_id2)['state'])

        successful_transfer(scope=scope, name=files[0]['name'], rse_id=self.rse1_id, nowait=False)
        successful_transfer(scope=scope, name=files[1]['name'], rse_id=self.rse1_id, nowait=False)
        successful_transfer(scope=scope, name=files[2]['name'], rse_id=self.rse1_id, nowait=False)
        # Also make replicas AVAILABLE
        session = get_session()
        stmt = select(
            models.RSEFileAssociation
        ).where(
            and_(models.RSEFileAssociation.scope == scope,
                 models.RSEFileAssociation.name.in_([file['name'] for file in files]),
                 models.RSEFileAssociation.rse_id == self.rse1_id)
        )
        for replica in session.execute(stmt).scalars():
            replica.state = ReplicaState.AVAILABLE
        session.commit()

        rule_repairer(once=True)

        assert (RuleState.OK == get_rule(rule_id1)['state'])
        assert (RuleState.REPLICATING == get_rule(rule_id2)['state'])

    def test_to_repair_a_rule_with_only_1_rse_whose_transfers_failed(self):
        """ JUDGE REPAIRER: Test to repair a rule with only 1 rse whose transfers failed (lock)"""

        rule_repairer(once=True)  # Clean out the repairer
        scope = InternalScope('mock', **self.vo)
        files = create_files(4, scope, self.rse4_id, bytes_=100)
        dataset = did_name_generator('dataset')
        add_did(scope, dataset, DIDType.DATASET, self.jdoe)
        attach_dids(scope, dataset, files, self.jdoe)

        rule_id = add_rule(dids=[{'scope': scope, 'name': dataset}], account=self.jdoe, copies=1, rse_expression=self.rse1, grouping='DATASET', weight=None, lifetime=None, locked=False, subscription_id=None)[0]

        successful_transfer(scope=scope, name=files[0]['name'], rse_id=get_replica_locks(scope=files[0]['scope'], name=files[2]['name'])[0].rse_id, nowait=False)
        successful_transfer(scope=scope, name=files[1]['name'], rse_id=get_replica_locks(scope=files[1]['scope'], name=files[2]['name'])[0].rse_id, nowait=False)
        failed_transfer(scope=scope, name=files[2]['name'], rse_id=get_replica_locks(scope=files[2]['scope'], name=files[2]['name'])[0].rse_id)
        failed_transfer(scope=scope, name=files[3]['name'], rse_id=get_replica_locks(scope=files[3]['scope'], name=files[3]['name'])[0].rse_id)
        transfs = cancel_request_did(scope=scope, name=files[2]['name'], dest_rse_id=get_replica_locks(scope=files[2]['scope'], name=files[2]['name'])[0].rse_id)
        cancel_transfers(transfs)
        transfs = cancel_request_did(scope=scope, name=files[3]['name'], dest_rse_id=get_replica_locks(scope=files[3]['scope'], name=files[2]['name'])[0].rse_id)
        cancel_transfers(transfs)

        assert (rule_id == get_rule(rule_id)['id'].replace('-', '').lower())
        assert (RuleState.STUCK == get_rule(rule_id)['state'])
        rule_repairer(once=True)

        # Still assert STUCK because of delays:
        assert (RuleState.STUCK == get_rule(rule_id)['state'])
        assert (get_replica_locks(scope=files[2]['scope'], name=files[2]['name'])[0].rse_id == get_replica_locks(scope=files[3]['scope'], name=files[3]['name'])[0].rse_id)
        # assert (RuleState.REPLICATING == get_rule(rule_id)['state'])
        # assert (get_replica_locks(scope=files[2]['scope'], name=files[2]['name'])[0].rse_id == get_replica_locks(scope=files[3]['scope'], name=files[3]['name'])[0].rse_id)

    def test_to_repair_a_rule_with_none_grouping_whose_transfer_failed_and_flipping_to_other_rse(self):
        """ JUDGE REPAIRER: Test to repair a rule with 1 failed transfer and flip to other rse(lock)"""

        rule_repairer(once=True)  # Clean out the repairer
        scope = InternalScope('mock', **self.vo)
        files = create_files(4, scope, self.rse4_id, bytes_=100)
        dataset = did_name_generator('dataset')
        add_did(scope, dataset, DIDType.DATASET, self.jdoe)
        attach_dids(scope, dataset, files, self.jdoe)

        rule_id = add_rule(dids=[{'scope': scope, 'name': dataset}], account=self.jdoe, copies=1, rse_expression=self.T1, grouping='NONE', weight=None, lifetime=None, locked=False, subscription_id=None)[0]

        successful_transfer(scope=scope, name=files[0]['name'], rse_id=get_replica_locks(scope=files[0]['scope'], name=files[2]['name'])[0].rse_id, nowait=False)
        successful_transfer(scope=scope, name=files[1]['name'], rse_id=get_replica_locks(scope=files[1]['scope'], name=files[2]['name'])[0].rse_id, nowait=False)
        failed_transfer(scope=scope, name=files[2]['name'], rse_id=get_replica_locks(scope=files[2]['scope'], name=files[2]['name'])[0].rse_id)
        failed_transfer(scope=scope, name=files[3]['name'], rse_id=get_replica_locks(scope=files[3]['scope'], name=files[3]['name'])[0].rse_id)

        old_rse_id = get_replica_locks(scope=files[3]['scope'], name=files[3]['name'])[0].rse_id

        assert (rule_id == get_rule(rule_id)['id'].replace('-', '').lower())
        assert (RuleState.STUCK == get_rule(rule_id)['state'])
        rule_repairer(once=True)
        assert (RuleState.REPLICATING == get_rule(rule_id)['state'])
        assert (get_replica_locks(scope=files[3]['scope'], name=files[3]['name'])[0].rse_id != old_rse_id)

    def test_to_repair_a_rule_with_none_grouping_within_a_global_account_limit(self, random_account, rse_factory):
        """ JUDGE REPAIRER: Test that moving locks between RSEs of the same global account limit does not use up the limit"""

        rule_repairer(once=True)  # Clean out the repairer
        scope = InternalScope('mock', **self.vo)
        rses = [rse_factory.make_mock_rse() for _ in range(2)]
        rse_expression = '|'.join(rse for rse, _ in rses)
        files = create_files(3, scope, self.rse4_id, bytes_=100)
        dataset = did_name_generator('dataset')
        add_did(scope, dataset, DIDType.DATASET, random_account)
        attach_dids(scope, dataset, files, random_account)
        with db_session(DatabaseOperationType.WRITE) as session:
            for _, rse_id in rses:
                set_local_account_limit(random_account, rse_id, -1, session=session)
            # The rule uses 300 bytes, this leaves space for one more file
            set_global_account_limit(random_account, rse_expression, 400, session=session)

        rule_id = add_rule(dids=[{'scope': scope, 'name': dataset}], account=random_account, copies=1, rse_expression=rse_expression, grouping='NONE', weight=None, lifetime=None, locked=False, subscription_id=None)[0]
        with db_session(DatabaseOperationType.WRITE) as session:
            for _, rse_id in rses:
                update_account_counter(account=random_account, rse_id=rse_id, session=session)

        old_rse_ids = {file['name']: get_replica_locks(scope=scope, name=file['name'])[0].rse_id for file in files}
        for name, rse_id in old_rse_ids.items():
            failed_transfer(scope=scope, name=name, rse_id=rse_id)
        assert (RuleState.STUCK == get_rule(rule_id)['state'])

        rule_repairer(once=True)

        assert (RuleState.REPLICATING == get_rule(rule_id)['state'])
        for name, rse_id in old_rse_ids.items():
            assert (get_replica_locks(scope=scope, name=name)[0].rse_id != rse_id)

    @pytest.mark.parametrize('grouping', ['NONE', 'DATASET', 'ALL'])
    def test_to_repair_a_rule_with_a_missing_copy_within_a_global_account_limit(self, grouping, random_account, rse_factory):
        """ JUDGE REPAIRER: Test that recreating one missing lock only needs global account limit for this lock"""

        scope = InternalScope('mock', **self.vo)
        rses = [rse_factory.make_mock_rse() for _ in range(2)]
        rse_expression = '|'.join(rse for rse, _ in rses)
        files = create_files(3, scope, self.rse4_id, bytes_=100)
        dataset = did_name_generator('dataset')
        add_did(scope, dataset, DIDType.DATASET, random_account)
        attach_dids(scope, dataset, files, random_account)
        with db_session(DatabaseOperationType.WRITE) as session:
            for _, rse_id in rses:
                set_local_account_limit(random_account, rse_id, -1, session=session)
            set_global_account_limit(random_account, rse_expression, 1000, session=session)

        rule_id = add_rule(dids=[{'scope': scope, 'name': dataset}], account=random_account, copies=2, rse_expression=rse_expression, grouping=grouping, weight=None, lifetime=None, locked=False, subscription_id=None)[0]
        # The locks of another rule at the same RSE do not count for this rule
        add_rule(dids=[{'scope': scope, 'name': dataset}], account=random_account, copies=1, rse_expression=rses[0][0], grouping=grouping, weight=None, lifetime=None, locked=False, subscription_id=None)
        with db_session(DatabaseOperationType.WRITE) as session:
            for _, rse_id in rses:
                update_account_counter(account=random_account, rse_id=rse_id, session=session)
            stmt = delete(
                models.ReplicaLock
            ).where(
                and_(models.ReplicaLock.rule_id == rule_id,
                     models.ReplicaLock.name == files[1]['name'],
                     models.ReplicaLock.rse_id == rses[0][1])
            )
            session.execute(stmt)
            # The rules use 900 bytes, one more lock does not fit
            set_global_account_limit(random_account, rse_expression, 999, session=session)
        repair_rule(rule_id)
        assert (RuleState.STUCK == get_rule(rule_id)['state'])

        with db_session(DatabaseOperationType.WRITE) as session:
            set_global_account_limit(random_account, rse_expression, 1000, session=session)
        repair_rule(rule_id)
        assert (RuleState.REPLICATING == get_rule(rule_id)['state'])
        for file in files:
            assert ({lock.rse_id for lock in get_replica_locks(scope=scope, name=file['name']) if lock.rule_id == rule_id} == {rse_id for _, rse_id in rses})

    def test_to_repair_a_rule_with_only_1_rse_whose_site_is_blocklisted(self):
        """ JUDGE REPAIRER: Test to repair a rule with only 1 rse whose site is blocklisted"""

        rse = rse_name_generator()
        rse_id = add_rse(rse, **self.vo)
        with db_session(DatabaseOperationType.WRITE) as session:
            set_local_account_limit(self.jdoe, rse_id, -1, session=session)
        rule_repairer(once=True)  # Clean out the repairer

        region = make_region().configure(
            'dogpile.cache.pymemcache',
            expiration_time=900,
            arguments={'url': config_get('cache', 'url', False, '127.0.0.1:11211'), 'distributed_lock': True}
        )

        def change_availability(new_value):
            update_rse(rse_id, {'availability_write': new_value})
            # clear cache
            region.delete(sha256(rse.encode()).hexdigest())

        for grouping, ignore_availability in itertools.product(["NONE", "DATASET", "ALL"], [True, False]):
            scope = InternalScope('mock', **self.vo)
            files = create_files(1, scope, self.rse4_id, bytes_=100)
            dataset = did_name_generator('dataset')
            add_did(scope, dataset, DIDType.DATASET, self.jdoe)
            attach_dids(scope, dataset, files, self.jdoe)

            if ignore_availability:
                change_availability(False)
                rule_id = add_rule(dids=[{'scope': scope, 'name': dataset}],
                                   account=self.jdoe,
                                   copies=1,
                                   rse_expression=rse,
                                   grouping=grouping,
                                   weight=None,
                                   lifetime=None,
                                   locked=False,
                                   subscription_id=None,
                                   ignore_availability=ignore_availability,
                                   activity='DebugJudge')[0]
                assert (RuleState.STUCK == get_rule(rule_id)['state'])

                rule_repairer(once=True)
                assert (RuleState.REPLICATING == get_rule(rule_id)['state'])

                change_availability(True)
            else:
                rule_id = add_rule(dids=[{'scope': scope, 'name': dataset}],
                                   account=self.jdoe,
                                   copies=1,
                                   rse_expression=rse,
                                   grouping=grouping,
                                   weight=None,
                                   lifetime=None,
                                   locked=False,
                                   subscription_id=None,
                                   ignore_availability=ignore_availability,
                                   activity='DebugJudge')[0]
                failed_transfer(scope=scope, name=files[0]['name'], rse_id=get_replica_locks(scope=files[0]['scope'], name=files[0]['name'])[0].rse_id)
                change_availability(False)
                assert (RuleState.STUCK == get_rule(rule_id)['state'])

                rule_repairer(once=True)
                assert (RuleState.STUCK == get_rule(rule_id)['state'])

                change_availability(True)
                rule_repairer(once=True)
                assert (RuleState.REPLICATING == get_rule(rule_id)['state'])

    def test_to_repair_a_rule_with_stuck_locks_on_nontarget_rses(self):
        """ JUDGE REPAIRER: Test to repair a rule with stuck locks on RSEs which do not match the target expression anymore"""

        rule_repairer(once=True)  # Clean out the repairer
        scope = InternalScope('mock', **self.vo)

        for grouping in ('ALL', 'DATASET'):
            rse_old, rse_old_id = self.rse_factory.make_mock_rse()
            rse_new, rse_new_id = self.rse_factory.make_mock_rse()
            tag = tag_generator()
            add_rse_attribute(rse_old_id, tag, True)
            with db_session(DatabaseOperationType.WRITE) as session:
                set_local_account_limit(self.jdoe, rse_old_id, -1, session=session)
                set_local_account_limit(self.jdoe, rse_new_id, -1, session=session)

            files = create_files(3, scope, self.rse4_id, bytes_=100)
            dataset = did_name_generator('dataset')
            add_did(scope, dataset, DIDType.DATASET, self.jdoe)
            attach_dids(scope, dataset, files, self.jdoe)

            rule_id = add_rule(dids=[{'scope': scope, 'name': dataset}], account=self.jdoe, copies=1, rse_expression=tag, grouping=grouping, weight=None, lifetime=None, locked=False, subscription_id=None, activity='DebugJudge')[0]

            successful_transfer(scope=scope, name=files[0]['name'], rse_id=rse_old_id, nowait=False)
            successful_transfer(scope=scope, name=files[1]['name'], rse_id=rse_old_id, nowait=False)
            failed_transfer(scope=scope, name=files[2]['name'], rse_id=rse_old_id)
            assert (RuleState.STUCK == get_rule(rule_id)['state'])

            # Move the tag from the RSE holding the stuck lock to another RSE
            del_rse_attribute(rse_old_id, tag)
            add_rse_attribute(rse_new_id, tag, True)
            delete_rse_expression_from_cache(tag)

            rule_repairer(once=True)

            assert (RuleState.STUCK == get_rule(rule_id)['state'])
            assert (get_rule(rule_id)['error'] == 'Found stuck locks on RSEs not matching target expression: %s (1)' % rse_old)

    def test_to_repair_a_rule_with_stuck_locks_on_rse_still_in_target(self):
        """ JUDGE REPAIRER: Test to repair a rule whose expression changed but still matches the RSE of the stuck locks"""

        rule_repairer(once=True)  # Clean out the repairer
        scope = InternalScope('mock', **self.vo)
        rse_lock, rse_lock_id = self.rse_factory.make_mock_rse()
        rse_extra, rse_extra_id = self.rse_factory.make_mock_rse()
        tag = tag_generator()
        add_rse_attribute(rse_lock_id, tag, True)
        with db_session(DatabaseOperationType.WRITE) as session:
            set_local_account_limit(self.jdoe, rse_lock_id, -1, session=session)
            set_local_account_limit(self.jdoe, rse_extra_id, -1, session=session)

        files = create_files(3, scope, self.rse4_id, bytes_=100)
        dataset = did_name_generator('dataset')
        add_did(scope, dataset, DIDType.DATASET, self.jdoe)
        attach_dids(scope, dataset, files, self.jdoe)

        rule_id = add_rule(dids=[{'scope': scope, 'name': dataset}], account=self.jdoe, copies=1, rse_expression=tag, grouping='DATASET', weight=None, lifetime=None, locked=False, subscription_id=None, activity='DebugJudge')[0]

        successful_transfer(scope=scope, name=files[0]['name'], rse_id=rse_lock_id, nowait=False)
        successful_transfer(scope=scope, name=files[1]['name'], rse_id=rse_lock_id, nowait=False)
        failed_transfer(scope=scope, name=files[2]['name'], rse_id=rse_lock_id)
        assert (RuleState.STUCK == get_rule(rule_id)['state'])

        # The expression evaluation changes, but still includes the RSE holding the stuck lock
        add_rse_attribute(rse_extra_id, tag, True)
        delete_rse_expression_from_cache(tag)

        rule_repairer(once=True)

        assert (RuleState.REPLICATING == get_rule(rule_id)['state'])
        assert (get_rule(rule_id)['error'] is None)

    def test_to_repair_a_rule_with_stuck_locks_on_multiple_nontarget_rses(self):
        """ JUDGE REPAIRER: Test that the stuck lock error lists all non-target RSEs with their lock counts"""

        rule_repairer(once=True)  # Clean out the repairer
        scope = InternalScope('mock', **self.vo)
        rse_old1, rse_old1_id = self.rse_factory.make_mock_rse()
        rse_old2, rse_old2_id = self.rse_factory.make_mock_rse()
        rse_new1, rse_new1_id = self.rse_factory.make_mock_rse()
        rse_new2, rse_new2_id = self.rse_factory.make_mock_rse()
        tag = tag_generator()
        add_rse_attribute(rse_old1_id, tag, True)
        add_rse_attribute(rse_old2_id, tag, True)
        with db_session(DatabaseOperationType.WRITE) as session:
            for rse_id in (rse_old1_id, rse_old2_id, rse_new1_id, rse_new2_id):
                set_local_account_limit(self.jdoe, rse_id, -1, session=session)

        files = create_files(3, scope, self.rse4_id, bytes_=100)
        dataset = did_name_generator('dataset')
        add_did(scope, dataset, DIDType.DATASET, self.jdoe)
        attach_dids(scope, dataset, files, self.jdoe)

        rule_id = add_rule(dids=[{'scope': scope, 'name': dataset}], account=self.jdoe, copies=2, rse_expression=tag, grouping='DATASET', weight=None, lifetime=None, locked=False, subscription_id=None, activity='DebugJudge')[0]

        for file in files:
            assert ({lock.rse_id for lock in get_replica_locks(scope=file['scope'], name=file['name'])} == {rse_old1_id, rse_old2_id})

        failed_transfer(scope=scope, name=files[0]['name'], rse_id=rse_old1_id)
        failed_transfer(scope=scope, name=files[1]['name'], rse_id=rse_old1_id)
        failed_transfer(scope=scope, name=files[0]['name'], rse_id=rse_old2_id)
        assert (RuleState.STUCK == get_rule(rule_id)['state'])

        # Move the tag away from both RSEs holding stuck locks
        del_rse_attribute(rse_old1_id, tag)
        del_rse_attribute(rse_old2_id, tag)
        add_rse_attribute(rse_new1_id, tag, True)
        add_rse_attribute(rse_new2_id, tag, True)
        delete_rse_expression_from_cache(tag)

        rule_repairer(once=True)

        assert (RuleState.STUCK == get_rule(rule_id)['state'])
        error = get_rule(rule_id)['error']
        assert (error.startswith('Found stuck locks on RSEs not matching target expression: '))
        assert ('%s (2)' % rse_old1 in error)
        assert ('%s (1)' % rse_old2 in error)
        assert (rse_new1 not in error)
        assert (rse_new2 not in error)

    def test_to_repair_a_rule_with_stuck_locks_on_target_and_nontarget_rses(self):
        """ JUDGE REPAIRER: Test that the stuck lock error persists while stuck locks on target RSEs are repaired"""

        rule_repairer(once=True)  # Clean out the repairer
        scope = InternalScope('mock', **self.vo)
        rse_old, rse_old_id = self.rse_factory.make_mock_rse()
        rse_kept, rse_kept_id = self.rse_factory.make_mock_rse()
        rse_new, rse_new_id = self.rse_factory.make_mock_rse()
        tag = tag_generator()
        add_rse_attribute(rse_old_id, tag, True)
        add_rse_attribute(rse_kept_id, tag, True)
        with db_session(DatabaseOperationType.WRITE) as session:
            for rse_id in (rse_old_id, rse_kept_id, rse_new_id):
                set_local_account_limit(self.jdoe, rse_id, -1, session=session)

        files = create_files(3, scope, self.rse4_id, bytes_=100)
        dataset = did_name_generator('dataset')
        add_did(scope, dataset, DIDType.DATASET, self.jdoe)
        attach_dids(scope, dataset, files, self.jdoe)

        rule_id = add_rule(dids=[{'scope': scope, 'name': dataset}], account=self.jdoe, copies=2, rse_expression=tag, grouping='DATASET', weight=None, lifetime=None, locked=False, subscription_id=None, activity='DebugJudge')[0]

        for file in files:
            assert ({lock.rse_id for lock in get_replica_locks(scope=file['scope'], name=file['name'])} == {rse_old_id, rse_kept_id})

        failed_transfer(scope=scope, name=files[0]['name'], rse_id=rse_old_id)
        failed_transfer(scope=scope, name=files[1]['name'], rse_id=rse_kept_id)
        assert (RuleState.STUCK == get_rule(rule_id)['state'])

        # Move the tag away from one of the two RSEs holding stuck locks
        del_rse_attribute(rse_old_id, tag)
        add_rse_attribute(rse_new_id, tag, True)
        delete_rse_expression_from_cache(tag)

        rule_repairer(once=True)

        # The stuck lock on the target RSE was repaired in the same pass
        lock_states = {lock.rse_id: lock.state for lock in get_replica_locks(scope=files[1]['scope'], name=files[1]['name'])}
        assert (lock_states[rse_kept_id] == LockState.REPLICATING)
        # The stuck lock on the non-target RSE stays untouched and the error is recorded
        lock_states = {lock.rse_id: lock.state for lock in get_replica_locks(scope=files[0]['scope'], name=files[0]['name'])}
        assert (lock_states[rse_old_id] == LockState.STUCK)
        assert (RuleState.STUCK == get_rule(rule_id)['state'])
        assert (get_rule(rule_id)['error'] == 'Found stuck locks on RSEs not matching target expression: %s (1)' % rse_old)
