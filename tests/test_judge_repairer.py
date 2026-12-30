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
from sqlalchemy import and_, select

from rucio.common.config import config_get, config_get_bool
from rucio.common.types import InternalAccount, InternalScope
from rucio.core import rse_expression_parser
from rucio.core.account_limit import set_local_account_limit
from rucio.core.did import add_did, attach_dids
from rucio.core.lock import failed_transfer, get_replica_locks, successful_transfer
from rucio.core.replica import get_replica
from rucio.core.request import cancel_request_did
from rucio.core.rse import add_rse, add_rse_attribute, del_rse_attribute, update_rse
from rucio.core.rule import add_rule, get_rule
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


@pytest.mark.parametrize('repair_path', ['missing-locks', 'stuck-locks', 'mixed-locks'])
@pytest.mark.parametrize('quota', [150, 200], ids=['insufficient-quota', 'enough-quota'])
def test_none_grouping_repair_rolls_back_partial_quota_failure(
    monkeypatch, rse_factory, did_factory, random_account, root_account, quota, repair_path
):
    """A later placement failure must not commit the first file's partial plan."""
    from rucio.core import rule as rule_core
    from rucio.core.replica import add_replicas, update_replicas_states

    _, source_id = rse_factory.make_mock_rse()
    target_name, target_id = rse_factory.make_mock_rse()
    replica_rses = [target_id]
    with db_session(DatabaseOperationType.WRITE) as session:
        set_local_account_limit(random_account, target_id, quota, session=session)

    dataset = did_factory.make_dataset(account=random_account)
    if repair_path == 'missing-locks':
        # Attaching files after rule creation leaves missing locks to repair.
        rule_id = add_rule(dids=[dataset], account=random_account, copies=1,
                           rse_expression=target_name, grouping='NONE', weight=None,
                           lifetime=None, locked=False, subscription_id=None)[0]

    files = [dict(did_factory.random_file_did(), bytes=size, adler32='0cc737eb') for size in (50, 120)]
    add_replicas(rse_id=source_id, files=files, account=root_account)
    add_replicas(rse_id=target_id, files=[dict(file, state=ReplicaState.UNAVAILABLE) for file in files], account=root_account)
    initial_files = files[1:] if repair_path == 'mixed-locks' else files
    attach_dids(scope=dataset['scope'], name=dataset['name'], dids=initial_files, account=random_account)

    if repair_path != 'missing-locks':
        # Create real failed locks, then offer an alternative destination.
        _, old_target_id = rse_factory.make_mock_rse()
        replica_rses.append(old_target_id)
        tag = tag_generator()
        add_rse_attribute(old_target_id, tag, True)
        with db_session(DatabaseOperationType.WRITE) as session:
            set_local_account_limit(random_account, old_target_id, -1, session=session)
        rule_id = add_rule(dids=[dataset], account=random_account, copies=1,
                           rse_expression=tag, grouping='NONE', weight=None,
                           lifetime=None, locked=False, subscription_id=None)[0]
        for file in initial_files:
            failed_transfer(scope=file['scope'], name=file['name'], rse_id=old_target_id)
            cancel_request_did(scope=file['scope'], name=file['name'], dest_rse_id=old_target_id)
        update_replicas_states([
            dict(file, rse_id=old_target_id, state=ReplicaState.UNAVAILABLE) for file in initial_files
        ])
        add_rse_attribute(target_id, tag, True)
        delete_rse_expression_from_cache(tag)
        if repair_path == 'mixed-locks':
            # Force the new missing file onto the alternative RSE first.
            update_rse(old_target_id, {'availability_write': False})
            attach_dids(scope=dataset['scope'], name=dataset['name'], dids=files[:1], account=random_account)
    else:
        rule_core.update_rule(rule_id, options={'state': 'stuck'})

    resolve = rule_core.__resolve_did_to_locks_and_replicas

    def resolve_small_file_first(*args, **kwargs):
        result = resolve(*args, **kwargs)
        for item in result[0]:
            item['files'].sort(key=lambda file: file['bytes'])
        return result

    monkeypatch.setattr(rule_core, '__resolve_did_to_locks_and_replicas', resolve_small_file_first)

    if repair_path == 'mixed-locks':
        repair_stuck = rule_core.__find_stuck_locks_and_repair_them

        def check_flushed_missing_lock(*args, **kwargs):
            session = kwargs['session']
            # The first stage has already written a lock and transfer request.
            assert len(session.execute(select(models.ReplicaLock).where(models.ReplicaLock.rule_id == rule_id)).all()) == 2
            assert len(session.execute(select(models.Request).where(models.Request.rule_id == rule_id)).all()) == 1
            return repair_stuck(*args, **kwargs)

        monkeypatch.setattr(rule_core, '__find_stuck_locks_and_repair_them', check_flushed_missing_lock)

    def snapshot():
        # Read committed state in a fresh session, not the planner's ORM objects.
        with db_session(DatabaseOperationType.READ) as session:
            rule = session.execute(select(models.ReplicationRule).where(models.ReplicationRule.id == rule_id)).scalar_one()
            replicas = session.execute(select(models.RSEFileAssociation).where(
                models.RSEFileAssociation.rse_id.in_(replica_rses),
                models.RSEFileAssociation.name.in_([file['name'] for file in files]),
            )).scalars().all()
            locks = session.execute(select(models.ReplicaLock).where(models.ReplicaLock.rule_id == rule_id)).scalars().all()
            requests = session.execute(select(models.Request).where(models.Request.rule_id == rule_id)).scalars().all()
            account_updates = session.execute(select(models.UpdatedAccountCounter).where(
                models.UpdatedAccountCounter.account == random_account,
            )).scalars().all()
            rse_updates = session.execute(select(models.UpdatedRSECounter).where(
                models.UpdatedRSECounter.rse_id.in_(replica_rses),
            )).scalars().all()
            # Select columns directly: the history ORM model has a fake primary key.
            history = session.execute(select(
                models.ReplicationRuleHistoryRecent.state,
                models.ReplicationRuleHistoryRecent.error,
                models.ReplicationRuleHistoryRecent.locks_ok_cnt,
                models.ReplicationRuleHistoryRecent.locks_replicating_cnt,
                models.ReplicationRuleHistoryRecent.locks_stuck_cnt,
            ).where(
                models.ReplicationRuleHistoryRecent.id == rule_id,
            ).order_by(models.ReplicationRuleHistoryRecent.updated_at)).all()
            return {
                'state': rule.state.name,
                'error': rule.error,
                'updated_at': rule.updated_at,
                'counters': (rule.locks_ok_cnt, rule.locks_replicating_cnt, rule.locks_stuck_cnt),
                'replicas': sorted((replica.name, replica.rse_id, replica.state.name, replica.lock_cnt, replica.tombstone) for replica in replicas),
                'locks': sorted((lock.name, lock.rse_id, lock.state.name) for lock in locks),
                'requests': sorted((request.name, request.dest_rse_id, request.state.name) for request in requests),
                'account_updates': sorted((row.rse_id, row.files, row.bytes) for row in account_updates),
                'rse_updates': sorted((row.rse_id, row.files, row.bytes) for row in rse_updates),
                'history': [(row.state.name, row.error, row.locks_ok_cnt, row.locks_replicating_cnt, row.locks_stuck_cnt) for row in history],
            }

    before = snapshot()
    expected_stuck = len(initial_files) if repair_path != 'missing-locks' else 0
    assert before['counters'] == (0, 0, expected_stuck)
    assert before['requests'] == []
    rule_core.repair_rule(rule_id)
    after = snapshot()
    assert after['updated_at'] > before['updated_at']
    assert len(after['history']) == len(before['history']) + 1

    if quota == 200:
        assert after['state'] == 'REPLICATING'
        assert after['error'] is None
        assert after['counters'] == (0, 2, 0)
        assert len(after['locks']) == len(after['requests']) == 2
        assert all(rse_id == target_id and state == 'REPLICATING' for _, rse_id, state in after['locks'])
        assert all(rse_id == target_id for _, rse_id, _ in after['requests'])
        assert all(state == 'COPYING' and lock_cnt == 1 for _, rse_id, state, lock_cnt, _ in after['replicas'] if rse_id == target_id)
        return

    assert after['state'] == 'STUCK'
    assert 'quota' in after['error'].lower()
    assert after['locks'] == before['locks']
    assert after['requests'] == before['requests']
    assert after['replicas'] == before['replicas']
    assert after['counters'] == before['counters']
    assert after['account_updates'] == before['account_updates']
    assert after['rse_updates'] == before['rse_updates']
    assert after['history'][-1] == ('STUCK', after['error'], *before['counters'])

    # Once quota is available, retry the same rule without duplicate work.
    with db_session(DatabaseOperationType.WRITE) as session:
        set_local_account_limit(random_account, target_id, 200, session=session)
    rule_core.repair_rule(rule_id)
    retried = snapshot()
    assert retried['state'] == 'REPLICATING'
    assert retried['error'] is None
    assert retried['counters'] == (0, 2, 0)
    assert len(retried['locks']) == len(retried['requests']) == 2
    assert all(rse_id == target_id for _, rse_id, _ in retried['locks'])
    assert all(rse_id == target_id for _, rse_id, _ in retried['requests'])
