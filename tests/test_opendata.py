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
import re
import time
from configparser import NoOptionError
from unittest.mock import MagicMock, patch

import pytest
import requests
from dogpile.cache.api import NoValue
from sqlalchemy import delete, inspect, select
from sqlalchemy.exc import IntegrityError

from rucio.common.config import config_add_section, config_get, config_get_bool, config_has_section, config_remove_option, config_set
from rucio.common.constants import DEFAULT_VO, OPENDATA_DID_STATE_LITERAL
from rucio.common.exception import (
    AccessDenied,
    DataIdentifierNotFound,
    OpenDataDataIdentifierAlreadyExists,
    OpenDataDataIdentifierNotFound,
    OpenDataDuplicateDOI,
    OpenDataDuplicateRecordID,
    OpenDataInvalidState,
    OpenDataInvalidStateUpdate,
    UnsupportedOperation,
)
from rucio.common.utils import execute
from rucio.core import opendata
from rucio.core.did import add_did, attach_dids, detach_dids, set_status
from rucio.core.replica import add_replica
from rucio.core.rse import add_rse_attribute
from rucio.db.sqla import models
from rucio.db.sqla.constants import DIDType, OpenDataDIDState
from rucio.db.sqla.session import get_session
from rucio.db.sqla.util import json_implemented
from rucio.gateway import opendata as gateway_opendata
from rucio.tests.common import auth, did_name_generator, headers, vohdr, with_each_cli_renderer
from rucio.tests.common_server import cleanup_db_deps

skip_unsupported_json = pytest.mark.skipif(
    not json_implemented(),
    reason="JSON support is not implemented in this database"
)

skip_unsupported_dialect = pytest.mark.skipif(
    get_session().bind.dialect.name in ['oracle', 'sqlite'],
    reason=f"Unsupported dialect: {get_session().bind.dialect.name}"
)

OPENDATA_RSE_EXPRESSION = 'OpenData=True'


@pytest.fixture(scope="module", autouse=True)
def module_setup():
    if not config_has_section('opendata'):
        config_add_section('opendata')
    previous_expression = config_get('opendata', 'rse_expression', raise_exception=False, default=None)
    config_set('opendata', 'rse_expression', OPENDATA_RSE_EXPRESSION)
    yield
    if previous_expression is None:
        config_remove_option('opendata', 'rse_expression')
    else:
        config_set('opendata', 'rse_expression', previous_expression)


@pytest.fixture
def opendata_db_cleanup(mock_scope, db_write_session):
    """Remove DIDs created via the client, REST API or CLI, including published ones."""
    names = set()
    yield names.add

    if names:
        db_write_session.rollback()
        condition = (models.DataIdentifier.scope == mock_scope) & models.DataIdentifier.name.in_(names)
        cleanup_db_deps(
            model=models.DataIdentifier,
            select_rows_stmt=condition,
            session=db_write_session,
        )
        db_write_session.execute(
            delete(models.DataIdentifier).where(condition).execution_options(synchronize_session=False)
        )
        db_write_session.commit()


class TestOpenDataCommon:
    def test_opendata_did_states(self):
        """
        Test that the OpenDataDIDState enum contains all expected states which are defined as a Literal in common/constants.py
        """

        opendata_did_state_from_common = set([state.upper() for state in OPENDATA_DID_STATE_LITERAL.__args__])
        opendata_did_state_from_enum = set([state.name for state in OpenDataDIDState])

        assert opendata_did_state_from_common == opendata_did_state_from_enum, "'OpenDataDIDState' enum does not match expected states from 'OPENDATA_DID_STATE_LITERAL'"

    def test_opendata_config(self):
        rse_expression = config_get('opendata', 'rse_expression')

        assert rse_expression == OPENDATA_RSE_EXPRESSION, f"'opendata.rse_expression' should be '{OPENDATA_RSE_EXPRESSION}'"


def _did_is_opendata(did, session):
    return session.execute(
        select(models.DataIdentifier.is_opendata).where(
            models.DataIdentifier.scope == did["scope"],
            models.DataIdentifier.name == did["name"],
        )
    ).scalar_one()


@pytest.mark.noparallel(reason="Changes in configuration values and race conditions")
class TestOpenDataCore:
    def test_opendata_dids_add(self, did_factory, db_write_session):
        dids = [
            did_factory.make_dataset(session=db_write_session)
            for _ in range(5)
        ]
        dids.append(did_factory.random_dataset_did())

        # Add to OpenData in bulk
        opendata.add_opendata_dids(
            dids=dids[:4], session=db_write_session
        )

        # Add one by one
        opendata.add_opendata_did(
            **dids[4], session=db_write_session
        )

        db_write_session.commit()

        opendata_did = opendata.get_opendata_did(
            **dids[0], session=db_write_session
        )

        assert opendata_did["scope"] == dids[0]["scope"]
        assert opendata_did["name"] == dids[0]["name"]
        assert opendata_did["state"] == OpenDataDIDState.DRAFT

        # Attempt to register a non-existing DID
        with pytest.raises(DataIdentifierNotFound):
            with db_write_session.begin_nested():
                opendata.add_opendata_did(
                    **dids[5], session=db_write_session
                )

        db_write_session.commit()

        # Attempt to register an existing OpenData DID
        with pytest.raises(OpenDataDataIdentifierAlreadyExists):
            with db_write_session.begin_nested():
                opendata.add_opendata_did(
                    **dids[0], session=db_write_session
                )

    def test_opendata_dids_defaults(
            self, did_factory, db_write_session):
        did = did_factory.make_dataset(session=db_write_session)

        opendata.add_opendata_did(
            **did, session=db_write_session
        )
        db_write_session.commit()

        opendata_did = opendata.get_opendata_did(
            **did, session=db_write_session
        )

        default_keys = [
            "scope", "name", "state", "created_at", "updated_at"
        ]

        for key in default_keys:
            assert key in opendata_did, f"Key {key} not found in opendata_did"

        assert opendata_did["scope"] == did["scope"]
        assert opendata_did["name"] == did["name"]
        assert opendata_did["state"] == OpenDataDIDState.DRAFT

    def test_opendata_dids_remove(
            self, mock_scope, root_account, did_factory, db_write_session):
        name = did_factory.random_dataset_did()["name"]

        with pytest.raises(OpenDataDataIdentifierNotFound):
            opendata.delete_opendata_did(scope=mock_scope, name=name, session=db_write_session)

        add_did(scope=mock_scope, name=name, account=root_account, did_type=DIDType.DATASET, session=db_write_session)

        with pytest.raises(OpenDataDataIdentifierNotFound):
            opendata.delete_opendata_did(scope=mock_scope, name=name, session=db_write_session)

        for _ in range(3):
            opendata.add_opendata_did(scope=mock_scope, name=name, session=db_write_session)

            db_write_session.commit()

            opendata_did = opendata.get_opendata_did(scope=mock_scope, name=name, session=db_write_session)

            assert opendata_did["scope"] == mock_scope, "Scope does not match"
            assert opendata_did["name"] == name, "Name does not match"

            opendata.delete_opendata_did(scope=mock_scope, name=name, session=db_write_session)

            with pytest.raises(OpenDataDataIdentifierNotFound):
                opendata.delete_opendata_did(scope=mock_scope, name=name, session=db_write_session)

            db_write_session.commit()

            with pytest.raises(OpenDataDataIdentifierNotFound):
                opendata.get_opendata_did(scope=mock_scope, name=name, session=db_write_session)

    @skip_unsupported_dialect
    def test_opendata_dids_remove_with_dependencies(
            self, mock_scope, root_account, doi_factory, db_write_session):
        name = did_name_generator(did_type="dataset")
        doi = doi_factory()
        record_id = 1_000_000_000 + time.time_ns() % 1_000_000_000
        meta = {"test": "metadata"}
        url = 'https://opendata.cern.ch'

        try:
            add_did(
                scope=mock_scope, name=name, account=root_account,
                did_type=DIDType.DATASET, session=db_write_session
            )
            opendata.add_opendata_did(
                scope=mock_scope, name=name, session=db_write_session
            )
            record = opendata.add_opendata_portal_record(
                scope=mock_scope, name=name, url=url, doi=doi,
                record_id=record_id, meta=meta, session=db_write_session,
            )
            db_write_session.commit()

            records = opendata.get_opendata_portal_records(
                scope=mock_scope, name=name, session=db_write_session,
            )
            assert len(records) == 1
            assert records[0]['id'] == record['id']
            assert records[0]['url'] == url
            assert records[0]['doi'] == doi
            assert records[0]['record_id'] == record_id
            assert records[0]['meta'] == meta

            # Deleting an OpenData registration removes all portal records.
            opendata.delete_opendata_did(
                scope=mock_scope, name=name, session=db_write_session
            )
            db_write_session.commit()

            with pytest.raises(OpenDataDataIdentifierNotFound):
                opendata.get_opendata_did(
                    scope=mock_scope, name=name, session=db_write_session
                )

            assert db_write_session.execute(
                select(models.OpenDataPortalRecord).where(
                    models.OpenDataPortalRecord.scope == mock_scope,
                    models.OpenDataPortalRecord.name == name,
                )
            ).scalar_one_or_none() is None

            # The original Rucio DID must remain registered.
            assert db_write_session.execute(
                select(models.DataIdentifier).where(
                    models.DataIdentifier.scope == mock_scope,
                    models.DataIdentifier.name == name,
                )
            ).scalar_one_or_none() is not None
        finally:
            db_write_session.rollback()
            for model in (
                models.OpenDataPortalRecord,
                models.OpenDataDid,
                models.DataIdentifier,
            ):
                db_write_session.execute(
                    delete(model).where(
                        model.scope == mock_scope,
                        model.name == name,
                    )
                )
            db_write_session.commit()

    @pytest.mark.skipif(
        get_session().bind.dialect.name == 'sqlite',
        reason="SQLite foreign key enforcement may be disabled"
    )
    def test_opendata_dids_delete_protected(
            self, did_factory, mock_scope, db_write_session):
        name = did_factory.make_dataset(scope=mock_scope, session=db_write_session)["name"]

        opendata.add_opendata_did(
            scope=mock_scope, name=name, session=db_write_session
        )
        record = opendata.add_opendata_portal_record(
            scope=mock_scope, name=name, url='https://opendata.cern.ch',
            record_id=1_000_000_000 + time.time_ns() % 1_000_000_000,
            session=db_write_session,
        )
        db_write_session.commit()

        # Neither the DID nor its publication records may be cascade-deleted.
        inspector = inspect(db_write_session.connection())
        schema = models.OpenDataDid.__table__.schema
        foreign_keys = (
            ('dids_opendata', 'OPENDATA_DID_FK'),
            ('dids_opendata_records', 'OPENDATA_RECORDS_DID_FK'),
        )

        for table, constraint in foreign_keys:
            fk = next(
                (
                    fk for fk in inspector.get_foreign_keys(table, schema=schema)
                    if (fk.get('name') or '').upper() == constraint
                ),
                None,
            )
            assert fk is not None, f"Missing foreign key {constraint}"
            assert (
                ((fk.get('options') or {}).get('ondelete') or '').upper()
                != 'CASCADE'
            ), f"{constraint} still uses ON DELETE CASCADE"

        # A Rucio DID referenced by an OpenData DID cannot be deleted.
        with pytest.raises(IntegrityError) as error:
            with db_write_session.begin_nested():
                db_write_session.execute(
                    delete(models.DataIdentifier).where(
                        models.DataIdentifier.scope == mock_scope,
                        models.DataIdentifier.name == name,
                    )
                )
        assert 'OPENDATA_DID_FK' in str(error.value).upper()

        # Nor may an OpenData DID be deleted while portal records reference it.
        with pytest.raises(IntegrityError) as error:
            with db_write_session.begin_nested():
                db_write_session.execute(
                    delete(models.OpenDataDid).where(
                        models.OpenDataDid.scope == mock_scope,
                        models.OpenDataDid.name == name,
                    )
                )
        assert 'OPENDATA_RECORDS_DID_FK' in str(error.value).upper()

        assert db_write_session.execute(
            select(models.DataIdentifier).where(
                models.DataIdentifier.scope == mock_scope,
                models.DataIdentifier.name == name,
            )
        ).scalar_one_or_none() is not None
        assert opendata.get_opendata_did(
            scope=mock_scope, name=name, session=db_write_session
        )['state'] == OpenDataDIDState.DRAFT
        assert opendata.get_opendata_portal_records(
            scope=mock_scope, name=name, session=db_write_session
        )[0]['id'] == record['id']

    @pytest.mark.parametrize(
        'state',
        [OpenDataDIDState.PUBLIC, OpenDataDIDState.SUSPENDED]
    )
    def test_opendata_dids_remove_non_draft(
            self, did_factory, mock_scope, doi_factory,
            db_write_session, state):
        name = did_factory.make_dataset(scope=mock_scope, session=db_write_session)["name"]
        doi = doi_factory()

        opendata.add_opendata_did(
            scope=mock_scope, name=name, session=db_write_session
        )
        record = opendata.add_opendata_portal_record(
            scope=mock_scope, name=name, url='https://opendata.cern.ch',
            doi=doi, session=db_write_session,
        )

        # A DID must be closed before being published.
        set_status(
            scope=mock_scope, name=name, open=False,
            session=db_write_session
        )
        opendata.update_opendata_did(
            scope=mock_scope, name=name,
            state=OpenDataDIDState.PUBLIC,
            session=db_write_session
        )

        if state == OpenDataDIDState.SUSPENDED:
            opendata.update_opendata_did(
                scope=mock_scope, name=name,
                state=OpenDataDIDState.SUSPENDED,
                session=db_write_session
            )

        db_write_session.commit()

        with pytest.raises(OpenDataInvalidState):
            opendata.delete_opendata_did(
                scope=mock_scope, name=name,
                session=db_write_session
            )

        # Both the OpenData registration and publication must remain unchanged.
        assert opendata.get_opendata_did(
            scope=mock_scope, name=name, session=db_write_session
        )['state'] == state
        records = opendata.get_opendata_portal_records(
            scope=mock_scope, name=name, session=db_write_session
        )
        assert len(records) == 1
        assert records[0]['id'] == record['id']
        assert records[0]['doi'] == doi

    def test_opendata_dids_update(self, did_factory, mock_scope, db_write_session):
        name = did_factory.make_dataset(scope=mock_scope, session=db_write_session)["name"]

        opendata.add_opendata_did(scope=mock_scope, name=name, session=db_write_session)

        db_write_session.commit()

        state = opendata.get_opendata_did(scope=mock_scope, name=name, session=db_write_session)["state"]

        assert state == OpenDataDIDState.DRAFT

        with pytest.raises(OpenDataInvalidStateUpdate):
            opendata.update_opendata_did(scope=mock_scope, name=name, state=OpenDataDIDState.SUSPENDED,
                                         session=db_write_session)

        with pytest.raises(OpenDataInvalidStateUpdate):
            opendata.update_opendata_did(scope=mock_scope, name=name, state=OpenDataDIDState.PUBLIC,
                                         session=db_write_session)

        set_status(scope=mock_scope, name=name, open=False, session=db_write_session)
        response = opendata.update_opendata_did(scope=mock_scope, name=name, state=OpenDataDIDState.PUBLIC,
                                                session=db_write_session)

        db_write_session.commit()

        state = opendata.get_opendata_did(scope=mock_scope, name=name, session=db_write_session)["state"]

        assert state == OpenDataDIDState.PUBLIC
        assert response["state_new"] == OpenDataDIDState.PUBLIC
        assert response["state_old"] == OpenDataDIDState.DRAFT

        with pytest.raises(OpenDataInvalidStateUpdate):
            opendata.update_opendata_did(scope=mock_scope, name=name, state=OpenDataDIDState.DRAFT,
                                         session=db_write_session)

        opendata.update_opendata_did(scope=mock_scope, name=name, state=OpenDataDIDState.SUSPENDED,
                                     session=db_write_session)

        db_write_session.commit()

        state = opendata.get_opendata_did(scope=mock_scope, name=name, session=db_write_session)["state"]

        assert state == OpenDataDIDState.SUSPENDED

        with pytest.raises(OpenDataInvalidStateUpdate):
            opendata.update_opendata_did(scope=mock_scope, name=name, state=OpenDataDIDState.DRAFT,
                                         session=db_write_session)

        opendata.update_opendata_did(scope=mock_scope, name=name, state=OpenDataDIDState.PUBLIC,
                                     session=db_write_session)

        db_write_session.commit()

        state = opendata.get_opendata_did(scope=mock_scope, name=name, session=db_write_session)["state"]

        assert state == OpenDataDIDState.PUBLIC

    @skip_unsupported_dialect
    def test_opendata_dids_meta_update(self, did_factory, mock_scope, doi_factory, db_write_session):
        name = did_factory.make_dataset(scope=mock_scope, session=db_write_session)["name"]
        opendata.add_opendata_did(scope=mock_scope, name=name, session=db_write_session)
        record = opendata.add_opendata_portal_record(
            scope=mock_scope, name=name, url='https://opendata.cern.ch',
            doi=doi_factory(), session=db_write_session,
        )
        db_write_session.commit()

        records = opendata.get_opendata_portal_records(
            scope=mock_scope, name=name, session=db_write_session,
        )
        assert len(records) == 1
        assert records[0]['meta'] in (None, {})

        meta_new = {"test": "test", "key": {"test": "test"}}
        updated = opendata.update_opendata_portal_record(
            scope=mock_scope, name=name, record_uuid=record['id'],
            meta=meta_new, session=db_write_session,
        )
        assert updated['meta'] == meta_new
        db_write_session.commit()

        records = opendata.get_opendata_portal_records(
            scope=mock_scope, name=name, session=db_write_session,
        )
        assert records[0]['id'] == record['id']
        assert records[0]['meta'] == meta_new

    def test_opendata_doi_update(self, did_factory, mock_scope, doi_factory, db_write_session):
        name = did_factory.make_dataset(scope=mock_scope, session=db_write_session)["name"]
        opendata.add_opendata_did(scope=mock_scope, name=name, session=db_write_session)
        doi = doi_factory()
        record = opendata.add_opendata_portal_record(
            scope=mock_scope, name=name, url='https://opendata.cern.ch',
            doi=doi, session=db_write_session,
        )
        db_write_session.commit()

        opendata_did = opendata.get_opendata_did(
            scope=mock_scope, name=name, session=db_write_session
        )
        assert any(
            entry['doi'] == doi
            for group in opendata_did['identifiers']
            for entry in group['records']
        )

        doi_new = doi_factory()
        updated = opendata.update_opendata_portal_record(
            scope=mock_scope, name=name, record_uuid=record['id'],
            doi=doi_new, session=db_write_session,
        )
        assert updated['id'] == record['id']
        assert updated['doi'] == doi_new
        db_write_session.commit()

        records = opendata.get_opendata_portal_records(
            scope=mock_scope, name=name, session=db_write_session,
        )
        assert len(records) == 1
        assert records[0]['doi'] == doi_new
        opendata_did = opendata.get_opendata_did(
            scope=mock_scope, name=name, session=db_write_session,
        )
        assert any(
            entry['doi'] == doi_new
            for group in opendata_did['identifiers']
            for entry in group['records']
        )

    def test_opendata_doi_duplicate(self, mock_scope, did_factory, doi_factory, db_write_session):
        name_first = did_factory.make_dataset(scope=mock_scope, session=db_write_session)["name"]
        name_second = did_factory.make_dataset(scope=mock_scope, session=db_write_session)["name"]
        doi = doi_factory()

        for name in [name_first, name_second]:
            opendata.add_opendata_did(scope=mock_scope, name=name, session=db_write_session)

        opendata.add_opendata_portal_record(
            scope=mock_scope, name=name_first, url='https://opendata.cern.ch',
            doi=doi, session=db_write_session,
        )
        with pytest.raises(OpenDataDuplicateDOI):
            with db_write_session.begin_nested():
                opendata.add_opendata_portal_record(
                    scope=mock_scope, name=name_second, url='https://opendata.cern.ch',
                    doi=doi, session=db_write_session,
                )

        other_record = opendata.add_opendata_portal_record(
            scope=mock_scope, name=name_second, url='https://opendata.cern.ch',
            doi=doi_factory(), session=db_write_session,
        )
        with pytest.raises(OpenDataDuplicateDOI):
            with db_write_session.begin_nested():
                opendata.update_opendata_portal_record(
                    scope=mock_scope, name=name_second,
                    record_uuid=other_record['id'], doi=doi,
                    session=db_write_session,
                )

    def test_opendata_record_id_update(self, did_factory, mock_scope, db_write_session):
        name = did_factory.make_dataset(scope=mock_scope, session=db_write_session)["name"]
        opendata.add_opendata_did(scope=mock_scope, name=name, session=db_write_session)
        record_id_first = 1_000_000_000 + time.time_ns() % 1_000_000_000
        record = opendata.add_opendata_portal_record(
            scope=mock_scope, name=name, url='https://opendata.cern.ch',
            record_id=record_id_first, session=db_write_session,
        )
        db_write_session.commit()

        opendata_did = opendata.get_opendata_did(
            scope=mock_scope, name=name, session=db_write_session,
        )
        assert any(
            entry['record_id'] == record_id_first
            for group in opendata_did['identifiers']
            for entry in group['records']
        )
        assert opendata.get_opendata_portal_records(
            scope=mock_scope, name=name, session=db_write_session,
        )[0]['record_id'] == record_id_first

        record_id_second = record_id_first + 1
        updated = opendata.update_opendata_portal_record(
            scope=mock_scope, name=name, record_uuid=record['id'],
            record_id=record_id_second, session=db_write_session,
        )
        assert updated['id'] == record['id']
        assert updated['record_id'] == record_id_second
        db_write_session.commit()

        assert opendata.get_opendata_portal_records(
            scope=mock_scope, name=name, session=db_write_session,
        )[0]['record_id'] == record_id_second
        opendata_did = opendata.get_opendata_did(
            scope=mock_scope, name=name, session=db_write_session,
        )
        assert any(
            entry['record_id'] == record_id_second
            for group in opendata_did['identifiers']
            for entry in group['records']
        )

        opendata.delete_opendata_did(scope=mock_scope, name=name, session=db_write_session)
        db_write_session.commit()

    def test_opendata_record_id_duplicate(self, mock_scope, did_factory, db_write_session):
        name_first = did_factory.make_dataset(scope=mock_scope, session=db_write_session)["name"]
        name_second = did_factory.make_dataset(scope=mock_scope, session=db_write_session)["name"]

        for name in [name_first, name_second]:
            opendata.add_opendata_did(scope=mock_scope, name=name, session=db_write_session)

        record_id = 1_000_000_000 + time.time_ns() % 1_000_000_000
        opendata.add_opendata_portal_record(
            scope=mock_scope, name=name_first, url='https://opendata.cern.ch',
            record_id=record_id, session=db_write_session,
        )
        db_write_session.commit()

        # Free the identifier by unregistering the first OpenData DID.
        opendata.delete_opendata_did(scope=mock_scope, name=name_first, session=db_write_session)
        db_write_session.commit()

        assert db_write_session.execute(
            select(models.OpenDataPortalRecord).where(
                models.OpenDataPortalRecord.scope == mock_scope,
                models.OpenDataPortalRecord.name == name_first,
            )
        ).scalar_one_or_none() is None

        # It can now be reused by another dataset on the same portal.
        record = opendata.add_opendata_portal_record(
            scope=mock_scope, name=name_second, url='https://opendata.cern.ch',
            record_id=record_id, session=db_write_session,
        )
        db_write_session.commit()

        opendata.add_opendata_did(scope=mock_scope, name=name_first, session=db_write_session)
        with pytest.raises(OpenDataDuplicateRecordID):
            with db_write_session.begin_nested():
                opendata.add_opendata_portal_record(
                    scope=mock_scope, name=name_first, url='https://opendata.cern.ch',
                    record_id=record_id, session=db_write_session,
                )

        assert opendata.get_opendata_portal_records(
            scope=mock_scope, name=name_second, session=db_write_session,
        )[0]['id'] == record['id']

    def test_opendata_dids_list(self, mock_scope, did_factory, db_write_session):
        dids = [
            did_factory.make_dataset(scope=mock_scope, session=db_write_session)
            for _ in range(5)
        ]

        for did in dids:
            opendata.add_opendata_did(scope=did["scope"], name=did["name"], session=db_write_session)

        opendata_dids = opendata.list_opendata_dids(session=db_write_session)["dids"]

        for did in dids:
            index = next(i for i, d in enumerate(opendata_dids) if d["name"] == did["name"])
            assert opendata_dids[index]["scope"] == did["scope"], "Scope does not match"
            assert opendata_dids[index]["name"] == did["name"], "Name does not match"
            assert opendata_dids[index]["state"] == OpenDataDIDState.DRAFT, "State does not match"

    def test_opendata_dids_list_public(self, mock_scope, did_factory, db_write_session):
        did_private_name = did_factory.make_dataset(scope=mock_scope, session=db_write_session)["name"]
        did_public_name = did_factory.make_dataset(scope=mock_scope, session=db_write_session)["name"]

        opendata_public_number_before = len(
            opendata.list_opendata_dids(state=OpenDataDIDState.PUBLIC, session=db_write_session)["dids"])

        opendata.add_opendata_did(scope=mock_scope, name=did_private_name, session=db_write_session)
        opendata.add_opendata_did(scope=mock_scope, name=did_public_name, session=db_write_session)
        set_status(scope=mock_scope, name=did_public_name, open=False, session=db_write_session)
        opendata.update_opendata_did(scope=mock_scope, name=did_public_name, state=OpenDataDIDState.PUBLIC,
                                     session=db_write_session)

        opendata_public_number_after = len(
            opendata.list_opendata_dids(state=OpenDataDIDState.PUBLIC, session=db_write_session)["dids"])

        assert opendata_public_number_after - opendata_public_number_before == 1, "Public number should be 1 more"

        db_write_session.commit()

        opendata_did_public_new = opendata.get_opendata_did(scope=mock_scope, name=did_public_name,
                                                            session=db_write_session)

        assert opendata_did_public_new["scope"] == mock_scope, "Scope does not match"
        assert opendata_did_public_new["name"] == did_public_name, "Name does not match"
        assert opendata_did_public_new["state"] == OpenDataDIDState.PUBLIC, "State does not match"

    def test_opendata_dids_update_rule(self, did_factory, mock_scope, vo, db_write_session, rse_factory):
        _, opendata_rse_id = rse_factory.make_posix_rse(session=db_write_session)
        add_rse_attribute(opendata_rse_id, key='OpenData', value=True, session=db_write_session)

        name = did_factory.make_dataset(scope=mock_scope, session=db_write_session)["name"]

        opendata.add_opendata_did(scope=mock_scope, name=name, session=db_write_session)

        db_write_session.commit()

        set_status(scope=mock_scope, name=name, open=False, session=db_write_session)
        opendata.update_opendata_did(scope=mock_scope, name=name, state=OpenDataDIDState.PUBLIC,
                                     session=db_write_session)

        db_write_session.commit()

        options = ('rule_enable', 'rse_expression', 'rule_rse_expression', 'rule_vo')
        previous = {
            option: config_get('opendata', option, raise_exception=False, default=None)
            for option in options
        }
        try:
            config_set('opendata', 'rule_enable', 'False')
            # Remove `rule_rse_expression` to check exception when rule configuration is not present
            config_remove_option('opendata', 'rule_rse_expression')
            config_remove_option('opendata', 'rse_expression')

            rule_enable = config_get_bool("opendata", "rule_enable", raise_exception=False, default=False)
            assert rule_enable is False, "'opendata.rule_enable' should be False"

            response = opendata.update_opendata_did(scope=mock_scope, name=name, state=OpenDataDIDState.PUBLIC,
                                                    session=db_write_session)
            assert "rule" not in response or response[
                "rule"] is None, "No rule configuration is present, so no rule should be created"

            config_set('opendata', 'rule_enable', 'True')

            with pytest.raises(NoOptionError):
                # Because `rse_expression` and `rule_rse_expression` are not configured, rule creation fails
                opendata.update_opendata_did(scope=mock_scope, name=name, state=OpenDataDIDState.PUBLIC,
                                             session=db_write_session)

            config_set('opendata', 'rse_expression', OPENDATA_RSE_EXPRESSION)
            config_set('opendata', 'rule_rse_expression', OPENDATA_RSE_EXPRESSION)
            # do not set `rse_expression` yet, to check `rule_rse_expression` is enough
            config_set('opendata', 'rule_vo', vo)

            response = opendata.update_opendata_did(scope=mock_scope, name=name, state=OpenDataDIDState.PUBLIC,
                                                    session=db_write_session)
            rule = response["rule"]
            assert rule is not None, "Rule configuration is present, so a rule should be created"
            rule_first = rule

            response = opendata.update_opendata_did(scope=mock_scope, name=name, state=OpenDataDIDState.SUSPENDED,
                                                    session=db_write_session)
            assert "rule" not in response or response["rule"] is None, "Suspending a DID should not return a rule"

            response = opendata.update_opendata_did(scope=mock_scope, name=name, state=OpenDataDIDState.PUBLIC,
                                                    session=db_write_session)
            rule = response["rule"]
            assert rule is not None, "Rule configuration is present, so a rule should be created"
            assert rule == rule_first, "Rule should be the same as before because rules are not deleted when DID is suspended"

        finally:
            for option, value in previous.items():
                if value is None:
                    config_remove_option('opendata', option)
                else:
                    config_set('opendata', option, value)

    def test_opendata_dids_show_files(self, did_factory, mock_scope, db_write_session):
        name = did_factory.make_dataset(scope=mock_scope, session=db_write_session)["name"]
        scope = mock_scope

        try:
            # Remove `rse_expression` to check exception when fetching files from Open Data RSEs
            config_remove_option('opendata', 'rse_expression')

            opendata.add_opendata_did(scope=scope, name=name, session=db_write_session)

            db_write_session.commit()

            opendata_did = opendata.get_opendata_did(scope=scope, name=name, include_files=False,
                                                     session=db_write_session)

            assert opendata_did["scope"] == scope, "Scope does not match"
            assert opendata_did["name"] == name, "Name does not match"

            assert "files" not in opendata_did, "Files should not be present in the response"

            with pytest.raises(NoOptionError):
                opendata.get_opendata_did(scope=scope, name=name, include_files=True, session=db_write_session)

            config_set('opendata', 'rse_expression', OPENDATA_RSE_EXPRESSION)

            opendata_did = opendata.get_opendata_did(scope=scope, name=name, include_files=True,
                                                     session=db_write_session)

            assert opendata_did["scope"] == scope, "Scope does not match"
            assert opendata_did["name"] == name, "Name does not match"

            assert "files" in opendata_did, "Files should be present in the response"

        finally:
            config_set('opendata', 'rse_expression', OPENDATA_RSE_EXPRESSION)

    def test_opendata_tagging_registration_and_attach_detach(
            self, did_factory, rse_factory, root_account, db_write_session):
        _, rse_id = rse_factory.make_mock_rse(session=db_write_session)
        dataset = did_factory.make_dataset(session=db_write_session)
        existing_file = did_factory.random_file_did()
        new_file = did_factory.random_file_did()

        for file in (existing_file, new_file):
            add_replica(
                rse_id=rse_id, bytes_=10, account=root_account,
                session=db_write_session, **file
            )

        attach_dids(
            **dataset, dids=[existing_file], account=root_account,
            session=db_write_session
        )

        # Registration must tag the dataset and existing files.
        opendata.add_opendata_did(**dataset, session=db_write_session)
        assert _did_is_opendata(dataset, db_write_session) is True
        assert _did_is_opendata(existing_file, db_write_session) is True

        # Files attached after registration must also be tagged.
        attach_dids(
            **dataset, dids=[new_file], account=root_account,
            session=db_write_session
        )
        assert _did_is_opendata(new_file, db_write_session) is True

        # Detaching a file with no other OpenData parent clears its flag.
        detach_dids(
            **dataset, dids=[new_file], session=db_write_session
        )
        assert _did_is_opendata(new_file, db_write_session) is False
        assert _did_is_opendata(existing_file, db_write_session) is True

    def test_opendata_tagging_shared_file(
            self, did_factory, rse_factory, root_account, db_write_session):
        _, rse_id = rse_factory.make_mock_rse(session=db_write_session)
        dataset_a = did_factory.make_dataset(session=db_write_session)
        dataset_b = did_factory.make_dataset(session=db_write_session)
        normal_dataset = did_factory.make_dataset(session=db_write_session)
        file = did_factory.random_file_did()

        add_replica(
            rse_id=rse_id, bytes_=10, account=root_account,
            session=db_write_session, **file
        )

        for dataset in (dataset_a, dataset_b, normal_dataset):
            attach_dids(
                **dataset, dids=[file], account=root_account,
                session=db_write_session
            )

        opendata.add_opendata_dids(
            dids=[dataset_a, dataset_b], session=db_write_session
        )
        assert _did_is_opendata(file, db_write_session) is True

        # Another OpenData parent still exists.
        detach_dids(
            **dataset_a, dids=[file], session=db_write_session
        )
        assert _did_is_opendata(file, db_write_session) is True

        # A normal dataset does not keep the OpenData flag.
        detach_dids(
            **dataset_b, dids=[file], session=db_write_session
        )
        assert _did_is_opendata(file, db_write_session) is False

        # Attaching again to an OpenData dataset restores the flag.
        attach_dids(
            **dataset_a, dids=[file], account=root_account,
            session=db_write_session
        )
        assert _did_is_opendata(file, db_write_session) is True

    def test_opendata_tagging_unregister_shared_dataset(
            self, did_factory, rse_factory, root_account, db_write_session):
        _, rse_id = rse_factory.make_mock_rse(session=db_write_session)
        dataset_a = did_factory.make_dataset(session=db_write_session)
        dataset_b = did_factory.make_dataset(session=db_write_session)
        file = did_factory.random_file_did()

        add_replica(
            rse_id=rse_id, bytes_=10, account=root_account,
            session=db_write_session, **file
        )

        for dataset in (dataset_a, dataset_b):
            attach_dids(
                **dataset, dids=[file], account=root_account,
                session=db_write_session
            )

        opendata.add_opendata_dids(
            dids=[dataset_a, dataset_b], session=db_write_session
        )
        assert _did_is_opendata(file, db_write_session) is True

        opendata.delete_opendata_did(
            **dataset_a, session=db_write_session
        )
        assert _did_is_opendata(dataset_a, db_write_session) is False
        assert _did_is_opendata(dataset_b, db_write_session) is True
        assert _did_is_opendata(file, db_write_session) is True

        opendata.delete_opendata_did(
            **dataset_b, session=db_write_session
        )
        assert _did_is_opendata(dataset_b, db_write_session) is False
        assert _did_is_opendata(file, db_write_session) is False

    def test_opendata_tagging_reject_non_datasets(
            self, did_factory, rse_factory, root_account, db_write_session):
        _, rse_id = rse_factory.make_mock_rse(session=db_write_session)
        dataset = did_factory.make_dataset(session=db_write_session)
        container = did_factory.make_container(session=db_write_session)
        file = did_factory.random_file_did()

        add_replica(
            rse_id=rse_id, bytes_=10, account=root_account,
            session=db_write_session, **file
        )

        for invalid_did in (file, container):
            with pytest.raises(UnsupportedOperation):
                opendata.add_opendata_did(
                    **invalid_did, session=db_write_session
                )

        # A bulk request must not partially register valid datasets.
        with pytest.raises(UnsupportedOperation):
            opendata.add_opendata_dids(
                dids=[dataset, file], session=db_write_session
            )

        assert _did_is_opendata(dataset, db_write_session) is not True
        assert db_write_session.execute(
            select(models.OpenDataDid.scope).where(
                models.OpenDataDid.scope == dataset["scope"],
                models.OpenDataDid.name == dataset["name"],
            )
        ).scalar_one_or_none() is None


class _FakeCacheRegion:
    """In-memory stand-in for the memcached-backed dogpile regions."""

    def __init__(self):
        self.store = {}

    def get(self, key):
        return self.store.get(key, NoValue())

    def set(self, key, value):
        self.store[key] = value


def _mock_eos_response(status_code=200, json_data=None):
    response = MagicMock()
    response.status_code = status_code
    if json_data is None:
        response.json.side_effect = ValueError("no json body")
    else:
        response.json.return_value = json_data
    if status_code >= 400:
        response.raise_for_status.side_effect = requests.exceptions.HTTPError(f"{status_code} error")
    else:
        response.raise_for_status.return_value = None
    return response


class TestOpenDataEOS:
    """
    Unit tests for the EOS download URL support. All network interactions are mocked.
    """

    eos_host = "eos.example.org"
    eos_version_payload = {"retc": "0", "stdOut": "EOS_SERVER_VERSION=5.2.31 EOS_SERVER_RELEASE=1", "stdErr": ""}
    eos_token = "zteos64:MDAwMDAyMmN4nOMSTVBLTC4RT09NT"

    @pytest.fixture(autouse=True)
    def isolate_eos_probe_cache(self, monkeypatch):
        monkeypatch.setattr(opendata, "EOS_PROBE_REGION", _FakeCacheRegion())
        monkeypatch.setattr(opendata, "EOS_PROBE_NEGATIVE_REGION", _FakeCacheRegion())

    def test_is_eos_host_positive(self):
        with patch("rucio.core.opendata.requests.post",
                   return_value=_mock_eos_response(json_data=self.eos_version_payload)) as mock_post:
            assert opendata._is_eos_host(self.eos_host) is True
            # The positive result is cached: a second call must not probe again
            assert opendata._is_eos_host(self.eos_host) is True

        assert mock_post.call_count == 1, "Positive probe result should be cached"
        assert mock_post.call_args[0][0] == f"https://{self.eos_host}/v1/eos/rest/gateway/version_cmd"

    def test_is_eos_host_positive_integer_retc(self):
        payload = {"retc": 0, "stdOut": "EOS_SERVER_VERSION=5.2.31", "stdErr": ""}
        with patch("rucio.core.opendata.requests.post", return_value=_mock_eos_response(json_data=payload)):
            assert opendata._is_eos_host(self.eos_host) is True

    def test_is_eos_host_negative_http_error(self):
        with patch("rucio.core.opendata.requests.post", return_value=_mock_eos_response(status_code=404)) as mock_post:
            assert opendata._is_eos_host(self.eos_host) is False
            assert opendata._is_eos_host(self.eos_host) is False

        assert mock_post.call_count == 1, "Negative probe result should be cached"

    def test_is_eos_host_negative_unexpected_payload(self):
        payload = {"message": "I am not EOS"}
        with patch("rucio.core.opendata.requests.post", return_value=_mock_eos_response(json_data=payload)):
            assert opendata._is_eos_host(self.eos_host) is False

    def test_is_eos_host_negative_unreachable(self):
        with patch("rucio.core.opendata.requests.post",
                   side_effect=requests.exceptions.ConnectionError("connection refused")):
            assert opendata._is_eos_host(self.eos_host) is False

    def test_eos_token_command(self):
        lifetime_seconds = 3600
        payload = {"retc": "0", "stdOut": f"{self.eos_token}\n", "stdErr": ""}
        with patch("rucio.core.opendata.requests.post",
                   return_value=_mock_eos_response(json_data=payload)) as mock_post:
            time_before = int(time.time())
            token = opendata._eos_grpc_gateway_token_command(eos_host=self.eos_host,
                                                             filename="/eos/opendata/experiment/file.root",
                                                             lifetime_seconds=lifetime_seconds)
            time_after = int(time.time())

        assert token == self.eos_token

        assert mock_post.call_args[0][0] == f"https://{self.eos_host}/v1/eos/rest/gateway/token_cmd"
        body = mock_post.call_args[1]["json"]
        assert body["path"] == "/eos/opendata/experiment/file.root"
        assert body["permission"] == "r"
        assert time_before + lifetime_seconds <= int(body["expires"]) <= time_after + lifetime_seconds

    def test_eos_token_command_host_with_scheme(self):
        payload = {"retc": "0", "stdOut": self.eos_token, "stdErr": ""}
        with patch("rucio.core.opendata.requests.post",
                   return_value=_mock_eos_response(json_data=payload)) as mock_post:
            token = opendata._eos_grpc_gateway_token_command(eos_host=f"https://{self.eos_host}/",
                                                             filename="/eos/opendata/file.root",
                                                             lifetime_seconds=3600)

        assert token == self.eos_token
        assert mock_post.call_args[0][0] == f"https://{self.eos_host}/v1/eos/rest/gateway/token_cmd"

    def test_eos_token_command_empty_token(self):
        payload = {"retc": "0", "stdOut": "  \n", "stdErr": ""}
        with patch("rucio.core.opendata.requests.post", return_value=_mock_eos_response(json_data=payload)):
            assert opendata._eos_grpc_gateway_token_command(eos_host=self.eos_host, filename="/eos/file.root",
                                                            lifetime_seconds=3600) is None

    def test_eos_token_command_http_error(self):
        with patch("rucio.core.opendata.requests.post", return_value=_mock_eos_response(status_code=500)):
            assert opendata._eos_grpc_gateway_token_command(eos_host=self.eos_host, filename="/eos/file.root",
                                                            lifetime_seconds=3600) is None

    def test_eos_token_command_unreachable(self):
        with patch("rucio.core.opendata.requests.post",
                   side_effect=requests.exceptions.ConnectionError("connection refused")):
            assert opendata._eos_grpc_gateway_token_command(eos_host=self.eos_host, filename="/eos/file.root",
                                                            lifetime_seconds=3600) is None

    def test_generate_download_urls(self, monkeypatch):
        eos_uri = f"root://{self.eos_host}:1094//eos/opendata/experiment/file.root"
        uris = [
            eos_uri,
            "https://not-eos.example.org:443/other/path/file.root",
            "not a valid uri",
        ]

        requested_paths = []

        def fake_token_command(*, eos_host, filename, lifetime_seconds):
            assert eos_host == self.eos_host
            requested_paths.append(filename)
            return self.eos_token

        monkeypatch.setattr(opendata, "_is_eos_host", lambda host: host == self.eos_host)
        monkeypatch.setattr(opendata, "_eos_grpc_gateway_token_command", fake_token_command)

        download_urls = opendata._generate_download_urls(uris)

        assert download_urls == [f"{eos_uri}?token={self.eos_token}"]
        # The double slash of the PFN must be collapsed in the path sent to EOS
        assert requested_paths == ["/eos/opendata/experiment/file.root"]

    def test_generate_download_urls_uri_with_query(self, monkeypatch):
        eos_uri = f"root://{self.eos_host}:1094//eos/opendata/file.root?xrd.wantprot=unix"

        monkeypatch.setattr(opendata, "_is_eos_host", lambda host: True)
        monkeypatch.setattr(opendata, "_eos_grpc_gateway_token_command",
                            lambda **kwargs: self.eos_token)

        download_urls = opendata._generate_download_urls([eos_uri])

        assert download_urls == [f"{eos_uri}&token={self.eos_token}"]

    def test_generate_download_urls_no_token(self, monkeypatch):
        monkeypatch.setattr(opendata, "_is_eos_host", lambda host: True)
        monkeypatch.setattr(opendata, "_eos_grpc_gateway_token_command", lambda **kwargs: None)

        assert opendata._generate_download_urls([f"root://{self.eos_host}:1094//eos/file.root"]) == []

    def test_get_opendata_did_files_download_urls(self, did_factory, mock_scope, monkeypatch, db_write_session):
        name = did_factory.make_dataset(scope=mock_scope, session=db_write_session)["name"]
        file_name = did_name_generator(did_type="file")

        opendata.add_opendata_did(scope=mock_scope, name=name, session=db_write_session)
        db_write_session.commit()

        eos_uri = f"root://{self.eos_host}:1094//eos/opendata/experiment/file.root"
        tape_uri = "root://tape.example.org:1094//tape/file.root"

        def fake_list_files(*args, **kwargs):
            yield {"scope": mock_scope, "name": file_name, "bytes": 42, "adler32": "deadbeef"}

        def fake_list_replicas(*args, **kwargs):
            yield {"pfns": {eos_uri: {"type": "DISK"}, tape_uri: {"type": "TAPE"}}}

        monkeypatch.setattr(opendata, "list_files", fake_list_files)
        monkeypatch.setattr(opendata, "list_replicas", fake_list_replicas)
        monkeypatch.setattr(opendata, "_is_eos_host", lambda host: host == self.eos_host)
        monkeypatch.setattr(opendata, "_eos_grpc_gateway_token_command", lambda **kwargs: self.eos_token)

        result = opendata.get_opendata_did_files(scope=mock_scope, name=name, include_download_urls=True,
                                                 session=db_write_session)

        assert len(result["files"]) == 1
        file = result["files"][0]
        assert file["uris"] == [eos_uri], "Only DISK replicas should be exposed"
        assert file["download_urls"] == [f"{eos_uri}?token={self.eos_token}"]

        # Without the flag, no download URLs should be computed
        result = opendata.get_opendata_did_files(scope=mock_scope, name=name, include_download_urls=False,
                                                 session=db_write_session)
        assert "download_urls" not in result["files"][0]


class TestOpenDataGateway:

    def test_opendata_gateway_permissions(
            self,
            vo,
            root_account,
            random_account,
            did_factory,
    ):
        did = did_factory.make_dataset()

        scope = did['scope'].external
        name = did['name']

        # A normal account must not be able to register an Open Data DID.
        with pytest.raises(AccessDenied):
            gateway_opendata.add_opendata_did(
                scope=scope,
                name=name,
                issuer=random_account.external,
                vo=vo,
            )

        # Root can register it.
        gateway_opendata.add_opendata_did(
            scope=scope,
            name=name,
            issuer=root_account.external,
            vo=vo,
        )

        try:
            # A normal account must not be able to update it.
            with pytest.raises(AccessDenied):
                gateway_opendata.update_opendata_did(
                    scope=scope,
                    name=name,
                    state='public',
                    issuer=random_account.external,
                    vo=vo,
                )

            # A normal account must not be able to delete it.
            with pytest.raises(AccessDenied):
                gateway_opendata.delete_opendata_did(
                    scope=scope,
                    name=name,
                    issuer=random_account.external,
                    vo=vo,
                )

            # Failed operations must not modify the DID.
            opendata_did = gateway_opendata.get_opendata_did(
                scope=scope,
                name=name,
                vo=vo,
            )

            assert opendata_did['state'] == OpenDataDIDState.DRAFT

        finally:
            gateway_opendata.delete_opendata_did(
                scope=scope,
                name=name,
                issuer=root_account.external,
                vo=vo,
            )

    def test_opendata_gateway_portal_record_permissions(
            self, vo, root_account, random_account, did_factory, doi_factory):
        """Only authorized accounts may modify portal publication records."""
        did = did_factory.make_dataset()
        scope = did['scope'].external
        name = did['name']
        root = root_account.external
        normal_user = random_account.external
        url = 'https://opendata.cern.ch'
        doi = doi_factory()
        record_id = 1_000_000_000 + time.time_ns() % 1_000_000_000

        gateway_opendata.add_opendata_did(
            scope=scope, name=name, issuer=root, vo=vo,
        )
        try:
            with pytest.raises(AccessDenied):
                gateway_opendata.add_opendata_portal_record(
                    scope=scope, name=name, url=url, doi=doi,
                    issuer=normal_user, vo=vo,
                )

            record = gateway_opendata.add_opendata_portal_record(
                scope=scope, name=name, url=url, doi=doi,
                record_id=record_id, meta={'title': 'Original'},
                issuer=root, vo=vo,
            )
            record_uuid = record['id']

            records = gateway_opendata.get_opendata_portal_records(
                scope=scope, name=name, vo=vo,
            )
            assert len(records) == 1
            assert records[0]['id'] == record_uuid

            with pytest.raises(AccessDenied):
                gateway_opendata.update_opendata_portal_record(
                    scope=scope, name=name, record_uuid=record_uuid,
                    meta={'title': 'Unauthorized'}, issuer=normal_user, vo=vo,
                )

            # An omitted identifier must not be changed by a metadata update.
            updated = gateway_opendata.update_opendata_portal_record(
                scope=scope, name=name, record_uuid=record_uuid,
                meta={'title': 'Updated'}, issuer=root, vo=vo,
            )
            assert updated['doi'] == doi
            assert updated['record_id'] == record_id
            assert updated['meta'] == {'title': 'Updated'}

            # Explicit None clears the DOI, preserving the RecordID.
            updated = gateway_opendata.update_opendata_portal_record(
                scope=scope, name=name, record_uuid=record_uuid,
                doi=None, issuer=root, vo=vo,
            )
            assert updated['doi'] is None
            assert updated['record_id'] == record_id

            with pytest.raises(AccessDenied):
                gateway_opendata.delete_opendata_portal_record(
                    scope=scope, name=name, record_uuid=record_uuid,
                    issuer=normal_user, vo=vo,
                )

            assert len(gateway_opendata.get_opendata_portal_records(
                scope=scope, name=name, vo=vo,
            )) == 1

            gateway_opendata.delete_opendata_portal_record(
                scope=scope, name=name, record_uuid=record_uuid,
                issuer=root, vo=vo,
            )
            assert gateway_opendata.get_opendata_portal_records(
                scope=scope, name=name, vo=vo,
            ) == []
        finally:
            gateway_opendata.delete_opendata_did(
                scope=scope, name=name, issuer=root, vo=vo,
            )


@pytest.mark.noparallel(reason="Changes in configuration values and race conditions")
class TestOpenDataClient:
    def test_opendata_dids_list_client(self, mock_scope, rucio_client, opendata_db_cleanup):
        scope = str(mock_scope)
        dids = [
            {"scope": scope, "name": did_name_generator(did_type="dataset")} for _ in range(5)
        ]
        dids.sort(key=lambda x: x["name"])
        for did in dids:
            opendata_db_cleanup(did["name"])

        for did in dids:
            rucio_client.add_did(scope=did["scope"], name=did["name"], did_type="DATASET")
            rucio_client.add_opendata_did(scope=did["scope"], name=did["name"])

        opendata_dids = rucio_client.list_opendata_dids()["dids"]

        for did in dids:
            did_output = next((d for d in opendata_dids if d["name"] == did["name"]), None)
            assert did_output is not None, f"Did {did['name']} not found in opendata_dids"
            assert did_output["scope"] == str(did["scope"]), "Scope does not match"
            assert did_output["name"] == did["name"], "Name does not match"
            assert did_output["state"] == "DRAFT", "State does not match"

    def test_opendata_dids_public_list_client(self, mock_scope, rucio_client, opendata_db_cleanup):
        scope = str(mock_scope)
        dids = [
            {"scope": scope, "name": did_name_generator(did_type="dataset")} for _ in range(5)
        ]
        dids.sort(key=lambda x: x["name"])
        for did in dids:
            opendata_db_cleanup(did["name"])

        opendata_dids_before = rucio_client.list_opendata_dids()["dids"]

        for did in dids:
            rucio_client.add_did(scope=did["scope"], name=did["name"], did_type="DATASET")
            rucio_client.add_opendata_did(scope=did["scope"], name=did["name"])

        # set number 2 and 3 to public
        rucio_client.set_status(scope=dids[1]["scope"], name=dids[1]["name"], open=False)
        rucio_client.update_opendata_did(scope=dids[1]["scope"], name=dids[1]["name"], state="public")

        rucio_client.set_status(scope=dids[2]["scope"], name=dids[2]["name"], open=False)
        rucio_client.update_opendata_did(scope=dids[2]["scope"], name=dids[2]["name"], state="public")

        # set number 4 to public
        rucio_client.set_status(scope=dids[3]["scope"], name=dids[3]["name"], open=False)
        rucio_client.update_opendata_did(scope=dids[3]["scope"], name=dids[3]["name"], state="public")
        # then suspend it
        rucio_client.update_opendata_did(scope=dids[3]["scope"], name=dids[3]["name"], state="suspended")

        opendata_dids = rucio_client.list_opendata_dids(public=True)["dids"]
        opendata_dids = [d for d in opendata_dids if d not in opendata_dids_before]
        opendata_dids.sort(key=lambda x: x["name"])

        # only 2 and 3 should be present in response
        assert len(opendata_dids) == 2, "There should be only 2 more public DIDs"
        for did_input, did_output in zip(dids[1:3], opendata_dids):
            assert did_output["scope"] == str(did_input["scope"]), "Scope does not match"
            assert did_output["name"] == did_input["name"], "Name does not match"
            assert did_output["state"] == "PUBLIC", "State does not match"

    def test_opendata_show_client(self, mock_scope, rucio_client, opendata_db_cleanup):
        name = did_name_generator(did_type="dataset")
        opendata_db_cleanup(name)
        scope = str(mock_scope)

        if not config_has_section('opendata'):
            config_add_section('opendata')
        config_set('opendata', 'rse_expression', OPENDATA_RSE_EXPRESSION)

        rucio_client.add_did(scope=scope, name=name, did_type="DATASET")
        rucio_client.add_opendata_did(scope=scope, name=name)

        opendata_did = rucio_client.get_opendata_did(scope=scope, name=name)
        assert opendata_did["scope"] == scope
        assert opendata_did["name"] == name
        assert opendata_did["state"] == "DRAFT"
        assert opendata_did["identifiers"] == []
        assert "doi" not in opendata_did
        assert "record_id" not in opendata_did
        assert "meta" not in opendata_did
        assert "files" not in opendata_did

        opendata_did = rucio_client.get_opendata_did(
            scope=scope, name=name, include_files=True,
        )
        assert opendata_did["identifiers"] == []
        assert "files" in opendata_did

    def test_opendata_portal_records_client(
            self, mock_scope, rucio_client, opendata_db_cleanup, doi_factory):
        name = did_name_generator(did_type="dataset")
        opendata_db_cleanup(name)
        scope = str(mock_scope)
        doi = doi_factory()
        record_id = 1_000_000_000 + time.time_ns() % 1_000_000_000
        url = "https://opendata.cern.ch"

        rucio_client.add_did(scope=scope, name=name, did_type="DATASET")
        rucio_client.add_opendata_did(scope=scope, name=name)
        try:
            record = rucio_client.add_opendata_portal_record(
                scope=scope, name=name, url=url, doi=doi,
                record_id=record_id, meta={"title": "Original"},
            )
            record_uuid = record["id"]

            records = rucio_client.get_opendata_portal_records(
                scope=scope, name=name,
            )["records"]
            assert len(records) == 1
            assert records[0]["id"] == record_uuid
            assert records[0]["doi"] == doi
            assert records[0]["record_id"] == record_id

            detail = rucio_client.get_opendata_did(scope=scope, name=name)
            assert len(detail["identifiers"]) == 1
            assert detail["identifiers"][0]["url"] == url
            assert detail["identifiers"][0]["records"][0]["doi"] == doi

            updated = rucio_client.update_opendata_portal_record(
                scope=scope, name=name, record_uuid=record_uuid,
                meta={"title": "Updated"},
            )
            assert updated["doi"] == doi
            assert updated["record_id"] == record_id
            assert updated["meta"] == {"title": "Updated"}

            updated = rucio_client.update_opendata_portal_record(
                scope=scope, name=name, record_uuid=record_uuid,
                record_id=None,
            )
            assert updated["record_id"] is None
            assert updated["doi"] == doi

            updated = rucio_client.update_opendata_portal_record(
                scope=scope, name=name, record_uuid=record_uuid,
                record_id=record_id,
            )
            assert updated["record_id"] == record_id
            assert updated["doi"] == doi

            updated = rucio_client.update_opendata_portal_record(
                scope=scope, name=name, record_uuid=record_uuid,
                doi=None,
            )
            assert updated["doi"] is None
            assert updated["record_id"] == record_id

            assert rucio_client.delete_opendata_portal_record(
                scope=scope, name=name, record_uuid=record_uuid,
            )
            assert rucio_client.get_opendata_portal_records(
                scope=scope, name=name,
            )["records"] == []
        finally:
            rucio_client.remove_opendata_did(scope=scope, name=name)


@pytest.mark.noparallel(reason="Changes in configuration values and race conditions")
class TestOpenDataAPI:
    api_endpoint = '/opendata/dids'
    api_endpoint_public = '/opendata/public/dids'

    def test_opendata_api_list(self, rest_client, auth_token, root_account):
        response = rest_client.get(
            self.api_endpoint,
            headers=headers(auth(auth_token)),
        )
        assert response.status_code == 200, f"Expected 200 OK, got {response.status_code}"

    def test_opendata_public_api_list(self, rest_client):
        response = rest_client.get(
            self.api_endpoint_public,
        )
        assert response.status_code == 200, f"Expected 200 OK, got {response.status_code}"

    def test_opendata_public_api_identifiers_and_visibility(
            self, rest_client, auth_token, root_account, mock_scope, long_vo,
            opendata_db_cleanup, db_write_session, doi_factory):
        """Only PUBLIC datasets expose their publication identifiers anonymously."""
        draft_name = did_name_generator(did_type='dataset')
        published_name = did_name_generator(did_type='dataset')
        names = (draft_name, published_name)
        request_headers = headers(auth(auth_token))
        public_headers = headers(vohdr(long_vo))
        portal_url = 'https://opendata.cern.ch'
        draft_doi = doi_factory()
        published_doi = doi_factory()
        record_id = 1_000_000_000 + time.time_ns() % 1_000_000_000

        for name in names:
            opendata_db_cleanup(name)

        try:
            for name, doi in ((draft_name, draft_doi), (published_name, published_doi)):
                add_did(scope=mock_scope, name=name, account=root_account,
                        did_type=DIDType.DATASET)
                endpoint = f'{self.api_endpoint}/{mock_scope}/{name}'
                response = rest_client.post(endpoint, headers=request_headers)
                assert response.status_code == 201

                response = rest_client.post(
                    f'{endpoint}/records',
                    headers=request_headers,
                    json={
                        'url': portal_url,
                        'doi': doi,
                        'record_id': record_id if name == published_name else None,
                        'meta': {'title': f'Publication for {name}'},
                    },
                )
                assert response.status_code == 201

            draft_public_url = f'{self.api_endpoint_public}/{mock_scope}/{draft_name}'
            published_public_url = f'{self.api_endpoint_public}/{mock_scope}/{published_name}'

            # DRAFT publication identifiers must not be accessible anonymously.
            for url in (draft_public_url, f'{draft_public_url}?state=draft'):
                response = rest_client.get(url, headers=public_headers)
                assert response.status_code == 404

            set_status(scope=mock_scope, name=published_name, open=False)
            response = rest_client.put(
                f'{self.api_endpoint}/{mock_scope}/{published_name}',
                headers=request_headers,
                json={'state': 'public'},
            )
            assert response.status_code == 200

            # Without X-Rucio-VO, public requests use the default VO.
            if long_vo != DEFAULT_VO:
                response = rest_client.get(published_public_url)
                assert response.status_code == 404

            # No authentication token is provided; only the VO is specified.
            response = rest_client.get(published_public_url, headers=public_headers)
            assert response.status_code == 200
            assert response.json['state'] == 'PUBLIC'
            assert 'doi' not in response.json
            assert 'record_id' not in response.json
            assert 'meta' not in response.json
            assert len(response.json['identifiers']) == 1

            publication = response.json['identifiers'][0]
            assert publication['url'] == portal_url
            assert len(publication['records']) == 1
            assert publication['records'][0]['doi'] == published_doi
            assert publication['records'][0]['record_id'] == record_id
            assert publication['records'][0]['meta'] == {
                'title': f'Publication for {published_name}',
            }

            # The caller cannot override the PUBLIC filter with a query argument.
            response = rest_client.get(
                f'{published_public_url}?state=draft',
                headers=public_headers,
            )
            assert response.status_code == 200
            assert response.json['state'] == 'PUBLIC'

            response = rest_client.get(f'{self.api_endpoint_public}?state=draft')
            assert response.status_code == 200
            visible_names = {did['name'] for did in response.json['dids']}
            assert published_name in visible_names
            assert draft_name not in visible_names

            # A previously PUBLIC dataset must disappear after suspension.
            response = rest_client.put(
                f'{self.api_endpoint}/{mock_scope}/{published_name}',
                headers=request_headers,
                json={'state': 'suspended'},
            )
            assert response.status_code == 200

            for url in (published_public_url, f'{published_public_url}?state=draft'):
                response = rest_client.get(url, headers=public_headers)
                assert response.status_code == 404

            response = rest_client.get(self.api_endpoint_public)
            assert response.status_code == 200
            assert published_name not in {did['name'] for did in response.json['dids']}

        finally:
            # Deletion is allowed only for DRAFT OpenData DIDs. Restore the
            # test-only states, remove publications via the Core, and let
            # opendata_db_cleanup remove the underlying Rucio DIDs.
            db_write_session.rollback()
            for name in names:
                entry = db_write_session.execute(
                    select(models.OpenDataDid).where(
                        models.OpenDataDid.scope == mock_scope,
                        models.OpenDataDid.name == name,
                    )
                ).scalar_one_or_none()
                if entry is not None:
                    entry.state = OpenDataDIDState.DRAFT
                    db_write_session.flush()
                    opendata.delete_opendata_did(
                        scope=mock_scope, name=name, session=db_write_session,
                    )
            db_write_session.commit()

    def test_opendata_api_add_remove(self, rest_client, auth_token, root_account, mock_scope, opendata_db_cleanup):
        name = did_name_generator(did_type="dataset")
        opendata_db_cleanup(name)
        endpoint = f"{self.api_endpoint}/{mock_scope}/{name}"
        request_headers = headers(auth(auth_token))

        # Try to add it, should fail because DID does not exist
        response = rest_client.post(
            endpoint,
            headers=request_headers,
        )
        assert response.status_code == 404, f"Expected 404 Not Found, got {response.status_code}"

        # Try to remove, should fail because it does not exist
        response = rest_client.delete(
            endpoint,
            headers=request_headers,
        )
        assert response.status_code == 404, f"Expected 404 Not Found, got {response.status_code}"

        # Add it as a DID
        add_did(scope=mock_scope, name=name, account=root_account, did_type=DIDType.DATASET)

        # Try to register as Opendata again, now it should succeed
        response = rest_client.post(
            endpoint,
            headers=request_headers,
        )
        assert response.status_code == 201, f"Expected 200 OK, got {response.status_code}"

        # Add it again, should fail because it already exists
        response = rest_client.post(
            endpoint,
            headers=request_headers,
        )
        assert response.status_code == 409, f"Expected 409 Conflict, got {response.status_code}"

        # Delete it
        response = rest_client.delete(
            endpoint,
            headers=request_headers,
        )
        assert response.status_code == 204, f"Expected 204 OK, got {response.status_code}"

        # Delete it again, should fail because it does not exist
        response = rest_client.delete(
            endpoint,
            headers=request_headers,
        )
        assert response.status_code == 404, f"Expected 404 Not Found, got {response.status_code}"

    def test_opendata_api_portal_records(
            self, rest_client, auth_token, root_account, mock_scope,
            opendata_db_cleanup, doi_factory):
        """Exercise publication-record REST CRUD and omission/null semantics."""
        name = did_name_generator(did_type='dataset')
        opendata_db_cleanup(name)
        endpoint = f'{self.api_endpoint}/{mock_scope}/{name}'
        records_endpoint = f'{endpoint}/records'
        request_headers = headers(auth(auth_token))
        doi = doi_factory()
        record_id = 1_000_000_000 + time.time_ns() % 1_000_000_000

        add_did(scope=mock_scope, name=name, account=root_account,
                did_type=DIDType.DATASET)
        response = rest_client.post(endpoint, headers=request_headers)
        assert response.status_code == 201

        try:
            response = rest_client.get(endpoint, headers=request_headers)
            assert response.status_code == 200
            assert response.json['identifiers'] == []
            assert 'doi' not in response.json
            assert 'record_id' not in response.json
            assert 'meta' not in response.json

            response = rest_client.post(
                records_endpoint, headers=request_headers,
                json={'url': 'https://opendata.cern.ch'},
            )
            assert response.status_code == 400  # An identifier is required.

            response = rest_client.post(
                records_endpoint, headers=request_headers,
                json={
                    'url': 'https://opendata.cern.ch',
                    'doi': doi,
                    'record_id': record_id,
                    'meta': {'title': 'First'},
                },
            )
            assert response.status_code == 201
            record_uuid = response.json['id']
            assert response.json['doi'] == doi
            assert response.json['record_id'] == record_id

            response = rest_client.get(records_endpoint, headers=request_headers)
            assert response.status_code == 200
            assert len(response.json['records']) == 1
            assert response.json['records'][0]['id'] == record_uuid

            response = rest_client.get(endpoint, headers=request_headers)
            assert response.status_code == 200
            identifiers = response.json['identifiers']
            assert len(identifiers) == 1
            assert identifiers[0]['url'] == 'https://opendata.cern.ch'
            assert identifiers[0]['records'][0]['id'] == record_uuid

            response = rest_client.post(
                records_endpoint, headers=request_headers,
                json={'url': 'https://zenodo.org', 'doi': doi},
            )
            assert response.status_code == 409  # DOI is globally unique.

            response = rest_client.post(
                records_endpoint, headers=request_headers,
                json={'url': 'https://opendata.cern.ch', 'record_id': record_id},
            )
            assert response.status_code == 409  # RecordID is unique per portal.

            record_endpoint = f'{records_endpoint}/{record_uuid}'
            response = rest_client.put(
                record_endpoint, headers=request_headers,
                json={'meta': {'title': 'Updated'}},
            )
            assert response.status_code == 200
            assert response.json['meta'] == {'title': 'Updated'}
            assert response.json['doi'] == doi
            assert response.json['record_id'] == record_id

            response = rest_client.put(
                record_endpoint, headers=request_headers,
                json={'record_id': None},
            )
            assert response.status_code == 200
            assert response.json['record_id'] is None
            assert response.json['doi'] == doi

            response = rest_client.put(
                record_endpoint, headers=request_headers,
                json={'doi': None},
            )
            assert response.status_code == 400  # Both cannot be null.

            response = rest_client.put(
                record_endpoint, headers=request_headers,
                json={'record_id': record_id},
            )
            assert response.status_code == 200
            response = rest_client.put(
                record_endpoint, headers=request_headers,
                json={'doi': None},
            )
            assert response.status_code == 200
            assert response.json['doi'] is None
            assert response.json['record_id'] == record_id

            response = rest_client.put(
                record_endpoint, headers=request_headers, json={},
            )
            assert response.status_code == 400

            # State updates must not silently accept the removed DID fields.
            response = rest_client.put(
                endpoint, headers=request_headers, json={'doi': doi},
            )
            assert response.status_code == 400

            response = rest_client.delete(record_endpoint, headers=request_headers)
            assert response.status_code == 204
            response = rest_client.delete(record_endpoint, headers=request_headers)
            assert response.status_code == 404
            response = rest_client.get(records_endpoint, headers=request_headers)
            assert response.status_code == 200
            assert response.json['records'] == []
            response = rest_client.get(endpoint, headers=request_headers)
            assert response.status_code == 200
            assert response.json['identifiers'] == []
        finally:
            response = rest_client.delete(endpoint, headers=request_headers)
            assert response.status_code == 204

    def test_opendata_api_get_download_urls(self, rest_client, auth_token, root_account, mock_scope, opendata_db_cleanup):
        name = did_name_generator(did_type="dataset")
        opendata_db_cleanup(name)
        endpoint = f"{self.api_endpoint}/{mock_scope}/{name}"
        request_headers = headers(auth(auth_token))

        add_did(scope=mock_scope, name=name, account=root_account, did_type=DIDType.DATASET)

        response = rest_client.post(
            endpoint,
            headers=request_headers,
        )
        assert response.status_code == 201, f"Expected 201 Created, got {response.status_code}"

        try:
            response = rest_client.get(
                f"{endpoint}?files=1&download_urls=1",
                headers=request_headers,
            )
            assert response.status_code == 200, f"Expected 200 OK, got {response.status_code}"
            assert "files" in response.json, "Files should be present in the response"

            # The parameter is also accepted without requesting the files
            response = rest_client.get(
                f"{endpoint}?download_urls=1",
                headers=request_headers,
            )
            assert response.status_code == 200, f"Expected 200 OK, got {response.status_code}"
        finally:
            rest_client.delete(
                endpoint,
                headers=request_headers,
            )


@pytest.mark.noparallel(reason="Changes in configuration values and race conditions")
class TestOpenDataCLI:
    @staticmethod
    def extract_subcommands(stdout: str):
        match = re.search(r"(?i)^Commands:\n((?:\s{2,}\w+.*\n)+)", stdout, re.MULTILINE)
        assert match, "Failed to locate subcommands section in help output"

        lines = match.group(1).splitlines()
        # Extract the first word (command) from each line
        commands = {line.strip().split()[0] for line in lines if line.strip()}
        return commands

    @staticmethod
    def extract_options(stdout: str):
        match = re.search(r"(?i)^Options:\n((?:\s{2,}.+\n)+)", stdout, re.MULTILINE)
        assert match, "Failed to locate options section in help output"

        options_block = match.group(1)
        options = set()

        for line in options_block.splitlines():
            # Only parse option declarations, not wrapped help descriptions.
            if not line.startswith("  ") or line.startswith("   "):
                continue

            declaration = re.split(r"\s{2,}", line.strip(), maxsplit=1)[0]
            options.update(re.findall(r"--\w[\w-]*", declaration))

        return options

    def test_opendata_cli_invalid(self):
        cmd = "rucio opendata command-does-not-exist"
        exitcode, _, stderr = execute(cmd)
        assert exitcode != 0, f"Command '{cmd}' should have failed but succeeded"
        assert "ERROR" in stderr.upper()

    def test_opendata_cli_help(self):
        cmd = "rucio opendata did --help"
        exitcode, stdout, stderr = execute(cmd)
        assert exitcode == 0, f"Command '{cmd}' failed with error: {stderr.strip()}"
        assert "ERROR" not in stderr.upper(), f"Command '{cmd}' failed with error: {stderr.strip()}"

        subcommands_expected = {"add", "list", "show", "update", "remove"}
        subcommands = self.extract_subcommands(stdout)
        assert subcommands == subcommands_expected, f"Expected subcommands {subcommands_expected}, got {subcommands}"

    def test_opendata_cli_record_help(self):
        exitcode, stdout, stderr = execute("rucio opendata record --help")
        assert exitcode == 0, stderr
        assert self.extract_subcommands(stdout) == {"add", "list", "update", "remove"}

    @pytest.mark.parametrize("subcommand, expected_options", [
        ("did add", {"--help"}),
        ("did list", {"--help", "--state", "--public", "--short"}),
        ("did show", {"--help", "--files", "--public", "--download-urls"}),
        ("did update", {"--help", "--state"}),
        ("did remove", {"--help"}),
        ("record list", {"--help"}),
        ("record add", {"--help", "--url", "--doi", "--record-id", "--meta"}),
        ("record update", {"--help", "--url", "--doi", "--record-id", "--meta",
                           "--clear-doi", "--clear-record-id", "--clear-meta",
                           "--match-doi", "--match-record-id", "--match-url"}),
        ("record remove", {"--help", "--match-doi", "--match-record-id", "--match-url"}),
    ])
    def test_opendata_cli_options(self, subcommand, expected_options):
        exitcode, stdout, stderr = execute(f"rucio opendata {subcommand} --help")
        assert exitcode == 0, f"Failed to get help for '{subcommand}': {stderr.strip()}"
        assert "ERROR" not in stderr.upper()
        assert self.extract_options(stdout) == expected_options

    def test_opendata_cli_show_download_urls_requires_files(self, mock_scope):
        name = did_name_generator(did_type="dataset")
        cmd = f"rucio opendata did show {mock_scope}:{name} --download-urls"
        exitcode, _, stderr = execute(cmd)
        assert exitcode != 0, f"Command '{cmd}' should have failed but succeeded"
        assert "--files" in stderr, f"Error message should mention the --files requirement, got: {stderr.strip()}"

    @with_each_cli_renderer
    def test_opendata_cli_add_show_list_remove(self, mock_scope, file_config_mock, opendata_db_cleanup):
        exitcode, stdout, stderr = execute("rucio opendata did list")
        assert exitcode == 0, f"Command 'rucio opendata list' failed with error: {stderr.strip()}"
        assert "ERROR" not in stderr.upper(), f"Command 'rucio opendata list' failed with error: {stderr.strip()}"

        name = did_name_generator(did_type="dataset")
        opendata_db_cleanup(name)

        exitcode, stdout, stderr = execute(f"rucio opendata did add {mock_scope}:{name}")
        assert exitcode == 1, f"Expected failure when adding bad DID: {stderr.strip()}"
        assert "Data identifier not found" in stderr

        exitcode, stdout, stderr = execute(f"rucio opendata did remove {mock_scope}:{name}")
        assert exitcode == 1, f"Expected failure when removing unregistered DID: {stderr.strip()}"
        assert "Data identifier not found in the open data catalog" in stderr

        exitcode, _, stderr = execute(f"rucio did add --type dataset {mock_scope}:{name}")
        assert exitcode == 0, f"Failed to add dataset: {stderr.strip()}"

        exitcode, _, stderr = execute(f"rucio opendata did add {mock_scope}:{name}")
        assert exitcode == 0, f"Failed to add opendata DID: {stderr.strip()}"

        exitcode, stdout, stderr = execute(f"rucio opendata did add {mock_scope}:{name}")
        assert exitcode == 1, f"Expected failure when adding existing opendata DID: {stderr.strip()}"
        assert "Data identifier already exists in the open data catalog" in stderr

        exitcode, _, stderr = execute(f"rucio opendata did show {mock_scope}:{name}")
        assert exitcode == 0, f"Failed to show opendata DID: {stderr.strip()}"

        exitcode, stdout, stderr = execute("rucio opendata did list")
        assert exitcode == 0, f"Failed to list opendata: {stderr.strip()}"
        assert f"{name}" in stdout, f"Expected {mock_scope}:{name} in opendata list"

        # Using the --short option the output should be the same regardless of rich client being used
        exitcode, stdout, stderr = execute("rucio opendata did list --short")
        assert exitcode == 0, f"Failed to list opendata with short option: {stderr.strip()}"
        lines = [line.strip() for line in stdout.split("\n") if line.strip()]
        pattern = re.compile(r"[^:\s]+:.+")

        assert all(pattern.fullmatch(line) for line in lines), (
            f"Unexpected --short output: {stdout!r}"
        )
        assert f"{mock_scope}:{name}" in lines, f"Expected {mock_scope}:{name} in opendata list with short option"

        exitcode, stdout, stderr = execute("rucio opendata did list --state draft")
        assert exitcode == 0, f"Failed to list opendata with state draft: {stderr.strip()}"
        assert f"{name}" in stdout, f"Expected {mock_scope}:{name} in opendata list with state draft"

        exitcode, stdout, stderr = execute("rucio opendata did list --state public")
        assert exitcode == 0, f"Failed to list opendata with state public: {stderr.strip()}"
        assert f"{name}" not in stdout, f"Expected {mock_scope}:{name} not in opendata list with state public"

        exitcode, stdout, stderr = execute("rucio opendata did list --state suspended")
        assert exitcode == 0, f"Failed to list opendata with state suspended: {stderr.strip()}"
        assert f"{name}" not in stdout, f"Expected {mock_scope}:{name} not in opendata list with state suspended"

        exitcode, _, stderr = execute(f"rucio opendata did remove {mock_scope}:{name}")
        assert exitcode == 0, f"Failed to remove opendata DID: {stderr.strip()}"

        exitcode, stdout, stderr = execute("rucio opendata did list")
        assert exitcode == 0, f"Failed to list opendata after removal: {stderr.strip()}"
        assert f"{name}" not in stdout, f"Expected {mock_scope}:{name} not in opendata list after removal"

        exitcode, _, stderr = execute(f"rucio opendata did add {mock_scope}:{name}")
        assert exitcode == 0, f"Failed to re-add opendata DID: {stderr.strip()}"

        exitcode, stdout, stderr = execute("rucio opendata did list --state draft")
        assert exitcode == 0, f"Failed to list opendata with state draft after re-adding: {stderr.strip()}"
        assert f"{name}" in stdout, f"Expected {mock_scope}:{name} in opendata list with state draft after adding again"

        exitcode, _, stderr = execute("rucio opendata did list --state invalid_state")
        assert exitcode != 0, "Expected non-zero exit code for invalid state"
        assert "ERROR" in stderr.upper(), "Expected error message for invalid state"
        valid_states = {"draft", "public", "suspended"}
        assert all(state in stderr for state in valid_states), (
            f"Expected valid states {valid_states} in error message, got {stderr}"
        )

    @skip_unsupported_dialect
    def test_opendata_cli_update_delete(self, mock_scope, opendata_db_cleanup):
        name = did_name_generator(did_type="dataset")
        opendata_db_cleanup(name)
        did = f"{mock_scope}:{name}"

        exitcode, _, stderr = execute(f"rucio did add --type dataset {did}")
        assert exitcode == 0, stderr
        exitcode, _, stderr = execute(f"rucio opendata did add {did}")
        assert exitcode == 0, stderr

        # OpenData DID updates now only support state transitions.
        exitcode, _, stderr = execute(f"rucio opendata did update {did}")
        assert exitcode != 0
        assert "--state" in stderr

        exitcode, _, stderr = execute(f"rucio did update {did} --close")
        assert exitcode == 0, stderr
        exitcode, _, stderr = execute(f"rucio opendata did update {did} --state public")
        assert exitcode == 0, stderr
        exitcode, _, stderr = execute(f"rucio opendata did update {did} --state suspended")
        assert exitcode == 0, stderr

    @skip_unsupported_dialect
    @with_each_cli_renderer
    def test_opendata_cli_record_crud(self, mock_scope, doi_factory, opendata_db_cleanup, file_config_mock):
        name = did_name_generator(did_type="dataset")
        opendata_db_cleanup(name)
        did = f"{mock_scope}:{name}"
        doi = doi_factory()
        new_doi = doi_factory()
        record_id = 1_000_000_000 + time.time_ns() % 1_000_000_000
        url = "https://opendata.cern.ch"

        exitcode, _, stderr = execute(f"rucio did add --type dataset {did}")
        assert exitcode == 0, stderr
        exitcode, _, stderr = execute(f"rucio opendata did add {did}")
        assert exitcode == 0, stderr
        try:
            command = (f"rucio opendata record add {did} --url {url} --doi {doi} "
                       f"--record-id {record_id} --meta '{{\"title\":\"Original\"}}'")
            exitcode, stdout, stderr = execute(command)
            assert exitcode == 0, stderr
            record_uuid = json.loads(stdout)['id']

            exitcode, stdout, stderr = execute(f"rucio opendata record list {did}")
            assert exitcode == 0, stderr
            records = json.loads(stdout)['records']
            assert len(records) == 1
            assert records[0]['id'] == record_uuid
            assert records[0]['doi'] == doi
            assert records[0]['record_id'] == record_id

            # Updating metadata must not change either identifier.
            exitcode, _, stderr = execute(
                f"rucio opendata record update {did} {record_uuid} --meta '{{\"title\":\"Updated\"}}'"
            )
            assert exitcode == 0, stderr

            # Select by current DOI, then clear it while preserving RecordID.
            exitcode, _, stderr = execute(
                f"rucio opendata record update {did} --match-doi {doi} --clear-doi"
            )
            assert exitcode == 0, stderr
            exitcode, stdout, stderr = execute(f"rucio opendata record list {did}")
            assert exitcode == 0, stderr
            record = json.loads(stdout)['records'][0]
            assert record['doi'] is None
            assert record['record_id'] == record_id
            assert record['meta'] == {'title': 'Updated'}

            # Select by (portal URL, current RecordID), restore the DOI.
            exitcode, _, stderr = execute(
                f"rucio opendata record update {did} --match-record-id {record_id} "
                f"--match-url {url} --doi {new_doi}"
            )
            assert exitcode == 0, stderr
            # Now select by DOI to remove only the RecordID.
            exitcode, _, stderr = execute(
                f"rucio opendata record update {did} --match-doi {new_doi} --clear-record-id"
            )
            assert exitcode == 0, stderr
            exitcode, stdout, stderr = execute(f"rucio opendata record list {did}")
            assert exitcode == 0, stderr
            record = json.loads(stdout)['records'][0]
            assert record['doi'] == new_doi
            assert record['record_id'] is None

            # Remove by DOI; the UUID remains an optional alternative.
            exitcode, _, stderr = execute(
                f"rucio opendata record remove {did} --match-doi {new_doi}"
            )
            assert exitcode == 0, stderr
            exitcode, stdout, stderr = execute(f"rucio opendata record list {did}")
            assert exitcode == 0, stderr
            assert json.loads(stdout)['records'] == []
            exitcode, _, stderr = execute(f"rucio opendata did show {did}")
            assert exitcode == 0, stderr
        finally:
            # The OpenData DID is still in DRAFT and can be safely unregistered.
            execute(f"rucio opendata did remove {did}")

    def test_opendata_cli_record_invalid_options(self, mock_scope):
        did = f"{mock_scope}:{did_name_generator(did_type='dataset')}"
        invalid_commands = [
            f"rucio opendata record add {did} --url https://opendata.cern.ch",
            f"rucio opendata record update {did} 123",
            f"rucio opendata record update {did} 123 --doi abc --clear-doi",
            f"rucio opendata record update {did} 123 --record-id 123 --clear-record-id",
            f"rucio opendata record update {did} 123 --meta '{{\"a\":1}}' --clear-meta",
            f"rucio opendata record add {did} --url https://opendata.cern.ch --doi abc --meta '[]'",
            f"rucio opendata record update {did} --match-doi 10.1234/old --doi 10.1234/new --match-record-id 42 --match-url https://opendata.cern.ch",
            f"rucio opendata record update {did} --match-record-id 42 --doi 10.1234/new",
            f"rucio opendata record remove {did} --match-url https://opendata.cern.ch",
            f"rucio opendata record remove {did} UUID --match-doi 10.1234/old",
        ]
        for command in invalid_commands:
            exitcode, _, stderr = execute(command)
            assert exitcode != 0, f"Invalid command unexpectedly succeeded: {command}"
