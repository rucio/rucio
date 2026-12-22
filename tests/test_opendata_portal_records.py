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

from uuid import uuid4

import pytest
from sqlalchemy import CheckConstraint, ForeignKeyConstraint, Integer, UniqueConstraint, delete, select
from sqlalchemy.exc import IntegrityError, OperationalError

from rucio.common.exception import (
    InputValidationError,
    OpenDataDataIdentifierNotFound,
    OpenDataDuplicateDOI,
    OpenDataDuplicateRecordID,
)
from rucio.core import opendata
from rucio.db.sqla import models
from rucio.db.sqla.constants import OpenDataDIDState
from rucio.db.sqla.session import get_session
from rucio.db.sqla.types import GUID, JSON

PORTAL_URL = 'https://opendata.cern.ch'
OTHER_PORTAL_URL = 'https://zenodo.org'


def _record_id():
    """Generate a positive value within PostgreSQL's INTEGER range."""
    return 1_000_000_000 + uuid4().int % 1_000_000_000


@pytest.fixture
def registered_opendata_dataset(did_factory, db_write_session):
    """
    Create temporary OpenData datasets for portal record tests.

    All changes made through the shared database session are rolled
    back after each test, including OpenData registrations and portal
    records, even if the test fails.

    Tests using this fixture must not commit the shared session.
    """
    def create_dataset():
        did = did_factory.make_dataset(session=db_write_session)
        opendata.add_opendata_did(**did, session=db_write_session)
        return did

    try:
        yield create_dataset
    finally:
        db_write_session.rollback()


def test_opendata_portal_records_schema():
    """Verify the SQLAlchemy model and composite FK definition."""
    table = models.OpenDataPortalRecord.__table__

    assert table.name == 'dids_opendata_records'
    assert tuple(table.primary_key.columns.keys()) == ('id',)
    assert isinstance(table.c.id.type, GUID)

    assert table.c.scope.nullable is False
    assert table.c.name.nullable is False
    assert table.c.url.nullable is False
    assert table.c.doi.nullable is True
    assert table.c.record_id.nullable is True
    assert isinstance(table.c.record_id.type, Integer)
    assert table.c.meta.nullable is True
    assert isinstance(table.c.meta.type, JSON)

    foreign_keys = [
        constraint
        for constraint in table.constraints
        if isinstance(constraint, ForeignKeyConstraint)
    ]

    assert len(foreign_keys) == 1

    fk = foreign_keys[0]

    assert tuple(column.name for column in fk.columns) == (
        'scope', 'name'
    )

    assert tuple(
        element.target_fullname for element in fk.elements
    ) == (
        'dids_opendata.scope',
        'dids_opendata.name',
    )

    assert fk.ondelete is None

    unique_constraints = {
        tuple(column.name for column in constraint.columns)
        for constraint in table.constraints
        if isinstance(constraint, UniqueConstraint)
    }

    assert ('doi',) in unique_constraints
    assert ('url', 'record_id') in unique_constraints

    checks = {
        str(constraint.sqltext).lower()
        for constraint in table.constraints
        if isinstance(constraint, CheckConstraint)
    }

    assert 'doi is not null or record_id is not null' in checks

    assert any(
        index.name == 'OPENDATA_RECORDS_SC_NM_IDX'
        and tuple(column.name for column in index.columns) == ('scope', 'name')
        for index in table.indexes
    )


@pytest.mark.skipif(
    get_session().bind.dialect.name == 'sqlite',
    reason='SQLite is not used for OpenData foreign-key integration tests',
)
class TestOpenDataPortalRecordsDatabase:
    """Test database constraints on OpenData portal records."""

    def test_multiple_records_for_same_dataset(
            self, registered_opendata_dataset, doi_factory, db_write_session):
        did = registered_opendata_dataset()

        records = [
            models.OpenDataPortalRecord(
                **did,
                url=PORTAL_URL,
                doi=doi_factory(),
                record_id=_record_id(),
                meta={'title': 'First record'},
            ),
            models.OpenDataPortalRecord(
                **did,
                url=PORTAL_URL,
                doi=doi_factory(),
                record_id=_record_id(),
                meta={'title': 'Second record'},
            ),
        ]

        db_write_session.add_all(records)
        db_write_session.flush()

        stored = db_write_session.execute(
            select(models.OpenDataPortalRecord).where(
                models.OpenDataPortalRecord.scope == did['scope'],
                models.OpenDataPortalRecord.name == did['name'],
            )
        ).scalars().all()

        assert len(stored) == 2
        assert {r.meta['title'] for r in stored} == {
            'First record',
            'Second record',
        }
        assert all(r.id is not None for r in stored)

    def test_duplicate_doi_rejected(
            self, registered_opendata_dataset, doi_factory, db_write_session):
        did_a = registered_opendata_dataset()
        did_b = registered_opendata_dataset()
        doi = doi_factory()

        db_write_session.add(
            models.OpenDataPortalRecord(
                **did_a,
                url=PORTAL_URL,
                doi=doi,
            )
        )
        db_write_session.flush()

        with pytest.raises(IntegrityError):
            with db_write_session.begin_nested():
                db_write_session.add(
                    models.OpenDataPortalRecord(
                        **did_b,
                        url=OTHER_PORTAL_URL,
                        doi=doi,
                    )
                )
                db_write_session.flush()

    def test_duplicate_record_id_on_same_portal_rejected(
            self, registered_opendata_dataset, db_write_session):
        did_a = registered_opendata_dataset()
        did_b = registered_opendata_dataset()
        record_id = _record_id()

        db_write_session.add(
            models.OpenDataPortalRecord(
                **did_a,
                url=PORTAL_URL,
                record_id=record_id,
            )
        )
        db_write_session.flush()

        with pytest.raises(IntegrityError):
            with db_write_session.begin_nested():
                db_write_session.add(
                    models.OpenDataPortalRecord(
                        **did_b,
                        url=PORTAL_URL,
                        record_id=record_id,
                    )
                )
                db_write_session.flush()

    def test_same_record_id_on_different_portals_allowed(
            self, registered_opendata_dataset, db_write_session):
        did_a = registered_opendata_dataset()
        did_b = registered_opendata_dataset()
        record_id = _record_id()

        db_write_session.add_all([
            models.OpenDataPortalRecord(
                **did_a,
                url=PORTAL_URL,
                record_id=record_id,
            ),
            models.OpenDataPortalRecord(
                **did_b,
                url=OTHER_PORTAL_URL,
                record_id=record_id,
            ),
        ])

        db_write_session.flush()

    def test_doi_or_record_id_alone_allowed(
            self, registered_opendata_dataset, doi_factory, db_write_session):
        did = registered_opendata_dataset()

        db_write_session.add_all([
            models.OpenDataPortalRecord(
                **did,
                url=PORTAL_URL,
                doi=doi_factory(),
            ),
            models.OpenDataPortalRecord(
                **did,
                url=PORTAL_URL,
                record_id=_record_id(),
            ),
        ])

        db_write_session.flush()

    def test_multiple_doi_only_records_on_same_portal(
            self, registered_opendata_dataset, doi_factory, db_write_session):
        """Multiple DOI-only records may share a portal URL."""
        did = registered_opendata_dataset()

        db_write_session.add_all([
            models.OpenDataPortalRecord(
                **did,
                url=PORTAL_URL,
                doi=doi_factory(),
            ),
            models.OpenDataPortalRecord(
                **did,
                url=PORTAL_URL,
                doi=doi_factory(),
            ),
        ])

        db_write_session.flush()

        records = db_write_session.execute(
            select(models.OpenDataPortalRecord).where(
                models.OpenDataPortalRecord.scope == did['scope'],
                models.OpenDataPortalRecord.name == did['name'],
            )
        ).scalars().all()

        assert len(records) == 2
        assert all(record.record_id is None for record in records)
        assert len({record.doi for record in records}) == 2

    def test_missing_identifiers_rejected(
            self, registered_opendata_dataset, db_write_session):
        did = registered_opendata_dataset()

        with pytest.raises(
            (IntegrityError, OperationalError),
            match='OPENDATA_RECORDS_ID_CHK',
        ):
            with db_write_session.begin_nested():
                db_write_session.add(
                    models.OpenDataPortalRecord(
                        **did,
                        url=PORTAL_URL,
                    )
                )
                db_write_session.flush()

    def test_unknown_opendata_did_rejected(
            self, did_factory, db_write_session, doi_factory):
        missing_did = did_factory.random_dataset_did()

        with pytest.raises(IntegrityError):
            with db_write_session.begin_nested():
                db_write_session.add(
                    models.OpenDataPortalRecord(
                        **missing_did,
                        url=PORTAL_URL,
                        doi=doi_factory(),
                    )
                )
                db_write_session.flush()

    def test_parent_delete_rejected_without_cascade(
            self, registered_opendata_dataset, doi_factory, db_write_session):
        did = registered_opendata_dataset()

        db_write_session.add(
            models.OpenDataPortalRecord(
                **did,
                url=PORTAL_URL,
                doi=doi_factory(),
            )
        )
        db_write_session.flush()

        with pytest.raises(IntegrityError):
            with db_write_session.begin_nested():
                db_write_session.execute(
                    delete(models.OpenDataDid).where(
                        models.OpenDataDid.scope == did['scope'],
                        models.OpenDataDid.name == did['name'],
                    )
                )

        assert db_write_session.execute(
            select(models.OpenDataDid.name).where(
                models.OpenDataDid.scope == did['scope'],
                models.OpenDataDid.name == did['name'],
            )
        ).scalar_one() == did['name']

    def test_delete_opendata_did_with_portal_records(
            self, registered_opendata_dataset, db_write_session):
        """Deleting a DRAFT OpenData DID removes its portal records."""
        did = registered_opendata_dataset()

        db_write_session.add(
            models.OpenDataPortalRecord(
                **did,
                url=PORTAL_URL,
                record_id=_record_id(),
            )
        )
        db_write_session.flush()

        opendata.delete_opendata_did(
            **did,
            session=db_write_session,
        )

        remaining_records = db_write_session.execute(
            select(models.OpenDataPortalRecord.id).where(
                models.OpenDataPortalRecord.scope == did['scope'],
                models.OpenDataPortalRecord.name == did['name'],
            )
        ).all()

        assert remaining_records == []

        remaining_did = db_write_session.execute(
            select(models.OpenDataDid).where(
                models.OpenDataDid.scope == did['scope'],
                models.OpenDataDid.name == did['name'],
            )
        ).scalar_one_or_none()

        assert remaining_did is None

    def test_portal_record_metadata_json_round_trip(
            self, registered_opendata_dataset, db_write_session):
        """Verify JSON metadata serialization across database backends."""
        did = registered_opendata_dataset()
        metadata = {
            'title': 'OpenData test',
            'published': True,
            'details': {
                'formats': ['root', 'https'],
                'version': 1,
            },
            'optional': None,
        }

        record = models.OpenDataPortalRecord(
            **did,
            url=PORTAL_URL,
            record_id=_record_id(),
            meta=metadata,
        )
        db_write_session.add(record)
        db_write_session.flush()

        record_uuid = record.id

        # Force a reload from the database instead of the identity map.
        db_write_session.expire_all()

        stored = db_write_session.execute(
            select(models.OpenDataPortalRecord).where(
                models.OpenDataPortalRecord.id == record_uuid
            )
        ).scalar_one()

        assert isinstance(stored.meta, dict)
        assert stored.meta == metadata


@pytest.mark.skipif(
    get_session().bind.dialect.name == 'sqlite',
    reason='SQLite is not used for OpenData foreign-key integration tests',
)
class TestOpenDataPortalRecordCore:
    """Test CRUD operations and identifier grouping for portal records."""

    def test_crud_and_identifiers_grouping(
            self, registered_opendata_dataset, doi_factory, db_write_session):
        did = registered_opendata_dataset()
        first_doi = doi_factory()

        # Create records on two different portals.
        first = opendata.add_opendata_portal_record(
            **did,
            url=f'{PORTAL_URL}/',
            doi=first_doi,
            record_id=_record_id(),
            meta={'title': 'First'},
            session=db_write_session,
        )

        second = opendata.add_opendata_portal_record(
            **did,
            url=PORTAL_URL,
            doi=doi_factory(),
            session=db_write_session,
        )

        third = opendata.add_opendata_portal_record(
            **did,
            url=OTHER_PORTAL_URL,
            record_id=_record_id(),
            session=db_write_session,
        )

        assert all(item['id'] for item in (first, second, third))
        assert first['url'] == PORTAL_URL
        assert first['doi'] == first_doi
        assert second['record_id'] is None
        assert third['doi'] is None

        # Retrieve all records associated with the DID.
        records = opendata.get_opendata_portal_records(
            **did,
            session=db_write_session,
        )

        assert {item['id'] for item in records} == {
            first['id'],
            second['id'],
            third['id'],
        }

        # Verify grouping by portal URL.
        identifiers = opendata.get_opendata_identifiers(
            **did,
            session=db_write_session,
        )

        by_portal = {
            item['url']: item['records']
            for item in identifiers
        }

        assert set(by_portal) == {
            PORTAL_URL,
            OTHER_PORTAL_URL,
        }

        assert {
            record['id']
            for record in by_portal[PORTAL_URL]
        } == {
            first['id'],
            second['id'],
        }

        assert by_portal[OTHER_PORTAL_URL][0]['id'] == third['id']

        assert all(
            'url' not in record
            for group in by_portal.values()
            for record in group
        )

        # The OpenData DID response must expose grouped portal identifiers.
        opendata_did = opendata.get_opendata_did(
            **did,
            include_files=False,
            include_rule=False,
            session=db_write_session,
        )

        assert opendata_did['identifiers'] == identifiers
        assert 'doi' not in opendata_did
        assert 'record_id' not in opendata_did
        assert 'meta' not in opendata_did

        # Update identifiers and metadata without changing the UUID.
        new_doi = doi_factory()

        updated = opendata.update_opendata_portal_record(
            **did,
            record_uuid=first['id'],
            doi=new_doi,
            record_id=None,
            meta={'title': 'Updated'},
            session=db_write_session,
        )

        assert updated['id'] == first['id']
        assert updated['doi'] == new_doi
        assert updated['record_id'] is None
        assert updated['meta'] == {'title': 'Updated'}

        # Explicitly remove metadata while preserving other fields.
        updated = opendata.update_opendata_portal_record(
            **did,
            record_uuid=first['id'],
            meta=None,
            session=db_write_session,
        )

        assert updated['id'] == first['id']
        assert updated['doi'] == new_doi
        assert updated['meta'] is None

        # Delete one record without deleting the DID or other records.
        opendata.delete_opendata_portal_record(
            **did,
            record_uuid=first['id'],
            session=db_write_session,
        )

        remaining = opendata.get_opendata_portal_records(
            **did,
            session=db_write_session,
        )

        assert {item['id'] for item in remaining} == {
            second['id'],
            third['id'],
        }

        parent = db_write_session.execute(
            select(models.OpenDataDid).where(
                models.OpenDataDid.scope == did['scope'],
                models.OpenDataDid.name == did['name'],
            )
        ).scalar_one_or_none()

        assert parent is not None

    def test_missing_did_and_record(
            self, registered_opendata_dataset, did_factory, db_write_session):
        did = registered_opendata_dataset()
        other = registered_opendata_dataset()
        missing_did = did_factory.random_dataset_did()

        # An existing OpenData DID may have no portal records.
        assert opendata.get_opendata_portal_records(
            **did,
            session=db_write_session,
        ) == []

        assert opendata.get_opendata_identifiers(
            **did,
            session=db_write_session,
        ) == []

        opendata_did = opendata.get_opendata_did(
            **did,
            include_files=False,
            include_rule=False,
            session=db_write_session,
        )

        assert opendata_did['identifiers'] == []

        with pytest.raises(OpenDataDataIdentifierNotFound):
            opendata.get_opendata_portal_records(
                **missing_did,
                session=db_write_session,
            )

        with pytest.raises(OpenDataDataIdentifierNotFound):
            opendata.add_opendata_portal_record(
                **missing_did,
                url=PORTAL_URL,
                record_id=_record_id(),
                session=db_write_session,
            )

        record = opendata.add_opendata_portal_record(
            **did,
            url=PORTAL_URL,
            record_id=_record_id(),
            session=db_write_session,
        )

        # A record UUID cannot be used with a different DID.
        with pytest.raises(OpenDataDataIdentifierNotFound):
            opendata.update_opendata_portal_record(
                **other,
                record_uuid=record['id'],
                meta={},
                session=db_write_session,
            )

        with pytest.raises(OpenDataDataIdentifierNotFound):
            opendata.delete_opendata_portal_record(
                **other,
                record_uuid=record['id'],
                session=db_write_session,
            )

        with pytest.raises(OpenDataDataIdentifierNotFound):
            opendata.delete_opendata_portal_record(
                **did,
                record_uuid=str(uuid4()),
                session=db_write_session,
            )

        assert len(
            opendata.get_opendata_portal_records(
                **did,
                session=db_write_session,
            )
        ) == 1

    @pytest.mark.parametrize('values', [
        {'url': PORTAL_URL, 'doi': None, 'record_id': None},
        {'url': '', 'doi': '10.1234/valid'},
        {'url': 'not-a-url', 'doi': '10.1234/valid'},
        {'url': 'file:///etc/passwd', 'doi': '10.1234/valid'},
        {
            'url': 'https://user:pass@portal.example.org',
            'doi': '10.1234/valid',
        },
        {
            'url': 'https://portal.example.org?q=1',
            'doi': '10.1234/valid',
        },
        {'url': PORTAL_URL, 'doi': 'invalid'},
        {'url': PORTAL_URL, 'record_id': -1},
        {'url': PORTAL_URL, 'record_id': True},
        {'url': PORTAL_URL, 'record_id': 2_147_483_648},
        {'url': PORTAL_URL, 'record_id': 10, 'meta': [1, 2]},
        {'url': PORTAL_URL, 'record_id': 10, 'meta': {'bad': object()}},
        {'url': PORTAL_URL, 'doi': '10.1234/valid\n'},
    ])
    def test_invalid_create_inputs(
            self, registered_opendata_dataset, db_write_session, values):
        did = registered_opendata_dataset()

        with pytest.raises(InputValidationError):
            opendata.add_opendata_portal_record(
                **did,
                **values,
                session=db_write_session,
            )

        assert opendata.get_opendata_portal_records(
            **did,
            session=db_write_session,
        ) == []

    def test_duplicate_identifiers_and_url_update(
            self, registered_opendata_dataset, doi_factory, db_write_session):
        did_a = registered_opendata_dataset()
        did_b = registered_opendata_dataset()

        first = opendata.add_opendata_portal_record(
            **did_a,
            url=PORTAL_URL,
            doi=doi_factory(),
            record_id=_record_id(),
            session=db_write_session,
        )

        # DOI must be globally unique.
        with pytest.raises(OpenDataDuplicateDOI):
            opendata.add_opendata_portal_record(
                **did_b,
                url=OTHER_PORTAL_URL,
                doi=first['doi'],
                session=db_write_session,
            )

        # RecordID must be unique within the same portal.
        with pytest.raises(OpenDataDuplicateRecordID):
            opendata.add_opendata_portal_record(
                **did_b,
                url=f'{PORTAL_URL}/',
                record_id=first['record_id'],
                session=db_write_session,
            )

        # The same RecordID is allowed on another portal.
        other = opendata.add_opendata_portal_record(
            **did_b,
            url=OTHER_PORTAL_URL,
            record_id=first['record_id'],
            session=db_write_session,
        )

        # Changing the URL must not introduce a duplicate.
        with pytest.raises(OpenDataDuplicateRecordID):
            opendata.update_opendata_portal_record(
                **did_b,
                record_uuid=other['id'],
                url=PORTAL_URL,
                session=db_write_session,
            )

        with pytest.raises(OpenDataDuplicateDOI):
            opendata.update_opendata_portal_record(
                **did_b,
                record_uuid=other['id'],
                doi=first['doi'],
                session=db_write_session,
            )

        stored = opendata.get_opendata_portal_records(
            **did_b,
            session=db_write_session,
        )

        assert len(stored) == 1
        assert stored[0]['id'] == other['id']
        assert stored[0]['url'] == OTHER_PORTAL_URL

    def test_update_cannot_remove_both_identifiers(
            self, registered_opendata_dataset, db_write_session):
        did = registered_opendata_dataset()

        record = opendata.add_opendata_portal_record(
            **did,
            url=PORTAL_URL,
            record_id=_record_id(),
            session=db_write_session,
        )

        # An update cannot remove the only existing identifier.
        with pytest.raises(InputValidationError):
            opendata.update_opendata_portal_record(
                **did,
                record_uuid=record['id'],
                record_id=None,
                session=db_write_session,
            )

        # At least one field must be provided for an update.
        with pytest.raises(InputValidationError):
            opendata.update_opendata_portal_record(
                **did,
                record_uuid=record['id'],
                session=db_write_session,
            )

        # Malformed UUIDs must be rejected.
        with pytest.raises(InputValidationError):
            opendata.update_opendata_portal_record(
                **did,
                record_uuid='invalid-uuid',
                meta={},
                session=db_write_session,
            )

        with pytest.raises(InputValidationError):
            opendata.delete_opendata_portal_record(
                **did,
                record_uuid='invalid-uuid',
                session=db_write_session,
            )

        stored = opendata.get_opendata_portal_records(
            **did,
            session=db_write_session,
        )

        assert len(stored) == 1
        assert stored[0]['record_id'] == record['record_id']

    def test_updates_allowed_for_public_dataset(
            self, registered_opendata_dataset, db_write_session):
        did = registered_opendata_dataset()

        record = opendata.add_opendata_portal_record(
            **did,
            url=PORTAL_URL,
            record_id=_record_id(),
            session=db_write_session,
        )

        parent = db_write_session.execute(
            select(models.OpenDataDid).where(
                models.OpenDataDid.scope == did['scope'],
                models.OpenDataDid.name == did['name'],
            )
        ).scalar_one()

        # Set PUBLIC directly to isolate portal-record behavior from
        # the publication workflow and replication-rule configuration.
        parent.state = OpenDataDIDState.PUBLIC
        db_write_session.flush()

        try:
            updated = opendata.update_opendata_portal_record(
                **did,
                record_uuid=record['id'],
                meta={'published': True},
                session=db_write_session,
            )

            assert updated['id'] == record['id']
            assert updated['meta'] == {'published': True}

            # Creating additional records is also allowed for PUBLIC DIDs.
            second = opendata.add_opendata_portal_record(
                **did,
                url=OTHER_PORTAL_URL,
                record_id=_record_id(),
                session=db_write_session,
            )

            assert second['id'] != record['id']

            # Removing a publication record does not change the DID state.
            opendata.delete_opendata_portal_record(
                **did,
                record_uuid=second['id'],
                session=db_write_session,
            )

            remaining = opendata.get_opendata_portal_records(
                **did,
                session=db_write_session,
            )

            assert len(remaining) == 1
            assert remaining[0]['id'] == record['id']
            assert parent.state == OpenDataDIDState.PUBLIC

        finally:
            # Restore DRAFT so the temporary DID can be cleaned up.
            parent.state = OpenDataDIDState.DRAFT
            db_write_session.flush()
