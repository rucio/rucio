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
from sqlalchemy.exc import IntegrityError

from rucio.core import opendata
from rucio.db.sqla import models
from rucio.db.sqla.session import get_session
from rucio.db.sqla.types import GUID, JSON

PORTAL_URL = 'https://opendata.cern.ch'
OTHER_PORTAL_URL = 'https://zenodo.org'


def _record_id():
    """Generate a positive value within PostgreSQL's INTEGER range."""
    return 1_000_000_000 + uuid4().int % 1_000_000_000


@pytest.fixture
def registered_opendata_dataset(did_factory, db_write_session):
    """Create OpenData datasets and clean up their portal records before DID teardown."""
    datasets = []

    def create_dataset():
        did = did_factory.make_dataset(session=db_write_session)
        opendata.add_opendata_did(**did, session=db_write_session)
        db_write_session.commit()
        datasets.append(did)
        return did

    yield create_dataset

    # Avoid leaving records behind, including when a test fails midway.
    db_write_session.rollback()
    for did in datasets:
        db_write_session.execute(
            delete(models.OpenDataPortalRecord).where(
                models.OpenDataPortalRecord.scope == did['scope'],
                models.OpenDataPortalRecord.name == did['name'],
            )
        )
    db_write_session.commit()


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
        constraint for constraint in table.constraints
        if isinstance(constraint, ForeignKeyConstraint)
    ]
    assert len(foreign_keys) == 1
    fk = foreign_keys[0]
    assert tuple(column.name for column in fk.columns) == ('scope', 'name')
    assert tuple(element.target_fullname for element in fk.elements) == (
        'dids_opendata.scope', 'dids_opendata.name'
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

    def test_multiple_records_for_same_dataset(
            self, registered_opendata_dataset, doi_factory, db_write_session):
        did = registered_opendata_dataset()
        records = [
            models.OpenDataPortalRecord(
                **did, url=PORTAL_URL, doi=doi_factory(),
                record_id=_record_id(), meta={'title': 'First record'},
            ),
            models.OpenDataPortalRecord(
                **did, url=PORTAL_URL, doi=doi_factory(),
                record_id=_record_id(), meta={'title': 'Second record'},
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
            'First record', 'Second record'
        }
        assert all(r.id is not None for r in stored)

    def test_duplicate_doi_rejected(
            self, registered_opendata_dataset, doi_factory, db_write_session):
        did_a = registered_opendata_dataset()
        did_b = registered_opendata_dataset()
        doi = doi_factory()

        db_write_session.add(
            models.OpenDataPortalRecord(
                **did_a, url=PORTAL_URL, doi=doi
            )
        )
        db_write_session.flush()

        with pytest.raises(IntegrityError):
            with db_write_session.begin_nested():
                db_write_session.add(
                    models.OpenDataPortalRecord(
                        **did_b, url=OTHER_PORTAL_URL, doi=doi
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
                **did_a, url=PORTAL_URL, record_id=record_id
            )
        )
        db_write_session.flush()

        with pytest.raises(IntegrityError):
            with db_write_session.begin_nested():
                db_write_session.add(
                    models.OpenDataPortalRecord(
                        **did_b, url=PORTAL_URL, record_id=record_id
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
                **did_a, url=PORTAL_URL, record_id=record_id
            ),
            models.OpenDataPortalRecord(
                **did_b, url=OTHER_PORTAL_URL, record_id=record_id
            ),
        ])
        db_write_session.flush()

    def test_doi_or_record_id_alone_allowed(
            self, registered_opendata_dataset, doi_factory, db_write_session):
        did = registered_opendata_dataset()

        db_write_session.add_all([
            models.OpenDataPortalRecord(
                **did, url=PORTAL_URL, doi=doi_factory()
            ),
            models.OpenDataPortalRecord(
                **did, url=PORTAL_URL, record_id=_record_id()
            ),
        ])
        db_write_session.flush()

    def test_missing_identifiers_rejected(
            self, registered_opendata_dataset, db_write_session):
        did = registered_opendata_dataset()

        with pytest.raises(IntegrityError):
            with db_write_session.begin_nested():
                db_write_session.add(
                    models.OpenDataPortalRecord(
                        **did, url=PORTAL_URL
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
                **did, url=PORTAL_URL, doi=doi_factory()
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

        opendata.delete_opendata_did(**did, session=db_write_session)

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
