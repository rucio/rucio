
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
"""Isolated tests for the legacy OpenData Alembic data migration.

Each test owns an in-memory SQLite database. No tests modify Rucio's shared
integration database, in particular none run DROP TABLE against it.
"""

import json
from datetime import datetime
from importlib.resources import files
from types import SimpleNamespace
from uuid import uuid4

import pytest
import sqlalchemy as sa
from alembic.operations import Operations
from alembic.runtime.migration import MigrationContext
from alembic.script import ScriptDirectory

REVISION = 'a8f3c9d124e5'
OLD_TABLES = {'dids_opendata_doi', 'dids_opendata_record', 'dids_opendata_meta'}
PORTAL = 'https://opendata.cern.ch'


@pytest.fixture(params=[None, 'rucio_test_schema'], ids=['default-schema', 'named-schema'])
def migration(request, monkeypatch):
    """Use a minimal copy of the pre-migration schema, never the Rucio DB."""
    engine = sa.create_engine('sqlite+pysqlite:///:memory:')
    conn = engine.connect()
    schema = request.param
    try:
        conn.exec_driver_sql('PRAGMA foreign_keys=ON')
        if schema:
            conn.exec_driver_sql(f"ATTACH DATABASE ':memory:' AS {schema}")

        md = sa.MetaData(schema=schema)
        dids = sa.Table('dids', md,
                        sa.Column('scope', sa.String(25), primary_key=True),
                        sa.Column('name', sa.String(250), primary_key=True),
                        sa.Column('did_type', sa.String(1), nullable=False))
        parent = sa.Table('dids_opendata', md,
                          sa.Column('scope', sa.String(25), primary_key=True),
                          sa.Column('name', sa.String(250), primary_key=True),
                          sa.ForeignKeyConstraint(['scope', 'name'], ['dids.scope', 'dids.name']))

        def legacy_table(name, value_column):
            return sa.Table(name, md,
                            sa.Column('scope', sa.String(25), primary_key=True),
                            sa.Column('name', sa.String(250), primary_key=True),
                            value_column,
                            sa.Column('created_at', sa.DateTime()),
                            sa.Column('updated_at', sa.DateTime()),
                            sa.ForeignKeyConstraint(['scope', 'name'],
                                                    ['dids_opendata.scope', 'dids_opendata.name']))

        doi = legacy_table('dids_opendata_doi', sa.Column('doi', sa.String(255), unique=True))
        rec = legacy_table('dids_opendata_record', sa.Column('record_id', sa.Integer(), unique=True))
        meta = legacy_table('dids_opendata_meta', sa.Column('meta', sa.String(), nullable=False))
        records = sa.Table('dids_opendata_records', md,
                           sa.Column('id', sa.CHAR(32), primary_key=True),
                           sa.Column('scope', sa.String(25), nullable=False),
                           sa.Column('name', sa.String(250), nullable=False),
                           sa.Column('url', sa.String(255), nullable=False),
                           sa.Column('doi', sa.String(255), unique=True),
                           sa.Column('record_id', sa.Integer()),
                           sa.Column('meta', sa.String()),
                           sa.Column('created_at', sa.DateTime()),
                           sa.Column('updated_at', sa.DateTime()),
                           sa.CheckConstraint('doi IS NOT NULL OR record_id IS NOT NULL'),
                           sa.UniqueConstraint('url', 'record_id'),
                           sa.ForeignKeyConstraint(['scope', 'name'],
                                                   ['dids_opendata.scope', 'dids_opendata.name']))
        md.create_all(conn)
        conn.commit()

        revision = ScriptDirectory(
            dir=str(files('rucio.db.sqla.migrate_repo'))
        ).get_revision(REVISION).module

        monkeypatch.setattr(revision, 'op', Operations(MigrationContext.configure(conn)))
        flags = {'opendata_force': 'false'}
        monkeypatch.setattr(revision, 'context', SimpleNamespace(
            is_offline_mode=lambda: False,
            get_x_argument=lambda as_dictionary: flags.copy(),
            get_context=lambda: SimpleNamespace(version_table_schema=schema),
        ))

        def register(name, kind='D'):
            conn.execute(dids.insert().values(scope='test', name=name, did_type=kind))
            conn.execute(parent.insert().values(scope='test', name=name))
            conn.commit()

        def legacy(table, name, **values):
            if 'meta' in values and not isinstance(values['meta'], str):
                values['meta'] = json.dumps(values['meta'])
            conn.execute(table.insert().values(scope='test', name=name, **values))
            conn.commit()

        def existing(name, **values):
            identifier = uuid4().hex
            conn.execute(records.insert().values(
                id=identifier, scope='test', name=name, url=PORTAL, **values,
            ))
            conn.commit()
            return identifier

        def rows():
            return conn.execute(sa.select(records)).mappings().all()

        def tables():
            return set(sa.inspect(conn).get_table_names(schema=schema))

        yield SimpleNamespace(conn=conn, revision=revision, flags=flags,
                              register=register, legacy=legacy, existing=existing,
                              doi=doi, rec=rec, meta=meta, records=records,
                              rows=rows, tables=tables)
    finally:
        conn.rollback()
        conn.close()
        engine.dispose()


def test_empty_database_upgrade_downgrade_upgrade(migration):
    m = migration
    m.revision.upgrade()
    assert m.rows() == []
    assert not OLD_TABLES.intersection(m.tables())
    m.revision.downgrade()
    assert OLD_TABLES <= m.tables()
    m.revision.upgrade()
    assert not OLD_TABLES.intersection(m.tables())


def test_migrate_doi_record_id_and_metadata(migration):
    m = migration
    for name in ('both', 'doi_only', 'record_only', 'no_publication'):
        m.register(name)
    m.legacy(m.doi, 'both', doi='10.1234/both')
    m.legacy(m.rec, 'both', record_id=100)
    m.legacy(m.meta, 'both', meta={'title': 'First', 'nested': [1, 2]})
    m.legacy(m.doi, 'doi_only', doi='10.1234/doi')
    m.legacy(m.rec, 'record_only', record_id=200)
    m.revision.upgrade()

    rows = {r['name']: r for r in m.rows()}
    assert set(rows) == {'both', 'doi_only', 'record_only'}
    assert rows['both']['doi'] == '10.1234/both'
    assert rows['both']['record_id'] == 100
    assert json.loads(rows['both']['meta']) == {'title': 'First', 'nested': [1, 2]}
    assert rows['doi_only']['record_id'] is None
    assert rows['record_only']['doi'] is None
    assert all(r['url'] == PORTAL for r in rows.values())
    assert not OLD_TABLES.intersection(m.tables())


def test_metadata_only_blocks_before_any_changes(migration):
    m = migration
    m.register('valid')
    m.register('metadata_only')
    m.legacy(m.doi, 'valid', doi='10.1234/valid')
    m.legacy(m.meta, 'metadata_only', meta={'draft': True})
    with pytest.raises(RuntimeError, match='would discard 1'):
        m.revision.upgrade()
    assert m.rows() == []
    assert OLD_TABLES <= m.tables()


def test_force_discards_only_unsupported_entries(migration, caplog):
    m = migration
    for name, kind in [('valid', 'D'), ('metadata_only', 'D'),
                       ('file', 'F'), ('container', 'C')]:
        m.register(name, kind)
    m.legacy(m.rec, 'valid', record_id=300)
    m.legacy(m.meta, 'metadata_only', meta={'draft': True})
    m.legacy(m.doi, 'file', doi='10.1234/file')
    m.legacy(m.meta, 'container', meta={'title': 'Container'})
    m.flags['opendata_force'] = 'true'
    m.revision.upgrade()
    assert [r['name'] for r in m.rows()] == ['valid']
    assert 'metadata_only' in caplog.text
    assert 'file' in caplog.text
    assert 'container' in caplog.text
    assert not OLD_TABLES.intersection(m.tables())


def test_existing_record_is_reused_and_metadata_is_added(migration):
    m = migration
    m.register('existing')
    m.legacy(m.doi, 'existing', doi='10.1234/existing')
    m.legacy(m.meta, 'existing', meta={'title': 'Preserved'})
    identifier = m.existing('existing', doi='10.1234/existing')
    m.revision.upgrade()
    assert len(m.rows()) == 1
    assert m.rows()[0]['id'] == identifier
    assert json.loads(m.rows()[0]['meta']) == {'title': 'Preserved'}


@pytest.mark.parametrize('kind,existing_values,legacy_values,error', [
    ('doi', {'doi': '10.1234/conflict'}, {'doi': '10.1234/conflict'}, 'conflicting existing portal record'),
    ('metadata', {'doi': '10.1234/conflict', 'meta': json.dumps({'title': 'new'})},
     {'doi': '10.1234/conflict', 'meta': {'title': 'old'}}, 'conflicting portal metadata'),
])
def test_force_cannot_ignore_existing_conflicts(migration, kind, existing_values, legacy_values, error):
    m = migration
    m.register('legacy')
    if kind == 'doi':
        m.register('different')
        m.existing('different', **existing_values)
    else:
        m.existing('legacy', **existing_values)
    m.legacy(m.doi, 'legacy', doi=legacy_values['doi'])
    if 'meta' in legacy_values:
        m.legacy(m.meta, 'legacy', meta=legacy_values['meta'])
    m.flags['opendata_force'] = 'true'
    with pytest.raises(RuntimeError, match=error):
        m.revision.upgrade()
    assert OLD_TABLES <= m.tables()
    assert len(m.rows()) == 1


@pytest.mark.parametrize('bad_doi,bad_record,bad_meta,error', [
    ('invalid-doi', None, None, 'invalid legacy DOI'),
    (None, -1, None, 'invalid legacy RecordID'),
    (None, 400, '{broken-json', 'invalid OpenData metadata'),
])
def test_force_cannot_ignore_invalid_data(migration, bad_doi, bad_record, bad_meta, error):
    m = migration
    m.register('invalid')
    if bad_doi is not None:
        m.legacy(m.doi, 'invalid', doi=bad_doi)
    if bad_record is not None:
        m.legacy(m.rec, 'invalid', record_id=bad_record)
    if bad_meta is not None:
        m.legacy(m.meta, 'invalid', meta=bad_meta)
    m.flags['opendata_force'] = 'true'
    with pytest.raises(RuntimeError, match=error):
        m.revision.upgrade()
    assert OLD_TABLES <= m.tables()
    assert m.rows() == []


def test_custom_portal_url_and_timestamps(migration):
    m = migration
    m.register('dated')
    m.legacy(m.doi, 'dated', doi='10.1234/dated',
             created_at=datetime(2020, 1, 1), updated_at=datetime(2022, 1, 1))
    m.legacy(m.rec, 'dated', record_id=500,
             created_at=datetime(2021, 1, 1), updated_at=datetime(2023, 1, 1))
    m.flags['opendata_portal_url'] = 'https://example.org/'
    m.revision.upgrade()
    row = m.rows()[0]
    assert row['url'] == 'https://example.org'
    assert row['created_at'] == datetime(2020, 1, 1)
    assert row['updated_at'] == datetime(2023, 1, 1)
    m.revision.downgrade()
    assert OLD_TABLES <= m.tables()


def test_downgrade_recreates_legacy_values(migration):
    m = migration
    m.register('roundtrip')
    m.legacy(m.doi, 'roundtrip', doi='10.1234/roundtrip')
    m.legacy(m.rec, 'roundtrip', record_id=600)
    m.legacy(m.meta, 'roundtrip', meta={'title': 'Roundtrip'})
    m.revision.upgrade()
    m.revision.downgrade()
    assert m.conn.execute(sa.select(m.doi.c.doi)).scalar_one() == '10.1234/roundtrip'
    assert m.conn.execute(sa.select(m.rec.c.record_id)).scalar_one() == 600
    assert json.loads(m.conn.execute(sa.select(m.meta.c.meta)).scalar_one()) == {'title': 'Roundtrip'}


@pytest.mark.parametrize('problem', ['multiple-per-did', 'duplicate-record-id', 'different-portal'])
def test_downgrade_refuses_unrepresentable_records(migration, problem):
    m = migration
    m.register('first')
    m.register('second')
    m.revision.upgrade()
    if problem == 'multiple-per-did':
        m.existing('first', doi='10.1234/one')
        m.existing('first', doi='10.1234/two')
    elif problem == 'duplicate-record-id':
        m.existing('first', record_id=700)
        m.conn.execute(m.records.insert().values(
            id=uuid4().hex, scope='test', name='second',
            url='https://other.example.org', record_id=700))
        m.conn.commit()
    else:
        m.conn.execute(m.records.insert().values(
            id=uuid4().hex, scope='test', name='first',
            url='https://other.example.org', doi='10.1234/other'))
        m.conn.commit()
    with pytest.raises(RuntimeError, match='Cannot downgrade'):
        m.revision.downgrade()
    assert not OLD_TABLES.intersection(m.tables())


def test_invalid_force_argument(migration):
    m = migration
    m.flags['opendata_force'] = 'yes-please'
    with pytest.raises(ValueError, match='opendata_force'):
        m.revision.upgrade()
    assert OLD_TABLES <= m.tables()


def test_metadata_with_single_identifier_is_preserved(migration):
    m = migration
    m.register('doi_only')
    m.register('record_only')
    m.legacy(m.doi, 'doi_only', doi='10.1234/only-doi')
    m.legacy(m.meta, 'doi_only', meta={'title': 'DOI-only'})
    m.legacy(m.rec, 'record_only', record_id=5099)
    m.legacy(m.meta, 'record_only', meta={'title': 'RecordID-only'})

    m.revision.upgrade()
    rows = {row['name']: row for row in m.rows()}

    assert len(rows) == 2
    assert rows['doi_only']['record_id'] is None
    assert json.loads(rows['doi_only']['meta']) == {'title': 'DOI-only'}
    assert rows['record_only']['doi'] is None
    assert json.loads(rows['record_only']['meta']) == {'title': 'RecordID-only'}
