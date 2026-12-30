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
"""Regression coverage for retiring DID-follow notifications."""

import importlib
import io

import pytest
from alembic.migration import MigrationContext
from alembic.operations import Operations
from flask import Flask
from werkzeug.exceptions import MethodNotAllowed, NotFound

from rucio.db.sqla import models
from rucio.web.rest.flaskapi.v1.dids import blueprint


@pytest.mark.parametrize('method', ['GET', 'POST', 'DELETE'])
def test_follow_route_is_retired(method):
    """Former follow URLs no longer dispatch to the notification API."""
    app = Flask(__name__)
    app.register_blueprint(blueprint())
    adapter = app.url_map.bind('localhost')
    try:
        endpoint, _ = adapter.match('/dids/mock/dataset/follow', method=method)
    except (NotFound, MethodNotAllowed):
        return
    assert endpoint != 'dids.follow'
    # GET/POST can still address a regular DID whose name ends with /follow.
    assert endpoint == 'dids.dids'


@pytest.mark.parametrize('table', ['dids_followed', 'dids_followed_events'])
def test_new_schema_excludes_follow_notifications(table):
    """New databases contain no retired subscription or report-event tables."""
    assert table not in {table.name for table in models.BASE.metadata.tables.values()}


@pytest.mark.parametrize('dialect', ['oracle', 'mysql', 'postgresql'])
@pytest.mark.parametrize('schema', [None, 'rucio_test'])
def test_follow_migration_sql(dialect, schema, monkeypatch):
    """The migration removes both tables and can recreate their empty schema."""
    migration = importlib.import_module(
        'rucio.db.sqla.migrate_repo.versions.a7b9c3d5e801_remove_follower_tables'
    )
    output = io.StringIO()
    context = MigrationContext.configure(dialect_name=dialect, opts={
        'as_sql': True, 'output_buffer': output, 'version_table_schema': schema,
    })
    monkeypatch.setattr('alembic.context.get_context', lambda: context)
    with Operations.context(context):
        migration.upgrade()
    sql = output.getvalue().lower()
    prefix = f'{schema}.' if schema else ''
    if dialect == 'postgresql':
        assert f"'{prefix}dids_followed_events'" in sql
        assert f"'{prefix}dids_followed'" in sql
        assert '__[postcompile' not in sql
    else:
        assert f'drop table {prefix}dids_followed_events' in sql
        assert f'drop table {prefix}dids_followed' in sql
    assert 'drop table accounts' not in sql
    assert 'drop table dids;' not in sql

    output.seek(0)
    output.truncate()
    with Operations.context(context):
        migration.downgrade()
    sql = output.getvalue().lower()
    assert f'create table {prefix}dids_followed ' in sql
    assert f'create table {prefix}dids_followed_events ' in sql
    assert f'references {prefix}accounts (account)' in sql
    assert f'references {prefix}dids (scope, name)' in sql
    assert 'dids_followed_events_acc_idx' in sql
    assert 'insert into' not in sql


@pytest.mark.noparallel(reason='uses fixed PostgreSQL enum names in the public schema')
@pytest.mark.parametrize('enum_layout', ['same_schema', 'public', 'shared_same_schema', 'shared_public'])
@pytest.mark.parametrize('execution', ['online', 'offline'])
def test_follow_migration_postgresql(monkeypatch, enum_layout, execution):
    """Upgrade real legacy tables, preserve other data and round-trip the schema."""
    from sqlalchemy import Column, MetaData, String, Table, inspect, text
    from sqlalchemy.schema import CreateSchema

    from rucio.common.utils import generate_uuid
    from rucio.db.sqla.session import get_engine

    engine = get_engine()
    if engine.dialect.name != 'postgresql':
        pytest.skip('PostgreSQL transactional DDL test')
    legacy = importlib.import_module(
        'rucio.db.sqla.migrate_repo.versions.7541902bf173_add_didsfollowed_and_followevents_table'
    )
    migration = importlib.import_module(
        'rucio.db.sqla.migrate_repo.versions.a7b9c3d5e801_remove_follower_tables'
    )
    schema = f'Follow Removal {generate_uuid()}'
    with engine.connect() as connection:
        transaction = connection.begin()
        try:
            connection.execute(CreateSchema(schema))
            connection.execute(text(f'SET LOCAL search_path TO "{schema}"'))
            metadata = MetaData()
            accounts = Table('accounts', metadata, Column('account', String(25), primary_key=True))
            dids = Table('dids', metadata, Column('scope', String(25), primary_key=True), Column('name', String(255), primary_key=True))
            messages = Table('messages', metadata, Column('payload', String(255)))
            metadata.create_all(connection)
            connection.execute(accounts.insert(), {'account': 'root'})
            connection.execute(dids.insert(), {'scope': 'mock', 'name': 'dataset'})
            connection.execute(messages.insert(), {'payload': 'unrelated email'})
            context = MigrationContext.configure(connection, opts={'version_table_schema': schema})
            monkeypatch.setattr('alembic.context.get_context', lambda: context)
            with Operations.context(context):
                legacy.upgrade()
            enum_schema = schema
            if enum_layout.endswith('public'):
                # Old ORM-created tables could use types in the default schema.
                for name in ['DIDS_FOLLOWED_TYPE_CHK', 'DIDS_FOLLOWED_EVENTS_TYPE_CHK']:
                    connection.execute(text(f'ALTER TYPE "{schema}"."{name}" SET SCHEMA public'))
                enum_schema = 'public'
            shared = enum_layout.startswith('shared_')
            expected_tables = {'accounts', 'dids', 'messages'}
            if shared:
                connection.execute(text(
                    f'CREATE TABLE other_feature (did_type "{enum_schema}"."DIDS_FOLLOWED_TYPE_CHK")'
                ))
                connection.execute(text("INSERT INTO other_feature VALUES ('D')"))
                expected_tables.add('other_feature')

            # Exercise search-path resolution too, not only explicitly qualified tables.
            migration_schema = None if enum_layout == 'same_schema' else schema

            def run_migration(step):
                if execution == 'online':
                    ctx = MigrationContext.configure(connection, opts={'version_table_schema': migration_schema})
                else:
                    output = io.StringIO()
                    ctx = MigrationContext.configure(dialect_name='postgresql', opts={
                        'as_sql': True, 'output_buffer': output, 'version_table_schema': migration_schema,
                    })
                monkeypatch.setattr('alembic.context.get_context', lambda: ctx)
                with Operations.context(ctx):
                    step()
                if execution == 'offline':
                    connection.exec_driver_sql(output.getvalue())

            for table in ['dids_followed', 'dids_followed_events']:
                connection.execute(text(
                    f"INSERT INTO {table} (scope, name, account, did_type, created_at, updated_at) "
                    "VALUES ('mock', 'dataset', 'root', 'D', CURRENT_TIMESTAMP, CURRENT_TIMESTAMP)"
                ))
            run_migration(migration.upgrade)
            assert set(inspect(connection).get_table_names(schema=schema)) == expected_tables
            assert connection.execute(dids.select()).one() == ('mock', 'dataset')
            assert connection.execute(accounts.select()).scalar_one() == 'root'
            assert connection.execute(messages.select()).scalar_one() == 'unrelated email'
            follower_types = {
                item['name'] for item in inspect(connection).get_enums(schema=enum_schema)
                if item['name'].startswith('DIDS_FOLLOWED')
            }
            assert follower_types == ({'DIDS_FOLLOWED_TYPE_CHK'} if shared else set())
            if shared:
                assert connection.execute(text('SELECT did_type FROM other_feature')).scalar_one() == 'D'

            run_migration(migration.downgrade)
            inspector = inspect(connection)
            for table in ['dids_followed', 'dids_followed_events']:
                assert connection.execute(text(f'SELECT count(*) FROM {table}')).scalar_one() == 0
                assert inspector.get_pk_constraint(table, schema=schema)['constrained_columns'] == ['scope', 'name', 'account']
                assert inspector.get_foreign_keys(table, schema=schema)
                assert inspector.get_check_constraints(table, schema=schema)
            assert inspector.get_indexes('dids_followed_events', schema=schema)[0]['column_names'] == ['account']
            run_migration(migration.upgrade)
            assert set(inspect(connection).get_table_names(schema=schema)) == expected_tables
        finally:
            transaction.rollback()


def test_dataset_deletion_after_follower_removal(did_factory, root_account):
    """Normal DID deletion no longer needs the retired follower tables."""
    from rucio.common.exception import DataIdentifierNotFound
    from rucio.core.did import delete_dids, get_did
    from rucio.db.sqla.constants import DIDType

    did = did_factory.make_dataset()
    delete_dids([{**did, 'did_type': DIDType.DATASET, 'purge_replicas': True}], account=root_account)
    with pytest.raises(DataIdentifierNotFound):
        get_did(**did)
