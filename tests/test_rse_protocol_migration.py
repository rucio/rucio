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
"""Regression tests for disabling protocols after database upgrades."""

import importlib
from io import StringIO
from types import SimpleNamespace

import pytest
import sqlalchemy as sa
from alembic.migration import MigrationContext
from alembic.operations import Operations
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session
from sqlalchemy.schema import CreateSchema

from rucio.common.utils import generate_uuid
from rucio.core.rse import add_protocol, update_protocols
from rucio.db.sqla import models
from rucio.db.sqla.session import get_engine

MIGRATION = 'rucio.db.sqla.migrate_repo.versions.9e2a4c6f8b10_allow_null_protocol_priorities'
PRIORITY_COLUMNS = (
    'read_lan', 'write_lan', 'delete_lan',
    'read_wan', 'write_wan', 'delete_wan',
    'third_party_copy_read', 'third_party_copy_write',
)


@pytest.mark.noparallel(reason='uses the global Alembic operation proxy')
@pytest.mark.parametrize('state', ['legacy', 'fresh', 'mixed'])
@pytest.mark.parametrize('qualified_schema', [False, True])
def test_protocol_priorities_nullable_after_upgrade(state, qualified_schema, rse_factory, monkeypatch):
    engine = get_engine()
    if engine.dialect.name != 'postgresql':
        pytest.skip('Legacy PostgreSQL constraints are reproduced in an isolated schema')

    _, rse_id = rse_factory.make_mock_rse()
    schema = f'test-protocol-{generate_uuid()}'
    priorities = dict(zip(PRIORITY_COLUMNS, range(len(PRIORITY_COLUMNS))))
    columns = []
    for column in models.RSEProtocol.__table__.columns:
        nullable = column.nullable
        if column.name in PRIORITY_COLUMNS:
            nullable = state == 'fresh' or (state == 'mixed' and PRIORITY_COLUMNS.index(column.name) % 2 == 0)
        columns.append(sa.Column(column.name, column.type, primary_key=column.primary_key, nullable=nullable))
    table = sa.Table('rse_protocols', sa.MetaData(), *columns, schema=schema)

    with engine.connect() as connection:
        transaction = connection.begin()
        try:
            connection.execute(CreateSchema(schema))
            quoted_schema = connection.dialect.identifier_preparer.quote(schema)
            connection.exec_driver_sql(f'SET LOCAL search_path TO {quoted_schema}, public')
            table.create(connection)
            # Isolate protocol writes even when the deployment configures a named schema.
            connection = connection.execution_options(
                schema_translate_map={models.RSEProtocol.__table__.schema: schema},
            )
            with Session(bind=connection, binds={models.RSE: engine.execution_options()}) as session:
                add_protocol(rse_id, {
                    'scheme': 'davs', 'hostname': 'storage.example.org', 'port': 443,
                    'impl': 'rucio.rse.protocols.gfal.Default', **priorities,
                }, session=session)

                if state != 'fresh':
                    # This is the operation rejected by an affected database.
                    with pytest.raises(IntegrityError):
                        with session.begin_nested():
                            update_protocols(rse_id, 'davs', {'write_lan': None},
                                             'storage.example.org', 443, session=session)

                migration = importlib.import_module(MIGRATION)
                migration_context = MigrationContext.configure(
                    connection, opts={'version_table_schema': schema if qualified_schema else None},
                )
                monkeypatch.setattr(migration.context, 'get_context', lambda: migration_context)
                with Operations.context(migration_context):
                    migration.upgrade()

                actual_columns = {column['name']: column for column in sa.inspect(connection).get_columns('rse_protocols', schema=schema)}
                assert all(actual_columns[name]['nullable'] for name in PRIORITY_COLUMNS)
                stored = connection.execute(sa.select(*(table.c[name] for name in PRIORITY_COLUMNS))).one()._mapping
                assert dict(stored) == priorities
                assert not actual_columns['impl']['nullable']

                for name in PRIORITY_COLUMNS:
                    update_protocols(rse_id, 'davs', {name: None}, 'storage.example.org', 443, session=session)
                stored = connection.execute(sa.select(*(table.c[name] for name in PRIORITY_COLUMNS))).one()
                assert all(value is None for value in stored)

                # Reapplying the repair and downgrading must preserve disabled operations.
                with Operations.context(migration_context):
                    migration.upgrade()
                    migration.downgrade()
                stored = connection.execute(sa.select(*(table.c[name] for name in PRIORITY_COLUMNS))).one()
                assert all(value is None for value in stored)
        finally:
            transaction.rollback()


@pytest.mark.noparallel(reason='uses the global Alembic operation proxy')
@pytest.mark.parametrize('dialect', ['postgresql', 'mysql', 'oracle'])
@pytest.mark.parametrize('schema', [None, 'custom-schema'])
def test_protocol_priority_migration_sql(dialect, schema, monkeypatch):
    migration = importlib.import_module(MIGRATION)
    output = StringIO()
    migration_context = MigrationContext.configure(
        dialect_name=dialect,
        opts={'as_sql': True, 'output_buffer': output, 'version_table_schema': schema},
    )
    monkeypatch.setattr(migration.context, 'get_context', lambda: migration_context)
    with Operations.context(migration_context):
        migration.upgrade()
    sql = output.getvalue()
    assert sql.count('ALTER TABLE') == len(PRIORITY_COLUMNS)
    for name in PRIORITY_COLUMNS:
        assert name in sql
    if schema:
        quoted = migration_context.dialect.identifier_preparer.quote(schema)
        assert f'{quoted}.' in sql
    if dialect == 'postgresql':
        assert sql.count('DROP NOT NULL') == len(PRIORITY_COLUMNS)
    elif dialect == 'mysql':
        assert sql.count('INTEGER NULL') == len(PRIORITY_COLUMNS)
    else:
        assert sql.count('SQLCODE != -1451') == len(PRIORITY_COLUMNS)
    assert 'UPDATE ' not in sql

    output.seek(0)
    output.truncate(0)
    with Operations.context(migration_context):
        migration.downgrade()
    assert output.getvalue() == ''


@pytest.mark.noparallel(reason='uses the global Alembic operation proxy')
def test_mysql_protocol_priority_migration_preserves_column_metadata(monkeypatch):
    migration = importlib.import_module(MIGRATION)
    statements = []

    def capture(statement, *args, **kwargs):
        statements.append(str(statement.compile(dialect=connection.dialect)))

    connection = sa.create_mock_engine('mysql+pymysql://', capture)
    migration_context = MigrationContext.configure(connection)
    columns = [
        {'name': name, 'nullable': False, 'type': sa.Integer(),
         'default': '7', 'comment': 'operator priority'}
        for name in PRIORITY_COLUMNS
    ]
    inspector = SimpleNamespace(get_columns=lambda *args, **kwargs: columns)
    monkeypatch.setattr(migration.sa, 'inspect', lambda bind: inspector)
    monkeypatch.setattr(migration.context, 'get_context', lambda: migration_context)
    with Operations.context(migration_context):
        migration.upgrade()

    assert len(statements) == len(PRIORITY_COLUMNS)
    for statement in statements:
        assert 'INTEGER NULL DEFAULT 7' in statement
        assert "COMMENT 'operator priority'" in statement
