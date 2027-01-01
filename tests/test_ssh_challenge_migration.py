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
"""Migration coverage for dedicated SSH challenge storage."""

import importlib
import sqlite3
from io import StringIO
from pathlib import Path

import pytest
import sqlalchemy as sa
from alembic.migration import MigrationContext
from alembic.operations import Operations
from sqlalchemy.schema import CreateSchema

from rucio.common import schema as common_schema
from rucio.common.utils import generate_uuid
from rucio.db.sqla import models
from rucio.db.sqla.session import get_engine

MIGRATION = 'rucio.db.sqla.migrate_repo.versions.6f8a2c4e9b31_separate_ssh_challenge_tokens'


@pytest.mark.noparallel(reason='uses the global Alembic operation proxy')
@pytest.mark.parametrize('qualified_schema', [False, True])
@pytest.mark.parametrize('account_length', [25, 64])
def test_ssh_challenge_migration_preserves_tokens(monkeypatch, qualified_schema, account_length):
    engine = get_engine()
    if engine.dialect.name != 'postgresql':
        pytest.skip('Isolates upgrade and downgrade in a transactional PostgreSQL schema')
    schema = 'test-ssh-' + generate_uuid()
    migration = importlib.import_module(MIGRATION)
    with engine.connect() as connection:
        transaction = connection.begin()
        try:
            connection.execute(CreateSchema(schema))
            quoted_schema = connection.dialect.identifier_preparer.quote(schema)
            connection.exec_driver_sql(f'SET LOCAL search_path TO {quoted_schema}')
            metadata = sa.MetaData(schema=schema)
            accounts = sa.Table('accounts', metadata, sa.Column('account', sa.String(account_length), primary_key=True))
            tokens = sa.Table('tokens', metadata, sa.Column('token', sa.String(3072), primary_key=True))
            metadata.create_all(connection)
            account = 'a' * account_length
            connection.execute(accounts.insert().values(account=account))
            connection.execute(tokens.insert(), [{'token': 'existing-bearer'}, {'token': 'challenge-existing'}])
            migration_context = MigrationContext.configure(
                connection, opts={'version_table_schema': schema if qualified_schema else None},
            )
            monkeypatch.setattr(migration.context, 'get_context', lambda: migration_context)
            with Operations.context(migration_context):
                migration.upgrade()
                inspector = sa.inspect(connection)
                actual = {column['name']: column for column in inspector.get_columns('ssh_challenge_tokens', schema=schema)}
                assert set(actual) == set(models.SSHChallengeToken.__table__.columns.keys())
                assert actual['challenge']['type'].length == 64
                assert actual['account']['type'].length == account_length
                assert not actual['account']['nullable']
                assert not actual['expired_at']['nullable']
                foreign_key = inspector.get_foreign_keys('ssh_challenge_tokens', schema=schema)[0]
                assert foreign_key['referred_schema'] == schema
                assert foreign_key['referred_table'] == 'accounts'
                assert inspector.get_indexes('ssh_challenge_tokens', schema=schema)[0]['column_names'] == ['account', 'expired_at']
                challenges = sa.Table('ssh_challenge_tokens', sa.MetaData(), schema=schema, autoload_with=connection)
                now = connection.execute(sa.select(sa.func.current_timestamp())).scalar_one()
                connection.execute(challenges.insert().values(
                    challenge='temporary', account=account, expired_at=now, created_at=now, updated_at=now,
                ))
                migration.downgrade()
                assert not sa.inspect(connection).has_table('ssh_challenge_tokens', schema=schema)
                assert set(connection.execute(sa.select(tokens.c.token)).scalars()) == {'existing-bearer', 'challenge-existing'}
                migration.upgrade()
                assert connection.execute(sa.select(sa.func.count()).select_from(challenges)).scalar_one() == 0
        finally:
            transaction.rollback()


@pytest.mark.noparallel(reason='uses the global Alembic operation proxy')
@pytest.mark.parametrize('dialect', ['postgresql', 'mysql', 'oracle'])
@pytest.mark.parametrize('schema', [None, 'custom-schema'])
@pytest.mark.parametrize('account_length', [25, 64])
def test_ssh_challenge_migration_sql(dialect, schema, account_length, monkeypatch):
    output = StringIO()
    migration_context = MigrationContext.configure(
        dialect_name=dialect,
        opts={'as_sql': True, 'output_buffer': output, 'version_table_schema': schema},
    )
    migration = importlib.import_module(MIGRATION)
    original_schema_value = common_schema.get_schema_value
    monkeypatch.setattr(common_schema, 'get_schema_value',
                        lambda key: account_length if key == 'ACCOUNT_LENGTH' else original_schema_value(key))
    monkeypatch.setattr(migration.context, 'get_context', lambda: migration_context)
    with Operations.context(migration_context):
        migration.upgrade()
        migration.downgrade()
    sql = output.getvalue()
    assert 'CREATE TABLE ' in sql
    account_type = sa.String(account_length).compile(dialect=migration_context.dialect)
    assert f'account {account_type} NOT NULL' in sql
    assert 'ssh_challenge_tokens' in sql
    assert 'FOREIGN KEY(account) REFERENCES ' in sql
    assert 'SSH_CHALLENGE_ACCOUNT_EXP_IDX' in sql
    assert 'DROP TABLE ' in sql
    assert 'DELETE FROM' not in sql
    assert 'UPDATE ' not in sql
    if schema:
        quote = '`' if dialect == 'mysql' else '"'
        assert f'{quote}{schema}{quote}.accounts' in sql
        assert f'{quote}{schema}{quote}.ssh_challenge_tokens' in sql


def test_oracle_fresh_ssh_challenge_requires_account():
    # The table's portable DDL can enforce this constraint without an Oracle service.
    sql = (Path(__file__).resolve().parents[1] / 'etc/sql/oracle/schema.sql').read_text()
    table_sql = 'CREATE TABLE SSH_CHALLENGE_TOKENS (' + sql.split(
        'CREATE TABLE SSH_CHALLENGE_TOKENS (', 1)[1].split(');', 1)[0] + ')'
    connection = sqlite3.connect(':memory:')
    try:
        connection.execute('PRAGMA foreign_keys = ON')
        connection.execute('CREATE TABLE ACCOUNTS (ACCOUNT VARCHAR2(25) PRIMARY KEY)')
        connection.execute(table_sql)
        with pytest.raises(sqlite3.IntegrityError, match='NOT NULL'):
            connection.execute(
                'INSERT INTO SSH_CHALLENGE_TOKENS (CHALLENGE, ACCOUNT, EXPIRED_AT, CREATED_AT, UPDATED_AT) '
                'VALUES (?, ?, ?, ?, ?)',
                ('challenge', None, '2030-01-01', '2030-01-01', '2030-01-01'),
            )
    finally:
        connection.close()
