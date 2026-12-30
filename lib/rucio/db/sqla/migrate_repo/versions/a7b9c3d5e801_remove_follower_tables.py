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

"""Remove DID-follow subscriptions and pending notification events."""

import datetime
from typing import Optional

import sqlalchemy as sa
from alembic import context
from alembic.op import create_check_constraint, create_foreign_key, create_index, create_primary_key, create_table, drop_table, execute
from sqlalchemy.dialects import postgresql

from rucio.db.sqla.constants import DIDType

# Alembic revision identifiers
revision = 'a7b9c3d5e801'
down_revision = '1bd076539b6e'


def _drop_postgresql_follow_table(name: str, schema: Optional[str]) -> None:
    """Drop a follow table and its actual enum, unless another object uses it."""
    dialect = context.get_context().dialect
    table = dialect.identifier_preparer.format_table(sa.Table(name, sa.MetaData(), schema=schema))
    table_literal = str(sa.literal(table, type_=sa.String()).compile(dialect=dialect, compile_kwargs={'literal_binds': True}))
    # Keep the lookup in SQL so offline migration scripts inspect the target DB too.
    execute(sa.DDL("""
        DO $$
        DECLARE
            enum_type text;
        BEGIN
            SELECT quote_ident(ns.nspname) || '.' || quote_ident(typ.typname)
                INTO enum_type
            FROM pg_attribute AS attr
            JOIN pg_type AS typ ON typ.oid = attr.atttypid
            JOIN pg_namespace AS ns ON ns.oid = typ.typnamespace
            WHERE attr.attrelid = CAST(%(follower_table)s AS regclass)
              AND attr.attname = 'did_type'
              AND typ.typtype = 'e';

            EXECUTE 'DROP TABLE ' || %(follower_table)s;
            IF enum_type IS NOT NULL THEN
                BEGIN
                    EXECUTE 'DROP TYPE ' || enum_type;
                EXCEPTION WHEN dependent_objects_still_exist THEN
                    -- Retain types still used outside the retired tables.
                    NULL;
                END;
            END IF;
        END $$
    """, context={'follower_table': table_literal}))


def _did_type_enum(name: str, schema: Optional[str]) -> sa.Enum:
    """Recreate a DID enum, reusing PostgreSQL types retained during upgrade."""
    enum = sa.Enum(DIDType, name=name, schema=schema, create_constraint=True,
                   values_callable=lambda obj: [e.value for e in obj])
    dialect = context.get_context().dialect
    if dialect.name != 'postgresql':
        return enum

    pg_enum = postgresql.ENUM(*enum.enums, name=name, schema=schema, create_type=False)
    create_type = str(postgresql.CreateEnumType(pg_enum).compile(dialect=dialect))
    execute(sa.DDL("""
        DO $$
        BEGIN
            %(create_type)s;
        EXCEPTION WHEN duplicate_object THEN
            NULL;
        END $$
    """, context={'create_type': create_type}))
    return pg_enum


def upgrade() -> None:
    """Remove the retired notification data and tables."""
    dialect = context.get_context().dialect.name
    if dialect in ['oracle', 'mysql', 'postgresql']:
        schema = context.get_context().version_table_schema
        for table in ['dids_followed_events', 'dids_followed']:
            if dialect == 'postgresql':
                _drop_postgresql_follow_table(table, schema)
            else:
                drop_table(table, schema=schema)


def downgrade() -> None:
    """Recreate empty tables; deleted subscriptions and reports cannot be restored."""
    if context.get_context().dialect.name in ['oracle', 'mysql', 'postgresql']:
        schema = context.get_context().version_table_schema
        create_table('dids_followed',
                     sa.Column('scope', sa.String(25)),
                     sa.Column('name', sa.String(255)),
                     sa.Column('account', sa.String(25)),
                     sa.Column('did_type', _did_type_enum('DIDS_FOLLOWED_TYPE_CHK', schema)),
                     sa.Column('updated_at', sa.DateTime, default=datetime.datetime.utcnow, onupdate=datetime.datetime.utcnow),
                     sa.Column('created_at', sa.DateTime, default=datetime.datetime.utcnow), schema=schema)

        create_primary_key('DIDS_FOLLOWED_PK', 'dids_followed', ['scope', 'name', 'account'], schema=schema)
        create_check_constraint('DIDS_FOLLOWED_SCOPE_NN', 'dids_followed', 'scope is not null', schema=schema)
        create_check_constraint('DIDS_FOLLOWED_NAME_NN', 'dids_followed', 'name is not null', schema=schema)
        create_check_constraint('DIDS_FOLLOWED_ACCOUNT_NN', 'dids_followed', 'account is not null', schema=schema)
        create_check_constraint('DIDS_FOLLOWED_DID_TYPE_NN', 'dids_followed', 'did_type is not null', schema=schema)
        create_check_constraint('DIDS_FOLLOWED_CREATED_NN', 'dids_followed', 'created_at is not null', schema=schema)
        create_check_constraint('DIDS_FOLLOWED_UPDATED_NN', 'dids_followed', 'updated_at is not null', schema=schema)
        create_foreign_key('DIDS_FOLLOWED_ACCOUNT_FK', 'dids_followed', 'accounts',
                           ['account'], ['account'], source_schema=schema, referent_schema=schema)
        create_foreign_key('DIDS_FOLLOWED_SCOPE_NAME_FK', 'dids_followed', 'dids',
                           ['scope', 'name'], ['scope', 'name'], source_schema=schema, referent_schema=schema)

        create_table('dids_followed_events',
                     sa.Column('scope', sa.String(25)),
                     sa.Column('name', sa.String(255)),
                     sa.Column('account', sa.String(25)),
                     sa.Column('did_type', _did_type_enum('DIDS_FOLLOWED_EVENTS_TYPE_CHK', schema)),
                     sa.Column('event_type', sa.String(1024)),
                     sa.Column('payload', sa.Text),
                     sa.Column('updated_at', sa.DateTime, default=datetime.datetime.utcnow, onupdate=datetime.datetime.utcnow),
                     sa.Column('created_at', sa.DateTime, default=datetime.datetime.utcnow), schema=schema)

        create_primary_key('DIDS_FOLLOWED_EVENTS_PK', 'dids_followed_events', ['scope', 'name', 'account'], schema=schema)
        create_check_constraint('DIDS_FOLLOWED_EVENTS_SCOPE_NN', 'dids_followed_events', 'scope is not null', schema=schema)
        create_check_constraint('DIDS_FOLLOWED_EVENTS_NAME_NN', 'dids_followed_events', 'name is not null', schema=schema)
        create_check_constraint('DIDS_FOLLOWED_EVENTS_ACC_NN', 'dids_followed_events', 'account is not null', schema=schema)
        create_check_constraint('DIDS_FOLLOWED_EVENTS_TYPE_NN', 'dids_followed_events', 'did_type is not null', schema=schema)
        create_check_constraint('DIDS_FOLLOWED_EVENTS_CRE_NN', 'dids_followed_events', 'created_at is not null', schema=schema)
        create_check_constraint('DIDS_FOLLOWED_EVENTS_UPD_NN', 'dids_followed_events', 'updated_at is not null', schema=schema)
        create_foreign_key('DIDS_FOLLOWED_EVENTS_ACC_FK', 'dids_followed_events', 'accounts',
                           ['account'], ['account'], source_schema=schema, referent_schema=schema)
        create_index('DIDS_FOLLOWED_EVENTS_ACC_IDX', 'dids_followed_events', ['account'], schema=schema)
