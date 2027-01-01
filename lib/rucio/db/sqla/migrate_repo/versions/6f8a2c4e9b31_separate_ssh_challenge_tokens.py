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
"""Separate SSH challenges from authentication tokens."""

import sqlalchemy as sa
from alembic import context, op

from rucio.common import schema as common_schema
from rucio.db.sqla.types import InternalAccountString

revision = '6f8a2c4e9b31'
down_revision = '1bd076539b6e'


def upgrade() -> None:
    """Create dedicated storage without modifying existing authentication tokens."""
    migration_context = context.get_context()
    if migration_context.dialect.name not in ('oracle', 'mysql', 'postgresql'):
        return
    schema = migration_context.version_table_schema or None
    if migration_context.as_sql:
        # Offline generation cannot inspect the deployed account column.
        account_type = InternalAccountString(common_schema.get_schema_value('ACCOUNT_LENGTH'))
    else:
        columns = sa.inspect(op.get_bind()).get_columns('accounts', schema=schema)
        account_type = next(column['type'] for column in columns if column['name'] == 'account')
    op.create_table(
        'ssh_challenge_tokens',
        sa.Column('challenge', sa.String(64)),
        sa.Column('account', account_type, nullable=False),
        sa.Column('expired_at', sa.DateTime(), nullable=False),
        sa.Column('ip', sa.String(39)),
        sa.Column('created_at', sa.DateTime()),
        sa.Column('updated_at', sa.DateTime()),
        sa.PrimaryKeyConstraint('challenge', name='SSH_CHALLENGE_PK'),
        sa.CheckConstraint('expired_at IS NOT NULL', name='SSH_CHALLENGE_EXPIRED_AT_NN'),
        sa.CheckConstraint('created_at IS NOT NULL', name='SSH_CHALLENGE_CREATED_NN'),
        sa.CheckConstraint('updated_at IS NOT NULL', name='SSH_CHALLENGE_UPDATED_NN'),
        schema=schema,
        mysql_engine='InnoDB',
    )
    op.create_foreign_key('SSH_CHALLENGE_ACCOUNT_FK', 'ssh_challenge_tokens', 'accounts',
                          ['account'], ['account'], source_schema=schema, referent_schema=schema)
    op.create_index('SSH_CHALLENGE_ACCOUNT_EXP_IDX', 'ssh_challenge_tokens', ['account', 'expired_at'], schema=schema)


def downgrade() -> None:
    """Drop temporary challenges; existing authentication tokens are unchanged."""
    if context.get_context().dialect.name in ('oracle', 'mysql', 'postgresql'):
        schema = context.get_context().version_table_schema or None
        op.drop_table('ssh_challenge_tokens', schema=schema)
