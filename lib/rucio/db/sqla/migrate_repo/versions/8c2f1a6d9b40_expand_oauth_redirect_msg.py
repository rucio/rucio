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

"""Store large OAuth redirect messages."""

import sqlalchemy as sa
from alembic import context
from alembic.op import add_column, alter_column, drop_column, execute, get_bind

# Alembic revision identifiers
revision = '8c2f1a6d9b40'
down_revision = '1bd076539b6e'


def upgrade() -> None:
    """Allow CLI login requests to store large tokens."""
    dialect = context.get_context().dialect.name
    schema = context.get_context().version_table_schema or None
    if dialect == 'postgresql':
        alter_column('oauth_requests', 'redirect_msg', existing_type=sa.String(4000), type_=sa.Text(), existing_nullable=True, schema=schema)
    elif dialect == 'oracle':
        # Oracle cannot change a VARCHAR2 column directly to CLOB.
        table = sa.table('oauth_requests', sa.column('redirect_msg'), sa.column('redirect_msg_tmp'), schema=schema)
        add_column('oauth_requests', sa.Column('redirect_msg_tmp', sa.Text(), nullable=True), schema=schema)
        execute(table.update().values(redirect_msg_tmp=sa.func.to_clob(table.c.redirect_msg)))
        drop_column('oauth_requests', 'redirect_msg', schema=schema)
        alter_column('oauth_requests', 'redirect_msg_tmp', new_column_name='redirect_msg', schema=schema)


def downgrade() -> None:
    """Restore the old limit without silently truncating messages."""
    dialect = context.get_context().dialect.name
    schema = context.get_context().version_table_schema or None
    if dialect == 'postgresql':
        alter_column('oauth_requests', 'redirect_msg', existing_type=sa.Text(), type_=sa.String(4000), existing_nullable=True, schema=schema)
    elif dialect == 'oracle':
        table = sa.table('oauth_requests', sa.column('redirect_msg'), sa.column('redirect_msg_tmp'), schema=schema)
        table_name = get_bind().dialect.identifier_preparer.format_table(table)
        # Check before Oracle's implicitly committed DDL adds the replacement column.
        execute(sa.text(f"""
            DECLARE
                oversized NUMBER;
            BEGIN
                SELECT COUNT(*) INTO oversized FROM {table_name}
                WHERE LENGTH(redirect_msg) > 4000;
                IF oversized > 0 THEN
                    RAISE_APPLICATION_ERROR(-20000, 'Cannot downgrade: OAuth redirect messages exceed 4000 characters');
                END IF;
            END;
        """))
        add_column('oauth_requests', sa.Column('redirect_msg_tmp', sa.String(4000), nullable=True), schema=schema)
        execute(table.update().values(redirect_msg_tmp=sa.func.to_char(table.c.redirect_msg)))
        drop_column('oauth_requests', 'redirect_msg', schema=schema)
        alter_column('oauth_requests', 'redirect_msg_tmp', new_column_name='redirect_msg', schema=schema)
