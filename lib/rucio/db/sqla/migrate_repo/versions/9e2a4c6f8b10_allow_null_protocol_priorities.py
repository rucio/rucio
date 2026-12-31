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
"""Allow disabled protocol operations in databases upgraded from older releases."""

import sqlalchemy as sa
from alembic import context, op

revision = '9e2a4c6f8b10'
down_revision = '1bd076539b6e'

PRIORITY_COLUMNS = (
    'read_lan', 'write_lan', 'delete_lan',
    'read_wan', 'write_wan', 'delete_wan',
    'third_party_copy_read', 'third_party_copy_write',
)


def upgrade() -> None:
    """Remove legacy NOT NULL constraints without changing priorities."""
    migration_context = context.get_context()
    if migration_context.dialect.name not in ('oracle', 'mysql', 'postgresql'):
        return

    schema = migration_context.version_table_schema or None
    columns = PRIORITY_COLUMNS
    existing_columns = {}
    if not migration_context.as_sql:
        existing = sa.inspect(op.get_bind()).get_columns('rse_protocols', schema=schema)
        existing_columns = {column['name']: column for column in existing}
        columns = tuple(name for name in PRIORITY_COLUMNS if not existing_columns[name]['nullable'])

    for name in columns:
        if migration_context.as_sql and migration_context.dialect.name == 'oracle':
            # Oracle rejects making an already nullable column nullable again.
            table = sa.Table('rse_protocols', sa.MetaData(), schema=schema)
            preparer = migration_context.dialect.identifier_preparer
            statement = f'ALTER TABLE {preparer.format_table(table)} MODIFY ({preparer.quote(name)} NULL)'
            statement = statement.replace("'", "''")
            op.execute(
                f"BEGIN EXECUTE IMMEDIATE '{statement}'; "
                "EXCEPTION WHEN OTHERS THEN IF SQLCODE != -1451 THEN RAISE; END IF; END;"
            )
        else:
            column = existing_columns.get(name, {})
            default = column.get('default')
            op.alter_column(
                'rse_protocols', name, nullable=True, schema=schema,
                existing_type=column.get('type', sa.Integer()),
                existing_server_default=sa.text(default) if default is not None else None,
                existing_comment=column.get('comment'),
            )


def downgrade() -> None:
    """Keep nullable priorities, which were already required before this repair."""
    pass
