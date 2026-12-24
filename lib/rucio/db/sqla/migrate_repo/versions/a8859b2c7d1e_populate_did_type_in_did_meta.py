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

"""Populate DID types in JSON metadata rows."""  # noqa: D400, D415

from alembic import context
from alembic.op import execute

# Alembic revision identifiers
revision = 'a8859b2c7d1e'
down_revision = '1bd076539b6e'


def upgrade():
    """Upgrade the database to this revision."""
    dialect = context.get_context().dialect.name
    if dialect in ['oracle', 'mysql', 'postgresql']:
        schema = context.get_context().version_table_schema
        schema = f'{schema}.' if schema else ''
        if dialect == 'postgresql':
            did_type = 'dids.did_type::text::"DID_META_DID_TYPE_CHK"'
        else:
            did_type = 'dids.did_type'
        execute(
            f'UPDATE {schema}did_meta '
            f'SET did_type = ('
            f'    SELECT {did_type} FROM {schema}dids '
            f'    WHERE dids.scope = did_meta.scope AND dids.name = did_meta.name'
            f') '
            f'WHERE did_type IS NULL'
        )


def downgrade():
    """Downgrade the database to the previous revision."""
    if context.get_context().dialect.name in ['oracle', 'mysql', 'postgresql']:
        schema = context.get_context().version_table_schema
        schema = f'{schema}.' if schema else ''
        execute(f'UPDATE {schema}did_meta SET did_type = NULL')
