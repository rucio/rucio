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

"""Add OpenData portal records table."""

import sqlalchemy as sa
from alembic import context, op

from rucio.db.sqla.types import GUID, JSON

revision = 'd2c9f71a86ab'
down_revision = '1bd076539b6e'


def upgrade():
    """Create the OpenData portal records table."""

    schema = context.get_context().version_table_schema or None
    dialect_name = op.get_bind().dialect.name

    parent_table = (
        f'{schema}.dids_opendata'
        if schema else 'dids_opendata'
    )

    # Oracle treats NULL differently in composite unique constraints.
    # Enforce (url, record_id) uniqueness only for non-NULL record IDs.
    record_id_unique_constraints = []
    if dialect_name != 'oracle':
        record_id_unique_constraints.append(
            sa.UniqueConstraint(
                'url', 'record_id',
                name='OPENDATA_RECORDS_URL_REC_UQ',
            )
        )

    op.create_table(
        'dids_opendata_records',

        sa.Column('id', GUID(), nullable=False),
        sa.Column('scope', sa.String(25), nullable=False),
        sa.Column('name', sa.String(250), nullable=False),
        sa.Column('url', sa.String(255), nullable=False),
        sa.Column('doi', sa.String(255), nullable=True),
        sa.Column('record_id', sa.Integer(), nullable=True),
        sa.Column('meta', JSON(), nullable=True),
        sa.Column('created_at', sa.DateTime(), nullable=True),
        sa.Column('updated_at', sa.DateTime(), nullable=True),

        sa.PrimaryKeyConstraint(
            'id',
            name='DIDS_OPENDATA_RECORDS_PK',
        ),
        sa.ForeignKeyConstraint(
            ['scope', 'name'],
            [
                f'{parent_table}.scope',
                f'{parent_table}.name',
            ],
            name='OPENDATA_RECORDS_DID_FK',
        ),
        sa.UniqueConstraint(
            'doi',
            name='OPENDATA_RECORDS_DOI_UQ',
        ),
        *record_id_unique_constraints,
        sa.CheckConstraint(
            'doi IS NOT NULL OR record_id IS NOT NULL',
            name='OPENDATA_RECORDS_ID_CHK',
        ),
        sa.CheckConstraint(
            'CREATED_AT IS NOT NULL',
            name='OPENDATA_RECORDS_CREATED_NN',
        ),
        sa.CheckConstraint(
            'UPDATED_AT IS NOT NULL',
            name='OPENDATA_RECORDS_UPDATED_NN',
        ),

        schema=schema,
        mysql_engine='InnoDB',
    )

    op.create_index(
        'OPENDATA_RECORDS_SC_NM_IDX',
        'dids_opendata_records',
        ['scope', 'name'],
        schema=schema,
    )

    if dialect_name == 'oracle':
        op.create_index(
            'OPENDATA_RECORDS_URL_REC_UQ',
            'dids_opendata_records',
            [
                sa.text('CASE WHEN record_id IS NOT NULL THEN url END'),
                sa.text('record_id'),
            ],
            unique=True,
            schema=schema,
        )


def downgrade():
    """Remove the OpenData portal records table."""

    schema = context.get_context().version_table_schema or None

    op.drop_table(
        'dids_opendata_records',
        schema=schema,
    )
