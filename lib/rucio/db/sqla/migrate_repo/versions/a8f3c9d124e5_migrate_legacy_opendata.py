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

"""Migrate legacy OpenData identifiers and remove the old tables."""

import json
import logging
import re
import uuid
from datetime import datetime, timezone
from urllib.parse import urlsplit

import sqlalchemy as sa
from alembic import context, op

from rucio.db.sqla.types import GUID, JSON, OpenDataPortalRecordJSON

revision = 'a8f3c9d124e5'
down_revision = 'd2c9f71a86ab'
branch_labels = None
depends_on = None

LOGGER = logging.getLogger('alembic.runtime.migration')
DEFAULT_PORTAL_URL = 'https://opendata.cern.ch'


def _options():
    args = context.get_x_argument(as_dictionary=True)
    force = args.get('opendata_force', 'false').lower()
    if force not in ('true', 'false'):
        raise ValueError('opendata_force must be true or false')

    url = args.get('opendata_portal_url', DEFAULT_PORTAL_URL).rstrip('/')
    try:
        parsed = urlsplit(url)
        _ = parsed.port
    except ValueError as error:
        raise ValueError('Invalid opendata_portal_url') from error

    if (not url or len(url) > 255 or any(char.isspace() for char in url)
            or parsed.scheme not in ('http', 'https')
            or not parsed.hostname or parsed.username or parsed.password
            or parsed.query or parsed.fragment):
        raise ValueError('opendata_portal_url must be a valid HTTP(S) URL')

    return force == 'true', url


def _schema():
    return context.get_context().version_table_schema or None


def _tables():
    # Use plain strings for internal scopes; ORM InternalScopeString expects objects.
    metadata = sa.MetaData()
    schema = _schema()

    def table(name, *columns):
        return sa.Table(name, metadata,
                        sa.Column('scope', sa.String(25)),
                        sa.Column('name', sa.String(250)),
                        *columns, schema=schema)

    dids = table('dids', sa.Column('did_type', sa.String(1)))
    doi = table('dids_opendata_doi', sa.Column('doi', sa.String(255)),
                sa.Column('created_at', sa.DateTime()), sa.Column('updated_at', sa.DateTime()))
    record = table('dids_opendata_record', sa.Column('record_id', sa.Integer()),
                   sa.Column('created_at', sa.DateTime()), sa.Column('updated_at', sa.DateTime()))
    old_meta = table('dids_opendata_meta', sa.Column('meta', JSON()),
                     sa.Column('created_at', sa.DateTime()), sa.Column('updated_at', sa.DateTime()))
    new = table('dids_opendata_records', sa.Column('id', GUID()),
                sa.Column('url', sa.String(255)), sa.Column('doi', sa.String(255)),
                sa.Column('record_id', sa.Integer()),
                sa.Column('meta', OpenDataPortalRecordJSON()),
                sa.Column('created_at', sa.DateTime()), sa.Column('updated_at', sa.DateTime()))

    return dids, doi, record, old_meta, new


def _metadata(value):
    if hasattr(value, 'read'):
        value = value.read()
    if isinstance(value, bytes):
        value = value.decode('utf-8')
    if isinstance(value, str):
        value = json.loads(value)
    if value is not None:
        if not isinstance(value, dict):
            raise ValueError('OpenData metadata must be a JSON object')
        json.dumps(value, allow_nan=False)
    return value


def upgrade():
    if context.is_offline_mode():
        raise RuntimeError('OpenData data migration requires an online connection')

    force, url = _options()
    connection = op.get_bind()
    dids, doi, record, old_meta, new = _tables()

    keys = sa.union(
        sa.select(doi.c.scope, doi.c.name),
        sa.select(record.c.scope, record.c.name),
        sa.select(old_meta.c.scope, old_meta.c.name),
    ).subquery()

    def by_did(table):
        return sa.and_(table.c.scope == keys.c.scope, table.c.name == keys.c.name)

    source = connection.execute(
        sa.select(keys.c.scope, keys.c.name, dids.c.did_type,
                  doi.c.doi, record.c.record_id, old_meta.c.meta,
                  doi.c.created_at.label('doi_created'), doi.c.updated_at.label('doi_updated'),
                  record.c.created_at.label('rec_created'), record.c.updated_at.label('rec_updated'),
                  old_meta.c.created_at.label('meta_created'), old_meta.c.updated_at.label('meta_updated'))
        .select_from(keys.outerjoin(dids, by_did(dids))
                     .outerjoin(doi, by_did(doi))
                     .outerjoin(record, by_did(record))
                     .outerjoin(old_meta, by_did(old_meta)))
    ).mappings().all()

    existing = connection.execute(sa.select(new)).mappings().all()
    by_doi = {row['doi']: row for row in existing if row['doi'] is not None}
    by_record = {(row['url'], row['record_id']): row for row in existing if row['record_id'] is not None}

    inserts, updates, skipped = [], [], []

    for row in source:
        label = f"{row['scope']}:{row['name']}"

        if row['did_type'] is None:
            raise RuntimeError(f'{label}: OpenData entry has no matching DID')

        if row['did_type'] != 'D':
            skipped.append((label, f'unsupported DID type {row["did_type"]}'))
            continue

        if row['doi'] is None and row['record_id'] is None:
            skipped.append((label, 'no DOI/RecordID (metadata-only or invalid legacy entry)'))
            continue

        if row['doi'] is not None and not re.fullmatch(r'10\.\d{4,9}/[-._;()/:A-Za-z0-9]+', row['doi']):
            raise RuntimeError(f'{label}: invalid legacy DOI')

        if row['record_id'] is not None and row['record_id'] < 0:
            raise RuntimeError(f'{label}: invalid legacy RecordID')

        try:
            meta = _metadata(row['meta'])
        except (ValueError, TypeError) as error:
            raise RuntimeError(f'{label}: invalid OpenData metadata') from error

        matches = []
        if row['doi'] is not None and row['doi'] in by_doi:
            matches.append(by_doi[row['doi']])
        if row['record_id'] is not None and (url, row['record_id']) in by_record:
            matches.append(by_record[(url, row['record_id'])])

        if matches:
            match = matches[0]
            if (any(other['id'] != match['id'] for other in matches)
                    or (match['scope'], match['name'], match['url'], match['doi'], match['record_id'])
                    != (row['scope'], row['name'], url, row['doi'], row['record_id'])):
                raise RuntimeError(f'{label}: conflicting existing portal record')

            if match['meta'] is None and meta is not None:
                updates.append((match['id'], meta))
            elif meta is not None and _metadata(match['meta']) != meta:
                raise RuntimeError(f'{label}: conflicting portal metadata')
            continue

        now = datetime.now(timezone.utc).replace(tzinfo=None)
        created = [row[key] for key in ('doi_created', 'rec_created', 'meta_created') if row[key] is not None]
        updated = [row[key] for key in ('doi_updated', 'rec_updated', 'meta_updated') if row[key] is not None]

        inserts.append(dict(
            id=uuid.uuid4().hex,
            scope=row['scope'],
            name=row['name'],
            url=url,
            doi=row['doi'],
            record_id=row['record_id'],
            meta=meta,
            created_at=min(created) if created else now,
            updated_at=max(updated) if updated else now,
        ))

    for label, reason in skipped:
        LOGGER.warning('OpenData migration excluded %s: %s', label, reason)

    if skipped and not force:
        raise RuntimeError(
            f'OpenData migration would discard {len(skipped)} entries; '
            'use -x opendata_force=true to authorize discarding them'
        )

    for values in inserts:
        connection.execute(sa.insert(new).values(**values))

    for record_id, meta in updates:
        connection.execute(
            sa.update(new).where(new.c.id == record_id).values(meta=meta)
        )

    # Verify the copied identifiers and JSON before destructive DDL.
    for values in inserts:
        stored = connection.execute(
            sa.select(new).where(new.c.id == values['id'])
        ).mappings().one()

        for field in ('scope', 'name', 'url', 'doi', 'record_id'):
            if stored[field] != values[field]:
                raise RuntimeError(f'OpenData migration verification failed: {field}')

        if _metadata(stored['meta']) != values['meta']:
            raise RuntimeError('OpenData migration metadata verification failed')

    for record_id, meta in updates:
        stored = connection.execute(
            sa.select(new.c.meta).where(new.c.id == record_id)
        ).scalar_one()
        if _metadata(stored) != meta:
            raise RuntimeError('OpenData migration metadata verification failed')

    LOGGER.warning(
        'OpenData migration: inserted=%d, metadata_updated=%d, excluded=%d',
        len(inserts), len(updates), len(skipped)
    )

    for name in ('dids_opendata_meta', 'dids_opendata_record', 'dids_opendata_doi'):
        op.drop_table(name, schema=_schema())


def downgrade():
    if context.is_offline_mode():
        raise RuntimeError('OpenData data migration requires an online connection')

    _, url = _options()
    connection = op.get_bind()
    records = connection.execute(sa.select(_tables()[-1])).mappings().all()

    seen_dids, seen_record_ids = set(), set()
    for row in records:
        did = (row['scope'], row['name'])

        if did in seen_dids:
            raise RuntimeError('Cannot downgrade OpenData: multiple portal records for one DID')
        seen_dids.add(did)

        if row['record_id'] is not None:
            if row['record_id'] in seen_record_ids:
                raise RuntimeError('Cannot downgrade OpenData: duplicate RecordID across portals')
            seen_record_ids.add(row['record_id'])

        _metadata(row['meta'])

    if any(row['url'] != url for row in records):
        raise RuntimeError('Cannot downgrade OpenData: non-legacy portal URL')

    schema = _schema()
    parent = f'{schema}.dids_opendata' if schema else 'dids_opendata'

    for name, value_column in (
        ('dids_opendata_doi', sa.Column('doi', sa.String(255), nullable=False)),
        ('dids_opendata_record', sa.Column('record_id', sa.Integer(), nullable=False)),
        ('dids_opendata_meta', sa.Column('meta', JSON(), nullable=False)),
    ):
        prefix = name.upper()
        constraints = [
            sa.PrimaryKeyConstraint('scope', 'name', name={
                'dids_opendata_doi': 'OPENDATA_DOI_PK',
                'dids_opendata_record': 'OPENDATA_RECORD_PK',
                'dids_opendata_meta': 'OPENDATA_META_PK',
            }[name]),
            sa.ForeignKeyConstraint(
                ['scope', 'name'],
                [f'{parent}.scope', f'{parent}.name'],
                name={
                    'dids_opendata_doi': 'OPENDATA_DOI_FK',
                    'dids_opendata_record': 'OPENDATA_RECORD_FK',
                    'dids_opendata_meta': 'OPENDATA_META_FK',
                }[name]
            ),
            sa.CheckConstraint('CREATED_AT IS NOT NULL', name=f'{prefix}_CREATED_NN'),
            sa.CheckConstraint('UPDATED_AT IS NOT NULL', name=f'{prefix}_UPDATED_NN'),
        ]

        if name != 'dids_opendata_meta':
            constraints.append(
                sa.UniqueConstraint(value_column.name, name=f'uq_{name}_{value_column.name}')
            )

        op.create_table(
            name,
            sa.Column('scope', sa.String(25), nullable=False),
            sa.Column('name', sa.String(250), nullable=False),
            value_column,
            sa.Column('created_at', sa.DateTime()),
            sa.Column('updated_at', sa.DateTime()),
            *constraints,
            schema=schema,
            mysql_engine='InnoDB',
        )

        if name != 'dids_opendata_meta':
            index_prefix = 'OPENDATA_DOI' if name.endswith('_doi') else 'OPENDATA_RECORD'
            for field in ('created_at', 'updated_at'):
                op.create_index(
                    f'{index_prefix}_{field.upper()}_IDX',
                    name,
                    [field],
                    schema=schema,
                )

    _, doi, record, old_meta, _ = _tables()
    for row in records:
        common = dict(
            scope=row['scope'],
            name=row['name'],
            created_at=row['created_at'] or datetime.now(timezone.utc).replace(tzinfo=None),
            updated_at=row['updated_at'] or datetime.now(timezone.utc).replace(tzinfo=None),
        )

        if row['doi'] is not None:
            connection.execute(sa.insert(doi).values(**common, doi=row['doi']))

        if row['record_id'] is not None:
            connection.execute(sa.insert(record).values(**common, record_id=row['record_id']))

        if row['meta'] is not None:
            meta = _metadata(row['meta'])
            if connection.dialect.name in ('oracle', 'sqlite'):
                meta = json.dumps(meta)
            connection.execute(sa.insert(old_meta).values(**common, meta=meta))
