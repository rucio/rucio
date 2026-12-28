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

from importlib import import_module
from unittest.mock import patch

import pytest
from alembic.migration import MigrationContext
from alembic.operations import Operations
from sqlalchemy import Column, MetaData, String, Table, delete, select, text
from sqlalchemy import inspect as sa_inspect
from sqlalchemy.exc import DataError
from sqlalchemy.exc import TimeoutError as SQLATimeoutError
from sqlalchemy.schema import CreateSchema

from rucio.common.exception import DatabaseException, InputValidationError
from rucio.common.utils import generate_uuid
from rucio.db.sqla import models
from rucio.db.sqla.constants import DatabaseOperationType
from rucio.db.sqla.session import NullPool, QueuePool, SingletonThreadPool, _get_engine_poolclass, db_session, get_session


def test_db_connection():
    """ DB (CORE): Test db connection """
    session = get_session()
    if session.bind.dialect.name == 'oracle':
        session.execute(text('select 1 from dual'))
    else:
        session.execute(text('select 1'))
    session.close()


@pytest.mark.parametrize('redirect_msg', [
    None,
    'https://example.org/authorize?state=test',
    'x' * 4000,
    'x' * (16 * 1024),
    'é' * (8 * 1024),
], ids=['null', 'short-message', 'old-limit', '16-kib-token', '16-kib-unicode'])
def test_oauth_request_redirect_msg_round_trip(root_account, db_write_session, redirect_msg):
    """DB (CORE): OAuth requests preserve short messages and large CLI tokens."""
    session = db_write_session
    transaction = session.begin_nested()
    try:
        state = generate_uuid()
        models.OAuthRequest(account=root_account, state=state, redirect_msg=redirect_msg).save(session=session)
        session.expire_all()
        stored = session.execute(select(models.OAuthRequest.redirect_msg).where(models.OAuthRequest.state == state)).scalar_one()
        assert stored == redirect_msg
    finally:
        transaction.rollback()


def test_oauth_request_redirect_msg_migration(db_write_session):
    """DB (CORE): A named-schema migration preserves messages and refuses lossy downgrade."""
    connection = db_write_session.connection()
    if connection.dialect.name != 'postgresql':
        pytest.skip('This migration integration test uses PostgreSQL transactional DDL.')

    transaction = connection.begin_nested()
    try:
        schema = f'Test_OAuth_{generate_uuid()[:12]}'
        connection.execute(CreateSchema(schema))
        table = Table('oauth_requests', MetaData(), Column('state', String(50), primary_key=True),
                      Column('redirect_msg', String(4000)), schema=schema)
        table.create(connection)
        messages = {'null': None, 'short': 'existing-message', 'boundary': 'x' * 4000, 'unicode': 'é' * 1000}
        connection.execute(table.insert(), [{'state': key, 'redirect_msg': value} for key, value in messages.items()])

        migration = import_module('rucio.db.sqla.migrate_repo.versions.8c2f1a6d9b40_expand_oauth_redirect_msg')
        migration_context = MigrationContext.configure(connection, opts={'version_table_schema': schema})
        with Operations.context(migration_context), patch.object(migration.context, 'get_context', return_value=migration_context):
            migration.upgrade()
            assert dict(connection.execute(select(table.c.state, table.c.redirect_msg)).all()) == messages
            assert sa_inspect(connection).get_columns('oauth_requests', schema=schema)[1]['nullable']

            large_message = 'x' * (16 * 1024)
            connection.execute(table.insert(), {'state': 'large', 'redirect_msg': large_message})
            with pytest.raises(DataError):
                with connection.begin_nested():
                    migration.downgrade()
            assert connection.execute(select(table.c.redirect_msg).where(table.c.state == 'large')).scalar_one() == large_message

            connection.execute(table.delete().where(table.c.state == 'large'))
            migration.downgrade()
            assert dict(connection.execute(select(table.c.state, table.c.redirect_msg)).all()) == messages
            columns = {column['name']: column for column in sa_inspect(connection).get_columns('oauth_requests', schema=schema)}
            assert columns['redirect_msg']['type'].length == 4000
            assert columns['redirect_msg']['nullable']
    finally:
        transaction.rollback()


def test_config_poolclass():
    assert _get_engine_poolclass('nullpool') is NullPool
    assert _get_engine_poolclass('queuepool') is QueuePool
    assert _get_engine_poolclass('singletonthreadpool') is SingletonThreadPool

    with pytest.raises(InputValidationError, match='Unknown poolclass: unknown'):
        _get_engine_poolclass('unknown')


@pytest.mark.noparallel(reason='Changes an internal method of MethodView.')
def test_pooloverload():
    """ DB (WEB): Test response to a DatabaseException due to Pool Overflow """
    from rucio.common.exception import DatabaseException
    from rucio.web.rest.flaskapi.v1.ping import Ping

    # Create a new ErrorHandlingMethodView as_view
    ping_view = Ping.as_view('ping')

    # specification for the mock we create to replace flask.request
    # without specifying this, _is_async_obj is run which triggers flask RuntimeError
    class T:
        method = 'replacement string'

    patch_flask = patch('flask.request', spec=T)

    patch_getheaders = patch('rucio.web.rest.flaskapi.v1.ping.Ping.get_headers')
    patch_dispatch = patch(
        'flask.views.MethodView.dispatch_request',
        side_effect=DatabaseException("QueuePool Exception Somehow")
    )

    patch_flask.start()
    patch_getheaders.start()
    patch_dispatch.start()

    response = ping_view.view_class.dispatch_request(ping_view.view_class)
    # Assert the correct error is raised.
    assert ('Currently there are too many requests for the Rucio servers to handle. '
            'Please try again in a few minutes.' in response.data.decode())

    patch.stopall()


def _config_rows(section, session):
    """ Returns the (opt, value) pairs stored in the config table for the given section. """
    stmt = select(
        models.Config.opt,
        models.Config.value
    ).where(
        models.Config.section == section
    )
    return [tuple(row) for row in session.execute(stmt)]


@pytest.mark.noparallel(reason='Uses the config table, which reset_config_table clears.')
class TestDbSession:

    @pytest.fixture
    def section(self):
        """ A unique config section for one test; its rows are removed afterwards. """
        section = f'test_db_session_{generate_uuid()[:8]}'
        yield section
        with db_session(DatabaseOperationType.WRITE) as session:
            stmt = delete(
                models.Config
            ).where(
                models.Config.section == section
            )
            session.execute(stmt)

    def test_write_commits_on_success(self, section):
        """ DB (CORE): db_session WRITE commits on success """
        with db_session(DatabaseOperationType.WRITE) as session:
            models.Config(section=section, opt='committed', value='yes').save(session=session)

        with db_session(DatabaseOperationType.READ) as session:
            assert _config_rows(section, session) == [('committed', 'yes')]

    def test_write_rolls_back_and_reraises_on_error(self, section):
        """ DB (CORE): db_session WRITE rolls back and re-raises on error """
        with pytest.raises(RuntimeError, match='abort'):
            with db_session(DatabaseOperationType.WRITE) as session:
                models.Config(section=section, opt='rolled_back', value='no').save(session=session)
                raise RuntimeError('abort')

        with db_session(DatabaseOperationType.READ) as session:
            assert _config_rows(section, session) == []

    def test_read_never_commits(self, section):
        """ DB (CORE): db_session READ never commits """
        with db_session(DatabaseOperationType.READ) as session:
            models.Config(section=section, opt='not_committed', value='no').save(session=session)

        with db_session(DatabaseOperationType.READ) as session:
            assert _config_rows(section, session) == []

    def test_database_error_becomes_database_exception(self, section):
        """ DB (CORE): db_session turns a failing statement into DatabaseException and rolls back """
        with pytest.raises(DatabaseException):
            with db_session(DatabaseOperationType.WRITE) as session:
                models.Config(section=section, opt='failed', value='no').save(session=session)
                session.execute(text('SELECT 1 FROM table_that_does_not_exist'))

        with db_session(DatabaseOperationType.READ) as session:
            assert _config_rows(section, session) == []

    def test_timeout_error_becomes_database_exception(self, section):
        """ DB (CORE): db_session turns a pool TimeoutError into DatabaseException and rolls back """
        with pytest.raises(DatabaseException):
            with db_session(DatabaseOperationType.WRITE) as session:
                models.Config(section=section, opt='timed_out', value='no').save(session=session)
                raise SQLATimeoutError('pool timeout')

        with db_session(DatabaseOperationType.READ) as session:
            assert _config_rows(section, session) == []

    def test_session_is_closed_after_block(self, section):
        """ DB (CORE): db_session closes the session when the block ends """
        with db_session(DatabaseOperationType.WRITE) as session:
            row = models.Config(section=section, opt='closed', value='yes')
            row.save(session=session)

        assert not session.in_transaction()
        assert sa_inspect(row).detached
