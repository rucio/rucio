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

import functools
import logging
import os
import re
import traceback
from os import environ
from random import choice, choices
from string import ascii_letters, ascii_uppercase, digits
from typing import TYPE_CHECKING, Any, Optional

import pytest

if TYPE_CHECKING:
    from collections.abc import Callable, Iterable, Iterator
    from configparser import ConfigParser
    from pathlib import Path

    from dogpile.cache.region import CacheRegion
    from flask.testing import FlaskClient
    from prometheus_client import CollectorRegistry
    from sqlalchemy.orm import Session
    from sqlalchemy.orm.scoping import scoped_session
    from werkzeug.test import TestResponse

    from rucio.client import Client
    from rucio.client.accountclient import AccountClient
    from rucio.client.didclient import DIDClient
    from rucio.client.diracclient import DiracClient
    from rucio.client.downloadclient import DownloadClient
    from rucio.client.replicaclient import ReplicaClient
    from rucio.client.rseclient import RSEClient
    from rucio.client.scopeclient import ScopeClient
    from rucio.common.types import InternalAccount, InternalScope

    from .temp_factories import TemporaryDidFactory, TemporaryFileFactory, TemporaryRSEFactory


_del_test_prefix = functools.partial(re.compile(r'^[Tt][Ee][Ss][Tt]_?').sub, '')
# local imports in the fixtures to make this file loadable in e.g. client tests

pytest_plugins = (
    'tests.ruciopytest.artifacts_plugin',
    'tests.ruciopytest.plugin',
)


def pytest_addoption(parser: pytest.Parser) -> None:
    parser.addoption("--activate-rses", action="store_true",
                     help="Activate default RSEs (XRD1, XRD2, XRD3, SSH1)")


def pytest_configure(config: pytest.Config) -> None:
    config.addinivalue_line('markers', 'dirty: marks test as dirty, i.e. tests are leaving structures behind')
    config.addinivalue_line('markers', 'noparallel(reason, groups): marks test being unable to run in parallel to other tests')
    config.addinivalue_line('markers', 'needs_iam: requires the dev iam profile (OIDC/IdP)')
    config.addinivalue_line('markers', 'clear_cache(reason): clears memcache before running the test')

    # disable configuration cache globally. Fixes side effects when using, e.g., core_config_mock
    os.environ['RUCIO_CONFIG_DISABLE_CACHE_READ'] = 'true'

    if config.pluginmanager.hasplugin("xdist"):
        try:
            from .ruciopytest import xdist_noparallel_scheduler
            config.pluginmanager.register(xdist_noparallel_scheduler)
        except ImportError:
            # xdist API mismatch (host vs container version); the scheduler
            # will be registered inside the container where versions match.
            pass


def pytest_collection_modifyitems(items: list[pytest.Item]):
    for item in items:
        # automatically mark tests as noparallel, when clear_cache is used
        if item.get_closest_marker('clear_cache'):
            item.add_marker(pytest.mark.noparallel(reason='clear_cache marker is applied'))


def pytest_runtest_setup(item: pytest.Item) -> None:
    # Skip tests marked with 'needs_iam' if the IAM profile is not available in the dev environment.
    if item.get_closest_marker("needs_iam"):
        # Check if we're running in a dev environment with IAM profile available
        dev_profiles = environ.get('DEV_PROFILES', '').split(',')
        dev_profiles = [profile.strip() for profile in dev_profiles if profile.strip()]

        if 'iam' not in dev_profiles:
            pytest.skip("Test requires IAM profile - start dev environment with: --profile iam")

    # Flush memcache before test, if clear_cache marker is found
    if item.get_closest_marker('clear_cache'):
        from rucio.common.cache import flush_memcache
        if not flush_memcache():
            logging.warning("Failed to flush memcache when handling pytest clear_cache marker")


def pytest_make_parametrize_id(
        config: pytest.Config,
        val: dict[str, tuple[str, str, Any]],
        argname: str
) -> Optional[str]:
    if argname == 'file_config_mock':
        cfg = {}
        for section, option, value in val.get('overrides', []):
            cfg.setdefault(section, {})[option] = value
        for section, option in val.get('removes', []):
            cfg.setdefault(section, {})[option] = "[REMOVED]"
        return argname + str(cfg)
    if argname == 'core_config_mock':
        cfg = {}
        for section, option, value in val['table_content']:
            cfg.setdefault(section, {})[option] = value
        return argname + str(cfg)
    # return None to let pytest handle the formatting
    return None


@pytest.fixture(scope='session')
def session_scope_prefix() -> str:
    """
    Generate a name prefix to be shared by objects created during this pytest session
    """
    return ''.join(choice(ascii_uppercase) for _ in range(6)) + '-'


@pytest.fixture(scope='module')
def module_scope_prefix(
    request: pytest.FixtureRequest,
    session_scope_prefix: str
) -> str:
    """
    Generate a name prefix to be shared by objects created during this pytest module
    Relies on pytest's builtin fixture "request"
    https://docs.pytest.org/en/6.2.x/reference.html#std-fixture-request
    """
    return session_scope_prefix + _del_test_prefix(request.module.__name__.split('.')[-1]) + '-'


@pytest.fixture(scope='class')
def class_scope_prefix(
    request: pytest.FixtureRequest,
    module_scope_prefix: str
) -> str:
    if not request.cls:
        return module_scope_prefix
    return module_scope_prefix + _del_test_prefix(request.cls.__name__) + '-'


@pytest.fixture(scope='function')
def function_scope_prefix(
    request: pytest.FixtureRequest,
    class_scope_prefix: str
) -> str:
    return class_scope_prefix + _del_test_prefix(request.node.originalname) + '-'


@pytest.fixture(scope='session')
def vo() -> str:
    if environ.get('SUITE', 'remote_dbs') != 'client':
        # Server test, we can use short VO via DB for internal tests
        from rucio.tests.common_server import get_vo
        return get_vo()
    else:
        # Client-only test, only use config with no DB config
        from rucio.tests.common import get_long_vo
        return get_long_vo()


@pytest.fixture
def generic_permission_policy(vo: str, monkeypatch: pytest.MonkeyPatch) -> None:
    """
    Check the permissions of the VO with the generic permission policy, whatever the policy package of the
    instance is: the role permissions (RBAC) are part of the generic policy. Only applies in-process, not to
    the REST server.
    """
    from rucio.core import permission
    from rucio.core.permission import generic
    monkeypatch.setitem(permission.permission_modules, vo, generic)


@pytest.fixture(scope='session')
def second_vo() -> str:
    from rucio.common.config import config_get_bool
    from rucio.core.vo import add_vo, vo_exists
    from rucio.db.sqla.constants import DatabaseOperationType
    from rucio.db.sqla.session import db_session as db_session_context
    multi_vo = config_get_bool('common', 'multi_vo', raise_exception=False, default=False)
    if not multi_vo:
        pytest.skip('multi_vo mode is not enabled. Running multi_vo tests in single_vo mode would result in failures.')

    new_vo = 'new'
    with db_session_context(DatabaseOperationType.WRITE) as session:
        if not vo_exists(vo=new_vo, session=session):
            add_vo(vo=new_vo, description='Test', email='rucio@email.com', session=session)
    return new_vo


@pytest.fixture(scope='session')
def long_vo() -> str:
    from rucio.tests.common import get_long_vo
    return get_long_vo()


@pytest.fixture(scope='module')
def account_client() -> "AccountClient":
    from rucio.client.accountclient import AccountClient

    return AccountClient()


@pytest.fixture(scope='module')
def replica_client() -> "ReplicaClient":
    from rucio.client.replicaclient import ReplicaClient

    return ReplicaClient()


@pytest.fixture(scope='module')
def rucio_client() -> "Client":
    from rucio.client import Client
    return Client()


@pytest.fixture(scope='module')
def did_client() -> "DIDClient":
    from rucio.client.didclient import DIDClient

    return DIDClient()


@pytest.fixture(scope='module')
def rse_client() -> "RSEClient":
    from rucio.client.rseclient import RSEClient

    return RSEClient()


@pytest.fixture(scope='module')
def scope_client() -> "ScopeClient":
    from rucio.client.scopeclient import ScopeClient

    return ScopeClient()


@pytest.fixture(scope='module')
def dirac_client() -> "DiracClient":
    from rucio.client.diracclient import DiracClient

    return DiracClient()


@pytest.fixture
def download_client() -> "DownloadClient":
    from rucio.client.downloadclient import DownloadClient

    return DownloadClient()


@pytest.fixture
def rest_client() -> "Iterator[FlaskClient]":
    from flask.testing import FlaskClient

    from rucio.tests.common import print_response
    from rucio.web.rest.flaskapi.v1.main import application

    class WrappedFlaskClient(FlaskClient):
        def __init__(self, *args, **kwargs):
            super(WrappedFlaskClient, self).__init__(*args, **kwargs)

        def open(
                self,
                path: str = '/',
                *args,
                **kwargs
        ) -> "TestResponse":
            print(kwargs.get('method', 'GET'), path)
            response = super(WrappedFlaskClient, self).open(path, *args, **kwargs)
            try:
                print_response(response)
            except Exception:
                traceback.print_exc()
            return response

    _testing = application.testing
    application.testing = True
    application.test_client_class = WrappedFlaskClient
    with application.test_client() as client:
        yield client
    application.test_client_class = None
    application.testing = _testing


@pytest.fixture
def auth_token(
    rest_client: "FlaskClient",
    long_vo: str
) -> str:
    from rucio.tests.common import headers, loginhdr, vohdr

    auth_response = rest_client.get('/auth/userpass', headers=headers(loginhdr('root', 'ddmlab', 'secret'), vohdr(long_vo)))
    assert auth_response.status_code == 200
    token = auth_response.headers.get('X-Rucio-Auth-Token')
    assert token
    return str(token)


@pytest.fixture(scope='module')
def mock_scope(vo: str) -> "InternalScope":
    from rucio.common.types import InternalScope

    return InternalScope('mock', vo=vo)


@pytest.fixture(scope='module')
def test_scope(vo: str) -> "InternalScope":
    from rucio.common.types import InternalScope

    return InternalScope('test', vo=vo)


@pytest.fixture(scope='module')
def root_account(vo: str) -> "InternalAccount":
    from rucio.common.types import InternalAccount

    return InternalAccount('root', vo=vo)


@pytest.fixture(scope='module')
def jdoe_account(vo: str) -> "InternalAccount":
    from rucio.common.types import InternalAccount

    return InternalAccount('jdoe', vo=vo)


@pytest.fixture
def random_account(vo: str) -> "Iterator[InternalAccount]":
    import random
    import string

    from rucio.client import Client
    from rucio.common.types import InternalAccount
    from rucio.core.account import add_account, del_account
    from rucio.db.sqla import models
    from rucio.db.sqla.constants import AccountType, DatabaseOperationType
    from rucio.db.sqla.session import db_session
    from rucio.tests.common_server import cleanup_db_deps

    account = InternalAccount(''.join(random.choice(string.ascii_lowercase) for _ in range(10)), vo=vo)

    if os.environ.get('SUITE') == 'client':
        c = Client(vo=vo)
        c.add_account(account=account.external, type_="user", email=f'{account.external}@email.com')
        yield account
        c.delete_account(account=account.external)

    else:
        with db_session(DatabaseOperationType.WRITE) as session:
            add_account(account=account, type_=AccountType.USER, email=f'{account.external}@email.com', session=session)
        yield account
        cleanup_db_deps(model=models.Account, select_rows_stmt=models.Account.account == account)
        with db_session(DatabaseOperationType.WRITE) as session:
            del_account(account, session=session)


@pytest.fixture
def random_account_factory(vo: str) -> "Iterator[InternalAccount]":
    import random
    import string

    from rucio.client import Client
    from rucio.common.types import InternalAccount
    from rucio.core.account import add_account, del_account
    from rucio.db.sqla import models
    from rucio.db.sqla.constants import AccountType, DatabaseOperationType
    from rucio.db.sqla.session import db_session
    from rucio.tests.common_server import cleanup_db_deps

    made_accounts = []

    def make_account() -> InternalAccount:
        account = InternalAccount(''.join(random.choice(string.ascii_lowercase) for _ in range(10)), vo=vo)
        made_accounts.append(account)
        if os.environ.get('SUITE') == 'client':
            c = Client(vo=vo)
            c.add_account(account=account.external, type_="user", email=f'{account.external}@email.com')
        else:
            with db_session(DatabaseOperationType.WRITE) as session:
                add_account(account=account, type_=AccountType.USER, email=f'{account.external}@email.com', session=session)
        return account

    yield make_account

    for account in made_accounts:
        if os.environ.get('SUITE') == 'client':
            c = Client(vo=vo)
            c.delete_account(account=account.external)
        else:
            cleanup_db_deps(model=models.Account, select_rows_stmt=models.Account.account == account)
            with db_session(DatabaseOperationType.WRITE) as session:
                del_account(account, session=session)


@pytest.fixture(scope="module")
def containerized_rses(rucio_client: "Client") -> list[tuple[str, str]]:
    """
    Detects if containerized rses for xrootd & ssh are available in the testing environment.
    :return: A list of (rse_name, rse_id) tuples.
    """
    from rucio.common.exception import InvalidRSEExpression

    rses = []
    try:
        xrd_rses = [x['rse'] for x in rucio_client.list_rses(rse_expression='test_container_xrd=True')]
        xrd_rses = [rucio_client.get_rse(rse) for rse in xrd_rses]
        xrd_containerized_rses = [(rse_obj['rse'], rse_obj['id']) for rse_obj in xrd_rses if "xrd" in rse_obj['rse'].lower()]
        xrd_containerized_rses.sort()
        rses.extend(xrd_containerized_rses)
        ssh_rses = [x['rse'] for x in rucio_client.list_rses(rse_expression='test_container_ssh=True')]
        ssh_rses = [rucio_client.get_rse(rse) for rse in ssh_rses]
        ssh_containerized_rses = [(rse_obj['rse'], rse_obj['id']) for rse_obj in ssh_rses if "ssh" in rse_obj['rse'].lower()]
        ssh_containerized_rses.sort()
        rses.extend(ssh_containerized_rses)
    except InvalidRSEExpression as invalid_rse_expression:
        print("{ex}. Note that containerized RSEs will not be available in non-containerized test environments"
              .format(ex=invalid_rse_expression))
        traceback.print_exc()
    return rses


def _get_db_session_from_request(request: pytest.FixtureRequest) -> Optional["Session"]:
    db_session = None
    if 'db_session' in request.fixturenames:
        db_session = request.getfixturevalue('db_session')
    elif 'db_read_session' in request.fixturenames:
        db_session = request.getfixturevalue('db_read_session')
    elif 'db_write_session' in request.fixturenames:
        db_session = request.getfixturevalue('db_write_session')
    return db_session


@pytest.fixture
def rse_factory(
        request: pytest.FixtureRequest,
        vo: str,
        function_scope_prefix: str
) -> "Iterator[TemporaryRSEFactory]":
    from .temp_factories import TemporaryRSEFactory

    db_session = _get_db_session_from_request(request)

    with TemporaryRSEFactory(vo=vo, name_prefix=function_scope_prefix, db_session=db_session) as factory:
        yield factory


@pytest.fixture(scope="class")
def rse_factory_unittest(
    request: pytest.FixtureRequest,
    vo: str,
    class_scope_prefix: str
) -> "Iterator[TemporaryRSEFactory]":
    """
    unittest classes can get access to rse_factory fixture via this fixture
    """
    from .temp_factories import TemporaryRSEFactory

    with TemporaryRSEFactory(vo=vo, name_prefix=class_scope_prefix) as factory:
        request.cls.rse_factory = factory  # type: ignore
        yield factory


@pytest.fixture
def did_factory(
    request: pytest.FixtureRequest,
    vo: str,
    mock_scope: "InternalScope",
    function_scope_prefix: str,
    file_factory: "TemporaryFileFactory",
    root_account: "InternalAccount"
) -> "Iterator[TemporaryDidFactory]":
    from .temp_factories import TemporaryDidFactory

    db_session = _get_db_session_from_request(request)

    with TemporaryDidFactory(vo=vo, default_scope=mock_scope, name_prefix=function_scope_prefix, file_factory=file_factory,
                             default_account=root_account, db_session=db_session) as factory:
        yield factory


@pytest.fixture
def file_factory(tmp_path_factory: pytest.TempPathFactory) -> "Iterator[TemporaryFileFactory]":
    from .temp_factories import TemporaryFileFactory

    with TemporaryFileFactory(pytest_path_factory=tmp_path_factory) as factory:
        yield factory


@pytest.fixture
def scope_factory() -> "Callable[[Iterable[str], Optional[str]], tuple[str, list[InternalScope]]]":
    from rucio.common.types import InternalAccount, InternalScope
    from rucio.common.utils import generate_uuid
    from rucio.core.scope import add_scope
    from rucio.db.sqla.constants import DatabaseOperationType
    from rucio.db.sqla.session import db_session

    def create_scopes(
            vos: "Iterable[str]",
            account_name: Optional[str] = None
    ) -> tuple[str, list["InternalScope"]]:
        scope_uuid = str(generate_uuid()).lower()[:16]
        scope_name = 'shr_%s' % scope_uuid
        created_scopes = []
        for vo in vos:
            scope = InternalScope(scope_name, vo=vo)
            with db_session(DatabaseOperationType.WRITE) as session:
                add_scope(scope, InternalAccount(account_name if account_name else 'root', vo=vo), session=session)
            created_scopes.append(scope)
        return scope_name, created_scopes

    return create_scopes


class _TagFactory:
    def __init__(self, prefix: str):
        self.prefix = prefix
        self.index = 0

    def new_tag(self) -> str:
        self.index += 1
        return f'{self.prefix}-{self.index}'


@pytest.fixture
def tag_factory(function_scope_prefix: str) -> _TagFactory:
    return _TagFactory(prefix=f'{function_scope_prefix}{"".join(choice(ascii_uppercase) for _ in range(6))}'.replace('_', '-'))


@pytest.fixture(scope='class')
def tag_factory_class(class_scope_prefix: str) -> _TagFactory:
    return _TagFactory(prefix=f'{class_scope_prefix}{"".join(choice(ascii_uppercase) for _ in range(6))}'.replace('_', '-'))


@pytest.fixture
def db_session() -> "Iterator[scoped_session]":
    from rucio.db.sqla import session

    db_session = session.get_session()
    yield db_session
    db_session.commit()
    db_session.close()


def __get_fixture_param(request: pytest.FixtureRequest) -> Any:
    fixture_param = getattr(request, "param", None)
    try:
        mark_iterable = request.instance.pytestmark
    except AttributeError:
        mark_iterable = None
    if not fixture_param and mark_iterable:
        # Parametrize support is incomplete for legacy unittest test cases
        # Manually retrieve the parameters from the list of marks:
        mark = next(iter(filter(lambda m: m.name == 'parametrize', mark_iterable)), None)
        if mark:
            fixture_param = mark.args[1][0]
    return fixture_param


def __create_in_memory_db_table(
        name: str,
        *columns,
        **kwargs
):
    """
    Create an in-memory temporary table using the sqlite memory driver.
    Make sqlalchemy aware of that table by registering it via a
    declarative base.
    """
    import datetime

    from sqlalchemy import CheckConstraint, Column, DateTime
    from sqlalchemy.orm import registry
    from sqlalchemy.pool import StaticPool
    from sqlalchemy.schema import Table

    from rucio.db.sqla.models import ModelBase
    from rucio.db.sqla.session import create_engine, get_maker

    engine = create_engine('sqlite://', connect_args={'check_same_thread': False}, poolclass=StaticPool)

    # Create a class which inherits from ModelBase. This will allow us to use the rucio-specific methods like .save()
    DeclarativeObj = type('DeclarativeObj{}'.format(name), (ModelBase,), {})  # noqa: N806
    # Create a new declarative base and map the previously created object into the base
    mapper_registry = registry()
    InMemoryBase = mapper_registry.generate_base(name='InMemoryBase{}'.format(name))  # noqa: N806
    table_args = tuple(columns) + tuple(kwargs.get('table_args', ())) + (
        Column("created_at", DateTime, default=datetime.datetime.utcnow),
        Column("updated_at", DateTime, default=datetime.datetime.utcnow, onupdate=datetime.datetime.utcnow),
        CheckConstraint('CREATED_AT IS NOT NULL', name=name.upper() + '_CREATED_NN'),
        CheckConstraint('UPDATED_AT IS NOT NULL', name=name.upper() + '_UPDATED_NN'),
    )
    table = Table(
        name,
        InMemoryBase.metadata,
        *table_args
    )
    mapper_registry.map_imperatively(DeclarativeObj, table)
    # Performa actual creation of the in-memory table
    InMemoryBase.metadata.create_all(engine)

    # Register the new table with the associated engine into the sqlalchemy sessionmaker
    # In theory, this code must be protected by rucio.db.scla.session._LOCK, but this code will be executed
    # during test case initialization, so there is no risk here to have concurrent calls from within the
    # same process
    senssionmaker = get_maker()
    senssionmaker.kw.setdefault('binds', {}).update({DeclarativeObj: engine})
    return DeclarativeObj


@pytest.fixture
def message_mock() -> "Iterator[None]":
    """
    Fixture which overrides the Message table with a private instance
    """
    from unittest import mock

    from sqlalchemy import Column

    from rucio.common.utils import generate_uuid
    from rucio.db.sqla.models import GUID, CheckConstraint, Index, PrimaryKeyConstraint, String, Text

    in_memory_message = __create_in_memory_db_table(
        'message_' + generate_uuid(),
        Column('id', GUID(), default=generate_uuid),
        Column('event_type', String(256)),
        Column('payload', String(4000)),
        Column('payload_nolimit', Text),
        Column('services', String(256)),
        table_args=(PrimaryKeyConstraint('id', name='MESSAGES_ID_PK'),
                    CheckConstraint('EVENT_TYPE IS NOT NULL', name='MESSAGES_EVENT_TYPE_NN'),
                    CheckConstraint('PAYLOAD IS NOT NULL', name='MESSAGES_PAYLOAD_NN'),
                    Index('MESSAGES_SERVICES_IDX', 'services', 'event_type'))
    )

    with mock.patch('rucio.core.message.Message', new=in_memory_message):
        yield


@pytest.fixture
def core_config_mock(request: pytest.FixtureRequest) -> "Iterator[None]":
    """
    Fixture to allow having per-test core.config tables without affecting the other parallel tests.

    This override works only in tests which use core function calls directly, not in the ones working
    via the API, because the normal config table is not touched and the rucio instance answering API
    calls is not aware of this mock.

    This fixture acts by creating a new copy of the "config" sql table using the :memory: sqlite engine.
    Accesses to the "models.Config" table are then redirected to this temporary table via mock.patch().
    """
    from unittest import mock

    from sqlalchemy import Column

    from rucio.common.utils import generate_uuid
    from rucio.db.sqla.models import PrimaryKeyConstraint, String
    from rucio.db.sqla.session import get_session
    from rucio.tests.common_server import set_config_defaults

    # Get the fixture parameters
    table_content = []
    params = __get_fixture_param(request)
    if params:
        table_content = params.get("table_content", table_content)

    in_memory_config = __create_in_memory_db_table(
        'configs_' + generate_uuid(),
        Column('section', String(128)),
        Column('opt', String(128)),
        Column('value', String(4000)),
        table_args=(PrimaryKeyConstraint('section', 'opt', name='CONFIGS_PK'),),
    )

    # Fill the table with the requested mock data
    session_scoped = get_session()
    session = session_scoped()
    for section, option, value in (table_content or []):
        in_memory_config(section=section, opt=option, value=value).save(flush=True, session=session)
    session.commit()

    with mock.patch('rucio.core.config.models.Config', new=in_memory_config):
        set_config_defaults(session=session)
        session.commit()
        yield


@pytest.fixture(scope="session")
def temp_config_file() -> "Iterator[ConfigParser]":
    """
    Session-scoped fixture that generates a temporary file and sets it as the Rucio config file.
    Used to test when no Rucio config file is already present.
    """
    import tempfile

    # Create a temporary file
    with tempfile.NamedTemporaryFile(delete=True) as temp:
        # Set the environment variable to the name of the temporary file
        with pytest.MonkeyPatch.context() as mp:
            mp.setenv("RUCIO_CONFIG", temp.name)
            yield mp


@pytest.fixture
def file_config_mock(request: pytest.FixtureRequest, tmp_path: "Path") -> "Iterator[ConfigParser]":
    """
    Fixture which allows to have an isolated in-memory configuration file instance which
    is not persisted after exiting the fixture.

    The overridden configuration is also written to a temporary config file that replaces (scoped per-test) the
    original config file via `RUCIO_CONFIG`.

    This override works only in tests which use config calls directly or spawn subprocesses (like `execute`),
    not in the ones working via the API, as the server config is not changed. Additionally, modifications made to the
    parser during the test are visible in-process and not to subprocesses.
    """
    from unittest import mock

    from rucio.common.config import Config

    # Get the fixture parameters
    overrides = []
    removes = []
    params = __get_fixture_param(request)
    if params:
        overrides = params.get("overrides", overrides)
        removes = params.get("removes", removes)

    parser = Config().parser
    with mock.patch('rucio.common.config.get_config', side_effect=lambda: parser):
        __overwrite_config_values(overrides, removes)
        yield from __replace_config_file(parser, tmp_path)


def __replace_config_file(parser: "ConfigParser", tmp_path: "Path") -> "Iterator[ConfigParser]":
    config_path = tmp_path / 'rucio.cfg'
    with open(config_path, 'w') as f:
        parser.write(f)
    # replace the config file inside the pytest.MonkeyPatch.context() so the change is reverted at the end of the test
    with pytest.MonkeyPatch.context() as monkey_patch:
        monkey_patch.setenv('RUCIO_CONFIG', str(config_path))
        yield parser


# `rucio.common.config.get_config` needs to be mocked for this to work
def __overwrite_config_values(
        overrides: Optional[list[tuple[str, str, str]]], removes: Optional[list[tuple[str, str]]]
) -> None:
    from rucio.common.config import config_add_section, config_has_option, config_has_section, config_remove_option, config_set
    for section, option, value in (overrides or []):
        if not config_has_section(section):
            config_add_section(section)
        config_set(section, option, value)
    for section, option in (removes or []):
        if config_has_section(section) and config_has_option(section, option):
            config_remove_option(section, option)


@pytest.fixture
def caches_mock(request: pytest.FixtureRequest) -> "Iterator[list[CacheRegion]]":
    """
    Fixture which overrides the different internal caches with in-memory ones for the duration
    of a particular test.

    This override works only in tests which use core function calls directly, not in the ones
    working via API.

    The fixture acts by by mock.patch the REGION object in the provided list of modules to mock.
    """

    from contextlib import ExitStack
    from unittest import mock

    from dogpile.cache import make_region

    caches_to_mock = []
    expiration_time = 600

    params = __get_fixture_param(request)
    if params:
        caches_to_mock = params.get("caches_to_mock", caches_to_mock)
        expiration_time = params.get("expiration_time", expiration_time)

    with ExitStack() as stack:
        mocked_caches = []
        for module in caches_to_mock:
            region = make_region().configure('dogpile.cache.memory', expiration_time=expiration_time)
            stack.enter_context(mock.patch(module, new=region))
            mocked_caches.append(region)

        yield mocked_caches


@pytest.fixture
def metrics_mock() -> "Iterator[CollectorRegistry]":
    """
    Overrides the prometheus metric registry and allows to verify if the desired
    prometheus metrics were correctly recorded.
    """

    from unittest import mock

    from prometheus_client import CollectorRegistry, values

    with mock.patch('rucio.core.monitor.REGISTRY', new=CollectorRegistry()) as registry, \
            mock.patch('rucio.core.monitor.COUNTERS', new={}), \
            mock.patch('rucio.core.monitor.GAUGES', new={}), \
            mock.patch('rucio.core.monitor.TIMINGS', new={}), \
            mock.patch('prometheus_client.values.ValueClass', new=values.MutexValue):
        yield registry


@pytest.fixture(scope='class')
def scope_and_rse(mock_scope, test_scope):
    from rucio.common.utils import execute

    """
    Check if xrd containers rses for xrootd are available in the testing environment.
    :return: A tuple (scope, rse) for the rucio client where scope is mock/test and rse is a string.
    """
    cmd = "rucio rse list --rses 'test_container_xrd=True'"
    print(cmd)
    exitcode, out, err = execute(cmd)
    print(out, err)
    rses = out.split()
    if len(rses) == 0:
        return mock_scope, 'MOCK-POSIX'
    return test_scope, rses[0]


@pytest.fixture
def rse_protocol() -> "Iterator[dict[str, Any]]":
    yield {
        "hostname": "example.com",
        "scheme": "root",
        "port": 1094,
        "prefix": "//defdatadisk/rucio/",
        "domains": {
            "wan": {
                "read": 0,
            }
        },
    }


@pytest.fixture
def doi_factory() -> "Callable[[], str]":
    """Fixture that returns a function to generate random DOIs."""

    def generate_doi() -> str:
        return '10.1234/' + ''.join(choices(ascii_letters + digits, k=10))  # noqa: S311

    return generate_doi


@pytest.fixture
def db_read_session():
    from rucio.db.sqla.constants import DatabaseOperationType
    from rucio.db.sqla.session import db_session

    """
    Fixture to provide a read-only database session.
    This session is used for read operations and should not modify the database.
    """

    with db_session(DatabaseOperationType.READ) as session:
        yield session


@pytest.fixture
def db_write_session():
    from rucio.db.sqla.constants import DatabaseOperationType
    from rucio.db.sqla.session import db_session

    """
    Fixture to provide a write database session.
    This session is used for write operations and can modify the database.
    """

    with db_session(DatabaseOperationType.WRITE) as session:
        yield session
