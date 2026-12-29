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
from types import SimpleNamespace
from unittest.mock import Mock

import pytest

from rucio.common.plugins import PolicyPackageAlgorithms
from rucio.common.types import InternalAccount, InternalScope
from rucio.core import token as token_core
from rucio.core.request import DirectTransfer
from rucio.core.token import StorageTokenOperation
from rucio.core.token import algorithm as token_algorithm
from rucio.core.token import scope as scope_policy
from rucio.db.sqla.constants import RequestType
from rucio.transfertool import fts3


def test_fts_auth_uses_configured_token_policy(monkeypatch):
    """FTS authentication must use the configured storage-token policy."""
    policy = Mock(return_value='policy-token')
    legacy_request = Mock(return_value='legacy-token')
    monkeypatch.setattr(token_core, 'get_token_for_operation', policy)
    monkeypatch.setattr(fts3, 'request_token', legacy_request, raising=False)
    monkeypatch.setattr(fts3, '_scitags_ids', lambda **kwargs: (None, {}))

    tool = fts3.FTS3Transfertool(
        external_host='https://fts.example.org:8446',
        oidc_support=True,
        vo='def',
    )

    policy.assert_called_once()
    context = policy.call_args.args[0]
    assert context.operation == StorageTokenOperation.FTS_AUTH
    assert context.extras['fts_hostname'] == 'fts.example.org'
    assert context.vo == 'def'
    assert tool.token == 'policy-token'
    assert tool.headers['Authorization'] == 'Bearer policy-token'
    legacy_request.assert_not_called()


@pytest.fixture
def storage_transfer(monkeypatch):
    """A two-source transfer with explicit file and account context, without storage I/O."""
    scope = InternalScope('data', vo='abc')
    account = InternalAccount('transfer-owner', vo='abc')
    request = SimpleNamespace(
        request_id='request-1', scope=scope, name='file.dat', account=account,
        activity='User Subscriptions', request_type=RequestType.TRANSFER,
        byte_count=100, md5='md5', adler32='adler32',
    )
    sources = []
    for index in range(2):
        rse = Mock()
        rse.id = f'source-{index}'
        rse.name = f'SOURCE_{index}'
        rse.is_tape_or_staging_required.return_value = False
        sources.append(SimpleNamespace(rse=rse))
    destination = Mock()
    destination.id = 'destination'
    destination.name = 'DESTINATION'
    destination.is_tape.return_value = False
    transfer = Mock(spec=DirectTransfer)
    transfer.rws = request
    transfer.sources = sources
    transfer.src = sources[0]
    transfer.dst = SimpleNamespace(rse=destination)
    transfer.dest_url = 'davs://destination.example.org/file.dat'
    transfer.source_url.side_effect = lambda source: f'davs://{source.rse.id}.example.org/file.dat'
    monkeypatch.setattr(fts3, '_scitags_ids', lambda **kwargs: (None, {}))
    monkeypatch.setattr(fts3, '_pick_fts_checksum', lambda *args, **kwargs: 'ADLER32:adler32')
    return transfer


@pytest.mark.parametrize('source_count', [1, 2])
@pytest.mark.parametrize('unmanaged', [False, True])
def test_storage_tokens_use_configured_policy(monkeypatch, storage_transfer, source_count, unmanaged):
    """Each source and the destination receive their own policy-selected token."""
    storage_transfer.sources = storage_transfer.sources[:source_count]
    policy = Mock(side_effect=lambda ctx: f'{ctx.operation.value}:{ctx.rse_id}')
    monkeypatch.setattr(token_core, 'get_token_for_operation', policy)
    # Keep old token paths harmless until the production change removes them.
    monkeypatch.setattr(fts3, 'determine_audience_for_rse', Mock(return_value='legacy-audience'), raising=False)
    monkeypatch.setattr(fts3, 'determine_scope_for_rse', Mock(return_value='legacy-scope'), raising=False)
    monkeypatch.setattr(fts3, 'request_token', Mock(return_value='legacy-token'), raising=False)
    monkeypatch.setattr(fts3, 'config_get_bool', lambda section, option, *args, **kwargs: unmanaged if option == 'fts_unmanaged_tokens' else False)
    tool = fts3.FTS3Transfertool('http://fts.example.org', source_strategy='orderly')
    tool.token = 'fts-token'

    file = tool._file_from_transfer(storage_transfer, {'verify_checksum': 'both'})

    assert policy.call_count == source_count + 1
    contexts = [call.args[0] for call in policy.call_args_list]
    assert [(ctx.operation, ctx.rse_id) for ctx in contexts] == [
        *[(StorageTokenOperation.TPC_SOURCE, source.rse.id) for source in storage_transfer.sources],
        (StorageTokenOperation.TPC_DESTINATION, 'destination'),
    ]
    for ctx in contexts:
        assert ctx.did == ('data', 'file.dat')
        assert ctx.account == storage_transfer.rws.account
        assert ctx.vo == 'abc'
        assert ctx.extras['fts_unmanaged_tokens'] is unmanaged
    assert file['source_tokens'] == [f'tpc_source:source-{index}' for index in range(source_count)]
    assert file['destination_tokens'] == ['tpc_destination:destination']
    assert file['sources'] == [f'davs://source-{index}.example.org/file.dat' for index in range(source_count)]
    assert file['destinations'] == ['davs://destination.example.org/file.dat']


@pytest.mark.parametrize('operation,permissions', [
    (StorageTokenOperation.TPC_SOURCE, ['storage.read']),
    (StorageTokenOperation.TPC_DESTINATION, ['storage.modify', 'storage.read']),
    (StorageTokenOperation.CENTRAL_DELETE, ['storage.modify', 'storage.read']),
])
@pytest.mark.parametrize('unmanaged', [False, True])
def test_default_storage_scope_preserves_unmanaged_setting(monkeypatch, operation, permissions, unmanaged):
    """Unmanaged FTS tokens omit offline_access while retaining storage permissions."""
    determine_scope = Mock(return_value='calculated-scope')
    monkeypatch.setattr(scope_policy, 'determine_scope_for_rse', determine_scope)
    context = token_core.StorageTokenContext(
        operation=operation, rse_id='rse-id', extras={'fts_unmanaged_tokens': unmanaged},
    )

    assert scope_policy.TokenScope.default(context) == 'calculated-scope'

    extra_scopes = [] if unmanaged or operation == StorageTokenOperation.CENTRAL_DELETE else ['offline_access']
    determine_scope.assert_called_once_with(
        rse_id='rse-id', parameterized_scopes=permissions, verbatim_scopes=extra_scopes,
    )


def test_certificate_transfer_does_not_request_storage_tokens(monkeypatch, storage_transfer):
    """Transfers without an FTS token retain the existing non-token submission path."""
    policy = Mock()
    monkeypatch.setattr(token_core, 'get_token_for_operation', policy)
    tool = fts3.FTS3Transfertool('http://fts.example.org', source_strategy='orderly')

    file = tool._file_from_transfer(storage_transfer, {'verify_checksum': 'both'})

    policy.assert_not_called()
    assert 'source_tokens' not in file
    assert 'destination_tokens' not in file


@pytest.mark.parametrize('oidc_support', [False, True])
def test_https_authentication_falls_back_to_certificate(monkeypatch, oidc_support):
    """HTTPS uses the configured certificate when token authentication is disabled or unavailable."""
    policy = Mock(return_value=None)
    certificate = Mock(return_value='/tmp/test-client.pem')
    monkeypatch.setattr(token_core, 'get_token_for_operation', policy)
    monkeypatch.setattr(fts3, '_pick_cert_file', certificate)
    monkeypatch.setattr(fts3, '_scitags_ids', lambda **kwargs: (None, {}))
    tool = fts3.FTS3Transfertool('https://fts.example.org', oidc_support=oidc_support, vo='abc')
    assert tool.token is None
    assert tool.cert == ('/tmp/test-client.pem', '/tmp/test-client.pem')
    assert 'Authorization' not in tool.headers
    assert policy.call_count == int(oidc_support)
    certificate.assert_called_once_with(vo='abc')


def test_storage_tokens_use_registered_custom_algorithms(monkeypatch, storage_transfer):
    """Configured audience, scope and request algorithms supply the tokens sent to FTS."""
    # Isolate registration so these test algorithms cannot leak into other tests.
    registry = {kind: dict(functions) for kind, functions in PolicyPackageAlgorithms._ALGORITHMS.items()}
    monkeypatch.setattr(PolicyPackageAlgorithms, '_ALGORITHMS', registry)
    audience = Mock(side_effect=lambda ctx: f'custom-audience:{ctx.rse_id}')
    scope = Mock(side_effect=lambda ctx: f'custom-scope:{ctx.did[1]}')
    request = Mock(side_effect=lambda audience, scope, ctx: f'token:{ctx.rse_id}')
    names = {'token_audience': 'test_audience', 'token_scope': 'test_scope', 'token_request': 'test_request'}
    for cls, name, fn in [
        (token_core.TokenAudience, names['token_audience'], audience),
        (token_core.TokenScope, names['token_scope'], scope),
        (token_core.TokenRequest, names['token_request'], request),
    ]:
        monkeypatch.setattr(cls, '_loaded_policy_modules', True)
        cls.register(name, fn)
    monkeypatch.setattr(token_algorithm, 'config_get', lambda section, option, **kwargs: names[option])
    tool = fts3.FTS3Transfertool('http://fts.example.org', source_strategy='orderly')
    tool.token = 'fts-token'

    payload = tool._file_from_transfer(storage_transfer, {'verify_checksum': 'both'})

    assert payload['source_tokens'] == ['token:source-0', 'token:source-1']
    assert payload['destination_tokens'] == ['token:destination']
    assert audience.call_count == scope.call_count == request.call_count == 3
    for call in request.call_args_list:
        requested_audience, requested_scope, ctx = call.args
        assert requested_audience == f'custom-audience:{ctx.rse_id}'
        assert requested_scope == 'custom-scope:file.dat'
        assert ctx.vo == 'abc'
