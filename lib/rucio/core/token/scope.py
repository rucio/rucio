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

from collections.abc import Callable
from re import sub
from typing import TYPE_CHECKING

from rucio.common.exception import InvalidRequest
from rucio.core.rse import determine_scope_for_rse
from rucio.core.token.algorithm import TokenPolicyAlgorithm
from rucio.core.token.context import StorageTokenContext, StorageTokenOperation

if TYPE_CHECKING:
    from rucio.common.constants import POLICY_ALGORITHM_TYPES_LITERAL


def normalize_scope_path(path: str) -> str:
    return '/' + sub('/+', '/', path).lstrip('/')


_RSE_SCOPE_BY_OPERATION: dict[StorageTokenOperation, tuple[list[str], list[str]]] = {
    StorageTokenOperation.TPC_SOURCE: (['storage.read'], ['offline_access']),
    StorageTokenOperation.TPC_DESTINATION: (['storage.modify', 'storage.read'], ['offline_access']),
    StorageTokenOperation.CENTRAL_DELETE: (['storage.modify', 'storage.read'], []),
}


class TokenScope(TokenPolicyAlgorithm[Callable[[StorageTokenContext], str]]):

    _algorithm_type: "POLICY_ALGORITHM_TYPES_LITERAL" = 'token_scope'

    @staticmethod
    def default(ctx: StorageTokenContext) -> str:
        if ctx.operation == StorageTokenOperation.FTS_AUTH:
            return 'fts'
        spec = _RSE_SCOPE_BY_OPERATION.get(ctx.operation)
        if spec is None:
            raise InvalidRequest(f'Unsupported storage token operation: {ctx.operation}')
        if ctx.rse_id is None:
            raise InvalidRequest(f'rse_id is required for operation {ctx.operation}')
        parameterized_scopes, verbatim_scopes = spec
        if ctx.extras.get('fts_unmanaged_tokens', False) and ctx.operation in (StorageTokenOperation.TPC_SOURCE, StorageTokenOperation.TPC_DESTINATION):
            verbatim_scopes = [scope for scope in verbatim_scopes if scope != 'offline_access']
        return determine_scope_for_rse(
            rse_id=ctx.rse_id,
            parameterized_scopes=parameterized_scopes,
            verbatim_scopes=verbatim_scopes,
        )


TokenScope._module_init()
