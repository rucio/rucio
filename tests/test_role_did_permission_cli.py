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

import click
import pytest
from click.testing import CliRunner

from rucio.cli import role as cli_role
from rucio.cli.role import IDENTIFIER_COLUMN, IDENTIFIER_CONTINUATION, OPERATIONS, OPTIONAL_DATE, PARAMETER_COLUMN, break_identifier, did_add, format_table
from rucio.common.types import InternalScope
from rucio.core import role as core_role

# what the server stores for the operations given: each includes the ones before it
STORED = {'read': ['read'], 'write': ['read', 'write'], 'delete': ['read', 'write', 'delete']}


class _Client:
    """Stands for the role client: it stores the DID permissions of one role as the server does."""

    def __init__(self, permissions):
        self.permissions = dict(permissions)

    def list_role_permissions(self, role):
        return [{'type': 'did', 'did_pattern': did_pattern, 'operations': operations} for did_pattern, operations in self.permissions.items()]

    def add_role_permission(self, role, permission_type, parameters, force=False):
        self.permissions[parameters['did_pattern']] = sorted({stored for operation in parameters['operations'] for stored in STORED[operation]},
                                                             key=['read', 'write', 'delete'].index)


@pytest.mark.parametrize(('operations', 'notice'), [
    ('r', None),
    ('rw', None),
    ('w', "w implies r: stored rw- on atlas:raw*."),
    ('d', "d implies r and w: stored rwd on atlas:raw*."),
    ('wd', "d implies r: stored rwd on atlas:raw*."),
    ('none', None),
    ('NoNe', None),
])
def test_did_add_tells_the_stored_operations(operations, notice):
    """CLI (ROLE): adding a DID permission tells the operations stored when the server completes those given"""
    result = CliRunner().invoke(did_add, ['user', 'atlas:raw*', operations], obj=SimpleNamespace(client=_Client({})))
    assert result.exit_code == 0, result.output
    lines = result.output.splitlines()
    assert (notice in lines) if notice else not any('implies' in line for line in lines)


def test_did_add_warns_with_the_stored_operations():
    """CLI (ROLE): the replaced operations and those withdrawn from a wider pattern are told as stored"""
    client = _Client({'atlas:*': ['read', 'write', 'delete'], 'atlas:raw*': ['read']})
    result = CliRunner().invoke(did_add, ['user', 'atlas:raw*', 'w'], obj=SimpleNamespace(client=client))
    assert result.exit_code == 0, result.output
    assert result.output.splitlines() == [
        "w implies r: stored rw- on atlas:raw*.",
        "Replaced r-- by rw- on atlas:raw*.",
        "Set rw- on atlas:raw* for role 'user'.",
        "Warning: atlas:raw* (rw-) is more specific than atlas:* (rwd), so it decides the DIDs it matches instead: d withdrawn from them within role 'user'.",
    ]


@pytest.mark.parametrize('value', ['none', 'None', 'NONE', ' NoNe '])
def test_optional_date_none_means_no_date(value):
    """CLI (ROLE): 'none', in any case, gives no date, as for the other rucio commands"""
    assert OPTIONAL_DATE.convert(value, None, None) is None


@pytest.mark.parametrize('value', ['never', 'null', ''])
def test_optional_date_rejects_other_keywords(value):
    """CLI (ROLE): only 'none' stands for no date"""
    with pytest.raises(click.BadParameter):
        OPTIONAL_DATE.convert(value, None, None)


# DID patterns as given on the command line, of every rank: scope patterns, whole scopes, name patterns and single DIDs
GIVEN_PATTERNS = ['*', '*:*', 'da*', 'data*:*', 'data', 'dat:*', 'data:*', 'data2:*', ' data:r* ', 'data:raw*', 'data:raw1', 'data:raw', 'data:x*', 'other:raw*']


def test_did_patterns_as_the_server():
    """CLI (ROLE): The CLI stores and ranks the DID patterns as the server does, to tell which one decides a DID"""
    patterns = [core_role._validate_did_pattern(given) for given in GIVEN_PATTERNS]
    assert [cli_role._normalize_did_pattern(given) for given in GIVEN_PATTERNS] == patterns
    assert [cli_role._did_pattern_specificity(pattern) for pattern in patterns] == [core_role._did_pattern_specificity(pattern) for pattern in patterns]


def _matched(did_pattern):
    """Scopes and DIDs telling apart what the DID patterns match: for each part of a pattern, the value it fixes and one going further."""
    scope_part, _, name_part = did_pattern.partition(':')
    scopes = {scope_part.rstrip('*') + suffix for suffix in ('', 'zz')} - {''}
    names = {name_part.rstrip('*') + suffix for suffix in ('', 'zz')} - {''} | ({None} if name_part == '*' else set())
    return [(InternalScope(scope), name) for scope in scopes for name in names]


def test_did_pattern_covers_as_the_server():
    """CLI (ROLE): A DID pattern covers another when the server would match every DID of the other with it, the other being more specific"""
    patterns = list(dict.fromkeys(core_role._validate_did_pattern(given) for given in GIVEN_PATTERNS))
    samples = [sample for pattern in patterns for sample in _matched(pattern)]
    covered = []
    for wider in patterns:
        for narrower in patterns:
            expected = (core_role._did_pattern_specificity(wider) < core_role._did_pattern_specificity(narrower)
                        and all(core_role._did_pattern_matches(scope, name, wider)
                                for scope, name in samples if core_role._did_pattern_matches(scope, name, narrower)))
            assert cli_role._did_pattern_covers(wider, narrower) is expected, (wider, narrower)
            covered += [(wider, narrower)] if expected else []
    # the comparison is not vacuous: patterns covering others, at every rank, are found
    assert {('*:*', 'data:raw1'), ('data*:*', 'data:*'), ('data:*', 'data:raw*'), ('data:r*', 'data:raw*'), ('data:raw*', 'data:raw1')} <= set(covered)


@pytest.mark.parametrize(('value', 'operations'), [
    ('r', ['read']),
    ('wr', ['read', 'write']),
    ('dwr', ['read', 'write', 'delete']),
    ('rr', ['read']),
    ('d', ['delete']),
    ('NONE', []),
])
def test_operations_as_letters(value, operations):
    """CLI (ROLE): The operations are letters in any order, deduplicated and in canonical order, or 'none' in any case"""
    assert [operation.value for operation in OPERATIONS.convert(value, None, None)] == operations


@pytest.mark.parametrize(('value', 'message'), [
    ('', 'no operation given'),
    ('rw-', 'give the operations as letters only'),
    ('rx', "'x' not being one"),
    ('read', "'e', 'a' not being one"),
])
def test_operations_rejected(value, message):
    """CLI (ROLE): The dashes listed by `role permission list`, other letters and no letter at all are refused, telling why"""
    with pytest.raises(click.BadParameter, match=message):
        OPERATIONS.convert(value, None, None)


IDENTIFIER = 'physics:calib.00456789._0001.data'


@pytest.mark.parametrize('width', [12, 16, 20, len(IDENTIFIER)])
def test_break_identifier(width):
    """CLI (ROLE): An identifier too long for its column is broken into lines fitting it, marked as continued, preferably after a separator"""
    lines = break_identifier(IDENTIFIER, width)
    assert all(len(line) <= width for line in lines)
    assert all(line.endswith(IDENTIFIER_CONTINUATION) for line in lines[:-1])
    assert ''.join(line[:-1] for line in lines[:-1]) + lines[-1] == IDENTIFIER
    assert (len(lines) == 1) is (width == len(IDENTIFIER))


def test_break_identifier_after_separator():
    """CLI (ROLE): An identifier is broken after its last separator fitting on the line, if it is in the second half of the line"""
    assert break_identifier(IDENTIFIER, 20) == ['physics:calib.' + IDENTIFIER_CONTINUATION, '00456789._0001.data']


def test_format_table_fits_the_width():
    """CLI (ROLE): A table wider than the terminal narrows its columns, breaking the identifiers, the rows staying aligned"""
    rows = [['did', IDENTIFIER, 'rw-'], ['did', 'data:*', 'r--']]
    wide = format_table([(['TYPE', 'IDENTIFIER', 'OPERATION(S)'], rows)], {1: IDENTIFIER_COLUMN, 2: PARAMETER_COLUMN}, width=200)
    assert len({len(line) for line in wide.splitlines()}) == 1 and IDENTIFIER in wide

    narrow = format_table([(['TYPE', 'IDENTIFIER', 'OPERATION(S)'], rows)], {1: IDENTIFIER_COLUMN, 2: PARAMETER_COLUMN}, width=45)
    lines = narrow.splitlines()
    assert {len(line) for line in lines} == {45}
    identifier_cells = [line.split('|')[2].strip() for line in lines if line.startswith('| ') and 'IDENTIFIER' not in line]
    assert ''.join(cell.rstrip(IDENTIFIER_CONTINUATION) for cell in identifier_cells[:-1]) == IDENTIFIER
