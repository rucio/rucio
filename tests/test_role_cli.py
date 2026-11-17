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

import shlex
import signal
import threading
from typing import Optional

import pytest
from click.testing import CliRunner

from rucio.cli.command import main
from rucio.common.exception import RoleNotFound
from rucio.common.utils import generate_uuid
from rucio.tests.common import execute_cli, scope_name_generator

# the errors are checked as the CLI logs them, on a line of their own with the tabulate renderer, which the rich one may wrap
pytestmark = [
    pytest.mark.usefixtures('file_config_mock'),
    pytest.mark.parametrize('file_config_mock', [{'overrides': [('experimental', 'cli', 'tabulate')]}], indirect=True),
]


@pytest.fixture
def new_role(rucio_client):
    """The name of a role the test adds: it is removed afterwards, with its permissions and assignments."""
    # short enough not to be wrapped in the tables of the CLI
    role = 'cli-%s' % generate_uuid()[:8]
    yield role
    try:
        rucio_client.delete_role(role, force=True)
    except RoleNotFound:
        pass


def _answer(cmd: str, answer: str) -> tuple[int, str]:
    """Run a `rucio` command which asks for confirmation, giving it `answer`, and return its exit code and output."""
    previous_sigint = signal.getsignal(signal.SIGINT)
    try:
        result = CliRunner().invoke(main, shlex.split(cmd)[1:], input=f'{answer}\n')
    finally:
        if threading.current_thread() is threading.main_thread():
            signal.signal(signal.SIGINT, previous_sigint)
    return result.exit_code, result.output


def _fails(cmd: str, message: str) -> None:
    """Run a `rucio` command, check that it fails and that it tells `message`."""
    exitcode, out, err = execute_cli(cmd)
    assert exitcode != 0
    assert message in out + err


def _get_role(rucio_client, role) -> Optional[dict]:
    return next((entry for entry in rucio_client.list_roles() if entry['role'] == role), None)


def test_role(rucio_client, new_role):
    """CLI (ROLE): Roles are added, listed, updated and removed."""
    exitcode, out, err = execute_cli(f"rucio role add {new_role} -d 'cli role' -l false")
    assert exitcode == 0, err
    assert f"Role '{new_role}' added." in out

    for cmd in ("rucio role list", "rucio role list --detail"):
        exitcode, out, err = execute_cli(cmd)
        assert exitcode == 0, err
        assert new_role in out

    exitcode, out, err = execute_cli(f"rucio role update {new_role} -d changed -a false")
    assert exitcode == 0, err
    assert f"Role '{new_role}' updated." in out
    role = _get_role(rucio_client, new_role)
    assert (role['description'], role['assignable']) == ('changed', False)

    _fails(f"rucio role update {new_role}", "At least one of --description, --assignable or --locked must be given.")

    exitcode, out, err = execute_cli(f"rucio role remove {new_role}")
    assert exitcode == 0, err
    assert f"Role '{new_role}' deleted." in out
    assert _get_role(rucio_client, new_role) is None


def test_role_unlock(rucio_client, new_role):
    """CLI (ROLE): A locked role is only changed with --force, and unlocking it asks for confirmation."""
    rucio_client.add_role(new_role)

    _fails(f"rucio role update {new_role} -d changed",
           f"Role '{new_role}' is locked, so it cannot be altered. Add --force to bypass the lock, or unlock it first with `rucio role update {new_role} -l false`.")
    assert _get_role(rucio_client, new_role)['description'] is None
    _fails(f"rucio role remove {new_role}", f"Role '{new_role}' is locked, so it cannot be deleted. Add --force to delete it anyway")
    assert _get_role(rucio_client, new_role) is not None

    exitcode, out = _answer(f"rucio role update {new_role} -l false", 'n')
    assert exitcode == 0, out
    assert "Aborted, the role was not updated." in out
    assert _get_role(rucio_client, new_role)['locked']

    exitcode, out = _answer(f"rucio role update {new_role} -l false", 'y')
    assert exitcode == 0, out
    assert f"Role '{new_role}' updated." in out
    assert not _get_role(rucio_client, new_role)['locked']


def test_role_forced_remove(rucio_client, new_role, random_account):
    """CLI (ROLE): A role held by an account is only removed with --force, which shows the account and asks for confirmation."""
    account = random_account.external
    rucio_client.add_role(new_role, locked=False)
    rucio_client.add_account_role(account, new_role)

    _fails(f"rucio role remove {new_role}", f"Role '{new_role}' is still assigned to accounts and cannot be deleted. Add --force to revoke it")
    assert _get_role(rucio_client, new_role) is not None

    exitcode, out = _answer(f"rucio role remove {new_role} --force", 'n')
    assert exitcode == 0, out
    assert account in out and "Aborted, the role was not deleted." in out
    assert _get_role(rucio_client, new_role) is not None

    exitcode, out = _answer(f"rucio role remove {new_role} --force", 'y')
    assert exitcode == 0, out
    assert f"Role '{new_role}' deleted." in out
    assert _get_role(rucio_client, new_role) is None


def test_role_account(rucio_client, new_role, random_account):
    """CLI (ROLE): Roles are assigned to accounts, listed by role, by account or for the issuer, given new dates and removed."""
    account = random_account.external
    rucio_client.add_role(new_role, locked=False)

    exitcode, out, err = execute_cli(f"rucio role account add {new_role} {account} --expires-at 2099-01-01")
    assert exitcode == 0, err
    assert f"Added role '{new_role}' to account '{account}', expiring at 2099-01-01 00:00:00." in out

    for cmd, listed in ((f"rucio role account list -r {new_role}", account), (f"rucio role account list -a {account}", new_role),
                        (f"rucio role account list -a {account} --detail", new_role), ("rucio role account list --me", rucio_client.account)):
        exitcode, out, err = execute_cli(cmd)
        assert exitcode == 0, err
        assert listed in out
    for cmd, message in (("rucio role account list", "Exactly one of -a/--account, -r/--role or --me must be given."),
                         (f"rucio role account list -r {new_role} --me", "Exactly one of -a/--account, -r/--role or --me must be given."),
                         (f"rucio role account list -r {new_role} --detail", "--detail can only be used with -a/--account or --me.")):
        _fails(cmd, message)

    exitcode, out, err = execute_cli(f"rucio role account update {new_role} {account} --expires-at none")
    assert exitcode == 0, err
    assert f"Role '{new_role}' for account '{account}' does not expire any more." in out
    assert rucio_client.list_role_accounts(new_role)[0]['expires_at'] is None
    exitcode, out, err = execute_cli(f"rucio role account update {new_role} {account} --activates-at 2099-01-01 --expires-at 2099-01-02")
    assert exitcode == 0, err
    assert f"Role '{new_role}' for account '{account}' is now active from 2099-01-01 00:00:00." in out
    assert f"Role '{new_role}' for account '{account}' now expires at 2099-01-02 00:00:00." in out
    _fails(f"rucio role account update {new_role} {account}", "At least one of '--activates-at' or '--expires-at' must be given.")

    exitcode, out, err = execute_cli(f"rucio role account remove {new_role} {account}")
    assert exitcode == 0, err
    assert f"Removed role '{new_role}' from account '{account}'." in out
    assert rucio_client.list_role_accounts(new_role) == []

    # a role which is not assignable is only assigned or removed with --force
    rucio_client.update_role(new_role, assignable=False)
    _fails(f"rucio role account add {new_role} {account}",
           f"Role '{new_role}' is not assignable, so it cannot be assigned to account '{account}'. Add --force to bypass this.")
    exitcode, _, err = execute_cli(f"rucio role account add {new_role} {account} --force")
    assert exitcode == 0, err
    _fails(f"rucio role account remove {new_role} {account}",
           f"Role '{new_role}' is not assignable, so it cannot be removed from account '{account}'. Add --force to bypass this.")
    exitcode, _, err = execute_cli(f"rucio role account remove {new_role} {account} --force")
    assert exitcode == 0, err


def test_role_permission(rucio_client, new_role):
    """CLI (ROLE): DID permissions are set, listed and removed, a wildcard scope pattern asking for confirmation."""
    rucio_client.add_role(new_role, locked=False)

    exitcode, out, err = execute_cli(f"rucio role permission did add {new_role} 'mock:cli*' w")
    assert exitcode == 0, err
    assert "w implies r: stored rw- on mock:cli*." in out

    exitcode, out, err = execute_cli(f"rucio role permission list {new_role}")
    assert exitcode == 0, err
    assert 'mock:cli*' in out and 'rw-' in out

    exitcode, out = _answer(f"rucio role permission did add {new_role} 'mock*' r", 'n')
    assert exitcode == 0, out
    assert "Skipped DID pattern 'mock*:*', no permission was set on it." in out
    assert [permission['did_pattern'] for permission in rucio_client.list_role_permissions(new_role)] == ['mock:cli*']

    _fails(f"rucio role permission did remove {new_role} 'mock:other*'", f"Role '{new_role}' has no DID permission on mock:other*. Its DID permissions are on: mock:cli*.")

    # removing a pattern gives its DIDs back to the wider pattern of the role, if any
    rucio_client.add_role_permission(new_role, 'did', {'did_pattern': 'mock:*', 'operations': ['delete']})
    exitcode, out, err = execute_cli(f"rucio role permission did remove {new_role} 'mock:cli*'")
    assert exitcode == 0, err
    assert f"Removed rw- on mock:cli* from role '{new_role}': the DIDs it matched are decided by mock:* (rwd) again." in out
    exitcode, out, err = execute_cli(f"rucio role permission did remove {new_role} 'mock:*'")
    assert exitcode == 0, err
    assert f"Removed rwd on mock:* from role '{new_role}': the DIDs it matched are no longer granted anything by this role through a DID permission." in out

    exitcode, out, err = execute_cli(f"rucio role permission list {new_role}")
    assert exitcode == 0, err
    assert f"No permission associated with role '{new_role}'." in out

    _fails(f"rucio role permission did remove {new_role} 'mock:cli*'", f"Role '{new_role}' has no DID permission on mock:cli*.")

    # a locked role is only given permissions with --force
    rucio_client.update_role(new_role, locked=True)
    _fails(f"rucio role permission did add {new_role} 'mock:cli*' r",
           f"Role '{new_role}' is locked, so it cannot be altered. Add --force to bypass the lock, or unlock it first with `rucio role update {new_role} -l false`.")
    exitcode, _, err = execute_cli(f"rucio role permission did add {new_role} 'mock:cli*' r --force")
    assert exitcode == 0, err


def test_role_permission_list_detail(rucio_client, root_account, new_role):
    """CLI (ROLE): With --detail, the permissions on a wildcard scope pattern list the scopes it currently matches."""
    scope = scope_name_generator()
    rucio_client.add_scope(account=root_account.external, scope=scope)
    rucio_client.add_role(new_role, locked=False)
    rucio_client.add_role_permission(new_role, 'did', {'did_pattern': f'{scope[:-1]}*:*', 'operations': ['read']})
    rucio_client.add_role_permission(new_role, 'did', {'did_pattern': 'nosuchscope*:*', 'operations': ['read']})

    exitcode, out, err = execute_cli(f"rucio role permission list {new_role}")
    assert exitcode == 0, err
    assert f'{scope}:*' not in out and 'no scope currently matches' not in out

    exitcode, out, err = execute_cli(f"rucio role permission list {new_role} --detail")
    assert exitcode == 0, err
    assert f'{scope}:*' in out and '(no scope currently matches)' in out
