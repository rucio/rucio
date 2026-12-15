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

import json
import os
import re
import tempfile
from typing import TYPE_CHECKING

import pytest
from click.testing import CliRunner

from rucio.cli.command import main as rucio_cli
from rucio.cli.utils import StrOrBoolType
from rucio.common.exception import RucioException
from rucio.common.utils import generate_uuid
from rucio.tests.common import account_name_generator, execute, execute_cli, file_generator, rse_name_generator, scope_name_generator, with_each_cli_renderer

if TYPE_CHECKING:
    from rucio.common.types import FileToUploadDict


@pytest.mark.noparallel(reason='Modifies the configuration file')
@with_each_cli_renderer
def test_main_args(file_config_mock):
    specify_account = "rucio --account root --auth-strategy userpass whoami"
    exitcode, out, err = execute_cli(specify_account)
    assert exitcode == 0
    assert "This method is being deprecated" not in err
    assert "root" in out

    specify_not_real_account = "rucio --account foo --auth-strategy userpass whoami"
    exitcode, out, err = execute_cli(specify_not_real_account)
    assert exitcode == 1
    assert "CannotAuthenticate" in err

    # Ensure non-exist commands don't throw the deprecation error
    non_existent_cmd = "rucio lfkdl --slkfdj 1"
    _, _, err = execute_cli(non_existent_cmd)
    assert "This method is being deprecated" not in err

    import configparser
    cfg = configparser.ConfigParser()
    cfg['database'] = {"default": "postgresql+psycopg://rucio:secret@ruciodb/rucio", "schema": ""}
    cfg["client"] = {"rucio_host": "", "auth_host": "", "auth_type": "", "username": "", "password": ""}

    # Set to a non-existent config path
    current_config = os.environ.get('RUCIO_CONFIG')
    fake_config = "/NoConfigHere.cfg"
    with open(fake_config, "w") as f:
        cfg.write(f)
    os.environ['RUCIO_CONFIG'] = fake_config
    exitcode, _, err = execute("rucio whoami")
    if current_config is not None:
        os.environ['RUCIO_CONFIG'] = current_config
    else:
        os.environ.pop("RUCIO_CONFIG")

    assert exitcode != 0
    assert "ERROR" in err


@with_each_cli_renderer
def test_help_menus(file_config_mock):
    """Verify help menus"""
    runner = CliRunner()
    result = runner.invoke(rucio_cli, ["--help"], catch_exceptions=False)
    assert result.exit_code == 0
    assert "ERROR" not in result.output
    out = result.output.split("\n")
    commands = [cmd.split(" ") for cmd in out[out.index("Commands:") + 1:] if len(cmd) > 3]  # command has two spaces in front of it
    commands = [cmd[2] for cmd in commands]

    for command in commands:
        result = runner.invoke(rucio_cli, [command, "--help"], catch_exceptions=False)
        assert result.exit_code == 0, f"Command {command} --help failed"  # Included for debugging purposes

        result = runner.invoke(rucio_cli, [command, "-h"], catch_exceptions=False)
        assert result.exit_code == 0, f"Command {command} -h failed"

        # test the subcommands/operations as well
        out = result.output.split("\n")
        try:
            subcommands = [cmd.split(" ") for cmd in out[out.index("Commands:") + 1:] if len(cmd) > 3]
            subcommands = [cmd[2] for cmd in subcommands]
            for subcommand in subcommands:
                menu = f"rucio {command} {subcommand} --help"
                result = runner.invoke(rucio_cli, [command, subcommand, "--help"], catch_exceptions=False)
                assert result.exit_code == 0, f"Command {menu} failed"  # Included for debugging purposes

                menu = f"rucio {command} {subcommand} -h"
                result = runner.invoke(rucio_cli, [command, subcommand, "-h"], catch_exceptions=False)
                assert result.exit_code == 0, f"Command {menu} -h failed"

        except ValueError:  # "Commands:" not in list
            continue


@pytest.mark.skipif(os.environ.get('POLICY') == 'atlas', reason='ATLAS config does not allow for CLI modification')
@pytest.mark.noparallel(reason='Modifies the configuration file')
@with_each_cli_renderer
def test_setting_command_options(rucio_client, file_config_mock):
    # Show removing an option does not allow you to use it
    rucio_client.set_config_option("cli", "endpoints_remove", "account")
    try:
        cmd = "rucio account --help"
        exitcode, _, err = execute(cmd)
        print(err)
        assert exitcode == 1

    finally:
        # teardown
        rucio_client.delete_config_section("cli")

    # Show adding that option back in lets you use it
    # lifetime-exception is a non-default option
    rucio_client.set_config_option("cli", "endpoints_add", "lifetime-exception")
    try:
        cmd = "rucio lifetime-exception --help"
        exitcode, _, _ = execute(cmd)
        assert exitcode == 0
    finally:
        rucio_client.delete_config_section("cli")

    # Show replacing the whole thing only lets you use that option
    rucio_client.set_config_option("cli", "endpoints", "config")
    try:
        cmd = "rucio ping --help"
        exitcode, _, err = execute(cmd)
        print(err)
        assert exitcode == 0

        cmd = "rucio config --help"
        exitcode, _, err = execute(cmd)
        print(err)
        assert exitcode == 0

        cmd = "rucio account --help"
        exitcode, _, _ = execute(cmd)
        assert exitcode == 1
    finally:
        rucio_client.delete_config_section("cli")

    # Raise a non-implemented when trying to use a command that has no implementation
    rucio_client.set_config_option("cli", "endpoints_add", "not-a-real-command")
    try:
        cmd = "rucio not-a-real-command --help"
        exitcode, _, err = execute(cmd)
        assert exitcode == 1

        cmd = "rucio ping --help"
        exitcode, _, err = execute(cmd)
        assert exitcode == 1
    finally:
        rucio_client.delete_config_section("cli")


@with_each_cli_renderer
def test_account(rucio_client, file_config_mock):
    new_account = account_name_generator()
    command = f"rucio account add {new_account} USER"
    exitcode, _, err = execute_cli(command)
    assert exitcode == 0
    assert "ERROR" not in err
    assert new_account in [account["account"] for account in rucio_client.list_accounts()]

    update_email = "jdoe@cern.ch"
    command = f"rucio account update {new_account} --email {update_email}"
    exitcode, _, err = execute_cli(command)
    assert exitcode == 0
    assert "ERROR" not in err
    assert update_email == [account["email"] for account in rucio_client.list_accounts() if account["account"] == new_account][0]

    command = "rucio account list"
    exitcode, out, err = execute_cli(command)
    assert exitcode == 0
    assert "ERROR" not in err
    assert new_account in out

    command = f"rucio account show {new_account}"
    exitcode, out, err = execute_cli(command)
    assert exitcode == 0
    assert "ERROR" not in err
    assert new_account in out

    command = f"rucio account remove {new_account}"
    exitcode, out, err = execute_cli(command)
    assert exitcode == 0
    assert "ERROR" not in err
    assert new_account not in [account["account"] for account in rucio_client.list_accounts()]

    # Test account banning
    tmp_account = account_name_generator()
    execute_cli(f"rucio account add {tmp_account} USER")

    cmd = f"rucio account update {tmp_account} --ban"
    exitcode, _, new_ban_log = execute_cli(cmd)
    assert exitcode == 0
    assert "ERROR" not in new_ban_log

    cmd = f"rucio account update {tmp_account} --unban"
    exitcode, _, new_unban_log = execute_cli(cmd)
    assert exitcode == 0
    assert "ERROR" not in new_unban_log


@with_each_cli_renderer
def test_account_attribute(jdoe_account, file_config_mock):
    fake_key = generate_uuid()[:15]
    cmd = f"rucio account attribute set {jdoe_account} --key test_{fake_key}_key --value True"
    exitcode, _, log = execute_cli(cmd)
    assert exitcode == 0
    assert "ERROR" not in log

    cmd = f"rucio -v account attribute set {jdoe_account} --key test_{fake_key}_key --value False"
    exitcode, _, log = execute_cli(cmd)
    assert exitcode == 0
    assert "ERROR" not in log
    assert f"test_{fake_key}_key already exists" in log

    cmd = f"rucio account attribute list {jdoe_account}"
    exitcode, out, err = execute_cli(cmd)
    print(err)
    assert exitcode == 0
    assert "ERROR" not in err
    assert f"test_{fake_key}_key" in out

    cmd = f"rucio account attribute unset {jdoe_account} --key test_{fake_key}_key"
    exitcode, _, err = execute_cli(cmd)
    assert exitcode == 0
    assert "ERROR" not in err

    cmd = f"rucio -v account attribute list {jdoe_account}"
    exitcode, out, err = execute_cli(cmd)
    assert exitcode == 0
    assert "ERROR" not in err
    assert f"test_{fake_key}_key" not in out


@with_each_cli_renderer
def test_account_identities(rucio_client, file_config_mock):
    tmp_account = account_name_generator()
    execute_cli(f"rucio account add {tmp_account} USER")

    cmd = "rucio account identity list"
    exitcode, _, _ = execute_cli(cmd)
    assert exitcode == 2  # Error raised when account is not included

    cmd = f"rucio account identity list {tmp_account}"
    _, _, err = execute_cli(cmd)
    assert "ERROR" not in err

    email = "anon@email.com"
    cmd = f"rucio account identity add {tmp_account} --type GSS --email {email} --id {email}"
    _, _, err = execute_cli(cmd)
    assert "ERROR" not in err
    id = [account for account in rucio_client.list_identities(tmp_account) if account["type"] == "GSS"][0]
    assert id["email"] == email
    assert id["identity"] == email

    cmd = f"rucio account identity list {tmp_account}"
    _, out, err = execute_cli(cmd)
    assert "ERROR" not in err
    assert email in out

    cmd = f"rucio account identity add --account {tmp_account} --type NotAType --email {email} --id {email}"
    exitcode, _, _ = execute_cli(cmd)
    assert exitcode == 1


@with_each_cli_renderer
def test_account_limit(jdoe_account, rucio_client, file_config_mock):
    jdoe_account = jdoe_account.external
    mock_rse = "MOCK"

    bytes_limit = 10
    cmd = f"rucio account limit set {jdoe_account} --rse {mock_rse} --bytes {bytes_limit}"
    _, _, set_log = execute_cli(cmd)
    assert "ERROR" not in set_log
    assert bytes_limit == rucio_client.get_account_limits(jdoe_account, mock_rse, locality="local")[mock_rse]

    cmd = f"rucio -v account limit list {jdoe_account} --rse {mock_rse}"
    _, out, err = execute_cli(cmd)
    assert "ERROR" not in err
    assert mock_rse in out

    cmd = f"rucio account limit unset {jdoe_account} --rse {mock_rse}"
    _, _, rm_log = execute_cli(cmd)
    assert "ERROR" not in rm_log
    assert rucio_client.get_account_limits(jdoe_account, mock_rse, locality="local")[mock_rse] is None

    cmd = f"rucio account limit set {jdoe_account} --rse {mock_rse} --bytes {bytes_limit} --locality NotAnOption"
    exitcode, _, _ = execute_cli(cmd)
    assert exitcode == 1  # Fails bc locality is limited to local or global


@pytest.mark.noparallel(reason='Changes config settings')
@with_each_cli_renderer
def test_config(file_config_mock):
    cmd = "rucio config list"  # Basic - this command works
    exitcode, _, err = execute_cli(cmd)
    assert exitcode == 0
    assert "ERROR" not in err

    section = "mock" + str(generate_uuid())
    option = "mock" + str(generate_uuid())[:8]
    value = "mock" + str(generate_uuid())[:8]

    cmd = f"rucio config set --section {section} --key {option} --value {value}"
    exitcode, _, err = execute_cli(cmd)
    assert exitcode == 0
    assert "ERROR" not in err

    exitcode, out, err = execute_cli(f"rucio config list --section {section} --key {option}")
    assert exitcode == 0
    assert "ERROR" not in err
    assert f"[{section}]" in out
    assert f"{option}={value}" in out
    assert option in out

    # But you can set a different option over it, logs a warning
    cmd = f"rucio -v config set --section {section} --key {option} --value {value}2"
    exitcode, out, err = execute_cli(cmd)
    assert "ERROR" not in err
    assert f"{section}.{option} already exists" in err

    exitcode, out, err = execute_cli(f"rucio config list --section {section} --key {option}")
    assert exitcode == 0
    assert "ERROR" not in err
    assert value + '2' in out

    cmd = f"rucio config unset --section {section} --key {option}"
    exitcode, _, err = execute_cli(cmd)
    assert exitcode == 0
    assert "ERROR" not in err

    exitcode, out, err = execute_cli("rucio config list")
    assert exitcode == 0
    assert "ERROR" not in err
    assert value not in out
    assert value + '2' not in out
    assert option not in out


@with_each_cli_renderer
def test_did(rucio_client, root_account, file_config_mock):
    scope = scope_name_generator()
    rucio_client.add_scope(account=root_account.external, scope=scope)
    dataset = file_generator().split("/")[-1]
    rucio_client.add_did(scope=scope, name=dataset, did_type="dataset")
    container = file_generator().split("/")[-1]
    rucio_client.add_did(scope=scope, name=container, did_type="container")

    cmd = f"rucio did list {scope}:*"
    exitcode, _, err = execute_cli(cmd)
    assert exitcode == 0
    assert "ERROR" not in err

    cmd = f"rucio did list {scope}:* --short"
    exitcode, stdout, err = execute_cli(cmd)
    assert exitcode == 0
    assert "ERROR" not in err

    lines = [line.strip() for line in stdout.split("\n") if line.strip()]
    pattern = re.compile(rf"^{scope}:.+$")
    assert all(pattern.match(line) for line in lines), f"All lines should follow the {scope}:name pattern"
    assert f"{scope}:{dataset}" in lines, f"Expected {scope}:{dataset} in list with short option"
    assert f"{scope}:{container}" in lines, f"Expected {scope}:{container} in list with short option"

    cmd = f"rucio did update --touch {scope}:{dataset}"
    exitcode, _, err = execute_cli(cmd)
    assert exitcode == 0
    assert "ERROR" not in err

    cmd = f"rucio did list {scope}:* --filter type=all"
    exitcode, out, err = execute_cli(cmd)
    assert exitcode == 0
    assert f"{scope}:{dataset}" in out
    assert "ERROR" not in err

    cmd = f"rucio did show {scope}:{dataset}"
    exitcode, out, err = execute_cli(cmd)
    assert exitcode == 0
    assert "ERROR" not in err
    assert dataset in out  # At least list the name properly

    # Add the collection DIDs
    scope = scope_name_generator()
    rucio_client.add_scope(account=root_account.external, scope=scope)
    dataset = file_generator().split("/")[-1]

    cmd = f"rucio did add --type container {scope}:{dataset}"
    exitcode, _, err = execute_cli(cmd)
    assert exitcode == 0
    assert "ERROR" not in err
    assert dataset in [dataset for dataset in rucio_client.list_dids(scope=scope, filters=[], did_type="container")]

    scope = scope_name_generator()
    rucio_client.add_scope(account=root_account.external, scope=scope)
    dataset = file_generator().split("/")[-1]

    cmd = f"rucio did add --type dataset {scope}:{dataset}"
    exitcode, _, err = execute_cli(cmd)
    assert exitcode == 0
    assert "ERROR" not in err
    assert dataset in [dataset for dataset in rucio_client.list_dids(scope=scope, filters=[], did_type="dataset")]


@with_each_cli_renderer
def test_did_content(root_account, rucio_client, file_config_mock):
    scope = scope_name_generator()
    rucio_client.add_scope(account=root_account.external, scope=scope)
    dataset = file_generator().split("/")[-1]
    rucio_client.add_did(scope=scope, name=dataset, did_type="dataset")
    container = file_generator().split("/")[-1]
    rucio_client.add_did(scope=scope, name=container, did_type="container")

    cmd = f"rucio did content add {scope}:{dataset} --to-did {scope}:{container}"
    exitcode, _, err = execute_cli(cmd)
    assert exitcode == 0
    assert "ERROR" not in err

    cmd = f"rucio did content list {scope}:{container}"
    exitcode, out, err = execute_cli(cmd)
    assert exitcode == 0
    assert "ERROR" not in err
    assert dataset in out

    # Verify dids are required for list/history is enforced
    cmd = "rucio did content list"
    exitcode, out, err = execute_cli(cmd)
    assert exitcode == 2

    cmd = "rucio did content history"
    exitcode, out, err = execute_cli(cmd)
    assert exitcode == 2

    execute_cli(f"rucio did content remove {scope}:{dataset} --from-did {scope}:{container}")

    cmd = f"rucio did content history {scope}:{container}"
    exitcode, out, err = execute_cli(cmd)
    assert exitcode == 0
    assert "ERROR" not in err
    assert dataset in out

    cmd = f"rucio did update --close {scope}:{container}"
    exitcode, out, err = execute_cli(cmd)
    assert exitcode == 0
    assert "ERROR" not in err

    # Verify it has been closed
    cmd = f"rucio did content add {scope}:{dataset} --to-did {scope}:{container}"
    _, _, err = execute_cli(cmd)
    assert "ERROR" in err

    cmd = f"rucio did update  --open {scope}:{container}"
    exitcode, _, err = execute_cli(cmd)
    assert exitcode == 0
    assert "ERROR" not in err

    # Verify is has been re-opened
    cmd = f"rucio did content add {scope}:{dataset} --to-did {scope}:{container}"
    exitcode, _, err = execute_cli(cmd)
    assert exitcode == 0
    assert "ERROR" not in err

    cmd = f"rucio did list --parent {scope}:{dataset}"
    exitcode, out, err = execute_cli(cmd)
    assert exitcode == 0
    assert container in out

    cmd = f"rucio did content remove {scope}:{dataset} --from-did {scope}:{container}"
    exitcode, _, err = execute_cli(cmd)
    assert exitcode == 0
    assert "ERROR" not in err

    cmd = f"rucio did list --parent {scope}:{dataset}"
    exitcode, out, err = execute_cli(cmd)
    assert exitcode == 0
    assert container not in out  # Only checks for output not err, upstream error with mistaking claim scopes dne


@with_each_cli_renderer
def test_did_metadata(rucio_client, root_account, file_config_mock):
    scope = scope_name_generator()
    rucio_client.add_scope(account=root_account.external, scope=scope)
    dataset = file_generator().split("/")[-1]
    rucio_client.add_did(scope=scope, name=dataset, did_type="dataset")

    metadata_value = f"mock_{generate_uuid()[:15]}"
    cmd = f"rucio did metadata set {scope}:{dataset} --key project --value {metadata_value}"
    exitcode, _, err = execute_cli(cmd)
    assert exitcode == 0
    assert "ERROR" not in err
    assert metadata_value in [value for value in rucio_client.get_metadata(scope=scope, name=dataset).values()]

    cmd = f"rucio did metadata list {scope}:{dataset}"
    exitcode, out, err = execute_cli(cmd)
    assert exitcode == 0
    assert "ERROR" not in err
    assert metadata_value in out

    # NOTE - This cannot be done in the current dataset - throws a notimplementederror
    # cmd = f"rucio -v did metadata remove --did {scope}:{dataset} --key project"
    # exitcode, _, err = execute_cli(cmd)
    # print(err)
    # assert exitcode == 0
    # assert "ERROR" not in err
    # assert metadata_value not in [value for value in rucio_client.get_metadata(scope=scope, name=dataset).values()]


@with_each_cli_renderer
def test_upload_download(file_config_mock):
    # DID upload/download not tested for implementation as their tests are identical to the base rucio bin versions
    cmd = "rucio upload there-is-not-a-file-here --rse mock"
    exitcode, _, _ = execute_cli(cmd)
    assert exitcode != 2  # Failure is not due to the command structure

    cmd = "rucio download fake:fake --dir ."
    exitcode, _, _ = execute_cli(cmd)
    assert exitcode != 2  # Failure is not due to the command structure


@pytest.mark.noparallel(reason='Modifies the configuration file')
@with_each_cli_renderer
def test_lifetime_exception(rucio_client, mock_scope, file_config_mock, file_factory):
    from rucio.client.uploadclient import UploadClient

    # Add the lifetime-exception endpoint
    rucio_client.set_config_option("cli", "endpoints_add", "lifetime-exception")

    input_file = tempfile.NamedTemporaryFile()
    # Upload file needs to be non-empty to avoid UploadClient treating it as a storage race and retrying
    mock_did = file_factory.file_generator()
    mock_rse = "MOCK-POSIX"
    upload_client = UploadClient(rucio_client)

    item: FileToUploadDict = {
        'path': mock_did,
        'rse': mock_rse,
        'did_scope': mock_scope.external,
    }

    upload_client.upload(items=[item])

    with open(input_file.name, "w") as f:
        f.write(f"{mock_scope}:{mock_did.name}")

    cmd = f"rucio lifetime-exception add -f {input_file.name} --reason mock_test -x 2100-12-30"
    exitcode, _, err = execute(cmd)
    print(err)
    assert exitcode == 0
    if "ERROR" not in err:
        assert "not affected by the lifetime model" in err
    else:
        assert "Nothing to submit" in err


@pytest.mark.dirty
@with_each_cli_renderer
def test_replica(mock_scope, rucio_client, did_factory, rse_factory, file_config_mock):
    mock_did = tempfile.NamedTemporaryFile()
    mock_rse, _ = rse_factory.make_posix_rse()

    scope = mock_scope.external
    name = mock_did.name.split("/")[-1]

    rucio_client.add_replica(mock_rse, scope, name, 1, "deadbeef")  # I don't know why this is the default adler32

    cmd = f"rucio replica list dataset {scope}:{name}"
    exitcode, out, err = execute_cli(cmd)
    assert "ERROR" not in err
    assert exitcode == 0
    assert name not in out

    cmd = f"rucio replica list file {scope}:{name}"
    exitcode, out, err = execute_cli(cmd)
    assert "ERROR" not in err
    assert exitcode == 0
    assert name in out

    cmd = f"rucio replica list file {scope}:{name} --pfns --rses {mock_rse}"
    exitcode, out, err = execute_cli(cmd)
    assert "ERROR" not in err
    assert exitcode == 0
    pfn = [r for r in rucio_client.list_replicas([{"name": name, "scope": scope}])][0]["pfns"].keys()
    pfn = list(pfn)[0]
    assert pfn in out

    scheme = rucio_client.get_rse(mock_rse)["protocols"][0]['scheme']
    cmd = f"rucio replica list file {scope}:{name} --protocols {scheme}"
    exitcode, out, err = execute_cli(cmd)
    assert name in out
    assert exitcode == 0

    # Check for multiple filters
    cmd = f"rucio replica list file {scope}:{name} --protocols {scheme},root"
    exitcode, out, err = execute_cli(cmd)
    assert name in out
    assert exitcode == 0

    cmd = f"rucio replica remove {scope}:{name} --rse {mock_rse}"
    exitcode, _, err = execute_cli(cmd)
    assert exitcode == 0
    assert "ERROR" not in err

    # Check the dataset commands

    dids = did_factory.upload_test_dataset(rse_name=mock_rse, scope=scope, size=1, nb_files=1)
    dataset_name = dids[0]['dataset_name']

    cmd = f"rucio replica list dataset {scope}:{dataset_name} --deep"
    exitcode, out, err = execute_cli(cmd)
    assert exitcode == 0
    assert "ERROR" not in err
    # The rich renderer omits the "DATASET:" header (and thus the dataset name) when listing a
    # single dataset, unlike tabulate which always shows it. See #8599.
    if file_config_mock.get('experimental', 'cli') == 'rich':
        assert mock_rse in out
    else:
        assert dataset_name in out

    cmd = f"rucio replica list dataset --rse {mock_rse}"
    exitcode, out, err = execute_cli(cmd)
    assert exitcode == 0
    assert "ERROR" not in err
    assert all([dataset in out for dataset in rucio_client.list_datasets_per_rse(mock_rse)])


@pytest.mark.dirty
@with_each_cli_renderer
def test_replica_state(mock_scope, rucio_client, rse_factory, file_config_mock):
    mock_rse, _ = rse_factory.make_posix_rse()
    scope = mock_scope.external

    name1 = generate_uuid()
    rucio_client.add_replica(mock_rse, mock_scope.external, name1, 4, "deadbeef")

    cmd = f"rucio replica state update bad {scope}:{name1} --rse {mock_rse} --reason testing"
    exitcode, _, err = execute_cli(cmd)
    print(err)
    assert exitcode == 0

    name2 = generate_uuid()
    rucio_client.add_replica(mock_rse, mock_scope.external, name2, 4, "deadbeef")
    cmd = f"rucio replica state update unavailable {mock_scope}:{name2} --rse {mock_rse}  --reason testing"
    exitcode, _, err = execute_cli(cmd)

    name3 = generate_uuid()
    rucio_client.add_replica(mock_rse, mock_scope.external, name3, 4, "deadbeef")
    cmd = f"rucio replica state update quarantine {mock_scope}:{name3} --rse {mock_rse}"
    exitcode, _, err = execute_cli(cmd)
    assert exitcode != 0
    assert "Cannot quarantine a replica from the CLI" in err


@with_each_cli_renderer
def test_rse(rucio_client, file_config_mock):
    rse_name = rse_name_generator()

    cmd = f"rucio rse add {rse_name}"
    exitcode, _, err = execute_cli(cmd)
    assert exitcode == 0
    assert "ERROR" not in err
    assert rse_name in [i['rse'] for i in rucio_client.list_rses(rse_name)]

    cmd = "rucio rse list"
    exitcode, out, err = execute_cli(cmd)
    assert exitcode == 0
    assert "ERROR" not in err
    assert rse_name in out

    cmd = f"rucio rse show {rse_name}"
    exitcode, out, err = execute_cli(cmd)
    assert exitcode == 0
    assert "ERROR" not in err
    assert rse_name in out

    value = rse_name_generator()
    cmd = f"rucio rse update {rse_name} --key city --value {value}"
    exitcode, out, err = execute_cli(cmd)
    assert exitcode == 0
    assert "ERROR" not in err
    assert value == rucio_client.list_rse_attributes(rse_name)['city']

    cmd = f"rucio rse remove {rse_name}"
    exitcode, out, err = execute_cli(cmd)
    assert exitcode == 0
    assert "ERROR" not in err
    assert rse_name not in [i for i in rucio_client.list_rses(rse_name)]


@with_each_cli_renderer
def test_rse_attribute(file_config_mock):
    rse_name = rse_name_generator()
    attr_name = str(generate_uuid())[:8]
    attr_value = str(generate_uuid())[:8]

    _, _, err = execute_cli(f"rucio rse add {rse_name}")
    assert "ERROR" not in err

    cmd = f"rucio rse attribute set {rse_name} --key {attr_name} --value {attr_value}"
    exitcode, out, err = execute_cli(cmd)
    print(out, err)
    assert "ERROR" not in err
    assert exitcode == 0

    cmd = f"rucio rse attribute list {rse_name}"
    exitcode, out, err = execute_cli(cmd)
    assert "ERROR" not in err
    assert attr_name in out
    assert attr_value in out

    cmd = f"rucio -v rse attribute set {rse_name} --key {attr_name} --value {attr_value}2"
    exitcode, _, err = execute_cli(cmd)
    assert "ERROR" not in err
    assert exitcode == 0

    cmd = f"rucio rse attribute list {rse_name}"
    exitcode, out, err = execute_cli(cmd)
    assert "ERROR" not in err
    assert exitcode == 0
    assert attr_name in out
    assert attr_value + '2' in out

    cmd = f"rucio -v rse attribute unset {rse_name} --attribute {attr_name}"
    exitcode, _, err = execute_cli(cmd)
    assert "ERROR" not in err
    assert exitcode == 0

    cmd = f"rucio rse attribute list {rse_name}"
    exitcode, out, err = execute_cli(cmd)
    assert "ERROR" not in err
    assert exitcode == 0
    assert attr_name not in out


@with_each_cli_renderer
def test_rse_protocol(file_config_mock):
    rse_name = rse_name_generator()
    _, _, err = execute_cli(f"rucio rse add {rse_name}")
    assert "ERROR" not in err

    domain_json = """{"wan": {"read": 0, "write": 0, "delete": 0, "third_party_copy_read": 0, "third_party_copy_write": 0}}"""
    cmd = f"rucio rse protocol add {rse_name} --hostname blocklistreplica --scheme file --prefix /rucio --port 0 --impl rucio.rse.protocols.posix.Default --domain-json '{domain_json}'"
    exitcode, _, err = execute_cli(cmd)
    print(err)
    assert "ERROR" not in err
    assert exitcode == 0

    cmd = f"rucio rse protocol remove {rse_name} --hostname blocklistreplica --scheme file"
    exitcode, _, err = execute_cli(cmd)
    print(err)
    assert exitcode == 0
    assert "ERROR" not in err


@with_each_cli_renderer
def test_rse_distance(file_config_mock, rse_factory):
    source_rse, _ = rse_factory.make_rse()
    dest_rse, _ = rse_factory.make_rse()

    cmd = f"rucio rse distance unset {source_rse} {dest_rse}"
    exitcode, out, err = execute_cli(cmd)
    assert exitcode == 0
    if "ERROR" in err:
        assert f"Distance from {source_rse} to {dest_rse}" in err

    cmd = f"rucio rse distance set {source_rse} {dest_rse} --distance 1"
    exitcode, _, err = execute_cli(cmd)
    assert exitcode == 0
    assert "ERROR" not in err

    cmd = f"rucio rse distance show {source_rse} {dest_rse}"
    exitcode, out, err = execute_cli(cmd)
    assert exitcode == 0
    assert "ERROR" not in err
    assert dest_rse in out
    assert "1" in out

    cmd = f"rucio rse distance set {source_rse} {dest_rse} --distance 10"
    exitcode, _, err = execute_cli(cmd)
    assert exitcode == 0
    assert "ERROR" not in err

    cmd = f"rucio rse distance show {source_rse} {dest_rse}"
    exitcode, out, err = execute_cli(cmd)
    assert exitcode == 0
    assert "ERROR" not in err
    assert dest_rse in out
    assert "10" in out

    cmd = f"rucio rse distance unset {source_rse} {dest_rse}"
    exitcode, out, err = execute_cli(cmd)
    assert exitcode == 0
    assert "ERROR" not in err


@with_each_cli_renderer
def test_rse_limits(rse_factory, rucio_client, file_config_mock):
    mock_rse, _ = rse_factory.make_mock_rse()
    limit = "mock_limit"

    cmd = f"rucio rse limit set {mock_rse} --limit {limit} 100"
    exitcode, _, err = execute_cli(cmd)
    assert exitcode == 0
    assert "ERROR" not in err
    assert 100 == rucio_client.get_rse_limits(mock_rse)[limit]

    cmd = f"rucio rse limit unset {mock_rse} --limit {limit}"
    exitcode, _, err = execute_cli(cmd)
    assert exitcode == 0
    assert "ERROR" not in err
    try:
        assert limit not in rucio_client.get_rse_limits(mock_rse).keys()
    except RucioException:  # Can throw an error if the mock_rse has no limits
        pass

    not_int_limit = "askjd"
    cmd = f"rucio rse limit set {mock_rse} --limit {limit}_2 {not_int_limit}"
    exitcode, _, err = execute_cli(cmd)
    assert exitcode != 0
    assert f"'{not_int_limit}' is not a valid integer" in err  # The click error message for invalid type

    non_existent_limit = "askjd"
    cmd = f"rucio rse limit unset {mock_rse} --limit {non_existent_limit}"
    exitcode, _, err = execute_cli(cmd)
    assert exitcode != 0
    assert f'Limit {non_existent_limit} not defined in RSE {mock_rse}' in err


@pytest.mark.dirty
@with_each_cli_renderer
def test_rule(rucio_client, mock_scope, file_config_mock):
    mock_rse = "MOCK-POSIX"
    rule_rse = "MOCK"

    scope = mock_scope.external
    name = generate_uuid()
    rucio_client.add_replica(rse=mock_rse, scope=scope, name=name, bytes_=4, adler32="deadbeef")

    cmd = f"rucio rule add {scope}:{name} --copies 1 --rses {rule_rse}"
    exitcode, out, err = execute_cli(cmd)
    assert exitcode == 0
    assert "ERROR" not in err
    rule_id = out.split("\n")[0]

    cmd = f"rucio rule list --did {scope}:{name}"
    exitcode, out, err = execute_cli(cmd)
    assert exitcode == 0
    assert "ERROR" not in err
    assert rule_id in out

    cmd = f"rucio rule list --account {rucio_client.account}"
    exitcode, out, err = execute_cli(cmd)
    assert exitcode == 0
    assert rule_id in out

    stuck_name = generate_uuid()
    rucio_client.add_replica(rse=mock_rse, scope=scope, name=stuck_name, bytes_=4, adler32="deadbeef")
    ok_name = generate_uuid()
    rucio_client.add_replica(rse=mock_rse, scope=scope, name=ok_name, bytes_=4, adler32="deadbeef")
    replicating_name = generate_uuid()
    rucio_client.add_replica(rse=mock_rse, scope=scope, name=replicating_name, bytes_=4, adler32="deadbeef")
    suspended_name = generate_uuid()
    rucio_client.add_replica(rse=mock_rse, scope=scope, name=suspended_name, bytes_=4, adler32="deadbeef")
    waiting_approval_name = generate_uuid()
    rucio_client.add_replica(rse=mock_rse, scope=scope, name=waiting_approval_name, bytes_=4, adler32="deadbeef")
    inject_name = generate_uuid()
    rucio_client.add_replica(rse=mock_rse, scope=scope, name=inject_name, bytes_=4, adler32="deadbeef")

    rule_ids = rucio_client.add_replication_rule(
        dids=[
            {"scope": scope, "name": stuck_name},
            {"scope": scope, "name": replicating_name},
            {"scope": scope, "name": suspended_name},
        ],
        copies=1,
        rse_expression=rule_rse,
    )
    waiting_approval_rule_id = rucio_client.add_replication_rule(
        dids=[
            {"scope": scope, "name": waiting_approval_name},
        ],
        copies=1,
        rse_expression=rule_rse,
        ask_approval=True
    )[0]
    inject_rule_id = rucio_client.add_replication_rule(
        dids=[
            {"scope": scope, "name": inject_name},
        ],
        copies=1,
        rse_expression=rule_rse,
        asynchronous=True
    )[0]

    ok_rule_id = rucio_client.add_replication_rule(
        dids=[{"scope": scope, "name": ok_name}],
        copies=1,
        rse_expression=mock_rse
    )[0]

    stuck_rule_id = rule_ids[0]
    replicating_rule_id = rule_ids[1]
    suspended_rule_id = rule_ids[2]
    rucio_client.update_replication_rule(stuck_rule_id, options={"state": "STUCK"})
    rucio_client.update_replication_rule(suspended_rule_id, options={"state": "SUSPENDED"})

    assert rucio_client.get_replication_rule(stuck_rule_id)["state"] == "STUCK"
    assert rucio_client.get_replication_rule(ok_rule_id)["state"] == "OK"
    assert rucio_client.get_replication_rule(replicating_rule_id)["state"] == "REPLICATING"
    assert rucio_client.get_replication_rule(suspended_rule_id)["state"] == "SUSPENDED"
    assert rucio_client.get_replication_rule(waiting_approval_rule_id)["state"] == "WAITING_APPROVAL"
    assert rucio_client.get_replication_rule(inject_rule_id)["state"] == "INJECT"

    state_rules = {
        "STUCK": stuck_rule_id,
        "OK": ok_rule_id,
        "REPLICATING": replicating_rule_id,
        "SUSPENDED": suspended_rule_id,
        "WAITING_APPROVAL": waiting_approval_rule_id,
        "INJECT": inject_rule_id,
    }

    for state, state_rule_id in state_rules.items():
        cmd = f"rucio rule list --account {rucio_client.account} --state {state}"
        exitcode, out, err = execute(cmd)
        assert exitcode == 0
        assert "ERROR" not in err
        assert state_rule_id in out
        for other_id in state_rules.values():
            if other_id != state_rule_id:
                assert other_id not in out

    cmd = f"rucio rule list --account {rucio_client.account} --state FOO"
    exitcode, out, err = execute(cmd)
    assert exitcode != 0
    assert "not one of" in err
    assert "FOO" in err

    cmd = "rucio rule list"
    exitcode, out, err = execute_cli(cmd)
    assert exitcode != 0
    assert "At least one option has to be given" in err

    move_rse = "MOCK2"
    cmd = f"rucio rule move {rule_id} --rses {move_rse}"
    exitcode, out, err = execute_cli(cmd)
    assert exitcode == 0
    assert "ERROR" not in err

    cmd = f"rucio rule update {rule_id} --priority 3"
    exitcode, out, err = execute_cli(cmd)
    assert exitcode == 0
    assert "ERROR" not in err

    cmd = f"rucio -v rule update {rule_id} --locked True"
    exitcode, out, err = execute_cli(cmd)
    assert exitcode == 0
    assert rucio_client.get_replication_rule(rule_id)['locked']

    # Check that you can lock and unlock a rule
    cmd = f"rucio rule update {rule_id} --locked False"
    exitcode, out, err = execute_cli(cmd)
    assert exitcode == 0
    assert "ERROR" not in err
    assert not rucio_client.get_replication_rule(rule_id)['locked']

    # Testing the two different lifetime type options
    cmd = f"rucio rule update {rule_id} --lifetime 30"
    exitcode, out, err = execute_cli(cmd)
    print(out, err)
    assert exitcode == 0
    assert "ERROR" not in err
    rule_info = rucio_client.get_replication_rule(rule_id)
    assert rule_info["expires_at"] is not None
    # Ensure the expiration date is in the future
    assert (rule_info["expires_at"] - rule_info['updated_at']).seconds < 60
    assert rule_info['updated_at'] < rule_info["expires_at"]

    cmd = f"rucio rule update {rule_id} --lifetime None"
    exitcode, out, err = execute_cli(cmd)
    assert exitcode == 0
    assert "ERROR" not in err
    assert rucio_client.get_replication_rule(rule_id)["expires_at"] is None

    cmd = f"rucio rule update {rule_id} --suspend"
    exitcode, out, err = execute_cli(cmd)
    assert exitcode == 0
    assert "ERROR" not in err
    assert rucio_client.get_replication_rule(rule_id)["state"] == "SUSPENDED"

    # Do one without a child rule so i can delete it
    new_name = generate_uuid()
    rucio_client.add_replica(mock_rse, scope, new_name, 4, "deadbeef")
    cmd = f"rucio rule add {scope}:{new_name} --copies 1 --rses {mock_rse}"
    exitcode, out, err = execute_cli(cmd)
    assert exitcode == 0
    assert "ERROR" not in err
    rule_id = out.strip("\n")

    cmd = f"rucio rule remove {rule_id}"
    exitcode, out, err = execute_cli(cmd)
    assert exitcode == 0
    assert "ERROR" not in err

    # Add a rule with a lifetime
    scope = mock_scope.external
    name = generate_uuid()
    rucio_client.add_replica(rse=mock_rse, scope=scope, name=name, bytes_=4, adler32="deadbeef")

    cmd = f"rucio rule add {scope}:{name} " \
        "--lifetime 2592000 " \
        f"--rses {rule_rse} " \
        "--copies 1"
    exitcode, out, err = execute_cli(cmd)
    assert exitcode == 0
    assert "ERROR" not in err
    # Can make a rule for multiple DIDs at once
    name1 = generate_uuid()
    rucio_client.add_replica(rse=mock_rse, scope=scope, name=name1, bytes_=4, adler32="deadbeef")
    name2 = generate_uuid()
    rucio_client.add_replica(rse=mock_rse, scope=scope, name=name2, bytes_=4, adler32="deadbeef")

    cmd = f"rucio rule add {scope}:{name1} {scope}:{name2} --copies 1 --rses {rule_rse}"
    exitcode, out, err = execute_cli(cmd)
    assert exitcode == 0
    assert "ERROR" not in err
    assert len(out.split("\n")) == 3  # Creates two rules with independent IDs and one extra line at the end


@with_each_cli_renderer
def test_scope(rucio_client, scope_factory, random_account_factory, jdoe_account, vo, file_config_mock):
    scope = scope_name_generator()
    account = random_account_factory().external
    cmd = f"rucio scope add {scope} --account {account}"
    exitcode, _, err = execute_cli(cmd)
    assert exitcode == 0
    assert "ERROR" not in err

    cmd = f"rucio scope list --account {account}"
    exitcode, out, err = execute_cli(cmd)
    assert exitcode == 0
    assert "ERROR" not in err
    assert scope in out

    cmd = f"rucio scope list --account {jdoe_account}"
    exitcode, out, err = execute_cli(cmd)
    assert exitcode == 0
    assert "ERROR" not in err
    assert scope not in out

    cmd = "rucio scope list"
    exitcode, out, err = execute_cli(cmd)
    assert exitcode == 0
    assert "ERROR" not in err
    assert scope in out
    assert account in out

    new_scope, _ = scope_factory(vos=[vo], account_name=account)
    new_account = random_account_factory().external
    cmd = f"rucio scope update {new_scope} --account {new_account}"
    exitcode, out, err = execute_cli(cmd)
    assert exitcode == 0
    assert "ERROR" not in err
    assert new_scope in rucio_client.list_scopes_for_account(new_account)


@with_each_cli_renderer
def test_subscription(rucio_client, mock_scope, random_account, did_factory, file_config_mock):
    subscription_name = generate_uuid()

    filter_ = json.dumps({})
    rules = [{"copies": 1, "rse_expression": "JDOE_DATADISK", "lifetime": 3600, "activity": "User Subscriptions"}]
    rules_json = json.dumps(rules)

    cmd = f"rucio subscription add {subscription_name} --account root --filter '{filter_}' --rule '{rules_json}'"
    exitcode, _, err = execute_cli(cmd)
    assert exitcode == 0
    assert "ERROR" not in err

    cmd = f"rucio subscription show {subscription_name} --account root"
    exitcode, out, err = execute_cli(cmd)
    assert exitcode == 0
    assert "ERROR" not in err
    assert subscription_name in out

    # Ensure there is at least one DID for the test
    dids = [did_factory.make_dataset()['name'] for _ in range(3)]
    cmd = f"rucio subscription touch {mock_scope.external}:{dids[0]}"
    exitcode, _, err = execute_cli(cmd)
    assert exitcode == 0
    assert "ERROR" not in err

    # Reeval for multiple dids with csv
    cmd = "rucio subscription touch "
    for did in dids:
        cmd += f"{mock_scope.external}:{did},"
    exitcode, _, err = execute_cli(cmd)
    assert exitcode == 0
    assert "ERROR" not in err

    # and with ssv
    cmd = "rucio subscription touch "
    for did in dids:
        cmd += f"{mock_scope.external}:{did} "
    exitcode, _, err = execute_cli(cmd)
    assert exitcode == 0
    assert "ERROR" not in err

    filter_ = json.dumps({"did_type": "all"})
    rule = json.dumps({})
    cmd = f"rucio subscription update {subscription_name} --filter '{filter_}' --rule {rule}"
    exitcode, _, err = execute_cli(cmd)
    assert exitcode == 0
    assert "ERROR" not in err

    cmd = 'rucio subscription list'
    exitcode, out, err = execute_cli(cmd)
    assert exitcode == 0
    assert "ERROR" not in err
    assert subscription_name in out

    # Add a subscription for a specific account, ensure only that subscription is listed
    subscription_name_2 = generate_uuid()
    rucio_client.add_subscription(
            name=subscription_name_2,
            account=random_account.external,
            filter_={},
            replication_rules=rules,
            comments="test",
            lifetime=10,
            retroactive=False,
            dry_run=False,
    )

    cmd = f'rucio subscription list --account {random_account}'
    exitcode, out, err = execute_cli(cmd)
    assert exitcode == 0
    assert "ERROR" not in err
    assert subscription_name_2 in out
    assert subscription_name not in out


@with_each_cli_renderer
def test_subscription_list_non_list_filter_values(rucio_client, mock_scope, random_account, file_config_mock):
    subscription_name = generate_uuid()
    rucio_client.add_subscription(
        name=subscription_name,
        account=random_account.external,
        filter_={"scope": [mock_scope.external], "split_rule": True, "pattern": "tst.*"},
        replication_rules=[{
            "copies": 1, "rse_expression": "JDOE_DATADISK", "lifetime": 3600, "activity": "User Subscriptions"
        }],
        comments="test",
        lifetime=10,
        retroactive=False,
        dry_run=False,
    )

    cmd = f'rucio subscription list --account {random_account}'
    exitcode, out, err = execute_cli(cmd)
    assert exitcode == 0
    assert "ERROR" not in err
    assert subscription_name in out

    if file_config_mock.get('experimental', 'cli') == 'rich':
        assert 'split_rule: True' in out
        assert 'pattern: tst.*' in out
    else:
        assert '"split_rule": true' in out
        assert '"pattern": "tst.*"' in out


def test_rse_distance_bidirectional(rucio_client, rse_factory):
    rse_name_1, _ = rse_factory.make_posix_rse()
    rse_name_2, _ = rse_factory.make_posix_rse()

    # add bidirectional distance between the RSEs
    distance = 1
    cmd = f'rucio rse distance set --bidirectional --distance 1 {rse_name_1} {rse_name_2}'
    exitcode, out, err = execute_cli(cmd)
    assert exitcode == 0
    assert f"Set distances between {rse_name_1} <-> {rse_name_2} to {distance}" in out

    # update bidirectional distance between the RSEs
    distance = 5
    cmd = f'rucio rse distance set --bidirectional --distance 5 {rse_name_1} {rse_name_2}'
    exitcode, out, err = execute_cli(cmd)
    assert exitcode == 0
    assert f"Set distances between {rse_name_1} <-> {rse_name_2} to {distance}" in out

    # delete bidirectional distance between the RSEs
    cmd = f'rucio rse distance unset --bidirectional {rse_name_1} {rse_name_2}'
    exitcode, out, err = execute_cli(cmd)
    assert exitcode == 0
    assert f"Deleted distances between {rse_name_1} <-> {rse_name_2}" in out

    # Ensure bidirectional updates work when only one RSE is present
    rse_name_3, _ = rse_factory.make_posix_rse()
    rse_name_4, _ = rse_factory.make_posix_rse()
    distance = 1

    cmd = f'rucio rse distance set --distance {distance} {rse_name_3} {rse_name_4}'
    exitcode, out, err = execute_cli(cmd)
    assert exitcode == 0
    assert rucio_client.get_distance(rse_name_3, rse_name_4)[0]['distance'] == distance

    distance = 10
    cmd = f'rucio rse distance set --bidirectional --distance {distance} {rse_name_3} {rse_name_4}'
    exitcode, out, err = execute_cli(cmd)
    assert exitcode == 0
    assert rucio_client.get_distance(rse_name_3, rse_name_4)[0]['distance'] == distance
    assert rucio_client.get_distance(rse_name_4, rse_name_3)[0]['distance'] == distance

    rse_name_5, _ = rse_factory.make_posix_rse()
    rse_name_6, _ = rse_factory.make_posix_rse()
    distance = 1

    cmd = f'rucio rse distance set --distance {distance} {rse_name_5} {rse_name_6}'
    exitcode, out, err = execute_cli(cmd)
    assert exitcode == 0

    distance = 10
    cmd = f'rucio rse distance set --bidirectional --distance {distance} {rse_name_6} {rse_name_5}'
    exitcode, out, err = execute_cli(cmd)
    assert exitcode == 0
    assert rucio_client.get_distance(rse_name_6, rse_name_5)[0]['distance'] == distance
    assert rucio_client.get_distance(rse_name_5, rse_name_6)[0]['distance'] == distance


@pytest.mark.parametrize(
        "input_value, expected_result",
        [
            ("true", True), ("True", True), ("t", True), ("1", True), ("TRUE", True), (None, None),
            ("false", False), ("False", False), ("f", False), ("0", False), ("FALSE", False),
            ("Hello", "Hello"), ("Value", "Value"), ("12345", "12345"), ("gdklf", "gdklf")
         ]
)
def test_str_or_bool_type(input_value, expected_result):
    t = StrOrBoolType()
    assert t.convert(input_value, None, None) == expected_result
