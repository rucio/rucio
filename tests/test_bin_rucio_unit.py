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

import argparse
import os
import runpy
import sys
from pathlib import Path
from types import ModuleType, SimpleNamespace
from unittest.mock import Mock


def _module(name, **attributes):
    module = ModuleType(name)
    for attribute, value in attributes.items():
        setattr(module, attribute, value)
    return module


def test_multi_host_command_with_config(monkeypatch):
    main = Mock()
    setup_logger = Mock(return_value=Mock())
    clean_cached_config = Mock()
    config_get_list = Mock(return_value=["host1"])

    def config_get(section, option, **kwargs):
        if (section, option) == ("client", "multi_host_commands"):
            return "ping"
        if (section, option) == ("host1", "config_file"):
            return "/tmp/host1.cfg"
        raise AssertionError(f"Unexpected config lookup: {section}, {option}, {kwargs}")

    parser = Mock()
    parser.parse_known_args.return_value = (SimpleNamespace(help=False, version=False), [])
    argument_parser = Mock(return_value=parser)
    monkeypatch.setattr(argparse, "ArgumentParser", argument_parser)
    monkeypatch.setattr(sys, "argv", ["rucio", "--config", "/tmp/custom.cfg", "ping"])
    monkeypatch.setattr(os, "environ", {})

    click = _module("click", Context=Mock())
    rucio = _module("rucio")
    cli = _module("rucio.cli")
    cli_bin_legacy = _module("rucio.cli.bin_legacy")
    legacy_rucio = _module("rucio.cli.bin_legacy.rucio", get_parser=Mock)
    cli_command = _module("rucio.cli.command", main=main)
    common = _module("rucio.common")
    common_config = _module(
        "rucio.common.config",
        clean_cached_config=clean_cached_config,
        config_get=config_get,
        config_get_list=config_get_list,
    )
    common_utils = _module("rucio.common.utils", setup_logger=setup_logger)

    monkeypatch.setitem(sys.modules, "click", click)
    monkeypatch.setitem(sys.modules, "rucio", rucio)
    monkeypatch.setitem(sys.modules, "rucio.cli", cli)
    monkeypatch.setitem(sys.modules, "rucio.cli.bin_legacy", cli_bin_legacy)
    monkeypatch.setitem(sys.modules, "rucio.cli.bin_legacy.rucio", legacy_rucio)
    monkeypatch.setitem(sys.modules, "rucio.cli.command", cli_command)
    monkeypatch.setitem(sys.modules, "rucio.common", common)
    monkeypatch.setitem(sys.modules, "rucio.common.config", common_config)
    monkeypatch.setitem(sys.modules, "rucio.common.utils", common_utils)

    script = Path(__file__).parents[1] / "bin" / "rucio"
    runpy.run_path(str(script), run_name="__main__")

    clean_cached_config.assert_called_once_with()
    config_get_list.assert_called_once_with("client", "multi_host_servers")
    main.assert_called_once_with(standalone_mode=False)
    assert os.environ["RUCIO_CONFIG"] == "/tmp/host1.cfg"


def test_non_multi_host_command_with_config(monkeypatch):
    main = Mock()
    setup_logger = Mock(return_value=Mock())
    clean_cached_config = Mock()
    config_get_list = Mock(return_value=["host1"])

    def config_get(section, option, **kwargs):
        if (section, option) == ("client", "multi_host_commands"):
            return "ping"
        if (section, option) == ("host1", "config_file"):
            return "/tmp/host1.cfg"
        raise AssertionError(f"Unexpected config lookup: {section}, {option}, {kwargs}")

    parser = Mock()
    parser.parse_known_args.return_value = (SimpleNamespace(help=False, version=False), [])
    argument_parser = Mock(return_value=parser)
    monkeypatch.setattr(argparse, "ArgumentParser", argument_parser)
    monkeypatch.setattr(sys, "argv", ["rucio", "--config", "/tmp/custom.cfg", "whoami"])
    monkeypatch.setattr(os, "environ", {})

    click = _module("click", Context=Mock())
    rucio = _module("rucio")
    cli = _module("rucio.cli")
    cli_bin_legacy = _module("rucio.cli.bin_legacy")
    legacy_rucio = _module("rucio.cli.bin_legacy.rucio", get_parser=Mock)
    cli_command = _module("rucio.cli.command", main=main)
    common = _module("rucio.common")
    common_config = _module(
        "rucio.common.config",
        clean_cached_config=clean_cached_config,
        config_get=config_get,
        config_get_list=config_get_list,
    )
    common_utils = _module("rucio.common.utils", setup_logger=setup_logger)

    monkeypatch.setitem(sys.modules, "click", click)
    monkeypatch.setitem(sys.modules, "rucio", rucio)
    monkeypatch.setitem(sys.modules, "rucio.cli", cli)
    monkeypatch.setitem(sys.modules, "rucio.cli.bin_legacy", cli_bin_legacy)
    monkeypatch.setitem(sys.modules, "rucio.cli.bin_legacy.rucio", legacy_rucio)
    monkeypatch.setitem(sys.modules, "rucio.cli.command", cli_command)
    monkeypatch.setitem(sys.modules, "rucio.common", common)
    monkeypatch.setitem(sys.modules, "rucio.common.config", common_config)
    monkeypatch.setitem(sys.modules, "rucio.common.utils", common_utils)

    script = Path(__file__).parents[1] / "bin" / "rucio"
    runpy.run_path(str(script), run_name="__main__")

    clean_cached_config.assert_not_called()
    config_get_list.assert_not_called()
    main.assert_called_once_with(standalone_mode=True)
    assert "RUCIO_CONFIG" not in os.environ
