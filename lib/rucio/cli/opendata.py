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
from typing import TYPE_CHECKING, Any, Optional

import click
from rich.text import Text
from tabulate import tabulate

from rucio.cli.utils import JSONType, RichCLITheme, RichUtils
from rucio.common.constants import OPENDATA_DID_STATE_LITERAL_LIST
from rucio.common.utils import extract_scope

if TYPE_CHECKING:
    from click import Context

    from rucio.client.opendataclient import OpenDataClient
    from rucio.common.constants import OPENDATA_DID_STATE_LITERAL


def is_valid_json(s: str) -> bool:
    try:
        json.loads(s)
        return True
    except json.JSONDecodeError:
        return False


@click.group()
def opendata() -> None:
    """Manage Opendata resources"""


@opendata.group(name="did")
def opendata_did() -> None:
    """Manage Opendata DIDs"""


@opendata_did.command("list")
@click.option("--state", type=click.Choice(OPENDATA_DID_STATE_LITERAL_LIST, case_sensitive=False), required=False,
              help="Filter on Opendata state")
@click.option("--public", required=False, is_flag=True, default=False,
              help="Perform request against the public endpoint")
@click.option("--short", is_flag=True, default=False, help="Dump the list of Opendata DIDs")
@click.pass_context
def list_opendata_dids(ctx: "Context", state: Optional["OPENDATA_DID_STATE_LITERAL"], public: bool,
                       short: bool) -> None:
    """
    List Opendata DIDs, optionally filtered by state and public/private access
    """
    client = ctx.obj.client
    spinner = ctx.obj.spinner

    dids_list = client.list_opendata_dids(state=state, public=public)

    table_data = []

    if ctx.obj.use_rich:
        spinner.update(status='Fetching Opendata DIDs')
        spinner.start()
    for did in dids_list["dids"]:
        if ctx.obj.use_rich:
            table_data.append([f"{did['scope']}:{did['name']}",
                               Text(did['state'], style=RichCLITheme.OPENDATA_DID_STATE.get(did['state'], 'default'))])
        else:
            table_data.append([f"{did['scope']}:{did['name']}", did['state']])
    if short:
        for did, _ in table_data:
            print(did)
    else:
        if ctx.obj.use_rich:
            table = RichUtils.generate_table(table_data, headers=['SCOPE:NAME', '[STATE]'], col_alignments=['left', 'left'])
            spinner.stop()
            RichUtils.print_output(table, console=ctx.obj.console, no_pager=ctx.obj.no_pager)
        else:
            print(tabulate(table_data, tablefmt="psql", headers=['SCOPE:NAME', '[STATE]']))


@opendata_did.command("add")
@click.argument("did")
@click.pass_context
def add_opendata_did(ctx: "Context", did: str) -> None:
    """
    Adds an existing DID to the Opendata catalog
    """
    client = ctx.obj.client
    scope, name = extract_scope(did)
    client.add_opendata_did(scope=scope, name=name)


@opendata_did.command("remove")
@click.argument("did")
@click.pass_context
def remove_opendata_did(ctx: "Context", did: str) -> None:
    """
    Removes an existing Opendata DID from the Opendata catalog
    """
    client = ctx.obj.client
    scope, name = extract_scope(did)
    client.remove_opendata_did(scope=scope, name=name)


@opendata_did.command("show")
@click.argument("did")
@click.option("--files", required=False, is_flag=True, default=False,
              help="Print the files associated with the opendata DID")
@click.option("--public", required=False, is_flag=True, default=False,
              help="Perform request against the public endpoint")
@click.option("--download-urls", required=False, is_flag=True, default=False,
              help="Include download URLs for the files. Requires --files.")
@click.pass_context
def get_opendata_did(ctx: "Context", did: str, files: bool, public: bool, download_urls: bool) -> None:
    """Get OpenData DID information, including its grouped publication identifiers."""
    if download_urls and not files:
        raise click.UsageError("--download-urls requires --files.")

    client = ctx.obj.client
    spinner = ctx.obj.spinner
    console = ctx.obj.console

    scope, name = extract_scope(did)
    info = client.get_opendata_did(scope=scope, name=name, public=public,
                                   include_files=files, include_download_urls=download_urls)
    output = []
    if ctx.obj.use_rich:
        spinner.update(status='Fetching Opendata DID stats')
        spinner.start()
        keyword_styles = {**RichCLITheme.BOOLEAN, **RichCLITheme.OPENDATA_DID_STATE}
        table_data = [(k, Text(str(v), style=keyword_styles.get(str(v), 'default'))) for (k, v) in
                      sorted(info.items())]
        table = RichUtils.generate_table(table_data, row_styles=['none'], col_alignments=['left', 'left'])
        output.append(table)
    else:
        table = [(k + ':', str(v)) for (k, v) in sorted(info.items())]
        print(tabulate(table, tablefmt='plain', disable_numparse=True))
    if ctx.obj.use_rich:
        spinner.stop()
        RichUtils.print_output(*output, console=console, no_pager=ctx.obj.no_pager)


@opendata_did.command("update")
@click.argument("did")
@click.option("--state", type=click.Choice(OPENDATA_DID_STATE_LITERAL_LIST, case_sensitive=False), required=True,
              help="New state of the OpenData DID")
@click.pass_context
def update_opendata_did(ctx: "Context", did: str, state: "OPENDATA_DID_STATE_LITERAL") -> None:
    """Update the state of an OpenData DID. Publications use the record commands."""
    client = ctx.obj.client
    spinner = ctx.obj.spinner
    console = ctx.obj.console

    scope, name = extract_scope(did)
    info = client.update_opendata_did(scope=scope, name=name, state=state)
    if ctx.obj.use_rich:
        spinner.update(status='Fetching Opendata DID stats')
        spinner.start()
        keyword_styles = {**RichCLITheme.BOOLEAN, **RichCLITheme.OPENDATA_DID_STATE}
        table_data = [(k, Text(str(v), style=keyword_styles.get(str(v), 'default'))) for (k, v) in
                      sorted(info.items())]
        table = RichUtils.generate_table(table_data, row_styles=['none'], col_alignments=['left', 'left'])
        spinner.stop()
        RichUtils.print_output(table, console=console, no_pager=ctx.obj.no_pager)
    else:
        table = [(k + ':', str(v)) for (k, v) in sorted(info.items())]
        print(tabulate(table, tablefmt='plain', disable_numparse=True))


@opendata.group(name="record")
def opendata_record() -> None:
    """Manage OpenData publication records associated with datasets."""


def _check_record_meta(meta: object) -> None:
    if meta is not None and not isinstance(meta, dict):
        raise click.UsageError("--meta must be a JSON object.")


@opendata_record.command("list")
@click.argument("did")
@click.pass_context
def list_opendata_portal_records(ctx: "Context", did: str) -> None:
    """List the publication records of an OpenData DID."""
    scope, name = extract_scope(did)
    records = ctx.obj.client.get_opendata_portal_records(scope=scope, name=name)
    print(json.dumps(records, indent=2, default=str))


@opendata_record.command("add")
@click.argument("did")
@click.option("--url", required=True, help="Publication portal URL")
@click.option("--doi", required=False, help="Digital Object Identifier")
@click.option("--record-id", type=click.IntRange(min=0), required=False, help="Portal record ID")
@click.option("--meta", type=JSONType(), required=False, help="Publication metadata as a JSON object")
@click.pass_context
def add_opendata_portal_record(ctx: "Context", did: str, url: str, doi: Optional[str],
                               record_id: Optional[int], meta: Optional[dict]) -> None:
    """Create a publication record. A DOI or a RecordID is required."""
    if doi is None and record_id is None:
        raise click.UsageError("At least one of --doi or --record-id is required.")
    _check_record_meta(meta)

    scope, name = extract_scope(did)
    record = ctx.obj.client.add_opendata_portal_record(
        scope=scope, name=name, url=url, doi=doi, record_id=record_id, meta=meta,
    )
    print(json.dumps(record, indent=2, default=str))


def _resolve_portal_record_uuid(
        *, client: "OpenDataClient", scope: str, name: str,
        record_uuid: Optional[str], match_doi: Optional[str],
        match_record_id: Optional[int], match_url: Optional[str]) -> str:
    """Resolve one publication using UUID, DOI, or (portal URL, RecordID)."""
    selectors = sum(value is not None for value in (record_uuid, match_doi, match_record_id))
    if selectors != 1:
        raise click.UsageError(
            "Specify exactly one of RECORD_UUID, --match-doi, or --match-record-id."
        )
    if match_record_id is not None and match_url is None:
        raise click.UsageError("--match-record-id requires --match-url.")
    if match_url is not None and match_record_id is None:
        raise click.UsageError("--match-url can only be used with --match-record-id.")

    if record_uuid is not None:
        return record_uuid

    records = client.get_opendata_portal_records(scope=scope, name=name)['records']
    if match_doi is not None:
        matches = [record for record in records if record['doi'] == match_doi]
        description = f"DOI {match_doi!r}"
    else:
        matches = [record for record in records
                   if record['record_id'] == match_record_id and record['url'] == match_url]
        description = f"RecordID {match_record_id} on portal {match_url!r}"

    if not matches:
        raise click.ClickException(f"No OpenData publication found with {description} for {scope}:{name}.")
    if len(matches) != 1:
        raise click.ClickException(
            f"Multiple publications match {description} for {scope}:{name}; use RECORD_UUID instead."
        )
    return str(matches[0]['id'])


@opendata_record.command("update")
@click.argument("did")
@click.argument("record_uuid", required=False)
@click.option("--match-doi", help="Existing DOI used to identify the publication")
@click.option("--match-record-id", type=click.IntRange(min=0),
              help="Existing RecordID used to identify the publication (requires --match-url)")
@click.option("--match-url", help="Existing portal URL used with --match-record-id to identify the publication")
@click.option("--url", required=False, help="New portal URL to assign to the publication")
@click.option("--doi", required=False, help="New DOI to assign to the publication")
@click.option("--record-id", type=click.IntRange(min=0), required=False, help="New RecordID to assign to the publication")
@click.option("--meta", type=JSONType(), required=False, help="Replace metadata with a JSON object")
@click.option("--clear-doi", is_flag=True, default=False, help="Remove the DOI, preserving the RecordID")
@click.option("--clear-record-id", is_flag=True, default=False, help="Remove the RecordID, preserving the DOI")
@click.option("--clear-meta", is_flag=True, default=False, help="Remove publication metadata")
@click.pass_context
def update_opendata_portal_record(ctx: "Context", did: str, record_uuid: Optional[str],
                                  match_doi: Optional[str], match_record_id: Optional[int],
                                  match_url: Optional[str], url: Optional[str], doi: Optional[str],
                                  record_id: Optional[int], meta: Optional[dict], clear_doi: bool,
                                  clear_record_id: bool, clear_meta: bool) -> None:
    """Update one publication record; omitted fields stay unchanged."""
    if (doi is not None and clear_doi) or (record_id is not None and clear_record_id) or (meta is not None and clear_meta):
        raise click.UsageError("Cannot set and clear the same field in one command.")
    _check_record_meta(meta)

    updates: dict[str, Any] = {}
    if url is not None:
        updates['url'] = url
    if doi is not None or clear_doi:
        updates['doi'] = None if clear_doi else doi
    if record_id is not None or clear_record_id:
        updates['record_id'] = None if clear_record_id else record_id
    if meta is not None or clear_meta:
        updates['meta'] = None if clear_meta else meta
    if not updates:
        raise click.UsageError("Provide at least one field to update.")

    scope, name = extract_scope(did)
    record_uuid = _resolve_portal_record_uuid(
        client=ctx.obj.client, scope=scope, name=name, record_uuid=record_uuid,
        match_doi=match_doi, match_record_id=match_record_id, match_url=match_url,
    )
    record = ctx.obj.client.update_opendata_portal_record(
        scope=scope, name=name, record_uuid=record_uuid, **updates,
    )
    print(json.dumps(record, indent=2, default=str))


@opendata_record.command("remove")
@click.argument("did")
@click.argument("record_uuid", required=False)
@click.option("--match-doi", help="Existing DOI used to identify the publication")
@click.option("--match-record-id", type=click.IntRange(min=0),
              help="Existing RecordID used to identify the publication (requires --match-url)")
@click.option("--match-url", help="Existing portal URL used with --match-record-id to identify the publication")
@click.pass_context
def remove_opendata_portal_record(ctx: "Context", did: str, record_uuid: Optional[str],
                                  match_doi: Optional[str], match_record_id: Optional[int],
                                  match_url: Optional[str]) -> None:
    """Remove a publication record without removing the OpenData DID."""
    scope, name = extract_scope(did)
    record_uuid = _resolve_portal_record_uuid(
        client=ctx.obj.client, scope=scope, name=name, record_uuid=record_uuid,
        match_doi=match_doi, match_record_id=match_record_id, match_url=match_url,
    )
    ctx.obj.client.delete_opendata_portal_record(scope=scope, name=name, record_uuid=record_uuid)
