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
from urllib.parse import quote_plus

from requests.status_codes import codes

from rucio.client.baseclient import BaseClient, choice
from rucio.common.config import config_get
from rucio.common.constants import HTTPMethod
from rucio.common.utils import build_url, render_json

if TYPE_CHECKING:
    from rucio.common.constants import OPENDATA_DID_STATE_LITERAL


# An omitted update field is different from explicitly clearing it with None.
_PORTAL_RECORD_UNSET = object()


class OpenDataClient(BaseClient):
    opendata_public_base_url = "opendata/public"
    opendata_private_base_url = "opendata"

    opendata_public_dids_base_url = f"{opendata_public_base_url}/dids"
    opendata_private_dids_base_url = f"{opendata_private_base_url}/dids"

    opendata_host_from_config = config_get('client', 'opendata_host', raise_exception=False, default=None)

    def get_opendata_host(self, *, public: bool) -> str:
        """
        Get the Opendata host URL for the public or private endpoint.
        The private opendata host is the regular rucio server, while the public opendata host can be configured separately (defaults to the same as the private one).

        Parameters:
            public: If True, return the public Opendata host URL. If False, return the private Opendata host URL.

        Returns:
            The Opendata host URL.
        """
        if public and self.opendata_host_from_config is not None:
            return self.opendata_host_from_config

        return choice(self.list_hosts)

    def list_opendata_dids(
            self,
            *,
            state: Optional["OPENDATA_DID_STATE_LITERAL"] = None,
            public: bool = False,
    ) -> dict[str, Any]:
        """
        Return a list of Opendata DIDs, optionally filtered by state and access type.
        Parameters:
            state: The state to filter DIDs by. If None, all states are included.
            public: If True, queries the public Opendata endpoint. Defaults to False.

        Returns:
            A dictionary containing the list of Opendata DIDs.

        Raises:
            ValueError: If both `state` and `public=True` are provided.
            Exception: If the request fails or the server returns an error.
        """
        base_url = self.opendata_public_dids_base_url if public else self.opendata_private_dids_base_url
        path = '/'.join([base_url])

        params = {}

        if state is not None:
            params['state'] = state

        if state is not None and public:
            raise ValueError('state and public cannot be provided at the same time.')
        url = build_url(self.get_opendata_host(public=public), path=path)
        r = self._send_request(url, method=HTTPMethod.GET, params=params)
        if r.status_code == codes.ok:
            return json.loads(r.content.decode('utf-8'))
        else:
            exc_cls, exc_msg = self._get_exception(headers=r.headers, status_code=r.status_code, data=r.content)
            raise exc_cls(exc_msg)

    def add_opendata_did(
            self,
            *,
            scope: str,
            name: str,
    ) -> bool:
        """
        Adds an existing Rucio DID (Data Identifier) to the Opendata catalog.

        Parameters:
            scope: The scope under which the DID is registered.
            name: The name of the DID.

        Returns:
            True if the DID was successfully added to the Opendata catalog, otherwise raises an exception.
        Raises:
            Exception: If the request fails or the server returns an error.
        """

        path = '/'.join([self.opendata_private_dids_base_url, quote_plus(scope), quote_plus(name)])
        url = build_url(self.get_opendata_host(public=False), path=path)

        r = self._send_request(url, method=HTTPMethod.POST)
        if r.status_code == codes.created:
            return True
        else:
            exc_cls, exc_msg = self._get_exception(headers=r.headers, status_code=r.status_code, data=r.content)
            raise exc_cls(exc_msg)

    def remove_opendata_did(
            self,
            *,
            scope: str,
            name: str,
    ) -> bool:
        """
        Remove an existing Opendata DID from the Opendata catalog.
        Parameters:
            scope: The scope under which the DID is registered.
            name: The name of the DID.

        Returns:
            True if the DID was successfully removed, otherwise raises an exception.

        Raises:
            Exception: If the request fails or the server returns an error.
        """

        path = '/'.join([self.opendata_private_dids_base_url, quote_plus(scope), quote_plus(name)])
        url = build_url(self.get_opendata_host(public=False), path=path)
        r = self._send_request(url, method=HTTPMethod.DELETE)

        if r.status_code == codes.no_content:
            return True
        else:
            exc_cls, exc_msg = self._get_exception(headers=r.headers, status_code=r.status_code, data=r.content)
            raise exc_cls(exc_msg)

    def update_opendata_did(
            self,
            *,
            scope: str,
            name: str,
            state: "OPENDATA_DID_STATE_LITERAL",
    ) -> dict[str, Any]:
        """
        Update the state of an existing OpenData DID.

        Parameters:
            scope: The scope under which the DID is registered.
            name: The name of the DID.
            state: The new OpenData DID state.

        Returns:
            A dictionary describing the state update.
        """
        path = '/'.join([self.opendata_private_dids_base_url, quote_plus(scope), quote_plus(name)])
        url = build_url(self.get_opendata_host(public=False), path=path)
        r = self._send_request(url, method=HTTPMethod.PUT, data=render_json(state=state))

        if r.status_code == codes.ok:
            return json.loads(r.content.decode('utf-8'))
        else:
            exc_cls, exc_msg = self._get_exception(headers=r.headers, status_code=r.status_code, data=r.content)
            raise exc_cls(exc_msg)

    def get_opendata_did(
            self,
            *,
            scope: str,
            name: str,
            include_files: bool = False,
            include_download_urls: bool = False,
            public: bool = False,
    ) -> dict[str, Any]:
        """
        Retrieve information about an OpenData DID.

        Parameters:
            scope: The scope under which the DID is registered.
            name: The name of the DID.
            include_files: If True, include associated files. Defaults to False.
            include_download_urls: If True, include download URLs for the files.
            public: If True, only return publicly accessible DIDs.

        Returns:
            A dictionary containing the DID and publication identifiers
            grouped by portal URL in the "identifiers" field.
        """
        base_url = self.opendata_public_dids_base_url if public else self.opendata_private_dids_base_url
        path = '/'.join([base_url, quote_plus(scope), quote_plus(name)])
        url = build_url(self.get_opendata_host(public=public), path=path)
        r = self._send_request(url, method=HTTPMethod.GET, params={
            'files': 1 if include_files else 0,
            'download_urls': 1 if include_download_urls else 0,
        })
        if r.status_code == codes.ok:
            return json.loads(r.content.decode('utf-8'))
        else:
            exc_cls, exc_msg = self._get_exception(headers=r.headers, status_code=r.status_code, data=r.content)
            raise exc_cls(exc_msg)

    def get_opendata_portal_records(
            self,
            *,
            scope: str,
            name: str,
    ) -> dict[str, Any]:
        """List the publication records of an OpenData DID."""
        path = '/'.join([self.opendata_private_dids_base_url, quote_plus(scope), quote_plus(name), 'records'])
        url = build_url(self.get_opendata_host(public=False), path=path)
        r = self._send_request(url, method=HTTPMethod.GET)
        if r.status_code == codes.ok:
            return json.loads(r.content.decode('utf-8'))
        else:
            exc_cls, exc_msg = self._get_exception(headers=r.headers, status_code=r.status_code, data=r.content)
            raise exc_cls(exc_msg)

    def add_opendata_portal_record(
            self,
            *,
            scope: str,
            name: str,
            url: str,
            doi: Optional[str] = None,
            record_id: Optional[int] = None,
            meta: Optional[dict] = None,
    ) -> dict[str, Any]:
        """Create a publication record with at least a DOI or RecordID."""
        path = '/'.join([self.opendata_private_dids_base_url, quote_plus(scope), quote_plus(name), 'records'])
        endpoint = build_url(self.get_opendata_host(public=False), path=path)
        data: dict[str, Any] = {'url': url}
        if doi is not None:
            data['doi'] = doi
        if record_id is not None:
            data['record_id'] = record_id
        if meta is not None:
            data['meta'] = meta
        r = self._send_request(endpoint, method=HTTPMethod.POST, data=render_json(**data))
        if r.status_code == codes.created:
            return json.loads(r.content.decode('utf-8'))
        else:
            exc_cls, exc_msg = self._get_exception(headers=r.headers, status_code=r.status_code, data=r.content)
            raise exc_cls(exc_msg)

    def update_opendata_portal_record(
            self,
            *,
            scope: str,
            name: str,
            record_uuid: str,
            url: Any = _PORTAL_RECORD_UNSET,
            doi: Any = _PORTAL_RECORD_UNSET,
            record_id: Any = _PORTAL_RECORD_UNSET,
            meta: Any = _PORTAL_RECORD_UNSET,
    ) -> dict[str, Any]:
        """Update selected publication fields; explicit None clears a value."""
        data = {
            key: value for key, value in (
                ('url', url), ('doi', doi), ('record_id', record_id), ('meta', meta),
            ) if value is not _PORTAL_RECORD_UNSET
        }
        if not data:
            raise ValueError('At least one portal record field must be provided.')
        path = '/'.join([self.opendata_private_dids_base_url, quote_plus(scope), quote_plus(name),
                         'records', quote_plus(str(record_uuid))])
        endpoint = build_url(self.get_opendata_host(public=False), path=path)
        r = self._send_request(endpoint, method=HTTPMethod.PUT, data=render_json(**data))
        if r.status_code == codes.ok:
            return json.loads(r.content.decode('utf-8'))
        else:
            exc_cls, exc_msg = self._get_exception(headers=r.headers, status_code=r.status_code, data=r.content)
            raise exc_cls(exc_msg)

    def delete_opendata_portal_record(
            self,
            *,
            scope: str,
            name: str,
            record_uuid: str,
    ) -> bool:
        """Remove one publication record without unregistering its DID."""
        path = '/'.join([self.opendata_private_dids_base_url, quote_plus(scope), quote_plus(name),
                         'records', quote_plus(str(record_uuid))])
        endpoint = build_url(self.get_opendata_host(public=False), path=path)
        r = self._send_request(endpoint, method=HTTPMethod.DELETE)
        if r.status_code == codes.no_content:
            return True
        else:
            exc_cls, exc_msg = self._get_exception(headers=r.headers, status_code=r.status_code, data=r.content)
            raise exc_cls(exc_msg)
