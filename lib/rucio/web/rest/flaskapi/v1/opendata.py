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
from flask import Blueprint, Flask, Response, request

from rucio.common.constants import DEFAULT_VO, HTTPMethod
from rucio.common.exception import (
    AccessDenied,
    DataIdentifierNotFound,
    InputValidationError,
    OpenDataDataIdentifierAlreadyExists,
    OpenDataDataIdentifierNotFound,
    OpenDataDuplicateDOI,
    OpenDataDuplicateRecordID,
)
from rucio.common.utils import render_json
from rucio.core.opendata import validate_opendata_did_state
from rucio.gateway import opendata
from rucio.web.rest.flaskapi.authenticated_bp import AuthenticatedBlueprint
from rucio.web.rest.flaskapi.v1.common import (
    ErrorHandlingMethodView,
    check_accept_header_wrapper_flask,
    extract_vo,
    generate_http_error_flask,
    json_parameters,
    param_get,
    parse_scope_name,
    response_headers,
)


class OpenDataView(ErrorHandlingMethodView):
    @staticmethod
    def get_helper(public: bool) -> "Response":
        """
        Helper function to list Open Data DIDs. To be used by both authenticated and unauthenticated views.
        """
        try:
            state = request.args.get("state", default=None) if not public else "PUBLIC"
            if state is not None:
                state = validate_opendata_did_state(state)
            limit = request.args.get("limit", default=None, type=int)  # type: ignore
            offset = request.args.get("offset", default=None, type=int)  # type: ignore
            result = opendata.list_opendata_dids(limit=limit, offset=offset, state=state)
            result = render_json(**result)
            return Response(result, status=200, mimetype='application/json')
        except AccessDenied as error:
            return generate_http_error_flask(401, error)
        except Exception as error:
            return generate_http_error_flask(400, error)

    @check_accept_header_wrapper_flask(["application/json"])
    def get(self) -> "Response":
        """
        ---
        summary: List Open Data DIDs
        description: "Retrieves a list of Open Data DIDs. Supports optional query parameters for pagination and filtering by state."
        tags:
          - Open Data
        parameters:
          - name: limit
            in: query
            description: "Maximum number of results to return."
            schema:
              type: integer
            required: false
            style: form
          - name: offset
            in: query
            description: "Number of items to skip before starting to collect the result set."
            schema:
              type: integer
            required: false
            style: form
          - name: state
            in: query
            description: "Filter DIDs by their state (e.g., 'PUBLIC')."
            schema:
              type: string
            required: false
            style: form
        responses:
          200:
            description: "Successful retrieval of the list of Open Data DIDs."
            content:
              application/json:
                schema:
                  type: object
                  required:
                    - total
                    - offset
                    - dids
                  properties:
                    total:
                      type: integer
                      description: "Total number of matching DIDs."
                    offset:
                      type: integer
                      description: "Offset used for pagination."
                    dids:
                      type: array
                      items:
                        type: object
                        required:
                          - scope
                          - name
                          - state
                          - created_at
                          - updated_at
                        properties:
                          scope:
                            type: string
                          name:
                            type: string
                          state:
                            type: string
                            enum: [DRAFT, PUBLIC, SUSPENDED]
                          created_at:
                            type: string
                          updated_at:
                            type: string
                example:
                  total: 1
                  offset: 0
                  dids:
                    - scope: demo
                      name: demo-1
                      state: PUBLIC
                      created_at: "Mon, 19 Oct 2026 09:00:00 UTC"
                      updated_at: "Mon, 19 Oct 2026 10:00:00 UTC"
          401:
            description: "Access denied: Invalid authentication."
          400:
            description: "Invalid request or query parameters."
        """
        return self.get_helper(public=False)


class OpenDataDIDsView(ErrorHandlingMethodView):
    @staticmethod
    def get_helper(*, scope: str, name: str, public: bool) -> "Response":
        """
        Helper function to get Open Data DID information. To be used by both authenticated and unauthenticated views.
        """
        try:
            vo = request.environ.get("vo", DEFAULT_VO) if not public else extract_vo(request.headers)
            state = request.args.get("state", default=None) if not public else "public"
            if state is not None:
                state = validate_opendata_did_state(state)
            scope, name = parse_scope_name(f"{scope}/{name}", vo=vo)
            include_files = request.args.get("files", default="0").lower() == "1"
            include_download_urls = request.args.get("download_urls", default="0").lower() == "1"
            result = opendata.get_opendata_did(scope=scope, name=name, vo=vo,
                                               state=state,
                                               include_files=include_files,
                                               include_download_urls=include_download_urls,
                                               )
            result = render_json(**result)
            return Response(result, status=200, mimetype='application/json')
        except AccessDenied as error:
            return generate_http_error_flask(401, error)
        except OpenDataDataIdentifierNotFound as error:
            return generate_http_error_flask(404, error)
        except Exception as error:
            return generate_http_error_flask(400, error)

    @check_accept_header_wrapper_flask(["application/json"])
    def get(self, scope: str, name: str) -> "Response":
        """
        ---
        summary: Get Open Data DID Information
        description: "Retrieves Open Data DID information, including publication identifiers grouped by portal URL. Supports optional file and download URL parameters."
        tags:
          - Open Data
        parameters:
          - name: scope
            in: path
            description: "The scope of the data identifier."
            schema:
              type: string
            required: true
            style: simple
          - name: name
            in: path
            description: "The name of the data identifier."
            schema:
              type: string
            required: true
            style: simple
          - name: files
            in: query
            description: "Whether to include the list of files. '1' to include, '0' to exclude. Default is '0'."
            schema:
              type: string
              enum: ['0', '1']
            required: false
            style: form
          - name: download_urls
            in: query
            description: "Whether to include download URLs for the files. '1' to include, '0' to exclude. Default is '0'."
            schema:
              type: string
              enum: ['0', '1']
            required: false
            style: form
          - name: state
            in: query
            description: "Optional state filter for the data identifier."
            schema:
              type: string
              enum: [DRAFT, PUBLIC, SUSPENDED]
            required: false
            style: form
        responses:
          200:
            description: "Open Data DID information with publication identifiers. Files and rules are returned when available/requested."
            content:
              application/json:
                schema:
                  type: object
                  required:
                    - scope
                    - name
                    - state
                    - created_at
                    - updated_at
                    - identifiers
                  properties:
                    scope:
                      type: string
                    name:
                      type: string
                    state:
                      type: string
                      enum: [DRAFT, PUBLIC, SUSPENDED]
                    created_at:
                      type: string
                    updated_at:
                      type: string
                    identifiers:
                      type: array
                      description: "External publication records grouped by portal URL."
                      items:
                        type: object
                        required: [url, records]
                        properties:
                          url:
                            type: string
                            format: uri
                          records:
                            type: array
                            items:
                              type: object
                              properties:
                                id:
                                  type: string
                                  format: uuid
                                doi:
                                  type: string
                                  nullable: true
                                record_id:
                                  type: integer
                                  nullable: true
                                meta:
                                  type: object
                                  nullable: true
                                  additionalProperties: true
                    rule:
                      type: string
                      nullable: true
                    files:
                      type: array
                      description: "Included when files=1."
                      items:
                        type: object
                        properties:
                          scope:
                            type: string
                          name:
                            type: string
                          bytes:
                            type: integer
                            nullable: true
                          adler32:
                            type: string
                            nullable: true
                          uris:
                            type: array
                            items:
                              type: string
                          download_urls:
                            type: array
                            description: "Included when download_urls=1 and files=1."
                            items:
                              type: string
                    files_summary:
                      type: object
                      description: "Included when files=1."
                      properties:
                        length:
                          type: integer
                        bytes:
                          type: integer
                        extensions:
                          type: array
                          items:
                            type: string
                        replicas_missing:
                          type: integer
                        request_cache_hit:
                          type: boolean
                        request_time_elapsed_millis:
                          type: number
                examples:
                  default:
                    summary: "Default response without publication records"
                    value:
                      scope: demo
                      name: demo-1
                      state: PUBLIC
                      created_at: "Mon, 19 Oct 2026 09:00:00 UTC"
                      updated_at: "Mon, 19 Oct 2026 10:00:00 UTC"
                      identifiers: []
                      rule: null
                  with_publication:
                    summary: "Response with an external publication"
                    value:
                      scope: demo
                      name: demo-1
                      state: PUBLIC
                      created_at: "Mon, 19 Oct 2026 09:00:00 UTC"
                      updated_at: "Mon, 19 Oct 2026 10:00:00 UTC"
                      identifiers:
                        - url: "https://opendata.cern.ch"
                          records:
                            - id: "9b223b9c-6e9a-4b9e-8b5a-8d85caa1a191"
                              doi: "10.1234/abcd.efgh"
                              record_id: 123456
                              meta:
                                title: "Example Open Data dataset"
                      rule: null
          401:
            description: "Access denied: Invalid authentication."
          404:
            description: "Data Identifier not found."
          400:
            description: "Invalid request or input parameters."
        """
        return self.get_helper(scope=scope, name=name, public=False)

    def post(self, scope: str, name: str) -> "Response":
        """
        ---
        summary: Register Open Data DID
        description: "Registers an existing DID as Open Data."
        tags:
          - Open Data
        parameters:
          - name: scope
            in: path
            description: "The scope of the data identifier to be registered."
            schema:
              type: string
            required: true
            style: simple
          - name: name
            in: path
            description: "The name of the data identifier to be registered."
            schema:
              type: string
            required: true
            style: simple
        responses:
          201:
            description: "Open Data DID successfully registered. No response body is returned."
          400:
            description: "Invalid input: The provided scope/name is not valid."
          401:
            description: "Access denied: Invalid authentication."
          404:
            description: "Data Identifier not found."
          409:
            description: "Data Identifier already exists in the Open Data catalog."
        """
        vo = request.environ.get("vo", DEFAULT_VO)
        try:
            scope, name = parse_scope_name(f"{scope}/{name}", vo=vo)
            opendata.add_opendata_did(scope=scope, issuer=request.environ['issuer'], name=name, vo=vo)
        except AccessDenied as error:
            return generate_http_error_flask(401, error)
        except DataIdentifierNotFound as error:
            return generate_http_error_flask(404, error)
        except OpenDataDataIdentifierAlreadyExists as error:
            return generate_http_error_flask(409, error)
        except Exception as error:
            return generate_http_error_flask(400, error)
        return Response(status=201, mimetype='application/json')

    def put(self, scope: str, name: str) -> "Response":
        """
        ---
        summary: Update Open Data DID state
        description: "Updates only the state of an Open Data DID. Publication identifiers are managed using the records endpoints."
        tags:
          - Open Data
        parameters:
          - name: scope
            in: path
            required: true
            schema:
              type: string
          - name: name
            in: path
            required: true
            schema:
              type: string
        requestBody:
          required: true
          content:
            application/json:
              schema:
                type: object
                required: [state]
                additionalProperties: false
                properties:
                  state:
                    type: string
                    enum: [DRAFT, PUBLIC, SUSPENDED]
        responses:
          200:
            description: "State updated; response contains the old and new state and optional replication rule."
            content:
              application/json:
                schema:
                  type: object
                  required: [state_old, state_new]
                  properties:
                    state_old:
                      type: string
                      enum: [DRAFT, PUBLIC, SUSPENDED]
                    state_new:
                      type: string
                      enum: [DRAFT, PUBLIC, SUSPENDED]
                    rule:
                      nullable: true
                      type: string
          400:
            description: "Invalid request or state transition."
          401:
            description: "Access denied."
          404:
            description: "Open Data DID not found."
        """
        try:
            vo = request.environ.get("vo", DEFAULT_VO)
            scope, name = parse_scope_name(f"{scope}/{name}", vo=vo)
            parameters = json_parameters()
            if not isinstance(parameters, dict) or set(parameters) != {'state'}:
                raise InputValidationError("Only 'state' can be updated on an OpenData DID.")
            result = opendata.update_opendata_did(
                scope=scope,
                name=name,
                state=param_get(parameters, 'state'),
                issuer=request.environ['issuer'],
                vo=vo,
            )
        except AccessDenied as error:
            return generate_http_error_flask(401, error)
        except OpenDataDataIdentifierNotFound as error:
            return generate_http_error_flask(404, error)
        except Exception as error:
            return generate_http_error_flask(400, error)
        return Response(status=200, mimetype='application/json', response=render_json(**result))

    def delete(self, scope: str, name: str) -> "Response":
        """
        ---
        summary: Delete Open Data DID
        description: "Deletes an entry in the Open Data catalog."
        tags:
          - Open Data
        parameters:
          - name: scope
            in: path
            description: "The scope of the data identifier to be deleted."
            schema:
              type: string
            required: true
            style: simple
          - name: name
            in: path
            description: "The name of the data identifier to be deleted."
            schema:
              type: string
            required: true
            style: simple
        responses:
          204:
            description: "Open Data DID successfully deleted. No content is returned."
          400:
            description: "Invalid input: The provided scope/name is not valid."
          401:
            description: "Access denied: Invalid authentication."
          404:
            description: "Data Identifier not found."
        """
        try:
            scope, name = parse_scope_name(f"{scope}/{name}", request.environ.get("vo", DEFAULT_VO))
            opendata.delete_opendata_did(scope=scope, name=name, issuer=request.environ['issuer'], vo=request.environ.get("vo", DEFAULT_VO))
        except AccessDenied as error:
            return generate_http_error_flask(401, error)
        except OpenDataDataIdentifierNotFound as error:
            return generate_http_error_flask(404, error)
        except Exception as error:
            return generate_http_error_flask(400, error)
        return Response(status=204, mimetype='application/json')


def _portal_record_error(error: Exception) -> "Response":
    """Map portal-record errors consistently with the existing OpenData API."""
    if isinstance(error, AccessDenied):
        return generate_http_error_flask(401, error)
    if isinstance(error, OpenDataDataIdentifierNotFound):
        return generate_http_error_flask(404, error)
    if isinstance(error, (OpenDataDuplicateDOI, OpenDataDuplicateRecordID)):
        return generate_http_error_flask(409, error)
    return generate_http_error_flask(400, error)


class OpenDataPortalRecordsView(ErrorHandlingMethodView):
    @check_accept_header_wrapper_flask(["application/json"])
    def get(self, scope: str, name: str) -> "Response":
        """
        ---
        summary: List Open Data publication records
        tags:
          - Open Data
        parameters:
          - {name: scope, in: path, required: true, schema: {type: string}}
          - {name: name, in: path, required: true, schema: {type: string}}
        responses:
          200:
            description: "A JSON object containing the publication records."
            content:
              application/json:
                schema:
                  type: object
                  required: [records]
                  properties:
                    records:
                      type: array
                      items:
                        type: object
                        required: [id, url, doi, record_id, meta]
                        properties:
                          id: {type: string, format: uuid}
                          url: {type: string, format: uri}
                          doi: {type: string, nullable: true}
                          record_id: {type: integer, nullable: true}
                          meta: {type: object, nullable: true, additionalProperties: true}
          404:
            description: "Open Data DID not found."
        """
        try:
            vo = request.environ.get("vo", DEFAULT_VO)
            scope, name = parse_scope_name(f"{scope}/{name}", vo=vo)
            records = opendata.get_opendata_portal_records(scope=scope, name=name, vo=vo)
            return Response(render_json(records=records), status=200, mimetype='application/json')
        except Exception as error:
            return _portal_record_error(error)

    def post(self, scope: str, name: str) -> "Response":
        """
        ---
        summary: Add an Open Data publication record
        tags:
          - Open Data
        parameters:
          - {name: scope, in: path, required: true, schema: {type: string}}
          - {name: name, in: path, required: true, schema: {type: string}}
        requestBody:
          required: true
          content:
            application/json:
              schema:
                type: object
                required: [url]
                additionalProperties: false
                description: "At least one of doi or record_id must be provided."
                properties:
                  url: {type: string, format: uri}
                  doi: {type: string, nullable: true}
                  record_id: {type: integer, nullable: true}
                  meta: {type: object, nullable: true, additionalProperties: true}
        responses:
          201:
            description: "Publication record created; response contains the full record, including its UUID."
            content:
              application/json:
                schema:
                  type: object
                  required: [id, url, doi, record_id, meta]
                  properties:
                    id: {type: string, format: uuid}
                    url: {type: string, format: uri}
                    doi: {type: string, nullable: true}
                    record_id: {type: integer, nullable: true}
                    meta: {type: object, nullable: true, additionalProperties: true}
          400:
            description: "Invalid record fields."
          401:
            description: "Access denied."
          404:
            description: "Open Data DID not found."
          409:
            description: "DOI or portal RecordID already in use."
        """
        try:
            vo = request.environ.get("vo", DEFAULT_VO)
            scope, name = parse_scope_name(f"{scope}/{name}", vo=vo)
            parameters = json_parameters()
            if not isinstance(parameters, dict) or set(parameters) - {'url', 'doi', 'record_id', 'meta'}:
                raise InputValidationError('Unknown portal record field.')
            record = opendata.add_opendata_portal_record(
                scope=scope,
                name=name,
                url=param_get(parameters, 'url'),
                doi=parameters.get('doi'),
                record_id=parameters.get('record_id'),
                meta=parameters.get('meta'),
                issuer=request.environ['issuer'],
                vo=vo,
            )
            return Response(render_json(**record), status=201, mimetype='application/json')
        except Exception as error:
            return _portal_record_error(error)


class OpenDataPortalRecordView(ErrorHandlingMethodView):
    def put(self, scope: str, name: str, record_uuid: str) -> "Response":
        """
        ---
        summary: Update an Open Data publication record
        description: "Omitted fields remain unchanged. Explicit null clears DOI, RecordID, or metadata; at least one of DOI and RecordID must remain set."
        tags:
          - Open Data
        parameters:
          - {name: scope, in: path, required: true, schema: {type: string}}
          - {name: name, in: path, required: true, schema: {type: string}}
          - {name: record_uuid, in: path, required: true, schema: {type: string, format: uuid}}
        requestBody:
          required: true
          content:
            application/json:
              schema:
                type: object
                additionalProperties: false
                minProperties: 1
                properties:
                  url: {type: string, format: uri}
                  doi: {type: string, nullable: true}
                  record_id: {type: integer, nullable: true}
                  meta: {type: object, nullable: true, additionalProperties: true}
        responses:
          200:
            description: "Updated publication record, including its unchanged UUID."
            content:
              application/json:
                schema:
                  type: object
                  required: [id, url, doi, record_id, meta]
                  properties:
                    id: {type: string, format: uuid}
                    url: {type: string, format: uri}
                    doi: {type: string, nullable: true}
                    record_id: {type: integer, nullable: true}
                    meta: {type: object, nullable: true, additionalProperties: true}
          400:
            description: "Invalid update."
          401:
            description: "Access denied."
          404:
            description: "Open Data DID or publication record not found."
          409:
            description: "Identifier already in use."
        """
        try:
            vo = request.environ.get("vo", DEFAULT_VO)
            scope, name = parse_scope_name(f"{scope}/{name}", vo=vo)
            parameters = json_parameters()
            if not isinstance(parameters, dict) or not parameters or set(parameters) - {'url', 'doi', 'record_id', 'meta'}:
                raise InputValidationError('Provide at least one valid portal record field.')
            record = opendata.update_opendata_portal_record(
                scope=scope,
                name=name,
                record_uuid=record_uuid,
                issuer=request.environ['issuer'],
                vo=vo,
                **parameters,
            )
            return Response(render_json(**record), status=200, mimetype='application/json')
        except Exception as error:
            return _portal_record_error(error)

    def delete(self, scope: str, name: str, record_uuid: str) -> "Response":
        """
        ---
        summary: Delete an Open Data publication record
        tags:
          - Open Data
        parameters:
          - {name: scope, in: path, required: true, schema: {type: string}}
          - {name: name, in: path, required: true, schema: {type: string}}
          - {name: record_uuid, in: path, required: true, schema: {type: string, format: uuid}}
        responses:
          204:
            description: "Publication record removed."
          401:
            description: "Access denied."
          404:
            description: "Open Data DID or publication record not found."
        """
        try:
            vo = request.environ.get("vo", DEFAULT_VO)
            scope, name = parse_scope_name(f"{scope}/{name}", vo=vo)
            opendata.delete_opendata_portal_record(
                scope=scope,
                name=name,
                record_uuid=record_uuid,
                issuer=request.environ['issuer'],
                vo=vo,
            )
            return Response(status=204, mimetype='application/json')
        except Exception as error:
            return _portal_record_error(error)


def blueprint() -> "Blueprint":
    bp = AuthenticatedBlueprint("opendata", __name__, url_prefix="/opendata")

    opendata_view = OpenDataView.as_view("opendata")
    bp.add_url_rule("/dids", view_func=opendata_view, methods=[HTTPMethod.GET.value])
    opendata_did_view = OpenDataDIDsView.as_view("opendata_did")
    bp.add_url_rule("/dids/<scope>/<name>", view_func=opendata_did_view,
                    methods=[HTTPMethod.GET.value, HTTPMethod.POST.value, HTTPMethod.PUT.value, HTTPMethod.DELETE.value])

    portal_records_view = OpenDataPortalRecordsView.as_view("opendata_portal_records")
    bp.add_url_rule("/dids/<scope>/<name>/records", view_func=portal_records_view,
                    methods=[HTTPMethod.GET.value, HTTPMethod.POST.value])
    portal_record_view = OpenDataPortalRecordView.as_view("opendata_portal_record")
    bp.add_url_rule("/dids/<scope>/<name>/records/<record_uuid>", view_func=portal_record_view,
                    methods=[HTTPMethod.PUT.value, HTTPMethod.DELETE.value])

    bp.after_request(response_headers)

    return bp


def make_doc() -> "Flask":
    """ Only used for sphinx documentation """
    doc_app = Flask(__name__)
    doc_app.register_blueprint(blueprint())
    return doc_app
