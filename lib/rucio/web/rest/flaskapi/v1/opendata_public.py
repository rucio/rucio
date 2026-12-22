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

from flask import Blueprint, Flask, Response

from rucio.common.constants import HTTPMethod
from rucio.web.rest.flaskapi.v1.common import ErrorHandlingMethodView, check_accept_header_wrapper_flask, response_headers
from rucio.web.rest.flaskapi.v1.opendata import OpenDataDIDsView, OpenDataView


class OpenDataPublicView(ErrorHandlingMethodView):

    @check_accept_header_wrapper_flask(["application/json"])
    def get(self) -> "Response":
        """
        ---
        summary: List Open Data DIDs marked as public
        description: "Retrieves a list of public Open Data DIDs without requiring a Rucio authentication token. Supports optional query parameters for pagination."
        tags:
          - Open Data Public
        security: []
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
                            enum: [PUBLIC]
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
            description: "Access denied by server policy."
          400:
            description: "Invalid request or query parameters."
        """
        return OpenDataView.get_helper(public=True)


class OpenDataPublicDIDsView(ErrorHandlingMethodView):

    @check_accept_header_wrapper_flask(["application/json"])
    def get(self, scope: str, name: str) -> "Response":
        """
        ---
        summary: Get Open Data DID Information for public Open Data DIDs
        description: "Retrieves information about a PUBLIC Open Data DID without requiring authentication, including external publication identifiers grouped by portal URL."
        tags:
          - Open Data Public
        security: []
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
          - name: X-Rucio-VO
            in: header
            description: "Optional virtual organization. Defaults to the default VO."
            schema:
              type: string
            required: false
        responses:
          200:
            description: "Public Open Data DID information, including publication identifiers grouped by portal URL. File information is optional."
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
                      enum: [PUBLIC]
                    created_at:
                      type: string
                    updated_at:
                      type: string
                    identifiers:
                      type: array
                      description: "External publication identifiers grouped by portal URL."
                      items:
                        type: object
                        properties:
                          url:
                            type: string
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
                  with_publications_and_files:
                    summary: "Response with publication records and files"
                    description: "Example with external publications and files=1."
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
                        - url: "https://data.example.org"
                          records:
                            - id: "67f7de8a-0f47-4714-a96a-b3104aaf8036"
                              doi: null
                              record_id: 789
                              meta: null
                      rule: null
                      files:
                        - scope: demo
                          name: example.root
                          bytes: 1024
                          adler32: "00000001"
                          uris:
                            - "https://storage.example.org/data/example.root"
                      files_summary:
                        length: 1
                        bytes: 1024
                        extensions:
                          - root
                        replicas_missing: 0
                        request_cache_hit: false
                        request_time_elapsed_millis: 12.5
          401:
            description: "Access denied by server policy."
          404:
            description: "Data Identifier not found."
          400:
            description: "Invalid request or input parameters."
        """

        return OpenDataDIDsView.get_helper(scope=scope, name=name, public=True)


def blueprint() -> "Blueprint":
    bp = Blueprint("opendata_public", __name__, url_prefix="/opendata/public")

    opendata_public_view = OpenDataPublicView.as_view("opendata")
    bp.add_url_rule("/dids", view_func=opendata_public_view, methods=[HTTPMethod.GET.value])

    opendata_private_did_view = OpenDataPublicDIDsView.as_view("opendata_did")
    bp.add_url_rule("/dids/<scope>/<name>", view_func=opendata_private_did_view, methods=[HTTPMethod.GET.value])

    bp.after_request(response_headers)

    return bp


def make_doc() -> "Flask":
    """ Only used for sphinx documentation """
    doc_app = Flask(__name__)
    doc_app.register_blueprint(blueprint())
    return doc_app
