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

from unittest import mock

from flask import Flask

from rucio.web.ui.flask import bp
from rucio.web.ui.flask.common import utils


def test_finalize_auth_sets_httponly_token_cookie():
    """ WEBUI: The auth token cookie is HttpOnly, the other WebUI cookies stay readable by the WebUI JavaScript """
    valid_token_dict = {'account': 'root', 'vo': 'def', 'identity': '/CN=test', 'token': 'sometoken'}
    app = Flask(__name__)
    with app.test_request_context('/x509', headers={'Cookie': 'rucio-requested-path=/'}), \
            mock.patch.object(utils, 'validate_webui_token', return_value=valid_token_dict), \
            mock.patch.object(utils, 'list_account_attributes', return_value=[]), \
            mock.patch.object(utils.identity, 'list_accounts_for_identity', return_value=['root']):
        response = utils.finalize_auth('sometoken', 'x509')

    cookies = {header.split('=', 1)[0]: header for header in response.headers.getlist('Set-Cookie')}
    assert 'HttpOnly' in cookies['x-rucio-auth-token']
    for name in ('x-rucio-auth-type', 'rucio-auth-token-created-at', 'rucio-selected-account', 'rucio-selected-vo'):
        assert 'HttpOnly' not in cookies[name]


def test_auth_x509_sets_httponly_token_cookie():
    """ WEBUI: The x509 token request of the WebUI JavaScript gets the token in a header and as an HttpOnly cookie """
    app = Flask(__name__)
    with app.test_request_context('/auth', headers={'Cookie': 'x-rucio-auth-type=x509'}), \
            mock.patch.object(bp, 'get_token', return_value='sometoken'):
        response = bp.auth()

    assert response.headers['X-Rucio-Auth-Token'] == 'sometoken'
    cookies = {header.split('=', 1)[0]: header for header in response.headers.getlist('Set-Cookie')}
    assert 'HttpOnly' in cookies['x-rucio-auth-token']


def test_redirect_to_last_known_url_decodes_path_set_by_javascript():
    """ WEBUI: The requested path set URI-encoded by the WebUI JavaScript is decoded, a path set by the server is kept """
    app = Flask(__name__)
    for cookie_value, location in (('https%3A%2F%2Fwebui.example%2Fui%2Faccount%3Faccount%3Djdoe', 'https://webui.example/ui/account?account=jdoe'),
                                   ('/ui/did?scope=user.jdoe&name=a%26b', '/ui/did?scope=user.jdoe&name=a%26b')):
        with app.test_request_context('/x509', headers={'Cookie': f'rucio-requested-path={cookie_value}'}):
            response = utils.redirect_to_last_known_url([])
        assert response.headers['Location'] == location
