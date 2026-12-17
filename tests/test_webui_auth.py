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

from flask import Flask

from rucio.web.ui.flask.common import utils


def test_redirect_to_last_known_url_decodes_path_set_by_javascript():
    """ WEBUI: The requested path set URI-encoded by the WebUI JavaScript is decoded, a path set by the server is kept """
    app = Flask(__name__)
    for cookie_value, location in (('https%3A%2F%2Fwebui.example%2Fui%2Faccount%3Faccount%3Djdoe', 'https://webui.example/ui/account?account=jdoe'),
                                   ('/ui/did?scope=user.jdoe&name=a%26b', '/ui/did?scope=user.jdoe&name=a%26b')):
        with app.test_request_context('/x509', headers={'Cookie': f'rucio-requested-path={cookie_value}'}):
            response = utils.redirect_to_last_known_url([])
        assert response.headers['Location'] == location
