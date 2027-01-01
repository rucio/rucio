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

import datetime
import time
from base64 import b64decode
from concurrent.futures import ThreadPoolExecutor
from threading import Barrier
from types import SimpleNamespace

import pytest
from paramiko import Message, RSAKey
from sqlalchemy import func, select
from sqlalchemy.orm import Session
from sqlalchemy.sql.dml import Delete

from rucio.common.exception import CannotAuthenticate, Duplicate
from rucio.common.utils import ssh_sign
from rucio.core import authentication
from rucio.core.authentication import strip_x509_proxy_attributes
from rucio.core.identity import add_account_identity, del_account_identity
from rucio.db.sqla import models
from rucio.db.sqla.constants import IdentityType
from rucio.db.sqla.session import get_engine
from rucio.gateway.authentication import get_auth_token_ssh, get_auth_token_user_pass, get_ssh_challenge_token
from rucio.tests.common import hdrdict, headers, loginhdr, vohdr

PUBLIC_KEY = "ssh-rsa AAAAB3NzaC1yc2EAAAABIwAAAQEAq5LySllrQFpPL"\
             "614sulXQ7wnIr1aGhGtl8b+HCB/0FhMSMTHwSjX78UbfqEorZ"\
             "V16rXrWPgUpvcbp2hqctw6eCbxwqcgu3uGWaeS5A0iWRw7oXU"\
             "h6ydnVy89zGzX1FJFFDZ+AgiZ3ytp55tg1bjqqhK1OSC0pJxd"\
             "Ne878TRVVo5MLI0S/rZY2UovCSGFaQG2iLj14wz/YqI7NFMUu"\
             "JFR4e6xmNsOP7fCZ4bGMsmnhR0GmY0dWYTupNiP5WdYXAfKEx"\
             "lnvFLTlDI5Mgh4Z11NraQ8pv4YE1woolYpqOc/IMMBBXFniTT"\
             "4tC7cgikxWb9ZmFe+r4t6yCDpX4IL8L5GOQ== test_comment"

INVALID_PADDED_PUBLIC_KEY = "ssh-rsa AAAAB3NzaC1yc2EAAAABIwAAAQEAq5LySllrQFpPL"\
    "614sulXQ7wnIr1aGhGtl8b+HCB/0FhMSMTHwSjX78UbfqEorZ"\
    "V16rXrWPgUpvcbp2hqctw6eCbxwqcgu3uGWaeS5A0iWRw7oXU"\
    "h6ydnVy89zGzX1FJFFDZ+AgiZ3ytp55tg1bjqqhK1OSC0pJxd"\
    "Ne878TRVVo5MLI0S/rZY2UovCSGFaQG2iLj14wz/YqI7NFMUu"\
    "JFR4e6xmNsOP7fCZ4bGMsmnhR0GmY0dWYTupNiP5WdYXAfKEx"\
    "lnvFLTlDI5Mgh4Z11NraQ8pv4YE1woolYpqOc/IMMBBXFniTT"\
    "4tC7cgikxWb9ZmFe+r4t6yCDpX4IL8L5GOQ test_comment"  # padding removed

PRIVATE_KEY = """-----BEGIN RSA PRIVATE KEY-----
MIIEoQIBAAKCAQEAq5LySllrQFpPL614sulXQ7wnIr1aGhGtl8b+HCB/0FhMSMTH
wSjX78UbfqEorZV16rXrWPgUpvcbp2hqctw6eCbxwqcgu3uGWaeS5A0iWRw7oXUh
6ydnVy89zGzX1FJFFDZ+AgiZ3ytp55tg1bjqqhK1OSC0pJxdNe878TRVVo5MLI0S
/rZY2UovCSGFaQG2iLj14wz/YqI7NFMUuJFR4e6xmNsOP7fCZ4bGMsmnhR0GmY0d
WYTupNiP5WdYXAfKExlnvFLTlDI5Mgh4Z11NraQ8pv4YE1woolYpqOc/IMMBBXFn
iTT4tC7cgikxWb9ZmFe+r4t6yCDpX4IL8L5GOQIBIwKCAQBObw+s9a1fPzokbI7y
s9Ae9u1RtaWIQph/5fCB4viZwfb8sbpm7hmSLjh0Zu4GNbI/aRshW3cnwWu6PlyM
R2svnMZKWwemKdcEadzABgESyxPyCakbCrLmBvet6J0t3HdZsoK/Gd/w/edFTlgn
L/Y/Hn67B6MJbA1ae/4lHzz0XY5qpmDNkMYvIWdUdpXnX6QIY23ZqLiHz1HlpI1K
fGBWjGj2p61p8iUc30+mP9wjDUFxUlE9koLfVp93tOA4KRVUkJdKpKeSFulJODu8
FL+bfdil3d4vNWTxsr4AHpyf9VKj+RzlvUuz4NZGdCLGsj10QEINIi1rgg5q9Dqx
Ay9LAoGBAOP0x4yfY93T4t3DOWVUw4NCovTI9maED8SGGJ6r00ee7GVrAHHFlZBt
tazaBXRYTbmNO74TxeTSX0Z1wfU9Q2krxttGwoMyWNhRzm/76SunmRAPtrnnZvC7
WkMdcTVTNj5xuZxVaxvLAHQh639rp3D5mzNpyBseo0CwYaaLYfgfAoGBAMCueZKd
pcl+Tj89JLgqHPxzvIDN9YU1fPOH4oD5zfeFryaSS9EiYIDKqJsdGIGgIk3kbU2P
DouJ68yZybij6oI+VkGCSCHSR0KQDwXABr7h5+KscggksGsWRObrMxMvpB3NBtv9
O8dPspOmH6XbcgIwb/rJCJxOUSklKiUCJVanAoGAVKtgD6jqlDjB+pj4D7HE9j1S
eC1i1Z7EByp+LE5zC/kzO5zFppnYd3k02c1Se6vFGQiSiG2+iDDhjzMNhvl/cDTU
1RpIP1vX21GV0dKYb0zhFJgfTF1Dffxx+6vZl3atv2wRvblTqzzFp3pQKANqFATw
gM+E1t9+dxzxEflBpU0CgYB+nopnqWzyH80E/EtUc3IiPW0+szrxIyY5onBGIIAJ
DrTtdhSQvtGzuGArauQ37ONXwf6vT2FUYfK5puOlOIQps++KImnqVvugxREvqhMP
uQYYnTT+CXs/DqJOmo9HH06XPZbLFB/4ASw1JAYrKc6TuW4odXqv27GtUu/PLUu8
mQKBgQDTinWi2THxJhzYloxupcgW0kI+htxOr5QcXUxIPh4zc7lsHyzZ4IqNISaa
AYkc9cZ+tulIOvu5mTS6OwfMIv8ql5j4xjyrCEYs9zG1vc+0IB5r0tea2unn+bxE
VPEtp2ruk2N7rv0DixwcEQlD/DqsfmR2/QWDeDd1xxoTXPhIXQ==
-----END RSA PRIVATE KEY-----"""


@pytest.mark.parametrize('dn, stripped_dn', [
    ('', ''),
    ('/DC=com/DC=example/OU=Users/CN=John Doe', '/DC=com/DC=example/OU=Users/CN=John Doe'),
    ('/DC=com/DC=example/OU=Users/CN=123456789/CN=John Doe', '/DC=com/DC=example/OU=Users/CN=123456789/CN=John Doe'),
    ('/DC=com/DC=example/OU=Users/CN=John Doe/CN=limited proxy', '/DC=com/DC=example/OU=Users/CN=John Doe'),
    ('/DC=com/DC=example/OU=Users/CN=John Doe/CN=proxy', '/DC=com/DC=example/OU=Users/CN=John Doe'),
    ('/DC=com/DC=example/OU=Users/CN=John Doe/CN=123456789', '/DC=com/DC=example/OU=Users/CN=John Doe'),
    ('/DC=com/DC=example/OU=Users/CN=John Doe/CN=limited proxy/CN=123456789', '/DC=com/DC=example/OU=Users/CN=John Doe'),
    ('/DC=com/DC=example/OU=Users/CN=John Doe/CN=proxy/CN=123456789', '/DC=com/DC=example/OU=Users/CN=John Doe'),
    ('/DC=com/DC=example/OU=Users/CN=John Doe/CN=123456789/CN=123456789', '/DC=com/DC=example/OU=Users/CN=John Doe'),
    ('CN=John Doe,OU=Users,DC=example,DC=com', 'CN=John Doe,OU=Users,DC=example,DC=com'),
    ('CN=John Doe,CN=123456789,OU=Users,DC=example,DC=com', 'CN=John Doe,CN=123456789,OU=Users,DC=example,DC=com'),
    ('CN=limited proxy,CN=John Doe,OU=Users,DC=example,DC=com', 'CN=John Doe,OU=Users,DC=example,DC=com'),
    ('CN=proxy,CN=John Doe,OU=Users,DC=example,DC=com', 'CN=John Doe,OU=Users,DC=example,DC=com'),
    ('CN=123456789,CN=John Doe,OU=Users,DC=example,DC=com', 'CN=John Doe,OU=Users,DC=example,DC=com'),
    ('CN=123456789,CN=limited proxy,CN=John Doe,OU=Users,DC=example,DC=com', 'CN=John Doe,OU=Users,DC=example,DC=com'),
    ('CN=123456789,CN=proxy,CN=John Doe,OU=Users,DC=example,DC=com', 'CN=John Doe,OU=Users,DC=example,DC=com'),
    ('CN=123456789,CN=123456789,CN=John Doe,OU=Users,DC=example,DC=com', 'CN=John Doe,OU=Users,DC=example,DC=com'),
])
def test_strip_x509_proxy_attributes(vo, dn, stripped_dn):
    """ AUTHENTICATION (CORE): Test the stripping of X509-proxy attributes"""
    assert strip_x509_proxy_attributes(dn) == stripped_dn


def test_ssh_sign_uses_rsa_sha2_256():
    """AUTHENTICATION (COMMON): ssh_sign must sign with rsa-sha2-256, not the removed ssh-rsa (SHA-1)."""
    signature = ssh_sign(PRIVATE_KEY, 'challenge-0123456789abcdef')
    # the algorithm name is the first field of the signature blob
    algorithm = Message(b64decode(signature)).get_text()
    assert algorithm == 'rsa-sha2-256'


@pytest.mark.noparallel(reason='changes identities of the same account')
class TestAuthCoreGateway:
    """
    TestAuthCoreGateway
    """

    def test_get_auth_token_user_pass_success(self, vo):
        """AUTHENTICATION (CORE): Username and password (correct credentials)."""
        result = get_auth_token_user_pass(account='root', username='ddmlab', password='secret', appid='test', ip='127.0.0.1', vo=vo)
        assert result is not None

    def test_get_auth_token_user_pass_fail(self, vo):
        """AUTHENTICATION (CORE): Username and password (correct credentials)."""
        result = get_auth_token_user_pass(account='root', username='ddmlab', password='not_secret', appid='test', ip='127.0.0.1', vo=vo)
        assert result is None

    def test_get_auth_token_ssh_success(self, vo, root_account):
        """AUTHENTICATION (CORE): SSH RSA public key exchange (good signature)."""

        try:
            add_account_identity(PUBLIC_KEY, IdentityType.SSH, root_account, email='ph-adp-ddm-lab@cern.ch')
        except Duplicate:
            pass  # might already exist, can skip

        challenge_token = get_ssh_challenge_token(account='root', appid='test', ip='127.0.0.1', vo=vo).get('token')

        signature = ssh_sign(PRIVATE_KEY, challenge_token)

        result = get_auth_token_ssh(account='root', signature=signature, appid='test', ip='127.0.0.1', vo=vo)

        assert result is not None

        del_account_identity(PUBLIC_KEY, IdentityType.SSH, root_account)

    def test_get_auth_token_ssh_fail(self, vo, root_account):
        """AUTHENTICATION (CORE): SSH RSA public key exchange (wrong signature)."""

        try:
            add_account_identity(PUBLIC_KEY, IdentityType.SSH, root_account, email='ph-adp-ddm-lab@cern.ch')
        except Duplicate:
            pass  # might already exist, can skip

        signature = ssh_sign(PRIVATE_KEY, 'sign_something_else')

        result = get_auth_token_ssh(account='root', signature=signature, appid='test', ip='127.0.0.1', vo=vo)

        assert result is None

        del_account_identity(PUBLIC_KEY, IdentityType.SSH, root_account)

    def test_invalid_padding(self, vo, root_account):
        """AUTHENTICATION (CORE): SSH RSA public key exchange (public key with invalid padding)."""

        try:
            add_account_identity(INVALID_PADDED_PUBLIC_KEY, IdentityType.SSH, root_account, email='ph-adp-ddm-lab@cern.ch')
        except Duplicate:
            pass  # might already exist, can skip

        challenge_token = get_ssh_challenge_token(account='root', appid='test', ip='127.0.0.1', vo=vo).get('token')

        signature = ssh_sign(PRIVATE_KEY, challenge_token)
        result = get_auth_token_ssh(account='root', signature=signature, appid='test', ip='127.0.0.1', vo=vo)
        assert result is not None

        del_account_identity(INVALID_PADDED_PUBLIC_KEY, IdentityType.SSH, root_account)


def test_userpass_fail(vo, rest_client):
    """AUTHENTICATION (REST): Username and password (wrong credentials)."""
    response = rest_client.get('/auth/userpass', headers=headers(loginhdr('wrong', 'wrong', 'wrong'), vohdr(vo)))
    assert response.status_code == 401


def test_userpass_success(vo, rest_client):
    """AUTHENTICATION (REST): Username and password (correct credentials)."""
    response = rest_client.get('/auth/userpass', headers=headers(loginhdr('root', 'ddmlab', 'secret'), vohdr(vo)))
    assert response.status_code == 200
    assert len(response.headers.get('X-Rucio-Auth-Token')) > 32


@pytest.mark.noparallel(reason='changes identities of the same account')
def test_ssh_success(vo, rest_client, root_account):
    """AUTHENTICATION (REST): SSH RSA public key exchange (correct credentials)."""

    try:
        add_account_identity(PUBLIC_KEY, IdentityType.SSH, root_account, email='ph-adp-ddm-lab@cern.ch')
    except Duplicate:
        pass  # might already exist, can skip

    headers_dict = {'X-Rucio-Account': 'root'}
    response = rest_client.get('/auth/ssh_challenge_token', headers=headers(hdrdict(headers_dict), vohdr(vo)))
    assert response.status_code == 200
    assert response.headers.get('X-Rucio-SSH-Challenge-Token')

    signature = ssh_sign(PRIVATE_KEY, response.headers.get('X-Rucio-SSH-Challenge-Token'))

    headers_dict = {'X-Rucio-Account': 'root', 'X-Rucio-SSH-Signature': signature}
    response = rest_client.get('/auth/ssh', headers=headers(hdrdict(headers_dict), vohdr(vo)))
    assert response.status_code == 200
    assert len(response.headers.get('X-Rucio-Auth-Token')) > 32

    response = rest_client.get('/auth/ssh', headers=headers(hdrdict(headers_dict), vohdr(vo)))
    assert response.status_code == 401

    del_account_identity(PUBLIC_KEY, IdentityType.SSH, root_account)


@pytest.mark.noparallel(reason='changes identities of the same account')
def test_ssh_fail(vo, rest_client, root_account):
    """AUTHENTICATION (REST): SSH RSA public key exchange (wrong credentials)."""

    try:
        add_account_identity(PUBLIC_KEY, IdentityType.SSH, root_account, email='ph-adp-ddm-lab@cern.ch')
    except Duplicate:
        pass  # might already exist, can skip

    signature = ssh_sign(PRIVATE_KEY, 'sign_something_else')

    headers_dict = {'X-Rucio-Account': 'root', 'X-Rucio-SSH-Signature': signature}
    response = rest_client.get('/auth/ssh', headers=headers(hdrdict(headers_dict), vohdr(vo)))
    assert response.status_code == 401

    del_account_identity(PUBLIC_KEY, IdentityType.SSH, root_account)


@pytest.mark.noparallel(reason='adds many tokens')
def test_many_tokens(vo, root_account, db_session):
    """AUTHENTICATION (REST): Error when deleting too many tokens."""
    for i in range(2000):
        models.Token(account=root_account, token="dummytoken" + str(i), ip='127.0.0.1', expired_at=datetime.datetime.utcnow()).save(session=db_session)
    db_session.commit()

    # Ensures that the tokens are expired
    time.sleep(1)
    print(get_auth_token_user_pass(account='root', username='ddmlab', password='secret', appid='test', ip='127.0.0.1', vo=vo))


def test_non_jwt_validation():
    """ AUTHENTICATION: passing a fake X-Rucio-Auth-Token that looks like a JWT """
    from rucio.gateway.authentication import validate_auth_token
    with pytest.raises(CannotAuthenticate):
        validate_auth_token('a.b.c')


@pytest.fixture
def ssh_login_account(random_account, db_session):
    add_account_identity(PUBLIC_KEY, IdentityType.SSH, random_account,
                         email='ssh-test@example.org', session=db_session)
    try:
        yield random_account
    finally:
        db_session.rollback()


def test_ssh_challenge_is_single_use(ssh_login_account, db_session):
    challenge = authentication.get_ssh_challenge_token(ssh_login_account, 'test', session=db_session)
    signature = ssh_sign(PRIVATE_KEY, challenge['token'])

    result = authentication.get_auth_token_ssh(ssh_login_account, signature, 'test', session=db_session)
    assert result is not None
    assert authentication.validate_auth_token(result['token'], session=db_session)['account'] == ssh_login_account
    assert authentication.get_auth_token_ssh(ssh_login_account, signature, 'test', session=db_session) is None


def test_ssh_challenge_storage(ssh_login_account, db_session):
    before = datetime.datetime.utcnow()
    challenge = authentication.get_ssh_challenge_token(ssh_login_account, 'test', ip='127.0.0.1', session=db_session)
    after = datetime.datetime.utcnow()
    stored = db_session.get(models.SSHChallengeToken, challenge['token'])

    assert stored.account == ssh_login_account
    assert stored.ip == '127.0.0.1'
    assert before + datetime.timedelta(seconds=10) <= stored.expired_at <= after + datetime.timedelta(seconds=10)
    assert stored.expired_at == challenge['expires_at']
    assert len(stored.challenge) == 43
    assert not stored.challenge.startswith('challenge-')
    assert db_session.get(models.Token, challenge['token']) is None
    with pytest.raises(CannotAuthenticate):
        authentication.validate_auth_token(challenge['token'], session=db_session)


def test_ssh_wrong_signature_preserves_challenge(ssh_login_account, db_session):
    challenge = authentication.get_ssh_challenge_token(ssh_login_account, 'test', session=db_session)
    wrong_signature = ssh_sign(PRIVATE_KEY, 'another-challenge')
    assert authentication.get_auth_token_ssh(ssh_login_account, wrong_signature, 'test', session=db_session) is None
    signature = ssh_sign(PRIVATE_KEY, challenge['token'])
    assert authentication.get_auth_token_ssh(ssh_login_account, signature, 'test', session=db_session) is not None


def test_ssh_only_matching_challenge_is_consumed(ssh_login_account, db_session):
    first = authentication.get_ssh_challenge_token(ssh_login_account, 'test', session=db_session)
    second = authentication.get_ssh_challenge_token(ssh_login_account, 'test', session=db_session)
    assert first['token'] != second['token']
    for challenge in (second, first):
        signature = ssh_sign(PRIVATE_KEY, challenge['token'])
        assert authentication.get_auth_token_ssh(ssh_login_account, signature, 'test', session=db_session) is not None


def test_ssh_challenge_is_account_bound(ssh_login_account, random_account_factory, db_session):
    other = random_account_factory()
    add_account_identity(PUBLIC_KEY, IdentityType.SSH, other, email='ssh-test@example.org', session=db_session)
    challenge = authentication.get_ssh_challenge_token(ssh_login_account, 'test', session=db_session)
    signature = ssh_sign(PRIVATE_KEY, challenge['token'])
    assert authentication.get_auth_token_ssh(other, signature, 'test', session=db_session) is None
    assert authentication.get_auth_token_ssh(ssh_login_account, signature, 'test', session=db_session) is not None


@pytest.mark.parametrize('expires_during_verification', [False, True])
def test_ssh_expired_challenge_is_rejected(ssh_login_account, db_session, monkeypatch, expires_during_verification):
    challenge = authentication.get_ssh_challenge_token(ssh_login_account, 'test', session=db_session)
    stored = db_session.get(models.SSHChallengeToken, challenge['token'])
    signature = ssh_sign(PRIVATE_KEY, challenge['token'])
    if expires_during_verification:
        original_verify = RSAKey.verify_ssh_sig

        def verify_and_expire(key, data, message):
            verified = original_verify(key, data, message)
            stored.expired_at = datetime.datetime.utcnow() - datetime.timedelta(seconds=1)
            db_session.flush()
            return verified

        monkeypatch.setattr(RSAKey, 'verify_ssh_sig', verify_and_expire)
    else:
        stored.expired_at = datetime.datetime.utcnow() - datetime.timedelta(seconds=1)
        db_session.flush()
    assert authentication.get_auth_token_ssh(ssh_login_account, signature, 'test', session=db_session) is None


def test_ssh_challenge_cleanup_preserves_active_challenges(ssh_login_account, db_session):
    expired = authentication.get_ssh_challenge_token(ssh_login_account, 'test', session=db_session)
    stored = db_session.get(models.SSHChallengeToken, expired['token'])
    stored.expired_at = datetime.datetime.utcnow() - datetime.timedelta(seconds=1)
    db_session.flush()
    active = authentication.get_ssh_challenge_token(ssh_login_account, 'test', session=db_session)
    authentication.get_ssh_challenge_token(ssh_login_account, 'test', session=db_session)
    remaining = set(db_session.execute(select(models.SSHChallengeToken.challenge).where(
        models.SSHChallengeToken.account == ssh_login_account)).scalars())
    assert expired['token'] not in remaining
    assert active['token'] in remaining
    assert len(remaining) == 2


def test_ssh_failed_token_issuance_restores_challenge(ssh_login_account, db_session, monkeypatch):
    challenge = authentication.get_ssh_challenge_token(ssh_login_account, 'test', session=db_session)
    signature = ssh_sign(PRIVATE_KEY, challenge['token'])

    def fail_to_save(*args, **kwargs):
        raise RuntimeError('Simulated token issuance failure')

    with monkeypatch.context() as patch:
        patch.setattr(models.Token, 'save', fail_to_save)
        with pytest.raises(RuntimeError, match='Simulated token issuance failure'):
            with db_session.begin_nested():
                authentication.get_auth_token_ssh(ssh_login_account, signature, 'test', session=db_session)
    assert authentication.get_auth_token_ssh(ssh_login_account, signature, 'test', session=db_session) is not None


def test_ssh_legacy_challenge_is_not_a_bearer_token(ssh_login_account, db_session):
    challenge = authentication.get_ssh_challenge_token(ssh_login_account, 'test', session=db_session)
    legacy = 'challenge-' + challenge['token']
    models.Token(account=ssh_login_account, token=legacy).save(session=db_session)
    with pytest.raises(CannotAuthenticate, match='Challenge tokens'):
        authentication.validate_auth_token(legacy, session=db_session)
    signature = ssh_sign(PRIVATE_KEY, legacy)
    assert authentication.get_auth_token_ssh(ssh_login_account, signature, 'test', session=db_session) is None


def test_concurrent_ssh_logins_consume_challenge_once(ssh_login_account, db_session, monkeypatch):
    engine = get_engine()
    if engine.dialect.name == 'sqlite':
        pytest.skip('Requires concurrent database writers')
    challenge = authentication.get_ssh_challenge_token(ssh_login_account, 'test', session=db_session)
    # Give this database concurrency test time to synchronise both workers.
    stored = db_session.get(models.SSHChallengeToken, challenge['token'])
    stored.expired_at = datetime.datetime.utcnow() + datetime.timedelta(minutes=5)
    db_session.commit()
    signature = ssh_sign(PRIVATE_KEY, challenge['token'])
    barrier = Barrier(2)
    original_verify = RSAKey.verify_ssh_sig

    def synchronised_verify(key, data, message):
        verified = original_verify(key, data, message)
        if verified:
            barrier.wait(timeout=10)
        return verified

    def login():
        with Session(engine) as session, session.begin():
            return authentication.get_auth_token_ssh(ssh_login_account, signature, 'test', session=session)

    monkeypatch.setattr(RSAKey, 'verify_ssh_sig', synchronised_verify)
    with ThreadPoolExecutor(max_workers=2) as pool:
        results = list(pool.map(lambda _: login(), range(2)))
    assert sum(result is not None for result in results) == 1
    assert db_session.execute(select(func.count()).select_from(models.Token).where(
        models.Token.account == ssh_login_account)).scalar_one() == 1
    assert db_session.get(models.SSHChallengeToken, challenge['token']) is None


@pytest.mark.parametrize('elapsed_seconds', [5, 10, 20])
def test_ssh_challenge_expiry_after_database_wait(ssh_login_account, db_session, monkeypatch, elapsed_seconds):
    challenge = authentication.get_ssh_challenge_token(ssh_login_account, 'test', session=db_session)
    now = datetime.datetime.utcnow()
    stored = db_session.get(models.SSHChallengeToken, challenge['token'])
    stored.expired_at = now + datetime.timedelta(seconds=10)
    db_session.flush()
    signature = ssh_sign(PRIVATE_KEY, challenge['token'])

    class Clock(datetime.datetime):
        current = now

        @classmethod
        def utcnow(cls):
            return cls.current

    original_execute = db_session.execute

    def execute_with_wait(statement, *args, **kwargs):
        result = original_execute(statement, *args, **kwargs)
        if isinstance(statement, Delete) and statement.table.name == 'ssh_challenge_tokens':
            # The DELETE's time cutoff was bound before waiting on the database.
            Clock.current = now + datetime.timedelta(seconds=elapsed_seconds)
        return result

    monkeypatch.setattr(authentication, 'datetime', SimpleNamespace(datetime=Clock, timedelta=datetime.timedelta))
    monkeypatch.setattr(db_session, 'execute', execute_with_wait)
    result = authentication.get_auth_token_ssh(ssh_login_account, signature, 'test', session=db_session)
    assert (result is not None) == (elapsed_seconds < 10)
    expected_tokens = 1 if elapsed_seconds < 10 else 0
    assert db_session.execute(select(func.count()).select_from(models.Token).where(
        models.Token.account == ssh_login_account)).scalar_one() == expected_tokens
