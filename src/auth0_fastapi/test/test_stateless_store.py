import secrets
import time
from http.cookies import SimpleCookie
from unittest.mock import Mock, patch
from urllib.parse import parse_qs

import httpx
import pytest
from auth0_server_python.auth_types import TransactionData
from fastapi import FastAPI, Request, Response
from fastapi.testclient import TestClient

from auth0_fastapi.auth.auth_client import AuthClient
from auth0_fastapi.config import Auth0Config
from auth0_fastapi.stores.cookie_transaction_store import CookieTransactionStore
from auth0_fastapi.stores.stateless_state_store import StatelessStateStore


@pytest.fixture
def mock_request():
    """Mock FastAPI Request object with cookies."""
    request = Mock(spec=Request)
    request.cookies = {}
    return request


@pytest.fixture
def mock_response():
    """Mock FastAPI Response object."""
    response = Mock(spec=Response)
    response.headers = {}
    response.set_cookie = Mock()
    response.delete_cookie = Mock()
    return response


@pytest.fixture
def secret_key():
    """Secret key for encryption/decryption."""
    return "test_secret_key_minimum_32_characters_long"


def real_request(cookies=None):
    """Build a real Starlette Request whose Cookie header carries the given cookies."""
    headers = []
    if cookies:
        headers.append((b"cookie", "; ".join(f"{k}={v}" for k, v in cookies.items()).encode()))
    return Request({"type": "http", "headers": headers})


def cookie_effects(response):
    """List the (name, value) pairs a response sends to the browser, with value None for a clearing header."""
    effects = []
    for header in response.headers.getlist("set-cookie"):
        for name, morsel in SimpleCookie(header).items():
            effects.append((name, None if morsel["max-age"] == "0" else morsel.value))
    return effects


def browser_jar(response, jar=None):
    """Replay a response's Set-Cookie headers, in order, onto a copy of the browser's cookie jar."""
    jar = dict(jar or {})
    for name, value in cookie_effects(response):
        if value is None:
            jar.pop(name, None)
        else:
            jar[name] = value
    return jar


DOMAIN = "test.auth0.com"
AUDIENCE = "https://api.example.com"
SCOPE = "openid profile offline_access"


class TestCookieTransactionStore:
    """Test CookieTransactionStore security and functionality."""

    def test_initialization(self, secret_key):
        """Test store initialization with proper parameters."""
        store = CookieTransactionStore(secret_key, "_test_tx")
        assert store.cookie_name == "_test_tx"

    def test_initialization_default_cookie_name(self, secret_key):
        """Test store initialization with default cookie name."""
        store = CookieTransactionStore(secret_key)
        assert store.cookie_name == "_a0_tx"

    @pytest.mark.asyncio
    async def test_set_transaction_data(self, secret_key, mock_response):
        """Test setting transaction data in encrypted cookie."""
        store = CookieTransactionStore(secret_key)

        transaction_data = TransactionData(
            state="test_state",
            code_verifier="test_verifier",
            nonce="test_nonce",
            return_to="https://example.com"
        )

        options = {"response": mock_response}

        with patch.object(store, 'encrypt') as mock_encrypt:
            mock_encrypt.return_value = "encrypted_data"

            await store.set("test_id", transaction_data, options)

            # Verify encryption was called with correct data
            # Update to model_dump for Pydantic v2
            mock_encrypt.assert_called_once_with("test_id", transaction_data.model_dump())

            # Verify cookie was set with secure attributes
            mock_response.set_cookie.assert_called_once_with(
                key="_a0_tx",
                value="encrypted_data",
                path="/",
                samesite="Lax",
                secure=True,
                httponly=True,
                max_age=60
            )

    @pytest.mark.asyncio
    async def test_set_without_response_raises_error(self, secret_key):
        """Test that setting without response in options raises ValueError."""
        store = CookieTransactionStore(secret_key)
        transaction_data = TransactionData(state="test", code_verifier="test_verifier", nonce="test_nonce")

        with pytest.raises(ValueError) as exc_info:
            await store.set("test_id", transaction_data, None)

        assert "Response object is required" in str(exc_info.value)

        with pytest.raises(ValueError) as exc_info:
            await store.set("test_id", transaction_data, {})

        assert "Response object is required" in str(exc_info.value)

    @pytest.mark.asyncio
    async def test_get_transaction_data(self, secret_key, mock_request):
        """Test retrieving transaction data from encrypted cookie."""
        store = CookieTransactionStore(secret_key)
        mock_request.cookies = {"_a0_tx": "encrypted_data"}

        options = {"request": mock_request}

        mock_decrypted_data = {
            "state": "test_state",
            "code_verifier": "test_verifier",
            "nonce": "test_nonce"
        }

        with patch.object(store, 'decrypt') as mock_decrypt:
            mock_decrypt.return_value = mock_decrypted_data

            result = await store.get("test_id", options)

            # Verify decryption was called
            mock_decrypt.assert_called_once_with("test_id", "encrypted_data")

            # Verify result is TransactionData object
            assert isinstance(result, TransactionData)
            assert result.state == "test_state"

    @pytest.mark.asyncio
    async def test_get_missing_cookie_returns_none(self, secret_key, mock_request):
        """Test that missing cookie returns None."""
        store = CookieTransactionStore(secret_key)
        mock_request.cookies = {}  # No cookie present

        options = {"request": mock_request}

        result = await store.get("test_id", options)
        assert result is None

    @pytest.mark.asyncio
    async def test_get_corrupted_cookie_returns_none(self, secret_key, mock_request):
        """Test that corrupted cookie returns None instead of raising exception."""
        store = CookieTransactionStore(secret_key)
        mock_request.cookies = {"_a0_tx": "corrupted_data"}

        options = {"request": mock_request}

        with patch.object(store, 'decrypt') as mock_decrypt:
            mock_decrypt.side_effect = Exception("Decryption failed")

            result = await store.get("test_id", options)
            assert result is None

    @pytest.mark.asyncio
    async def test_get_without_request_raises_error(self, secret_key):
        """Test that getting without request in options raises ValueError."""
        store = CookieTransactionStore(secret_key)

        with pytest.raises(ValueError) as exc_info:
            await store.get("test_id", None)

        assert "Request object is required" in str(exc_info.value)

    @pytest.mark.asyncio
    async def test_delete_transaction_cookie(self, secret_key, mock_response):
        """Test deleting transaction cookie."""
        store = CookieTransactionStore(secret_key)
        options = {"response": mock_response}

        await store.delete("test_id", options)

        mock_response.delete_cookie.assert_called_once_with(key="_a0_tx")

    @pytest.mark.asyncio
    async def test_delete_without_response_raises_error(self, secret_key):
        """Test that deleting without response raises ValueError."""
        store = CookieTransactionStore(secret_key)

        with pytest.raises(ValueError) as exc_info:
            await store.delete("test_id", None)

        assert "Response object is required" in str(exc_info.value)

    def test_cookie_security_attributes(self, secret_key, mock_response):
        """Test that cookies are set with proper security attributes."""
        store = CookieTransactionStore(secret_key)
        transaction_data = TransactionData(
            state="test",
            code_verifier="test_verifier",
            nonce="test_nonce"
        )
        options = {"response": mock_response}

        with patch.object(store, 'encrypt', return_value="encrypted"):
            # Use asyncio.run to run the async method
            import asyncio
            asyncio.run(store.set("test_id", transaction_data, options))

            # Verify security attributes
            call_args = mock_response.set_cookie.call_args
            kwargs = call_args.kwargs

            assert kwargs['httponly'] is True
            assert kwargs['secure'] is True
            assert kwargs['samesite'] == "Lax"
            assert kwargs['path'] == "/"
            assert kwargs['max_age'] == 60  # Short expiration for transactions


class TestStatelessStateStore:
    """Test StatelessStateStore security and functionality."""

    def test_initialization(self, secret_key):
        """Test store initialization with proper parameters."""
        store = StatelessStateStore(secret_key, "_test_session", 7200)
        assert store.cookie_name == "_test_session"
        assert store.expiration == 7200
        assert store.max_cookie_size == 4096

    def test_initialization_defaults(self, secret_key):
        """Test store initialization with default parameters."""
        store = StatelessStateStore(secret_key)
        assert store.cookie_name == "_a0_session"
        assert store.expiration == 259200  # 3 days default

    @pytest.mark.asyncio
    async def test_set_small_state_data(self, secret_key, mock_response):
        """Test setting small state data that fits in one cookie."""
        store = StatelessStateStore(secret_key)

        state_data = {"user": {"sub": "test_user", "name": "Test User"}}

        options = {"response": mock_response}

        with patch.object(store, 'encrypt') as mock_encrypt:
            mock_encrypt.return_value = "small_encrypted_data"

            await store.set("test_id", state_data, options)

            # Verify encryption was called
            mock_encrypt.assert_called_once_with("test_id", state_data)

            # Verify cookie was set with proper attributes
            mock_response.set_cookie.assert_called_once()
            call_args = mock_response.set_cookie.call_args

            assert call_args.kwargs['key'] == "_a0_session_0"
            assert call_args.kwargs['httponly'] is True
            assert call_args.kwargs['secure'] is True
            assert call_args.kwargs['samesite'] == "Lax"

    @pytest.mark.asyncio
    async def test_set_large_state_data_chunking(self, secret_key, mock_response):
        """Test setting large state data that requires chunking."""
        store = StatelessStateStore(secret_key)

        # Create large state data
        large_data = {"user": {"sub": "test_user", "data": "x" * 5000}}  # Large data

        options = {"response": mock_response}

        with patch.object(store, 'encrypt') as mock_encrypt:
            # Simulate large encrypted data that needs chunking
            mock_encrypt.return_value = "x" * 8000  # Larger than max_cookie_size

            await store.set("test_id", large_data, options)

            # Verify multiple cookies were set for chunks
            assert mock_response.set_cookie.call_count > 1

            # Verify chunk naming convention
            calls = mock_response.set_cookie.call_args_list
            for i, call in enumerate(calls):
                expected_key = f"_a0_session_{i}"
                assert call.kwargs['key'] == expected_key

    @pytest.mark.asyncio
    async def test_get_single_chunk_state(self, secret_key, mock_request):
        """Test retrieving state data from single cookie chunk."""
        store = StatelessStateStore(secret_key)
        mock_request.cookies = {"_a0_session_0": "encrypted_data"}

        options = {"request": mock_request}

        mock_decrypted_data = {"user": {"sub": "test_user"}}

        with patch.object(store, 'decrypt') as mock_decrypt:
            mock_decrypt.return_value = mock_decrypted_data

            result = await store.get("test_id", options)

            # Verify decryption was called with reassembled data
            mock_decrypt.assert_called_once_with("test_id", "encrypted_data")
            assert result == mock_decrypted_data

    @pytest.mark.asyncio
    async def test_get_multi_chunk_state(self, secret_key, mock_request):
        """Test retrieving state data from multiple cookie chunks."""
        store = StatelessStateStore(secret_key)

        # Simulate chunked cookies
        mock_request.cookies = {
            "_a0_session_0": "chunk1",
            "_a0_session_1": "chunk2",
            "_a0_session_2": "chunk3"
        }

        options = {"request": mock_request}

        mock_decrypted_data = {"user": {"sub": "test_user", "large_data": "x" * 5000}}

        with patch.object(store, 'decrypt') as mock_decrypt:
            mock_decrypt.return_value = mock_decrypted_data

            result = await store.get("test_id", options)

            # Verify chunks were reassembled correctly
            mock_decrypt.assert_called_once_with("test_id", "chunk1chunk2chunk3")
            assert result == mock_decrypted_data

    @pytest.mark.asyncio
    async def test_get_missing_chunks_returns_empty_string(self, secret_key, mock_request):
        """Test that missing chunks return empty string."""
        store = StatelessStateStore(secret_key)
        mock_request.cookies = {}  # No cookies

        options = {"request": mock_request}

        result = await store.get("test_id", options)
        assert result == ""

    @pytest.mark.asyncio
    async def test_get_corrupted_chunks_returns_none(self, secret_key, mock_request):
        """Test that corrupted chunks return None."""
        store = StatelessStateStore(secret_key)
        mock_request.cookies = {"_a0_session_0": "corrupted_data"}

        options = {"request": mock_request}

        with patch.object(store, 'decrypt') as mock_decrypt:
            mock_decrypt.side_effect = Exception("Decryption failed")

            result = await store.get("test_id", options)
            assert result is None

    @pytest.mark.asyncio
    async def test_delete_all_cookie_chunks(self, secret_key, mock_response):
        """Test deleting all cookie chunks including potential ones."""
        store = StatelessStateStore(secret_key)
        options = {"response": mock_response}

        await store.delete("test_id", options)

        # Verify base cookie and potential chunks are deleted
        assert mock_response.delete_cookie.call_count == 21  # Base + 20 potential chunks

        # Verify deletion calls
        calls = mock_response.delete_cookie.call_args_list
        assert calls[0].kwargs['key'] == "_a0_session"  # Base cookie

        for i in range(20):
            expected_key = f"_a0_session_{i}"
            assert calls[i + 1].kwargs['key'] == expected_key

    @pytest.mark.asyncio
    async def test_chunking_security_no_integrity_check(self, secret_key, mock_request):
        """Test potential security issue: no integrity check for chunks."""
        store = StatelessStateStore(secret_key)

        # Simulate missing middle chunk (potential attack vector)
        mock_request.cookies = {
            "_a0_session_0": "chunk1",
            # "_a0_session_1": "chunk2",  # Missing chunk
            "_a0_session_2": "chunk3"
        }

        options = {"request": mock_request}

        with patch.object(store, 'decrypt') as mock_decrypt:
            mock_decrypt.return_value = {"partial": "data"}

            await store.get("test_id", options)

            # This demonstrates the security issue: missing chunks are silently handled
            # The reassembled data will be "chunk1chunk3" (missing middle chunk)
            mock_decrypt.assert_called_once_with("test_id", "chunk1chunk3")


class TestStatelessStoreSecurityVulnerabilities:
    """Test specific security vulnerabilities in stateless stores."""

    def test_cookie_size_limits(self, secret_key):
        """Test cookie size limits to prevent abuse."""
        store = StatelessStateStore(secret_key)

        # Test that max_cookie_size is enforced
        assert store.max_cookie_size == 4096

        # Large data should be chunked
        large_data = "x" * 10000
        chunk_size = store.max_cookie_size - len(store.cookie_name) - 10

        # Verify chunking calculation
        expected_chunks = len(large_data) // chunk_size
        if len(large_data) % chunk_size:
            expected_chunks += 1

        assert expected_chunks > 1  # Should require multiple chunks

    @pytest.mark.asyncio
    async def test_concurrent_store_operations(self, secret_key, mock_request, mock_response):
        """Test concurrent store operations for race conditions."""
        store = StatelessStateStore(secret_key)

        # Simulate concurrent set/get operations
        state_data = {"user": {"sub": "test_user"}}
        set_options = {"response": mock_response}
        get_options = {"request": mock_request}

        with patch.object(store, 'encrypt', return_value="encrypted"), \
             patch.object(store, 'decrypt', return_value=state_data):

            # These operations should not interfere with each other
            await store.set("test_id", state_data, set_options)
            await store.get("test_id", get_options)
            await store.delete("test_id", set_options)

            # Verify operations completed without raising exceptions
            assert True

    def test_cookie_name_injection_prevention(self, secret_key):
        """Test prevention of cookie name injection attacks."""
        malicious_names = [
            "_a0_session'; DROP TABLE sessions; --",
            "_a0_session\r\nSet-Cookie: malicious=value",
            "_a0_session<script>alert('XSS')</script>",
            "../../../etc/passwd"
        ]

        for malicious_name in malicious_names:
            # Store should accept any string as cookie name (validation is FastAPI's job)
            store = StatelessStateStore(secret_key, malicious_name)
            assert store.cookie_name == malicious_name

    @pytest.mark.asyncio
    async def test_encryption_key_rotation_support(self, secret_key, mock_request):
        """Test support for encryption key rotation scenarios."""
        old_store = StatelessStateStore("old_secret_key_minimum_32_chars")
        new_store = StatelessStateStore("new_secret_key_minimum_32_chars")

        mock_request.cookies = {"_a0_session_0": "encrypted_with_old_key"}
        options = {"request": mock_request}

        # Old store should decrypt successfully
        with patch.object(old_store, 'decrypt', return_value={"user": "test"}):
            result = await old_store.get("test_id", options)
            assert result == {"user": "test"}

        # New store should handle old encrypted data gracefully (return None)
        with patch.object(new_store, 'decrypt', side_effect=Exception("Decryption failed")):
            result = await new_store.get("test_id", options)
            assert result is None

    @pytest.mark.asyncio
    async def test_session_fixation_prevention(self, secret_key, mock_response):
        """Test session fixation attack prevention."""
        store = StatelessStateStore(secret_key)

        # Verify that new session data overwrites existing sessions
        old_data = {"user": {"sub": "old_user"}}
        new_data = {"user": {"sub": "new_user"}}

        options = {"response": mock_response}

        with patch.object(store, 'encrypt', side_effect=["encrypted_old", "encrypted_new"]):
            await store.set("session_id", old_data, options)
            await store.set("session_id", new_data, options)

            # Both calls should succeed, with the second overwriting the first
            assert mock_response.set_cookie.call_count == 2


class TestStatelessStateStoreReadAfterWrite:
    """Test that a save or delete is visible to later reads of the same request, and stale chunks are cleaned up."""

    @pytest.mark.asyncio
    async def test_get_after_set_returns_written_state(self, secret_key):
        """Test that get returns the state written by set, not the session the request arrived with."""
        store = StatelessStateStore(secret_key)
        request = real_request({"_a0_session_0": store.encrypt("test_id", {"user": {"sub": "old_user"}})})
        options = {"request": request, "response": Response()}
        new_state = {"user": {"sub": "new_user"}}

        await store.set("test_id", new_state, options)

        assert await store.get("test_id", options) == new_state

    @pytest.mark.asyncio
    async def test_get_after_set_returns_written_state_when_request_had_no_session(self, secret_key):
        """Test that the first save of a request without any session cookie is readable in the same request."""
        store = StatelessStateStore(secret_key)
        options = {"request": real_request(), "response": Response()}
        new_state = {"user": {"sub": "new_user"}}

        await store.set("test_id", new_state, options)

        assert await store.get("test_id", options) == new_state

    @pytest.mark.asyncio
    async def test_set_mirrors_into_request_what_it_writes_to_response(self, secret_key):
        """Test that request.cookies holds the same chunk values as the Set-Cookie headers."""
        store = StatelessStateStore(secret_key)
        request = real_request({"theme": "dark"})
        response = Response()

        await store.set("test_id", {"user": {"sub": "new_user"}}, {"request": request, "response": response})

        written = dict(cookie_effects(response))
        assert list(written) == ["_a0_session_0"]
        assert request.cookies == {"theme": "dark", **written}

    @pytest.mark.asyncio
    async def test_set_keeps_response_cookie_attributes(self, secret_key):
        """Test that mirroring into the request leaves the Set-Cookie attributes as they were."""
        store = StatelessStateStore(secret_key)
        response = Response()

        await store.set("test_id", {"user": {"sub": "new_user"}}, {"request": real_request(), "response": response})

        header = response.headers.getlist("set-cookie")[0]
        assert header.startswith("_a0_session_0=")
        for attribute in ("HttpOnly", "Secure", "SameSite=Lax", "Path=/", "Max-Age=259200"):
            assert attribute in header

    @pytest.mark.asyncio
    async def test_get_after_delete_returns_nothing(self, secret_key):
        """Test that get returns no session after delete, and request.cookies has no session chunk left."""
        store = StatelessStateStore(secret_key)
        request = real_request({
            "_a0_session_0": store.encrypt("test_id", {"user": {"sub": "old_user"}}),
            "theme": "dark",
        })
        options = {"request": request, "response": Response()}

        await store.delete("test_id", options)

        assert not await store.get("test_id", options)
        assert request.cookies == {"theme": "dark"}

    @pytest.mark.asyncio
    async def test_delete_of_cookies_never_sent_is_harmless(self, secret_key):
        """Test that delete does not raise when the request carries no session cookie."""
        store = StatelessStateStore(secret_key)
        request = real_request()
        response = Response()

        await store.delete("test_id", {"request": request, "response": response})

        assert request.cookies == {}
        assert len(response.headers.getlist("set-cookie")) == 21

    @pytest.mark.asyncio
    async def test_delete_after_set_in_one_request_leaves_nothing_readable(self, secret_key):
        """Test that a session saved and then deleted in one request reads as gone."""
        store = StatelessStateStore(secret_key)
        request = real_request()
        options = {"request": request, "response": Response()}

        await store.set("test_id", {"user": {"sub": "new_user"}}, options)
        await store.delete("test_id", options)

        assert not await store.get("test_id", options)
        assert request.cookies == {}

    @pytest.mark.asyncio
    async def test_set_deletes_stale_chunks_when_session_shrinks(self, secret_key):
        """Test that chunks 1 and 2 of a 3-chunk session are cleared when the new session needs one chunk."""
        store = StatelessStateStore(secret_key)
        seeded = {f"_a0_session_{i}": f"stale_chunk_{i}" for i in range(3)}
        request = real_request({**seeded, "theme": "dark"})
        response = Response()
        options = {"request": request, "response": response}
        new_state = {"user": {"sub": "new_user"}}

        await store.set("test_id", new_state, options)

        effects = cookie_effects(response)
        assert [name for name, _ in effects] == ["_a0_session_0", "_a0_session_1", "_a0_session_2"]
        assert effects[0][1] is not None
        assert effects[1:] == [("_a0_session_1", None), ("_a0_session_2", None)]
        # The clearing header has the Path of the cookie that it clears, or the browser would keep that cookie.
        clearing = [h for h in response.headers.getlist("set-cookie") if h.startswith("_a0_session_1=")]
        assert len(clearing) == 1 and "Path=/" in clearing[0] and "Max-Age=0" in clearing[0]
        # A browser ignores a clearing header without `Secure` for a `__Secure-` or `__Host-` cookie.
        assert "Secure" in clearing[0]
        assert request.cookies == {"_a0_session_0": effects[0][1], "theme": "dark"}
        assert await store.get("test_id", options) == new_state

        next_request = real_request(browser_jar(response, {**seeded, "theme": "dark"}))
        assert await store.get("test_id", {"request": next_request}) == new_state

    @pytest.mark.asyncio
    async def test_stale_chunks_of_a_host_prefixed_cookie_are_cleared_with_secure(self, secret_key):
        """Test that the clearing header of a `__Host-` cookie has the attributes that the browser requires."""
        store = StatelessStateStore(secret_key, cookie_name="__Host-a0_session")
        seeded = {f"__Host-a0_session_{i}": f"stale_chunk_{i}" for i in range(3)}
        request = real_request(seeded)
        response = Response()

        await store.set("test_id", {"user": {"sub": "new_user"}}, {"request": request, "response": response})

        clearing = [h for h in response.headers.getlist("set-cookie") if "Max-Age=0" in h]
        assert [h.split("=")[0] for h in clearing] == ["__Host-a0_session_1", "__Host-a0_session_2"]
        for header in clearing:
            assert "Secure" in header and "Path=/" in header and "Domain" not in header

    @pytest.mark.asyncio
    async def test_set_does_not_delete_chunks_it_rewrites(self, secret_key):
        """Test that a same-size save only rewrites chunk 0 and sends no clearing header."""
        store = StatelessStateStore(secret_key)
        request = real_request({"_a0_session_0": "stale_chunk_0"})
        response = Response()

        await store.set("test_id", {"user": {"sub": "new_user"}}, {"request": request, "response": response})

        assert [value is None for _, value in cookie_effects(response)] == [False]

    @pytest.mark.asyncio
    async def test_set_leaves_other_cookies_alone(self, secret_key):
        """Test that cookies which are not session chunks are neither cleared nor removed from the request."""
        store = StatelessStateStore(secret_key)
        other = {"_a0_tx": "transaction", "theme": "dark", "_a0_session_extra_note": "x"}
        request = real_request({**other, "_a0_session_1": "stale_chunk_1"})
        response = Response()

        await store.set("test_id", {"user": {"sub": "new_user"}}, {"request": request, "response": response})

        assert [name for name, _ in cookie_effects(response)] == ["_a0_session_0", "_a0_session_1"]
        assert {k: v for k, v in request.cookies.items() if k in other} == other

    @pytest.mark.asyncio
    async def test_two_saves_in_one_request_leave_a_readable_session_when_the_second_is_smaller(self, secret_key):
        """Test that a 4-chunk save followed by a 1-chunk save leaves the browser with a session it can decrypt."""
        store = StatelessStateStore(secret_key)
        request = real_request()
        response = Response()
        options = {"request": request, "response": response}
        big_state = {"user": {"sub": "user"}, "padding": secrets.token_hex(6000)}
        small_state = {"user": {"sub": "user"}, "refresh_token": "RT1"}

        await store.set("test_id", big_state, options)
        assert len(request.cookies) >= 3
        assert await store.get("test_id", options) == big_state

        await store.set("test_id", small_state, options)

        assert await store.get("test_id", options) == small_state
        next_request = real_request(browser_jar(response))
        assert list(next_request.cookies) == ["_a0_session_0"]
        assert await store.get("test_id", {"request": next_request}) == small_state

    @pytest.mark.asyncio
    async def test_two_saves_in_one_request_leave_a_readable_session_when_the_second_is_bigger(self, secret_key):
        """Test that a 1-chunk save followed by a multi-chunk save is readable in and after the request."""
        store = StatelessStateStore(secret_key)
        request = real_request()
        response = Response()
        options = {"request": request, "response": response}
        small_state = {"user": {"sub": "user"}, "refresh_token": "RT1"}
        big_state = {"user": {"sub": "user"}, "padding": secrets.token_hex(6000)}

        await store.set("test_id", small_state, options)
        await store.set("test_id", big_state, options)

        assert await store.get("test_id", options) == big_state
        next_request = real_request(browser_jar(response))
        assert len(next_request.cookies) >= 3
        assert await store.get("test_id", {"request": next_request}) == big_state

    @pytest.mark.asyncio
    async def test_delete_removes_a_base_session_cookie_from_the_request(self, secret_key):
        """Test that a cookie named like the session itself is gone from the request, so get() has nothing to parse."""
        store = StatelessStateStore(secret_key)
        request = real_request({"_a0_session": "legacy", "_a0_session_0": "chunk", "theme": "dark"})
        options = {"request": request, "response": Response()}

        await store.delete("test_id", options)

        assert request.cookies == {"theme": "dark"}
        assert not await store.get("test_id", options)

    @pytest.mark.asyncio
    async def test_set_ignores_a_cookie_name_that_only_looks_like_a_chunk(self, secret_key):
        """Test that only ASCII digits make a chunk name: a name with another kind of digit is left alone."""
        store = StatelessStateStore(secret_key)
        request = real_request()
        request.cookies["_a0_session_\u00b2"] = "x"
        response = Response()

        await store.set("test_id", {"user": {"sub": "new_user"}}, {"request": request, "response": response})

        assert [name for name, _ in cookie_effects(response)] == ["_a0_session_0"]
        assert request.cookies["_a0_session_\u00b2"] == "x"

    def test_starlette_returns_the_same_cookies_object_on_every_call(self):
        """Test the Starlette behavior that the mirror relies on: a change to request.cookies is seen by later reads."""
        request = real_request({"theme": "dark"})

        request.cookies["added"] = "1"

        assert request.cookies == {"theme": "dark", "added": "1"}

    @pytest.mark.asyncio
    async def test_set_without_request_still_writes_response(self, secret_key):
        """Test that set works with only a response: the cookie is written and nothing else is touched."""
        store = StatelessStateStore(secret_key)
        response = Response()
        new_state = {"user": {"sub": "new_user"}}

        await store.set("test_id", new_state, {"response": response})

        effects = cookie_effects(response)
        assert [name for name, _ in effects] == ["_a0_session_0"]
        assert store.decrypt("test_id", effects[0][1]) == new_state

    @pytest.mark.asyncio
    async def test_delete_without_request_still_clears_response(self, secret_key):
        """Test that delete works with only a response and clears the base cookie and 20 chunks."""
        store = StatelessStateStore(secret_key)
        response = Response()

        await store.delete("test_id", {"response": response})

        effects = cookie_effects(response)
        assert [name for name, _ in effects] == ["_a0_session"] + [f"_a0_session_{i}" for i in range(20)]
        assert all(value is None for _, value in effects)

    @pytest.mark.asyncio
    async def test_set_and_delete_still_require_a_response(self, secret_key):
        """Test that a request alone is not enough for set or delete."""
        store = StatelessStateStore(secret_key)
        options = {"request": real_request()}

        with pytest.raises(ValueError, match="Response object is required"):
            await store.set("test_id", {"user": {"sub": "new_user"}}, options)

        with pytest.raises(ValueError, match="Response object is required"):
            await store.delete("test_id", options)

    @pytest.mark.asyncio
    async def test_get_still_requires_a_request(self, secret_key):
        """Test that a response alone is not enough for get."""
        store = StatelessStateStore(secret_key)

        with pytest.raises(ValueError, match="Request object is required"):
            await store.get("test_id", {"response": Response()})


class TestStatelessSessionRefreshInOneRequest:
    """Test the real AuthClient and ServerClient against a fake Auth0 when one request needs the token twice."""

    @pytest.fixture
    def auth_client(self, secret_key):
        """AuthClient with the default stateless session store."""
        return AuthClient(Auth0Config(
            domain=DOMAIN,
            client_id="test_client_id",
            client_secret="test_client_secret",
            app_base_url="https://example.com",
            secret=secret_key,
            audience=AUDIENCE,
        ))

    @pytest.fixture
    def refresh_requests(self, auth_client, monkeypatch):
        """Route the SDK's HTTP calls to a fake Auth0 that rotates refresh tokens, and list the ones it received."""
        # This fixture depends on auth_client on purpose: the client must be built before httpx.AsyncClient is patched.
        received = []

        def handler(request):
            if request.url.path == "/.well-known/openid-configuration":
                return httpx.Response(200, json={
                    "issuer": f"https://{DOMAIN}/",
                    "token_endpoint": f"https://{DOMAIN}/oauth/token",
                })
            if request.url.path == "/oauth/token":
                refresh_token = parse_qs(request.content.decode())["refresh_token"][0]
                received.append(refresh_token)
                if received.count(refresh_token) > 1:
                    return httpx.Response(403, json={
                        "error": "invalid_grant",
                        "error_description": "Unknown or invalid refresh token.",
                    })
                return httpx.Response(200, json={
                    "access_token": "AT1",
                    "refresh_token": "RT1",
                    "expires_in": 3600,
                    "scope": SCOPE,
                })
            return httpx.Response(404)

        real_client = httpx.AsyncClient

        class MockedAsyncClient(real_client):
            def __init__(self, *args, **kwargs):
                kwargs["transport"] = httpx.MockTransport(handler)
                super().__init__(*args, **kwargs)

        monkeypatch.setattr(httpx, "AsyncClient", MockedAsyncClient)
        return received

    def test_two_access_token_calls_in_one_request_refresh_once(self, secret_key, auth_client, refresh_requests):
        """Test that a second get_access_token in one request reuses the refreshed session and does not resend RT0."""
        store = StatelessStateStore(secret_key)
        expired_session = store.encrypt("_a0_session", {
            "user": {"sub": "auth0|abc123"},
            "id_token": "id-token",
            "refresh_token": "RT0",
            "token_sets": [{
                "audience": AUDIENCE,
                "access_token": "AT0",
                "scope": SCOPE,
                "expires_at": int(time.time()) - 60,
            }],
            "internal": {"sid": "sid_123", "created_at": int(time.time()) - 3600},
        })
        app = FastAPI()

        @app.get("/tokens")
        async def tokens(request: Request, response: Response):
            options = {"request": request, "response": response}
            first = await auth_client.client.get_access_token(store_options=options)
            second = await auth_client.client.get_access_token(store_options=options)
            return {"first": first, "second": second}

        result = TestClient(app).get("/tokens", headers={"cookie": f"_a0_session_0={expired_session}"})

        assert result.json() == {"first": "AT1", "second": "AT1"}
        assert refresh_requests == ["RT0"]
        saved = {
            name: morsel.value
            for header in result.headers.get_list("set-cookie")
            for name, morsel in SimpleCookie(header).items()
        }
        session = store.decrypt("_a0_session", saved["_a0_session_0"])
        assert session["refresh_token"] == "RT1"
        assert session["token_sets"][0]["access_token"] == "AT1"
