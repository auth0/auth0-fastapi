from typing import Any, Optional, Union

from auth0_server_python.auth_types import StateData

#Imported from auth0-server-python
from auth0_server_python.store.abstract import StateStore
from fastapi import Request, Response


class StatelessStateStore(StateStore):
    """
    A stateless state store that encodes session data entirely in a cookie.
    The data is expected to be encrypted and tamper-proof.
    """
    def __init__(self, secret: str, cookie_name: str = "_a0_session", expiration: int = 259200):
        super().__init__({"secret": secret})
        self.cookie_name = cookie_name
        self.expiration = expiration
        self.max_cookie_size = 4096

        # Default cookie options similar to Fastify's cookie options
        self.cookie_options = {
            "httponly": True,
            "samesite": "lax",
            "path": "/",
            "secure": True,  # or set to "auto" if preferred
            "max_age": expiration,
        }

    async def set(
        self,
        identifier: str,
        state: Union[StateData, dict[str, Any]],
        options: Optional[dict[str, Any]] = None,
    ) -> None:
        """
        Stores state data in an encrypted cookie.
        Expects 'response' in options. When 'request' is also given, the written
        chunks are mirrored into request.cookies so that a later get() in the same
        request reads them, and chunks left over from a larger earlier session are
        deleted.
        """
        if options is None or "response" not in options:
            raise ValueError("Response object is required in store options for stateless storage.")

        response: Response = options["response"]
        request: Optional[Request] = options.get("request")
        if hasattr(state, 'dict') and callable(state.dict):
            state_dict = state.dict()
        else:
            state_dict = state
        # Encrypt the transaction data using the abstract store method:
        encrypted_data = self.encrypt(identifier, state_dict)
        # Calculate chunk size, ensuring space for the key name and additional characters
        chunk_size = self.max_cookie_size - len(self.cookie_name) - 10
        cookies = {}
        # Split data into chunks and store in the response cookies
        for i in range(0, len(encrypted_data), chunk_size):
            chunk_name = f"{self.cookie_name}_{i // chunk_size}"
            chunk_value = encrypted_data[i:i + chunk_size]
            cookies[chunk_name] = chunk_value
            response.set_cookie(
                key=chunk_name,
                value=chunk_value,
                path="/",
                httponly=True,
                secure=True,
                samesite="Lax",
                max_age= self.expiration,
            )
            if request is not None:
                request.cookies[chunk_name] = chunk_value

        # A session that now needs fewer chunks leaves old chunks behind. They would be
        # read as part of the new session and make it undecryptable, so clear them.
        if request is not None:
            chunk_prefix = f"{self.cookie_name}_"
            for key in list(request.cookies):
                suffix = key[len(chunk_prefix):]
                if key.startswith(chunk_prefix) and suffix.isascii() and suffix.isdigit() and key not in cookies:
                    # Same attributes as set_cookie above. A browser ignores a clearing header without
                    # `Secure` for a `__Secure-` or `__Host-` cookie, so the stale chunk would stay.
                    response.delete_cookie(key=key, path="/", secure=True, httponly=True, samesite="lax")
                    request.cookies.pop(key, None)

    async def get(
        self,
        identifier: str,
        options: Optional[dict[str, Any]] = None,
    ) -> Optional[Union[StateData, dict[str, Any]]]:
        """
        Retrieves state data from the encrypted cookie.
        Expects 'request' in options.
        """
        if options is None or "request" not in options:
            raise ValueError("Request object is required in store options for stateless storage.")

        request = options["request"]

        session_parts = []
        # Extract all cookies that match cookie_prefix
        for key, value in request.cookies.items():
            if key.startswith(self.cookie_name):
                index = int(key.split("_")[-1])
                session_parts.append((index, value))
        if not session_parts:
            return ""

        session_parts.sort()  # Sort by index

        full_encoded_data = "".join(part[1] for part in session_parts)
        if not full_encoded_data:
            return None
        try:
            # Decrypt the stored value using the abstract store's decrypt method:
            decrypted_data = self.decrypt(identifier, full_encoded_data)
            return decrypted_data
        except Exception:
            return None

    async def delete(
        self,
        identifier: str,
        options: Optional[dict[str, Any]] = None,
    ) -> None:
        """
        Deletes the state cookie and its chunks.
        Expects 'response' in options. When 'request' is also given, the deleted
        cookies are removed from request.cookies so that a later get() in the same
        request does not read them.
        """
        if options is None or "response" not in options:
            raise ValueError("Response object is required in store options for stateless storage.")

        response: Response = options["response"]
        request: Optional[Request] = options.get("request")
        # Delete the base cookie if it exists
        response.delete_cookie(key=self.cookie_name)
        if request is not None:
            request.cookies.pop(self.cookie_name, None)

        # Delete potential cookie chunks (assume a max number of chunks, e.g., 20)
        for i in range(20):
            chunk_key = f"{self.cookie_name}_{i}"
            response.delete_cookie(key=chunk_key)
            if request is not None:
                request.cookies.pop(chunk_key, None)
