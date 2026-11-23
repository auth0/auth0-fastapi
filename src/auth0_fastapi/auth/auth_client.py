# Imported from auth0-server-python
from typing import TYPE_CHECKING, Any, Optional

from auth0_server_python.auth_server.server_client import ServerClient
from auth0_server_python.auth_types import (
    CompleteConnectAccountResponse,
    ConnectAccountOptions,
    CustomTokenExchangeOptions,
    LoginWithCustomTokenExchangeOptions,
    LoginWithCustomTokenExchangeResult,
    LogoutOptions,
    PasskeyAuthResponse,
    PasskeyDeliveryMethod,
    PasskeyLoginChallengeResponse,
    PasskeyLoginResult,
    PasskeySignupChallengeResponse,
    PasskeyUserProfile,
    SessionTransferTokenResult,
    StartInteractiveLoginOptions,
    TokenExchangeResponse,
)
from fastapi import HTTPException, Request, Response, status

from auth0_fastapi.config import Auth0Config
from auth0_fastapi.stores.cookie_transaction_store import CookieTransactionStore
from auth0_fastapi.stores.stateless_state_store import StatelessStateStore

if TYPE_CHECKING:
    from jwcrypto import jwk


class AuthClient:
    """
    FastAPI SDK client that wraps auth0-server-python functionality.
    It configures the underlying client with the proper state and transaction stores,
    and exposes helper methods for starting login, completing the login callback,
    logging out, and handling backchannel logout.
    """

    def __init__(
        self,
        config: Auth0Config,
        state_store=None,
        transaction_store=None,
    ):
        self.config = config
        # Build the redirect URI based on the provided app_base_url
        redirect_uri = f"{str(config.app_base_url).rstrip('/')}/auth/callback"

        # Use provided state_store or default to cookie implementation
        if state_store is None:
            state_store = StatelessStateStore(
                config.secret, cookie_name="_a0_session", expiration=config.session_expiration)
        # Use provided transaction_store or default to an cookie implementation
        if transaction_store is None:
            transaction_store = CookieTransactionStore(
                config.secret, cookie_name="_a0_tx")

        # When domain is callable (MCD), don't hardcode redirect_uri in authorization_params
        # It will be set dynamically per-request based on the incoming host
        auth_params = {
            "audience": config.audience,
            **(config.authorization_params or {}),
        }
        if not callable(config.domain):
            auth_params["redirect_uri"] = redirect_uri

        self.client = ServerClient(
            domain=config.domain,  # Can be str or callable
            client_id=config.client_id,
            client_secret=config.client_secret,
            redirect_uri=redirect_uri,  # Default fallback
            secret=config.secret,
            transaction_store=transaction_store,
            state_store=state_store,
            pushed_authorization_requests=config.pushed_authorization_requests,
            authorization_params=auth_params,
        )

    async def start_login(
        self,
        app_state: dict = None,
        authorization_params: dict = None,
        store_options: dict = None,
    ) -> str:
        """
        Initiates the interactive login process.
        Optionally, an app_state dictionary can be passed to persist additional state.
        Returns the authorization URL to redirect the user.
        """
        pushed_authorization_requests = self.config.pushed_authorization_requests
        options = StartInteractiveLoginOptions(
            pushed_authorization_requests=pushed_authorization_requests,
            app_state=app_state,
            authorization_params=authorization_params if not pushed_authorization_requests else None,
        )
        return await self.client.start_interactive_login(options, store_options=store_options)

    async def complete_login(
        self,
        callback_url: str,
        store_options: dict = None,
    ) -> dict:
        """
        Completes the interactive login process using the callback URL.
        Returns a dictionary with the session state data.
        """
        return await self.client.complete_interactive_login(callback_url, store_options=store_options)

    async def start_connect_account(
        self,
        connection: str,
        scopes: Optional[list[str]] = None,
        app_state: dict = None,
        authorization_params: dict = None,
        store_options: dict = None,
    ) -> str:
        """
        Initiates the connected account process.
        Optionally, an app_state dictionary can be passed to persist additional state.
        Returns the connect URL to redirect the user.
        """
        options = ConnectAccountOptions(
            connection=connection,
            scopes=scopes,
            app_state=app_state,
            authorization_params=authorization_params
        )
        return await self.client.start_connect_account(options=options, store_options=store_options)

    async def complete_connect_account(
        self,
        url: str,
        store_options: dict = None,
    ) -> CompleteConnectAccountResponse:
        """
        Completes the connect account process using the callback URL.
        Returns the completed connect account response.
        """
        return await self.client.complete_connect_account(url, store_options=store_options)

    async def logout(
        self,
        return_to: str = None,
        store_options: dict = None,
    ) -> str:
        """
        Initiates logout by clearing the session and generating a logout URL.
        Optionally accepts a return_to URL for redirection after logout.
        """
        options = LogoutOptions(return_to=return_to)
        return await self.client.logout(options, store_options=store_options)

    async def handle_backchannel_logout(
        self,
        logout_token: str,
        store_options: dict = None,
    ) -> None:
        """
        Processes a backchannel logout using the provided logout token.
        """
        return await self.client.handle_backchannel_logout(logout_token, store_options=store_options)

    async def start_link_user(
        self,
        options: dict,
        store_options: dict = None,
    ) -> str:
        """
        Initiates the user linking process.

        Options should include:

        - connection: connection identifier (e.g. 'google-oauth2')
        - connectionScope: (optional) the scope for the connection
        - authorizationParams: additional parameters for the /authorize call
        - appState: any custom state to track (e.g., a returnTo URL)

        Returns a URL to redirect the user to for linking.
        """
        return await self.client.start_link_user(options, store_options=store_options)

    async def complete_link_user(
        self,
        url: str,
        store_options: dict = None,
    ) -> dict:
        """
        Completes the user linking process.
        The provided URL should be the callback URL from Auth0.
        Returns a dictionary containing the original appState.
        """
        return await self.client.complete_link_user(url, store_options=store_options)

    async def start_unlink_user(
        self,
        options: dict,
        store_options: dict = None,
    ) -> str:
        """
        Initiates the user unlinking process.

        Options should include:

        - connection: connection identifier (e.g. 'google-oauth2')
        - authorizationParams: additional parameters for the /authorize call
        - appState: any custom state to track (e.g., a returnTo URL)

        Returns a URL to redirect the user to for unlinking.
        """
        return await self.client.start_unlink_user(options, store_options=store_options)

    async def complete_unlink_user(
        self,
        url: str,
        store_options: dict = None,
    ) -> dict:
        """
        Completes the user unlinking process.
        The provided URL should be the callback URL from Auth0.
        Returns a dictionary containing the original appState.
        """
        return await self.client.complete_unlink_user(url, store_options=store_options)

    async def require_session(
        self,
        request: Request,
        response: Response,
    ) -> dict:
        """
        Dependency method to ensure a session exists.
        Retrieves the session from the state store using the underlying client.
        If no session is found, raises an HTTP 401 error.
        """
        store_options = {"request": request, "response": response}
        session = await self.client.get_session(store_options=store_options)
        if not session:
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED, detail="Please log in")
        return session

    async def custom_token_exchange(
        self,
        options: CustomTokenExchangeOptions,
        store_options: dict = None,
    ) -> TokenExchangeResponse:
        """
        Performs an `RFC 8693 <https://www.rfc-editor.org/rfc/rfc8693>`_ token
        exchange for the given subject token. Does not create or modify the
        current session.

        Args:
            options: Subject token details and exchange parameters
                (subject_token, subject_token_type, audience, scope,
                organization, authorization_params).
            store_options: Optional options passed to the Transaction and State
                Store. Only required when using Multiple Custom Domains, where
                the domain resolver needs the incoming request.

        Returns:
            :class:`TokenExchangeResponse` with ``access_token`` and
            ``expires_in`` fields.

        Raises:
            :exc:`CustomTokenExchangeError`: If the exchange fails or the
                subject token parameters are invalid (see
                :class:`CustomTokenExchangeErrorCode`).
        """
        return await self.client.custom_token_exchange(options, store_options=store_options)

    async def login_with_custom_token_exchange(
        self,
        options: LoginWithCustomTokenExchangeOptions,
        store_options: dict = None,
    ) -> LoginWithCustomTokenExchangeResult:
        """
        Performs an `RFC 8693 <https://www.rfc-editor.org/rfc/rfc8693>`_ token
        exchange for the given subject token and establishes a session for the
        resulting user.

        Args:
            options: Subject token details and exchange parameters
                (subject_token, subject_token_type, audience, scope,
                organization, authorization_params).
            store_options: Options passed to the Transaction and State Store.
                Must include ``{"request": request, "response": response}`` so
                the session cookie can be written on response.

        Returns:
            :class:`LoginWithCustomTokenExchangeResult` containing the session
            state (including the resulting user).

        Raises:
            :exc:`CustomTokenExchangeError`: If the exchange fails or the
                subject token parameters are invalid (see
                :class:`CustomTokenExchangeErrorCode`).
            :exc:`ValueError`: If ``store_options`` is missing the response
                needed to write the session cookie.
        """
        return await self.client.login_with_custom_token_exchange(options, store_options=store_options)

    async def request_session_transfer_token(
        self,
        subject_token: str,
        subject_token_type: str,
        actor_token: Optional[str] = None,
        actor_token_type: Optional[str] = None,
        scope: Optional[str] = None,
        organization: Optional[str] = None,
        store_options: dict = None,
    ) -> SessionTransferTokenResult:
        """
        Mints a Session Transfer Token (STT) for impersonation via session transfer.

        Runs a custom token exchange against the session_transfer audience. The
        returned STT is opaque and single-use; hand it to
        build_session_transfer_redirect and do not decode or store it. Does not
        create or modify the current session.

        Args:
            subject_token: Proof of which customer to impersonate (validated by your Action).
            subject_token_type: The subject token type URI routing to your CTE Profile.
            actor_token: The acting party's token; optional. Defaults to the agent
                session's ID token.
            actor_token_type: Type URI of the actor token; defaults to the ID token URN.
            scope: Space-delimited list of scopes (optional).
            organization: Organization identifier (optional).
            store_options: Options passed to the State Store. Only required for
                Multiple Custom Domains, where the domain resolver needs the
                incoming request. Also used to read the agent session for the actor.

        Returns:
            :class:`SessionTransferTokenResult` containing the STT and its
            metadata.

        Raises:
            :exc:`CustomTokenExchangeError`: If no actor can be resolved or
                the exchange fails (see :class:`CustomTokenExchangeErrorCode`).
            :exc:`InvalidArgumentError`: If organization is provided but blank.
        """
        return await self.client.request_session_transfer_token(
            subject_token=subject_token,
            subject_token_type=subject_token_type,
            actor_token=actor_token,
            actor_token_type=actor_token_type,
            scope=scope,
            organization=organization,
            store_options=store_options,
        )

    def build_session_transfer_redirect(
        self,
        target_login_url: str,
        result: SessionTransferTokenResult,
        organization: Optional[str] = None,
    ) -> str:
        """
        Builds the redirect URL that hands the STT to the target app's login URL.

        target_login_url must be a trusted, app-controlled absolute https URL (http
        is allowed only for localhost/loopback). The STT is a single-use credential
        and must not leak to an untrusted host, so never derive this URL from
        untrusted input (such as a user-supplied returnTo).

        Args:
            target_login_url: The target app's login URL (absolute, https).
            result: The SessionTransferTokenResult from request_session_transfer_token.
            organization: Organization identifier to forward (optional).

        Returns:
            A URL string with ``session_transfer_token`` (and ``organization``)
            as query parameters.

        Raises:
            :exc:`MissingRequiredArgumentError`: If ``target_login_url`` is
                missing or blank.
            :exc:`InvalidArgumentError`: If ``target_login_url`` is not an
                absolute https URL, or ``organization`` is blank.
        """
        return self.client.build_session_transfer_redirect(
            target_login_url, result, organization=organization
        )

    async def passkey_signup_challenge(
        self,
        user_profile: Optional[PasskeyUserProfile] = None,
        connection: Optional[str] = None,
        organization: Optional[str] = None,
        user_metadata: Optional[dict[str, Any]] = None,
        delivery_method: Optional[PasskeyDeliveryMethod] = None,
        client_ip: Optional[str] = None,
        store_options: dict = None,
    ) -> PasskeySignupChallengeResponse:
        """
        Requests a passkey registration challenge to start a signup.

        Args:
            user_profile: Profile of the new user (email, phone_number, name).
            connection: Database connection name (optional).
            organization: Organization ID or name (optional).
            user_metadata: Custom metadata stored on the new user (optional).
            delivery_method: Phone verification code channel, "text" or "voice" (optional).
            client_ip: End user IP address, sent as the auth0-forwarded-for header (optional).
            store_options: Optional options passed to the Transaction and State
                Store. Only required when using Multiple Custom Domains, where
                the domain resolver needs the incoming request.

        Returns:
            The PasskeySignupChallengeResponse (auth_session, authn_params_public_key,
            verification_required).

        Raises:
            PasskeyError: If the challenge request fails or is rate limited
                (status_code 429).
            InvalidArgumentError: If delivery_method is not "text" or "voice".
        """
        return await self.client.passkey_signup_challenge(
            user_profile=user_profile,
            connection=connection,
            organization=organization,
            user_metadata=user_metadata,
            delivery_method=delivery_method,
            client_ip=client_ip,
            store_options=store_options,
        )

    async def passkey_login_challenge(
        self,
        connection: Optional[str] = None,
        organization: Optional[str] = None,
        client_ip: Optional[str] = None,
        store_options: dict = None,
    ) -> PasskeyLoginChallengeResponse:
        """
        Requests a passkey assertion challenge to start a login.

        Args:
            connection: Database connection name (optional).
            organization: Organization ID or name (optional).
            client_ip: End user IP address, sent as the auth0-forwarded-for header (optional).
            store_options: Optional options passed to the Transaction and State
                Store. Only required when using Multiple Custom Domains, where
                the domain resolver needs the incoming request.

        Returns:
            The PasskeyLoginChallengeResponse (auth_session, authn_params_public_key).

        Raises:
            PasskeyError: If the challenge request fails or is rate limited
                (status_code 429).
        """
        return await self.client.passkey_login_challenge(
            connection=connection,
            organization=organization,
            client_ip=client_ip,
            store_options=store_options,
        )

    async def signin_with_passkey(
        self,
        auth_session: str,
        authn_response: PasskeyAuthResponse,
        verification: Optional[dict[str, Optional[str]]] = None,
        connection: Optional[str] = None,
        organization: Optional[str] = None,
        scope: Optional[str] = None,
        audience: Optional[str] = None,
        dpop_key: Optional["jwk.JWK"] = None,
        client_ip: Optional[str] = None,
        store_options: dict = None,
    ) -> PasskeyLoginResult:
        """
        Exchanges a passkey credential for tokens and establishes a session.

        Args:
            auth_session: The auth_session from the challenge, or from a retryable PasskeyError.
            authn_response: The credential from navigator.credentials.create() or .get().
            verification: Signup verification codes keyed by "email" or "phone" (optional).
            connection: Database connection name (optional).
            organization: Organization ID or name (optional).
            scope: Space-delimited scopes (optional).
            audience: API audience (optional).
            dpop_key: EC P-256 key to bind the tokens with DPoP (optional).
            client_ip: End user IP address, sent as the auth0-forwarded-for header (optional).
            store_options: Options passed to the Transaction and State Store.
                Must include {"request": request, "response": response} so the
                session cookie can be written on response.

        Returns:
            The PasskeyLoginResult containing the session state (including the
            resulting user).

        Raises:
            PasskeyError: If the token exchange fails or is rate limited
                (status_code 429). See is_verification_retryable.
            MfaRequiredError: If the tenant requires MFA after the passkey sign-in.
            MissingRequiredArgumentError: If auth_session or authn_response is missing.
            InvalidArgumentError: If verification is not a dict keyed by "email" or "phone".
            ApiError: If the ID token fails validation.
            IssuerValidationError: If the ID token issuer does not match the tenant.
            OrganizationTokenValidationError: If the ID token's org claim does not match.
        """
        return await self.client.signin_with_passkey(
            auth_session=auth_session,
            authn_response=authn_response,
            verification=verification,
            connection=connection,
            organization=organization,
            scope=scope,
            audience=audience,
            dpop_key=dpop_key,
            client_ip=client_ip,
            store_options=store_options,
        )
