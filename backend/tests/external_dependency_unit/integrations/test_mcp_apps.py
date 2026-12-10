"""MCP apps from the catalog: one integration with one MCP server for each
product, one sign-in for all of them, and the scopes that the servers publish.
The servers are the mock vendor in tests/integration/mock_services."""

import asyncio
import socket
import subprocess
import sys
import time
from collections.abc import Generator
from pathlib import Path
from unittest.mock import MagicMock, patch
from urllib.parse import parse_qs, urlparse
from uuid import uuid4

import httpx
import pytest
from pydantic import ValidationError
from sqlalchemy.orm import Session

from onyx.agents.tools import ToolInvocation
from onyx.db.enums import (
    IntegrationAuthMethod,
    IntegrationAuthMode,
    IntegrationConnectionStatus,
    IntegrationOAuthProviderMode,
)
from onyx.db.integration import (
    list_integration_actions,
    list_mcp_servers,
)
from onyx.db.integration_connection import get_connection, get_oauth_client
from onyx.db.models import Integration, User
from onyx.error_handling.exceptions import OnyxError
from onyx.integrations import mcp_apps
from onyx.integrations.access import (
    set_availability__no_commit,
    set_member_on__no_commit,
)
from onyx.integrations.call_credentials import resolve_call_credentials
from onyx.integrations.connections import ConnectionProblem
from onyx.integrations.kinds.mcp_server import McpServerKindHandler
from onyx.integrations.kinds.models import ChatToolContext
from onyx.integrations.mcp_apps import load_mcp_server_config
from onyx.integrations.oauth import complete_integration_oauth, start_integration_oauth
from onyx.integrations.service import (
    add_member_mcp_app__no_commit,
    admin_detail,
    create_integration__no_commit,
    list_admin_integrations,
    load_unloaded_mcp_actions,
    mcp_app_views,
    member_view,
    update_integration__no_commit,
)
from onyx.llm.cancellation import CancellationSignal
from onyx.llm.models import ToolResult
from onyx.server.features.integrations.models import (
    IntegrationAvailability,
    IntegrationAvailabilityUpdate,
    IntegrationCreate,
    IntegrationGroupSettingChange,
    IntegrationStateReason,
    IntegrationUpdate,
    McpAppProductInput,
    McpAppView,
    McpServerConfigInput,
    McpServerConfigView,
    MemberIntegrationState,
    OAuthClientInput,
)
from onyx.server.features.mcp.oauth import IntegrationTokenStorage
from onyx.server.security.models import SSRFProtectionLevel
from onyx.tools.models import ToolContext
from onyx.tools.tool_implementations.mcp.mcp_tool import MCPTool
from tests.external_dependency_unit.conftest import MakeTestUser
from tests.external_dependency_unit.craft.db_helpers import make_group
from tests.external_dependency_unit.integration_helpers import delete_integrations

MOCK_VENDOR_SCRIPT = (
    Path(__file__).resolve().parents[2]
    / "integration"
    / "mock_services"
    / "mcp_test_server"
    / "run_mock_mcp_vendor.py"
)
CLIENT_ID = "mock-vendor-client"
CLIENT_SECRET = "mock-vendor-secret"
GOOGLE = "google_workspace"
MOCK_CLIENT = OAuthClientInput(
    provider_mode=IntegrationOAuthProviderMode.DISCOVERY,
    client_id=CLIENT_ID,
    client_secret=CLIENT_SECRET,
)


@pytest.fixture(scope="module")
def vendor() -> Generator[str, None, None]:
    """The base URL of a running mock vendor."""
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        port = sock.getsockname()[1]
    process = subprocess.Popen([sys.executable, str(MOCK_VENDOR_SCRIPT), str(port)])
    base_url = f"http://127.0.0.1:{port}"
    try:
        deadline = time.monotonic() + 20
        while True:
            try:
                if httpx.get(f"{base_url}/healthz", timeout=1).status_code == 200:
                    break
            except httpx.HTTPError:
                pass
            if process.poll() is not None or time.monotonic() > deadline:
                raise RuntimeError("The mock MCP vendor did not start")
            time.sleep(0.1)  # test-flakes: allow the mock sends no start event
        yield base_url
    finally:
        process.terminate()
        process.wait(timeout=10)


@pytest.fixture(autouse=True)
def _loopback_allowed() -> Generator[None, None, None]:
    # The mock vendor listens on loopback, which only Disabled allows.
    with patch(
        "onyx.server.features.mcp.ssrf.get_security_settings",
        return_value=MagicMock(ssrf_protection_level=SSRFProtectionLevel.DISABLED),
    ):
        yield


@pytest.fixture
def admin(make_test_user: MakeTestUser) -> User:
    return make_test_user("mcp-app-admin", is_admin=True)


def _status(vendor: str) -> dict:
    return httpx.get(f"{vendor}/test/status").json()


def _products(vendor: str, **enabled: bool) -> list[McpAppProductInput]:
    """Gmail on the mock's mail server and Drive on its files server; each
    other product off unless named."""
    return [
        McpAppProductInput(key="gmail", url=f"{vendor}/mail/mcp"),
        McpAppProductInput(key="drive", url=f"{vendor}/files/mcp"),
        *(
            McpAppProductInput(key=product.key, enabled=enabled.get(product.key, False))
            for product in mcp_apps.MCP_APPS[GOOGLE].products
            if product.key not in ("gmail", "drive")
        ),
    ]


def _create(
    db_session: Session,
    admin: User,
    products: list[McpAppProductInput] | None,
    oauth_client: OAuthClientInput | None = MOCK_CLIENT,
    *,
    policy: IntegrationAvailability | None = None,
) -> Integration:
    integration = create_integration__no_commit(
        admin,
        IntegrationCreate(
            for_organization=policy is not None,
            state=policy,
            name="Google Workspace",
            auth_mode=IntegrationAuthMode.INDIVIDUAL,
            auth_method=IntegrationAuthMethod.OAUTH2,
            oauth_client=oauth_client,
            config=McpServerConfigInput(mcp_app=GOOGLE, products=products),
        ),
        db_session,
    )
    db_session.commit()
    load_unloaded_mcp_actions(integration.id, admin, db_session)
    return integration


def _set_products(
    db_session: Session,
    admin: User,
    integration: Integration,
    *products: McpAppProductInput,
) -> None:
    update_integration__no_commit(
        admin,
        integration.id,
        IntegrationUpdate(
            config=McpServerConfigInput(mcp_app=GOOGLE, products=list(products))
        ),
        db_session,
    )
    db_session.commit()


def _onyx_google(monkeypatch: pytest.MonkeyPatch, vendor: str) -> None:
    """Cloud, with Onyx's own Google client: the mock's client. The catalog's
    Google app lives on the mock: Gmail on its mail server, Drive (which
    needs a scope that Onyx's client is not approved for) on its files
    server, and the mock is its authorization server."""
    monkeypatch.setattr(mcp_apps, "MULTI_TENANT", True)
    monkeypatch.setitem(mcp_apps._ONYX_CLIENTS, "google", (CLIENT_ID, CLIENT_SECRET))
    google = mcp_apps.MCP_APPS[GOOGLE]
    urls = {"gmail": f"{vendor}/mail/mcp", "drive": f"{vendor}/files/mcp"}
    monkeypatch.setitem(
        mcp_apps.MCP_APPS,
        GOOGLE,
        google.model_copy(
            update={
                "authorization_server": vendor,
                "onyx_client_scopes": ("mock.mail.read",),
                "products": tuple(
                    product.model_copy(
                        update={
                            "url": urls.get(product.key, product.url),
                            "default_on": product.key in urls,
                            "onyx_client": product.key == "gmail",
                        }
                    )
                    for product in google.products
                ),
            }
        ),
    )


def _authorize(vendor: str, authorization_url: str) -> tuple[str, str]:
    """Follow the authorization URL to the mock; returns the code and state
    of its redirect."""
    assert authorization_url.startswith(vendor)
    response = httpx.get(authorization_url)
    assert response.status_code == 302, response.text
    query = parse_qs(urlparse(response.headers["location"]).query)
    return query["code"][0], query["state"][0]


def _sign_in(
    db_session: Session, vendor: str, integration: Integration, user: User
) -> dict[str, str]:
    """Sign in, load the actions, and return the authorize request's query."""
    url = start_integration_oauth(integration, user, db_session)
    code, state = _authorize(vendor, url)
    complete_integration_oauth(code, state, user, db_session)
    load_unloaded_mcp_actions(integration.id, user, db_session)
    return _status(vendor)["authorize_requests"][-1]["params"]


def _tools(
    db_session: Session, integration: Integration, user: User
) -> dict[str, MCPTool]:
    db_session.refresh(integration)
    credentials = resolve_call_credentials(integration, user, db_session)
    assert not isinstance(credentials, ConnectionProblem)
    tools = McpServerKindHandler().build_chat_tools(
        integration,
        list_integration_actions(integration.id, db_session),
        ChatToolContext(user_id=user.id, credentials=credentials),
        db_session,
    )
    return {
        tool.integration_action.action: tool
        for tool in tools
        if isinstance(tool, MCPTool) and tool.integration_action is not None
    }


def _run(tool: MCPTool, **arguments: str) -> ToolResult:
    result = tool.run(
        ToolInvocation(
            call_id="call",
            arguments=dict(arguments),
            cancellation=CancellationSignal(),
            update=lambda _: None,
        ),
        ToolContext(),
    )
    assert isinstance(result, ToolResult)
    return result


def _connection_status(
    db_session: Session, integration: Integration, user: User
) -> IntegrationConnectionStatus:
    db_session.expire_all()
    connection = get_connection(db_session, integration.id, user.id)
    assert connection is not None
    return connection.status


def test_catalog_marks_what_onyx_client_cannot_serve(
    db_session: Session, admin: User, monkeypatch: pytest.MonkeyPatch
) -> None:
    (own,) = [
        v for v in mcp_app_views(admin, db_session, for_admin=True) if v.key == GOOGLE
    ]
    assert [p.key for p in own.products] == [
        "gmail",
        "drive",
        "docs",
        "sheets",
        "slides",
        "calendar",
        "tasks",
        "chat",
    ]
    assert all(p.allowed for p in own.products) and not own.onyx_client_available
    # An admin sets the app up for the organization; no one adds it alone.
    assert not own.can_add and own.redirect_uri.endswith("/mcp/oauth/callback")

    monkeypatch.setattr(mcp_apps, "MULTI_TENANT", True)
    monkeypatch.setitem(mcp_apps._ONYX_CLIENTS, "google", (CLIENT_ID, CLIENT_SECRET))
    (cloud,) = [
        v for v in mcp_app_views(admin, db_session, for_admin=True) if v.key == GOOGLE
    ]
    assert cloud.onyx_client_available
    assert {p.key for p in cloud.products if p.allowed} == {
        "calendar",
        "docs",
        "sheets",
        "slides",
        "tasks",
    }
    assert {p.reason for p in cloud.products if not p.allowed} == {
        IntegrationStateReason.NEEDS_OWN_CLIENT
    }


def test_create_from_a_preset_adds_one_server_for_each_product(
    db_session: Session, admin: User
) -> None:
    integration = _create(db_session, admin, None)

    assert integration.mcp_app == GOOGLE
    servers = list_mcp_servers(integration.id, db_session)
    catalog = mcp_apps.MCP_APPS[GOOGLE].products
    assert [(s.product_key, s.server_url, s.enabled, s.name) for s in servers] == [
        (product.key, product.url, True, product.name) for product in catalog
    ]
    config = admin_detail(admin, integration, db_session).config
    assert isinstance(config, McpServerConfigView)
    assert config.mcp_app == GOOGLE and config.server_url == catalog[0].url
    assert all(product.allowed for product in config.products)
    assert [
        view.key
        for view in mcp_app_views(admin, db_session, for_admin=True)
        if view.integration_id == integration.id
    ] == [GOOGLE]


def test_each_catalog_product_prefixes_its_action_keys(
    db_session: Session, make_test_user: MakeTestUser
) -> None:
    member = make_test_user("mcp-app-single")
    integration = add_member_mcp_app__no_commit(member, "linear", db_session)
    db_session.commit()

    (server,) = list_mcp_servers(integration.id, db_session)
    assert server.product_key == "linear"
    (endpoint,) = load_mcp_server_config(integration, db_session).endpoints
    assert endpoint.action_key("list_issues") == "linear__list_issues"


def test_a_preset_and_a_server_url_together_are_refused() -> None:
    with pytest.raises(ValidationError):
        McpServerConfigInput(mcp_app=GOOGLE, server_url="https://example.com/mcp")


def test_rename_keeps_the_product_names(db_session: Session, admin: User) -> None:
    integration = _create(db_session, admin, None)
    update_integration__no_commit(
        admin, integration.id, IntegrationUpdate(name="Workspace"), db_session
    )
    db_session.commit()
    assert list_mcp_servers(integration.id, db_session)[0].name == "Gmail"


def test_a_catalog_product_has_no_server_until_it_comes_on(
    db_session: Session, admin: User
) -> None:
    integration = _create(db_session, admin, None)
    chat = next(
        s
        for s in list_mcp_servers(integration.id, db_session)
        if s.product_key == "chat"
    )
    db_session.delete(chat)
    db_session.commit()

    _set_products(db_session, admin, integration, McpAppProductInput(key="gmail"))

    assert "chat" not in {
        s.product_key for s in list_mcp_servers(integration.id, db_session)
    }
    config = admin_detail(admin, integration, db_session).config
    assert isinstance(config, McpServerConfigView)
    assert {p.key: p.enabled for p in config.products}["chat"] is False

    _set_products(db_session, admin, integration, McpAppProductInput(key="chat"))
    chat = next(
        s
        for s in list_mcp_servers(integration.id, db_session)
        if s.product_key == "chat"
    )
    assert (chat.enabled, chat.name) == (True, "Chat")


def test_a_product_that_the_catalog_dropped_stays_for_the_admin(
    db_session: Session, admin: User, monkeypatch: pytest.MonkeyPatch
) -> None:
    integration = _create(db_session, admin, None)
    google = mcp_apps.MCP_APPS[GOOGLE]
    monkeypatch.setitem(
        mcp_apps.MCP_APPS,
        GOOGLE,
        google.model_copy(
            update={"products": tuple(p for p in google.products if p.key != "chat")}
        ),
    )

    config = admin_detail(admin, integration, db_session).config
    assert isinstance(config, McpServerConfigView)
    chat = {p.key: p for p in config.products}["chat"]
    assert (chat.enabled, chat.reason) == (
        True,
        IntegrationStateReason.REMOVED_FROM_CATALOG,
    )
    _set_products(
        db_session, admin, integration, McpAppProductInput(key="chat", enabled=False)
    )
    config = admin_detail(admin, integration, db_session).config
    assert isinstance(config, McpServerConfigView)
    assert {p.key: p.enabled for p in config.products}["chat"] is False


def test_an_app_that_needs_a_client_and_has_none_needs_setup(
    db_session: Session, admin: User
) -> None:
    integration = _create(
        db_session,
        admin,
        None,
        oauth_client=None,
        policy=IntegrationAvailability.AVAILABLE,
    )

    (view,) = [
        v for v in list_admin_integrations(admin, db_session) if v.id == integration.id
    ]
    assert (view.state, view.setup_reason) == (
        IntegrationAvailability.AVAILABLE,
        IntegrationStateReason.MISSING_CLIENT,
    )
    access = member_view(admin, integration, db_session).access
    assert (access.state, access.reason) == (
        MemberIntegrationState.NOT_AVAILABLE,
        IntegrationStateReason.NOT_SET_UP,
    )
    with pytest.raises(OnyxError):
        start_integration_oauth(integration, admin, db_session)


def test_a_product_url_edit_of_an_app_keeps_the_connections(
    db_session: Session, admin: User, vendor: str
) -> None:
    integration = _create(db_session, admin, _products(vendor))
    _sign_in(db_session, vendor, integration, admin)

    _set_products(
        db_session,
        admin,
        integration,
        McpAppProductInput(key="drive", url=f"{vendor}/files/mcp/"),
    )

    assert (
        _connection_status(db_session, integration, admin)
        is IntegrationConnectionStatus.CONNECTED
    )


def test_one_sign_in_serves_two_servers_with_the_union_of_their_scopes(
    db_session: Session, admin: User, vendor: str
) -> None:
    integration = _create(db_session, admin, _products(vendor))

    params = _sign_in(db_session, vendor, integration, admin)

    # Files' challenge scope wins over its published scopes, as the MCP spec
    # orders them, so mock.files.write is not asked for.
    assert params["scope"].split() == ["mock.mail.read", "mock.files.read"]
    assert params["client_id"] == CLIENT_ID
    oauth_client = get_oauth_client(db_session, integration.id)
    assert oauth_client is not None and oauth_client.scopes is None

    tools = _tools(db_session, integration, admin)
    assert {"gmail__whoami", "drive__whoami", "drive__list_files"} <= set(tools)
    calls_before = len(_status(vendor)["tool_calls"])
    assert not _run(tools["gmail__whoami"]).is_error
    assert not _run(tools["drive__whoami"]).is_error
    calls = _status(vendor)["tool_calls"][calls_before:]
    assert [(call["product"], call["tool"]) for call in calls] == [
        ("mail", "whoami"),
        ("files", "whoami"),
    ]


def test_a_401_from_a_product_that_is_not_the_sign_in_server_asks_to_reconnect(
    db_session: Session, admin: User, vendor: str
) -> None:
    integration = _create(db_session, admin, _products(vendor))
    _sign_in(db_session, vendor, integration, admin)
    tools = _tools(db_session, integration, admin)
    httpx.post(f"{vendor}/test/expire-access-tokens").raise_for_status()
    httpx.post(f"{vendor}/test/revoke-refresh-tokens").raise_for_status()

    assert _run(tools["drive__whoami"]).is_error
    assert (
        _connection_status(db_session, integration, admin)
        is IntegrationConnectionStatus.NEEDS_RECONNECT
    )


def test_turning_a_product_off_keeps_the_connection_and_drops_its_tools(
    db_session: Session, admin: User, vendor: str
) -> None:
    integration = _create(db_session, admin, _products(vendor))
    _sign_in(db_session, vendor, integration, admin)

    _set_products(
        db_session, admin, integration, McpAppProductInput(key="drive", enabled=False)
    )

    assert (
        _connection_status(db_session, integration, admin)
        is IntegrationConnectionStatus.CONNECTED
    )
    keys = [a.key for a in list_integration_actions(integration.id, db_session)]
    assert keys and not any(key.startswith("drive__") for key in keys)
    tools = _tools(db_session, integration, admin)
    assert "gmail__whoami" in tools
    assert not any(key.startswith("drive__") for key in tools)


def test_a_product_that_comes_on_gets_its_scope_through_one_reconnect(
    db_session: Session, admin: User, vendor: str
) -> None:
    products = _products(vendor)
    products[1] = McpAppProductInput(
        key="drive", url=f"{vendor}/files/mcp", enabled=False
    )
    integration = _create(db_session, admin, products)
    params = _sign_in(db_session, vendor, integration, admin)
    assert params["scope"].split() == ["mock.mail.read"]

    _set_products(
        db_session,
        admin,
        integration,
        McpAppProductInput(key="drive", url=f"{vendor}/files/mcp"),
    )

    assert (
        _connection_status(db_session, integration, admin)
        is IntegrationConnectionStatus.CONNECTED
    )
    result = _run(_tools(db_session, integration, admin)["drive__whoami"])
    assert result.is_error
    assert (
        _connection_status(db_session, integration, admin)
        is IntegrationConnectionStatus.NEEDS_RECONNECT
    )
    view = member_view(admin, integration, db_session)
    assert view.access.reason is IntegrationStateReason.NEEDS_MORE_ACCESS

    params = _sign_in(db_session, vendor, integration, admin)
    assert params["scope"].split() == ["mock.mail.read", "mock.files.read"]
    assert not _run(_tools(db_session, integration, admin)["drive__whoami"]).is_error


@pytest.mark.parametrize(
    ("tool", "arguments"),
    [
        # A 403 insufficient_scope for a scope that no server publishes.
        ("gmail__send_message", {"to": "a@example.com", "body": "hi"}),
        # Google's scope error in a tool result.
        ("gmail__archive_message", {"message_id": "m1"}),
    ],
)
def test_a_scope_that_no_sign_in_asks_for_gives_an_error_and_no_reconnect(
    db_session: Session,
    admin: User,
    vendor: str,
    tool: str,
    arguments: dict[str, str],
) -> None:
    integration = _create(db_session, admin, _products(vendor))
    _sign_in(db_session, vendor, integration, admin)

    result = _run(_tools(db_session, integration, admin)[tool], **arguments)

    assert result.is_error and "does not allow" in result.content
    assert (
        _connection_status(db_session, integration, admin)
        is IntegrationConnectionStatus.CONNECTED
    )


def test_a_product_that_comes_on_loads_the_tools_it_can_with_no_sign_in(
    db_session: Session, admin: User, vendor: str
) -> None:
    products = _products(vendor)
    products[0] = McpAppProductInput(
        key="gmail", url=f"{vendor}/mail/mcp", enabled=False
    )
    products[1] = McpAppProductInput(
        key="drive", url=f"{vendor}/files/mcp", enabled=False
    )
    integration = _create(db_session, admin, products)

    _set_products(
        db_session,
        admin,
        integration,
        McpAppProductInput(key="gmail", url=f"{vendor}/mail/mcp"),
        McpAppProductInput(key="drive", url=f"{vendor}/files/mcp"),
    )

    keys = {a.key for a in list_integration_actions(integration.id, db_session)}
    assert "gmail__whoami" in keys and not any(k.startswith("drive__") for k in keys)
    config = admin_detail(admin, integration, db_session).config
    assert isinstance(config, McpServerConfigView)
    reasons = {product.key: product.reason for product in config.products}
    assert reasons["gmail"] is None
    assert reasons["drive"] is IntegrationStateReason.TOOLS_NOT_LOADED


def test_onyx_client_is_never_stored_and_signs_in_only_where_allowed(
    db_session: Session, admin: User, vendor: str, monkeypatch: pytest.MonkeyPatch
) -> None:
    _onyx_google(monkeypatch, vendor)

    integration = _create(db_session, admin, None, oauth_client=None)

    oauth_client = get_oauth_client(db_session, integration.id)
    assert oauth_client is not None and oauth_client.client_id is None
    assert oauth_client.client_secret is None
    enabled = {
        s.product_key for s in list_mcp_servers(integration.id, db_session) if s.enabled
    }
    assert enabled == {"gmail"}
    with pytest.raises(OnyxError):
        _set_products(db_session, admin, integration, McpAppProductInput(key="drive"))
    db_session.rollback()
    with pytest.raises(OnyxError):
        _set_products(
            db_session,
            admin,
            integration,
            McpAppProductInput(key="gmail", url="https://mcp.example.com/mcp"),
        )
    db_session.rollback()

    params = _sign_in(db_session, vendor, integration, admin)
    assert (params["client_id"], params["scope"]) == (CLIENT_ID, "mock.mail.read")
    tools = _tools(db_session, integration, admin)
    assert not _run(tools["gmail__whoami"]).is_error
    # A scope that Onyx's client is not approved for: no reconnect loop.
    result = _run(tools["gmail__send_message"], to="a@example.com", body="hi")
    assert result.is_error
    assert (
        _connection_status(db_session, integration, admin)
        is IntegrationConnectionStatus.CONNECTED
    )

    own = _create(
        db_session,
        admin,
        _products(vendor),
        oauth_client=OAuthClientInput(
            provider_mode=IntegrationOAuthProviderMode.DISCOVERY,
            client_id="tenant-client",
            client_secret="tenant-secret",
        ),
    )
    assert {
        s.product_key for s in list_mcp_servers(own.id, db_session) if s.enabled
    } == {"gmail", "drive"}


def test_onyx_client_never_goes_to_another_authorization_server(
    db_session: Session, admin: User, vendor: str, monkeypatch: pytest.MonkeyPatch
) -> None:
    _onyx_google(monkeypatch, vendor)
    integration = _create(db_session, admin, None, oauth_client=None)
    monkeypatch.setitem(
        mcp_apps.MCP_APPS,
        GOOGLE,
        mcp_apps.MCP_APPS[GOOGLE].model_copy(
            update={"authorization_server": "https://accounts.example.com"}
        ),
    )
    requests_before = len(_status(vendor)["authorize_requests"])

    with pytest.raises(OnyxError):
        start_integration_oauth(integration, admin, db_session)
    assert len(_status(vendor)["authorize_requests"]) == requests_before


def test_a_member_adds_an_app_that_needs_no_admin_setup(
    db_session: Session, make_test_user: MakeTestUser
) -> None:
    member = make_test_user("mcp-app-member")
    (linear,) = [
        v
        for v in mcp_app_views(member, db_session, for_admin=False)
        if v.key == "linear"
    ]
    assert linear.can_add and linear.integration_id is None

    integration = add_member_mcp_app__no_commit(member, "linear", db_session)
    db_session.commit()

    view = member_view(member, integration, db_session)
    assert view.access.state is MemberIntegrationState.NOT_CONNECTED
    assert view.access.reason is IntegrationStateReason.NEVER_CONNECTED
    (linear,) = [
        v
        for v in mcp_app_views(member, db_session, for_admin=False)
        if v.key == "linear"
    ]
    assert (linear.can_add, linear.integration_id) == (False, integration.id)
    with pytest.raises(OnyxError):
        add_member_mcp_app__no_commit(member, "linear", db_session)
    with pytest.raises(OnyxError):
        add_member_mcp_app__no_commit(member, GOOGLE, db_session)


def test_the_catalog_gives_the_state_of_each_app_for_the_caller(
    db_session: Session,
    admin: User,
    make_test_user: MakeTestUser,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    member = make_test_user("mcp-app-catalog-member")
    key = f"probe_{uuid4().hex[:8]}"
    monkeypatch.setitem(
        mcp_apps.MCP_APPS,
        key,
        mcp_apps.MCP_APPS["linear"].model_copy(update={"key": key}),
    )

    def view(user: User, *, for_admin: bool = False) -> McpAppView:
        (found,) = [
            v
            for v in mcp_app_views(user, db_session, for_admin=for_admin)
            if v.key == key
        ]
        return found

    fresh = view(member)
    assert (fresh.access.state, fresh.access.reason) == (
        MemberIntegrationState.NOT_CONNECTED,
        IntegrationStateReason.NEVER_CONNECTED,
    )
    assert (fresh.can_add, fresh.can_set_up) == (True, False)
    assert view(admin, for_admin=True).can_set_up

    group = make_group(db_session)
    db_session.commit()
    organization = create_integration__no_commit(
        admin,
        IntegrationCreate(
            for_organization=True,
            state=IntegrationAvailability.OFF,
            name="Probe",
            auth_mode=IntegrationAuthMode.INDIVIDUAL,
            auth_method=IntegrationAuthMethod.OAUTH2,
            config=McpServerConfigInput(mcp_app=key),
        ),
        db_session,
    )
    db_session.commit()
    try:
        # An app that is off is still set up: no second setup.
        shown = view(admin, for_admin=True)
        assert (shown.integration_id, shown.can_set_up) == (organization.id, False)

        set_availability__no_commit(
            admin,
            organization,
            IntegrationAvailabilityUpdate(
                state=IntegrationAvailability.OFF,
                group_settings=[
                    IntegrationGroupSettingChange(
                        group_id=group.id, state=IntegrationAvailability.AVAILABLE
                    )
                ],
            ),
            db_session,
        )
        db_session.commit()
        # The admin gave the app to a group that the member is not in.
        outside = view(member)
        assert (outside.access.state, outside.access.reason, outside.can_add) == (
            MemberIntegrationState.NOT_AVAILABLE,
            IntegrationStateReason.NO_ACCESS,
            False,
        )
        with pytest.raises(OnyxError):
            add_member_mcp_app__no_commit(member, key, db_session)
    finally:
        db_session.rollback()
        delete_integrations(db_session, [organization.id])
        db_session.delete(group)
        db_session.commit()


def test_a_members_own_copy_does_not_block_the_organization_setup(
    db_session: Session,
    admin: User,
    make_test_user: MakeTestUser,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    member = make_test_user("mcp-app-own-copy-member")
    key = f"probe_{uuid4().hex[:8]}"
    monkeypatch.setitem(
        mcp_apps.MCP_APPS,
        key,
        mcp_apps.MCP_APPS["linear"].model_copy(update={"key": key}),
    )

    def view(user: User, *, for_admin: bool) -> McpAppView:
        (found,) = [
            v
            for v in mcp_app_views(user, db_session, for_admin=for_admin)
            if v.key == key
        ]
        return found

    own = add_member_mcp_app__no_commit(member, key, db_session)
    db_session.commit()
    organization: Integration | None = None
    try:
        shown = view(admin, for_admin=True)
        assert (shown.integration_id, shown.can_set_up) == (None, True)

        organization = create_integration__no_commit(
            admin,
            IntegrationCreate(
                for_organization=True,
                name="Probe",
                auth_mode=IntegrationAuthMode.INDIVIDUAL,
                auth_method=IntegrationAuthMethod.OAUTH2,
                config=McpServerConfigInput(mcp_app=key),
            ),
            db_session,
        )
        db_session.commit()
        shown = view(admin, for_admin=True)
        assert (shown.integration_id, shown.can_set_up) == (organization.id, False)
        # The member keeps the personal copy.
        assert view(member, for_admin=False).integration_id == own.id
    finally:
        db_session.rollback()
        delete_integrations(
            db_session,
            [own.id, *([organization.id] if organization is not None else [])],
        )


def test_a_member_app_state_comes_from_the_members_integration(
    db_session: Session, make_test_user: MakeTestUser
) -> None:
    member = make_test_user("mcp-app-own-member")
    integration = add_member_mcp_app__no_commit(member, "linear", db_session)
    db_session.commit()
    (linear,) = [
        v
        for v in mcp_app_views(member, db_session, for_admin=False)
        if v.key == "linear"
    ]
    access = member_view(member, integration, db_session).access
    assert (linear.access.state, linear.access.reason, linear.can_add) == (
        access.state,
        access.reason,
        False,
    )


def test_connect_turns_an_app_on_and_disconnect_turns_it_off(
    db_session: Session, admin: User, vendor: str, make_test_user: MakeTestUser
) -> None:
    member = make_test_user("mcp-app-connect-member")
    integration = _create(
        db_session, admin, _products(vendor), policy=IntegrationAvailability.AVAILABLE
    )
    view = member_view(member, integration, db_session)
    # The product list is the truth of an app: it has no one server URL.
    assert view.server_url is None
    assert (view.access.state, view.access.user_enabled) == (
        MemberIntegrationState.NOT_CONNECTED,
        False,
    )

    _sign_in(db_session, vendor, integration, member)

    access = member_view(member, integration, db_session).access
    assert (access.state, access.user_enabled) == (
        MemberIntegrationState.CONNECTED,
        True,
    )
    set_member_on__no_commit(member.id, integration, False, db_session)
    db_session.commit()
    access = member_view(member, integration, db_session).access
    assert (access.state, access.reason) == (
        MemberIntegrationState.NOT_CONNECTED,
        IntegrationStateReason.TURNED_OFF,
    )
    assert get_connection(db_session, integration.id, member.id) is None


def test_admin_states_and_the_required_flag(
    db_session: Session, admin: User, vendor: str, monkeypatch: pytest.MonkeyPatch
) -> None:
    _onyx_google(monkeypatch, vendor)
    required = _create(
        db_session,
        admin,
        None,
        oauth_client=None,
        policy=IntegrationAvailability.REQUIRED,
    )
    private = _create(db_session, admin, None)

    def states() -> dict[
        int, tuple[IntegrationAvailability, IntegrationStateReason | None]
    ]:
        return {
            view.id: (view.state, view.setup_reason)
            for view in list_admin_integrations(admin, db_session)
        }

    assert states()[required.id] == (IntegrationAvailability.REQUIRED, None)
    assert states()[private.id] == (IntegrationAvailability.OFF, None)
    assert member_view(admin, required, db_session).access.required

    # A product that the catalog later takes off Onyx's own client.
    google = mcp_apps.MCP_APPS[GOOGLE]
    monkeypatch.setitem(
        mcp_apps.MCP_APPS,
        GOOGLE,
        google.model_copy(
            update={
                "products": tuple(
                    product.model_copy(update={"onyx_client": False})
                    if product.key == "gmail"
                    else product
                    for product in google.products
                )
            }
        ),
    )
    assert states()[required.id] == (
        IntegrationAvailability.REQUIRED,
        IntegrationStateReason.NEEDS_OWN_CLIENT,
    )


def test_onyx_client_is_withheld_from_a_server_off_the_catalog_host(
    db_session: Session, admin: User, vendor: str, monkeypatch: pytest.MonkeyPatch
) -> None:
    _onyx_google(monkeypatch, vendor)
    integration = _create(db_session, admin, None, oauth_client=None)
    storage = IntegrationTokenStorage(integration.id, admin.id)
    client = asyncio.run(storage.get_client_info())
    assert client is not None and client.client_id == CLIENT_ID

    (gmail,) = [s for s in list_mcp_servers(integration.id, db_session) if s.enabled]
    gmail.server_url = gmail.server_url.replace("127.0.0.1", "localhost")
    db_session.commit()

    assert asyncio.run(storage.get_client_info()) is None
