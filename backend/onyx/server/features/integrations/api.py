"""Member routes of integrations: the list with status, the user's on/off
choice, connect and disconnect, the Always allow choices, the agent catalog
and the integrations of an agent. An admin gives an organization integration
to people through PUT /admin/integrations/{id}/availability."""

from fastapi import APIRouter, Depends
from sqlalchemy.orm import Session

from onyx.auth.permissions import require_permission
from onyx.db.engine.sql_engine import get_session
from onyx.db.enums import IntegrationAuthMode, Permission, PluginInstallationPolicy
from onyx.db.integration_access import load_user_integration_states
from onyx.db.integration_connection import delete_connection__no_commit
from onyx.db.models import User
from onyx.error_handling.error_codes import OnyxErrorCode
from onyx.error_handling.exceptions import OnyxError
from onyx.integrations.access import (
    agent_integration_ids_for_user,
    set_member_on__no_commit,
)
from onyx.integrations.connections import (
    IntegrationStatus,
    integration_status,
)
from onyx.integrations.service import (
    action_grants,
    agent_catalog,
    get_member_integration,
    list_member_integrations,
    load_unloaded_mcp_actions,
    mcp_app_views,
    member_detail,
    member_view,
    save_connection_fields__no_commit,
    set_action_grants__no_commit,
)
from onyx.server.features.integrations.models import (
    ActionGrantsResponse,
    ActionGrantsUpdate,
    AgentIntegrationOption,
    ConnectionFieldsRequest,
    IntegrationEnableRequest,
    McpAppView,
    MemberIntegration,
    MemberIntegrationDetail,
)

router = APIRouter(prefix="/integrations")
action_policies_router = APIRouter(prefix="/action-policies")
mobile_plugins_router = APIRouter(prefix="/plugins")

_member = require_permission(Permission.BASIC_ACCESS)
_manager = require_permission(Permission.MANAGE_ACTIONS, allow_scope=True)


@router.get("")
def list_integrations_for_member(
    user: User = Depends(_member),
    db_session: Session = Depends(get_session),
) -> list[MemberIntegration]:
    return list_member_integrations(user, db_session)


@router.get("/mcp-apps")
def list_mcp_apps_for_member(
    user: User = Depends(_member),
    db_session: Session = Depends(get_session),
) -> list[McpAppView]:
    """The catalog of MCP apps, with the member's state of each. An action
    manager sets an app up through POST /admin/integrations."""
    return mcp_app_views(user, db_session, for_admin=False)


@router.get("/agent-catalog")
def get_agent_catalog(
    user: User = Depends(_member),
    db_session: Session = Depends(get_session),
) -> list[AgentIntegrationOption]:
    return agent_catalog(user, db_session)


@router.get("/agents/{persona_id}")
def get_agent_integration_ids(
    persona_id: int,
    # An anonymous chat reads its integrations too: only those open to
    # everyone (agent_integration_ids_for_user).
    user: User = Depends(
        require_permission(Permission.READ_CHAT, allow_anonymous=True)
    ),
    db_session: Session = Depends(get_session),
) -> list[int]:
    """The integrations that a chat of the agent uses for the user."""
    return agent_integration_ids_for_user(user, persona_id, db_session)


@mobile_plugins_router.get("/agents/{persona_id}")
def get_agent_integration_ids_for_mobile(
    persona_id: int,
    user: User = Depends(_member),
    db_session: Session = Depends(get_session),
) -> list[str]:
    """The integration ids as text. The mobile app sends each one back in a
    ``plugin`` tool option."""
    return [
        str(integration_id)
        for integration_id in agent_integration_ids_for_user(
            user, persona_id, db_session
        )
    ]


@router.get("/{integration_id}")
def get_integration_for_member(
    integration_id: int,
    user: User = Depends(_member),
    db_session: Session = Depends(get_session),
) -> MemberIntegrationDetail:
    integration = get_member_integration(user, integration_id, db_session)
    return member_detail(user, integration, db_session)


@router.put("/{integration_id}/enabled")
def set_integration_enabled(
    integration_id: int,
    request: IntegrationEnableRequest,
    user: User = Depends(_member),
    db_session: Session = Depends(get_session),
) -> MemberIntegration:
    """Connect or Disconnect an integration with a shared or no sign-in. An
    individual sign-in connects through its own sign-in."""
    integration = get_member_integration(user, integration_id, db_session)
    if integration.auth_mode is IntegrationAuthMode.INDIVIDUAL:
        raise OnyxError(
            OnyxErrorCode.INVALID_INPUT,
            f"Sign in to {integration.name} to connect it.",
        )
    set_member_on__no_commit(user.id, integration, request.enabled, db_session)
    db_session.commit()
    return member_view(user, integration, db_session)


@router.put("/{integration_id}/connection")
def save_member_connection(
    integration_id: int,
    request: ConnectionFieldsRequest,
    user: User = Depends(_member),
    db_session: Session = Depends(get_session),
) -> IntegrationStatus:
    integration = get_member_integration(user, integration_id, db_session)
    save_connection_fields__no_commit(integration, user, request.fields, db_session)
    db_session.commit()
    load_unloaded_mcp_actions(integration_id, user, db_session)
    return integration_status(integration, user, db_session)


@router.delete("/{integration_id}/connection")
def delete_member_connection(
    integration_id: int,
    user: User = Depends(_member),
    db_session: Session = Depends(get_session),
) -> MemberIntegration:
    """Disconnect. A Required integration stays on: with an individual
    sign-in, Disconnect deletes only the user's sign-in."""
    integration = get_member_integration(user, integration_id, db_session)
    if integration.auth_mode is IntegrationAuthMode.INDIVIDUAL and any(
        state.installation_policy == PluginInstallationPolicy.REQUIRED
        for state in load_user_integration_states(
            [user.id], db_session, [integration.id]
        )
    ):
        delete_connection__no_commit(db_session, integration.id, user.id)
    else:
        set_member_on__no_commit(user.id, integration, False, db_session)
    db_session.commit()
    return member_view(user, integration, db_session)


@action_policies_router.get("/integration/{integration_id}")
def get_action_grants(
    integration_id: int,
    user: User = Depends(_member),
    db_session: Session = Depends(get_session),
) -> ActionGrantsResponse:
    integration = get_member_integration(user, integration_id, db_session)
    return action_grants(user, integration, db_session)


@action_policies_router.put("/integration/{integration_id}")
def save_action_grants(
    integration_id: int,
    request: ActionGrantsUpdate,
    user: User = Depends(_member),
    db_session: Session = Depends(get_session),
) -> ActionGrantsResponse:
    integration = get_member_integration(user, integration_id, db_session)
    set_action_grants__no_commit(user, integration, request.actions, db_session)
    db_session.commit()
    return action_grants(user, integration, db_session)
