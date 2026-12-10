"""Admin routes of integrations. A scoped action manager reaches them too
and manages only the private integrations that it owns."""

from fastapi import APIRouter, Depends, Response
from sqlalchemy.orm import Session

from onyx.auth.permissions import require_permission
from onyx.db.engine.sql_engine import get_session
from onyx.db.enums import Permission
from onyx.db.integration_access import (
    load_integration_group_settings,
    load_integration_user_grants,
)
from onyx.db.integration_connection import delete_connection__no_commit
from onyx.db.models import Integration, User
from onyx.db.plugin_access import policy_rank
from onyx.error_handling.error_codes import OnyxErrorCode
from onyx.error_handling.exceptions import OnyxError
from onyx.integrations.access import set_availability__no_commit
from onyx.integrations.connection_models import ConnectionState
from onyx.integrations.connections import (
    IntegrationStatus,
)
from onyx.integrations.models import RequestedServer
from onyx.integrations.plugin_needs import requested_servers
from onyx.integrations.service import (
    admin_actions,
    admin_detail,
    create_integration__no_commit,
    delete_integration_for_user__no_commit,
    get_manageable_integration,
    get_viewable_integration,
    import_openapi_document,
    introspect_graphql_endpoint,
    link_server_url__no_commit,
    list_admin_integrations,
    load_unloaded_mcp_actions,
    mcp_app_views,
    organization_status,
    preset_views,
    refresh_actions__no_commit,
    save_connection_fields__no_commit,
    set_admin_actions__no_commit,
    unlink_server_url__no_commit,
    update_integration__no_commit,
)
from onyx.server.features.integrations.models import (
    POLICY_OF_AVAILABILITY,
    AdminIntegration,
    AdminIntegrationDetail,
    ConnectionFieldsRequest,
    GraphQLConfigInput,
    GraphQLIntrospectRequest,
    IntegrationActionsResponse,
    IntegrationActionsUpdate,
    IntegrationAvailabilityUpdate,
    IntegrationCreate,
    IntegrationUpdate,
    McpAppView,
    OpenApiConfigView,
    OpenApiEndpointsRequest,
    PresetView,
    ServerUrlRequest,
)

router = APIRouter(prefix="/admin/integrations")


def _refuse_while_needs_setup(integration: Integration, db_session: Session) -> None:
    if organization_status(integration, db_session).state is ConnectionState.NOT_SET_UP:
        raise OnyxError(
            OnyxErrorCode.INVALID_INPUT,
            "Finish the setup of this integration before you change who gets it.",
        )


_manager = require_permission(Permission.MANAGE_ACTIONS, allow_scope=True)


@router.get("")
def list_integrations_admin(
    user: User = Depends(_manager),
    db_session: Session = Depends(get_session),
) -> list[AdminIntegration]:
    return list_admin_integrations(user, db_session)


@router.get("/requested")
def list_requested_integrations(
    user: User = Depends(require_permission(Permission.MANAGE_ACTIONS)),
    db_session: Session = Depends(get_session),
) -> list[RequestedServer]:
    return requested_servers(user, db_session)


@router.get("/mcp-apps")
def list_mcp_apps_admin(
    user: User = Depends(_manager),
    db_session: Session = Depends(get_session),
) -> list[McpAppView]:
    """The catalog of MCP apps. A manager sets up one with ``can_set_up``
    through POST /admin/integrations."""
    return mcp_app_views(user, db_session, for_admin=True)


@router.get("/presets")
def list_integration_presets(
    _: User = Depends(_manager),
) -> list[PresetView]:
    return preset_views()


@router.post("/openapi-import")
def import_openapi_spec(
    request: OpenApiEndpointsRequest,
    _: User = Depends(_manager),
) -> OpenApiConfigView:
    return import_openapi_document(request)


@router.post("/graphql-introspect")
def introspect_graphql(
    request: GraphQLIntrospectRequest,
    _: User = Depends(_manager),
) -> GraphQLConfigInput:
    return introspect_graphql_endpoint(request)


@router.post("")
def create_integration(
    request: IntegrationCreate,
    user: User = Depends(_manager),
    db_session: Session = Depends(get_session),
) -> AdminIntegrationDetail:
    integration = create_integration__no_commit(user, request, db_session)
    db_session.commit()
    if integration.mcp_app is not None:
        # No one signed in yet: the MCP servers that list their tools with
        # no sign-in, as Google's do, give them now.
        load_unloaded_mcp_actions(integration.id, user, db_session)
    return admin_detail(user, integration, db_session)


@router.get("/{integration_id}")
def get_integration_admin(
    integration_id: int,
    user: User = Depends(_manager),
    db_session: Session = Depends(get_session),
) -> AdminIntegrationDetail:
    integration = get_viewable_integration(user, integration_id, db_session)
    return admin_detail(user, integration, db_session)


@router.patch("/{integration_id}")
def update_integration(
    integration_id: int,
    request: IntegrationUpdate,
    user: User = Depends(_manager),
    db_session: Session = Depends(get_session),
) -> AdminIntegrationDetail:
    integration = update_integration__no_commit(
        user, integration_id, request, db_session
    )
    db_session.commit()
    return admin_detail(user, integration, db_session)


@router.delete("/{integration_id}", status_code=204)
def delete_integration(
    integration_id: int,
    user: User = Depends(_manager),
    db_session: Session = Depends(get_session),
) -> Response:
    delete_integration_for_user__no_commit(user, integration_id, db_session)
    db_session.commit()
    return Response(status_code=204)


@router.put("/{integration_id}/availability")
def set_integration_availability(
    integration_id: int,
    request: IntegrationAvailabilityUpdate,
    user: User = Depends(_manager),
    db_session: Session = Depends(get_session),
) -> AdminIntegrationDetail:
    integration = get_manageable_integration(
        user, integration_id, db_session, lock=True
    )
    # Only a change that gives more access than now waits for the setup. A
    # group with no setting of its own has the company setting.
    policy = POLICY_OF_AVAILABILITY[request.state]
    group_policies = {
        setting.group_id: setting.installation_policy
        for setting in load_integration_group_settings(integration.id, db_session)
    }
    if (
        policy_rank(policy) > policy_rank(integration.installation_policy)
        or any(
            policy_rank(
                POLICY_OF_AVAILABILITY[setting.state]
                if setting.state is not None
                else policy
            )
            > policy_rank(
                group_policies.get(setting.group_id, integration.installation_policy)
            )
            for setting in request.group_settings
        )
        or set(request.user_ids or ())
        - {
            grant.user_id
            for grant in load_integration_user_grants(integration.id, db_session)
        }
    ):
        _refuse_while_needs_setup(integration, db_session)
    set_availability__no_commit(user, integration, request, db_session)
    db_session.commit()
    return admin_detail(user, integration, db_session)


@router.get("/{integration_id}/actions")
def get_integration_actions(
    integration_id: int,
    user: User = Depends(_manager),
    db_session: Session = Depends(get_session),
) -> IntegrationActionsResponse:
    integration = get_viewable_integration(user, integration_id, db_session)
    return admin_actions(integration, db_session)


@router.put("/{integration_id}/actions")
def set_integration_actions(
    integration_id: int,
    request: IntegrationActionsUpdate,
    user: User = Depends(_manager),
    db_session: Session = Depends(get_session),
) -> IntegrationActionsResponse:
    integration = get_manageable_integration(
        user, integration_id, db_session, lock=True
    )
    set_admin_actions__no_commit(integration, request, db_session)
    db_session.commit()
    return admin_actions(integration, db_session)


@router.post("/{integration_id}/actions/refresh")
def refresh_integration_actions(
    integration_id: int,
    user: User = Depends(_manager),
    db_session: Session = Depends(get_session),
) -> IntegrationActionsResponse:
    integration = get_manageable_integration(user, integration_id, db_session)
    refresh_actions__no_commit(user, integration, db_session)
    db_session.commit()
    return admin_actions(integration, db_session)


@router.put("/{integration_id}/server-urls")
def link_integration_server_url(
    integration_id: int,
    request: ServerUrlRequest,
    user: User = Depends(_manager),
    db_session: Session = Depends(get_session),
) -> list[str]:
    integration = get_manageable_integration(
        user, integration_id, db_session, lock=True
    )
    urls = link_server_url__no_commit(integration, request.url)
    db_session.commit()
    return urls


@router.delete("/{integration_id}/server-urls")
def unlink_integration_server_url(
    integration_id: int,
    url: str,
    user: User = Depends(_manager),
    db_session: Session = Depends(get_session),
) -> list[str]:
    integration = get_manageable_integration(
        user, integration_id, db_session, lock=True
    )
    urls = unlink_server_url__no_commit(integration, url)
    db_session.commit()
    return urls


@router.put("/{integration_id}/organization-connection")
def save_organization_connection(
    integration_id: int,
    request: ConnectionFieldsRequest,
    user: User = Depends(_manager),
    db_session: Session = Depends(get_session),
) -> IntegrationStatus:
    integration = get_manageable_integration(user, integration_id, db_session)
    save_connection_fields__no_commit(integration, None, request.fields, db_session)
    db_session.commit()
    load_unloaded_mcp_actions(integration_id, user, db_session)
    return organization_status(integration, db_session)


@router.delete("/{integration_id}/organization-connection")
def delete_organization_connection(
    integration_id: int,
    user: User = Depends(_manager),
    db_session: Session = Depends(get_session),
) -> IntegrationStatus:
    integration = get_manageable_integration(user, integration_id, db_session)
    delete_connection__no_commit(db_session, integration.id, None)
    db_session.commit()
    return organization_status(integration, db_session)
