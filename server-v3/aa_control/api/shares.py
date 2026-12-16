from __future__ import annotations

from typing import Annotated

from fastapi import APIRouter, Depends, Request

from aa_control.api.deps import get_share_service, public_origin, require_full_user
from aa_control.core.errors import ForbiddenError
from aa_control.core.models import (
    AcceptShareInviteResponse,
    CreateShareInviteRequest,
    CreateShareInviteResponse,
    DeviceSharesListResponse,
    OkResponse,
    RevokeShareResponse,
    ShareInvitePreviewResponse,
    UserView,
)
from aa_control.services.share_service import ShareService

SHARING_DISABLED_MESSAGE = (
    "device sharing is disabled on this server; this instance is for managing your own devices"
)


async def require_sharing_enabled(request: Request) -> None:
    """Reject every sharing request when the deployment switched device sharing off.

    Mounted as a router-level dependency rather than an ``if`` in each handler so a sharing endpoint
    added later cannot silently bypass ``AA_CONTROL_DEVICE_SHARING_ENABLED``. Authentication is not
    consulted first on purpose: while the feature is off, not even the device owner may create,
    accept, list or revoke a share, and the answer must not depend on who is asking.
    """
    if not request.app.state.settings.device_sharing_enabled:
        raise ForbiddenError(SHARING_DISABLED_MESSAGE, code="sharing_disabled")


router = APIRouter(tags=["shares"], dependencies=[Depends(require_sharing_enabled)])


@router.get("/devices/{device_id}/shares", response_model=DeviceSharesListResponse)
async def list_device_shares(
    device_id: str,
    user: Annotated[UserView, Depends(require_full_user)],
    shares: Annotated[ShareService, Depends(get_share_service)],
) -> DeviceSharesListResponse:
    return await shares.list_shares(user_id=user.id, device_id=device_id)


@router.post("/devices/{device_id}/shares/invites", response_model=CreateShareInviteResponse, status_code=201)
async def create_device_share_invite(
    device_id: str,
    payload: CreateShareInviteRequest,
    request: Request,
    user: Annotated[UserView, Depends(require_full_user)],
    shares: Annotated[ShareService, Depends(get_share_service)],
) -> CreateShareInviteResponse:
    return await shares.create_invite(
        owner=user,
        device_id=device_id,
        req=payload,
        origin_fallback=public_origin(request),
        actor=f"user:{user.id}",
    )


@router.delete("/devices/{device_id}/shares/invites/{invite_id}", response_model=OkResponse)
async def revoke_device_share_invite(
    device_id: str,
    invite_id: str,
    user: Annotated[UserView, Depends(require_full_user)],
    shares: Annotated[ShareService, Depends(get_share_service)],
) -> OkResponse:
    ok = await shares.revoke_invite(
        user_id=user.id,
        device_id=device_id,
        invite_id=invite_id,
        actor=f"user:{user.id}",
    )
    return OkResponse(ok=ok)


@router.delete("/devices/{device_id}/shares/me", response_model=RevokeShareResponse)
async def leave_shared_device(
    device_id: str,
    user: Annotated[UserView, Depends(require_full_user)],
    shares: Annotated[ShareService, Depends(get_share_service)],
) -> RevokeShareResponse:
    return await shares.leave_shared_device(
        user_id=user.id,
        device_id=device_id,
        actor=f"user:{user.id}",
    )


@router.delete("/devices/{device_id}/shares/{share_id}", response_model=RevokeShareResponse)
async def revoke_device_share(
    device_id: str,
    share_id: str,
    user: Annotated[UserView, Depends(require_full_user)],
    shares: Annotated[ShareService, Depends(get_share_service)],
) -> RevokeShareResponse:
    return await shares.revoke_share_by_owner(
        user_id=user.id,
        device_id=device_id,
        share_id=share_id,
        actor=f"user:{user.id}",
    )


@router.get("/shares/invites/{token}", response_model=ShareInvitePreviewResponse)
async def preview_share_invite(
    token: str,
    user: Annotated[UserView, Depends(require_full_user)],
    shares: Annotated[ShareService, Depends(get_share_service)],
) -> ShareInvitePreviewResponse:
    return await shares.preview_invite(user=user, token=token)


@router.post("/shares/invites/{token}/accept", response_model=AcceptShareInviteResponse)
async def accept_share_invite(
    token: str,
    user: Annotated[UserView, Depends(require_full_user)],
    shares: Annotated[ShareService, Depends(get_share_service)],
) -> AcceptShareInviteResponse:
    return await shares.accept_invite(
        user=user,
        token=token,
        actor=f"user:{user.id}",
    )
