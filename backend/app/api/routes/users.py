import uuid
import math
from typing import Any

from fastapi import APIRouter, Depends, HTTPException, Query
from sqlmodel import col, delete, func, select

from app import crud
from app.api.deps import (
    CurrentUser,
    SessionDep,
    get_current_active_superuser,
)
from app.core.config import settings
from app.core.security import get_password_hash, verify_password
from app.models import (
    Item,
    Message,
    UpdatePassword,
    User,
    UserCreate,
    UserPublic,
    UserRegister,
    UsersPublic,
    UserUpdate,
    UserUpdateMe,
)
from app.utils import generate_new_account_email, send_email

router = APIRouter(prefix="/users", tags=["users"])


def _apply_filters(
    statement: select,
    is_superuser: bool | None,
    is_active: bool | None,
    email_keyword: str | None,
) -> select:
    if is_superuser is not None:
        statement = statement.where(User.is_superuser == is_superuser)
    if is_active is not None:
        statement = statement.where(User.is_active == is_active)
    if email_keyword:
        statement = statement.where(
            func.lower(User.email).contains(func.lower(email_keyword))
        )
    return statement


@router.get(
    "/",
    dependencies=[Depends(get_current_active_superuser)],
    response_model=UsersPublic,
)
def read_users(
    session: SessionDep,
    page: int | None = Query(None, ge=1, description="当前页码，从1开始（优先使用此参数）"),
    page_size: int | None = Query(None, ge=1, le=1000, description="每页数量，最大1000（优先使用此参数）"),
    skip: int | None = Query(None, ge=0, description="跳过的记录数（已弃用，使用page/page_size替代）"),
    limit: int | None = Query(None, ge=1, le=1000, description="返回的最大记录数（已弃用，使用page/page_size替代）"),
    is_superuser: bool | None = Query(None, description="角色筛选：True=仅超级用户，False=仅普通用户，不填=全部用户"),
    is_active: bool | None = Query(None, description="启用状态筛选：True=仅启用用户，False=仅禁用用户，不填=全部状态"),
    email_keyword: str | None = Query(None, description="邮箱关键词搜索，不区分大小写，模糊匹配"),
) -> Any:
    """
    Retrieve users with optional filtering, search, and pagination.
    
    - 支持按角色筛选（超级用户/普通用户）
    - 支持按启用状态筛选（启用/禁用）
    - 支持邮箱关键词模糊搜索
    - 支持分页（page/page_size 优先，skip/limit 向后兼容）
    - 返回完整的分页元数据
    """
    if page is not None and page_size is not None:
        effective_page = page
        effective_page_size = page_size
    elif skip is not None and limit is not None:
        effective_page = (skip // limit) + 1
        effective_page_size = limit
    elif page is not None:
        effective_page = page
        effective_page_size = 100
    elif skip is not None:
        effective_page = (skip // 100) + 1 if 100 > 0 else 1
        effective_page_size = 100
    else:
        effective_page = 1
        effective_page_size = 100

    effective_page_size = min(effective_page_size, 1000)

    total_statement = select(func.count()).select_from(User)
    total = session.exec(total_statement).one()

    filtered_base = select(User)
    filtered_base = _apply_filters(filtered_base, is_superuser, is_active, email_keyword)

    filtered_count_statement = select(func.count()).select_from(filtered_base.subquery())
    filtered_count = session.exec(filtered_count_statement).one()

    total_pages = math.ceil(filtered_count / effective_page_size) if effective_page_size > 0 else 0

    data_statement = filtered_base.order_by(col(User.created_at).desc())

    offset = (effective_page - 1) * effective_page_size
    data_statement = data_statement.offset(offset).limit(effective_page_size)

    users = session.exec(data_statement).all()

    users_public = [UserPublic.model_validate(user) for user in users]

    return UsersPublic(
        data=users_public,
        total=total,
        filtered_count=filtered_count,
        page=effective_page,
        page_size=effective_page_size,
        total_pages=total_pages,
    )


@router.post(
    "/", dependencies=[Depends(get_current_active_superuser)], response_model=UserPublic
)
def create_user(*, session: SessionDep, user_in: UserCreate) -> Any:
    """
    Create new user.
    """
    user = crud.get_user_by_email(session=session, email=user_in.email)
    if user:
        raise HTTPException(
            status_code=400,
            detail="The user with this email already exists in the system.",
        )

    user = crud.create_user(session=session, user_create=user_in)
    if settings.emails_enabled and user_in.email:
        email_data = generate_new_account_email(
            email_to=user_in.email, username=user_in.email, password=user_in.password
        )
        send_email(
            email_to=user_in.email,
            subject=email_data.subject,
            html_content=email_data.html_content,
        )
    return user


@router.patch("/me", response_model=UserPublic)
def update_user_me(
    *, session: SessionDep, user_in: UserUpdateMe, current_user: CurrentUser
) -> Any:
    """
    Update own user.
    """

    if user_in.email:
        existing_user = crud.get_user_by_email(session=session, email=user_in.email)
        if existing_user and existing_user.id != current_user.id:
            raise HTTPException(
                status_code=409, detail="User with this email already exists"
            )
    user_data = user_in.model_dump(exclude_unset=True)
    current_user.sqlmodel_update(user_data)
    session.add(current_user)
    session.commit()
    session.refresh(current_user)
    return current_user


@router.patch("/me/password", response_model=Message)
def update_password_me(
    *, session: SessionDep, body: UpdatePassword, current_user: CurrentUser
) -> Any:
    """
    Update own password.
    """
    verified, _ = verify_password(body.current_password, current_user.hashed_password)
    if not verified:
        raise HTTPException(status_code=400, detail="Incorrect password")
    if body.current_password == body.new_password:
        raise HTTPException(
            status_code=400, detail="New password cannot be the same as the current one"
        )
    hashed_password = get_password_hash(body.new_password)
    current_user.hashed_password = hashed_password
    session.add(current_user)
    session.commit()
    return Message(message="Password updated successfully")


@router.get("/me", response_model=UserPublic)
def read_user_me(current_user: CurrentUser) -> Any:
    """
    Get current user.
    """
    return current_user


@router.delete("/me", response_model=Message)
def delete_user_me(session: SessionDep, current_user: CurrentUser) -> Any:
    """
    Delete own user.
    """
    if current_user.is_superuser:
        raise HTTPException(
            status_code=403, detail="Super users are not allowed to delete themselves"
        )
    session.delete(current_user)
    session.commit()
    return Message(message="User deleted successfully")


@router.post("/signup", response_model=UserPublic)
def register_user(session: SessionDep, user_in: UserRegister) -> Any:
    """
    Create new user without the need to be logged in.
    """
    user = crud.get_user_by_email(session=session, email=user_in.email)
    if user:
        raise HTTPException(
            status_code=400,
            detail="The user with this email already exists in the system",
        )
    user_create = UserCreate.model_validate(user_in)
    user = crud.create_user(session=session, user_create=user_create)
    return user


@router.get("/{user_id}", response_model=UserPublic)
def read_user_by_id(
    user_id: uuid.UUID, session: SessionDep, current_user: CurrentUser
) -> Any:
    """
    Get a specific user by id.
    """
    user = session.get(User, user_id)
    if user == current_user:
        return user
    if not current_user.is_superuser:
        raise HTTPException(
            status_code=403,
            detail="The user doesn't have enough privileges",
        )
    if user is None:
        raise HTTPException(status_code=404, detail="User not found")
    return user


@router.patch(
    "/{user_id}",
    dependencies=[Depends(get_current_active_superuser)],
    response_model=UserPublic,
)
def update_user(
    *,
    session: SessionDep,
    user_id: uuid.UUID,
    user_in: UserUpdate,
) -> Any:
    """
    Update a user.
    """

    db_user = session.get(User, user_id)
    if not db_user:
        raise HTTPException(
            status_code=404,
            detail="The user with this id does not exist in the system",
        )
    if user_in.email:
        existing_user = crud.get_user_by_email(session=session, email=user_in.email)
        if existing_user and existing_user.id != user_id:
            raise HTTPException(
                status_code=409, detail="User with this email already exists"
            )

    db_user = crud.update_user(session=session, db_user=db_user, user_in=user_in)
    return db_user


@router.delete("/{user_id}", dependencies=[Depends(get_current_active_superuser)])
def delete_user(
    session: SessionDep, current_user: CurrentUser, user_id: uuid.UUID
) -> Message:
    """
    Delete a user.
    """
    user = session.get(User, user_id)
    if not user:
        raise HTTPException(status_code=404, detail="User not found")
    if user == current_user:
        raise HTTPException(
            status_code=403, detail="Super users are not allowed to delete themselves"
        )
    statement = delete(Item).where(col(Item.owner_id) == user_id)
    session.exec(statement)
    session.delete(user)
    session.commit()
    return Message(message="User deleted successfully")
