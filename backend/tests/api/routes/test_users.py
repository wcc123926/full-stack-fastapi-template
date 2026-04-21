import uuid
from unittest.mock import patch

from fastapi.testclient import TestClient
from sqlmodel import Session, select

from app import crud
from app.core.config import settings
from app.core.security import verify_password
from app.models import User, UserCreate
from tests.utils.user import create_random_user
from tests.utils.utils import random_email, random_lower_string


def test_get_users_superuser_me(
    client: TestClient, superuser_token_headers: dict[str, str]
) -> None:
    r = client.get(f"{settings.API_V1_STR}/users/me", headers=superuser_token_headers)
    current_user = r.json()
    assert current_user
    assert current_user["is_active"] is True
    assert current_user["is_superuser"]
    assert current_user["email"] == settings.FIRST_SUPERUSER


def test_get_users_normal_user_me(
    client: TestClient, normal_user_token_headers: dict[str, str]
) -> None:
    r = client.get(f"{settings.API_V1_STR}/users/me", headers=normal_user_token_headers)
    current_user = r.json()
    assert current_user
    assert current_user["is_active"] is True
    assert current_user["is_superuser"] is False
    assert current_user["email"] == settings.EMAIL_TEST_USER


def test_create_user_new_email(
    client: TestClient, superuser_token_headers: dict[str, str], db: Session
) -> None:
    with (
        patch("app.utils.send_email", return_value=None),
        patch("app.core.config.settings.SMTP_HOST", "smtp.example.com"),
        patch("app.core.config.settings.SMTP_USER", "admin@example.com"),
    ):
        username = random_email()
        password = random_lower_string()
        data = {"email": username, "password": password}
        r = client.post(
            f"{settings.API_V1_STR}/users/",
            headers=superuser_token_headers,
            json=data,
        )
        assert 200 <= r.status_code < 300
        created_user = r.json()
        user = crud.get_user_by_email(session=db, email=username)
        assert user
        assert user.email == created_user["email"]


def test_get_existing_user_as_superuser(
    client: TestClient, superuser_token_headers: dict[str, str], db: Session
) -> None:
    username = random_email()
    password = random_lower_string()
    user_in = UserCreate(email=username, password=password)
    user = crud.create_user(session=db, user_create=user_in)
    user_id = user.id
    r = client.get(
        f"{settings.API_V1_STR}/users/{user_id}",
        headers=superuser_token_headers,
    )
    assert 200 <= r.status_code < 300
    api_user = r.json()
    existing_user = crud.get_user_by_email(session=db, email=username)
    assert existing_user
    assert existing_user.email == api_user["email"]


def test_get_non_existing_user_as_superuser(
    client: TestClient, superuser_token_headers: dict[str, str]
) -> None:
    r = client.get(
        f"{settings.API_V1_STR}/users/{uuid.uuid4()}",
        headers=superuser_token_headers,
    )
    assert r.status_code == 404
    assert r.json() == {"detail": "User not found"}


def test_get_existing_user_current_user(client: TestClient, db: Session) -> None:
    username = random_email()
    password = random_lower_string()
    user_in = UserCreate(email=username, password=password)
    user = crud.create_user(session=db, user_create=user_in)
    user_id = user.id

    login_data = {
        "username": username,
        "password": password,
    }
    r = client.post(f"{settings.API_V1_STR}/login/access-token", data=login_data)
    tokens = r.json()
    a_token = tokens["access_token"]
    headers = {"Authorization": f"Bearer {a_token}"}

    r = client.get(
        f"{settings.API_V1_STR}/users/{user_id}",
        headers=headers,
    )
    assert 200 <= r.status_code < 300
    api_user = r.json()
    existing_user = crud.get_user_by_email(session=db, email=username)
    assert existing_user
    assert existing_user.email == api_user["email"]


def test_get_existing_user_permissions_error(
    db: Session,
    client: TestClient,
    normal_user_token_headers: dict[str, str],
) -> None:
    user = create_random_user(db)

    r = client.get(
        f"{settings.API_V1_STR}/users/{user.id}",
        headers=normal_user_token_headers,
    )
    assert r.status_code == 403
    assert r.json() == {"detail": "The user doesn't have enough privileges"}


def test_get_non_existing_user_permissions_error(
    client: TestClient,
    normal_user_token_headers: dict[str, str],
) -> None:
    user_id = uuid.uuid4()

    r = client.get(
        f"{settings.API_V1_STR}/users/{user_id}",
        headers=normal_user_token_headers,
    )
    assert r.status_code == 403
    assert r.json() == {"detail": "The user doesn't have enough privileges"}


def test_create_user_existing_username(
    client: TestClient, superuser_token_headers: dict[str, str], db: Session
) -> None:
    username = random_email()
    # username = email
    password = random_lower_string()
    user_in = UserCreate(email=username, password=password)
    crud.create_user(session=db, user_create=user_in)
    data = {"email": username, "password": password}
    r = client.post(
        f"{settings.API_V1_STR}/users/",
        headers=superuser_token_headers,
        json=data,
    )
    created_user = r.json()
    assert r.status_code == 400
    assert "_id" not in created_user


def test_create_user_by_normal_user(
    client: TestClient, normal_user_token_headers: dict[str, str]
) -> None:
    username = random_email()
    password = random_lower_string()
    data = {"email": username, "password": password}
    r = client.post(
        f"{settings.API_V1_STR}/users/",
        headers=normal_user_token_headers,
        json=data,
    )
    assert r.status_code == 403


def test_retrieve_users_basic(
    client: TestClient, superuser_token_headers: dict[str, str], db: Session
) -> None:
    username = random_email()
    password = random_lower_string()
    user_in = UserCreate(email=username, password=password)
    crud.create_user(session=db, user_create=user_in)

    username2 = random_email()
    password2 = random_lower_string()
    user_in2 = UserCreate(email=username2, password=password2)
    crud.create_user(session=db, user_create=user_in2)

    r = client.get(f"{settings.API_V1_STR}/users/", headers=superuser_token_headers)
    all_users = r.json()

    assert r.status_code == 200
    assert len(all_users["data"]) > 1
    assert "total" in all_users
    assert "filtered_count" in all_users
    assert "page" in all_users
    assert "page_size" in all_users
    assert "total_pages" in all_users
    assert all_users["page"] == 1
    assert all_users["page_size"] == 100
    assert all_users["total"] >= all_users["filtered_count"]
    assert all_users["total_pages"] >= 1
    for item in all_users["data"]:
        assert "email" in item
        assert "id" in item
        assert "is_active" in item
        assert "is_superuser" in item


def test_retrieve_users_backward_compatible_skip_limit(
    client: TestClient, superuser_token_headers: dict[str, str], db: Session
) -> None:
    for i in range(10):
        user = UserCreate(
            email=f"compat_{i}_{random_lower_string()[:5]}@example.com",
            password=random_lower_string(),
        )
        crud.create_user(session=db, user_create=user)

    r_skip_limit = client.get(
        f"{settings.API_V1_STR}/users/",
        headers=superuser_token_headers,
        params={"skip": 0, "limit": 5},
    )
    assert r_skip_limit.status_code == 200
    data = r_skip_limit.json()
    assert data["page"] == 1
    assert data["page_size"] == 5
    assert len(data["data"]) == 5

    r_skip_5 = client.get(
        f"{settings.API_V1_STR}/users/",
        headers=superuser_token_headers,
        params={"skip": 5, "limit": 5},
    )
    assert r_skip_5.status_code == 200
    data2 = r_skip_5.json()
    assert data2["page"] == 2
    assert data2["page_size"] == 5

    page1_ids = [u["id"] for u in data["data"]]
    page2_ids = [u["id"] for u in data2["data"]]
    assert len(set(page1_ids) & set(page2_ids)) == 0


def test_retrieve_users_new_params_take_precedence(
    client: TestClient, superuser_token_headers: dict[str, str], db: Session
) -> None:
    r = client.get(
        f"{settings.API_V1_STR}/users/",
        headers=superuser_token_headers,
        params={
            "page": 2,
            "page_size": 10,
            "skip": 100,
            "limit": 50,
        },
    )
    assert r.status_code == 200
    data = r.json()
    assert data["page"] == 2
    assert data["page_size"] == 10


def test_retrieve_users_filter_by_superuser(
    client: TestClient, superuser_token_headers: dict[str, str], db: Session
) -> None:
    superuser = crud.get_user_by_email(session=db, email=settings.FIRST_SUPERUSER)
    assert superuser
    assert superuser.is_superuser

    normal_user = create_random_user(db)
    assert not normal_user.is_superuser

    r_superusers = client.get(
        f"{settings.API_V1_STR}/users/",
        headers=superuser_token_headers,
        params={"is_superuser": "true"},
    )
    assert r_superusers.status_code == 200
    superusers_data = r_superusers.json()
    assert all(user["is_superuser"] for user in superusers_data["data"])
    assert superusers_data["filtered_count"] >= 1

    r_normal = client.get(
        f"{settings.API_V1_STR}/users/",
        headers=superuser_token_headers,
        params={"is_superuser": "false"},
    )
    assert r_normal.status_code == 200
    normal_data = r_normal.json()
    assert all(not user["is_superuser"] for user in normal_data["data"])
    assert normal_data["filtered_count"] >= 1


def test_retrieve_users_filter_by_active(
    client: TestClient, superuser_token_headers: dict[str, str], db: Session
) -> None:
    active_user = create_random_user(db)
    assert active_user.is_active

    inactive_user = UserCreate(
        email=random_email(),
        password=random_lower_string(),
        is_active=False,
    )
    crud.create_user(session=db, user_create=inactive_user)

    r_active = client.get(
        f"{settings.API_V1_STR}/users/",
        headers=superuser_token_headers,
        params={"is_active": "true"},
    )
    assert r_active.status_code == 200
    active_data = r_active.json()
    assert all(user["is_active"] for user in active_data["data"])
    assert active_data["filtered_count"] >= 1

    r_inactive = client.get(
        f"{settings.API_V1_STR}/users/",
        headers=superuser_token_headers,
        params={"is_active": "false"},
    )
    assert r_inactive.status_code == 200
    inactive_data = r_inactive.json()
    assert all(not user["is_active"] for user in inactive_data["data"])
    assert inactive_data["filtered_count"] >= 1


def test_retrieve_users_search_by_email(
    client: TestClient, superuser_token_headers: dict[str, str], db: Session
) -> None:
    unique_suffix = random_lower_string()[:8]
    test_email1 = f"test_{unique_suffix}@example.com"
    test_email2 = f"another_{unique_suffix}@test.org"

    user1 = UserCreate(email=test_email1, password=random_lower_string())
    crud.create_user(session=db, user_create=user1)

    user2 = UserCreate(email=test_email2, password=random_lower_string())
    crud.create_user(session=db, user_create=user2)

    r_search = client.get(
        f"{settings.API_V1_STR}/users/",
        headers=superuser_token_headers,
        params={"email_keyword": unique_suffix},
    )
    assert r_search.status_code == 200
    search_data = r_search.json()
    assert search_data["filtered_count"] == 2
    assert len(search_data["data"]) == 2
    emails = [u["email"].lower() for u in search_data["data"]]
    assert unique_suffix.lower() in emails[0]
    assert unique_suffix.lower() in emails[1]

    r_search_case_insensitive = client.get(
        f"{settings.API_V1_STR}/users/",
        headers=superuser_token_headers,
        params={"email_keyword": unique_suffix.upper()},
    )
    assert r_search_case_insensitive.status_code == 200
    assert r_search_case_insensitive.json()["filtered_count"] == 2


def test_retrieve_users_combined_filters(
    client: TestClient, superuser_token_headers: dict[str, str], db: Session
) -> None:
    unique_tag = random_lower_string()[:8]

    user1 = UserCreate(
        email=f"active_super_{unique_tag}@example.com",
        password=random_lower_string(),
        is_superuser=True,
        is_active=True,
    )
    crud.create_user(session=db, user_create=user1)

    user2 = UserCreate(
        email=f"inactive_super_{unique_tag}@example.com",
        password=random_lower_string(),
        is_superuser=True,
        is_active=False,
    )
    crud.create_user(session=db, user_create=user2)

    user3 = UserCreate(
        email=f"active_normal_{unique_tag}@example.com",
        password=random_lower_string(),
        is_superuser=False,
        is_active=True,
    )
    crud.create_user(session=db, user_create=user3)

    r_combined = client.get(
        f"{settings.API_V1_STR}/users/",
        headers=superuser_token_headers,
        params={
            "email_keyword": unique_tag,
            "is_superuser": "true",
            "is_active": "true",
        },
    )
    assert r_combined.status_code == 200
    combined_data = r_combined.json()
    assert combined_data["filtered_count"] == 1
    assert len(combined_data["data"]) == 1
    assert combined_data["data"][0]["is_superuser"] is True
    assert combined_data["data"][0]["is_active"] is True
    assert unique_tag.lower() in combined_data["data"][0]["email"].lower()


def test_retrieve_users_pagination(
    client: TestClient, superuser_token_headers: dict[str, str], db: Session
) -> None:
    for i in range(15):
        user = UserCreate(
            email=f"page_test_{i}_{random_lower_string()[:5]}@example.com",
            password=random_lower_string(),
        )
        crud.create_user(session=db, user_create=user)

    r_page1 = client.get(
        f"{settings.API_V1_STR}/users/",
        headers=superuser_token_headers,
        params={"page": 1, "page_size": 5},
    )
    assert r_page1.status_code == 200
    page1_data = r_page1.json()
    assert page1_data["page"] == 1
    assert page1_data["page_size"] == 5
    assert len(page1_data["data"]) == 5

    r_page2 = client.get(
        f"{settings.API_V1_STR}/users/",
        headers=superuser_token_headers,
        params={"page": 2, "page_size": 5},
    )
    assert r_page2.status_code == 200
    page2_data = r_page2.json()
    assert page2_data["page"] == 2
    assert page2_data["page_size"] == 5
    assert len(page2_data["data"]) == 5

    page1_ids = [u["id"] for u in page1_data["data"]]
    page2_ids = [u["id"] for u in page2_data["data"]]
    assert len(set(page1_ids) & set(page2_ids)) == 0


def test_retrieve_users_empty_result(
    client: TestClient, superuser_token_headers: dict[str, str], db: Session
) -> None:
    nonexistent_keyword = f"nonexistent_{random_lower_string()[:20]}"

    r_empty = client.get(
        f"{settings.API_V1_STR}/users/",
        headers=superuser_token_headers,
        params={"email_keyword": nonexistent_keyword},
    )
    assert r_empty.status_code == 200
    empty_data = r_empty.json()

    assert empty_data["data"] == []
    assert empty_data["filtered_count"] == 0
    assert empty_data["page"] == 1
    assert empty_data["page_size"] == 100
    assert empty_data["total_pages"] == 0
    assert empty_data["total"] >= 0


def test_retrieve_users_invalid_pagination_params(
    client: TestClient, superuser_token_headers: dict[str, str]
) -> None:
    r_invalid_page = client.get(
        f"{settings.API_V1_STR}/users/",
        headers=superuser_token_headers,
        params={"page": 0},
    )
    assert r_invalid_page.status_code == 422

    r_negative_page = client.get(
        f"{settings.API_V1_STR}/users/",
        headers=superuser_token_headers,
        params={"page": -1},
    )
    assert r_negative_page.status_code == 422

    r_invalid_page_size = client.get(
        f"{settings.API_V1_STR}/users/",
        headers=superuser_token_headers,
        params={"page_size": 0},
    )
    assert r_invalid_page_size.status_code == 422

    r_page_size_too_large = client.get(
        f"{settings.API_V1_STR}/users/",
        headers=superuser_token_headers,
        params={"page_size": 1001},
    )
    assert r_page_size_too_large.status_code == 422

    r_invalid_skip = client.get(
        f"{settings.API_V1_STR}/users/",
        headers=superuser_token_headers,
        params={"skip": -1},
    )
    assert r_invalid_skip.status_code == 422

    r_invalid_limit = client.get(
        f"{settings.API_V1_STR}/users/",
        headers=superuser_token_headers,
        params={"limit": 0},
    )
    assert r_invalid_limit.status_code == 422


def test_retrieve_users_page_exceeds_total_pages(
    client: TestClient, superuser_token_headers: dict[str, str], db: Session
) -> None:
    unique_tag = random_lower_string()[:8]
    for i in range(7):
        user = UserCreate(
            email=f"page_boundary_{unique_tag}_{i}@example.com",
            password=random_lower_string(),
        )
        crud.create_user(session=db, user_create=user)

    r_page1 = client.get(
        f"{settings.API_V1_STR}/users/",
        headers=superuser_token_headers,
        params={"page": 1, "page_size": 5, "email_keyword": unique_tag},
    )
    assert r_page1.status_code == 200
    page1_data = r_page1.json()
    assert page1_data["filtered_count"] == 7
    assert page1_data["total_pages"] == 2
    assert len(page1_data["data"]) == 5

    r_page2 = client.get(
        f"{settings.API_V1_STR}/users/",
        headers=superuser_token_headers,
        params={"page": 2, "page_size": 5, "email_keyword": unique_tag},
    )
    assert r_page2.status_code == 200
    page2_data = r_page2.json()
    assert page2_data["page"] == 2
    assert len(page2_data["data"]) == 2

    r_page3 = client.get(
        f"{settings.API_V1_STR}/users/",
        headers=superuser_token_headers,
        params={"page": 3, "page_size": 5, "email_keyword": unique_tag},
    )
    assert r_page3.status_code == 200
    page3_data = r_page3.json()
    assert page3_data["page"] == 3
    assert page3_data["data"] == []
    assert page3_data["filtered_count"] == 7
    assert page3_data["total_pages"] == 2


def test_retrieve_users_filter_combination_edge_cases(
    client: TestClient, superuser_token_headers: dict[str, str], db: Session
) -> None:
    unique_tag = random_lower_string()[:8]

    user1 = UserCreate(
        email=f"edge_{unique_tag}_active_super@example.com",
        password=random_lower_string(),
        is_superuser=True,
        is_active=True,
    )
    crud.create_user(session=db, user_create=user1)

    user2 = UserCreate(
        email=f"edge_{unique_tag}_inactive_super@example.com",
        password=random_lower_string(),
        is_superuser=True,
        is_active=False,
    )
    crud.create_user(session=db, user_create=user2)

    user3 = UserCreate(
        email=f"edge_{unique_tag}_active_normal@example.com",
        password=random_lower_string(),
        is_superuser=False,
        is_active=True,
    )
    crud.create_user(session=db, user_create=user3)

    r_all = client.get(
        f"{settings.API_V1_STR}/users/",
        headers=superuser_token_headers,
        params={"email_keyword": unique_tag},
    )
    assert r_all.status_code == 200
    assert r_all.json()["filtered_count"] == 3

    r_super_active = client.get(
        f"{settings.API_V1_STR}/users/",
        headers=superuser_token_headers,
        params={
            "email_keyword": unique_tag,
            "is_superuser": "true",
            "is_active": "true",
        },
    )
    assert r_super_active.status_code == 200
    assert r_super_active.json()["filtered_count"] == 1
    assert "active_super" in r_super_active.json()["data"][0]["email"]

    r_normal_inactive = client.get(
        f"{settings.API_V1_STR}/users/",
        headers=superuser_token_headers,
        params={
            "email_keyword": unique_tag,
            "is_superuser": "false",
            "is_active": "false",
        },
    )
    assert r_normal_inactive.status_code == 200
    assert r_normal_inactive.json()["filtered_count"] == 0
    assert r_normal_inactive.json()["data"] == []

    r_normal_only = client.get(
        f"{settings.API_V1_STR}/users/",
        headers=superuser_token_headers,
        params={
            "email_keyword": unique_tag,
            "is_superuser": "false",
        },
    )
    assert r_normal_only.status_code == 200
    assert r_normal_only.json()["filtered_count"] == 1


def test_retrieve_users_consistent_response_structure(
    client: TestClient, superuser_token_headers: dict[str, str], db: Session
) -> None:
    r_with_data = client.get(
        f"{settings.API_V1_STR}/users/",
        headers=superuser_token_headers,
        params={"page": 1, "page_size": 10},
    )
    assert r_with_data.status_code == 200
    data1 = r_with_data.json()

    expected_fields = {"data", "total", "filtered_count", "page", "page_size", "total_pages"}
    assert set(data1.keys()) == expected_fields

    assert isinstance(data1["data"], list)
    assert isinstance(data1["total"], int)
    assert isinstance(data1["filtered_count"], int)
    assert isinstance(data1["page"], int)
    assert isinstance(data1["page_size"], int)
    assert isinstance(data1["total_pages"], int)

    assert data1["total"] >= data1["filtered_count"]
    assert data1["page"] >= 1
    assert 1 <= data1["page_size"] <= 1000
    assert data1["total_pages"] >= 0

    nonexistent = f"nonexistent_{random_lower_string()[:20]}"
    r_empty = client.get(
        f"{settings.API_V1_STR}/users/",
        headers=superuser_token_headers,
        params={"email_keyword": nonexistent, "page": 1, "page_size": 10},
    )
    assert r_empty.status_code == 200
    data2 = r_empty.json()

    assert set(data2.keys()) == expected_fields
    assert data2["data"] == []
    assert data2["filtered_count"] == 0
    assert data2["total_pages"] == 0
    assert data2["total"] >= 0


def test_retrieve_users_as_normal_user_forbidden(
    client: TestClient, normal_user_token_headers: dict[str, str]
) -> None:
    r = client.get(f"{settings.API_V1_STR}/users/", headers=normal_user_token_headers)
    assert r.status_code == 403


def test_update_user_me(
    client: TestClient, normal_user_token_headers: dict[str, str], db: Session
) -> None:
    full_name = "Updated Name"
    email = random_email()
    data = {"full_name": full_name, "email": email}
    r = client.patch(
        f"{settings.API_V1_STR}/users/me",
        headers=normal_user_token_headers,
        json=data,
    )
    assert r.status_code == 200
    updated_user = r.json()
    assert updated_user["email"] == email
    assert updated_user["full_name"] == full_name

    user_query = select(User).where(User.email == email)
    user_db = db.exec(user_query).first()
    assert user_db
    assert user_db.email == email
    assert user_db.full_name == full_name


def test_update_password_me(
    client: TestClient, superuser_token_headers: dict[str, str], db: Session
) -> None:
    new_password = random_lower_string()
    data = {
        "current_password": settings.FIRST_SUPERUSER_PASSWORD,
        "new_password": new_password,
    }
    r = client.patch(
        f"{settings.API_V1_STR}/users/me/password",
        headers=superuser_token_headers,
        json=data,
    )
    assert r.status_code == 200
    updated_user = r.json()
    assert updated_user["message"] == "Password updated successfully"

    user_query = select(User).where(User.email == settings.FIRST_SUPERUSER)
    user_db = db.exec(user_query).first()
    assert user_db
    assert user_db.email == settings.FIRST_SUPERUSER
    verified, _ = verify_password(new_password, user_db.hashed_password)
    assert verified

    # Revert to the old password to keep consistency in test
    old_data = {
        "current_password": new_password,
        "new_password": settings.FIRST_SUPERUSER_PASSWORD,
    }
    r = client.patch(
        f"{settings.API_V1_STR}/users/me/password",
        headers=superuser_token_headers,
        json=old_data,
    )
    db.refresh(user_db)

    assert r.status_code == 200
    verified, _ = verify_password(
        settings.FIRST_SUPERUSER_PASSWORD, user_db.hashed_password
    )
    assert verified


def test_update_password_me_incorrect_password(
    client: TestClient, superuser_token_headers: dict[str, str]
) -> None:
    new_password = random_lower_string()
    data = {"current_password": new_password, "new_password": new_password}
    r = client.patch(
        f"{settings.API_V1_STR}/users/me/password",
        headers=superuser_token_headers,
        json=data,
    )
    assert r.status_code == 400
    updated_user = r.json()
    assert updated_user["detail"] == "Incorrect password"


def test_update_user_me_email_exists(
    client: TestClient, normal_user_token_headers: dict[str, str], db: Session
) -> None:
    username = random_email()
    password = random_lower_string()
    user_in = UserCreate(email=username, password=password)
    user = crud.create_user(session=db, user_create=user_in)

    data = {"email": user.email}
    r = client.patch(
        f"{settings.API_V1_STR}/users/me",
        headers=normal_user_token_headers,
        json=data,
    )
    assert r.status_code == 409
    assert r.json()["detail"] == "User with this email already exists"


def test_update_password_me_same_password_error(
    client: TestClient, superuser_token_headers: dict[str, str]
) -> None:
    data = {
        "current_password": settings.FIRST_SUPERUSER_PASSWORD,
        "new_password": settings.FIRST_SUPERUSER_PASSWORD,
    }
    r = client.patch(
        f"{settings.API_V1_STR}/users/me/password",
        headers=superuser_token_headers,
        json=data,
    )
    assert r.status_code == 400
    updated_user = r.json()
    assert (
        updated_user["detail"] == "New password cannot be the same as the current one"
    )


def test_register_user(client: TestClient, db: Session) -> None:
    username = random_email()
    password = random_lower_string()
    full_name = random_lower_string()
    data = {"email": username, "password": password, "full_name": full_name}
    r = client.post(
        f"{settings.API_V1_STR}/users/signup",
        json=data,
    )
    assert r.status_code == 200
    created_user = r.json()
    assert created_user["email"] == username
    assert created_user["full_name"] == full_name

    user_query = select(User).where(User.email == username)
    user_db = db.exec(user_query).first()
    assert user_db
    assert user_db.email == username
    assert user_db.full_name == full_name
    verified, _ = verify_password(password, user_db.hashed_password)
    assert verified


def test_register_user_already_exists_error(client: TestClient) -> None:
    password = random_lower_string()
    full_name = random_lower_string()
    data = {
        "email": settings.FIRST_SUPERUSER,
        "password": password,
        "full_name": full_name,
    }
    r = client.post(
        f"{settings.API_V1_STR}/users/signup",
        json=data,
    )
    assert r.status_code == 400
    assert r.json()["detail"] == "The user with this email already exists in the system"


def test_update_user(
    client: TestClient, superuser_token_headers: dict[str, str], db: Session
) -> None:
    username = random_email()
    password = random_lower_string()
    user_in = UserCreate(email=username, password=password)
    user = crud.create_user(session=db, user_create=user_in)

    data = {"full_name": "Updated_full_name"}
    r = client.patch(
        f"{settings.API_V1_STR}/users/{user.id}",
        headers=superuser_token_headers,
        json=data,
    )
    assert r.status_code == 200
    updated_user = r.json()

    assert updated_user["full_name"] == "Updated_full_name"

    user_query = select(User).where(User.email == username)
    user_db = db.exec(user_query).first()
    db.refresh(user_db)
    assert user_db
    assert user_db.full_name == "Updated_full_name"


def test_update_user_not_exists(
    client: TestClient, superuser_token_headers: dict[str, str]
) -> None:
    data = {"full_name": "Updated_full_name"}
    r = client.patch(
        f"{settings.API_V1_STR}/users/{uuid.uuid4()}",
        headers=superuser_token_headers,
        json=data,
    )
    assert r.status_code == 404
    assert r.json()["detail"] == "The user with this id does not exist in the system"


def test_update_user_email_exists(
    client: TestClient, superuser_token_headers: dict[str, str], db: Session
) -> None:
    username = random_email()
    password = random_lower_string()
    user_in = UserCreate(email=username, password=password)
    user = crud.create_user(session=db, user_create=user_in)

    username2 = random_email()
    password2 = random_lower_string()
    user_in2 = UserCreate(email=username2, password=password2)
    user2 = crud.create_user(session=db, user_create=user_in2)

    data = {"email": user2.email}
    r = client.patch(
        f"{settings.API_V1_STR}/users/{user.id}",
        headers=superuser_token_headers,
        json=data,
    )
    assert r.status_code == 409
    assert r.json()["detail"] == "User with this email already exists"


def test_delete_user_me(client: TestClient, db: Session) -> None:
    username = random_email()
    password = random_lower_string()
    user_in = UserCreate(email=username, password=password)
    user = crud.create_user(session=db, user_create=user_in)
    user_id = user.id

    login_data = {
        "username": username,
        "password": password,
    }
    r = client.post(f"{settings.API_V1_STR}/login/access-token", data=login_data)
    tokens = r.json()
    a_token = tokens["access_token"]
    headers = {"Authorization": f"Bearer {a_token}"}

    r = client.delete(
        f"{settings.API_V1_STR}/users/me",
        headers=headers,
    )
    assert r.status_code == 200
    deleted_user = r.json()
    assert deleted_user["message"] == "User deleted successfully"
    result = db.exec(select(User).where(User.id == user_id)).first()
    assert result is None

    user_query = select(User).where(User.id == user_id)
    user_db = db.execute(user_query).first()
    assert user_db is None


def test_delete_user_me_as_superuser(
    client: TestClient, superuser_token_headers: dict[str, str]
) -> None:
    r = client.delete(
        f"{settings.API_V1_STR}/users/me",
        headers=superuser_token_headers,
    )
    assert r.status_code == 403
    response = r.json()
    assert response["detail"] == "Super users are not allowed to delete themselves"


def test_delete_user_super_user(
    client: TestClient, superuser_token_headers: dict[str, str], db: Session
) -> None:
    username = random_email()
    password = random_lower_string()
    user_in = UserCreate(email=username, password=password)
    user = crud.create_user(session=db, user_create=user_in)
    user_id = user.id
    r = client.delete(
        f"{settings.API_V1_STR}/users/{user_id}",
        headers=superuser_token_headers,
    )
    assert r.status_code == 200
    deleted_user = r.json()
    assert deleted_user["message"] == "User deleted successfully"
    result = db.exec(select(User).where(User.id == user_id)).first()
    assert result is None


def test_delete_user_not_found(
    client: TestClient, superuser_token_headers: dict[str, str]
) -> None:
    r = client.delete(
        f"{settings.API_V1_STR}/users/{uuid.uuid4()}",
        headers=superuser_token_headers,
    )
    assert r.status_code == 404
    assert r.json()["detail"] == "User not found"


def test_delete_user_current_super_user_error(
    client: TestClient, superuser_token_headers: dict[str, str], db: Session
) -> None:
    super_user = crud.get_user_by_email(session=db, email=settings.FIRST_SUPERUSER)
    assert super_user
    user_id = super_user.id

    r = client.delete(
        f"{settings.API_V1_STR}/users/{user_id}",
        headers=superuser_token_headers,
    )
    assert r.status_code == 403
    assert r.json()["detail"] == "Super users are not allowed to delete themselves"


def test_delete_user_without_privileges(
    client: TestClient, normal_user_token_headers: dict[str, str], db: Session
) -> None:
    username = random_email()
    password = random_lower_string()
    user_in = UserCreate(email=username, password=password)
    user = crud.create_user(session=db, user_create=user_in)

    r = client.delete(
        f"{settings.API_V1_STR}/users/{user.id}",
        headers=normal_user_token_headers,
    )
    assert r.status_code == 403
    assert r.json()["detail"] == "The user doesn't have enough privileges"
