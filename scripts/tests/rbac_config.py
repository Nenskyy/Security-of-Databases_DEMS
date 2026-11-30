"""
Contains RBAC data for testing.
File includes USERS and PERMISSIONS that each 
user should have for each operation.
"""

import os
from dotenv import load_dotenv
from pathlib import Path

ROOT_DIR = Path(__file__).resolve().parent.parent.parent
load_dotenv(ROOT_DIR / ".env")

USERS = {
    "admin": {
        "username": os.getenv("HUGEGRAPH_USERNAME"),
        "password": os.getenv("HUGEGRAPH_ADMIN_PASSWORD"),
    },
    "project_admin": {
        "username": "project_admin_test",
        "password": os.getenv("PROJECT_ADMIN_PASSWORD"),
    },
    "contributor": {
        "username": "contributor_test",
        "password": os.getenv("CONTRIBUTOR_PASSWORD"),
    },
    "session_user": {
        "username": "session_user_test",
        "password": os.getenv("SESSION_USER_PASSWORD"),
    },
    "viewer": {
        "username": "viewer_test",
        "password": os.getenv("VIEWER_PASSWORD"),
    },
}

# Expected HTTP status for each operation and role.
PERMISSIONS = {
    "read_vertices": {
        "admin": 200,
        "project_admin": 200,
        "contributor": 200,
        "session_user": 403,
        "viewer": 200,
    },
    "read_person": {
        "admin": 200,
        "project_admin": 200,
        "contributor": 200,
        "session_user": 403,
        "viewer": 200,
    },
    "write_person": {
        "admin": 201,
        "project_admin": 201,
        "contributor": 201,
        "session_user": 403,
        "viewer": 403,
    },
    "read_session": {
        "admin": 200,
        "project_admin": 200,
        "contributor": 200,
        "session_user": 200,
        "viewer": 200,
    },
    "write_session": {
        "admin": 201,
        "project_admin": 201,
        "contributor": 201,
        "session_user": 201,
        "viewer": 403,
    },
    "write_service": {
        "admin": 201,
        "project_admin": 201,
        "contributor": 201,
        "session_user": 403,
        "viewer": 403,
    },
    "delete_session": {
        "admin": 204,
        "project_admin": 204,
        "contributor": 204,
        "session_user": 403,
        "viewer": 403,
    },
    "read_edges": {
        "admin": 200,
        "project_admin": 200,
        "contributor": 200,
        "session_user": 400,
        "viewer": 200,
    },
    "read_edge_'has_account'": {
        "admin": 200,
        "project_admin": 200,
        "contributor": 200,
        "session_user": 403,
        "viewer": 200,
    },
    "read_edge_'session_created_by'": {
        "admin": 200,
        "project_admin": 200,
        "contributor": 200,
        "session_user": 200,
        "viewer": 200,
    },
    "write_edge_'session_used_service'": {
        "admin": 201,
        "project_admin": 201,
        "contributor": 201,
        "session_user": 201,
        "viewer": 403,
    },
    "delete_edge_'session_created_by'": {
        "admin": 204,
        "project_admin": 204,
        "contributor": 204,
        "session_user": 403,
        "viewer": 403,
    },
    "gremlin_read_vertices": {
        "admin": 200,
        "project_admin": 200,
        "contributor": 200,
        "session_user": 403,
        "viewer": 200,
    },
    "gremlin_read_persons": {
        "admin": 200,
        "project_admin": 200,
        "contributor": 200,
        "session_user": 403,
        "viewer": 200,
    },
    "gremlin_read_sessions": {
        "admin": 200,
        "project_admin": 200,
        "contributor": 200,
        "session_user": 200,
        "viewer": 200,
    },
    "gremlin_write_session": {
        "admin": 200,
        "project_admin": 200,
        "contributor": 200,
        "session_user": 200,
        "viewer": 403,
    }
}