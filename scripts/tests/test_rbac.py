"""
Contains tests for RBAC permissions.
Users are defined in rbac_config.py.
We test READ, WRITE, DELETE, EXECUTE permissions for all users and
different resources.
get_operations() creates all relevant data and returns the test operations
clean_up() removes all the created data
"""


import pytest
import requests
import os
import base64

from rbac_config import USERS, PERMISSIONS

from dotenv import load_dotenv
from pathlib import Path

ROOT_DIR = Path(__file__).resolve().parent.parent.parent
load_dotenv(ROOT_DIR / ".env")

BASE_URL = os.getenv("BASE_URL")

# Used for getting data
GRAPH_URL = f"{BASE_URL}/graphspaces/DEFAULT/graphs/hugegraph/graph"


def request(url:str, method, endpoint, username, password, body=None):
    """
        - Send an authenticated request and check for errors.
        - inputs:
            - method: Request Type (GET, POST, ...)
            - endpoint: url endpoint (vertexlabels, ...)
            - body: JSON body that is being sent
        - output:
            - (status_code: int, response.json() or None)
    """
    auth = auth = base64.b64encode(
        f"{username}:{password}".encode()
    ).decode()

    response = requests.request(
        method,
        f"{url}{endpoint}",
        headers={
            "Authorization": f"Basic {auth}",
            "Content-Type": "application/json"
        },
        json=body,
        timeout=30
    )
    
    return response


def get_operations():
    """
        Returns operations. This is done as a function, so that we can fill up the IDs for the delete operations.
        It starts by creating the testing nodes, which are deleted at the end by the cleanup function.
        Input:
        - role: Title of role to add to test nodes for differentiation
        Output:
        - operations: dic
    """

    # Get admin password
    un = USERS["admin"]["username"]
    pw = USERS["admin"]["password"]

    # --------------------------------------------------
    # test_session_vertex_id  
    # --------------------------------------------------
    response = request(
        url=GRAPH_URL,
        method="POST",
        endpoint="/vertices?label=session",
        username=un,
        password=pw,
        body = {
            "label": "session",
            "properties": {
                "date_opened": "1111-11-11 00:00:00",
                "date_closed": "1111-11-11 00:00:00"
            }
        }
    )

    if not response.ok:
        raise RuntimeError(
            "Failed to create test_session_vertex"
            f"HTTP {response.status_code}\n"
            f"{response.text}"
        )
    
    test_session_vertex_id = response.json()["id"]

    # --------------------------------------------------
    # session_test_for_edge  
    # --------------------------------------------------
    response = request(
        url=GRAPH_URL,
        method="POST",
        endpoint="/vertices?label=session",
        username=un,
        password=pw,
        body = {
            "label": "session",
            "properties": {
                "date_opened": "1111-11-11 00:00:10",
                "date_closed": "1111-11-11 00:00:10"
            }
        }
    )

    if not response.ok:
        raise RuntimeError(
            "Failed to create session_test_for_edge"
            f"HTTP {response.status_code}\n"
            f"{response.text}"
        )

    session_test_for_edge = response.json()["id"]

    # --------------------------------------------------
    # service_test_for_edge  
    # --------------------------------------------------
    response = request(
        url=GRAPH_URL,
        method="POST",
        endpoint="/vertices?label=service",
        username=un,
        password=pw,
        body = {
            "label": "service",
            "properties": {
                "status": "testing",
                "description": "only inserted for testing",
                "name": "00Test-Service"
            }
        }
    )

    if not response.ok:
        raise RuntimeError(
            "Failed to create service_test_for_edge"
            f"HTTP {response.status_code}\n"
            f"{response.text}"
        )

    service_test_for_edge = response.json()["id"]

    # --------------------------------------------------
    # test_edge_id
    # --------------------------------------------------
    response = request(
        url=GRAPH_URL,
        method="POST",
        endpoint="/edges",
        username=un,
        password=pw,
        body = {
            "label": "session_used_service",
            "outV": session_test_for_edge,
            "inV": service_test_for_edge,
            "outVLabel": "session",
            "inVLabel": "service",
            "properties": {}
        }
    )

    if not response.ok:
        raise RuntimeError(
            "Failed to create test_edge_id"
            f"HTTP {response.status_code}\n"
            f"{response.text}"
        )

    test_edge_id = response.json()["id"]

    operations = {

        # --------------------------------------------------
        # VERTICES
        # --------------------------------------------------

        "read_vertices": {
            "url": GRAPH_URL,
            "method": "GET",
            "endpoint": "/vertices",
            "body": None,
        },

        "read_person": {
            "url": GRAPH_URL,
            "method": "GET",
            "endpoint": "/vertices?label=person",
            "body": None,
        },

        "write_person": {
            "url": GRAPH_URL,
            "method": "POST",
            "endpoint": "/vertices",
            "body": {
                "label": "person",
                "properties": {
                    "name": "00Test-User",
                    "job_title": "Tester"
                }
            },
        },

        "read_session": {
            "url": GRAPH_URL,
            "method": "GET",
            "endpoint": "/vertices?label=session",
            "body": None,
        },

        "write_session": {
            "url": GRAPH_URL,
            "method": "POST",
            "endpoint": "/vertices",
            "body": {
                "label": "session",
                "properties": {
                    "date_opened": "1111-11-11 11:11:11", 
                    "date_closed": "1111-11-11 11:11:11"
                }
            },
        },

        "write_service": {
            "url": GRAPH_URL,
            "method": "POST",
            "endpoint": "/vertices",
            "body": {
                "label": "service",
                "properties": {
                    "name": "00Test-Service",
                    "description": "Test Service",
                    "status": "testing"
                }
            },
        },

        "delete_session": {
            "url": GRAPH_URL,
            "method": "DELETE",
            "endpoint": f"/vertices/{test_session_vertex_id}",
            "body": None,
        },


        # --------------------------------------------------
        # EDGES
        # --------------------------------------------------

        "read_edges": {
            "url": GRAPH_URL,
            "method": "GET",
            "endpoint": "/edges",
            "body": None,
        },

        "read_edge_'has_account'": {
            "url": GRAPH_URL,
            "method": "GET",
            "endpoint": "/edges?label=has_account",
            "body": None,
        },

        "read_edge_'session_created_by'": {
            "url": GRAPH_URL,
            "method": "GET",
            "endpoint": "/edges?label=session_created_by",
            "body": None,
        },

        
        "write_edge_'session_used_service'": {
            "url": GRAPH_URL,
            "method": "POST",
            "endpoint": "/edges",
            "body": {
                "label": "session_used_service",
                "outV": session_test_for_edge,
                "outVLabel": "session",
                "inV": service_test_for_edge,
                "inVLabel": "service",
                "properties": {}
            },
        },

        "delete_edge_'session_created_by'": {
            "url": GRAPH_URL,
            "method": "DELETE",
            "endpoint": f"/edges/{test_edge_id}",
            "body": None,
        },


        # --------------------------------------------------
        # GREMLIN
        # --------------------------------------------------

        "gremlin_read_vertices": {
            "url": BASE_URL,
            "method": "POST",
            "endpoint": "/gremlin",
            "body": {
                "gremlin": "g.V().limit(10)",
                "aliases": {
                    "graph": "DEFAULT-hugegraph",
                    "g": "__g_DEFAULT-hugegraph"
                }
            },
        },

        "gremlin_read_persons": {
            "url": BASE_URL,
            "method": "POST",
            "endpoint": "/gremlin",
            "body": {
                "gremlin": "g.V().hasLabel('person').limit(10)",
                "aliases": {
                    "graph": "DEFAULT-hugegraph",
                    "g": "__g_DEFAULT-hugegraph"
                }
            },
        },

        "gremlin_read_sessions": {
            "url": BASE_URL,
            "method": "POST",
            "endpoint": "/gremlin",
            "body": {
                "gremlin": "g.V().hasLabel('session').limit(10)",
                "aliases": {
                    "graph": "DEFAULT-hugegraph",
                    "g": "__g_DEFAULT-hugegraph"
                }
            },
        },

        "gremlin_write_session": {
            "url": BASE_URL,
            "method": "POST",
            "endpoint": "/gremlin",
            "body": {
                "gremlin": (
                    "g.addV('session')"
                    ".property('date_opened': '1111-11-11 00:00:00')"
                    ".property('date_closed', '1111-11-11 00:01:00')"
                ),
                "aliases": {
                    "graph": "DEFAULT-hugegraph",
                    "g": "__g_DEFAULT-hugegraph"
                }
            },
        },
    }

    return operations

def clean_up():
    """
    Cleans up all vertices that were added for tests.
    These are the person and service labels starting with
    '00Test-' and the session vertices that have the year 1111.
    """
     # Get admin password
    un = USERS["admin"]["username"]
    pw = USERS["admin"]["password"]


    # Remove all added vertices:
    command = """
        g.V().union(
            __.V().hasLabel('service').has('name', '00Test-Service'),
            __.V().hasLabel('person').has('name', '00Test-User'),
            __.V().hasLabel('session')
                .has('date_opened', gte('1111-01-01 00:00:00'))
                .has('date_opened', lt('1112-01-01 00:00:00'))
        ).dedup().drop().iterate()
    """

    response = request(BASE_URL, "POST", "/gremlin", un, pw, body={
        "gremlin": command,
        "aliases": {
            "graph": "DEFAULT-hugegraph",
            "g": "__g_DEFAULT-hugegraph"
        }
    })

    if not response.ok:
        raise RuntimeError(
            "Failed to delete service vertices"
            f"HTTP {response.status_code}\n"
            f"{response.text}"
        )




@pytest.mark.parametrize("role", USERS.keys())
def test_rbac_start(role):
    """
    For each user, it tests if the expected status code is actually returned.
    This tests if different roles have the right permission levels.
    """

    user = USERS[role]

    # Set up nodes to delete for this user
    operations = get_operations()
    try:
        for operation_name, operation in operations.items():


            expected_status = PERMISSIONS[operation_name][role]

            try:
                response = request(
                    url=operation["url"],
                    method=operation["method"],
                    endpoint=operation["endpoint"],
                    username=user["username"],
                    password=user["password"],
                    body=operation["body"]
                )

                # Check exact expected HTTP status.
                assert response.status_code == expected_status, (
                    f"\nRBAC permission test failed!"
                    f"\nRole: {role}"
                    f"\nPermission: {operation_name}"
                    f"\nExpected status: {expected_status}"
                    f"\nActual status: {response.status_code}"
                    f"\nResponse: {response.text}"
                )

            except requests.RequestException as e:
                pytest.fail(
                    f"[{role}] {operation_name}: "
                    f"HTTP request failed: {e}"
                )
    finally:
        clean_up()
            
    #delete for this user