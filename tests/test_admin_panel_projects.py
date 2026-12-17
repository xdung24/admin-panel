#!/usr/bin/env python3
import json
import time

from test_common import HttpClient, ServerTest, assert_status, require


def main() -> None:
    with ServerTest(18234, 18235, enable_operators=True, enable_backup=True) as server:
        base = server.https_url
        anonymous = HttpClient()
        status, _ = anonymous.json("GET", base + "/v1/projects")
        assert_status(401, status, "require a session for project records")
        server.setup()
        login_token = server.login(enroll_mfa=False)
        status, home = server.client.request("GET", base + "/")
        assert_status(200, status, "open CRUD landing page")
        require(b"/projects.html" in home, "root must navigate to Projects")
        status, page = server.client.request("GET", base + "/projects.html")
        assert_status(200, status, "render self-contained Projects extension")
        require(b"<style>" in page and b"<script>" in page, "extension page must embed CSS and JS")
        require(b"Owner" in page and b'id="projectForm"' in page, "project editor and ownership column")
        for path, label in [
            ("/applications.html", b"Applications"),
            ("/records.html", b"Records"),
            ("/record.html", b"Save record"),
            ("/mounts.html", b"Applications"),
            ("/secrets.html", b"Records"),
        ]:
            status, body = server.client.request("GET", base + path)
            assert_status(200, status, "serve current and legacy record pages")
            require(label in body, "record terminology")

        payload = {"name": "Private project marker", "description": "Private description marker", "status": "planned"}
        status, project = server.client.json("POST", base + "/v1/projects", data=payload)
        assert_status(201, status, "create a project without mandatory MFA")
        require(
            set(project) == {"id", "name", "description", "status", "owner", "version", "created_at", "updated_at"}
            and project["owner"] == server.user and project["version"] == 1,
            "created record shape and server-owned fields",
        )
        project_url = base + f"/v1/projects/{project['id']}"
        status, _ = server.client.json("GET", project_url)
        assert_status(200, status, "read a project")
        for invalid in [
            payload | {"name": " "},
            payload | {"name": "n" * 121},
            payload | {"name": "\u00e9" * 61},
            payload | {"name": "a\nb"},
            payload | {"description": "d" * 4001},
            payload | {"status": "invalid"},
            payload | {"owner": "another-user"},
            payload | {"version": 1},
        ]:
            status, error = server.client.json("POST", base + "/v1/projects", data=invalid)
            assert_status(400, status, "reject invalid or client-controlled project fields")
            require(error.get("error"), "validation must return a useful error")
        for valid in [
            json.dumps(payload | {"name": "\u00e9" * 60, "description": "d" * 4000}),
            json.dumps(payload).ljust(16 * 1024),
        ]:
            status, boundary = server.client.json("POST", base + "/v1/projects", data=valid)
            assert_status(201, status, "accept exact field and JSON size limits")
            status, _ = server.client.json("DELETE", base + f"/v1/projects/{boundary['id']}?version=1")
            assert_status(204, status, "remove boundary test record")
        status, _ = server.client.json("POST", base + "/v1/projects", data=json.dumps(payload).ljust(16 * 1024 + 1))
        assert_status(400, status, "reject JSON one byte over the request limit")
        for invalid in ['{} {}', 'null', '{"name":"example","status":"planned","unexpected":true}', '{"name":"' + "x" * 17000 + '"}']:
            status, _ = server.client.json("POST", base + "/v1/projects", data=invalid)
            assert_status(400, status, "reject malformed, unknown-field, or oversized JSON")
        for query in ["?limit=0", "?limit=101", "?offset=-1", "?offset=1000001"]:
            status, _ = server.client.json("GET", base + "/v1/projects" + query)
            assert_status(400, status, "enforce pagination bounds")
        status, _ = server.client.json("GET", base + "/v1/projects/not-a-number")
        assert_status(400, status, "validate project identifiers")
        status, _ = server.client.json(
            "POST", base + "/v1/projects", data=payload,
            headers={"Origin": "https://127.0.0.1:9999"},
        )
        assert_status(403, status, "reject cross-origin cookie writes including different ports")
        status, updated = server.client.json("PUT", project_url, data=payload | {"version": 1, "status": "active"})
        assert_status(200, status, "update with optimistic concurrency")
        require(updated["version"] == 2 and updated["status"] == "active", "updated version and data")
        status, _ = server.client.json("PUT", project_url, data=payload | {"version": 1})
        assert_status(409, status, "reject a stale project update")
        status, _ = server.client.json("DELETE", project_url + "?version=1")
        assert_status(409, status, "reject a stale project deletion")

        operators = []
        for username in ["project-owner-one", "project-owner-two"]:
            status, account = server.client.json(
                "POST", base + "/v1/operators", data={"username": username, "mounts": []},
            )
            assert_status(201, status, "create a project operator")
            client = HttpClient()
            status, _ = client.json("POST", base + "/v1/auth/login", data={"username": username, "password": account["initial_password"]})
            assert_status(200, status, "sign in with temporary operator password")
            status, _ = client.json("GET", base + "/v1/projects")
            assert_status(403, status, "preserve mandatory password-change guard")
            password = "projects-operator-test-password"
            status, _ = client.json(
                "POST", base + "/v1/account/password",
                data={"current_password": account["initial_password"], "new_password": password, "repeat_new_password": password},
            )
            assert_status(200, status, "change temporary operator password")
            status, _ = client.json("GET", base + "/v1/secrets")
            assert_status(403, status, "Projects-only operators have no generic record grants")
            status, owned = client.json("POST", base + "/v1/projects", data=payload)
            assert_status(201, status, "operator creates an owner-scoped record")
            require(owned["owner"] == username, "owner must be taken from the authenticated account")
            operators.append((client, owned))
        owner, owned = operators[0]
        stranger, _ = operators[1]
        owned_url = base + f"/v1/projects/{owned['id']}"
        status, listing = owner.json("GET", base + "/v1/projects")
        assert_status(200, status, "list only the operator's own records")
        require([item["id"] for item in listing["items"]] == [owned["id"]], "cross-owner records leaked")
        for method, url, data in [
            ("GET", owned_url, None),
            ("PUT", owned_url, payload | {"version": 1}),
            ("DELETE", owned_url + "?version=1", None),
        ]:
            status, _ = stranger.json(method, url, data=data)
            assert_status(404, status, "hide other owners' records for every CRUD operation")
        status, owned_update = owner.json("PUT", owned_url, data=payload | {"status": "completed", "version": 1})
        assert_status(200, status, "operator updates an owned record")
        status, _ = server.client.json("PUT", owned_url, data=payload | {"version": owned_update["version"]})
        assert_status(200, status, "administrator updates another owner's record")
        status, admin_view = server.client.json("GET", base + "/v1/projects")
        assert_status(200, status, "administrator lists all projects")
        require(len(admin_view["items"]) == 3, "administrator visibility")
        status, paged = server.client.json("GET", base + "/v1/projects?limit=1&offset=1")
        assert_status(200, status, "paginate project records")
        require(paged["items"] == admin_view["items"][1:2], "pagination must bound actual records")
        status, _ = stranger.json("POST", base + "/v1/projects/tokens", data={"name": "not-allowed"})
        assert_status(403, status, "operators cannot create API credentials")

        api_url = base + "/api/projects/v1/projects"
        for client, headers in [
            (server.client, {}),
            (anonymous, {"Authorization": f"Bearer {login_token}"}),
        ]:
            status, _ = client.json("GET", api_url, headers=headers)
            assert_status(401, status, "reject cookies and login tokens as API credentials")
        status, credential = server.client.json("POST", base + "/v1/projects/tokens", data={"name": "project-reader"})
        assert_status(201, status, "create application-scoped managed API credential")
        require(credential["readonly"] and credential["application"] == "projects", "Projects credentials default to read-only")
        headers = {"Authorization": "Bearer " + credential["token"]}
        status, _ = anonymous.json("GET", api_url, headers=headers)
        assert_status(200, status, "read projects with a managed token")
        status, _ = anonymous.json("POST", api_url, data=payload, headers=headers)
        assert_status(403, status, "enforce read-only API credentials")
        status, _ = anonymous.json("GET", base + "/api/blog/v1/posts", headers=headers)
        assert_status(401, status, "reject a Projects token in the Blog application")
        blog_token, _, _ = server.create_api_token("blog-isolation")
        status, _ = anonymous.json("GET", api_url, headers={"X-Vault-Token": blog_token})
        assert_status(401, status, "reject a Blog token in the Projects application")
        status, writer = server.client.json(
            "POST", base + "/v1/projects/tokens", data={"name": "project-writer", "readonly": False},
        )
        assert_status(201, status, "explicitly grant API write access")
        writer_headers = {"X-Vault-Token": writer["token"]}
        status, api_project = anonymous.json("POST", api_url, data=payload, headers=writer_headers)
        assert_status(201, status, "create a project using the API")
        status, api_updated = anonymous.json(
            "PUT", api_url + f"/{api_project['id']}", data=payload | {"version": 1}, headers=writer_headers,
        )
        assert_status(200, status, "update a project using the API")
        status, _ = anonymous.json(
            "DELETE", api_url + f"/{api_project['id']}?version={api_updated['version']}", headers=writer_headers,
        )
        assert_status(204, status, "delete a project using the API")
        status, _ = server.client.json("DELETE", base + f"/v1/projects/tokens/{credential['id']}")
        assert_status(200, status, "revoke a managed Projects token")
        status, _ = anonymous.json("GET", api_url, headers=headers)
        assert_status(401, status, "reject a revoked Projects token")

        status, _ = server.client.json("PUT", base + "/v1/settings", data={"enforce_mtls": True})
        assert_status(200, status, "enable managed certificate enforcement")
        mtls_headers = writer_headers | {"X-Vault-Backup-Protocol": "client-cert-v1"}
        status, _ = anonymous.json("GET", api_url, headers=mtls_headers)
        assert_status(401, status, "require a matching managed client certificate")
        status, certificate = server.client.json(
            "POST", base + f"/v1/projects/tokens/{writer['id']}/certificate", data={},
        )
        assert_status(201, status, "issue a Projects-scoped client certificate")
        certified = server.client_with_certificate(certificate["client_certificate"], certificate["client_private_key"])
        status, _ = certified.json("GET", api_url, headers=mtls_headers)
        assert_status(200, status, "read Projects using token-bound mutual TLS")
        status, _ = certified.json(
            "GET", base + "/api/blog/v1/posts",
            headers={"X-Vault-Token": blog_token, "X-Vault-Backup-Protocol": "client-cert-v1"},
        )
        assert_status(401, status, "reject mismatched certificate and application token")

        status, _ = server.client.json("POST", base + "/v1/backup")
        assert_status(201, status, "back up encrypted project data")
        status, after_backup = server.client.json("GET", project_url)
        assert_status(200, status, "Projects uses the reopened database after backup")
        require(after_backup["version"] == 2, "project persisted through database reopen")
        server.stop()
        server.start()
        server.wait()
        status, persisted = server.client.json("GET", project_url)
        assert_status(200, status, "persist project records and sessions across restart")
        require(persisted == updated, "project content changed across restart")
        status, _ = owner.json("DELETE", base + f"/v1/projects/{owned['id']}?version=3")
        assert_status(204, status, "operator deletes an owned record")

        status, audit = server.client.json("GET", base + f"/v1/audit?year={time.gmtime().tm_year}&limit=500")
        assert_status(200, status, "read project audit metadata")
        events = [event for event in audit["events"] if event["action"].startswith("project_")]
        require(
            any(event["outcome"] == "success" for event in events)
            and any(event["outcome"] == "failure" for event in events),
            "successful and failed project operations must be audited",
        )
        serialized = json.dumps(audit)
        require(
            payload["name"] not in serialized and payload["description"] not in serialized
            and credential["token"] not in serialized and writer["token"] not in serialized,
            "audit must never contain record content or raw credentials",
        )
        require(
            all(event["actor"].startswith("api-token:") for event in events if event["source"] == "api" and event["outcome"] == "success"),
            "API audit records must use token fingerprints",
        )
        print("PASS: Projects CRUD, ownership, validation, API isolation, encryption integration, and audit metadata")


if __name__ == "__main__":
    main()
