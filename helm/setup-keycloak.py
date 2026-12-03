#!/usr/bin/env python3
"""Configure a Keycloak realm for STIG Manager through the Admin REST API.

Setup (safe to re-run):
  - creates the realm if it does not exist
  - creates the realm roles STIG Manager reads as privileges: admin, create_collection
  - creates the stig-manager:* client scopes
  - creates or updates a public OIDC client (authorization code flow with PKCE)
    with the redirect URIs and web origin for --app-url
  - attaches the client scopes to the client as optional scopes

Delete (--delete):
  - removes the client, client scopes and roles that this script created
  - leaves anything it did not create, and never deletes the realm

Requires only the Python standard library.

  ./setup-keycloak.py --url https://keycloak.example.com --app-url https://stigman.example.com
  ./setup-keycloak.py --url https://keycloak.example.com --delete

The admin password is read from KEYCLOAK_ADMIN_PASSWORD, or prompted for.
"""
import argparse
import getpass
import json
import os
import sys
import time
import urllib.error
import urllib.parse
import urllib.request

# Stored as the description of everything this script creates. Delete only
# removes objects that carry it.
MARKER = "Created by setup-keycloak for STIG Manager"

ROLES = ["admin", "create_collection"]

SCOPES = [
    "stig-manager:collection",
    "stig-manager:collection:read",
    "stig-manager:op",
    "stig-manager:op:read",
    "stig-manager:stig",
    "stig-manager:stig:read",
    "stig-manager:user",
    "stig-manager:user:read",
]


class Keycloak:
    def __init__(self, url, realm, user, password):
        self.url = url.rstrip("/")
        self.base = f"{self.url}/admin/realms"
        self.realm = realm
        self.user = user
        self.password = password
        self.token = None
        self.token_time = 0

    def _token(self):
        # Admin tokens are short-lived; fetch a fresh one when it gets old.
        if not self.token or time.time() - self.token_time > 30:
            data = urllib.parse.urlencode({
                "grant_type": "password",
                "client_id": "admin-cli",
                "username": self.user,
                "password": self.password,
            }).encode()
            req = urllib.request.Request(
                f"{self.url}/realms/master/protocol/openid-connect/token", data=data)
            with urllib.request.urlopen(req) as res:
                self.token = json.load(res)["access_token"]
            self.token_time = time.time()
        return self.token

    def call(self, method, path, body=None):
        """Call the admin API under /admin/realms. Returns parsed JSON, or None for 404."""
        req = urllib.request.Request(
            self.base + path,
            method=method,
            data=json.dumps(body).encode() if body is not None else None,
            headers={
                "Authorization": f"Bearer {self._token()}",
                "Content-Type": "application/json",
            },
        )
        try:
            with urllib.request.urlopen(req) as res:
                text = res.read()
                return json.loads(text) if text else None
        except urllib.error.HTTPError as e:
            if e.code == 404 and method == "GET":
                return None
            raise

    def r(self, path):
        return f"/{urllib.parse.quote(self.realm, safe='')}{path}"

    def get_role(self, name):
        return self.call("GET", self.r(f"/roles/{urllib.parse.quote(name, safe='')}"))

    def get_scopes(self):
        return {s["name"]: s for s in self.call("GET", self.r("/client-scopes"))}

    def get_client(self, client_id):
        query = urllib.parse.urlencode({"clientId": client_id})
        found = self.call("GET", self.r(f"/clients?{query}"))
        return found[0] if found else None


def report(status, kind, name):
    print(f"  {status:<10} {kind} {name}")


def setup(kc, client_id, app_url):
    app_url = app_url.rstrip("/")
    parts = urllib.parse.urlsplit(app_url)
    origin = f"{parts.scheme}://{parts.netloc}"

    print(f"Configuring realm '{kc.realm}' at {kc.url} for STIG Manager at {app_url}")

    if kc.call("GET", kc.r("")) is None:
        kc.call("POST", "", {"realm": kc.realm, "enabled": True})
        report("created", "realm", kc.realm)
    else:
        report("exists", "realm", kc.realm)

    for name in ROLES:
        if kc.get_role(name):
            report("exists", "role", name)
        else:
            kc.call("POST", kc.r("/roles"), {"name": name, "description": MARKER})
            report("created", "role", name)

    scopes = kc.get_scopes()
    for name in SCOPES:
        if name in scopes:
            report("exists", "client scope", name)
        else:
            kc.call("POST", kc.r("/client-scopes"), {
                "name": name,
                "description": MARKER,
                "protocol": "openid-connect",
                "attributes": {
                    "include.in.token.scope": "true",
                    "display.on.consent.screen": "false",
                },
            })
            report("created", "client scope", name)
    scopes = kc.get_scopes()

    wanted = {
        "enabled": True,
        "protocol": "openid-connect",
        "publicClient": True,
        "standardFlowEnabled": True,
        "implicitFlowEnabled": False,
        "directAccessGrantsEnabled": False,
        "serviceAccountsEnabled": False,
        "redirectUris": [
            f"{app_url}/",
            f"{app_url}/reauth.html",
            f"{app_url}/client-v2/",
            f"{app_url}/client-v2/reauth.html",
        ],
        "webOrigins": [origin],
    }
    pkce = {"pkce.code.challenge.method": "S256"}

    client = kc.get_client(client_id)
    if client is None:
        kc.call("POST", kc.r("/clients"), {
            "clientId": client_id, "description": MARKER, "attributes": pkce, **wanted})
        client = kc.get_client(client_id)
        report("created", "client", client_id)
    else:
        attributes = client.get("attributes", {})
        changed = any(
            sorted(client.get(k) or []) != sorted(v) if isinstance(v, list) else client.get(k) != v
            for k, v in wanted.items()
        ) or any(attributes.get(k) != v for k, v in pkce.items())
        if changed:
            client.update(wanted)
            client["attributes"] = {**attributes, **pkce}
            kc.call("PUT", kc.r(f"/clients/{client['id']}"), client)
            report("updated", "client", client_id)
        else:
            report("exists", "client", client_id)

    attached = set()
    for kind in ("default", "optional"):
        for s in kc.call("GET", kc.r(f"/clients/{client['id']}/{kind}-client-scopes")):
            attached.add(s["name"])
    for name in SCOPES:
        if name in attached:
            report("attached", "client scope", name)
        else:
            kc.call("PUT", kc.r(
                f"/clients/{client['id']}/optional-client-scopes/{scopes[name]['id']}"))
            report("attached", "client scope", f"{name} (new)")

    print(f"""
Done. Assign the 'admin' and 'create_collection' realm roles to users as needed.

Helm values for the STIG Manager chart:

keycloak:
  url: {kc.url}
  realm: {kc.realm}
  clientId: {client_id}
""")


def delete(kc, client_id, assume_yes):
    print(f"Removing STIG Manager settings from realm '{kc.realm}' at {kc.url}")

    if kc.call("GET", kc.r("")) is None:
        print(f"  Realm '{kc.realm}' does not exist. Nothing to do.")
        return

    # Work out what is ours before touching anything.
    client = kc.get_client(client_id)
    own_client = client is not None and client.get("description") == MARKER
    scopes = kc.get_scopes()
    own_scopes = [scopes[n] for n in SCOPES if scopes.get(n, {}).get("description") == MARKER]
    roles = {n: kc.get_role(n) for n in ROLES}
    own_roles = [n for n, role in roles.items() if role and role.get("description") == MARKER]

    if own_client:
        report("delete", "client", client_id)
    elif client:
        report("keep", "client", f"{client_id} (not created by this script)")
    for name in SCOPES:
        if name in scopes:
            ours = scopes[name].get("description") == MARKER
            report("delete" if ours else "keep", "client scope",
                   name if ours else f"{name} (not created by this script)")
    for name in ROLES:
        if roles[name]:
            ours = name in own_roles
            report("delete" if ours else "keep", "role",
                   name if ours else f"{name} (not created by this script)")
    report("keep", "realm", f"{kc.realm} (never deleted)")

    if not (own_client or own_scopes or own_roles):
        print("\nNothing to delete.")
        return
    if not assume_yes and input("\nDelete the items above? [y/N] ").strip().lower() != "y":
        print("Aborted. Nothing was deleted.")
        return

    if own_client:
        kc.call("DELETE", kc.r(f"/clients/{client['id']}"))
    for scope in own_scopes:
        if client and not own_client:
            # Detach from a client we are keeping.
            for kind in ("default", "optional"):
                try:
                    kc.call("DELETE", kc.r(
                        f"/clients/{client['id']}/{kind}-client-scopes/{scope['id']}"))
                except urllib.error.HTTPError as e:
                    if e.code != 404:
                        raise
        kc.call("DELETE", kc.r(f"/client-scopes/{scope['id']}"))
    for name in own_roles:
        kc.call("DELETE", kc.r(f"/roles/{urllib.parse.quote(name, safe='')}"))

    print(f"\nDeleted {int(own_client)} client, {len(own_scopes)} client scopes, "
          f"{len(own_roles)} roles.")


def main():
    p = argparse.ArgumentParser(
        description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    p.add_argument("--url", required=True,
                   help="Keycloak base URL, e.g. https://keycloak.example.com")
    p.add_argument("--realm", default="stigman", help="realm to configure (default: stigman)")
    p.add_argument("--client-id", default="stig-manager",
                   help="OIDC client ID (default: stig-manager)")
    p.add_argument("--app-url",
                   help="URL users reach STIG Manager at, e.g. https://stigman.example.com "
                        "(required for setup)")
    p.add_argument("--admin-user", default="admin",
                   help="Keycloak admin username in the master realm (default: admin)")
    p.add_argument("--delete", action="store_true",
                   help="remove what this script created instead of creating it")
    p.add_argument("--yes", action="store_true", help="with --delete, do not ask to confirm")
    args = p.parse_args()

    if not args.delete and not args.app_url:
        p.error("--app-url is required for setup")

    password = os.environ.get("KEYCLOAK_ADMIN_PASSWORD") or getpass.getpass(
        f"Password for Keycloak admin '{args.admin_user}': ")
    kc = Keycloak(args.url, args.realm, args.admin_user, password)

    try:
        if args.delete:
            delete(kc, args.client_id, args.yes)
        else:
            setup(kc, args.client_id, args.app_url)
    except urllib.error.HTTPError as e:
        sys.exit(f"Keycloak returned {e.code} for {e.url}\n{e.read().decode(errors='replace')}")
    except urllib.error.URLError as e:
        sys.exit(f"Could not reach Keycloak at {args.url}: {e.reason}")


if __name__ == "__main__":
    main()
