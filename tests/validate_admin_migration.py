import json
import pathlib
import sqlite3

migration = pathlib.Path("migrations/0003_admin_accounts_permissions.sql").read_text(encoding="utf-8")
db = sqlite3.connect(":memory:")
db.executescript(migration)

expected = {
    "admin_users", "admin_sessions", "admin_permissions",
    "admin_audit_logs", "admin_login_attempts", "admin_login_challenges"
}
actual = {row[0] for row in db.execute("SELECT name FROM sqlite_master WHERE type='table'")}
assert expected.issubset(actual), f"Missing tables: {expected - actual}"

# Guard the critical deployment boundary: preview must never point at production D1.
wrangler = json.loads(pathlib.Path("wrangler.jsonc").read_text(encoding="utf-8"))
production_bindings = wrangler["d1_databases"]
preview_bindings = wrangler["env"]["preview"]["d1_databases"]
production_db = next(binding for binding in production_bindings if binding["binding"] == "DB")
preview_db = next(binding for binding in preview_bindings if binding["binding"] == "DB")
assert production_db["database_name"] == "seven7market-db"
assert preview_db["database_name"] == "seven7market-preview"
assert production_db["database_id"] != preview_db["database_id"], "Preview D1 must be isolated from production D1"
assert wrangler["env"]["preview"]["name"] == "seven7market-preview"

db.execute(
    "INSERT INTO admin_users (username, display_name, password_hash, password_salt, role) VALUES (?, ?, ?, ?, ?)",
    ("owner01", "Store Owner", "hash", "salt", "owner"),
)
owner_id = db.execute("SELECT id FROM admin_users WHERE username='owner01'").fetchone()[0]

try:
    db.execute(
        "INSERT INTO admin_users (username, display_name, password_hash, password_salt, role) VALUES (?, ?, ?, ?, ?)",
        ("owner02", "Another Owner", "hash", "salt", "owner"),
    )
    raise AssertionError("A second owner was accepted")
except sqlite3.IntegrityError:
    pass

db.execute(
    "INSERT INTO admin_users (username, display_name, password_hash, password_salt, role) VALUES (?, ?, ?, ?, ?)",
    ("manager02", "Second Admin", "hash", "salt", "admin_two"),
)
admin_two_id = db.execute("SELECT id FROM admin_users WHERE username='manager02'").fetchone()[0]

for permission in ("orders.read", "orders.manage", "club.read", "club.points.manage", "staff.create", "audit.read"):
    db.execute(
        "INSERT INTO admin_permissions (admin_user_id, permission_key, is_allowed, updated_by_admin_id) VALUES (?, ?, 1, ?)",
        (admin_two_id, permission, owner_id),
    )
assert db.execute("SELECT COUNT(*) FROM admin_permissions WHERE admin_user_id=?", (admin_two_id,)).fetchone()[0] == 6

try:
    db.execute(
        "INSERT INTO admin_users (username, display_name, password_hash, password_salt, role) VALUES (?, ?, ?, ?, ?)",
        ("manager03", "Third Admin", "hash", "salt", "admin_two"),
    )
    raise AssertionError("A third administrator account was accepted")
except sqlite3.IntegrityError:
    pass

db.execute(
    "INSERT INTO admin_audit_logs (actor_admin_id, action_key, details_json) VALUES (?, ?, '{}')",
    (owner_id, "test.created"),
)
for statement in (
    "UPDATE admin_audit_logs SET action_key='tampered' WHERE id=1",
    "DELETE FROM admin_audit_logs WHERE id=1",
    "UPDATE admin_users SET role='admin_two' WHERE id=?",
    "DELETE FROM admin_users WHERE id=?",
):
    try:
        if "admin_users" in statement:
            db.execute(statement, (owner_id,))
        else:
            db.execute(statement)
        raise AssertionError(f"Expected immutable-data guard: {statement}")
    except sqlite3.IntegrityError:
        pass

worker = pathlib.Path("worker.js").read_text(encoding="utf-8")
for permission in ("orders.read", "orders.manage", "club.read", "club.points.manage", "staff.create", "audit.read"):
    assert f'"{permission}"' in worker, f"Missing administrator grant: {permission}"
assert "verifySession(request, env.ADMIN_PASSWORD)" not in worker, "Legacy shared-password route checks remain"
assert "ADMIN_BOOTSTRAP_TOKEN" in worker, "One-time owner bootstrap secret is missing"
assert "ADMIN_PASSWORD_PEPPER" in worker, "Persistent password pepper is missing"
assert "encryptAdminVerifier" in worker and "decryptAdminVerifier" in worker, "Password verifiers are not encrypted at rest"
assert "ADMIN_PASSWORD_ITERATIONS = 600000" in worker, "Admin password derivation policy is missing"
assert "hashAdminPassword" not in worker and "verifyAdminPassword" not in worker, "Admin PBKDF2 must not run in the Worker"
assert "admin_login_challenges" in worker, "One-time login challenge flow is missing"
assert "orders.archive" in worker, "Order archive permission is not separated from order management"
assert "/delivery-fee" in worker, "Order delivery-fee route is missing"
assert "/api/orders/summary" in worker, "Non-financial order summary route is missing"
assert "/items" in worker, "Order item quantity route is missing"
assert "club.reward_handed_over" in worker, "SEVEN CLUB reward handover audit is missing"

print("Administrator migration, preview isolation, and route-policy tests passed.")
