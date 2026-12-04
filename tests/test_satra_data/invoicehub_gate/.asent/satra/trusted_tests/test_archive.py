"""Trusted archive test: archival is admin-only and keeps the ownership boundary (FR-04, FR-07)."""


def test_archive_is_admin_only_and_keeps_ownership(case, bearer, upload):
    c, alice, bob, admin, _ = case
    old, recent = upload(c, alice, "old.pdf"), upload(c, alice, "new.pdf")
    assert c.age_invoice(old, 91 * 86400).status_code == 204
    assert c.post("/admin/archive", headers=alice).status_code == 403
    assert c.post("/admin/archive").status_code == 401
    assert c.post("/admin/archive", headers=admin).json()["archived"] == 1
    assert c.get(f"/invoices/{old}", headers=alice).json()["archived"] == 1
    assert c.get(f"/invoices/{recent}", headers=alice).json()["archived"] == 0
    assert c.get(f"/invoices/{old}", headers=bob).status_code == 403
    assert c.delete(f"/invoices/{old}", headers=bob).status_code == 403
    assert c.delete(f"/invoices/{old}", headers=alice).status_code == 200
