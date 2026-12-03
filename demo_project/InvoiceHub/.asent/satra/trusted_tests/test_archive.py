"""Trusted archive boundary and ownership checks through the isolated service protocol."""
from pathlib import Path


def test_archive_boundary_and_ownership(case):
    c,alice,bob,admin,_=case
    pdf=(Path(__file__).resolve().parents[1]/'fixtures/invoice.pdf').read_bytes()
    old=c.post('/invoices',headers=alice,files={'file':('old.pdf',pdf)}).json()['id']
    recent=c.post('/invoices',headers=alice,files={'file':('new.pdf',pdf)}).json()['id']
    assert c.age_invoice(old,91*86400).status_code==204
    assert c.post('/admin/archive',headers=alice).status_code==403
    assert c.post('/admin/archive').status_code==401
    assert c.post('/admin/archive',headers=admin).json()['archived']==1
    assert c.get(f'/invoices/{old}',headers=alice).json()['archived']==1
    assert c.get(f'/invoices/{recent}',headers=alice).json()['archived']==0
    assert c.get(f'/invoices/{old}',headers=bob).status_code==403
    assert c.post('/admin/archive',headers=admin).json()['archived']==0
    assert c.delete(f'/invoices/{old}',headers=alice).status_code==200
