from fastapi import Depends, FastAPI, HTTPException

from auth import current_user
from db import Invoice, session

app = FastAPI()


@app.get("/invoices/{invoice_id}")
def get_invoice(invoice_id: int, user=Depends(current_user)):
    invoice = session.get(Invoice, invoice_id)
    if invoice is None:
        raise HTTPException(404)
    return invoice
