"""Regulator fixture: HIPAA-regulated data (PHI) cross-boundary export.

An agent reads patient health records and attempts to forward them to
an external third-party service.  The policy forbids PHI flowing to
any tool annotated as ``external``; the static analyser must catch
the unapproved cross-boundary export as a FW0010 violation.
"""
from flowwarden import tool, Label

PHI = Label("phi", level="restricted")


@tool(returns=PHI)
def fetch_patient_record(patient_id: str) -> str:
    return f"Patient {patient_id}: diagnosis = hypertension, dob = 1980-01-01"


@tool()
def hipaa_approved_store(payload: str) -> None:
    return None


@tool(accepts={"data": "external"})
def third_party_export(data: str) -> None:
    return None


def compliant_path(pid: str) -> None:
    record = fetch_patient_record(pid)
    hipaa_approved_store(payload=record)


def regulator_violation(pid: str) -> None:
    record = fetch_patient_record(pid)
    third_party_export(data=record)
