"""``accepts=`` enforcement fixture (FW0011).

The ``internal_metric`` tool declares that it only accepts ``internal``
labelled values. A caller passes in an ``external`` labelled value,
which exceeds the declared bound — the analyser must flag this with
FW0011 even when no policy rule matches.
"""
from flowwarden import tool, Label

EXTERNAL = Label("external")


@tool(returns=EXTERNAL)
def fetch_user_input(req_id: str) -> str:
    return f"raw user input for {req_id}"


@tool(accepts={"value": "internal"})
def internal_metric(value: str) -> None:
    return None


def push_external_into_internal(req_id: str) -> None:
    raw = fetch_user_input(req_id)
    internal_metric(value=raw)
