"""Snapshot test: pin the canonical SHA-256 digest for every bundled starter
policy (100_STEPS §56).

WHY THIS TEST EXISTS
--------------------
``policy_content_uri`` produces a *content-stable* digest over the canonical
IR (not the raw source bytes). Identical *semantics* → identical digest even
if comments, whitespace, or line endings differ. A policy change that alters
behaviour — adding or removing a rule, flipping forbid→allow, changing a
threshold — MUST change the digest, and this test catches the regression.

UPDATING SNAPSHOTS
------------------
If you intentionally change a starter policy's semantics, regenerate the
table with::

    python - <<'EOF'
    from flowwarden import policy_content_uri_from_path
    from pathlib import Path
    for p in sorted(Path("flowwarden/policies").glob("**/*.fw")):
        sha = policy_content_uri_from_path(str(p)).split("sha256:")[1]
        print(f'    "{p.name}": "{sha}",')
    EOF

Then paste the output into _SNAPSHOTS below and update the docstring date.

Last generated: 2026-05-11
"""
from __future__ import annotations

from pathlib import Path

import pytest

from flowwarden import policy_content_uri_from_path


_SNAPSHOTS: dict[str, str] = {
    "EU_AI_ACT_high_risk.fw": "e7d03222241a1112a7fa70fa5952d78482589c5fa18a61f6a0994e8a957656b8",
    "EU_AI_ACT_transparency.fw": "34ce0a3b32b3805d24131fbc3eb93ed2d96de87f7c10a6d69756c78ac69148ea",
    "GDPR_article17_erasure.fw": "caddc4931ec5dba6934a5d94a244006b304fced0a81438b6a4b70050a616ea87",
    "GDPR_article6_lawful_basis.fw": "ed3ab1ead90f616b73e1685ce95a1b6fccdc79ca5a041ef01ad2e3c4fb5cbe5f",
    "HIPAA_minimum_necessary.fw": "5b03efa5c690620c487fdd6ac8eefa840265dd70b9296aa0c28bcfd10cfbfc8a",
    "HIPAA_technical_safeguards.fw": "a7868e8158577639adf25c43cd65930c98f5f52f9e00704dc14407bff3e3fe26",
    "NIST_AI_RMF_govern_map.fw": "457f82feb2a7a65388a41fa078826e943f3e9146b0a4130d512ccc6ce9d04e74",
    "NIST_AI_RMF_measure_manage.fw": "8b05fa3e799d77984d3379fa4ec08e0e48e2c111c7317da62b73677d660cbf2c",
    "LLM01_prompt_injection.fw": "4d2fad3ba9dc9c2e9de0d37d4f7cfe5db3939c53bf17f1d9a5497ce77229b4fb",
    "LLM02_sensitive_information_disclosure.fw": "65fd87aa366cc5c16fe3b1547a0e8a3761fa4811b29c8420d4e1e1936dd8b603",
    "LLM03_supply_chain.fw": "5ee3671519813f1a40514dd3e6af7d78e453865c79807fc997862d6343de4c49",
    "LLM04_data_and_model_poisoning.fw": "ca4ac6e16e6517cf16bc5ad176dcff11314e67ffa4e07c19809475413fcd93d3",
    "LLM05_improper_output_handling.fw": "0306596baf0eefe87905e22b035254ad83dd7fcdd100f0017f9303177e8ccfab",
    "LLM06_excessive_agency.fw": "04d417b7fba8e1f7e79fdff156104a74f89a64ae6e28706ef580d298ec838f54",
    "LLM07_system_prompt_leakage.fw": "5efd4e775bc36b019ef2187f70ffcf592b2cf6517c7f1ef09f6a34a9134fe13a",
    "LLM08_vector_and_embedding_weaknesses.fw": "8d766d45595a7ce8ff5edbb55ec1a8c4582cd3aa9c8439aba466fcc754e015e4",
    "LLM09_misinformation.fw": "0d228bb4d92c2723e8f5493467dca67150e2b1bf0a247056ed8a320ae79c79c5",
    "LLM10_unbounded_consumption.fw": "02d534c39abdb17bafd7ae4636b281cddfc6e66bc902e7c73354747e0ab9a984",
    "PCI_DSS_3_2_1_requirement_3.fw": "a1b0f65fc88cb87ed224ea93efca8fc4e683f632a1b8a04bd431f801018291f3",
    "PCI_DSS_3_2_1_requirement_4.fw": "ebe7def18c3d194f1a52226eead14b0de0570b444f105cccce8a640dabc4a72d",
    "starter.fw": "ecc0cdbbe99370edeeb03da4b7b1b0ba185309293854c9ca1204a478817e2eb5",
    "prohibited_manipulation.fw": "7b9a18af1c365234cdacf42c8094674d8e0df2b8952a441d9c6057a6712bea27",
    "cross_border_transfer.fw": "ecba4cce9af4ab9d9f97ef09a634c0a84b8ec9677e23659ebe270326621b7662",
    "data_minimisation.fw": "ef4a261504dde27777c4a627163779ced7e9abdd8e5f32c9f795b088cec90459",
    "purpose_limitation.fw": "ddd323c117aad1c489b5c308e1d003694991faa49f0ff2e80e24a258a30ae5da",
    "storage_limitation.fw": "95cffffb47f6557b1bcc7c8f535b5000c740468c421783f3ce13ad92c85d0973",
    "audit_controls.fw": "4e27a11f34a80589906a3405bc344a80a2e2e6b507eafa46d30fec2ecf4e8d72",
    "phi_disclosure.fw": "8712a7be89a7f2d32d2dd3c8c06411d6a01fae0cc45743b10a901d30a68258cf",
    "ISO27001_a12_operations_security.fw": "87151803cbde8da6e3ca46fd759a6ce554ad295055eaeaf7b27a4a00e5a806be",
    "ISO27001_a9_access_control.fw": "f7ae1eef43571e23fa229da8d8961737e923d2b0cdcc4ed0d230b49e645da08e",
    "SOC2_cc6_logical_access.fw": "2e59938e9bc7a654de0d9412cb00036f2056dfede370992dd136870634f93346",
    "SOC2_cc7_system_monitoring.fw": "1e7cc8212e49c3044cc0cdfd7b6c84346d069b353c205dacac25818a8c667d4c",
}

_POLICIES_ROOT = Path(__file__).parent.parent / "flowwarden" / "policies"


@pytest.mark.parametrize("name,expected_sha", sorted(_SNAPSHOTS.items()))
def test_starter_policy_sha_is_stable(name: str, expected_sha: str) -> None:
    """The canonical digest of each bundled policy must not change silently."""
    candidates = list(_POLICIES_ROOT.glob(f"**/{name}"))
    assert candidates, f"Starter policy {name!r} not found under {_POLICIES_ROOT}"
    path = candidates[0]
    uri = policy_content_uri_from_path(str(path))
    actual_sha = uri.split("sha256:")[1]
    assert actual_sha == expected_sha, (
        f"{name}: digest changed!\n"
        f"  expected: {expected_sha}\n"
        f"  actual:   {actual_sha}\n"
        "Update _SNAPSHOTS in this file if the change was intentional."
    )


def test_every_bundled_policy_has_a_snapshot() -> None:
    """Alert when a new starter policy ships without a corresponding snapshot."""
    all_fw = {p.name for p in _POLICIES_ROOT.glob("**/*.fw")}
    missing = all_fw - set(_SNAPSHOTS)
    assert not missing, (
        "New starter policies lack SHA snapshots:\n"
        + "\n".join(f"  {n}" for n in sorted(missing))
        + "\nRun the regen snippet in the module docstring and add them."
    )
