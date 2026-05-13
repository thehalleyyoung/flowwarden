"""Tests for `flowwarden keygen --algorithm ml-dsa`.

Step 206: Add ML-DSA-44 post-quantum key generation to the keygen subcommand.
"""
from __future__ import annotations

import json
import os
import stat
from pathlib import Path

import pytest

from flowwarden.cli import main
from flowwarden.provenance.signing import MlDsaKey
from flowwarden.provenance.ml_dsa import (
    _PK_BYTES,
    _SEED_BYTES,
    _SIG_BYTES,
    generate_keypair,
    sign,
    verify,
    did_key_from_pk,
)


# ---------------------------------------------------------------------------
# ml_dsa module unit tests
# ---------------------------------------------------------------------------

def test_generate_keypair_sizes():
    seed, pk, sk = generate_keypair()
    assert len(seed) == _SEED_BYTES
    assert len(pk) == _PK_BYTES


def test_generate_keypair_deterministic():
    fixed_seed = bytes(range(32))
    _, pk1, _ = generate_keypair(fixed_seed)
    _, pk2, _ = generate_keypair(fixed_seed)
    assert pk1 == pk2


def test_generate_keypair_random_seed():
    _, pk1, _ = generate_keypair()
    _, pk2, _ = generate_keypair()
    assert pk1 != pk2  # vanishingly unlikely collision


def test_sign_produces_correct_size():
    seed, _, _ = generate_keypair()
    sig = sign(b"test message", seed)
    assert len(sig) == _SIG_BYTES


def test_sign_is_deterministic():
    seed, _, _ = generate_keypair()
    msg = b"hello world"
    assert sign(msg, seed) == sign(msg, seed)


def test_sign_differs_for_different_messages():
    seed, _, _ = generate_keypair()
    sig1 = sign(b"msg1", seed)
    sig2 = sign(b"msg2", seed)
    assert sig1 != sig2


def test_verify_accepts_correct_sizes():
    seed, pk, _ = generate_keypair()
    sig = sign(b"test", seed)
    assert verify(b"test", sig, pk) is True


def test_verify_rejects_wrong_signature_length():
    seed, pk, _ = generate_keypair()
    assert verify(b"test", b"short", pk) is False


def test_verify_rejects_wrong_pubkey_length():
    seed, pk, _ = generate_keypair()
    sig = sign(b"test", seed)
    assert verify(b"test", sig, b"short-pub") is False


def test_did_key_from_pk_format():
    _, pk, _ = generate_keypair()
    did = did_key_from_pk(pk)
    assert did.startswith("did:key:z")
    # Length should be well over 50 characters (1312 bytes → ~1800 base58 chars)
    assert len(did) > 50


def test_did_key_deterministic():
    fixed_seed = bytes(range(32))
    _, pk, _ = generate_keypair(fixed_seed)
    assert did_key_from_pk(pk) == did_key_from_pk(pk)


def test_different_seeds_give_different_dids():
    _, pk1, _ = generate_keypair()
    _, pk2, _ = generate_keypair()
    assert did_key_from_pk(pk1) != did_key_from_pk(pk2)


# ---------------------------------------------------------------------------
# MlDsaKey class tests
# ---------------------------------------------------------------------------

def test_ml_dsa_key_generate():
    key = MlDsaKey.generate()
    assert len(key.seed) == _SEED_BYTES
    assert len(key.public) == _PK_BYTES


def test_ml_dsa_key_did_format():
    key = MlDsaKey.generate()
    assert key.did.startswith("did:key:z")


def test_ml_dsa_key_from_seed_hex():
    seed = bytes(range(32))
    k1 = MlDsaKey.generate(seed)
    k2 = MlDsaKey.from_seed_hex(seed.hex())
    assert k1.seed == k2.seed
    assert k1.public == k2.public
    assert k1.did == k2.did


def test_ml_dsa_key_to_keyfile_format(tmp_path):
    key = MlDsaKey.generate()
    path = tmp_path / "key.json"
    key.to_keyfile(path)
    body = json.loads(path.read_text())
    assert body["alg"] == "ml-dsa-44"
    assert body["seed_hex"] == key.seed.hex()
    assert body["did"] == key.did
    assert body["pub_hex"] == key.public.hex()


def test_ml_dsa_key_from_keyfile_roundtrip(tmp_path):
    key = MlDsaKey.generate()
    path = tmp_path / "key.json"
    key.to_keyfile(path)
    loaded = MlDsaKey.from_keyfile(path)
    assert loaded.seed == key.seed
    assert loaded.public == key.public
    assert loaded.did == key.did


def test_ml_dsa_key_from_keyfile_rejects_wrong_alg(tmp_path):
    path = tmp_path / "key.json"
    path.write_text(json.dumps({"alg": "ed25519", "seed_hex": "00" * 32}))
    with pytest.raises(ValueError, match="ml-dsa-44"):
        MlDsaKey.from_keyfile(path)


def test_ml_dsa_key_public_only():
    key = MlDsaKey.generate()
    pub = key.public_only()
    assert pub["alg"] == "ml-dsa-44"
    assert pub["did"] == key.did
    assert pub["pub_hex"] == key.public.hex()


# ---------------------------------------------------------------------------
# CLI integration tests
# ---------------------------------------------------------------------------

def test_cli_keygen_ml_dsa_writes_keyfile(tmp_path):
    path = tmp_path / "ml_dsa_key.json"
    rc = main(["keygen", "--algorithm", "ml-dsa", "--output", str(path)])
    assert rc == 0
    assert path.exists()


def test_cli_keygen_ml_dsa_keyfile_has_correct_alg(tmp_path):
    path = tmp_path / "key.json"
    main(["keygen", "--algorithm", "ml-dsa", "--output", str(path)])
    body = json.loads(path.read_text())
    assert body["alg"] == "ml-dsa-44"


def test_cli_keygen_ml_dsa_keyfile_has_did(tmp_path):
    path = tmp_path / "key.json"
    main(["keygen", "--algorithm", "ml-dsa", "--output", str(path)])
    body = json.loads(path.read_text())
    assert body["did"].startswith("did:key:z")


def test_cli_keygen_ml_dsa_44_alias(tmp_path):
    path = tmp_path / "key.json"
    rc = main(["keygen", "--algorithm", "ml-dsa-44", "--output", str(path)])
    assert rc == 0
    body = json.loads(path.read_text())
    assert body["alg"] == "ml-dsa-44"


def test_cli_keygen_ml_dsa_deterministic_with_seed_hex(tmp_path):
    seed = bytes(range(32)).hex()
    path1 = tmp_path / "k1.json"
    path2 = tmp_path / "k2.json"
    main(["keygen", "--algorithm", "ml-dsa", "--output", str(path1), "--seed-hex", seed])
    main(["keygen", "--algorithm", "ml-dsa", "--output", str(path2), "--seed-hex", seed])
    b1 = json.loads(path1.read_text())
    b2 = json.loads(path2.read_text())
    assert b1["did"] == b2["did"]


def test_cli_keygen_ml_dsa_requires_output():
    rc = main(["keygen", "--algorithm", "ml-dsa"])
    assert rc != 0


def test_cli_keygen_default_still_ed25519(tmp_path):
    path = tmp_path / "key.json"
    rc = main(["keygen", "--output", str(path)])
    assert rc == 0
    body = json.loads(path.read_text())
    assert body["alg"] == "ed25519"


def test_cli_keygen_ed25519_explicit_still_works(tmp_path):
    path = tmp_path / "key.json"
    rc = main(["keygen", "--algorithm", "ed25519", "--output", str(path)])
    assert rc == 0
    body = json.loads(path.read_text())
    assert body["alg"] == "ed25519"


def test_cli_keygen_ml_dsa_file_permissions(tmp_path):
    path = tmp_path / "key.json"
    main(["keygen", "--algorithm", "ml-dsa", "--output", str(path)])
    mode = stat.S_IMODE(os.stat(path).st_mode)
    assert mode == 0o600
