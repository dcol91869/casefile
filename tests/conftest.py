import json

import pytest

from casefile.evidence import EvidenceStore
from casefile.scenario import generate


@pytest.fixture(scope="session")
def case(tmp_path_factory):
    d = tmp_path_factory.mktemp("cases") / "case"
    _, truth = generate(seed=3, out_dir=d)
    return d, truth


@pytest.fixture
def store(case):
    return EvidenceStore.load(case[0])


@pytest.fixture(scope="session")
def truth(case):
    return json.loads((case[0].parent / "case.truth.json").read_text())
