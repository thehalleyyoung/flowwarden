
import pytest

@pytest.mark.online
def test_needs_network():
    # If this runs, we should see PASSED; if skipped, SKIPPED.
    assert True
