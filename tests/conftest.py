import pytest

from hermes_aauth import client


@pytest.fixture(autouse=True)
def no_real_node_install(monkeypatch):
    """Tests run in Hermes' venv, where ``pm`` imports: never let one install Node for real."""
    def refuse(explicit):
        raise client.AAuthError("no Hermes in tests")
    monkeypatch.setattr(client, "_install_hermes_npx", refuse)
