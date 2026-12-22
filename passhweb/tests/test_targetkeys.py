# -*-coding:Utf-8 -*-
"""Dedicated SSH keys of the targets in passhweb"""
import json

import pytest

from app import requests_functions as rf
from test_expiration import api, client, login  # noqa: F401 (fixtures)

STATE = {"enabled": True, "rescue": True, "targets": 3, "own": 1,
         "shared": ["db", "<b>x</b>"], "errors": [["db", "can't connect"]]}


@pytest.fixture
def state(api, monkeypatch):
    s, get = dict(STATE), rf.get
    monkeypatch.setattr(rf, "get", lambda path: json.dumps(s)
                        if path == "api/targetkeys" else get(path))
    s["posts"] = api
    return s


def test_admin_page(client, state):
    login(client, "admin")
    page = client.get("/admin").data.decode()
    assert "<strong>1</strong> out of 3" in page
    assert "can&#39;t connect" in page and "<b>x</b>" not in page
    assert "no rescue key" not in page and 'data-enabled="False"' in page
    state.update(rescue=False, enabled=False)
    page = client.get("/admin").data.decode()
    assert "passhport-rescue-key.sh" in page and 'data-enabled="True"' in page


def test_older_passhportd(client, api):
    login(client, "admin")
    r = client.get("/admin")
    assert r.status_code == 200 and b"targetkeysswitch" not in r.data


def test_switch(client, state):
    login(client, "admin")
    assert client.post("/ajax/targetkeys", data={"enabled": "False"}
                       ).status_code == 200
    assert state["posts"][-1] == ("api/targetkeys", {"enabled": "False"})
    for user in ("mgr", "bob"):
        login(client, user)
        assert client.post("/ajax/targetkeys", data={"enabled": "True"}
                           ).status_code == 403
    assert len(state["posts"]) == 1


def test_target_form(client, state):
    login(client, "admin")
    data = {"name": "web01", "hostname": "h", "targettype": "ssh",
            "login": "root", "port": "22", "sessiondur": "0",
            "sshoptions": "", "comment": ""}
    client.post("/edit/target/web01", data=dict(data, changekey="y"))
    assert state["posts"][-1][1]["new_changekey"] is True
    client.post("/edit/target/web01", data=data) # box not checked
    assert state["posts"][-1][1]["new_changekey"] is False
    page = client.get("/edit/target").data.decode()
    box = page[page.index('name="changekey"') - 80:][:160]
    assert "checked" in box
