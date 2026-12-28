"""Exercise delayed NVD dictionary entries without network or ArangoDB."""
import json
from unittest.mock import MagicMock, patch
import zipfile

import pytest
import requests

from arango_cve_processor.managers.base_manager import STIXRelationManager
from arango_cve_processor.tools import cpe
from arango_cve_processor.tools.cpe_db import SwidTitleDB
from arango_cve_processor.tools.utils import stix2python


PENDING = {
    "cpeName": "cpe:2.3:a:monocms:monocms:2.1:-:*:*:*:*:*:*",
    "cpeNameId": "B3AA3CF5-061E-4DB1-9809-073BD9A6900C",
}
KNOWN = {
    "cpeName": "cpe:2.3:a:monocms:monocms:2.0:-:*:*:*:*:*:*",
    "cpeNameId": "35AA69BC-792A-4056-873F-157682DDE10E",
}


def product(match):
    return {"cpe": {
        **match,
        "titles": [{"lang": "en", "title": "Dictionary title"}],
        "created": "2026-12-24T18:00:00.000",
        "lastModified": "2026-12-24T18:01:00.000",
    }}


@pytest.fixture
def db(tmp_path, monkeypatch):
    archive = tmp_path / "dictionary.zip"
    with zipfile.ZipFile(archive, "w") as z:
        z.writestr("chunk.json", json.dumps({"products": [product(KNOWN)]}))
    cache = SwidTitleDB(archive)
    monkeypatch.setattr(SwidTitleDB, "_class_db", cache)
    return cache


def criterion(status="Active"):
    return {
        "matchCriteriaId": "5FE9E741-9FA1-408C-88FC-572D6E9ABC9D",
        "criteria": "cpe:2.3:a:monocms:monocms:*:*:*:*:*:*:*:*",
        "created": "2026-12-24T18:00:00.000",
        "lastModified": "2026-12-24T18:01:00.000",
        "status": status,
        "matches": [PENDING, KNOWN],
    }


@pytest.mark.parametrize("total", [0, 1])
def test_empty_dictionary_page_retains_siblings_and_identity(db, total):
    with patch("requests.Session.get") as get, patch.object(db, "refresh_from_api") as refresh:
        get.return_value.status_code = 200
        get.return_value.json.return_value = {
            "totalResults": total, "resultsPerPage": 0, "products": [],
        }
        for _ in range(2):
            group, pending, known = cpe.parse_objects_for_criteria(criterion())
            assert group["object_refs"] == [pending.id, known.id]
            assert pending.name == pending.cpe == PENDING["cpeName"]
            assert pending.swid == PENDING["cpeNameId"]
            assert pending.x_nvd_match_only is True
            assert pending.x_cpe_struct["product"] == "monocms"
            assert not {"x_created", "x_modified", "x_revoked"}.intersection(pending)
            assert known.name == "Dictionary title"
            assert cpe.parse_deprecations([pending, known]) == []
        get.assert_called_once()
        refresh.assert_not_called()
        db.load_data({"products": [product(PENDING)]})
        _, enriched, _ = cpe.parse_objects_for_criteria(criterion())
        assert enriched.id == pending.id
        assert enriched.name == "Dictionary title"
        assert "x_nvd_match_only" not in enriched


def test_timeout_is_bounded_and_does_not_drop_active_match(db):
    with patch("requests.Session.get", side_effect=requests.Timeout) as get, patch("time.sleep"):
        group, pending = cpe.parse_objects_for_criteria({**criterion(), "matches": [PENDING]})
        assert get.call_count == 2
        assert group["object_refs"] == [pending.id]
        assert pending.x_nvd_match_only


def test_inactive_match_and_strict_software_do_not_use_provisional_data(db):
    with patch.object(db, "get_swid_from_api", return_value=None), patch.object(db, "refresh_from_api"):
        group, known = cpe.parse_objects_for_criteria(criterion("Inactive"))
        assert group["revoked"] and group["object_refs"] == [known.id]
        with pytest.raises(ValueError, match="not found"):
            cpe.parse_software(PENDING["cpeName"], PENDING["cpeNameId"])


def test_pending_note_only_on_provisional_software(db):
    processor = MagicMock()
    processor.insert_several_objects_chunked.return_value = ([], {})
    manager = STIXRelationManager(processor)
    with patch.object(db, "get_swid_from_api", return_value=None):
        vertices = stix2python(cpe.parse_objects_for_criteria(criterion()))
    manager.upload_vertex_data(vertices)
    assert [v["_arango_cve_processor_note"] for v in vertices] == [
        manager.relationship_note, "cpematch-pending", manager.relationship_note,
    ]
