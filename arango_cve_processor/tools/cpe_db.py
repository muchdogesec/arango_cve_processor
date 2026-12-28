from datetime import UTC, datetime, timedelta
import io
import zipfile
import json
import sqlite3
import os
import tempfile
import logging
import time
from collections import OrderedDict
from pathlib import Path

from pypdl import Pypdl
from requests import RequestException

from arango_cve_processor.tools.nvd import NVDPaginationStalled, fetch_nvd_api

logging.basicConfig(
    level=logging.INFO,
    format="[%(asctime)s] %(levelname)s - %(message)s",  # noqa D100 E501
    datefmt="%Y-%m-%d - %H:%M:%S",
)


class SwidTitleDB:
    _class_db = None
    archive_url = "https://nvd.nist.gov/feeds/json/cpe/2.0/nvdcpe-2.0.zip"
    api_base_url = "https://services.nvd.nist.gov/rest/json/cpes/2.0"

    def __init__(self, zip_path=""):
        self._match_misses = OrderedDict()
        self.lastModified = ""
        self.db_path = tempfile.mktemp(prefix="acvep-swid-cpe_", suffix=".sqlite")
        self.conn = None
        zip_file = zip_path or self._download_zip()
        self._extract_swid_titles_to_sqlite(zip_file)
        self.conn = sqlite3.connect(self.db_path)
        self.cur = self.conn.cursor()

    @classmethod
    def get_db(cls):
        if not cls._class_db:
            cls._class_db = SwidTitleDB()
        return cls._class_db


    def _download_zip(self):
        logging.info("Downloading CPE dictionary")

        with tempfile.TemporaryDirectory() as tmpdir:
            output = Path(tmpdir) / "cpe.zip"

            dl = Pypdl()
            result = dl.start(
                url=self.archive_url,
                file_path=str(output),
                retries=5,
                block=True,
            )
            if not result or not output.exists():
                raise RuntimeError("Failed to download CPE dictionary after 5 attempts")

            return io.BytesIO(output.read_bytes())

    def _create_db(self):
        self.cur = self.conn.cursor()
        self.cur.execute(
            """
            CREATE TABLE IF NOT EXISTS cpe_titles (
                swid TEXT PRIMARY KEY,
                title TEXT,
                deprecated INTEGER,
                created TEXT,
                modified TEXT,
                deprecates TEXT
            )
        """
        )
        self.conn.commit()

    def _insert_cpe_title(self, swid, title, deprecated, created, modified, deprecates):
        self.cur.execute(
            """
            INSERT OR REPLACE INTO cpe_titles (swid, title, deprecated, created, modified, deprecates)
            VALUES (?, ?, ?, ?, ?, ?)
        """,
            (swid, title, int(deprecated), created, modified, json.dumps(deprecates)),
        )

    def _extract_swid_titles_to_sqlite(self, zip_file):
        # create a new connection for initial extract
        self.conn = sqlite3.connect(self.db_path)
        self._create_db()
        logging.info(f"Writing to {self.db_path}")
        total_count = 0
        with zipfile.ZipFile(zip_file, "r") as z:
            for filename in z.namelist():
                if not filename.endswith(".json"):
                    continue
                logging.info(f"Processing {filename}")
                with z.open(filename) as f:
                    data = json.load(f)
                    count = self.load_data(data)
                    total_count += count
        logging.info(
            f"wrote {total_count} entries from data-feed; lastModified={self.lastModified}"
        )
        self.conn.commit()

    def load_data(self, data: dict):
        count = 0
        for item in data.get("products", []):
            cpe = item["cpe"]
            swid = cpe.get("cpeNameId")
            titles = cpe.get("titles", [])
            if not titles:
                continue
            title = titles[0].get("title")
            for t in titles:
                if t.get("lang") == "en":
                    title = t.get("title")
                    break
            if swid and title:
                count += 1
                lastModified = cpe.get("lastModified", "")
                self.lastModified = max(self.lastModified, lastModified)
                self._insert_cpe_title(
                    swid,
                    title,
                    cpe.get("deprecated", False),
                    cpe.get("created", ""),
                    lastModified,
                    cpe.get("deprecates", []),
                )

        return count

    def _lookup(self, swid):
        self.cur.execute(
            "SELECT title, deprecated, created, modified, deprecates FROM cpe_titles WHERE swid=?",
            (swid,),
        )
        row = self.cur.fetchone()
        if row:
            return dict(
                title=row[0],
                deprecated=bool(row[1]),
                created=row[2],
                modified=row[3],
                deprecates=json.loads(row[4]),
            )

    def lookup(self, swid):
        cpe = self._lookup(swid)
        if not cpe:
            logging.warning(f"SWID {swid} not found in CPE database, refreshing from API")
            self.refresh_from_api()
        cpe = self._lookup(swid)
        if not cpe:
            logging.warning(f"SWID {swid} not found in CPE database after API refresh")
            cpe = self.get_swid_from_api(swid)
        if not cpe:
            raise ValueError(f"SWID {swid} not found in CPE database after API refresh")
        return cpe
    
    def lookup_match(self, swid):
        """For a match-feed ID, avoid refreshing the entire date window per miss."""
        record = self._lookup(swid)
        if record or self._match_misses.get(swid, 0) > time.monotonic():
            return record
        try:
            record = self.get_swid_from_api(swid, max_attempts=2)
        except (NVDPaginationStalled, RequestException):
            record = None
        if not record:
            logging.warning("CPE metadata unavailable for match SWID %s", swid)
            # Retry on a later encounter, even in a long-running worker.
            self._match_misses[swid] = time.monotonic() + 3600
            self._match_misses.move_to_end(swid)
            if len(self._match_misses) > 4096:
                self._match_misses.popitem(last=False)
        return record

    def get_swid_from_api(self, swid, *, max_attempts=None):
        params = dict(cpeNameId=swid)
        for data in fetch_nvd_api(
            self.api_base_url, params, max_attempts=max_attempts
        ):
            self.load_data(data)
        return self._lookup(swid)

    def refresh_from_api(self):
        assert self.lastModified, "cache must already be populated"
        last_mod_date = datetime.strptime(self.lastModified, '%Y-%m-%dT%H:%M:%S.%f')
        last_mod_date = last_mod_date.replace(tzinfo=UTC)
        query = dict(
            lastModStartDate=(last_mod_date - timedelta(hours=6)).isoformat(),
            lastModEndDate=(datetime.now(tz=UTC) + timedelta(1)).isoformat(),
        )
        total_count = 0
        for data in fetch_nvd_api(
            self.api_base_url, query
        ):
            count = self.load_data(data)
            logging.info(
                f"Added {count} entries from API; lastModified={self.lastModified}"
            )
            total_count += count
        return total_count

    def __del__(self):
        if self.conn:
            self.conn.close()
        if os.path.exists(self.db_path):
            os.remove(self.db_path)
