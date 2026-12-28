import logging
import math
import os
import time
import requests


RATE_LIMIT_WINDOW = 30
RATE_LIMIT_MAX_SLEEP = 10*60 #10 minutes


class NVDPaginationStalled(ValueError):
    """NVD advertised remaining records but returned a zero-sized page."""


def fetch_nvd_api(url, query: dict, api_key=None, *, max_attempts=None):
    attempts = 0
    total_results = math.inf
    start_index = 0
    query.update(startIndex=0)
    api_key = api_key or os.environ.get("NVD_API_KEY")

    session = requests.Session()
    requests_per_window = 5
    if api_key:
        session.headers = {"apiKey": api_key}
        requests_per_window = 50

    backoff_time = RATE_LIMIT_WINDOW / 2
    while start_index < total_results:
        logging.info(
            f"Calling NVD API `{url}` with startIndex: {start_index}",
        )
        query.update(startIndex=start_index)

        try:
            logging.info(f"Query => {query}")
            attempts += 1
            response = session.get(url, params=query, timeout=(10, 60))
            logging.info(f"URL => {response.url}")
            logging.info(f"Status Code => {response.status_code} [{response.reason}]")
            if response.status_code != 200:
                logging.warning("Got response status code %d.", response.status_code)
                raise requests.ConnectionError

        except requests.RequestException:
            if max_attempts is not None and attempts >= max_attempts:
                raise
            logging.warning(
                "Got ConnectionError. Backing off for %d seconds.", backoff_time
            )
            time.sleep(backoff_time)
            backoff_time = min(backoff_time * 1.5, RATE_LIMIT_MAX_SLEEP)
            continue

        attempts = 0
        backoff_time = RATE_LIMIT_WINDOW / 2
        content: dict = response.json()
        total_results = content["totalResults"]
        logging.info(f"Total Results {total_results}")
        # NVD can report one matching CPE but return an empty products page.
        # Let callers handle an unresolved match instead of polling it forever.
        page_size = content["resultsPerPage"]
        if page_size <= 0 and start_index < total_results:
            raise NVDPaginationStalled(
                f"NVD pagination stalled at index {start_index} of {total_results}"
                f" for {query}"
            )
        t = time.time()
        yield content
        dt = time.time() - t
        start_index += page_size
        if start_index < total_results:
            time.sleep(max(RATE_LIMIT_WINDOW / requests_per_window - dt, 0))
