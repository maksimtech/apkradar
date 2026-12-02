"""An article fetched only to be cached does not take the cited ones down with it.

ALSO_FETCH lists the GDPR articles that are "downloaded and cached even when not
cited". `parse_articles` raised for any article missing from the page, these
included, so the page without art. 28, which no finding cites, made the whole
act "unavailable", "Cellar answered without the text cited", and art. 46, in the
page and intact, lost its hash. A markup change on art. 4 alone would have done
the same to every GDPR citation of every report. The page here is derived: the
recorded GDPR excerpt with art. 28 taken out.
"""

from __future__ import annotations

import re
from datetime import UTC, datetime
from pathlib import Path
from types import SimpleNamespace

import httpx
import pytest

from apkradar import law_checker, law_fetcher
from apkradar.law_cache import LawCache
from apkradar.law_fetcher import GDPR, LawFetchError
from apkradar.law_fetcher import fetch_html as real_fetch_html

PAGE = (Path(__file__).parent / "fixtures" / "gdpr_it_excerpt.html").read_text(encoding="utf-8")
WITHOUT_28 = re.sub(r'<div class="eli-subdivision" id="art_28">.*?(?=<div class="eli-subdivision" id="art_)',
                    "", PAGE, flags=re.S)
NOW = datetime(2026, 12, 2, tzinfo=UTC)


@pytest.fixture(autouse=True)
def _real_fetch(monkeypatch):
    """conftest disables fetch_html; the client these tests pass answers only from the page above."""
    monkeypatch.setattr(law_fetcher, "fetch_html", real_fetch_html)


def cellar(page: str) -> httpx.Client:
    def answer(request: httpx.Request) -> httpx.Response:
        if request.url.host == "publications.europa.eu":
            return httpx.Response(200, headers={"Content-Type": "application/xhtml+xml; charset=utf-8"},
                                  content=page.encode())
        return httpx.Response(503)

    return httpx.Client(transport=httpx.MockTransport(answer))


def transfers_only() -> SimpleNamespace:
    """An app whose one finding, extra_eu, cites GDPR art. 46 and nothing else."""
    return SimpleNamespace(trackers=[], sensitive_permissions=[],
                           extra_eu_transfers=[SimpleNamespace(entity="Example Inc. (US)")])


def test_the_page_is_the_excerpt_less_article_28():
    assert 'id="art_28"' in PAGE
    assert 'id="art_28"' not in WITHOUT_28 and 'id="art_46"' in WITHOUT_28


def test_an_uncited_article_missing_leaves_the_act_verified(tmp_path):
    cache = LawCache(tmp_path / "law_cache.json")
    law = law_checker.check(transfers_only(), cache=cache, now=NOW, client=cellar(WITHOUT_28))
    [status] = law.acts
    assert (status.act, status.source) == (GDPR, "verified")
    [citation] = law.citations
    assert citation.article == "46"
    assert citation.sha256 is not None and citation.version_date == "2026-12-02"


def test_the_articles_that_are_there_are_still_cached(tmp_path):
    cache = LawCache(tmp_path / "law_cache.json")
    law_checker.check(transfers_only(), cache=cache, now=NOW, client=cellar(WITHOUT_28))
    stored = cache.load()
    assert (GDPR.celex, "4") in stored and (GDPR.celex, "46") in stored
    assert (GDPR.celex, "28") not in stored


def test_a_cited_article_missing_is_still_not_verified(tmp_path):
    without_46 = re.sub(r'<div class="eli-subdivision" id="art_46">.*?(?=<div class="eli-subdivision" id="art_|$)',
                        "", PAGE, flags=re.S)
    assert 'id="art_46"' not in without_46
    law = law_checker.check(transfers_only(), cache=LawCache(tmp_path / "c.json"), now=NOW,
                            client=cellar(without_46))
    [status] = law.acts
    assert status.source == "unavailable"
    assert "46" in status.error


def normattiva(pages: dict[str, str]) -> httpx.Client:
    def answer(request: httpx.Request) -> httpx.Response:
        return httpx.Response(200, text=pages.get(str(request.url), "<html><body></body></html>"))

    return httpx.Client(transport=httpx.MockTransport(answer))


CDC_49_PAGE = (Path(__file__).parent / "fixtures" / "normattiva_cdc_art49.html").read_text(encoding="utf-8")
CDC_URL = law_fetcher.NORMATTIVA_URL.format(urn=law_fetcher.CONSUMER_CODE.celex, article="{article}")


def test_normattiva_skips_an_optional_article_its_page_does_not_have():
    """Normattiva serves one article per page: the page asked for art. 50 has no art. 50."""
    texts, source = law_fetcher.fetch_provisions_from(
        law_fetcher.CONSUMER_CODE, ("49",), optional=("50",), now=NOW,
        client=normattiva({CDC_URL.replace("{article}", "49"): CDC_49_PAGE}))
    assert source == "Normattiva"
    assert "49" in texts and "50" not in texts


def test_normattiva_still_raises_for_a_required_article_its_page_does_not_have():
    with pytest.raises(LawFetchError, match="50"):
        law_fetcher.fetch_provisions_from(
            law_fetcher.CONSUMER_CODE, ("49", "50"), now=NOW,
            client=normattiva({CDC_URL.replace("{article}", "49"): CDC_49_PAGE}))


def test_parse_articles_skips_an_optional_article_and_raises_for_a_required_one():
    texts = law_fetcher.parse_articles(WITHOUT_28, ("46",), "Cellar", optional=("4", "28"))
    assert "46" in texts and "4" in texts and "28" not in texts
    with pytest.raises(LawFetchError, match="Article 28 not found in the Cellar page"):
        law_fetcher.parse_articles(WITHOUT_28, ("46", "28"), "Cellar")
