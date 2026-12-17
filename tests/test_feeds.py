from signals.feeds import check_feeds, ingest_lines


def test_exact_url_match_is_detected(tmp_path):
    db = tmp_path / "feeds.db"
    phish_url = "https://" + "kyc-alert-check" + ".invalid/login"
    count = ingest_lines([phish_url], source="openphish", db_path=db)
    assert count == 1

    result = check_feeds(phish_url, db_path=db)
    assert result == {
        "matched": True,
        "match_type": "exact_url",
        "sources": ["openphish"],
    }


def test_host_match_flags_other_paths_on_same_host(tmp_path):
    db = tmp_path / "feeds.db"
    listed = "https://" + "dropper-host" + ".invalid/step1"
    other_path = "https://" + "dropper-host" + ".invalid/step2"
    ingest_lines([listed], source="urlhaus", db_path=db)

    result = check_feeds(other_path, db_path=db)
    assert result == {
        "matched": True,
        "match_type": "host",
        "sources": ["urlhaus"],
    }


def test_unknown_domain_returns_not_matched(tmp_path):
    db = tmp_path / "feeds.db"
    ingest_lines(["https://" + "listed-phish" + ".invalid/"], source="openphish", db_path=db)

    result = check_feeds("https://srmist.edu.in", db_path=db)
    assert result["matched"] is False
