from signals.lexical import analyze_lexical

def test_official_srm_domain_is_not_flagged():
    result = analyze_lexical("https://srmist.edu.in")
    assert result["brand_spoofs"] == []

def test_substring_collision_on_benign_domain_is_not_flagged():
    result = analyze_lexical("https://thisbiotech.ac.in")
    assert result["brand_spoofs"] == []

def test_typosquatted_sbi_kyc_domain_is_flagged():
    target = "https://" + "sb1-kyc-update" + ".invalid"
    result = analyze_lexical(target)
    assert any(item["brand"] == "sbi" for item in result["brand_spoofs"])

def test_punycode_domain_is_detected():
    target = "https://" + "xn--pypal-4ve" + ".invalid"
    result = analyze_lexical(target)
    assert result["homograph"]["has_punycode"] is True
