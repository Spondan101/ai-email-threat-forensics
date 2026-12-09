import io
import os
import tempfile
import unittest
from email.message import EmailMessage
from unittest.mock import patch

from rich.console import Console

from core.display import render_email_report, render_summary_table
from core.filters import build_imap_query, export_results, filter_results, sort_results
from core.geolocator import geolocate_ip, trace_received_hops
from core.gmail_client import _decode_mime_header, _extract_raw_bytes, load_env_credentials
from core.nlp_engine import ThreatIntentClassifier
from core.parser import _lookalike, _registrable_domain, extract_message_data
from core.scoring import calculate_risk, calculate_risk_detailed


class TestParser(unittest.TestCase):
    def test_display_name_email_spoof_uses_actual_address(self):
        raw = (
            b'From: "support@paypal.com" <attacker@evil-domain.xyz>\r\n'
            b"To: victim@example.com\r\n"
            b"Subject: Action required\r\n"
            b"Authentication-Results: mx.google.com; spf=pass; dkim=pass; dmarc=pass\r\n"
            b"\r\nPlease verify your account.\r\n"
        )
        parsed = extract_message_data(raw)
        self.assertEqual(parsed["headers"]["from_domain"], "evil-domain.xyz")
        self.assertTrue(parsed["spoof_flags"]["display_name_spoof"])

    def test_authenticated_partner_event_with_official_link_not_flagged_spoof(self):
        raw = (
            b'From: "Amazon Web Services (AWS)" <opp-4kulzhw@unstop.events>\r\n'
            b"To: student@gmail.com\r\n"
            b"Subject: Complete your registration & grab Apple AirPods, Premium AWS Swag Kits and more!\r\n"
            b"Authentication-Results: mx.google.com; spf=pass; dkim=pass; dmarc=pass\r\n"
            b"\r\nRegister now: https://fg7syt3j.r.ap-south-1.awstrack.me/L0/https:%2F%2Fbuilder.aws.com%2Fstudent-rewards%3Ftrk=abc/1/010901a24f427933-6bafb98c-9323-4b6e-87f5-5d735e7ae9ef-000000/sig=258\r\n"
        )
        parsed = extract_message_data(raw)
        self.assertFalse(parsed["spoof_flags"]["display_name_spoof"])
        self.assertFalse(parsed["spoof_flags"]["suspicious_links"])
        self.assertEqual(parsed["urls"][0].get("target_host"), "builder.aws.com")

    def test_brand_spoof_with_credential_lure_or_wrapped_phish_still_flagged(self):
        raw = (
            b'From: "PayPal Security" <alerts@random-mailer.example>\r\n'
            b"To: user@gmail.com\r\n"
            b"Subject: Verify your account now\r\n"
            b"Authentication-Results: mx.google.com; spf=pass; dkim=pass; dmarc=pass\r\n"
            b"\r\nPlease verify your account: https://fg7syt3j.r.ap-south-1.awstrack.me/L0/https:%2F%2Fpaypa1-secure.xyz%2Flogin/1/010901a24f427933-6bafb98c-9323-4b6e-87f5-5d735e7ae9ef-000000/sig=1\r\n"
        )
        parsed = extract_message_data(raw)
        self.assertTrue(parsed["spoof_flags"]["display_name_spoof"])
        self.assertTrue(parsed["spoof_flags"]["suspicious_links"])

    def test_multipart_tld_and_lookalike(self):
        self.assertEqual(_registrable_domain("mail.acme.co.uk"), "acme.co.uk")
        self.assertEqual(_registrable_domain("alerts.incometax.gov.in"), "incometax.gov.in")
        hit, _ = _lookalike("incometax-efiling-gov.in", ["gmail.com"])
        self.assertTrue(hit)
        hit_sub, _ = _lookalike("paypal.com.evil.xyz", ["gmail.com"])
        self.assertTrue(hit_sub)

    def test_same_org_subdomain_reply_to_not_flagged_mismatch(self):
        raw = (
            b'From: "Tech Weekly" <newsletter@techweekly.example>\r\n'
            b'Reply-To: "Editors" <editors@news.techweekly.example>\r\n'
            b"To: reader@example.com\r\n"
            b"Subject: Weekly digest\r\n"
            b"Authentication-Results: mx.google.com; spf=pass; dkim=pass; dmarc=pass\r\n"
            b"\r\nHello readers.\r\n"
        )
        parsed = extract_message_data(raw)
        self.assertFalse(parsed["spoof_flags"]["from_mismatch"])
        self.assertFalse(parsed["spoof_flags"]["free_reply_to"])

    def test_multipart_html_link_and_risky_attachment_extraction(self):
        msg = EmailMessage()
        msg["From"] = "billing@vendor.example"
        msg["To"] = "user@company.example"
        msg["Subject"] = "Invoice"
        msg["Authentication-Results"] = "mx.example; spf=pass; dkim=pass; dmarc=pass"
        msg.set_content("See attached document.")
        msg.add_alternative(
            '<html><body><a href="http://paypa1-secure.xyz/login">https://paypal.com</a></body></html>',
            subtype="html",
        )
        msg.add_attachment(b"MZ...", maintype="application", subtype="octet-stream", filename="invoice.exe")

        parsed = extract_message_data(msg.as_bytes())
        self.assertTrue(parsed["spoof_flags"]["suspicious_links"])
        self.assertTrue(parsed["spoof_flags"]["risky_attachments"])
        self.assertIn("https://paypal.com", parsed["body_text"])
        self.assertEqual(len(parsed["attachments"]), 1)
        self.assertTrue(parsed["attachments"][0]["risky"])
        flags = parsed["urls"][0]["flags"]
        self.assertIn("anchor_href_mismatch", flags)
        self.assertIn("insecure_http_sensitive_path", flags)
        self.assertIn("suspicious_tld:.xyz", flags)


class TestGeolocator(unittest.TestCase):
    def test_172_public_vs_private_and_documentation_ips(self):
        # 172.16.0.1 is RFC 1918 private
        self.assertEqual(geolocate_ip("172.16.0.1")["status"], "private_network")
        # 203.0.113.45 is TEST-NET-3 documentation range
        self.assertEqual(geolocate_ip("203.0.113.45")["status"], "reserved_or_documentation")
        # 172.217.0.1 is public Google IP (must NOT be labeled private_network)
        with patch("core.geolocator._cached_lookup", return_value={"ip": "172.217.0.1", "status": "success"}):
            res = geolocate_ip("172.217.0.1")
            self.assertEqual(res["status"], "success")

    def test_trace_received_prefers_global_and_supports_ipv6(self):
        headers = [
            "from mail.example ([2001:4860:4860::8888]) by mx.google.com with ESMTPS",
            "from localhost (127.0.0.1) by relay.example ([1.1.1.1])",
        ]
        with patch("core.geolocator._cached_lookup", side_effect=lambda ip: {"ip": ip, "status": "success"}):
            hops = trace_received_hops(headers)
        self.assertEqual([h["ip"] for h in hops], ["1.1.1.1", "2001:4860:4860::8888"])


class TestScoring(unittest.TestCase):
    def test_clean_auth_high_confidence_phishing_is_not_benign(self):
        flags = {
            "from_mismatch": False,
            "spf_fail": False,
            "dkim_fail": False,
            "dmarc_fail": False,
            "lookalike_domain": False,
            "display_name_spoof": False,
            "free_reply_to": False,
            "payment_pressure": False,
            "suspicious_links": False,
            "risky_attachments": False,
            "missing_auth": False,
        }
        intent = {
            "top_intent": "credential theft, phishing, or urgent account verification",
            "confidence": 0.85,
            "all_scores": {},
        }
        score, verdict = calculate_risk(flags, intent)
        self.assertGreaterEqual(score, 40)
        self.assertEqual(verdict, "SUSPICIOUS")

    def test_legit_newsletter_scores_benign(self):
        flags = {"missing_auth": False}
        intent = {"top_intent": "marketing promotion or newsletter", "confidence": 0.92, "all_scores": {}}
        detailed = calculate_risk_detailed(flags, intent)
        self.assertEqual(detailed["threat_score"], 0)
        self.assertEqual(detailed["verdict"], "BENIGN")


class TestNLPPrep(unittest.TestCase):
    def test_empty_text_returns_insufficient_text_without_model_call(self):
        clf = ThreatIntentClassifier.__new__(ThreatIntentClassifier)
        res = clf.detect_intent("", subject="")
        self.assertEqual(res["top_intent"], "insufficient text (empty body/subject)")
        self.assertEqual(res["confidence"], 0.0)

    def test_long_text_preserves_tail_and_subject(self):
        clf = ThreatIntentClassifier.__new__(ThreatIntentClassifier)
        body = ("benign padding " * 200) + "PAYLOAD_AT_END"
        sample = clf._prepare_sample(body, subject="Urgent wire")
        self.assertTrue(sample.startswith("Subject: Urgent wire"))
        self.assertIn("PAYLOAD_AT_END", sample)

    def test_distilbert_probability_aggregation(self):
        clf = ThreatIntentClassifier.__new__(ThreatIntentClassifier)
        phish = clf._format_probabilities([0.05, 0.55, 0.05, 0.35])
        self.assertEqual(phish["top_intent"], "phishing or social engineering threat")
        self.assertEqual(phish["phishing_probability"], 0.9)
        self.assertEqual(phish["confidence"], 0.9)

        legit = clf._format_probabilities([0.85, 0.03, 0.10, 0.02])
        self.assertEqual(legit["top_intent"], "legitimate communication")
        self.assertEqual(legit["confidence"], 0.95)
        score, verdict = calculate_risk({"missing_auth": False}, legit)
        self.assertEqual((score, verdict), (0, "BENIGN"))

    def test_stage2_cascade_downgrades_clean_newsletter_only(self):
        clf = ThreatIntentClassifier.__new__(ThreatIntentClassifier)
        stage1 = clf._format_probabilities([0.0005, 0.9995, 0.0, 0.0])

        # Clean-auth promotional newsletter -> allowed to downgrade
        clf._stage2_classifier = lambda *args, **kwargs: {
            "labels": ["marketing promotion or newsletter", "routine business communication"],
            "scores": [0.95, 0.05],
        }
        clean_res = clf._refine_with_stage2("newsletter text", stage1, has_spoof_flags=False)
        self.assertEqual(clean_res["top_intent"], "marketing promotion or newsletter")
        self.assertTrue(clean_res["stage2"]["downgraded_false_positive"])
        score, verdict = calculate_risk({}, clean_res)
        self.assertEqual((score, verdict), (0, "BENIGN"))

        # Clean-auth promotional event email with moderate (45%) marketing + benign majority
        clf._stage2_classifier = lambda *args, **kwargs: {
            "labels": [
                "marketing promotion or newsletter",
                "routine business communication",
                "impersonation scam or fake government tax refund notice",
                "credential theft, phishing, or urgent account verification",
            ],
            "scores": [0.45, 0.25, 0.16, 0.14],
        }
        promo_res = clf._refine_with_stage2("event registration swag", stage1, has_spoof_flags=False)
        self.assertEqual(promo_res["top_intent"], "marketing promotion or newsletter")
        self.assertTrue(promo_res["stage2"]["downgraded_false_positive"])
        self.assertEqual(calculate_risk({}, promo_res), (0, "BENIGN"))

        # With spoof flags present, Stage 2 must NOT downgrade to benign
        flagged_res = clf._refine_with_stage2("newsletter text", stage1, has_spoof_flags=True)
        self.assertEqual(flagged_res["top_intent"], "phishing or social engineering threat")
        self.assertFalse(flagged_res["stage2"]["downgraded_false_positive"])

        # BEC classified as routine business by Stage 2 must NOT downgrade
        clf._stage2_classifier = lambda *args, **kwargs: {
            "labels": ["routine business communication", "fraudulent wire transfer, BEC, or urgent invoice payment"],
            "scores": [0.69, 0.31],
        }
        bec_res = clf._refine_with_stage2("urgent wire", stage1, has_spoof_flags=True)
        self.assertEqual(bec_res["top_intent"], "phishing or social engineering threat")

        # Malicious Stage-2 label refines top_intent while keeping Stage-1 confidence
        clf._stage2_classifier = lambda *args, **kwargs: {
            "labels": ["impersonation scam or fake government tax refund notice", "routine business communication"],
            "scores": [0.54, 0.46],
        }
        scam_res = clf._refine_with_stage2("tax refund", stage1, has_spoof_flags=True)
        self.assertEqual(scam_res["top_intent"], "impersonation scam or fake government tax refund notice")
        self.assertEqual(scam_res["confidence"], 0.9995)


class TestGmailHelpers(unittest.TestCase):
    def test_decode_mime_header_and_extract_bytes(self):
        self.assertEqual(_decode_mime_header("=?UTF-8?B?VGVzdCBTdWJqZWN0?="), "Test Subject")
        self.assertEqual(_extract_raw_bytes([(b"1 (BODY[] {4})", b"test")]), b"test")

    def test_load_env_ignores_placeholders(self):
        with patch.dict("os.environ", {"GMAIL_ADDRESS": "your_email@gmail.com", "GMAIL_APP_PASSWORD": "abcd efgh ijkl mnop"}, clear=False):
            addr, pwd = load_env_credentials(env_path="__nonexistent__.env")
            self.assertEqual((addr, pwd), ("", ""))


class TestFiltersAndDisplay(unittest.TestCase):
    def _sample_results(self):
        return [
            {
                "file": "a_newsletter.eml",
                "threat_score": 0,
                "verdict": "BENIGN",
                "score_breakdown": {},
                "reasons": [],
                "headers": {
                    "from": "Tech Weekly <news@techweekly.example>",
                    "from_address": "news@techweekly.example",
                    "subject": "Weekly Tech Digest",
                    "date": "Mon, 01 Dec 2026 10:00:00 +0000",
                    "to": ["reader@example.com"],
                },
                "auth_summary": {"spf": "pass", "dkim": "pass", "dmarc": "pass"},
                "urls": [],
                "attachments": [],
                "intent_analysis": {"top_intent": "marketing promotion or newsletter", "confidence": 0.95},
                "geo_hops": [],
                "forensic_hash": "aaa111",
            },
            {
                "file": "b_phish.eml",
                "threat_score": 100,
                "verdict": "CRITICAL",
                "score_breakdown": {"spf_fail": 30, "ai_intent": 55},
                "reasons": ["SPF check failed (fail)", "Suspicious URL"],
                "headers": {
                    "from": "PayPal <support@paypa1.example>",
                    "from_address": "support@paypa1.example",
                    "subject": "Verify your password",
                    "date": "Wed, 03 Dec 2026 10:00:00 +0000",
                    "to": ["victim@example.com"],
                },
                "auth_summary": {"spf": "fail", "dkim": "absent", "dmarc": "fail"},
                "urls": [{"url": "http://paypa1.example/login", "flags": ["insecure_http_sensitive_path"]}],
                "attachments": [],
                "intent_analysis": {
                    "top_intent": "credential theft",
                    "confidence": 0.99,
                    "all_scores": {"legitimate_email": 0.01, "phishing_url": 0.99, "legitimate_url": 0.0, "phishing_url_alt": 0.0},
                    "stage2": {
                        "top_intent": "credential theft",
                        "confidence": 0.72,
                        "all_scores": {
                            "credential theft": 0.72,
                            "fraudulent wire transfer": 0.12,
                            "impersonation scam": 0.08,
                            "threatening extortion": 0.04,
                            "marketing promotion or newsletter": 0.02,
                            "routine business communication": 0.02,
                        },
                    },
                },
                "geo_hops": [{"ip": "1.1.1.1", "status": "success", "city": "Brisbane", "country": "Australia", "as": "AS13335"}],
                "forensic_hash": "bbb222",
            },
            {
                "file": "c_suspicious.eml",
                "threat_score": 50,
                "verdict": "SUSPICIOUS",
                "score_breakdown": {"missing_auth": 10, "ai_intent": 40},
                "reasons": ["Missing Authentication-Results header"],
                "headers": {
                    "from": "Billing <acct@vendor.example>",
                    "from_address": "acct@vendor.example",
                    "subject": "Updated invoice attached",
                    "date": "Tue, 02 Dec 2026 10:00:00 +0000",
                    "to": ["ap@company.example"],
                },
                "auth_summary": {"spf": "absent", "dkim": "absent", "dmarc": "absent"},
                "urls": [],
                "attachments": [{"filename": "inv.zip", "content_type": "application/zip", "size_bytes": 1200, "risky": True}],
                "intent_analysis": {"top_intent": "fraudulent wire transfer", "confidence": 0.72},
                "geo_hops": [],
                "forensic_hash": "ccc333",
            },
        ]

    def test_build_imap_query(self):
        self.assertEqual(build_imap_query(), "ALL")
        q = build_imap_query(unread_only=True, since_days=7, sender='pay"pal.com', keyword="invoice")
        self.assertIn("UNSEEN", q)
        self.assertIn("SINCE ", q)
        self.assertIn('FROM "paypal.com"', q)
        self.assertIn('TEXT "invoice"', q)
        self.assertEqual(build_imap_query(custom_query="FLAGGED"), "FLAGGED")

    def test_filter_and_sort_results(self):
        items = self._sample_results()
        by_score = sort_results(items, "score_desc")
        self.assertEqual([r["file"] for r in by_score], ["b_phish.eml", "c_suspicious.eml", "a_newsletter.eml"])

        by_date = sort_results(items, "date_desc")
        self.assertEqual([r["file"] for r in by_date], ["b_phish.eml", "c_suspicious.eml", "a_newsletter.eml"])

        by_sender = sort_results(items, "sender")
        self.assertEqual([r["file"] for r in by_sender], ["c_suspicious.eml", "a_newsletter.eml", "b_phish.eml"])

        threats = filter_results(items, verdicts=["CRITICAL", "SUSPICIOUS"])
        self.assertEqual(len(threats), 2)
        with_att = filter_results(items, has_attachments=True)
        self.assertEqual([r["file"] for r in with_att], ["c_suspicious.eml"])
        by_url = filter_results(items, search_text="paypa1.example")
        self.assertEqual([r["file"] for r in by_url], ["b_phish.eml"])

    def test_export_csv_and_display_render(self):
        items = sort_results(self._sample_results(), "score_desc")
        with tempfile.TemporaryDirectory() as tmpdir:
            csv_path = os.path.join(tmpdir, "out.csv")
            saved = export_results(items, csv_path)
            self.assertTrue(os.path.isfile(saved))
            with open(saved, "r", encoding="utf-8") as f:
                content = f.read()
            self.assertIn("b_phish.eml", content)
            self.assertIn("CRITICAL", content)

        buf = Console(file=io.StringIO(), record=True, width=120)
        render_summary_table(items, target_console=buf)
        render_email_report(items[0], label="Test Report", target_console=buf)
        rendered = buf.export_text()
        self.assertIn("CRITICAL", rendered)
        self.assertIn("paypa1.example", rendered)
        self.assertIn("AS13335", rendered)
        self.assertIn("fraudulent wire transfer", rendered)
        self.assertIn("threatening extortion", rendered)


if __name__ == "__main__":
    unittest.main()
