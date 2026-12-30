#include "antispam.hpp"
#include "spamhaus_dbl.hpp"
#include "sqlite_store.hpp"
#include "message_parser.hpp"
#include "received_ip.hpp"
#include "sha256.hpp"
#include "tokenizer.hpp"
#include "mail_pipeline.hpp"

#include <algorithm>
#include <cassert>
#include <cmath>
#include <filesystem>
#include <iostream>
#include <sqlite3.h>

using namespace beckyas;

int main() {
    // Spamhaus DBL answer policy: strict listings force Spam, abused-legitimate
    // listings add score, and all other/error answers fail open.
    for (const auto* answer : {"127.0.1.2", "127.0.1.4", "127.0.1.5", "127.0.1.6"}) {
        const auto policy = classify_spamhaus_dbl_answer(answer);
        assert(policy.disposition == DblDisposition::ForceSpam);
        assert(policy.score == 0);
    }
    for (const auto* answer : {"127.0.1.102", "127.0.1.103", "127.0.1.104",
                               "127.0.1.105", "127.0.1.106"}) {
        const auto policy = classify_spamhaus_dbl_answer(answer);
        assert(policy.disposition == DblDisposition::AddScore);
        assert(policy.score == 20);
    }
    for (const auto* answer : {"127.0.1.255", "127.255.255.254", "127.0.0.2", "192.0.2.1"}) {
        const auto policy = classify_spamhaus_dbl_answer(answer);
        assert(policy.disposition == DblDisposition::Error);
        assert(policy.score == 0);
    }
    const auto url_hosts = extract_dbl_url_hosts(
        "https://Example.COM/path www.example.net, http://127.0.0.1/x "
        "https://user@example.org:8443/a https://[2001:db8::1]/");
    assert(url_hosts.size() == 3);
    assert(url_hosts[0] == "example.com");
    assert(url_hosts[1] == "example.net");
    assert(url_hosts[2] == "example.org");
    // Extraction retains the configured 20-host ceiling; DNS lookup
    // processes this complete list in batches rather than truncating at four.
    std::string many_urls;
    many_urls += " https://host0.example.test/path";
    many_urls += " https://host1.example.test/path";
    many_urls += " https://host2.example.test/path";
    many_urls += " https://host3.example.test/path";
    many_urls += " https://host4.example.test/path";
    many_urls += " https://host5.example.test/path";
    many_urls += " https://host6.example.test/path";
    many_urls += " https://host7.example.test/path";
    many_urls += " https://host8.example.test/path";
    many_urls += " https://host9.example.test/path";
    many_urls += " https://host10.example.test/path";
    many_urls += " https://host11.example.test/path";
    many_urls += " https://host12.example.test/path";
    many_urls += " https://host13.example.test/path";
    many_urls += " https://host14.example.test/path";
    many_urls += " https://host15.example.test/path";
    many_urls += " https://host16.example.test/path";
    many_urls += " https://host17.example.test/path";
    many_urls += " https://host18.example.test/path";
    many_urls += " https://host19.example.test/path";
    many_urls += " https://host20.example.test/path";
    many_urls += " https://host21.example.test/path";
    const auto many_hosts = extract_dbl_url_hosts(many_urls, 20);
    assert(many_hosts.size() == 20);
    assert(many_hosts.front() == "host0.example.test");
    assert(many_hosts.back() == "host19.example.test");
    assert(make_spamhaus_dbl_query("sub.example.com", 1, "") ==
           "sub.example.com.dbl.spamhaus.org");
    assert(make_spamhaus_dbl_query("sub.example.com", 2, "sample-key") ==
           "sub.example.com.sample-key.dbl.dq.spamhaus.net");
    for (const auto* answer : {"127.0.0.2", "127.0.0.3", "127.0.0.4",
                               "127.0.0.9", "127.0.0.10", "127.0.0.11"})
        assert(is_spamhaus_zen_listing_answer(answer));
    for (const auto* answer : {"127.0.0.1", "127.0.0.5", "127.0.1.2", "192.0.2.1"})
        assert(!is_spamhaus_zen_listing_answer(answer));
    assert(make_spamhaus_zen_query("1.2.3.4", 1, "") ==
           "4.3.2.1.zen.spamhaus.org");
    assert(make_spamhaus_zen_query("8.8.8.8", 1, "") ==
           "8.8.8.8.zen.spamhaus.org");
    assert(make_spamhaus_zen_query("8.8.8.8", 2, "sample-key") ==
           "8.8.8.8.sample-key.zen.dq.spamhaus.net");
    assert(make_spamhaus_zen_query("192.168.1.10", 1, "").empty());
    assert(make_spamhaus_zen_query("127.0.0.1", 1, "").empty());
    assert(make_spamhaus_zen_query("999.1.1.1", 1, "").empty());
    assert(make_spamhaus_zen_query("8.8.8.8", 2, "").empty());
    assert(make_spamhaus_dbl_query("127.0.0.1", 1, "").empty());
    assert(make_spamhaus_dbl_query("sub.example.com", 2, "").empty());
    assert(make_spamhaus_dbl_query("sub.example.com", 2, "invalid.key").empty());
    // HTML links remain available even when the visible text has no URL.
    MessageParser html_parser;
    ParsedMail html_parsed;
    std::string html_error;
    const std::string html_message =
        "Subject: HTML test\r\n"
        "Content-Type: text/html; charset=UTF-8\r\n\r\n"
        "<a href=\"https://landing.example.test/path?token=1\">click</a>";
    assert(html_parser.parse(html_message, html_parsed, &html_error));
    assert(html_parsed.message.body.find("click") != std::string::npos);
    const auto html_hosts = extract_dbl_url_hosts(html_parsed.message.html_source);
    assert(html_hosts.size() == 1);
    assert(html_hosts[0] == "landing.example.test");
    assert(html_hosts[0] == "landing.example.test");


    std::string error;

    // SHA-256 known-answer tests (FIPS 180-4).
    assert(sha256_hex("") == "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855");
    assert(sha256_hex("abc") == "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad");

    // UTF-8 Japanese fallback tokenizer: bigrams, katakana compounds and ASCII.
    const auto jp_tokens = tokenize("無料キャンペーンに当選しました Phishing123 20261106");
    const auto has_token = [&jp_tokens](const std::string& token) {
        return std::find(jp_tokens.begin(), jp_tokens.end(), token) != jp_tokens.end();
    };
    assert(has_token("無料"));
    assert(has_token("キャンペーン"));
    assert(has_token("当選"));
    assert(has_token("phishing123"));
    assert(!has_token("20261106")); // pure numeric IDs are ignored
    const std::string oversized_token_input(1024 * 1024 + 128, 'a');
    assert(tokenize(oversized_token_input).size() <= 1); // input scan is capped at 1 MiB

    // Header unfolding, RFC 2047 Q decoding, MIME multipart and transfer decoding.
    const std::string raw_mail =
        "From: Example Sender <sender@example.jp>\r\n"
        "Return-Path: <bounce@example.jp>\r\n"
        "Subject: =?UTF-8?Q?Hello=20World?=\r\n"
        "List-Unsubscribe: <https://example.jp/unsubscribe>\r\n"
        "X-Long: first\r\n\tsecond\r\n"
        "Authentication-Results: mx.example; spf=pass; dkim=pass; dmarc=fail\r\n"
        "MIME-Version: 1.0\r\n"
        "Content-Type: multipart/mixed; boundary=\"mix-boundary\"\r\n"
        "\r\n"
        "--mix-boundary\r\n"
        "Content-Type: text/plain; charset=UTF-8\r\n"
        "Content-Transfer-Encoding: quoted-printable\r\n"
        "\r\n"
        "Hello=20mail=21\r\n"
        "--mix-boundary\r\n"
        "Content-Type: application/octet-stream\r\n"
        "Content-Disposition: attachment; filename=\"sample.bin\"\r\n"
        "Content-Transfer-Encoding: base64\r\n"
        "\r\n"
        "AAECAwQ=\r\n"
        "--mix-boundary--\r\n";
    MessageParser parser;
    ParsedMail parsed;
    assert(parser.parse(raw_mail, parsed, &error));
    assert(parsed.message.from.find("sender@example.jp") != std::string::npos);
    assert(parsed.message.return_path.find("bounce@example.jp") != std::string::npos);
    assert(parsed.message.subject == "Hello World");
    assert(parsed.message.body.find("Hello mail!") != std::string::npos);
    assert(parsed.authentication_results.size() == 1);
    assert(parsed.authentication_results[0].find("spf=pass") != std::string::npos);
    // Untrusted authentication headers must not influence classifier inputs.
    assert(!parsed.message.trusted_authentication_results);
    assert(!parsed.message.trusted_return_path);
    assert(parsed.message.spf_result.empty());
    assert(parsed.message.dkim_result.empty());
    assert(parsed.message.dmarc_result.empty());
    assert(parsed.headers.size() >= 7);
    // Only the peer address on the exact configured trusted receiving hop is eligible.
    const std::vector<HeaderField> received_fixture = {
        {"received", "from attacker.invalid ([203.0.113.8]) by mx.example.jp; Tue, 1 Jan 2030 00:00:00 +0000"},
        {"received", "from relay.example.net ([198.51.100.7]) by inbound.example.jp; Tue, 1 Jan 2030 00:00:00 +0000"},
        {"received", "from relay.example.net ([8.8.8.8]) by mx.example.jp; Tue, 1 Jan 2030 00:00:00 +0000"}
    };
    assert(extract_trusted_received_ipv4(received_fixture, "mx.example.jp").empty());
    assert(extract_trusted_received_ipv4(received_fixture, "inbound.example.jp").empty());
    const std::vector<HeaderField> trusted_received_fixture = {
        {"received", "from relay.example.net ([8.8.8.8]) by mx.example.jp; Tue, 1 Jan 2030 00:00:00 +0000"}
    };
    assert(extract_trusted_received_ipv4(trusted_received_fixture, "mx.example.jp") == "8.8.8.8");
    assert(extract_trusted_received_ipv4(trusted_received_fixture, "mx.attacker.jp").empty());
    const std::vector<HeaderField> private_received_fixture = {
        {"received", "from client ([192.168.1.20]) by mx.example.jp; Tue, 1 Jan 2030 00:00:00 +0000"}
    };
    assert(extract_trusted_received_ipv4(private_received_fixture, "mx.example.jp").empty());
    assert(parsed.headers[4].name == "x-long");
    assert(parsed.headers[4].value == "first second");
    assert(parsed.attachments.size() == 1);
    assert(parsed.attachments[0].filename == "sample.bin");
    assert(parsed.mime_parts == 3);
    assert(sha256_hex(raw_mail).size() == 64);
    const auto parsed_classifier_text = classifier_text(parsed.message);
    assert(parsed_classifier_text.find("Hello World") != std::string::npos);
    assert(parsed_classifier_text.find("Hello mail!") != std::string::npos);
    assert(parsed_classifier_text.find("sender@example.jp") == std::string::npos); // no sender address in Bayes corpus
    assert(parsed.message.headers.find("https://example.jp/unsubscribe") != std::string::npos);
    assert(parsed.message.headers.find("spf=pass") == std::string::npos); // untrusted auth header excluded
    assert(parsed.message.headers.find("sender@example.jp") == std::string::npos);

    Settings brand_settings;
    brand_settings.brand_rules.push_back({
        {"American Express", "AmericanExpress", "アメックス", "AE ID"},
        {"americanexpress.com"}
    });
    Filter brand_filter(brand_settings);
    Message amex_spoof;
    amex_spoof.from = "\"AE ID\" <AmericanExpresst@americanexpresst.asia>";
    amex_spoof.subject = "【American Express】次回のお支払い金額、変更期限をご確認ください";
    amex_spoof.body = "お支払い内容をご確認ください https://stpvpv.asia/login";
    const auto amex_result = brand_filter.classify(amex_spoof);
    assert(amex_result.verdict == Verdict::Spam);
    assert(amex_result.brand_rules_checked == 1);
    assert(amex_result.brand_rule_matched);
    assert(amex_result.brand_subject_match);
    assert(amex_result.brand_display_match);
    assert(amex_result.brand_from_domain_present);
    assert(std::any_of(amex_result.findings.begin(), amex_result.findings.end(),
        [](const Finding& finding) { return finding.rule == "brand.lookalike_domain"; }));
    assert(!amex_result.brand_from_allowed);
    assert(amex_result.brand_url_hosts_checked == 1);
    assert(amex_result.brand_url_domain_mismatch);
    assert(std::any_of(amex_result.findings.begin(), amex_result.findings.end(),
        [](const Finding& finding) { return finding.rule == "brand.domain_mismatch"; }));
    assert(std::any_of(amex_result.findings.begin(), amex_result.findings.end(),
        [](const Finding& finding) { return finding.rule == "brand.url_domain_mismatch"; }));

    Message amex_lookalike;
    amex_lookalike.from = "notice@americanexpresst.asia";
    amex_lookalike.subject = "American Express お支払い確認";
    const auto lookalike_result = brand_filter.classify(amex_lookalike);
    assert(std::any_of(lookalike_result.findings.begin(), lookalike_result.findings.end(),
        [](const Finding& finding) { return finding.rule == "brand.lookalike_domain"; }));

    Message amex_legitimate;
    amex_legitimate.from = "American Express <notice@americanexpress.com>";
    amex_legitimate.subject = "American Express ご利用明細";
    const auto amex_legitimate_result = brand_filter.classify(amex_legitimate);
    assert(amex_legitimate_result.verdict == Verdict::Ham);
    assert(amex_legitimate_result.brand_rules_checked == 1);
    assert(amex_legitimate_result.brand_rule_matched);
    assert(amex_legitimate_result.brand_subject_match);
    assert(amex_legitimate_result.brand_display_match);
    assert(amex_legitimate_result.brand_from_domain_present);
    assert(amex_legitimate_result.brand_from_allowed);
    assert(!amex_legitimate_result.brand_url_domain_mismatch);

    Filter filter;
    // Common Japanese account-action wording plus a link should be escalated
    // to Review, but a generic login word without a link must remain Ham.
    Message generic_phishing;
    generic_phishing.subject = "アカウント停止のお知らせ";
    generic_phishing.body = "アカウントを停止しました。お支払い方法を確認してください。至急ご確認ください。こちらから手続きできます https://example.invalid/login";
    const auto generic_result = filter.classify(generic_phishing);
    assert(generic_result.score >= 30);
    assert(generic_result.verdict == Verdict::Review);
    Message ordinary_login_notice;
    ordinary_login_notice.subject = "社内システムのログイン方法";
    ordinary_login_notice.body = "ログイン方法を案内します。";
    assert(filter.classify(ordinary_login_notice).verdict == Verdict::Ham);

    // Generic account/payment wording plus a URL matched normal mail too often
    // in the labeled corpus, so its recommended weight is now zero.
    Message generic_lure_only;
    generic_lure_only.body = "アカウント情報を更新する画面 https://example.invalid/account";
    const auto generic_lure_only_result = filter.classify(generic_lure_only);
    const auto generic_lure_finding = std::find_if(
        generic_lure_only_result.findings.begin(), generic_lure_only_result.findings.end(),
        [](const Finding& finding) { return finding.rule == "content.generic_lure_url"; });
    assert(generic_lure_finding != generic_lure_only_result.findings.end());
    assert(generic_lure_finding->score == 0);
    assert(generic_lure_only_result.verdict == Verdict::Ham);

    // www. URL markers must be recognized (the previous expression escaped
    // the backslash rather than the dot).
    Message multiple_www_urls;
    multiple_www_urls.body =
        "www.example1.invalid www.example2.invalid www.example3.invalid www.example4.invalid";
    const auto multiple_url_result = filter.classify(multiple_www_urls);
    assert(std::any_of(multiple_url_result.findings.begin(), multiple_url_result.findings.end(),
        [](const Finding& finding) { return finding.rule == "url.multiple"; }));

    // URL analysis must inspect HTML href values, not only visible/plain text.
    Message html_link_spoof;
    html_link_spoof.from = "American Express <notice@attacker.invalid>";
    html_link_spoof.subject = "American Express ご利用確認";
    html_link_spoof.body = "公式サイトをご確認ください。";
    html_link_spoof.html_source =
        "<a href=\"https://americanexpress-login.invalid/verify\">公式サイト</a>";
    const auto html_link_result = brand_filter.classify(html_link_spoof);
    assert(html_link_result.brand_url_hosts_checked == 1);
    assert(html_link_result.brand_url_domain_mismatch);

    Message html_ip_link;
    html_ip_link.html_source = "<a href=\"http://192.0.2.10/login\">ログイン</a>";
    const auto html_ip_result = filter.classify(html_ip_link);
    assert(std::any_of(html_ip_result.findings.begin(), html_ip_result.findings.end(),
        [](const Finding& finding) { return finding.rule == "url.ip_literal"; }));


    ParseLimits tiny_limits;
    tiny_limits.max_message_bytes = 8;
    MessageParser tiny_parser(tiny_limits);
    ParsedMail rejected;
    assert(!tiny_parser.parse(raw_mail, rejected, &error));
#ifdef _WIN32
    // Shift_JIS header and body are converted to UTF-8 on the target Windows platform.
    std::string sjis_mail =
        "Subject: =?Shift_JIS?B?k/qWe4zq?=\r\n"
        "Content-Type: text/plain; charset=Shift_JIS\r\n"
        "\r\n";
    sjis_mail.append("\x93\xfa\x96\x7b\x8c\xea", 6);
    ParsedMail sjis_parsed;
    assert(parser.parse(sjis_mail, sjis_parsed, &error));
    assert(sjis_parsed.message.subject == "日本語");
    assert(sjis_parsed.message.body == "日本語");
#endif


    Message clean;
    clean.from = "staff@example.jp";
    clean.return_path = "staff@example.jp";
    clean.subject = "会議資料を送付します";
    clean.body = "明日の会議資料を添付します。";
    assert(filter.classify(clean).verdict == Verdict::Ham);

    Message suspicious;
    suspicious.from = "notice@fake.example";
    suspicious.return_path = "bounce@other.example";
    suspicious.subject = "至急ご確認ください";
    suspicious.body = "アカウントを停止します。今すぐログインしてください。"
                      " https://192.0.2.10/login";
    suspicious.trusted_return_path = true;
    suspicious.trusted_authentication_results = true;
    suspicious.spf_result = "fail";
    suspicious.dmarc_result = "fail";
    const auto result = filter.classify(suspicious);
    assert(result.score >= 60);
    assert(result.verdict == Verdict::Spam);

    BayesianModel model;
    for (int i = 0; i < 6; ++i) {
        model.train("当選 無料 賞金 今すぐ応募", true);
        model.train("会議 議事録 業務 予定", false);
    }
    assert(model.spam_probability("無料 賞金 当選") >
           model.spam_probability("会議 議事録"));

    // Unknown tokens must not become Spam evidence solely because Ham has
    // more training samples than Spam. Their contribution is neutral.
    BayesianModel imbalanced;
    for (int i = 0; i < 20; ++i) imbalanced.train("knownhamtoken", false);
    for (int i = 0; i < 2; ++i) imbalanced.train("knownspamtoken", true);
    const double prior_probability = imbalanced.spam_probability("");
    const double unknown_probability = imbalanced.spam_probability(
        "unseenalpha unseenbeta unseengamma unseendelta unseenepsilon");
    assert(std::abs(unknown_probability - prior_probability) < 1e-12);
    assert(unknown_probability < 0.2);
    assert(imbalanced.spam_probability("knownspamtoken") >
           imbalanced.spam_probability("knownhamtoken"));

    // Correlation-adjusted scoring must dampen overconfident evidence from
    // overlapping/related features. Raw probability remains diagnostic only.
    BayesianModel correlated;
    for (int i = 0; i < 45; ++i)
        correlated.train("spamfeaturea spamfeatureb spamfeaturec", true);
    for (int i = 0; i < 799; ++i)
        correlated.train("hamfeature", false);
    const std::string correlated_spam_text =
        "spamfeaturea spamfeatureb spamfeaturec";
    const double raw_correlated_probability =
        correlated.spam_probability(correlated_spam_text);
    const auto correlation_shadow =
        correlated.compare_correlation_adjusted(correlated_spam_text);
    assert(raw_correlated_probability > 0.99);
    assert(correlation_shadow.features == 3);
    assert(correlation_shadow.vocabulary_features == correlated.vocabulary_size());
    assert(correlation_shadow.adjustment_scale > 0.0);
    assert(correlation_shadow.probability > correlated.spam_probability(""));
    assert(correlation_shadow.probability < 0.60);

    const auto unknown_shadow =
        correlated.compare_correlation_adjusted("unknownalpha unknownbeta");
    assert(unknown_shadow.features == 0);
    assert(std::abs(unknown_shadow.probability -
        correlated.spam_probability("")) < 1e-12);

    Message correlated_message;
    correlated_message.subject = correlated_spam_text;
    const auto correlated_result = Filter().classify(correlated_message, &correlated);
    assert(std::abs(correlated_result.bayes_probability -
        raw_correlated_probability) < 1e-12);
    assert(std::abs(correlated_result.bayes_correlation.probability -
        correlation_shadow.probability) < 1e-12);
    const double expected_scoring_probability = std::min(raw_correlated_probability,
        std::min(1.0, correlation_shadow.probability * 2.25));
    assert(std::abs(correlated_result.bayes_scoring_probability -
        expected_scoring_probability) < 1e-12);
    assert(correlated_result.score == static_cast<int>(
        std::lround(expected_scoring_probability * 40.0)));
    assert(correlated_result.verdict == Verdict::Review);

    BayesianModel bounded(3);
    bounded.train("alpha beta gamma", true);
    bounded.train("delta epsilon zeta", false);
    assert(bounded.vocabulary_size() <= 3);
    assert(bounded.max_vocabulary() == 3);
    const auto removed = bounded.compact(2, 1);
    assert(removed >= 1);
    assert(bounded.vocabulary_size() <= 2);

    const auto before_decay = model.spam_samples();
    model.decay(0.5);
    assert(model.spam_samples() <= before_decay);
    const auto unchanged = model.spam_samples();
    model.decay(1.0);
    assert(model.spam_samples() == unchanged);

    const auto temp = std::filesystem::temp_directory_path();
    const auto db_path = (temp / "becky_antispam_storage_test.sqlite3").string();
    const auto backup_path = (temp / "becky_antispam_storage_backup.sqlite3").string();
    std::filesystem::remove(db_path);
    std::filesystem::remove(db_path + "-wal");
    std::filesystem::remove(db_path + "-shm");
    std::filesystem::remove(backup_path);

    // Simulate an existing schema-v7 database created before shadow metrics
    // were added. Opening it must add the new columns without discarding rows.
    sqlite3* legacy_db = nullptr;
    assert(sqlite3_open(db_path.c_str(), &legacy_db) == SQLITE_OK);
    assert(sqlite3_exec(legacy_db,
        "CREATE TABLE evaluation_results ("
        "message_hash TEXT PRIMARY KEY, actual_label INTEGER, "
        "predicted_verdict INTEGER NOT NULL, score INTEGER NOT NULL, "
        "bayes_probability REAL NOT NULL, ham_samples INTEGER NOT NULL DEFAULT 0, "
        "spam_samples INTEGER NOT NULL DEFAULT 0, predicted_utc INTEGER NOT NULL, "
        "labeled_utc INTEGER); "
        "CREATE TABLE evaluation_labels (message_hash TEXT PRIMARY KEY, "
        "label INTEGER NOT NULL, labeled_utc INTEGER NOT NULL); "
        "INSERT INTO evaluation_results(message_hash,actual_label,predicted_verdict,score,"
        "bayes_probability,ham_samples,spam_samples,predicted_utc,labeled_utc) "
        "VALUES('dddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddd',"
        "0,0,0,0.5,2,1,1,1); "
        "PRAGMA user_version=7;",
        nullptr, nullptr, nullptr) == SQLITE_OK);
    assert(sqlite3_close(legacy_db) == SQLITE_OK);

    SqliteStore store(db_path);
    assert(store.open(&error));

    // Local sender/domain/URL-domain lists persist in SQLite and normalize ASCII case.
    assert(store.add_local_list_entry(LocalListType::BlockedSender,
        "  Phish@Example.COM ", "manual report", &error));
    bool local_match = false;
    assert(store.has_local_list_entry(LocalListType::BlockedSender,
        "phish@example.com", local_match, &error));
    assert(local_match);
    assert(store.has_local_list_entry(LocalListType::BlockedSender,
        "other@example.com", local_match, &error));
    assert(!local_match);
    assert(store.add_local_list_entry(LocalListType::TrustedDomain,
        "Trusted.Example", {}, &error));
    assert(store.add_local_list_entry(LocalListType::MaliciousUrlDomain,
        "bad.example", {}, &error));
    std::vector<LocalListEntry> local_entries;
    assert(store.get_local_list_entries(local_entries, &error));
    assert(local_entries.size() == 3);
    assert(local_entries[0].type == LocalListType::TrustedDomain);
    assert(local_entries[0].value == "trusted.example");
    assert(store.remove_local_list_entry(LocalListType::BlockedSender,
        "PHISH@example.com", &error));
    assert(store.has_local_list_entry(LocalListType::BlockedSender,
        "phish@example.com", local_match, &error));
    assert(!local_match);
    assert(!store.add_local_list_entry(LocalListType::BlockedDomain,
        "bad domain", {}, &error));

    const std::string spam_hash(64, 'a');
    const std::string ham_hash(64, 'b');
    assert(store.train_once("invalid-hash", "ignored", true, &error) == TrainStatus::Error);
    assert(store.train_once(spam_hash, "free prize winner offer", true, &error) == TrainStatus::Trained);
    assert(store.train_once(spam_hash, "free prize winner offer", true, &error) == TrainStatus::Duplicate);
    assert(store.train_once(ham_hash, "meeting agenda project", false, &error) == TrainStatus::Trained);
    const std::string corrected_hash(64, 'c');
    assert(store.train_once(corrected_hash, "fraud offer", true, &error) == TrainStatus::Trained);
    assert(store.train_once(corrected_hash, "fraud offer", false, &error) == TrainStatus::Reclassified);
    assert(store.train_once(corrected_hash, "fraud offer", false, &error) == TrainStatus::Duplicate);

    BayesianModel restored;
    assert(store.load_model(restored, &error));
    assert(restored.spam_samples() == 1);
    assert(restored.ham_samples() == 2);
    assert(restored.spam_probability("free prize winner") >
           restored.spam_probability("meeting agenda"));

    StoreStats stats;
    assert(store.get_stats(stats, &error));
    assert(stats.spam_samples == 1 && stats.ham_samples == 2);
    assert(stats.training_receipts == 3);
    assert(stats.vocabulary_size >= 5);

    // Ground-truth evaluation labels are stored separately from training.
    assert(store.set_evaluation_label(spam_hash, true, &error));
    assert(store.set_evaluation_label(ham_hash, false, &error));
    // Re-labeling the same message updates its evaluation label, not training.
    assert(store.set_evaluation_label(corrected_hash, true, &error));
    assert(store.set_evaluation_label(corrected_hash, false, &error));

    // The evaluation snapshot and ground-truth label are persisted together.
    // Re-evaluating the same message updates its prediction and actual label.
    assert(store.record_evaluation_result(spam_hash, true, 2, 72, 0.98, 2, 1,
        0.91, 1.25, 8, &error));
    assert(store.record_evaluation_result(corrected_hash, true, 1, 35, 0.62, 2, 1,
        0.58, 0.42, 5, &error));
    assert(store.record_evaluation_result(corrected_hash, false, 0, 12, 0.18, 2, 1,
        0.22, -0.31, 3, &error));

    // The same labeled messages are scored by both probability estimators.
    // Lower Brier/log-loss values indicate better probabilistic predictions.
    BayesProbabilityMetrics probability_metrics;
    assert(store.get_bayes_probability_metrics(probability_metrics, &error));
    assert(probability_metrics.samples == 2);
    assert(probability_metrics.spam_samples == 1);
    assert(probability_metrics.ham_samples == 1);
    const double expected_current_brier = (0.02 * 0.02 + 0.18 * 0.18) / 2.0;
    const double expected_corr_brier = (0.09 * 0.09 + 0.22 * 0.22) / 2.0;
    assert(std::abs(probability_metrics.current_brier_score - expected_current_brier) < 1e-12);
    assert(std::abs(probability_metrics.correlation_brier_score - expected_corr_brier) < 1e-12);
    const double expected_current_log_loss = (-std::log(0.98) - std::log(0.82)) / 2.0;
    const double expected_corr_log_loss = (-std::log(0.91) - std::log(0.78)) / 2.0;
    assert(std::abs(probability_metrics.current_log_loss - expected_current_log_loss) < 1e-12);
    assert(std::abs(probability_metrics.correlation_log_loss - expected_corr_log_loss) < 1e-12);

    // Staged rule-reduction simulation is read-only and uses persisted findings.
    EvaluationDiagnostics staged_diagnostics;
    staged_diagnostics.findings.push_back({"bayes.probability", 40, "Bayes contribution"});
    staged_diagnostics.findings.push_back({"content.generic_lure_url", 16, "Generic lure URL"});
    staged_diagnostics.findings.push_back({"url.ip_literal", 16, "IP literal URL"});
    assert(store.record_evaluation_diagnostics(spam_hash, staged_diagnostics, &error));

    const std::string false_positive_hash = ham_hash;
    assert(store.record_evaluation_result(false_positive_hash, false, 2, 85, 0.97, 2, 1,
        0.70, 1.5, 4, &error));
    EvaluationDiagnostics false_positive_diagnostics;
    false_positive_diagnostics.token_count = 10;
    false_positive_diagnostics.known_token_count = 2;
    false_positive_diagnostics.ascii_tokens = 6;
    false_positive_diagnostics.non_ascii_tokens = 4;
    false_positive_diagnostics.findings.push_back(
        {"brand.domain_mismatch", 30, "diagnostic fixture"});
    assert(store.record_evaluation_diagnostics(false_positive_hash,
        false_positive_diagnostics, &error));
    EvaluationAnalysis evaluation_analysis;
    assert(store.get_evaluation_analysis(evaluation_analysis, &error));
    assert(evaluation_analysis.false_positive_spam == 1);
    assert(evaluation_analysis.false_positive_avg_bayes > 0.96);
    assert(evaluation_analysis.false_positive_extreme_bayes == 1);
    assert(evaluation_analysis.false_positive_shadow_reduced == 1);
    // Paired averages must use only false-positive rows with a shadow value.
    assert(evaluation_analysis.false_positive_shadow_paired_samples == 1);
    assert(std::abs(evaluation_analysis.false_positive_paired_avg_bayes - 0.97) < 1e-12);
    assert(std::abs(evaluation_analysis.false_positive_paired_avg_shadow - 0.70) < 1e-12);
    assert(std::abs(evaluation_analysis.false_positive_avg_unknown_ratio - 0.8) < 1e-12);
    assert(!evaluation_analysis.false_positive_rules.empty());
    assert(evaluation_analysis.false_positive_rules[0].rule == "brand.domain_mismatch");
    assert(evaluation_analysis.false_positive_rules[0].false_positive_spam_hits == 1);

    // Threshold simulation reuses stored scores without changing labels or training.
    EvaluationThresholdMetrics threshold_metrics;
    assert(store.simulate_evaluation_thresholds(30, 60, threshold_metrics, &error));
    // The migration fixture also contains one labeled Ham snapshot (score 0).
    assert(threshold_metrics.ham_as_ham == 2);
    assert(threshold_metrics.ham_as_review == 0);
    assert(threshold_metrics.ham_as_spam == 1);
    assert(threshold_metrics.spam_as_ham == 0);
    assert(threshold_metrics.spam_as_review == 0);
    assert(threshold_metrics.spam_as_spam == 1);
    assert(!store.simulate_evaluation_thresholds(60, 30, threshold_metrics, &error));

    RuleCounterfactualMetrics staged_metrics;
    assert(store.simulate_evaluation_rule_reduction(
        staged_metrics, "bayes.probability", 50, 30, 60, &error));
    assert(staged_metrics.eligible_samples == 1);
    assert(staged_metrics.reduction_percent == 50);
    assert(staged_metrics.spam_as_review == 1);
    assert(staged_metrics.spam_as_spam == 0);
    assert(store.simulate_evaluation_rule_reduction(
        staged_metrics, "content.generic_lure_url", 50, 30, 60, &error));
    assert(staged_metrics.spam_as_spam == 1);
    assert(!store.simulate_evaluation_rule_reduction(
        staged_metrics, "bayes.probability", 150, 30, 60, &error));

    StoreStats after_labels;
    assert(store.get_stats(after_labels, &error));
    assert(after_labels.spam_samples == stats.spam_samples);
    assert(after_labels.ham_samples == stats.ham_samples);
    assert(after_labels.training_receipts == stats.training_receipts);

    std::string integrity;
    assert(store.integrity_check(integrity, &error));
    assert(integrity == "ok");
    assert(store.backup_to(backup_path, &error));
    store.close();

    sqlite3* evaluation_db = nullptr;
    assert(sqlite3_open_v2(db_path.c_str(), &evaluation_db, SQLITE_OPEN_READONLY, nullptr) == SQLITE_OK);
    sqlite3_stmt* evaluation_check = nullptr;
    assert(sqlite3_prepare_v2(evaluation_db,
        "SELECT count(*), sum(CASE WHEN label=1 THEN 1 ELSE 0 END), "
        "sum(CASE WHEN label=0 THEN 1 ELSE 0 END) FROM evaluation_labels",
        -1, &evaluation_check, nullptr) == SQLITE_OK);
    assert(sqlite3_step(evaluation_check) == SQLITE_ROW);
    // The legacy fixture inserts a row into evaluation_results only, not evaluation_labels.
    assert(sqlite3_column_int(evaluation_check, 0) == 3);
    assert(sqlite3_column_int(evaluation_check, 1) == 1);
    assert(sqlite3_column_int(evaluation_check, 2) == 2);
    sqlite3_finalize(evaluation_check);
    assert(sqlite3_prepare_v2(evaluation_db,
        "SELECT count(*), sum(CASE WHEN actual_label=1 THEN 1 ELSE 0 END), "
        "sum(CASE WHEN actual_label=0 THEN 1 ELSE 0 END) FROM evaluation_results",
        -1, &evaluation_check, nullptr) == SQLITE_OK);
    assert(sqlite3_step(evaluation_check) == SQLITE_ROW);
    // Includes the legacy unlabeled snapshot plus three evaluated messages.
    assert(sqlite3_column_int(evaluation_check, 0) == 4);
    assert(sqlite3_column_int(evaluation_check, 1) == 1);
    assert(sqlite3_column_int(evaluation_check, 2) == 3);
    sqlite3_finalize(evaluation_check);
    assert(sqlite3_prepare_v2(evaluation_db,
        "SELECT predicted_verdict,actual_label FROM evaluation_results WHERE message_hash=?1",
        -1, &evaluation_check, nullptr) == SQLITE_OK);
    sqlite3_bind_text(evaluation_check, 1, std::string(64, 'c').c_str(), -1, SQLITE_TRANSIENT);
    assert(sqlite3_step(evaluation_check) == SQLITE_ROW);
    assert(sqlite3_column_int(evaluation_check, 0) == 0);
    assert(sqlite3_column_int(evaluation_check, 1) == 0);
    sqlite3_finalize(evaluation_check);
    assert(sqlite3_prepare_v2(evaluation_db,
        "SELECT bayes_corr_probability,bayes_corr_evidence,bayes_corr_features "
        "FROM evaluation_results WHERE message_hash=?1",
        -1, &evaluation_check, nullptr) == SQLITE_OK);
    sqlite3_bind_text(evaluation_check, 1, std::string(64, 'c').c_str(), -1, SQLITE_TRANSIENT);
    assert(sqlite3_step(evaluation_check) == SQLITE_ROW);
    assert(std::abs(sqlite3_column_double(evaluation_check, 0) - 0.22) < 1e-12);
    assert(std::abs(sqlite3_column_double(evaluation_check, 1) - (-0.31)) < 1e-12);
    assert(sqlite3_column_int(evaluation_check, 2) == 3);
    sqlite3_finalize(evaluation_check);
    assert(sqlite3_close(evaluation_db) == SQLITE_OK);

    SqliteStore reopened(db_path);
    assert(reopened.open(&error));
    assert(reopened.train_once(spam_hash, "free prize winner offer", true, &error) == TrainStatus::Duplicate);
    assert(reopened.load_model(restored, &error));
    assert(restored.spam_samples() == 1);
    assert(restored.ham_samples() == 2);
    assert(reopened.compact(3, 1, 365, &error));
    assert(reopened.integrity_check(integrity, &error));
    reopened.close();

    std::filesystem::remove(db_path);
    std::filesystem::remove(db_path + "-wal");
    std::filesystem::remove(db_path + "-shm");
    std::filesystem::remove(backup_path);
    std::filesystem::remove(db_path + ".precompact.bak");

    // A newer application may add independent tables and advance user_version.
    // This build must preserve that data while continuing to use stable core tables.
    const auto forward_path = (temp / "becky_antispam_schema7.sqlite3").string();
    std::filesystem::remove(forward_path);
    std::filesystem::remove(forward_path + "-wal");
    std::filesystem::remove(forward_path + "-shm");
    {
        SqliteStore seed(forward_path);
        assert(seed.open(&error));
        assert(seed.train_once(std::string(64, 'e'), "preserved ham sample", false, &error) ==
               TrainStatus::Trained);
        seed.close();
    }
    sqlite3* forward_db = nullptr;
    assert(sqlite3_open(forward_path.c_str(), &forward_db) == SQLITE_OK);
    char* forward_sql_error = nullptr;
    const char* forward_sql =
        "INSERT INTO evaluation_results(message_hash,actual_label,predicted_verdict,"
        "score,bayes_probability,predicted_utc) "
        "VALUES('dddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddd',NULL,1,0,0.0,0);"
        "PRAGMA user_version=7;";
    assert(sqlite3_exec(forward_db, forward_sql, nullptr, nullptr, &forward_sql_error) == SQLITE_OK);
    sqlite3_free(forward_sql_error);
    assert(sqlite3_close(forward_db) == SQLITE_OK);
    {
        SqliteStore forward_store(forward_path);
        assert(forward_store.open(&error));
        StoreStats forward_stats;
        assert(forward_store.get_stats(forward_stats, &error));
        assert(forward_stats.ham_samples == 1);
        assert(forward_store.set_evaluation_label(std::string(64, 'f'), true, &error));
        forward_store.close();
    }
    assert(sqlite3_open_v2(forward_path.c_str(), &forward_db, SQLITE_OPEN_READONLY, nullptr) == SQLITE_OK);
    sqlite3_stmt* forward_check = nullptr;
    assert(sqlite3_prepare_v2(forward_db, "PRAGMA user_version", -1, &forward_check, nullptr) == SQLITE_OK);
    assert(sqlite3_step(forward_check) == SQLITE_ROW);
    assert(sqlite3_column_int(forward_check, 0) == 7);
    sqlite3_finalize(forward_check);
    assert(sqlite3_prepare_v2(forward_db, "SELECT count(*) FROM evaluation_results", -1,
                              &forward_check, nullptr) == SQLITE_OK);
    assert(sqlite3_step(forward_check) == SQLITE_ROW);
    assert(sqlite3_column_int(forward_check, 0) == 1);
    sqlite3_finalize(forward_check);
    assert(sqlite3_close(forward_db) == SQLITE_OK);
    std::filesystem::remove(forward_path);
    std::filesystem::remove(forward_path + "-wal");
    std::filesystem::remove(forward_path + "-shm");

    const auto capped_path = (temp / "becky_antispam_vocab_cap.sqlite3").string();
    std::filesystem::remove(capped_path);
    std::filesystem::remove(capped_path + "-wal");
    std::filesystem::remove(capped_path + "-shm");
    std::string many_words;
    for (int i = 0; i < 110; ++i) many_words += "token" + std::to_string(i) + " ";
    SqliteStore capped_store(capped_path, 3);
    assert(capped_store.open(&error));
    assert(capped_store.train_once(std::string(64, 'd'), many_words, true, &error) == TrainStatus::Trained);
    StoreStats capped_stats;
    assert(capped_store.get_stats(capped_stats, &error));
    assert(capped_stats.vocabulary_size <= 3);
    capped_store.close();
    std::filesystem::remove(capped_path);
    std::filesystem::remove(capped_path + "-wal");
    std::filesystem::remove(capped_path + "-shm");

    // End-to-end parse -> classify -> SHA-256 deduplication -> SQLite training.
    const auto pipeline_path = (temp / "becky_antispam_pipeline.sqlite3").string();
    std::filesystem::remove(pipeline_path);
    std::filesystem::remove(pipeline_path + "-wal");
    std::filesystem::remove(pipeline_path + "-shm");
    {
        SqliteStore pipeline_store(pipeline_path);
        MailPipeline pipeline(pipeline_store);
        assert(pipeline.initialize(&error));
        assert(pipeline_store.add_local_list_entry(LocalListType::BlockedSender,
            "blocked@example.test", "pipeline test", &error));
        ParsedMail local_parsed;
        Result local_result;
        const std::string locally_blocked_mail =
            "From: blocked@example.test\r\n"
            "Subject: ordinary notice\r\n"
            "Content-Type: text/plain; charset=UTF-8\r\n\r\n"
            "通常のお知らせです";
        assert(pipeline.analyze(locally_blocked_mail, local_parsed, local_result, &error));
        assert(local_result.verdict == Verdict::Spam);
        assert(std::any_of(local_result.findings.begin(), local_result.findings.end(),
            [](const Finding& finding) { return finding.rule == "local.blocked_sender"; }));

        // Every local-list type must affect the end-to-end verdict as intended.
        auto has_local_rule = [](const Result& value, const std::string& id) {
            return std::any_of(value.findings.begin(), value.findings.end(),
                [&](const Finding& finding) { return finding.rule == id; });
        };

        assert(pipeline_store.add_local_list_entry(LocalListType::BlockedDomain,
            "blocked-domain.example", "domain test", &error));
        const std::string blocked_domain_mail =
            "From: user@sub.blocked-domain.example\r\n"
            "Subject: ordinary notice\r\n\r\n"
            "通常のお知らせです";
        assert(pipeline.analyze(blocked_domain_mail, local_parsed, local_result, &error));
        assert(local_result.verdict == Verdict::Spam);
        assert(has_local_rule(local_result, "local.blocked_domain"));

        assert(pipeline_store.add_local_list_entry(LocalListType::MaliciousUrlDomain,
            "bad-link.example", "URL test", &error));
        const std::string malicious_url_mail =
            "From: user@ordinary.example\r\n"
            "Subject: ordinary notice\r\n"
            "Content-Type: text/plain; charset=UTF-8\r\n\r\n"
            "リンクはこちら https://sub.bad-link.example/path";
        assert(pipeline.analyze(malicious_url_mail, local_parsed, local_result, &error));
        assert(local_result.verdict == Verdict::Spam);
        assert(has_local_rule(local_result, "local.malicious_url_domain"));

        // Trusted entries reduce score by 10; they do not bypass normal rules.
        Settings trusted_settings;
        trusted_settings.score_weights["content.account_lure"] = 45;
        trusted_settings.review_threshold = 40;
        trusted_settings.spam_threshold = 80;
        MailPipeline trusted_pipeline(pipeline_store, trusted_settings);
        assert(trusted_pipeline.initialize(&error));
        assert(pipeline_store.add_local_list_entry(LocalListType::TrustedSender,
            "trusted@example.test", "trusted sender test", &error));
        const std::string trusted_sender_mail =
            "From: trusted@example.test\r\n"
            "Subject: アカウントを停止します\r\n\r\n"
            "ご確認ください";
        assert(trusted_pipeline.analyze(trusted_sender_mail, local_parsed, local_result, &error));
        assert(local_result.verdict == Verdict::Ham);
        assert(has_local_rule(local_result, "local.trusted_sender"));
        assert(local_result.score == 35);

        assert(pipeline_store.add_local_list_entry(LocalListType::TrustedDomain,
            "trusted-domain.example", "trusted domain test", &error));
        const std::string trusted_domain_mail =
            "From: user@sub.trusted-domain.example\r\n"
            "Subject: アカウントを停止します\r\n\r\n"
            "ご確認ください";
        assert(trusted_pipeline.analyze(trusted_domain_mail, local_parsed, local_result, &error));
        assert(local_result.verdict == Verdict::Ham);
        assert(has_local_rule(local_result, "local.trusted_domain"));
        assert(local_result.score == 35);

        // A trusted sender must never override an explicit malicious URL block.
        assert(pipeline_store.add_local_list_entry(LocalListType::TrustedSender,
            "trusted-with-bad-link@example.test", "trusted but malicious URL test", &error));
        const std::string trusted_malicious_mail =
            "From: trusted-with-bad-link@example.test\r\n"
            "Subject: ordinary notice\r\n"
            "Content-Type: text/plain; charset=UTF-8\r\n\r\n"
            "https://bad-link.example/path";
        assert(trusted_pipeline.analyze(trusted_malicious_mail, local_parsed, local_result, &error));
        assert(local_result.verdict == Verdict::Spam);
        assert(has_local_rule(local_result, "local.trusted_sender"));
        assert(has_local_rule(local_result, "local.malicious_url_domain"));
        for (int i = 0; i < 6; ++i) {
            const auto spam_mail =
                "Message-ID: <spam" + std::to_string(i) + "@example.test>\r\n"
                "From: sender@example.test\r\n"
                "Subject: =?UTF-8?B?5pel5pys44Gu5Y+W6Kqt?=\r\n"
                "Content-Type: text/plain; charset=UTF-8\r\n\r\n"
                "無料キャンペーン 当選 賞金を受け取る";
            const auto ham_mail =
                "Message-ID: <ham" + std::to_string(i) + "@example.test>\r\n"
                "From: colleague@example.test\r\n"
                "Subject: 会議資料\r\n"
                "Content-Type: text/plain; charset=UTF-8\r\n\r\n"
                "会議資料 議事録と予定を共有します";
            assert(pipeline.train(spam_mail, true, nullptr, &error) == TrainStatus::Trained);
            assert(pipeline.train(ham_mail, false, nullptr, &error) == TrainStatus::Trained);
        }
        const std::string new_spam =
            "Message-ID: <newspam@example.test>\r\n"
            "Subject: 無料キャンペーン\r\n"
            "Content-Type: text/plain; charset=UTF-8\r\n\r\n"
            "当選 賞金を受け取る";
        const std::string new_ham =
            "Message-ID: <newham@example.test>\r\n"
            "Subject: 会議資料\r\n"
            "Content-Type: text/plain; charset=UTF-8\r\n\r\n"
            "議事録と予定を共有します";
        ParsedMail pipeline_parsed;
        Result spam_result, ham_result;
        StoreStats before_evaluation, after_evaluation;
        assert(pipeline_store.get_stats(before_evaluation, &error));
        assert(pipeline.analyze(new_spam, pipeline_parsed, spam_result, &error));
        assert(pipeline.analyze(new_ham, pipeline_parsed, ham_result, &error));
        assert(pipeline_store.get_stats(after_evaluation, &error));
        // Manual evaluation must classify only; it must not add training samples.
        assert(after_evaluation.ham_samples == before_evaluation.ham_samples);
        assert(after_evaluation.spam_samples == before_evaluation.spam_samples);
        assert(after_evaluation.training_receipts == before_evaluation.training_receipts);
        assert(spam_result.bayes_probability > ham_result.bayes_probability);
        assert(pipeline.train(new_spam, true, nullptr, &error) == TrainStatus::Trained);
        assert(pipeline.train(new_spam, true, nullptr, &error) == TrainStatus::Duplicate);
    }
    std::filesystem::remove(pipeline_path);
    std::filesystem::remove(pipeline_path + "-wal");
    std::filesystem::remove(pipeline_path + "-shm");

    // Header authentication results are only trusted when authserv-id matches
    // the operator-configured receiving server identity.
    const auto header_path = (temp / "becky_antispam_header_test.sqlite3").string();
    std::filesystem::remove(header_path);
    std::filesystem::remove(header_path + "-wal");
    std::filesystem::remove(header_path + "-shm");
    {
        Settings header_settings;
        header_settings.enable_header_analysis = true;
        header_settings.enable_authentication_rules = true;
        header_settings.enable_spf_check = true;
        header_settings.enable_dkim_check = true;
        header_settings.enable_dmarc_check = true;
        header_settings.enable_identity_analysis = true;
        header_settings.trusted_authserv_id = "mx.example.test";
        SqliteStore header_store(header_path);
        MailPipeline header_pipeline(header_store, header_settings);
        assert(header_pipeline.initialize(&error));
        const std::string trusted_header_mail =
            "Authentication-Results: mx.example.test; spf=fail; dkim=pass; dmarc=fail\r\n"
            "From: sender@from.example.test\r\n"
            "Return-Path: <bounce@return.example.test>\r\n"
            "Reply-To: support@reply.example.test\r\n"
            "Subject: 通知\r\n\r\n"
            "お知らせです。";
        ParsedMail trusted_parsed;
        Result trusted_result;
        assert(header_pipeline.analyze(trusted_header_mail, trusted_parsed, trusted_result, &error));
        assert(trusted_parsed.message.trusted_authentication_results);
        auto has_rule = [&](const Result& value, const std::string& id) {
            return std::any_of(value.findings.begin(), value.findings.end(),
                [&](const Finding& finding) { return finding.rule == id; });
        };
        assert(has_rule(trusted_result, "auth.spf_fail"));
        assert(has_rule(trusted_result, "auth.dmarc_fail"));
        assert(has_rule(trusted_result, "header.return_path_mismatch"));
        assert(has_rule(trusted_result, "header.reply_to_mismatch"));

        const std::string spoofed_header_mail =
            "Authentication-Results: attacker.example.test; spf=fail; dkim=fail; dmarc=fail\r\n"
            "From: sender@from.example.test\r\n"
            "Return-Path: <bounce@return.example.test>\r\n"
            "Subject: 通知\r\n\r\n"
            "お知らせです。";
        ParsedMail spoofed_parsed;
        Result spoofed_result;
        assert(header_pipeline.analyze(spoofed_header_mail, spoofed_parsed, spoofed_result, &error));
        assert(!spoofed_parsed.message.trusted_authentication_results);
        assert(!has_rule(spoofed_result, "auth.spf_fail"));
        assert(!has_rule(spoofed_result, "auth.dkim_fail"));
        assert(!has_rule(spoofed_result, "auth.dmarc_fail"));
        assert(!has_rule(spoofed_result, "header.return_path_mismatch"));
    }
    std::filesystem::remove(header_path);
    std::filesystem::remove(header_path + "-wal");
    std::filesystem::remove(header_path + "-shm");

    // User-adjustable rule weights and thresholds are applied by the same classifier.
    {
        Settings weighted_settings;
        weighted_settings.score_weights["content.account_lure"] = 42;
        weighted_settings.review_threshold = 40;
        weighted_settings.spam_threshold = 80;
        Filter weighted_filter(weighted_settings);
        Message weighted_message;
        weighted_message.subject = "アカウントを停止します";
        const auto weighted_result = weighted_filter.classify(weighted_message);
        assert(weighted_result.score == 42);
        assert(weighted_result.verdict == Verdict::Review);
        weighted_settings.score_weights["content.account_lure"] = 0;
        const auto disabled_weight_result = Filter(weighted_settings).classify(weighted_message);
        assert(disabled_weight_result.score == 0);
        assert(disabled_weight_result.verdict == Verdict::Ham);
    }

    std::cout << "All Becky AntiSpam engine and storage tests passed.\n";
    return 0;
}
